//! Private bridges on Klav Cloud's enclave (ADR 0058 §2.2–§2.5, §4, §9;
//! layer 5), with a real `klav-server`, the real `klav-nitro-parent`
//! inbound relay in front of the enclave's channel (with a byte tap: what
//! the untrusted parent sees), a real `klav-forward` for the sandbox, and
//! mock bridges dialing in through the same parent:
//!
//! - the enclave reads the bridge connection's SNI and key exchange
//!   itself, so a bridge attaches by the account's channel name over
//!   `X25519MLKEM768`;
//! - sandbox → parent → enclave → parent → bridge → LAN service, and the
//!   parent never sees a target's name, a path, a header, a token or a
//!   body;
//! - every byte through a bridge counts toward the account's egress;
//! - an account holds at most four bridges at once (a fifth distinct one
//!   gets `429 klav_rate_limited`, even when two attach at once; a
//!   reconnect of one of the four fits);
//! - a drain sends every bridge a `GOAWAY` and closes it.

use super::*;
use crate::bridge_e2e_tests::{
    Dial, LAN_TOKEN, Local, add, approved_bridge, bridge_grant, bridge_profile, error_of,
    fixture_pin, local,
};
use klav_client::item_grants::ItemGrantRequest;
use klav_core::bridge::{BridgeTargetRef, BridgeTls};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};

const QWEN: &str = "qwen4.lan.test";
const API: &str = "api.lan.test";

fn rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn scope(hosts: &[&str], methods: &[&str], prefix: &str) -> Scope {
    Scope {
        domains: hosts
            .iter()
            .map(|h| DomainPattern::parse(h).expect("host"))
            .collect(),
        methods: methods
            .iter()
            .map(|m| HttpMethod::parse(m).expect("method"))
            .collect(),
        path_prefixes: vec![PathPrefix::parse(prefix).expect("prefix")],
        ..Scope::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bridges_attach_through_the_parent_count_egress_and_hold_the_accounts_quota() {
    let email = "ana@example.com";
    let token = "tok_live_bridge_enclave_0123456789abcdef";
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
    let lan_plain = Upstream::start_plain().await;
    let lan_tls = Upstream::start().await;

    // The account on Klav Cloud, its switch, and five approved bridges.
    let mut person = account(&server, &dir, email, token).await;
    hosted_proxy_switch(&server, "enable", email);
    let signed = person.sign_hosted_proxy_enroll(0, now());
    let (status, _, answer) = enroll(&api_base, &person, email).await;
    assert_eq!(status, 200, "{answer}");
    let answer: EnrollAnswer = serde_json::from_str(&answer).expect("answer");
    let proxy = answer.agent_id;
    let prepared = person
        .prepare_proxy_use(Some(super::super::engine::AGENT_NAME))
        .await
        .expect("use");
    person.commit_proxy_use(prepared).await.expect("use");
    assert!(
        person
            .turn_private_bridges_on()
            .await
            .expect("switch")
            .private_bridges
    );
    let mut bridges = Vec::new();
    for i in 0..5 {
        bridges.push(approved_bridge(&server, &mut person, proxy, &format!("lan-{i}")).await);
    }
    let northflank = person.find_item("Northflank").expect("item");
    let lan = add(&mut person, "LAN API", LAN_TOKEN).await;
    let qwen = BridgeTargetRef::new(bridges[0].id, "qwen4").expect("target");
    let mut auth_none = scope(&[QWEN], &["GET"], "/v1");
    auth_none.bridge_targets = vec![qwen];
    let rules = vec![
        rule(
            Effect::Allow,
            Scope {
                items: vec![northflank.item],
                ..scope(&["upstream.test"], &["GET"], "/v1")
            },
        ),
        rule(
            Effect::Allow,
            Scope {
                items: vec![lan.item],
                ..scope(&[API], &["GET"], "/v1")
            },
        ),
        rule(Effect::Allow, auth_none),
        Rule::new(Permission::Reveal, Effect::Deny),
        Rule::new(Permission::Inject, Effect::Deny),
        Rule::new(Permission::Fill, Effect::Deny),
    ];
    let mut northflank_profile = bridge_profile(
        "northflank",
        Some(northflank.item),
        &format!("upstream.test:{}", upstream.port),
        bridges[0].id,
        "unused",
        BridgeTls::Off,
    );
    northflank_profile.bridge = None;
    let profiles = vec![
        northflank_profile,
        bridge_profile("qwen4", None, QWEN, bridges[0].id, "qwen4", BridgeTls::Off),
        bridge_profile(
            "lan-pinned",
            Some(lan.item),
            API,
            bridges[0].id,
            "lan-pinned",
            BridgeTls::PinnedSpki {
                sni: API.into(),
                spki_sha256: fixture_pin(),
            },
        ),
    ];
    let mut grants = vec![bridge_grant(&bridges[0], &["lan-pinned", "qwen4"], None)];
    for b in &bridges[1..] {
        grants.push(bridge_grant(b, &["spare"], None));
        b.serve("spare", Local::Echo);
    }
    bridges[0].serve("qwen4", Local::Tcp("http", local(lan_plain.port)));
    bridges[0].serve("lan-pinned", Local::Tcp("http", local(lan_tls.port)));
    let pairing = person
        .agent(&proxy.to_string())
        .await
        .expect("the enclave's agent")
        .pairing_code;
    let report = person
        .grant_items(
            proxy,
            ItemGrantRequest {
                items: vec![northflank, lan],
                profiles,
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                bridges: grants,
                callers: Vec::new(),
            },
            &pairing,
        )
        .await
        .expect("the enclave's grant v: 7");
    assert!(report.complete());
    let (mut issuer, _) = Agent::register(
        &Home::at(dir.path().join("issuer")),
        Registration {
            name: "t3-code".into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join("issuer.key"),
            },
        },
    )
    .await
    .expect("issuer");
    let prepared = person
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["northflank".into(), "qwen4".into(), "lan-pinned".into()],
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

    // A sandbox through the parent.
    let started = issuer_api::start_routed(
        &mut issuer,
        9,
        Some(&parent_text),
        &StartRequest {
            label: "chat-1".into(),
            profiles: vec!["northflank".into(), "qwen4".into(), "lan-pinned".into()],
            ttl_secs: None,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("start: {} {e}", e.code()));
    let package = decode_package(&started.package).expect("package");
    let (fwd, fwd_port) = forwarder(&package, parent, sni(&answer.channel)).await;
    fwd.claim(&package).await.expect("claim");
    let state = enclave.state_of(signed.account_id).await.expect("serving");
    state.refresh().await.expect("refresh");

    // Bridge 0 dials in through the parent too, by the account's name.
    let dial = Dial {
        addr: parent,
        name: answer.channel.clone(),
        pin: package.proxy_pin,
        account: signed.account_id,
        proxy,
    };
    let first = bridges[0].attach(&dial).await;
    assert_eq!(first.status, 101, "{}", first.head);
    for _ in 0..100 {
        if state.bridges().is_ready(bridges[0].id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(state.bridges().is_ready(bridges[0].id));
    let egress_before = enclave.egress_today(signed.account_id);
    let (status, body) = call(fwd_port, "/qwen4/v1/sse-for/3").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("data: 2\n\n"), "{body}");
    let (status, body) = call(fwd_port, "/lan-pinned/v1/echo").await;
    assert_eq!(status, 200, "{body}");
    let echo = lan_tls
        .requests()
        .into_iter()
        .find(|s| s.target == "/v1/echo")
        .expect("seen");
    assert_eq!(
        echo.header("authorization"),
        Some(format!("Bearer {LAN_TOKEN}").as_str())
    );
    // Every byte through the bridge counts, on top of the calls' own.
    let relayed = bridges[0].tapped().len() as u64;
    assert!(relayed > 0);
    let counted = enclave.egress_today(signed.account_id) - egress_before;
    assert!(
        counted >= relayed,
        "egress counted {counted}, the bridge relayed {relayed}"
    );

    // What crossed the untrusted parent: the account's name, and nothing
    // of the LAN.
    let wire = tap.bytes();
    assert!(wire.len() > 4096, "the tap saw the traffic");
    assert!(contains(&wire, answer.channel.as_bytes()), "the SNI");
    for secret in [
        b"qwen4".as_slice(),
        b"lan-pinned",
        QWEN.as_bytes(),
        API.as_bytes(),
        b"/v1/",
        b"/_klav/bridge/attach",
        b"klav-bridge",
        b"x-klav-stream-kind",
        b"authorization",
        b"data: 2",
        LAN_TOKEN.as_bytes(),
        token.as_bytes(),
    ] {
        never_on_wire(&wire, secret, &String::from_utf8_lossy(secret));
    }

    // The account's quota: four distinct bridges at once. With three
    // attached, two more at once: exactly one gets the last place, decided
    // under the attach lock (audit A2 of layer 5).
    let mut sessions = vec![first];
    for b in &bridges[1..3] {
        let attached = b.attach(&dial).await;
        assert_eq!(attached.status, 101, "{}", attached.head);
        sessions.push(attached);
    }
    let (fourth, fifth) = tokio::join!(bridges[3].attach(&dial), bridges[4].attach(&dial));
    let mut outcomes = vec![
        (fourth.status, fourth.code.clone()),
        (fifth.status, fifth.code.clone()),
    ];
    outcomes.sort();
    assert_eq!(
        outcomes,
        [(101, String::new()), (429, "klav_rate_limited".to_owned())],
        "{}\n{}",
        fourth.head,
        fifth.head
    );
    let attached_now = || state.bridges().all().len();
    assert_eq!(attached_now(), 4, "four distinct bridges, never five");
    let winner = if fourth.status == 101 { 3 } else { 4 };
    sessions.extend([fourth, fifth]);
    // A reconnect of one of the four always fits.
    let again = bridges[1].attach(&dial).await;
    assert_eq!(again.status, 101, "{}", again.head);
    sessions.push(again);
    assert_eq!(attached_now(), 4);
    for b in [0, 1, 2, winner].map(|i| &bridges[i]) {
        for _ in 0..100 {
            if state.bridges().is_ready(b.id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let (status, _) = call(fwd_port, "/qwen4/v1/models").await;
    assert_eq!(status, 200);

    // A drain: every bridge gets its GOAWAY and is closed.
    enclave.drain_bridges().await;
    for attached in &mut sessions {
        if let Some(session) = attached.session.as_mut() {
            if session.ended() {
                continue;
            }
            assert!(
                session.ends_within(10 * SECOND).await,
                "a drained bridge closes"
            );
        }
    }
    let (status, body) = call(fwd_port, "/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (503, "klav_bridge_offline"),
        "{body}"
    );
    let mut person = person;
    person.verify_audit().await.expect("the chain verifies");
}

/// ADR 0058 layer 6 through Klav Cloud: the **real** `klav-bridge` (its
/// library: the same `serve` loop as its binary) dials the enclave through
/// the real `klav-nitro-parent` by the account's channel name, attaches over
/// `X25519MLKEM768`, and serves a real forwarder's sandbox: a
/// credential-less SSE stream and a pinned LAN API whose credential crosses
/// the bridge only inside TLS the enclave terminates. The untrusted parent
/// sees the account's name and nothing of the LAN; the bridge host sees no
/// credential; stopping the bridge drains it and the enclave answers `503
/// klav_bridge_offline`.
#[tokio::test(flavor = "multi_thread")]
async fn the_real_klav_bridge_serves_through_the_parent_and_leaks_nothing_to_it() {
    let email = "ana@example.com";
    let token = "tok_live_bridge_enclave_real_0123456789";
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
    let lan_plain = Upstream::start_plain().await;
    let lan_tls = Upstream::start().await;

    let mut person = account(&server, &dir, email, token).await;
    hosted_proxy_switch(&server, "enable", email);
    let signed = person.sign_hosted_proxy_enroll(0, now());
    let (status, _, answer) = enroll(&api_base, &person, email).await;
    assert_eq!(status, 200, "{answer}");
    let answer: EnrollAnswer = serde_json::from_str(&answer).expect("answer");
    let proxy = answer.agent_id;
    let prepared = person
        .prepare_proxy_use(Some(super::super::engine::AGENT_NAME))
        .await
        .expect("use");
    person.commit_proxy_use(prepared).await.expect("use");
    assert!(
        person
            .turn_private_bridges_on()
            .await
            .expect("switch")
            .private_bridges
    );
    let bridge = approved_bridge(&server, &mut person, proxy, "home-lan").await;
    let lan = add(&mut person, "LAN API", LAN_TOKEN).await;
    let qwen = BridgeTargetRef::new(bridge.id, "qwen4").expect("target");
    let mut auth_none = scope(&[QWEN], &["GET"], "/v1");
    auth_none.bridge_targets = vec![qwen];
    let rules = vec![
        rule(
            Effect::Allow,
            Scope {
                items: vec![lan.item],
                ..scope(&[API], &["GET"], "/v1")
            },
        ),
        rule(Effect::Allow, auth_none),
        Rule::new(Permission::Reveal, Effect::Deny),
        Rule::new(Permission::Inject, Effect::Deny),
        Rule::new(Permission::Fill, Effect::Deny),
    ];
    let profiles = vec![
        bridge_profile("qwen4", None, QWEN, bridge.id, "qwen4", BridgeTls::Off),
        bridge_profile(
            "lan-pinned",
            Some(lan.item),
            API,
            bridge.id,
            "lan-pinned",
            BridgeTls::PinnedSpki {
                sni: API.into(),
                spki_sha256: fixture_pin(),
            },
        ),
    ];
    bridge.serve("qwen4", Local::Tcp("http", local(lan_plain.port)));
    bridge.serve("lan-pinned", Local::Tcp("http", local(lan_tls.port)));
    let pairing = person
        .agent(&proxy.to_string())
        .await
        .expect("the enclave's agent")
        .pairing_code;
    let report = person
        .grant_items(
            proxy,
            ItemGrantRequest {
                items: vec![lan],
                profiles,
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                bridges: vec![bridge_grant(&bridge, &["lan-pinned", "qwen4"], None)],
                callers: Vec::new(),
            },
            &pairing,
        )
        .await
        .expect("the enclave's grant v: 7");
    assert!(report.complete());
    let (mut issuer, _) = Agent::register(
        &Home::at(dir.path().join("issuer")),
        Registration {
            name: "t3-code".into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join("issuer.key"),
            },
        },
    )
    .await
    .expect("issuer");
    let prepared = person
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["qwen4".into(), "lan-pinned".into()],
                url: format!("tls://{}:443", answer.channel),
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
            .expect("add")
            .complete()
    );
    let started = issuer_api::start_routed(
        &mut issuer,
        9,
        Some(&parent_text),
        &StartRequest {
            label: "chat-1".into(),
            profiles: vec!["qwen4".into(), "lan-pinned".into()],
            ttl_secs: None,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("start: {} {e}", e.code()));
    let package = decode_package(&started.package).expect("package");
    let (fwd, fwd_port) = forwarder(&package, parent, sni(&answer.channel)).await;
    fwd.claim(&package).await.expect("claim");
    let state = enclave.state_of(signed.account_id).await.expect("serving");
    state.refresh().await.expect("refresh");

    // The real bridge dials the parent, by the account's channel name.
    let dial = Dial {
        addr: parent,
        name: answer.channel.clone(),
        pin: package.proxy_pin,
        account: signed.account_id,
        proxy,
    };
    let real = bridge.run_real(&dial).await;
    for _ in 0..200 {
        if state.bridges().is_ready(bridge.id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        state.bridges().is_ready(bridge.id),
        "the real bridge attached"
    );
    let (status, body) = call(fwd_port, "/qwen4/v1/sse-for/3").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("data: 2\n\n"), "{body}");
    let (status, body) = call(fwd_port, "/lan-pinned/v1/echo").await;
    assert_eq!(status, 200, "{body}");
    let echo = lan_tls
        .requests()
        .into_iter()
        .find(|s| s.target == "/v1/echo")
        .expect("seen");
    assert_eq!(
        echo.header("authorization"),
        Some(format!("Bearer {LAN_TOKEN}").as_str())
    );
    // What the bridge host relayed: the credential-less call in clear (risk
    // 140), the pinned API's only inside TLS.
    let relayed = bridge.tapped();
    assert!(contains(&relayed, b"GET /v1/sse-for/3"));
    assert!(!contains(&relayed, LAN_TOKEN.as_bytes()));
    assert!(!contains(&relayed, b"/v1/echo"));

    // What crossed the untrusted parent: the account's name, nothing else.
    let wire = tap.bytes();
    assert!(wire.len() > 4096, "the tap saw the traffic");
    assert!(contains(&wire, answer.channel.as_bytes()), "the SNI");
    for secret in [
        b"qwen4".as_slice(),
        b"lan-pinned",
        QWEN.as_bytes(),
        API.as_bytes(),
        b"/v1/",
        b"/_klav/bridge/attach",
        b"/_klav/bridge/boot",
        b"klav-bridge",
        b"x-klav-stream-kind",
        b"authorization",
        b"data: 2",
        b"127.0.0.1",
        LAN_TOKEN.as_bytes(),
        token.as_bytes(),
    ] {
        never_on_wire(&wire, secret, &String::from_utf8_lossy(secret));
    }

    // Stopping the bridge drains it; the enclave then has none.
    assert_eq!(real.stop().await, klav_bridge::daemon::Outcome::Stopped);
    let mut offline = false;
    for _ in 0..100 {
        let (status, body) = call(fwd_port, "/qwen4/v1/models").await;
        if (status, error_of(&body).as_str()) == (503, "klav_bridge_offline") {
            offline = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(offline, "the drained bridge is gone");
    person.verify_audit().await.expect("the chain verifies");
}
