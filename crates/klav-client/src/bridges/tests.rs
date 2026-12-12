use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::ids::{AccountId, ProjectId, VaultId};
use klav_core::policy::{Effect, Permission, Policy, Rule, Scope};
use klav_proto::agent::{GrantPayload, SandboxIssuer};

use super::*;
use crate::proxy_admin::{PgSpec, credential_profile, pg_credential};
use crate::session::ItemLocation;

fn bridge_entry(id: AgentId, targets: &[&str]) -> BridgeGrant {
    BridgeGrant {
        agent_id: id,
        public_identity: Blob::new(IdentityKeyPair::generate().public().encode().to_vec()),
        label: "home-lan".into(),
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        max_streams: None,
    }
}

fn spec(bridge: AgentId, target: &str, tls: BridgeTls) -> AuthNoneSpec {
    AuthNoneSpec {
        profile: target.into(),
        bridge,
        target: target.into(),
        tls,
        upstream: "https://qwen4.lan".into(),
        methods: vec!["GET".into(), "POST".into()],
        path_prefixes: vec!["/v1".into()],
        rate_per_minute: None,
        request_timeout_secs: Some(300),
    }
}

/// The payload a proxy's grant would carry with `request`, checked as the
/// server and the proxy check it.
fn payload(request: &ItemGrantRequest) -> GrantPayload {
    let mut p = GrantPayload {
        v: 2,
        account_id: AccountId::generate(),
        agent_id: AgentId::generate(),
        version: 1,
        issued_at: 0,
        policy: request.policy.clone(),
        projects: Vec::new(),
        items: request
            .items
            .iter()
            .map(|l| klav_proto::agent::GrantedItem {
                vault_id: l.vault,
                owner_account_id: AccountId::generate(),
                project_id: l.project,
                item_id: l.item,
                shared_key: Blob::new(Vec::new()),
            })
            .collect(),
        profiles: request.profiles.clone(),
        issuers: request.issuers.clone(),
        sandbox: None,
        local_clients: Vec::new(),
        released: Vec::new(),
        bridges: request.bridges.clone(),
        callers: Vec::new(),
        bridge: None,
    };
    p.v = p.needed_version();
    p
}

#[test]
fn a_profile_without_a_credential_names_its_target_and_only_allows() {
    let bridge = AgentId::generate();
    let (profile, rules, view) =
        auth_none_profile(&spec(bridge, "qwen4", BridgeTls::Off)).expect("profile");
    assert!(profile.auth_none && profile.item_id.is_none());
    assert!(profile.header.is_empty() && profile.prefix.is_empty());
    assert_eq!(profile.request_timeout_secs, Some(300));
    let target = BridgeTargetRef::new(bridge, "qwen4").expect("target");
    assert_eq!(profile.bridge_target(), Some(target.clone()));
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(rule.effect, Effect::Allow);
    assert_eq!(rule.permission, Permission::Proxy);
    assert!(
        rule.scope.items.is_empty(),
        "never items and bridge_targets together"
    );
    assert_eq!(rule.scope.bridge_targets, vec![target]);
    assert_eq!(view.rules.len(), 1);
    assert_eq!(view.rules[0].hosts, ["qwen4.lan"]);

    // Signed into a proxy's grant with its bridge: a valid `v: 7`.
    let mut request = ItemGrantRequest {
        profiles: vec![profile],
        bridges: vec![bridge_entry(bridge, &["qwen4"])],
        ..ItemGrantRequest::default()
    };
    request.policy.rules = rules;
    ensure_value_denies(&mut request.policy);
    let p = payload(&request);
    assert_eq!(p.v, GRANT_PAYLOAD_VERSION_BRIDGES);
    p.check_format().expect("a valid v: 7 grant");
}

#[test]
fn a_profile_without_a_credential_never_asks_and_checks_its_parts() {
    let bridge = AgentId::generate();
    let mut bad = spec(bridge, "qwen4", BridgeTls::Off);
    bad.request_timeout_secs = Some(601);
    assert!(auth_none_profile(&bad).is_err(), "longer than 600 s");
    let mut bad = spec(bridge, "Qwen_4", BridgeTls::Off);
    bad.profile = "qwen4".into();
    assert!(auth_none_profile(&bad).is_err(), "not a target name");
    let mut bad = spec(bridge, "qwen4", BridgeTls::Off);
    bad.upstream = "https://192.168.1.211:8012".into();
    assert!(
        auth_none_profile(&bad).is_err(),
        "an IP as the nominal host"
    );
    let mut bad = spec(bridge, "qwen4", BridgeTls::Off);
    bad.methods.clear();
    assert!(auth_none_profile(&bad).is_err(), "no method");
    let pinned = spec(
        bridge,
        "qwen4",
        BridgeTls::PinnedSpki {
            sni: "qwen4.lan".into(),
            spki_sha256: [7; 32],
        },
    );
    assert!(auth_none_profile(&pinned).is_ok());
}

#[test]
fn a_credential_never_crosses_a_bridge_in_clear() {
    let bridge = AgentId::generate();
    let item = ItemId::generate();
    let mut cred = ProxyCredentialSpec {
        profile: "lan-api".into(),
        upstream: "https://api.lan".into(),
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        methods: vec!["GET".into()],
        path_prefixes: vec!["/v1".into()],
        bridge: Some(BridgeProfileTarget {
            bridge_agent_id: bridge,
            target: "lan-api".into(),
            tls: BridgeTls::Off,
        }),
        ..ProxyCredentialSpec::default()
    };
    let refused = credential_profile(item, &cred).unwrap_err().to_string();
    assert!(refused.contains("never none"), "{refused}");
    cred.bridge = Some(BridgeProfileTarget {
        bridge_agent_id: bridge,
        target: "lan-api".into(),
        tls: BridgeTls::PinnedSpki {
            sni: "api.lan".into(),
            spki_sha256: [9; 32],
        },
    });
    cred.request_timeout_secs = Some(300);
    let (profile, rules) = credential_profile(item, &cred).expect("pinned");
    assert_eq!(profile.item_id, Some(item));
    assert_eq!(profile.request_timeout_secs, Some(300));
    assert!(rules.iter().all(|r| r.scope.bridge_targets.is_empty()));
    let loc = ItemLocation {
        vault: VaultId::generate(),
        project: ProjectId::generate(),
        item,
    };
    let mut request = ItemGrantRequest {
        items: vec![loc],
        profiles: vec![profile],
        bridges: vec![bridge_entry(bridge, &["lan-api"])],
        ..ItemGrantRequest::default()
    };
    request.policy.rules = rules;
    ensure_value_denies(&mut request.policy);
    payload(&request)
        .check_format()
        .expect("v: 7 with a pinned bridge profile");
    cred.request_timeout_secs = Some(0);
    assert!(credential_profile(item, &cred).is_err());
}

#[test]
fn postgres_through_a_bridge_pins_or_verifies_and_never_sends_cleartext() {
    let bridge = AgentId::generate();
    let item = ItemId::generate();
    let base = PgSpec {
        transport: PgTransport::Bridge {
            bridge_agent_id: bridge,
            target: "pg-lan".into(),
            host: "DB.Lan".into(),
        },
        databases: vec!["app".into()],
        user_field: "username".into(),
        tls: PgTls::PinnedSpki {
            spki_sha256: [3; 32],
        },
        write_item: None,
        allow_cleartext: false,
        read_only: true,
    };
    let cred = ProxyCredentialSpec {
        profile: "pg-lan".into(),
        ..ProxyCredentialSpec::default()
    };
    let (profile, rules) = pg_credential(item, &cred, &base, None, &[]).expect("bridge pg");
    let pg = profile.pg.as_ref().expect("pg");
    assert_eq!(
        pg.transport,
        PgTransport::Bridge {
            bridge_agent_id: bridge,
            target: "pg-lan".into(),
            host: "db.lan".into(),
        }
    );
    assert!(
        rules
            .iter()
            .all(|r| r.scope.domains.iter().all(|d| d.to_string() == "db.lan"))
    );
    let cleartext = PgSpec {
        allow_cleartext: true,
        ..base.clone()
    };
    assert!(pg_credential(item, &cred, &cleartext, None, &[]).is_err());
    let pinned_direct = PgSpec {
        transport: PgTransport::Direct {
            host: "db.example.com".into(),
            port: 5432,
        },
        ..base.clone()
    };
    assert!(pg_credential(item, &cred, &pinned_direct, None, &[]).is_err());
    let ip = PgSpec {
        transport: PgTransport::Bridge {
            bridge_agent_id: bridge,
            target: "pg-lan".into(),
            host: "192.168.1.50".into(),
        },
        ..base
    };
    assert!(pg_credential(item, &cred, &ip, None, &[]).is_err());
}

#[test]
fn removing_a_bridge_takes_its_profiles_rules_and_issuers_names() {
    let home = AgentId::generate();
    let other = AgentId::generate();
    let item = ItemId::generate();
    let (qwen, qwen_rules, _) =
        auth_none_profile(&spec(home, "qwen4", BridgeTls::Off)).expect("qwen");
    let (ollama, ollama_rules, _) =
        auth_none_profile(&spec(other, "ollama", BridgeTls::Off)).expect("ollama");
    let lan = ProxyProfile {
        name: "lan-api".into(),
        item_id: Some(item),
        field: None,
        header: "authorization".into(),
        prefix: String::new(),
        upstream: "https://api.lan".into(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        bridge: Some(BridgeProfileTarget {
            bridge_agent_id: home,
            target: "lan-api".into(),
            tls: BridgeTls::VerifyFull {
                sni: "api.lan".into(),
            },
        }),
        oauth: None,
        caller_only: false,
        auth_none: false,
        request_timeout_secs: None,
    };
    let item_rule = Rule {
        scope: Scope {
            items: vec![item],
            ..Scope::default()
        },
        ..Rule::new(Permission::Proxy, Effect::Allow)
    };
    let issuer = AgentId::generate();
    let mut request = ItemGrantRequest {
        items: vec![ItemLocation {
            vault: VaultId::generate(),
            project: ProjectId::generate(),
            item,
        }],
        profiles: vec![qwen, lan, ollama],
        policy: Policy {
            rules: [qwen_rules, vec![item_rule], ollama_rules].concat(),
            expires_at: None,
        },
        issuers: vec![SandboxIssuer {
            agent_id: issuer,
            public_identity: Blob::new(IdentityKeyPair::generate().public().encode().to_vec()),
            profiles: vec!["qwen4".into(), "ollama".into()],
            max_ttl_secs: 3600,
            max_live: 1,
            secret_requests: false,
        }],
        local_clients: Vec::new(),
        bridges: vec![
            bridge_entry(home, &["qwen4", "lan-api"]),
            bridge_entry(other, &["ollama"]),
        ],
        callers: Vec::new(),
    };

    // One target only: its profile, its rule, the issuer's name of it.
    let mut partial = request.clone();
    let (profiles, items) = strip_bridge(&mut partial, home, Some(&["qwen4".to_owned()]));
    assert_eq!(profiles, ["qwen4"]);
    assert!(items.is_empty());
    assert_eq!(partial.bridges[0].targets, ["lan-api"]);
    assert_eq!(partial.issuers[0].profiles, ["ollama"]);
    assert!(
        partial.policy.rules.iter().all(|r| r
            .scope
            .bridge_targets
            .iter()
            .all(|t| t.target() != "qwen4"))
    );

    // The whole bridge: the credential's profile and rules go, and its
    // item stays shared without a profile (the bridge never saw it).
    let (profiles, items) = strip_bridge(&mut request, home, None);
    assert_eq!(profiles, ["qwen4", "lan-api"]);
    assert_eq!(items, [item]);
    assert_eq!(request.items.len(), 1);
    assert_eq!(request.bridges.len(), 1);
    assert_eq!(request.bridges[0].agent_id, other);
    assert_eq!(request.profiles.len(), 1);
    assert!(
        request
            .policy
            .rules
            .iter()
            .all(|r| !r.scope.items.contains(&item))
    );
    assert_eq!(request.issuers[0].profiles, ["ollama"]);
    ensure_value_denies(&mut request.policy);
    payload(&request)
        .check_format()
        .expect("what is left is valid");

    // The last profile of an issuer: the issuer goes too.
    let names = strip_auth_none(&mut request, |p| p.name == "ollama");
    assert_eq!(names, ["ollama"]);
    assert!(request.issuers.is_empty());
    assert!(
        request
            .policy
            .rules
            .iter()
            .all(|r| r.scope.bridge_targets.is_empty())
    );
}

#[test]
fn a_bridge_reaches_its_proxy_by_name() {
    assert_eq!(
        named_proxy_url(" tls://proxy.example.net:9443 ").expect("named"),
        "tls://proxy.example.net:9443"
    );
    for refused in [
        "tls://192.168.1.10:9443",
        "tls://[::1]:9443",
        "https://proxy.example.net",
        "tls://proxy.example.net",
    ] {
        assert!(named_proxy_url(refused).is_err(), "{refused}");
    }
}

#[test]
fn bridges_are_found_by_id_prefix_name_or_label() {
    let view = |name: &str, label: Option<&str>| BridgeView {
        id: AgentId::generate(),
        name: name.into(),
        state: BridgeState::Active,
        pairing_code: String::new(),
        proxy_id: None,
        proxy: None,
        label: label.map(str::to_owned),
        listed: label.is_some(),
        targets: Vec::new(),
        max_streams: None,
        profiles: Vec::new(),
        created_at: 0,
        approved_at: None,
        revoked_at: None,
    };
    let list = vec![
        view("lxc-101", Some("home-lan")),
        view("mac", None),
        view("mac", None),
    ];
    assert_eq!(find_bridge(&list, "lxc-101").expect("name").id, list[0].id);
    assert_eq!(
        find_bridge(&list, "home-lan").expect("label").id,
        list[0].id
    );
    let prefix = &list[1].id.to_string()[..8];
    assert_eq!(find_bridge(&list, prefix).expect("prefix").id, list[1].id);
    assert!(find_bridge(&list, "mac").is_err(), "two of that name");
    assert!(find_bridge(&list, "nope").is_err());
}

#[test]
fn target_lists_are_names_without_repeats() {
    assert_eq!(
        target_names(&["qwen4".into(), " qwen4".into(), "pg-lan".into()]).expect("names"),
        ["qwen4", "pg-lan"]
    );
    assert!(target_names(&["Qwen4".into()]).is_err());
    assert!(target_names(&["pg_lan".into()]).is_err());
}

#[test]
fn a_spec_without_bridge_fields_keeps_its_bytes() {
    let spec = ProxyCredentialSpec {
        profile: "northflank".into(),
        upstream: "https://api.northflank.com".into(),
        header: "authorization".into(),
        methods: vec!["GET".into()],
        path_prefixes: vec!["/".into()],
        ..ProxyCredentialSpec::default()
    };
    let json = serde_json::to_string(&spec).expect("json");
    assert!(
        !json.contains("bridge") && !json.contains("request_timeout"),
        "{json}"
    );
    // An older klavd's spec (no such keys) still reads.
    let back: ProxyCredentialSpec = serde_json::from_str(&json).expect("reads");
    assert!(back.bridge.is_none() && back.request_timeout_secs.is_none());
}

#[test]
fn changes_that_widen_ask_and_the_others_do_not() {
    let bridge = AgentId::generate();
    assert!(
        BridgeChange::Expose {
            bridge,
            targets: vec!["qwen4".into()],
            label: None,
        }
        .widens()
    );
    assert!(BridgeChange::AuthNone(spec(bridge, "qwen4", BridgeTls::Off)).widens());
    assert!(
        !BridgeChange::Unexpose {
            bridge,
            targets: vec!["qwen4".into()],
        }
        .widens()
    );
    assert!(!BridgeChange::Remove { bridge }.widens());
    assert!(
        !BridgeChange::RemoveProfile {
            profile: "qwen4".into()
        }
        .widens()
    );
    // The wire form klavd takes.
    let json = serde_json::to_value(BridgeChange::Remove { bridge }).expect("json");
    assert_eq!(json["remove"]["bridge"], bridge.to_string());
}

/// Finding 1.1 of the layer-7 re-check (and D1, D2 of its approval): what
/// exposing a target with a credential does to the proxy's grant is a
/// state, not an error to read. An own proxy with no grant is approved
/// first; one with no profile can't list the bridge by itself; a target
/// that carries a profile without a credential can't take one; a target
/// listed otherwise needs nothing signed; anything else widens.
#[test]
fn exposing_a_target_says_whether_the_grant_changes() {
    let bridge = AgentId::generate();
    let names = |t: &[&str]| t.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
    let fresh = ItemGrantRequest::default();
    // The account's own proxy, not approved yet: no grant at all.
    assert_eq!(
        expose_state(true, &fresh, bridge, &names(&["postgres"])),
        BridgeExposeState::NoGrantYet
    );
    // A grant with no profile (or Klav Cloud's proxy with none yet).
    assert_eq!(
        expose_state(false, &fresh, bridge, &names(&["postgres"])),
        BridgeExposeState::NoProfileYet
    );
    // A proxy with the bridge's profile without a credential for `qwen4`
    // and `postgres` listed for a credential shared later.
    let (profile, _, _) =
        auth_none_profile(&spec(bridge, "qwen4", BridgeTls::Off)).expect("profile");
    let held = ItemGrantRequest {
        profiles: vec![profile],
        bridges: vec![bridge_entry(bridge, &["qwen4", "postgres"])],
        ..ItemGrantRequest::default()
    };
    assert_eq!(
        expose_state(false, &held, bridge, &names(&["postgres"])),
        BridgeExposeState::AlreadyListed
    );
    assert_eq!(
        expose_state(false, &held, bridge, &names(&["qwen4"])),
        BridgeExposeState::ListedWithoutCredential,
        "a target without a credential never takes one silently"
    );
    assert_eq!(
        expose_state(false, &held, bridge, &names(&["qwen4", "api"])),
        BridgeExposeState::ListedWithoutCredential
    );
    assert_eq!(
        expose_state(false, &held, bridge, &names(&["postgres", "api"])),
        BridgeExposeState::Widens,
        "one more target"
    );
    assert_eq!(
        expose_state(false, &held, AgentId::generate(), &names(&["qwen4"])),
        BridgeExposeState::Widens,
        "another bridge's target of the same name"
    );
    // The wire form klavd answers.
    for (state, wire) in [
        (BridgeExposeState::NoGrantYet, "no_grant_yet"),
        (BridgeExposeState::NoProfileYet, "no_profile_yet"),
        (
            BridgeExposeState::ListedWithoutCredential,
            "listed_without_credential",
        ),
        (BridgeExposeState::AlreadyListed, "already_listed"),
        (BridgeExposeState::Widens, "widens"),
    ] {
        assert_eq!(serde_json::to_value(state).expect("json"), wire);
    }
}
