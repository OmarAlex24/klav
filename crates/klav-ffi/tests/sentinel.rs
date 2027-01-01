//! Sentinel from the iPhone (ADR 0068 §8, §9), against a real server, all
//! through `KlavCore`: sharing and taking back a credential, the sandbox
//! issuers and their profiles, a remote MCP server, and answering a local
//! agent's request with an item and with a profile the person has.

mod common;

use std::time::Duration;

use common::ServerProcess;
use klav_client::{Home, SignupRequest};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::proxy_preset::ProxyAccessAsk;
use klav_ffi::{
    CredentialProxyMode, FieldEdit, Kind, KlavCore, KlavError, McpSpecInput, NewItemInput,
    ProxyGrantSpecInput, ProxyIssuerSpecInput, SecretRequestFulfillInput, SecretRequestItem,
    SiteCheckInfo, proxy_presets,
};
use klav_sdk::{Agent, KeyStore, Registration, SecretRequestOutcome, SecretRequestSpec, Session};

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "sentinel@example.com";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

async fn register(server: &ServerProcess, dir: &std::path::Path, name: &str) -> Agent {
    Agent::register(
        &Home::at(dir.join(format!("agent-{name}"))),
        Registration {
            name: name.into(),
            server: server.url.clone(),
            email: EMAIL.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.join(format!("{name}.key")),
            },
        },
    )
    .await
    .expect("register")
    .0
}

/// The account, with `klav-proxy` set as its proxy and holding nothing yet.
async fn sign_up(server: &ServerProcess, dir: &std::path::Path) {
    let (mut ana, _) = klav_client::signup(
        &Home::at(dir.join("klav")),
        SignupRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "iphone".into(),
            device_kind: klav_proto::auth::DeviceKind::Ios,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    register(server, dir, "klav-proxy").await;
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
}

/// An API key called `title`, saved for `base_url`. Its ID.
fn api_key(core: &KlavCore, title: &str, base_url: &str) -> String {
    let field = |name: &str, value: &str| FieldEdit {
        name: name.into(),
        value: value.into(),
        kind: None,
    };
    core.create_item(NewItemInput {
        kind: Kind::ApiKey,
        title: title.into(),
        vault_id: None,
        project_id: None,
        fields: vec![
            field("api_key", &format!("tok_{title}_0123456789")),
            field("base_url", base_url),
        ],
        urls: vec![],
        tags: vec![],
        notes: None,
        expires_at_ms: None,
    })
    .expect("item")
    .id
}

fn preset(name: &str) -> ProxyGrantSpecInput {
    proxy_presets()
        .into_iter()
        .find(|p| p.name == name)
        .expect("preset")
        .spec
}

/// Shares `item` as the sheet does: preview, then sign what it showed.
fn share(core: &KlavCore, item: &str, spec: &ProxyGrantSpecInput) {
    let shown = core
        .proxy_grant_preview(item.into(), spec.clone())
        .expect("preview");
    let done = core
        .proxy_grant(
            item.into(),
            spec.clone(),
            shown.base_version,
            shown.first.then_some(shown.pairing_words),
            true,
        )
        .expect("grant");
    assert!(done.granted && done.complete, "{done:?}");
}

fn answer(card: &SecretRequestItem) -> SecretRequestFulfillInput {
    SecretRequestFulfillInput {
        digest: card.proposal_digest.clone(),
        secret: String::new(),
        vault: None,
        project: None,
        title: None,
        field: None,
        urls: None,
        notes: None,
        allow_duplicate: false,
        grant_proxy: true,
        proxy_base_version: card.proxy_base_version,
        every_device_updated: false,
        shown_words: None,
        env_link: None,
        proxy_profile: None,
        attach_sandbox: false,
        future_sandboxes: false,
        existing_item_id: None,
        existing_profile: None,
        accept_other_site: false,
        grant_to_issuers: Vec::new(),
    }
}

/// What `klav mcp`'s `request_proxy_access` sends for `ask`.
fn ask(rt: &tokio::runtime::Runtime, session: &mut Session, ask: &ProxyAccessAsk) -> String {
    let proposal = ask.proposal().expect("proposal");
    let spec = SecretRequestSpec {
        mode: klav_core::secret_request::SecretRequestMode::Create,
        reason: "The preview sandboxes need it".into(),
        kind: Some(klav_core::model::item::ItemKind::ApiKey),
        title: Some("api".into()),
        project: None,
        reference: None,
        field: "api_key".into(),
        placeholder: None,
        setup_url: None,
        base_url: None,
        urls: Vec::new(),
        notes: None,
        proxy_proposal: Some(proposal),
        env_link: None,
        wait: Duration::ZERO,
    };
    match rt
        .block_on(session.request_secret(&spec, None))
        .expect("request")
    {
        SecretRequestOutcome::Pending { request_id, .. } => request_id.to_string(),
        other => panic!("not pending: {other:?}"),
    }
}

fn card(core: &KlavCore, id: &str) -> SecretRequestItem {
    core.secret_requests()
        .expect("requests")
        .into_iter()
        .find(|c| c.id == id)
        .expect("the card")
}

#[test]
fn the_iphone_runs_sentinel_and_answers_a_local_agent_without_typing() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let rt = runtime();
    rt.block_on(sign_up(&server, dir.path()));
    let core = KlavCore::new(dir.path().join("klav").display().to_string()).expect("core");
    core.unlock_with_password(PASSWORD.into(), None)
        .expect("unlock");

    // Sharing: a stale preview and a pending proxy's wrong words are
    // refused; what was shown is signed.
    let github = api_key(&core, "GitHub", "https://api.github.com");
    let northflank = api_key(&core, "Northflank", "https://api.northflank.com");
    let proxy = core.credential_proxy().expect("proxy");
    assert_eq!(proxy.mode, CredentialProxyMode::Own);
    assert!(proxy.pending && proxy.can_share && proxy.credentials.is_empty());
    let shown = core
        .proxy_grant_preview(github.clone(), preset("github"))
        .expect("preview");
    assert!(shown.first && shown.needs_every_device_updated);
    for (version, words, updated) in [
        (
            shown.base_version + 1,
            Some(shown.pairing_words.clone()),
            true,
        ),
        (shown.base_version, Some("one two three".into()), true),
        (shown.base_version, None, true),
        (shown.base_version, Some(shown.pairing_words.clone()), false),
    ] {
        assert!(
            core.proxy_grant(github.clone(), preset("github"), version, words, updated)
                .is_err()
        );
    }
    share(&core, &github, &preset("github"));
    share(&core, &northflank, &preset("northflank"));

    // An issuer: added with its words, then only its profiles change.
    let t3 = rt.block_on(register(&server, dir.path(), "t3-code"));
    let t3_id = t3.id().to_string();
    let spec = ProxyIssuerSpecInput {
        profiles: vec!["northflank".into()],
        url: "tls://proxy.example.com:8443".into(),
        max_ttl_secs: Some(3_600),
        max_live: Some(5),
        inject_ask: false,
    };
    let shown = core
        .proxy_issuer_preview(t3_id.clone(), spec.clone())
        .expect("preview");
    assert!(shown.pending && shown.first_on_account);
    let add = |words: Option<String>| {
        core.proxy_issuer_add(
            t3_id.clone(),
            spec.clone(),
            shown.proxy_base_version,
            shown.issuer_base_version,
            shown.issuer_id.clone(),
            shown.proxy_id.clone(),
            true,
            words,
        )
    };
    assert!(matches!(add(None), Err(KlavError::Security { .. })));
    assert!(
        add(Some(shown.pairing_words.clone()))
            .expect("add")
            .complete
    );

    let both = vec!["northflank".to_owned(), "github".to_owned()];
    let shown = core
        .proxy_issuer_profiles_preview(t3_id.clone(), both.clone())
        .expect("preview");
    assert_eq!(shown.profiles, both);
    assert!(!shown.issuer_changes && shown.proxy_changes);
    assert!(
        core.set_proxy_issuer_profiles(t3_id.clone(), both.clone(), shown.proxy_base_version + 1)
            .is_err(),
        "a stale sheet"
    );
    assert!(
        core.set_proxy_issuer_profiles(t3_id.clone(), both.clone(), shown.proxy_base_version)
            .expect("profiles")
            .complete
    );
    assert!(
        core.set_proxy_issuer_secret_requests(t3_id.clone(), true, true)
            .expect("requests")
            .complete
    );
    let row = core.credential_proxy().expect("proxy").issuers.remove(0);
    assert_eq!(row.profiles, both);
    assert_eq!((row.max_live, row.max_ttl_secs), (5, 3_600));
    assert_eq!(row.url, "tls://proxy.example.com:8443");
    assert!(row.active && row.secret_requests);

    // A remote MCP server comes and goes.
    let docs = api_key(&core, "Docs", "https://mcp.example.com");
    let mcp = ProxyGrantSpecInput {
        profile: "docs".into(),
        upstream: "https://mcp.example.com".into(),
        path_prefixes: vec!["/mcp".into()],
        methods: vec!["POST".into(), "GET".into(), "DELETE".into()],
        ask_methods: vec![],
        mcp: Some(McpSpecInput {
            endpoint: "/mcp".into(),
            headers: vec![],
            tools_allow: vec!["get_*".into()],
            tools_ask: vec!["create_*".into()],
            tools_deny: vec![],
        }),
        ..preset("github")
    };
    share(&core, &docs, &mcp);
    let servers = core.mcp_servers().expect("servers");
    assert_eq!(servers.gateway_on, Some(true));
    assert_eq!(servers.servers.len(), 1);
    assert_eq!(servers.servers[0].tools_allow, ["get_*"]);
    assert!(core.turn_mcp_gateway_on(false).expect("already on"));
    assert!(core.proxy_revoke(docs).expect("revoke").complete);
    assert!(core.mcp_servers().expect("servers").servers.is_empty());

    // The issuer asks, as a local agent: for a host the proxy has, and for
    // one only the vault has. It is never told which.
    assert!(
        core.set_proxy_issuer_profiles(
            t3_id.clone(),
            vec!["northflank".into()],
            core.proxy_issuer_profiles_preview(t3_id.clone(), vec!["northflank".into()])
                .expect("preview")
                .proxy_base_version,
        )
        .expect("profiles")
        .complete
    );
    let sentry = api_key(&core, "Sentry", "https://sentry.example.com");
    let mut session = rt.block_on(Session::open(t3)).expect("session");
    let preset_ask = ProxyAccessAsk {
        preset: Some("github".into()),
        ..ProxyAccessAsk::default()
    };
    let id = ask(&rt, &mut session, &preset_ask);
    let shown = card(&core, &id);
    assert!(!shown.from_sandbox);
    assert_eq!(shown.existing_profiles.len(), 1);
    let offered = &shown.existing_profiles[0];
    assert_eq!(
        (offered.name.as_str(), offered.title.as_str()),
        ("github", "GitHub")
    );
    assert_eq!(offered.allowed_methods, ["GET", "PATCH", "POST"]);
    assert_eq!(offered.ask_methods, ["DELETE"]);
    assert!(shown.existing_items.is_empty(), "the proxy has it");
    assert_eq!(shown.proxy_issuers.len(), 1);
    assert!(shown.proxy_issuers[0].asking && shown.proxy_issuers[0].room);

    let mut input = answer(&shown);
    input.existing_profile = Some("github".into());
    assert!(
        core.proxy_access_preview(id.clone(), input.clone())
            .is_err(),
        "nobody to give it to"
    );
    input.grant_to_issuers = vec![t3_id.clone()];
    let preview = core
        .proxy_access_preview(id.clone(), input.clone())
        .expect("preview");
    assert!(preview.existing);
    assert_eq!(preview.site, SiteCheckInfo::Matches);
    assert_eq!(preview.issuers, ["t3-code"]);
    assert_eq!(preview.title, "GitHub");
    let done = core.fulfill_secret_request(id, input).expect("answer");
    assert_eq!(done.proxy_profile.as_deref(), Some("github"));
    assert_eq!(done.issuers, std::slice::from_ref(&t3_id));
    assert!(!done.in_grant);

    let id = ask(
        &rt,
        &mut session,
        &ProxyAccessAsk {
            upstream: Some("https://sentry.example.com".into()),
            ..ProxyAccessAsk::default()
        },
    );
    let shown = card(&core, &id);
    assert!(shown.existing_profiles.is_empty());
    assert_eq!(shown.existing_items.len(), 1);
    assert_eq!(shown.existing_items[0].item_id, sentry);
    let mut input = answer(&shown);
    input.grant_to_issuers = vec![t3_id.clone()];
    // One saved for another site is shown as such, and not signed without
    // the person's word.
    let bank = api_key(&core, "Bank", "https://bank.example");
    input.existing_item_id = Some(bank);
    let preview = core
        .proxy_access_preview(id.clone(), input.clone())
        .expect("preview");
    assert_eq!(preview.site, SiteCheckInfo::Other);
    assert!(
        core.fulfill_secret_request(id.clone(), input.clone())
            .is_err()
    );
    input.existing_item_id = Some(sentry.clone());
    let done = core
        .fulfill_secret_request(id.clone(), input)
        .expect("answer");
    assert_eq!(done.item.id, sentry);
    let outcome = rt
        .block_on(session.wait_secret_request(id.parse().expect("id"), Duration::ZERO))
        .expect("outcome");
    let told = serde_json::to_string(&outcome).expect("json");
    assert!(told.contains("\"proxy_profile\":\"sentry\""), "{told}");
    for word in [sentry.as_str(), "Sentry", "Personal", "tok_"] {
        assert!(!told.contains(word), "{word} in {told}");
    }
    let row = core.credential_proxy().expect("proxy").issuers.remove(0);
    assert_eq!(row.profiles, ["northflank", "github", "sentry"]);

    // And it all comes back: an item, then the issuer.
    assert!(core.proxy_revoke(sentry).expect("revoke").complete);
    assert!(core.proxy_issuer_remove(t3_id).expect("remove").complete);
    let proxy = core.credential_proxy().expect("proxy");
    assert!(proxy.issuers.is_empty());
    assert_eq!(proxy.credentials.len(), 2);
}
