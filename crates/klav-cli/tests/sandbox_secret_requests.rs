//! Secret requests from a sandbox, the person's side (ADR 0053 layer 4),
//! against a real server, the person's `klavd` (Touch ID is off in tests, so
//! the master password) and a real `klav-proxy` started in this process:
//!
//! 1. `klav proxy issuer add --secret-requests` needs the person's word that
//!    every device is updated, turns the account's switch on and signs the
//!    proxy's grant `v: 6`;
//! 2. the issuer starts a sandbox, and the test plays the proxy raising a
//!    request for it (the proxy's own route is ADR 0053 layer 7): the sealed
//!    proposal names the sandbox and proposes a profile name the proxy
//!    already has;
//! 3. `klav secret-request show` badges it "From a sandbox" with the label
//!    from the verified log, refuses the taken name and offers `railway-2`;
//! 4. `fulfill --grant-proxy --attach-sandbox` signs the attach, `klav log
//!    verify` passes, and `klav proxy sandboxes` shows the profile "added by
//!    you for this sandbox";
//!    That approval reaches this sandbox only: the issuer gains nothing.
//!    With `--future-sandboxes` (ADR 0068 §4) a second one also adds the
//!    profile to the issuer, and its next sandbox starts with it. With
//!    `--existing-item` and `--existing-profile` (§8) two more are answered
//!    with nothing typed;
//! 5. the card's quick actions: the issuer's opt-in off, then the sandbox
//!    stopped.

mod common;

use std::time::Duration;

use common::{Device, ServerProcess};
use klav_client::Home;
use klav_core::crypto::agent::{body_digest, seal_secret_request};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::{SandboxId, SecretRequestId};
use klav_core::model::item::ItemKind;
use klav_core::secret_request::{
    ProxyProposal, SECRET_REQUEST_FORMAT_VERSION, SecretRequestMode, SecretRequestProposal,
};
use klav_proto::Blob;
use klav_proto::secret_request::{CreateSecretRequest, PendingSecretRequest};
use serde_json::Value;

const RAILWAY: &str = "MARKER-railway-token-0123456789";
const MAPLE: &str = "MARKER-maple-api-key-0123456789";

/// Stops the daemon even if the test fails.
struct StopDaemon(Device);

impl Drop for StopDaemon {
    fn drop(&mut self) {
        let _ = self.0.run(&["lock", "--stop"], "");
    }
}

/// Registers an agent from its own machine and returns its 6 words.
fn register(root: &std::path::Path, server: &ServerProcess, name: &str) -> String {
    Device::new(root, name)
        .run(
            &[
                "agent",
                "register",
                "--name",
                name,
                "--server",
                &server.url,
                "--email",
                "ana@example.com",
                "--key-store",
                "file",
            ],
            "",
        )
        .ok()
        .stdout
        .trim()
        .to_owned()
}

fn json(out: &common::Run) -> Value {
    serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}\n{}", out.stdout, out.stderr))
}

/// The proxy's grant as the person's device opens it.
fn proxy_grant(person: &Device) -> Value {
    let out = person.unlocked(&["agent", "list", "--json"], "").ok();
    let agents = json(&out);
    agents
        .as_array()
        .expect("agents")
        .iter()
        .find(|a| a["name"] == "klav-proxy")
        .expect("proxy")["grant"]
        .clone()
}

/// What the proxy does at ADR 0053 layer 7: seals a sandbox's proposal to
/// the account with the identity it pinned, naming the sandbox inside it,
/// and asks as itself for that sandbox.
fn raise_for_sandbox(
    runtime: &tokio::runtime::Runtime,
    proxy_home: &Home,
    sandbox: SandboxId,
) -> SecretRequestId {
    let proxy = klav_sdk::Agent::load(proxy_home, "klav-proxy").expect("proxy agent");
    let config = proxy.config();
    let account = PublicIdentity::decode(
        config
            .account_public_identity
            .as_ref()
            .expect("pinned")
            .as_bytes(),
    )
    .expect("identity");
    let account_id = config.account_id.expect("account");
    let proposal = SecretRequestProposal {
        v: SECRET_REQUEST_FORMAT_VERSION,
        mode: SecretRequestMode::Create,
        kind: Some(ItemKind::ApiKey),
        title: Some("Maple API".into()),
        vault_id: None,
        project_id: None,
        target_item_id: None,
        field: "api_key".into(),
        placeholder: Some("mpl_…".into()),
        setup_url: Some("https://app.maple.dev/settings/api-keys".into()),
        base_url: Some("https://api.maple.dev".into()),
        urls: Vec::new(),
        notes: None,
        // A name the proxy already has (Q7, T300).
        proxy_proposal: Some(ProxyProposal {
            preset: None,
            profile: "railway".into(),
            upstream: "https://api.maple.dev".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            methods: vec!["GET".into()],
            ask_methods: Vec::new(),
            path_prefixes: vec!["/v1".into()],
            rate_per_minute: Some(60),
        }),
        env_link: None,
        sandbox_id: Some(sandbox),
    };
    proposal.validate_for_sandbox(sandbox).expect("valid");
    let id = SecretRequestId::generate();
    let canonical = serde_json::to_vec(&proposal).expect("json");
    let blob = seal_secret_request(&account, account_id, proxy.id(), id, &canonical).expect("seal");
    let req = CreateSecretRequest {
        id,
        mode: SecretRequestMode::Create,
        target_item_id: None,
        reason: "the sandbox needs Maple's API".into(),
        proposal_digest: Blob::new(body_digest(&canonical).to_vec()),
        proposal_blob: Blob::new(blob),
        sandbox: Some(sandbox),
    };
    let (pending, _): (PendingSecretRequest, _) = runtime
        .block_on(proxy.call_proved("/v1/agent/secret-requests", &req))
        .expect("the server takes the proxy's request for its live sandbox");
    assert_eq!(pending.request_id, id);
    id
}

#[test]
fn a_sandboxs_secret_request_from_the_persons_cli() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    let _stop = StopDaemon(Device::new(root.path(), "person"));
    person.unlocked(&["unlock", "--idle-lock", "10m"], "").ok();
    person
        .run(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "Railway",
                "--secret-stdin",
                "api_key",
            ],
            &format!("{RAILWAY}\n"),
        )
        .ok();
    let proxy_words = register(root.path(), &server, "klav-proxy");
    person
        .unlocked(&["proxy", "use", "own", "klav-proxy"], "")
        .ok();
    person
        .unlocked(
            &[
                "proxy",
                "grant",
                "Railway",
                "--profile",
                "railway",
                "--upstream",
                "https://backboard.railway.app",
                "--header",
                "authorization",
                "--prefix",
                "Bearer ",
                "--method",
                "POST",
                "--path-prefix",
                "/graphql",
                "--every-device-is-updated",
                "--words",
                &proxy_words,
            ],
            "",
        )
        .ok();
    let issuer_words = register(root.path(), &server, "t3-code");
    let add = |extra: &[&str]| {
        let mut args = vec![
            "proxy",
            "issuer",
            "add",
            "t3-code",
            "--profile",
            "railway",
            "--url",
            "tls://proxy.example.com:8443",
            "--words",
            &issuer_words,
        ];
        args.extend_from_slice(extra);
        person.unlocked(&args, "")
    };
    // Without `--secret-requests` the issuer's sandboxes can't ask.
    add(&["--every-device-is-updated"]).ok();
    let out = person
        .unlocked(
            &["proxy", "sandbox-secret-requests", "status", "--json"],
            "",
        )
        .ok();
    assert_eq!(json(&out)["sandbox_secret_requests"], false);

    // 1. The opt-in, first without the person's word: refused, nothing
    // signed, and the warning says what breaks.
    let out = add(&["--secret-requests"]).err();
    assert!(
        out.stderr.contains("ask you for secrets")
            && out.stderr.contains("--every-device-is-updated"),
        "{}",
        out.stderr
    );
    let out = person
        .unlocked(
            &["proxy", "sandbox-secret-requests", "status", "--json"],
            "",
        )
        .ok();
    assert_eq!(json(&out)["sandbox_secret_requests"], false);
    let out = add(&["--secret-requests", "--every-device-is-updated"]).ok();
    assert!(
        out.stdout.contains("may ask you for secrets")
            || out.stderr.contains("may ask you for secrets"),
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    let out = person
        .unlocked(&["proxy", "sandbox-secret-requests", "status"], "")
        .ok();
    assert!(
        out.stdout.contains("Secret requests from sandboxes: on"),
        "{}",
        out.stdout
    );
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let grant = proxy_grant(&person);
    assert_eq!(grant["v"], 6, "{grant}");
    assert_eq!(grant["issuers"][0]["secret_requests"], true, "{grant}");

    // 2. The proxy serves; the issuer starts a sandbox.
    let proxy_home = Home::at(root.path().join("klav-proxy"));
    let socket = klav_client::local_proxy::socket_path(
        &Home::at(&person.home),
        klav_client::local_proxy::DEFAULT_NAME,
    );
    std::fs::create_dir_all(socket.parent().expect("agents dir")).expect("agents dir");
    let bound = runtime
        .block_on(klav_proxy::app::bind(klav_proxy::app::ServeOptions {
            home: proxy_home.clone(),
            name: "klav-proxy".into(),
            port: 0,
            channel: None,
            channel_kx: Default::default(),
            max_body: klav_proxy::proxy::DEFAULT_MAX_BODY,
            request_timeout: Duration::from_secs(30),
            no_local_calls: false,
            control_socket: klav_proxy::app::ControlSocket::At(socket),
            env: klav_proxy::app::StartEnv::default(),
        }))
        .expect("proxy");
    let port = bound.port().to_string();
    runtime.spawn(bound.run(std::future::pending()));
    let issuer = Device::new(root.path(), "t3-code");
    let work = tempfile::tempdir().expect("work");
    let pkg = work.path().join("pkg");
    let out = issuer
        .run(
            &[
                "sandbox",
                "start",
                "--label",
                "chat-1",
                "--profile",
                "railway",
                "--proxy-port",
                &port,
                "--package-file",
                pkg.to_str().expect("path"),
                "--json",
            ],
            "",
        )
        .ok();
    let sandbox: SandboxId = json(&out)["sandbox_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("sandbox id");
    let request = raise_for_sandbox(&runtime, &proxy_home, sandbox);
    let id = request.to_string();

    // 3. The card: the badge, the label from the verified log, the taken
    // name refused and `railway-2` offered, attach available.
    let out = person.unlocked(&["secret-request", "show", &id], "").ok();
    for want in [
        "[From a sandbox]",
        "«chat-1» (a sandbox started by «t3-code», according to the proxy)",
        "already has a profile named `railway`",
        "`railway-2`",
        "--attach-sandbox",
    ] {
        assert!(
            out.stdout.contains(want) || out.stderr.contains(want),
            "{want}:\n{}\n{}",
            out.stdout,
            out.stderr
        );
    }
    let card = json(
        &person
            .unlocked(&["secret-request", "show", &id, "--json"], "")
            .ok(),
    );
    assert_eq!(card["sandbox_id"], sandbox.to_string());
    assert_eq!(card["sandbox"]["label"], "chat-1");
    assert_eq!(card["sandbox"]["issuer"], "t3-code");
    assert_eq!(card["sandbox"]["live"], true);
    assert_eq!(card["proxy_profile_taken"], true);
    assert_eq!(card["proxy_profile_suggested"], "railway-2");
    assert_eq!(card["proxy_issuers_keeping"][0], "t3-code");
    assert_eq!(card["attach_available"], true);
    assert!(card.get("proposal_error").is_none(), "{card}");

    // The taken name, asked for by hand: refused before anything is saved.
    let out = person
        .unlocked(
            &[
                "secret-request",
                "fulfill",
                &id,
                "--grant-proxy",
                "--proxy-profile",
                "railway",
                "--secret-stdin",
                "--yes",
            ],
            &format!("{MAPLE}\n"),
        )
        .err();
    assert!(
        out.stderr
            .contains("already has a profile named \"railway\""),
        "{}",
        out.stderr
    );
    assert!(!out.stdout.contains(MAPLE) && !out.stderr.contains(MAPLE));
    let out = person.run(&["item", "ls", "--json"], "").ok();
    assert!(!out.stdout.contains("Maple API"), "{}", out.stdout);

    // 4. Fulfill with the grant and the attach.
    let out = person
        .unlocked(
            &[
                "secret-request",
                "fulfill",
                &id,
                "--grant-proxy",
                "--attach-sandbox",
                "--secret-stdin",
                "--yes",
                "--json",
            ],
            &format!("{MAPLE}\n"),
        )
        .ok();
    assert!(!out.stdout.contains(MAPLE) && !out.stderr.contains(MAPLE));
    let done = json(&out);
    assert_eq!(done["proxy_profile"], "railway-2");
    assert_eq!(done["attached_sandbox"], sandbox.to_string());
    assert_eq!(done["in_grant"], false);
    assert_eq!(
        done["card"]["decision"]["attach_sandbox"],
        sandbox.to_string()
    );
    assert!(done["card"]["decision"].get("item_id").is_none());
    let grant = proxy_grant(&person);
    let names: Vec<&str> = grant["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .map(|p| p["name"].as_str().expect("name"))
        .collect();
    assert!(
        names.contains(&"railway") && names.contains(&"railway-2"),
        "{names:?}"
    );

    // The log verifies with the sandbox's request and the attach, and the
    // person's list shows the profile added for that sandbox.
    person.run(&["log", "verify"], "").ok();
    let out = person.run(&["proxy", "sandboxes", "--json"], "").ok();
    let list = json(&out);
    let row = list["sandboxes"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["sandbox_id"] == sandbox.to_string())
        .expect("the sandbox")
        .clone();
    assert_eq!(row["attached"][0]["profile"], "railway-2", "{row}");
    assert_eq!(row["attached"][0]["request_id"], id, "{row}");
    let out = person.run(&["proxy", "sandboxes"], "").ok();
    assert!(
        out.stdout
            .contains("railway-2 (added by you for this sandbox)"),
        "{}",
        out.stdout
    );

    // The default reached this sandbox only: the issuer has what it had.
    assert!(done.get("future_issuer").is_none(), "{done}");
    assert_eq!(
        grant["issuers"][0]["profiles"],
        serde_json::json!(["railway"])
    );
    let before = grant["issuers"][0].clone();

    // 4b. «Also for its future sandboxes» (ADR 0068 §4), on another request.
    // Never without the attach.
    let wider = raise_for_sandbox(&runtime, &proxy_home, sandbox).to_string();
    let fulfill = |extra: &[&str]| {
        let mut args = vec![
            "secret-request",
            "fulfill",
            &wider,
            "--title",
            "Maple API 2",
            "--grant-proxy",
            "--secret-stdin",
            "--yes",
            "--json",
        ];
        args.extend_from_slice(extra);
        let out = person.unlocked(&args, &format!("{MAPLE}\n"));
        assert!(!out.stdout.contains(MAPLE) && !out.stderr.contains(MAPLE));
        out
    };
    let out = fulfill(&["--future-sandboxes"]).err();
    assert!(out.stderr.contains("--attach-sandbox"), "{}", out.stderr);
    let out = person
        .unlocked(&["secret-request", "show", &wider], "")
        .ok();
    assert!(
        out.stdout.contains("--future-sandboxes") && out.stdout.contains("«t3-code»"),
        "{}",
        out.stdout
    );
    let wide = json(&fulfill(&["--attach-sandbox", "--future-sandboxes"]).ok());
    assert_eq!(wide["proxy_profile"], "railway-3");
    assert_eq!(wide["attached_sandbox"], sandbox.to_string());
    let grant = proxy_grant(&person);
    assert_eq!(
        wide["future_issuer"], grant["issuers"][0]["agent_id"],
        "{wide}"
    );
    // Only that profile was added: not the one approved for one sandbox,
    // and no limit or opt-in of the issuer moved.
    let mut expected = before;
    expected["profiles"] = serde_json::json!(["railway", "railway-3"]);
    assert_eq!(grant["issuers"][0], expected);
    person.run(&["log", "verify"], "").ok();

    // The issuer's next sandbox starts with it, once the proxy reads its
    // new grant; the profile approved for one sandbox only is refused.
    let start = |label: &str, profile: &str| {
        let pkg = work.path().join(label);
        issuer.run(
            &[
                "sandbox",
                "start",
                "--label",
                label,
                "--profile",
                profile,
                "--proxy-port",
                &port,
                "--package-file",
                pkg.to_str().expect("path"),
                "--json",
            ],
            "",
        )
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    let next = loop {
        let out = start("chat-2", "railway-3");
        if out.code == 0 || std::time::Instant::now() > deadline {
            break out.ok();
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    assert_eq!(json(&next)["profiles"], serde_json::json!(["railway-3"]));
    start("chat-3", "railway-2").err();

    // 4c. Answering with what the person has (ADR 0068 §8), through `klavd`:
    // nothing is typed. First an item the proxy didn't have.
    let out = person
        .run(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "Maple spare",
                "--secret-stdin",
                "api_key",
            ],
            &format!("{MAPLE}\n"),
        )
        .ok();
    assert!(!out.stdout.contains(MAPLE));
    let items = |label: &str| {
        let out = person.run(&["item", "ls", "--json"], "").ok();
        json(&out)
            .as_array()
            .unwrap_or_else(|| panic!("{label}"))
            .len()
    };
    let count = items("before");
    let reuse = raise_for_sandbox(&runtime, &proxy_home, sandbox).to_string();
    let answer = |id: &str, extra: &[&str]| {
        let mut args = vec!["secret-request", "fulfill", id, "--yes", "--json"];
        args.extend_from_slice(extra);
        person.unlocked(&args, "")
    };
    let out = person
        .unlocked(&["secret-request", "show", &reuse], "")
        .ok();
    assert!(
        out.stdout.contains("you have: profile `railway-2`")
            && !out.stdout.contains("you have: profile `railway` "),
        "by host, not by name: {}",
        out.stdout
    );
    for (extra, why) in [
        (
            &[
                "--grant-proxy",
                "--existing-item",
                "Railway",
                "--attach-sandbox",
            ][..],
            "answer with that profile",
        ),
        (
            &["--existing-item", "Maple spare", "--attach-sandbox"],
            "--grant-proxy",
        ),
        (
            &["--grant-proxy", "--existing-profile", "railway-2"],
            "choose who may use",
        ),
        (
            &[
                "--grant-proxy",
                "--existing-profile",
                "railway",
                "--attach-sandbox",
            ],
            "--accept-other-site",
        ),
        (
            &[
                "--grant-proxy",
                "--existing-item",
                "Maple spare",
                "--existing-profile",
                "railway-2",
            ],
            "cannot be used with",
        ),
        (
            &[
                "--grant-proxy",
                "--existing-item",
                "Maple spare",
                "--issuer",
                "t3-code",
            ],
            "is not a sandbox issuer this request",
        ),
    ] {
        let out = answer(&reuse, extra).err();
        assert!(out.stderr.contains(why), "{extra:?}: {}", out.stderr);
    }
    let out = answer(
        &reuse,
        &[
            "--grant-proxy",
            "--existing-item",
            "Maple spare",
            "--attach-sandbox",
        ],
    )
    .ok();
    assert!(!out.stdout.contains(MAPLE) && !out.stderr.contains(MAPLE));
    assert!(
        out.stderr.contains("has no site saved"),
        "says it can't tell: {}",
        out.stderr
    );
    let done = json(&out);
    assert_eq!(done["proxy_profile"], "railway-4");
    assert_eq!(done["item"]["title"], "Maple spare");
    assert_eq!(done["attached_sandbox"], sandbox.to_string());
    assert!(done["card"]["decision"].get("item_id").is_none());
    assert_eq!(items("after"), count, "nothing was created");

    // Then a profile the proxy has, for this sandbox and its issuer's next
    // ones. Only the issuer's list changes.
    let was = proxy_grant(&person);
    let again = raise_for_sandbox(&runtime, &proxy_home, sandbox).to_string();
    let out = answer(
        &again,
        &[
            "--grant-proxy",
            "--existing-profile",
            "railway-2",
            "--attach-sandbox",
            "--future-sandboxes",
        ],
    )
    .ok();
    let done = json(&out);
    assert_eq!(done["proxy_profile"], "railway-2");
    assert_eq!(done["future_issuer"], was["issuers"][0]["agent_id"]);
    let now = proxy_grant(&person);
    assert_eq!(now["profiles"], was["profiles"]);
    assert_eq!(
        now["issuers"][0]["profiles"],
        serde_json::json!(["railway", "railway-3", "railway-2"])
    );
    person.run(&["log", "verify"], "").ok();

    // 5. The quick actions, from another request of the same sandbox.
    let second = raise_for_sandbox(&runtime, &proxy_home, sandbox).to_string();
    person
        .unlocked(&["secret-request", "stop-issuer", &second], "")
        .ok();
    let grant = proxy_grant(&person);
    assert!(
        grant["issuers"][0].get("secret_requests").is_none(),
        "{grant}"
    );
    let out = person
        .unlocked(&["secret-request", "stop-sandbox", &second, "--json"], "")
        .ok();
    assert_eq!(json(&out)["outcome"], "revoked");
    // The sandbox ended: its pending request expired with it, and the log
    // still verifies.
    let out = person
        .unlocked(&["secret-request", "list", "--all", "--json"], "")
        .ok();
    let all = json(&out);
    let left = all
        .as_array()
        .expect("cards")
        .iter()
        .find(|c| c["id"] == second)
        .expect("second");
    assert_eq!(left["status"], "expired", "{left}");
    person.run(&["log", "verify"], "").ok();
}

/// `klav proxy sandbox-secret-requests enable` on its own: off on a new
/// account, refused without the person's word when the account may hold an
/// older device or proxy, on afterwards, and a no-op the second time.
#[test]
fn the_switch_turns_on_from_the_cli() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    let _stop = StopDaemon(Device::new(root.path(), "person"));
    person.unlocked(&["unlock", "--idle-lock", "10m"], "").ok();
    let status = || {
        let out = person
            .unlocked(
                &["proxy", "sandbox-secret-requests", "status", "--json"],
                "",
            )
            .ok();
        json(&out)["sandbox_secret_requests"].clone()
    };
    assert_eq!(status(), false);

    let enable = |extra: &[&str]| {
        let mut args = vec!["proxy", "sandbox-secret-requests", "enable"];
        args.extend_from_slice(extra);
        person.unlocked(&args, "")
    };
    let first = enable(&[]);
    if first.code != 0 {
        // The account may hold an older device or proxy: nothing changes
        // until the person says every one is updated.
        assert!(
            first.stderr.contains("--every-device-is-updated"),
            "{}",
            first.stderr
        );
        assert_eq!(status(), false);
        enable(&["--every-device-is-updated"]).ok();
    }
    assert_eq!(status(), true);

    let again = enable(&["--json"]).ok();
    assert_eq!(json(&again)["sandbox_secret_requests"], true);
    assert_eq!(status(), true);
}
