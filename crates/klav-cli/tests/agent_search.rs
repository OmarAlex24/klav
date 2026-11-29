//! `klav agent search`: what `search_items` finds, for an agent without
//! MCP. Only items inside its grant, exact references and field names,
//! never a value.

mod common;

use common::{Device, ServerProcess};
use serde_json::Value;

const PASSWORD: &str = "MARKER-search-pass-42";
const API_KEY: &str = "MARKER-search-key-7";
const HIDDEN: &str = "MARKER-hidden-key-9";

fn add(person: &Device, args: &[&str], secret: &str) {
    person.unlocked(args, &format!("{secret}\n")).ok();
}

fn setup(server: &ServerProcess, root: &std::path::Path) -> (Device, Device) {
    let person = Device::new(root, "person");
    person.signup(server, "ana@example.com");
    person
        .unlocked(&["project", "create", "--vault", "Personal", "Hidden"], "")
        .ok();
    add(
        &person,
        &[
            "item",
            "add",
            "login",
            "--title",
            "GitHub",
            "--username",
            "ana",
            "--url",
            "https://github.com",
            "--secret-stdin",
            "password",
        ],
        PASSWORD,
    );
    for title in ["Stripe", "OpenAI", "Resend"] {
        add(
            &person,
            &[
                "item",
                "add",
                "api-key",
                "--title",
                title,
                "--secret-stdin",
                "api_key",
            ],
            API_KEY,
        );
    }
    // In a project the agent is never granted.
    add(
        &person,
        &[
            "item",
            "add",
            "api-key",
            "--title",
            "Stripe live",
            "--project",
            "Hidden",
            "--secret-stdin",
            "api_key",
        ],
        HIDDEN,
    );
    let agent = Device::new(root, "agent");
    let out = agent
        .run(
            &[
                "agent",
                "register",
                "--name",
                "bot",
                "--server",
                &server.url,
                "--email",
                "ana@example.com",
                "--key-store",
                "file",
            ],
            "",
        )
        .ok();
    let words = out.stdout.trim().to_owned();
    person
        .unlocked(
            &[
                "agent",
                "approve",
                "bot",
                "--project",
                "Personal/General",
                "--words",
                &words,
            ],
            "",
        )
        .ok();
    (person, agent)
}

fn assert_no_secret(run: &common::Run) {
    for secret in [PASSWORD, API_KEY, HIDDEN] {
        assert!(
            !run.stdout.contains(secret) && !run.stderr.contains(secret),
            "a secret leaked\nstdout: {}\nstderr: {}",
            run.stdout,
            run.stderr
        );
    }
}

fn search(agent: &Device, dir: &std::path::Path, args: &[&str]) -> (common::Run, Value) {
    let mut all = vec!["agent", "search", "--json"];
    all.extend_from_slice(args);
    let run = agent.run_in(Some(dir), &all, "");
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_no_secret(&run);
    let value: Value = serde_json::from_str(&run.stdout).expect("json");
    (run, value)
}

fn titles(value: &Value) -> Vec<String> {
    value["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["title"].as_str().expect("title").to_owned())
        .collect()
}

#[test]
fn agent_search_lists_only_granted_metadata() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let (person, agent) = setup(&server, root.path());
    // A directory without `klav.toml` or a Git remote.
    let dir = root.path().join("work");
    std::fs::create_dir_all(&dir).expect("work");

    // Everything it may list: the four granted items, never the hidden one.
    let (_, all) = search(&agent, &dir, &[]);
    let mut got = titles(&all);
    got.sort();
    assert_eq!(got, ["GitHub", "OpenAI", "Resend", "Stripe"], "{all}");
    assert!(all.get("truncated").is_none(), "{all}");
    let github = all["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|i| i["title"] == "GitHub")
        .expect("github");
    assert_eq!(github["reference"], "klav://Personal/General/GitHub");
    assert_eq!(github["kind"], "login");
    assert_eq!(github["vault"], "Personal");
    assert_eq!(github["project"], "General");
    let fields = github["fields"].as_array().expect("fields");
    assert!(fields.iter().any(|f| f == "password"), "{github}");

    // The query: title, user name, URL; and filters.
    let (_, found) = search(&agent, &dir, &["stripe"]);
    assert_eq!(titles(&found), ["Stripe"], "{found}");
    let (_, found) = search(&agent, &dir, &["github.com"]);
    assert_eq!(titles(&found), ["GitHub"], "{found}");
    let (_, found) = search(&agent, &dir, &["--kind", "login"]);
    assert_eq!(titles(&found), ["GitHub"], "{found}");
    let (_, found) = search(&agent, &dir, &["--type", "api-key"]);
    assert_eq!(titles(&found).len(), 3, "{found}");
    let (_, found) = search(&agent, &dir, &["--project", "hidden"]);
    assert!(titles(&found).is_empty(), "{found}");
    let (_, found) = search(
        &agent,
        &dir,
        &["--vault", "personal", "--project", "general"],
    );
    assert_eq!(titles(&found).len(), 4, "{found}");

    // Bounded, and says so.
    let (_, cut) = search(&agent, &dir, &["--limit", "2"]);
    assert_eq!(titles(&cut).len(), 2, "{cut}");
    assert_eq!(cut["truncated"], true, "{cut}");
    let text = agent.run_in(Some(&dir), &["agent", "search", "--limit", "1"], "");
    assert_eq!(text.code, 0, "{}", text.stderr);
    assert_no_secret(&text);
    assert!(
        text.stdout.contains("klav://Personal/General/"),
        "{}",
        text.stdout
    );
    assert!(text.stderr.contains("Truncated"), "{}", text.stderr);

    // Text: the exact reference, the type and the field names.
    let text = agent.run_in(Some(&dir), &["agent", "search", "GitHub"], "");
    assert_eq!(text.code, 0, "{}", text.stderr);
    assert_no_secret(&text);
    assert!(
        text.stdout.contains("klav://Personal/General/GitHub\n"),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("(login)"), "{}", text.stdout);
    assert!(text.stdout.contains("password"), "{}", text.stdout);
    let none = agent.run_in(Some(&dir), &["agent", "search", "nothing-like-this"], "");
    assert_eq!(none.code, 0, "{}", none.stderr);
    assert!(none.stdout.is_empty(), "{}", none.stdout);
    assert!(none.stderr.contains("No items match"), "{}", none.stderr);

    // `klav.toml`'s project scopes it.
    let repo = root.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::write(repo.join("klav.toml"), "project = \"Personal/Hidden\"\n").expect("klav.toml");
    let (_, scoped) = search(&agent, &repo, &[]);
    assert!(titles(&scoped).is_empty(), "{scoped}");

    // Paused: refused like every agent action.
    person.unlocked(&["agent", "pause", "--all"], "").ok();
    let refused = agent.run_in(Some(&dir), &["agent", "search"], "");
    assert_eq!(refused.code, 7, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("agents_paused"),
        "{}",
        refused.stderr
    );
}
