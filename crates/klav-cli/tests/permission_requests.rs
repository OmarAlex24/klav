//! Permission requests through the real binaries (ADR 0067): the agent asks
//! with its MCP tools, the person looks and decides with `klav
//! permission-request`, first by itself and then through a running `klavd`,
//! which never signs without presence.

mod common;

use common::mcp::Mcp;
use common::{Device, Klavd, PASSWORD, ServerProcess};
use serde_json::{Value, json};

fn connect(server: &ServerProcess, person: &Device, agent: &Device, projects: &[&str]) {
    let words = agent
        .run(
            &[
                "agent",
                "register",
                "--name",
                "claude-code",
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
        .to_owned();
    let mut args = vec!["agent", "approve", "claude-code", "--words", &words];
    for project in projects {
        args.extend(["--project", project]);
    }
    person.unlocked(&args, "").ok();
}

/// Asks through MCP without waiting, and returns the pending request's ID.
fn ask(mcp: &mut Mcp, args: Value) -> String {
    let (text, err) = mcp.tool("request_permissions", args);
    assert!(!err, "{text}");
    let answer: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(answer["status"], "pending", "{text}");
    let id = answer["request_id"].as_str().expect("id").to_owned();
    assert!(
        answer["wait_command"]
            .as_str()
            .is_some_and(|c| c.contains(&format!("agent permission-request wait {id}"))),
        "{text}"
    );
    id
}

fn access(mcp: &mut Mcp, id: &str) -> Value {
    let (text, err) = mcp.tool("get_permission_request", json!({ "request_id": id }));
    assert!(!err, "{text}");
    let answer: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(answer["status"], "approved", "{text}");
    answer["access"].clone()
}

#[test]
fn an_agent_asks_with_its_tools_and_the_person_decides() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    for project in ["Release", "Clients"] {
        person.unlocked(&["project", "create", project], "").ok();
    }
    person
        .unlocked(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "Deploy",
                "--project",
                "Clients",
                "--secret-stdin",
                "api_key",
            ],
            "MARKER-deploy-key\n",
        )
        .ok();
    let agent = Device::new(root.path(), "agent");
    connect(
        &server,
        &person,
        &agent,
        &["Personal/General", "Personal/Release"],
    );
    let folder = root.path().join("folder");
    std::fs::create_dir_all(&folder).expect("folder");
    let mut mcp = Mcp::start(&agent, &folder, None);
    mcp.initialize();

    // The way in: a project it can't see points at the tool.
    let (text, err) = mcp.tool(
        "run_with_secrets",
        json!({
            "command": ["true"],
            "env": { "KEY": "klav://Personal/Atlas/Deploy" },
            "reason": "deploy",
        }),
    );
    assert!(err && text.contains("request_permissions"), "{text}");
    // Arguments it gets wrong say how to write them.
    let (text, err) = mcp.tool("request_permissions", json!({ "reason": "deploy" }));
    assert!(err && text.contains("ask for something"), "{text}");
    let (text, err) = mcp.tool(
        "request_permissions",
        json!({ "reason": "deploy", "permissions": { "reveal": "yes" } }),
    );
    assert!(err && text.contains("\"ask\""), "{text}");
    // What it has already: nobody is asked.
    let (text, err) = mcp.tool(
        "request_permissions",
        json!({ "reason": "deploy", "projects": ["Personal/General"], "permissions": { "inject": "allow" } }),
    );
    assert!(!err && text.contains("already_granted"), "{text}");

    let id = ask(
        &mut mcp,
        json!({
            "reason": "Deploy Atlas and check its key",
            "projects": ["Personal/Atlas"],
            "permissions": { "reveal": "ask", "totp": "allow" },
            "wait_seconds": 0,
        }),
    );
    let list = person.unlocked(&["permission-request", "list"], "").ok();
    for shown in [
        "claude-code",
        "Personal/Atlas",
        "reveal (ask)",
        "Deploy Atlas",
    ] {
        assert!(list.stdout.contains(shown), "{}", list.stdout);
    }
    let show = person
        .unlocked(&["permission-request", "show", &id[..8]], "")
        .ok();
    for shown in [
        "has now: Personal/General, Personal/Release",
        "you have none with that name",
        "reveal: deny -> ask  (off unless you pass --also reveal)",
        "totp: ask -> allow",
    ] {
        assert!(show.stdout.contains(shown), "{}", show.stdout);
    }
    // It is not a secret to type in, and the other way round.
    let wrong = person
        .unlocked(&["secret-request", "fulfill", &id, "-y"], "x\n")
        .err();
    assert!(
        wrong.stderr.contains("klav permission-request approve"),
        "{}",
        wrong.stderr
    );
    let unknown = person
        .unlocked(
            &[
                "permission-request",
                "approve",
                &id,
                "-y",
                "--also",
                "delete",
            ],
            "",
        )
        .err();
    assert!(
        unknown.stderr.contains("doesn't ask for `delete`"),
        "{}",
        unknown.stderr
    );

    // Another project for the missing name; `reveal` stays off.
    let done = person
        .unlocked(
            &[
                "permission-request",
                "approve",
                &id,
                "-y",
                "--project",
                "Personal/Atlas=Personal/Clients",
            ],
            "",
        )
        .ok();
    assert!(
        done.stdout.contains("+ Personal/Clients"),
        "{}",
        done.stdout
    );
    let now = access(&mut mcp, &id);
    assert_eq!(
        now["projects"],
        json!(["Personal/Clients", "Personal/General", "Personal/Release"])
    );
    assert_eq!(now["permissions"]["totp"], "allow");
    assert_eq!(now["permissions"]["reveal"], "deny");
    // And it works at once, in the same session.
    let (text, err) = mcp.tool(
        "run_with_secrets",
        json!({
            "command": ["sh", "-c", "printf %s \"$KEY\" | wc -c"],
            "env": { "KEY": "klav://Personal/Clients/Deploy" },
            "reason": "deploy",
        }),
    );
    assert!(!err && text.contains("17"), "{text}");

    // Through `klavd`: the master password is the presence, and without it
    // nothing is signed.
    let _klavd = Klavd::start(&person, root.path());
    person.unlocked(&["unlock"], "").ok();
    let id = ask(
        &mut mcp,
        json!({
            "reason": "Show the key once",
            "permissions": { "reveal": "ask" },
            "wait_seconds": 0,
        }),
    );
    let approve = [
        "permission-request",
        "approve",
        &id,
        "-y",
        "--also",
        "reveal",
    ];
    let refused = person.run(
        &[&["--password-stdin"][..], &approve[..]].concat(),
        "not the password\n",
    );
    assert!(refused.code != 0, "{}", refused.stdout);
    let list = person
        .run(&["permission-request", "list", "--json"], "")
        .ok();
    let pending: Value = serde_json::from_str(&list.stdout).expect("json");
    assert_eq!(pending[0]["id"], json!(id));
    assert_eq!(pending[0]["permissions"]["grant_version"], 2);
    person
        .run(
            &[&["--password-stdin"][..], &approve[..]].concat(),
            &format!("{PASSWORD}\n"),
        )
        .ok();
    let now = access(&mut mcp, &id);
    assert_eq!(now["permissions"]["reveal"], "ask");
    assert_eq!(now["grant_version"], 3);

    // Denied: the agent hears it, and is told to stop.
    let id = ask(
        &mut mcp,
        json!({ "reason": "Clean up", "permissions": { "delete": "allow" }, "wait_seconds": 0 }),
    );
    person.run(&["permission-request", "deny", &id], "").ok();
    let (text, err) = mcp.tool("get_permission_request", json!({ "request_id": id }));
    assert!(err && text.contains("denied"), "{text}");
    let wait = agent.run(
        &[
            "agent",
            "permission-request",
            "wait",
            &id,
            "--timeout",
            "1s",
        ],
        "",
    );
    assert_eq!(wait.code, 5, "{}", wait.stderr);
    // The log verifies with nothing new in it to teach an older device.
    person.run(&["log", "verify"], "").ok();

    for line in &mcp.seen {
        assert!(!line.contains("MARKER-deploy-key"), "leaked in {line}");
    }
}
