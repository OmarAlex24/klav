//! The mistakes agents made most with Klav in real sessions, replayed: a
//! call Klav can complete by itself completes, and one it can't says what
//! to do next instead of only what went wrong.

mod common;

use common::mcp::Mcp;
use common::{Device, ServerProcess};
use serde_json::json;

const API_KEY: &str = "MARKER-stumble-key";
const DB_URL: &str = "postgres://app:MARKER-stumble-db@db.example.com:5432/app";

/// Signs the agent `name` up on `agent` and approves it for `projects`.
fn connect(server: &ServerProcess, person: &Device, agent: &Device, name: &str, projects: &[&str]) {
    let words = agent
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
        .to_owned();
    let mut args = vec!["agent", "approve", name, "--words", &words];
    for project in projects {
        args.extend(["--project", project]);
    }
    person.unlocked(&args, "").ok();
}

#[test]
fn the_mistakes_agents_make_most_are_completed_or_explained() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    for project in ["Work", "Private"] {
        person.unlocked(&["project", "create", project], "").ok();
    }
    for (kind, title, field, value) in [
        ("api-key", "Gateway", "api_key", API_KEY),
        ("database", "App database", "url", DB_URL),
        ("note", "Runbook", "body", "MARKER-stumble-note"),
    ] {
        person
            .unlocked(
                &[
                    "item",
                    "add",
                    kind,
                    "--title",
                    title,
                    "--project",
                    "General",
                    "--secret-stdin",
                    field,
                ],
                &format!("{value}\n"),
            )
            .ok();
    }
    let agent = Device::new(root.path(), "agent");
    connect(
        &server,
        &person,
        &agent,
        "claude-code",
        &["Personal/General", "Personal/Work"],
    );
    let folder = root.path().join("folder");
    std::fs::create_dir_all(&folder).expect("folder");
    let mut mcp = Mcp::start(&agent, &folder, None);
    mcp.initialize();

    // An item where a field is expected means its main secret.
    for (reference, value) in [
        ("klav://Personal/General/Gateway", API_KEY),
        ("klav://Personal/General/App database", DB_URL),
    ] {
        let (text, err) = mcp.tool(
            "run_with_secrets",
            json!({
                "command": ["sh", "-c", "printf %s \"$SECRET\" | wc -c"],
                "env": { "SECRET": reference },
                "reason": "count its length",
            }),
        );
        assert!(!err, "{text}");
        assert!(text.contains(&value.len().to_string()), "{text}");
    }
    // A type with no single main secret says so, and never guesses.
    let (text, err) = mcp.tool(
        "run_with_secrets",
        json!({ "command": ["true"], "env": { "S": "klav://Personal/General/Runbook" }, "reason": "read it" }),
    );
    assert!(err && text.contains("no single main secret"), "{text}");
    // A field the item doesn't have: the ones it does.
    let (text, err) = mcp.tool(
        "run_with_secrets",
        json!({ "command": ["true"], "env": { "S": "klav://Personal/General/Gateway/credential" }, "reason": "use it" }),
    );
    assert!(
        err && text.contains("credential") && text.contains("api_key"),
        "{text}"
    );

    // A task over a field is a task over its item.
    let (text, err) = mcp.tool(
        "request_task",
        json!({
            "task": "Measure the gateway",
            "reason": "compare two models",
            "duration": "30m",
            "access": [{ "ref": "klav://Personal/General/Gateway/api_key", "permissions": ["inject"] }],
            "wait_seconds": 0,
        }),
    );
    assert!(!err && text.contains("pending"), "{text}");

    // A project that isn't shared and one that doesn't exist get the same
    // answer: what is shared, where to look and how to ask.
    for project in ["Private", "Atlas"] {
        let reference = format!("klav://Personal/{project}/Anthropic/api_key");
        let (text, err) = mcp.tool(
            "request_access",
            json!({ "ref": reference, "permission": "inject", "reason": "run the rehearsal" }),
        );
        assert!(err, "{text}");
        for part in [
            format!("Personal/{project}"),
            "Personal/General, Personal/Work".to_owned(),
            "search_items".to_owned(),
            "request_permissions".to_owned(),
        ] {
            assert!(text.contains(&part), "{part:?} in {text}");
        }
    }
    let (text, err) = mcp.tool(
        "get_item",
        json!({ "ref": "klav://Personal/General/Gatewy", "reason": "find it" }),
    );
    assert!(
        err && text.contains("search_items") && text.contains("request_secret"),
        "{text}"
    );

    // With several projects, creating says which there are.
    let (text, err) = mcp.tool(
        "create_item",
        json!({ "type": "api_key", "title": "New", "generate": true, "reason": "a new key" }),
    );
    assert!(
        err && text.contains("Personal/General, Personal/Work"),
        "{text}"
    );

    // Ending a task needs only the task.
    let (text, _) = mcp.tool("list_tasks", json!({}));
    let tasks: serde_json::Value = serde_json::from_str(&text).expect("tasks");
    let id = tasks["tasks"][0]["task_id"].as_str().expect("task");
    let (text, err) = mcp.tool("end_task", json!({ "task_id": id }));
    assert!(!err, "{text}");

    // The working directory went away (an external disk): say that, not
    // that `sh` doesn't exist.
    std::fs::remove_dir_all(&folder).expect("remove folder");
    let (text, err) = mcp.tool(
        "run_with_secrets",
        json!({ "command": ["sh", "-c", "true"], "reason": "list" }),
    );
    assert!(
        err && text.contains("working directory") && text.contains("no longer exists"),
        "{text}"
    );
    for line in &mcp.seen {
        assert!(!line.contains("MARKER-stumble"), "leaked in {line}");
    }
    mcp.finish();
}

/// Several agents share a computer: a command run by one of the known agent
/// programs acts as that program's agent. Two marks at once, or a program
/// that isn't registered, still ask which.
#[test]
fn a_command_acts_as_the_agent_of_the_program_that_runs_it() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    let device = Device::new(root.path(), "agent");
    for name in ["claude-code", "codex"] {
        connect(&server, &person, &device, name, &["Personal/General"]);
    }
    let status = |marks: &[(&str, &str)]| {
        let mut command = device.command();
        for mark in [
            "CLAUDECODE",
            "CODEX_THREAD_ID",
            "CODEX_CI",
            "CURSOR_AGENT",
            "KLAV_AGENT",
        ] {
            command.env_remove(mark);
        }
        command.envs(marks.iter().copied());
        let out = command
            .args(["agent", "status", "--json"])
            .output()
            .expect("klav agent status");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    for (mark, name) in [("CLAUDECODE", "claude-code"), ("CODEX_THREAD_ID", "codex")] {
        let (ok, out, err) = status(&[(mark, "1")]);
        assert!(
            ok && out.contains(&format!("\"{name}\"")),
            "{mark}: {out}{err}"
        );
    }
    for marks in [
        &[][..],
        &[("CLAUDECODE", "1"), ("CODEX_CI", "1")][..],
        &[("CURSOR_AGENT", "1")][..],
    ] {
        let (ok, out, err) = status(marks);
        assert!(!ok, "{marks:?}: {out}");
        assert!(
            format!("{out}{err}").contains("several agents on this device"),
            "{marks:?}: {out}{err}"
        );
    }
    // What the person names always wins.
    let (ok, out, err) = status(&[("CLAUDECODE", "1"), ("KLAV_AGENT", "codex")]);
    assert!(ok && out.contains("\"codex\""), "{out}{err}");
}

/// `list` works wherever `ls` does: agents try it first.
#[test]
fn list_is_an_alias_of_ls() {
    let root = tempfile::tempdir().expect("tempdir");
    let device = Device::new(root.path(), "any");
    for group in ["vault", "project", "item", "env", "sandbox", "generated"] {
        let run = device.run(&[group, "list", "--help"], "");
        run.ok();
    }
}
