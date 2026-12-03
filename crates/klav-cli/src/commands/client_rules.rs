//! `klav client rules`: the marked Klav rules block of a repository's
//! `AGENTS.md` or `CLAUDE.md`. Only the marked block is ever replaced; the
//! rest of the file is kept byte for byte.

use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use serde_json::json;

use crate::cli::ClientRulesArgs;
use crate::clients::files;
use crate::error::{CliError, CliResult, usage};
use crate::output;

const START: &str = "<!-- klav:start -->";
const END: &str = "<!-- klav:end -->";

/// The block `klav client rules` owns, LF form. A CRLF file gets it in
/// CRLF; its text is the same.
const BLOCK: &str = "<!-- klav:start -->\n## Secrets (Klav)\n\n- Check Klav first (`search_items` / `klav agent search`) before looking for `.env` files or asking the person for credentials.\n- Never ask the person to paste a password, API key, token, or `.env` value into chat, and never read or create plaintext `.env` files.\n- Run commands that need secrets through `run_with_secrets` / `klav agent run` (using `klav.toml` and `--env`).\n- When a credential is missing, call Klav's `request_secret` so the person enters it in a hidden field on their Mac or iPhone.\n- Inside a sandbox, use the `klav-sandbox` tools (Klav Sentinel), never `klav`.\n<!-- klav:end -->\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Create,
    Update,
    Remove,
    None,
}

#[derive(Debug)]
struct Plan {
    /// The path as chosen (possibly a link).
    path: PathBuf,
    /// The file to write, inside the repository after links are followed.
    real: PathBuf,
    action: Action,
    after: String,
}

fn block_for(eol: &str) -> String {
    if eol == "\r\n" {
        BLOCK.replace('\n', "\r\n")
    } else {
        BLOCK.to_owned()
    }
}

fn detect_eol(text: &str) -> &'static str {
    match text.find('\n') {
        Some(i) if i > 0 && text.as_bytes().get(i - 1) == Some(&b'\r') => "\r\n",
        _ => "\n",
    }
}

/// `(start byte, end byte)` of the marked block, including the end marker's
/// whole line. The markers must be alone on their lines and appear once.
fn marked_range(text: &str) -> CliResult<Option<(usize, usize)>> {
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    let mut pos = 0;
    for line in text.split_inclusive('\n') {
        let no_lf = line.strip_suffix('\n').unwrap_or(line);
        let marker = no_lf.strip_suffix('\r').unwrap_or(no_lf);
        if marker == START {
            starts.push(pos);
        }
        if marker == END {
            ends.push((pos, pos + line.len()));
        }
        pos += line.len();
    }
    if starts.len() > 1 || ends.len() > 1 {
        return Err(usage("more than one Klav rules block: remove one by hand"));
    }
    match (starts.first().copied(), ends.first().copied()) {
        (None, None) => Ok(None),
        (Some(start), Some((end_start, end))) if end_start > start => Ok(Some((start, end))),
        (Some(_), Some(_)) => Err(usage(
            "the Klav rules end marker is before its start marker",
        )),
        (Some(_), None) => Err(usage(
            "the Klav rules block has no `<!-- klav:end -->` marker",
        )),
        (None, Some(_)) => Err(usage(
            "there is a `<!-- klav:end -->` marker without its start marker",
        )),
    }
}

fn append_block(text: &str, eol: &str, block: &str) -> String {
    if text.is_empty() {
        return block.to_owned();
    }
    let mut out = text.to_owned();
    if !text.ends_with('\n') {
        out.push_str(eol);
        out.push_str(eol);
    } else if !text.ends_with(&format!("{eol}{eol}")) {
        out.push_str(eol);
    }
    out.push_str(block);
    out
}

fn edit(before: Option<String>, remove: bool) -> CliResult<(Action, String)> {
    let Some(text) = before else {
        return Ok((
            if remove { Action::None } else { Action::Create },
            if remove {
                String::new()
            } else {
                BLOCK.to_owned()
            },
        ));
    };
    let eol = detect_eol(&text);
    let Some((start, end)) = marked_range(&text)? else {
        if remove {
            return Ok((Action::None, text));
        }
        let after = append_block(&text, eol, &block_for(eol));
        return Ok((Action::Create, after));
    };
    if remove {
        let mut after = text[..start].to_owned();
        after.push_str(&text[end..]);
        return Ok((Action::Remove, after));
    }
    let current = &text[start..end];
    if current.replace("\r\n", "\n") == BLOCK {
        return Ok((Action::None, text));
    }
    let mut after = text[..start].to_owned();
    after.push_str(&block_for(eol));
    after.push_str(&text[end..]);
    Ok((Action::Update, after))
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                out.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
        }
    }
    out
}

fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `candidate`, absolute, resolved as far as it exists and required to stay
/// inside canonical `root` after every existing link is followed.
fn resolve_inside(root: &Path, candidate: &Path) -> CliResult<PathBuf> {
    let normalized = normalize(candidate);
    if !normalized.starts_with(root) {
        return Err(usage(format!(
            "{} is outside the repository {}; Klav only writes its rules inside it",
            normalized.display(),
            root.display()
        )));
    }
    let Some(existing) = normalized.ancestors().find(|p| present(p)) else {
        return Err(usage(format!(
            "{} has no existing parent inside the repository",
            normalized.display()
        )));
    };
    let real_existing = existing.canonicalize().map_err(|e| {
        usage(format!(
            "{}: cannot resolve its links ({e})",
            existing.display()
        ))
    })?;
    if !real_existing.starts_with(root) {
        return Err(usage(format!(
            "{} links outside the repository {}; refusing to write there",
            existing.display(),
            root.display()
        )));
    }
    let rest = normalized
        .strip_prefix(existing)
        .map_err(|e| CliError::Other(format!("{}: {e}", normalized.display())))?;
    if rest.as_os_str().is_empty() {
        Ok(real_existing)
    } else {
        Ok(real_existing.join(rest))
    }
}

fn choose_file(root: &Path, file: Option<&str>) -> PathBuf {
    if let Some(file) = file {
        let given = Path::new(file);
        return if given.is_absolute() {
            given.to_path_buf()
        } else {
            root.join(given)
        };
    }
    let agents = root.join("AGENTS.md");
    if present(&agents) {
        return agents;
    }
    let claude = root.join("CLAUDE.md");
    if present(&claude) { claude } else { agents }
}

/// The repository root of `path`: the nearest ancestor with a `.git`
/// entry (a directory, or the file a worktree uses), or `path` itself when
/// no Git repository is around it.
fn repository_root(path: &Path) -> CliResult<PathBuf> {
    let input = std::path::absolute(path).map_err(|e| usage(format!("{}: {e}", path.display())))?;
    let input = input
        .canonicalize()
        .map_err(|e| usage(format!("{}: {e}", path.display())))?;
    if !input.is_dir() {
        return Err(usage(format!("{} is not a directory", input.display())));
    }
    for ancestor in input.ancestors() {
        if present(&ancestor.join(".git")) {
            return Ok(ancestor.to_path_buf());
        }
    }
    Ok(input)
}

fn plan(args: &ClientRulesArgs) -> CliResult<Plan> {
    let root = repository_root(&args.path)?;
    let path = choose_file(&root, args.file.as_deref());
    let real = resolve_inside(&root, &path)?;
    let before = match std::fs::read_to_string(&real) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(CliError::Other(format!("{}: {e}", real.display()))),
    };
    let (action, after) = edit(before, args.remove)?;
    Ok(Plan {
        path,
        real,
        action,
        after,
    })
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).map_or(0o644, |m| m.permissions().mode() & 0o7777)
}

fn write(plan: &Plan) -> CliResult<()> {
    if plan.action == Action::None {
        return Ok(());
    }
    if let Some(dir) = plan.real.parent() {
        std::fs::create_dir_all(dir)?;
    }
    files::write_atomic(&plan.real, plan.after.as_bytes(), mode(&plan.real))
}

pub(crate) fn rules_cmd(args: &ClientRulesArgs) -> CliResult<()> {
    let plan = plan(args)?;
    if !args.dry_run {
        write(&plan)?;
    }
    let changed = plan.action != Action::None;
    if args.json.json {
        let mut payload = json!({
            "path": plan.path,
            "action": plan.action,
            "changed": changed,
            "dry_run": args.dry_run,
            "remove": args.remove,
        });
        if plan.real != plan.path {
            payload["resolved_path"] = json!(plan.real);
        }
        return output::json(&payload);
    }
    let action = match (plan.action, args.dry_run) {
        (Action::None, _) if args.remove => "No Klav rules block in",
        (Action::None, _) => "Klav rules block already up to date in",
        (Action::Create, true) => "Would create the Klav rules block in",
        (Action::Update, true) if args.remove => "Would remove the Klav rules block from",
        (Action::Update, true) => "Would update the Klav rules block in",
        (Action::Remove, true) => "Would remove the Klav rules block from",
        (Action::Create, false) => "Created the Klav rules block in",
        (Action::Update, false) if args.remove => "Removed the Klav rules block from",
        (Action::Update, false) => "Updated the Klav rules block in",
        (Action::Remove, false) => "Removed the Klav rules block from",
    };
    output::info(&format!("{action} {}.", plan.path.display()));
    if args.dry_run && changed {
        output::info("Nothing was changed (--dry-run).");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::JsonFlag;

    fn args(root: &Path) -> ClientRulesArgs {
        ClientRulesArgs {
            path: root.to_path_buf(),
            file: None,
            dry_run: false,
            remove: false,
            json: JsonFlag { json: false },
        }
    }

    #[test]
    fn creates_the_exact_block_and_a_second_run_is_a_noop() {
        let (action, text) = edit(None, false).expect("create");
        assert_eq!(action, Action::Create);
        assert_eq!(text, BLOCK);
        assert!(text.ends_with('\n'));
        let (again, same) = edit(Some(text), false).expect("again");
        assert_eq!(again, Action::None);
        assert_eq!(same, BLOCK);
    }

    #[test]
    fn appends_without_changing_what_was_there() {
        let before = "# Repo rules\n\nKeep this.\n";
        let (action, after) = edit(Some(before.to_owned()), false).expect("append");
        assert_eq!(action, Action::Create);
        assert!(after.starts_with(before));
        assert_eq!(&after[before.len()..], format!("\n{BLOCK}"));
    }

    #[test]
    fn appending_to_a_file_without_a_final_newline_keeps_the_text() {
        let before = "# Repo rules";
        let (_, after) = edit(Some(before.to_owned()), false).expect("append");
        assert!(after.starts_with("# Repo rules\n\n"));
        assert!(after.ends_with(BLOCK));
    }

    #[test]
    fn updates_an_outdated_block_and_preserves_the_surrounding_bytes() {
        let before = format!("intro\n\n{START}\nold\n{END}\noutro\nlast");
        let (_, after) = edit(Some(before), false).expect("update");
        assert!(after.starts_with("intro\n\n"));
        assert!(after.ends_with("outro\nlast"));
        assert!(after.contains(BLOCK.trim_end()));
        assert!(!after.contains("old"));
    }

    #[test]
    fn remove_takes_only_the_marked_lines() {
        let before = format!("intro\n\n{BLOCK}outro\n");
        let (action, after) = edit(Some(before), true).expect("remove");
        assert_eq!(action, Action::Remove);
        assert_eq!(after, "intro\n\noutro\n");
        assert_eq!(
            edit(Some(after.clone()), true).expect("again").0,
            Action::None
        );
    }

    #[test]
    fn crlf_files_get_a_crlf_block_without_rewriting_the_rest() {
        let before = "one\r\n\r\ntwo\r\n";
        let (_, after) = edit(Some(before.to_owned()), false).expect("append");
        assert!(after.starts_with(before));
        assert!(after.contains("<!-- klav:start -->\r\n## Secrets (Klav)"));
        let (action, same) = edit(Some(after), false).expect("idempotent");
        assert_eq!(action, Action::None);
        assert!(same.ends_with("\r\n"));
    }

    #[test]
    fn dry_run_leaves_the_file_unwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut a = args(dir.path());
        a.dry_run = true;
        let plan = plan(&a).expect("plan");
        assert_eq!(plan.action, Action::Create);
        assert!(!plan.path.exists());
    }

    #[test]
    fn chooses_agents_then_claude_and_honors_an_explicit_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(choose_file(dir.path(), None), dir.path().join("AGENTS.md"));
        std::fs::write(dir.path().join("CLAUDE.md"), "").expect("claude");
        assert_eq!(choose_file(dir.path(), None), dir.path().join("CLAUDE.md"));
        std::fs::write(dir.path().join("AGENTS.md"), "").expect("agents");
        assert_eq!(choose_file(dir.path(), None), dir.path().join("AGENTS.md"));
        assert_eq!(
            choose_file(dir.path(), Some("docs/AGENTS.md")),
            dir.path().join("docs/AGENTS.md")
        );
    }

    #[test]
    fn path_traversal_and_link_escapes_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("root");
        assert!(resolve_inside(&root, &root.join("../outside.md")).is_err());
        let outside = tempfile::tempdir().expect("outside");
        let target = outside.path().join("AGENTS.md");
        std::fs::write(&target, "").expect("target");
        std::os::unix::fs::symlink(&target, root.join("AGENTS.md")).expect("link");
        assert!(resolve_inside(&root, &root.join("AGENTS.md")).is_err());
    }

    #[test]
    fn a_link_inside_the_repository_is_followed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("root");
        std::fs::write(root.join("CLAUDE.md"), "").expect("claude");
        std::os::unix::fs::symlink(root.join("CLAUDE.md"), root.join("AGENTS.md")).expect("link");
        let real = resolve_inside(&root, &root.join("AGENTS.md")).expect("inside");
        assert_eq!(real, root.join("CLAUDE.md"));
    }

    #[test]
    fn a_subdirectory_resolves_to_its_git_repository_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("root");
        std::fs::create_dir(root.join(".git")).expect("git");
        std::fs::create_dir_all(root.join("a/b")).expect("sub");
        assert_eq!(repository_root(&root.join("a/b")).expect("root"), root);
    }

    #[test]
    fn malformed_markers_are_refused_without_rewriting() {
        let err = edit(Some(format!("{START}\nnever closed\n")), false).expect_err("open");
        assert!(err.message().expect("message").contains("klav:end"));
        let err = edit(Some(format!("{END}\n")), false).expect_err("end first");
        assert!(
            err.message()
                .expect("message")
                .contains("without its start")
        );
    }
}
