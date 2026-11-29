//! Searching the items an agent may list: `search_items` in `klav mcp` and
//! `klav agent search` share this, so both find the same items, in the same
//! order, with the same bounds. Metadata only, never values.

use std::path::Path;

use klav_core::model::item::ItemKind;
use klav_sdk::Session;
use klav_sdk::session::ItemInfo;
use serde_json::{Value, json};

/// Items a search returns unless asked for fewer.
pub(crate) const SEARCH_LIMIT: usize = 50;
/// Most items a search returns at once.
pub(crate) const MAX_SEARCH_LIMIT: usize = 200;

/// What to look for.
#[derive(Debug, Default)]
pub(crate) struct Filter {
    /// Title, user name or URL containing it, or a tag equal to it.
    pub(crate) query: Option<String>,
    /// Only this vault (any case).
    pub(crate) vault: Option<String>,
    /// Only this project (any case).
    pub(crate) project: Option<String>,
    /// Only this type.
    pub(crate) kind: Option<ItemKind>,
    /// Only granted projects linked to the current Git repository.
    pub(crate) repo_only: bool,
    /// At most this many (default [`SEARCH_LIMIT`], at most
    /// [`MAX_SEARCH_LIMIT`]).
    pub(crate) limit: Option<usize>,
}

/// What a search found.
pub(crate) struct Found {
    /// The items, at most `limit`.
    pub(crate) items: Vec<ItemInfo>,
    /// The limit that applied.
    pub(crate) limit: usize,
    /// More items matched than `limit`.
    pub(crate) truncated: bool,
    /// The Git remote of the working directory and the granted
    /// `Vault/Project`s linked to it, when there are any.
    pub(crate) repo_context: Option<(String, Vec<String>)>,
}

/// Searches the items the agent may list, inside `scope` (`klav.toml`'s
/// project) when given. Items of projects linked to the Git repository of
/// `cwd` come first unless `filter` names a project (ADR 0032 §2): only
/// projects already in the agent's signed grant are matched (T125).
pub(crate) fn search(
    session: &Session,
    scope: Option<(&str, &str)>,
    cwd: &Path,
    filter: &Filter,
) -> Found {
    let vault = filter.vault.as_deref().map(str::to_lowercase);
    let project = filter.project.as_deref().map(str::to_lowercase);
    let detected_repo = crate::project::detect_git_repo(cwd, "origin");
    let matched_projects: Vec<(String, String)> = detected_repo
        .as_deref()
        .map(|r| session.projects_for_repo(r))
        .unwrap_or_default();
    let in_repo = |i: &ItemInfo| {
        matched_projects
            .iter()
            .any(|(v, p)| i.vault.eq_ignore_ascii_case(v) && i.project.eq_ignore_ascii_case(p))
    };
    let mut items: Vec<ItemInfo> = session
        .items(scope, filter.query.as_deref())
        .into_iter()
        .filter(|i| vault.as_deref().is_none_or(|v| i.vault.to_lowercase() == v))
        .filter(|i| {
            project
                .as_deref()
                .is_none_or(|p| i.project.to_lowercase() == p)
        })
        .filter(|i| filter.kind.is_none_or(|k| i.kind == k))
        .filter(|i| !filter.repo_only || in_repo(i))
        .collect();
    if project.is_none() && !matched_projects.is_empty() {
        items.sort_by_key(|i| !in_repo(i));
    }
    let limit = filter
        .limit
        .unwrap_or(SEARCH_LIMIT)
        .clamp(1, MAX_SEARCH_LIMIT);
    let truncated = items.len() > limit;
    items.truncate(limit);
    let repo_context = detected_repo
        .filter(|_| !matched_projects.is_empty())
        .map(|repo| {
            let names = matched_projects
                .iter()
                .map(|(v, p)| format!("{v}/{p}"))
                .collect();
            (repo, names)
        });
    Found {
        items,
        limit,
        truncated,
        repo_context,
    }
}

impl Found {
    /// `search_items`' answer: `items`, and `repo_context`, `truncated` and
    /// `note` when they apply.
    pub(crate) fn to_json(&self) -> Value {
        let mut out = json!({ "items": self.items });
        if let Some((repo, projects)) = &self.repo_context {
            out["repo_context"] = json!({ "repo": repo, "projects": projects });
        }
        if self.truncated {
            out["truncated"] = json!(true);
            out["note"] = json!(self.note());
        }
        out
    }

    /// What to do when the answer was cut.
    pub(crate) fn note(&self) -> String {
        format!(
            "only the first {}: narrow the query, vault, project or type",
            self.limit
        )
    }
}
