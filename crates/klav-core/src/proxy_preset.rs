//! The providers Klav knows a credential proxy profile for (ADR 0036 §7),
//! and how an agent asks for access through the proxy (ADR 0068 §8).
//!
//! Data and text only, with no secret and no cryptography. It lives here
//! because the person's side (`klav-client`), `klav mcp` and the sandbox's
//! `klav-forward`, which holds no vault code, all read the same table.

use crate::secret_request::{ProxyProposal, SecretRequestError};

/// A provider's profile as a starting point (ADR 0036 §7): what `klav
/// proxy grant --preset NAME` fills in before any flag, what the apps'
/// «Share a credential…» offers, and what an agent's `request_proxy_access`
/// may name ([`ProxyAccessAsk`]). It only fills in the fields: the grant
/// signs them, so a profile made from a preset is the one the same explicit
/// fields make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyPreset {
    /// Its name (`northflank`).
    pub name: &'static str,
    /// The profile it makes.
    pub profile: &'static str,
    /// Where calls go.
    pub upstream: &'static str,
    /// The header the value goes in.
    pub header: &'static str,
    /// Text before the value.
    pub prefix: &'static str,
    /// Methods that go through.
    pub methods: &'static [&'static str],
    /// Methods each call of which asks the person first.
    pub ask_methods: &'static [&'static str],
    /// Path prefixes (`/`: every path).
    pub path_prefixes: &'static [&'static str],
}

/// Northflank (ADR 0036 §7, decided on 2026-11-16): the API token
/// in `Authorization: Bearer` to every path of `api.northflank.com`; `GET`,
/// `POST` and `PATCH` go through and `DELETE` asks.
pub const NORTHFLANK_PRESET: ProxyPreset = ProxyPreset {
    name: "northflank",
    profile: "northflank",
    upstream: "https://api.northflank.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["GET", "POST", "PATCH"],
    ask_methods: &["DELETE"],
    path_prefixes: &["/"],
};

/// Maple's MCP server (ADR 0036 §7, decided on 2026-11-19): the
/// API key in `Authorization: Bearer` to the paths under `/mcp` of
/// `api.maple.dev`; `POST`, `GET` and `DELETE` go through, none asks.
pub const MAPLE_PRESET: ProxyPreset = ProxyPreset {
    name: "maple",
    profile: "maple",
    upstream: "https://api.maple.dev",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["POST", "GET", "DELETE"],
    ask_methods: &[],
    path_prefixes: &["/mcp"],
};

/// Anthropic's API: the API key in `x-api-key` to the paths under `/v1`
/// of `api.anthropic.com`; `POST` goes through and none asks.
pub const ANTHROPIC_PRESET: ProxyPreset = ProxyPreset {
    name: "anthropic",
    profile: "anthropic",
    upstream: "https://api.anthropic.com",
    header: "x-api-key",
    prefix: "",
    methods: &["POST"],
    ask_methods: &[],
    path_prefixes: &["/v1"],
};

/// OpenAI's API: the API key in `Authorization: Bearer` to the paths under
/// `/v1` of `api.openai.com`; `POST` and `GET` go through, none asks.
pub const OPENAI_PRESET: ProxyPreset = ProxyPreset {
    name: "openai",
    profile: "openai",
    upstream: "https://api.openai.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["POST", "GET"],
    ask_methods: &[],
    path_prefixes: &["/v1"],
};

/// GitHub's API: the token in `Authorization: Bearer` to every path of
/// `api.github.com`; `GET`, `POST` and `PATCH` go through and `DELETE`
/// asks, the four methods one credential may carry.
pub const GITHUB_PRESET: ProxyPreset = ProxyPreset {
    name: "github",
    profile: "github",
    upstream: "https://api.github.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["GET", "POST", "PATCH"],
    ask_methods: &["DELETE"],
    path_prefixes: &["/"],
};

/// Git over HTTPS on GitHub. Both fetch and push use `POST`, so the
/// token's permissions determine which repositories a sandbox can write to.
pub const GITHUB_GIT_PRESET: ProxyPreset = ProxyPreset {
    name: "github-git",
    profile: "github-git",
    upstream: "https://github.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["GET", "POST"],
    ask_methods: &[],
    path_prefixes: &["/"],
};

/// The presets, in the order the apps offer them.
pub const PROXY_PRESETS: [ProxyPreset; 6] = [
    NORTHFLANK_PRESET,
    MAPLE_PRESET,
    ANTHROPIC_PRESET,
    OPENAI_PRESET,
    GITHUB_PRESET,
    GITHUB_GIT_PRESET,
];

/// The preset called `name`, if there is one.
#[must_use]
pub fn preset(name: &str) -> Option<&'static ProxyPreset> {
    PROXY_PRESETS.iter().find(|p| p.name == name.trim())
}

/// What an agent adds to its reason when it also asks for the sandboxes its
/// issuer starts later. Only words for the person: the toggle stays off
/// until they turn it on (ADR 0068 §4, T388).
pub const FUTURE_SANDBOXES_ASK: &str =
    "It also asks for the sandboxes its issuer starts from now on.";

/// What an agent may say when it asks for access through the credential
/// proxy (`request_proxy_access`, ADR 0068 §8): the service and what it
/// would do there. It never says which credential, because it can't know
/// whether the person has one: the answer to the asking is the same either
/// way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyAccessAsk {
    /// A provider Klav knows ([`PROXY_PRESETS`]). Without `upstream`.
    pub preset: Option<String>,
    /// The API's base URL (`https://host`). Without `preset`.
    pub upstream: Option<String>,
    /// The name for a new profile; by default the preset's, or one made
    /// from the host. An existing profile keeps its own.
    pub profile: Option<String>,
    /// The header the credential goes in (`authorization` by default).
    pub header: Option<String>,
    /// Text before the credential (`Bearer ` by default, and nothing with
    /// another header).
    pub prefix: Option<String>,
    /// Methods that go through (`GET` alone by default).
    pub methods: Option<Vec<String>>,
    /// Methods each call of which asks the person first.
    pub ask_methods: Option<Vec<String>>,
    /// Path prefixes (`/` by default: every path).
    pub path_prefixes: Option<Vec<String>>,
}

impl ProxyAccessAsk {
    /// The proposal it becomes, checked ([`ProxyProposal::validate`]): the
    /// preset's fields, or the least a base URL needs, with what the agent
    /// named on top.
    pub fn proposal(&self) -> Result<ProxyProposal, SecretRequestError> {
        let list = |l: &[&str]| l.iter().map(|m| (*m).to_owned()).collect::<Vec<_>>();
        let mut proposal = match (self.preset.as_deref(), self.upstream.as_deref()) {
            (Some(name), None) => {
                let p = preset(name).ok_or(SecretRequestError::ProxyProposal(
                    "no preset has that name: give `upstream` instead",
                ))?;
                ProxyProposal {
                    preset: Some(p.name.to_owned()),
                    profile: p.profile.to_owned(),
                    upstream: p.upstream.to_owned(),
                    header: p.header.to_owned(),
                    prefix: p.prefix.to_owned(),
                    methods: list(p.methods),
                    ask_methods: list(p.ask_methods),
                    path_prefixes: list(p.path_prefixes),
                    rate_per_minute: None,
                }
            }
            (None, Some(upstream)) => {
                let header = self.header.as_deref().unwrap_or("authorization");
                let bearer = header.eq_ignore_ascii_case("authorization");
                ProxyProposal {
                    preset: None,
                    profile: match &self.profile {
                        Some(name) => name.clone(),
                        None => profile_for(upstream).ok_or(SecretRequestError::ProxyProposal(
                            "give `profile`: no name can be made from that host",
                        ))?,
                    },
                    upstream: upstream.trim().to_owned(),
                    header: header.to_owned(),
                    prefix: if bearer { "Bearer " } else { "" }.to_owned(),
                    methods: list(&["GET"]),
                    ask_methods: Vec::new(),
                    path_prefixes: list(&["/"]),
                    rate_per_minute: None,
                }
            }
            (Some(_), Some(_)) => {
                // A known name next to another address would vouch for it.
                return Err(SecretRequestError::ProxyProposal(
                    "give `preset` or `upstream`, not both",
                ));
            }
            (None, None) => {
                return Err(SecretRequestError::ProxyProposal(
                    "say which service: `preset` or `upstream`",
                ));
            }
        };
        if let Some(profile) = &self.profile {
            proposal.profile.clone_from(profile);
        }
        if let Some(header) = &self.header {
            proposal.header.clone_from(header);
        }
        if let Some(prefix) = &self.prefix {
            proposal.prefix.clone_from(prefix);
        }
        // Naming the methods names all of them: what a preset lets through
        // or asks for is never added to a shorter list.
        if self.methods.is_some() || self.ask_methods.is_some() {
            proposal.methods = self.methods.clone().unwrap_or_default();
            proposal.ask_methods = self.ask_methods.clone().unwrap_or_default();
        }
        if let Some(paths) = &self.path_prefixes {
            proposal.path_prefixes.clone_from(paths);
        }
        proposal.validate()?;
        Ok(proposal)
    }
}

/// A profile name for `upstream`, from its host: `api.example.com` gives
/// `example`. `None` when the host gives no valid one.
fn profile_for(upstream: &str) -> Option<String> {
    let host = url::Url::parse(upstream.trim())
        .ok()?
        .host_str()?
        .to_ascii_lowercase();
    let mut labels = host.split('.').peekable();
    while labels
        .peek()
        .is_some_and(|l| matches!(*l, "api" | "www" | "app"))
    {
        labels.next();
    }
    let name = labels.next()?;
    let ok = name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with("xn--");
    ok.then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(preset: Option<&str>, upstream: Option<&str>) -> ProxyAccessAsk {
        ProxyAccessAsk {
            preset: preset.map(str::to_owned),
            upstream: upstream.map(str::to_owned),
            ..ProxyAccessAsk::default()
        }
    }

    #[test]
    fn every_preset_makes_a_valid_proposal_with_its_own_fields() {
        for p in &PROXY_PRESETS {
            let proposal = ask(Some(p.name), None).proposal().expect(p.name);
            assert_eq!(proposal.preset.as_deref(), Some(p.name));
            assert_eq!(proposal.profile, p.profile);
            assert_eq!(proposal.upstream, p.upstream);
            assert_eq!(proposal.methods, p.methods);
            assert_eq!(proposal.ask_methods, p.ask_methods);
            assert_eq!(proposal.path_prefixes, p.path_prefixes);
        }
    }

    #[test]
    fn a_base_url_alone_asks_for_the_least() {
        let p = ask(None, Some("https://api.example.com"))
            .proposal()
            .unwrap();
        assert_eq!(p.profile, "example");
        assert_eq!(
            (p.header.as_str(), p.prefix.as_str()),
            ("authorization", "Bearer ")
        );
        assert_eq!(p.methods, ["GET"]);
        assert!(p.ask_methods.is_empty());
        assert_eq!(p.path_prefixes, ["/"]);
        assert_eq!(p.preset, None);

        let own = ProxyAccessAsk {
            header: Some("x-api-key".into()),
            ..ask(None, Some("https://api.example.com"))
        };
        assert_eq!(own.proposal().unwrap().prefix, "");
    }

    /// Naming fewer methods never leaves the preset's others in.
    #[test]
    fn named_methods_replace_the_presets() {
        let p = ProxyAccessAsk {
            methods: Some(vec!["GET".into()]),
            ..ask(Some("github"), None)
        }
        .proposal()
        .unwrap();
        assert_eq!(p.methods, ["GET"]);
        assert!(p.ask_methods.is_empty());
    }

    #[test]
    fn what_it_can_not_say_is_refused() {
        // Nothing, both (a known name vouching for another host), and a
        // preset nobody has.
        for bad in [
            ask(None, None),
            ask(Some("github"), Some("https://api.example.com")),
            ask(Some("nope"), None),
            ask(None, Some("http://api.example.com")),
            ask(None, Some("https://127.0.0.1")),
            ask(None, Some("https://api.xn--exmple-cua.com")),
        ] {
            assert!(bad.proposal().is_err(), "{bad:?}");
        }
        // A host with no usable name still works with one given.
        let named = ProxyAccessAsk {
            profile: Some("numbers".into()),
            ..ask(None, Some("https://api.1234.example.com"))
        };
        assert_eq!(named.proposal().unwrap().profile, "numbers");
        assert!(
            ask(None, Some("https://api.1234.example.com"))
                .proposal()
                .is_err()
        );
    }
}
