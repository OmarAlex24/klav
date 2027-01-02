//! Sandbox issuers of the account's credential proxy, for the apps
//! (ADR 0036 §4, E6.2): the rows of «Allow in my sandboxes», and the same
//! preview/sign/remove operations as `klav proxy issuer add|remove`, run
//! by `klavd` for the Mac. The iPhone runs them itself (`sentinel`).
//!
//! Nothing here checks anything itself: `klavd` builds the change again,
//! compares the versions, agents and pairing words it showed, refuses the
//! account's first sandbox issuer without the person's word that every
//! device is updated, and asks for Touch ID (or takes the master
//! password). Nothing crossing is a secret: names, profiles, limits, the
//! proxy's address and the issuer's six words.

use klav_client::issuers::{IssuerChangeView, IssuerReport, IssuerSpec};
use klav_client::proxy_admin::ProxyIssuerView;

/// What the sheet asks to sign for an issuer. Becomes an [`IssuerSpec`];
/// absent limits are `klav-client`'s defaults.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyIssuerSpecInput {
    /// Profiles of the proxy its sandboxes may use.
    pub profiles: Vec<String>,
    /// Where a sandbox reaches the proxy: `tls://host:port`.
    pub url: String,
    /// Longest TTL it may give a sandbox, in seconds (default 8 h).
    pub max_ttl_secs: Option<u64>,
    /// Most of its sandboxes alive at once (default 3).
    pub max_live: Option<u32>,
    /// Put `inject` in `ask` in the issuer's grant.
    pub inject_ask: bool,
}

/// The spec `klavd` checks. Empty entries in `profiles` drop out here;
/// `klav-client` refuses an empty list or a name the proxy does not hold.
pub(crate) fn issuer_spec(input: &ProxyIssuerSpecInput) -> IssuerSpec {
    IssuerSpec {
        profiles: input
            .profiles
            .iter()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect(),
        url: input.url.trim().to_owned(),
        max_ttl_secs: input.max_ttl_secs,
        max_live: input.max_live,
        inject_ask: input.inject_ask,
        secret_requests: None,
    }
}

/// What an issuer change will sign, before presence: from `klav-client`'s
/// preview, never from what the sheet sent.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyIssuerPreviewInfo {
    /// The issuer's agent ID and name (the name is the agent's own words).
    pub issuer_id: String,
    pub issuer: String,
    /// The issuer is pending: this approves it, with its words.
    pub pending: bool,
    /// The six words of the key this change signs for.
    pub pairing_words: String,
    /// The credential proxy's agent ID and name.
    pub proxy_id: String,
    pub proxy: String,
    /// `true` for a remove preview (never from `proxy_issuer_preview`).
    pub remove: bool,
    /// The proxy's address the issuer's grant names.
    pub url: String,
    /// Profiles its sandboxes may use.
    pub profiles: Vec<String>,
    /// Longest TTL, in seconds.
    pub max_ttl_secs: u64,
    /// Most live sandboxes.
    pub max_live: u32,
    /// The issuer's policy already lets it `inject` somewhere without asking.
    pub inject_allowed: bool,
    /// This change puts `inject` in `ask` for it.
    pub inject_ask: bool,
    /// The account's first `v: 3` grant: older devices break.
    pub first_on_account: bool,
    /// The proxy's grant version this change is built on; sent back.
    pub proxy_base_version: u64,
    /// The issuer's grant version this change is built on (0: none); sent back.
    pub issuer_base_version: u64,
    /// Which grants change: the issuer's, the proxy's.
    pub issuer_changes: bool,
    pub proxy_changes: bool,
    /// What the person should know before confirming, in English from
    /// `klav-client`.
    pub warnings: Vec<String>,
}

pub(crate) fn preview_info(view: &IssuerChangeView) -> ProxyIssuerPreviewInfo {
    let text = |s: &str| klav_core::text::shown(s, 64);
    ProxyIssuerPreviewInfo {
        issuer_id: view.issuer_id.to_string(),
        issuer: text(&view.issuer),
        pending: view.pending,
        pairing_words: view.pairing_code.clone(),
        proxy_id: view.proxy_id.to_string(),
        proxy: text(&view.proxy),
        remove: view.remove,
        url: view.url.clone(),
        profiles: view.profiles.clone(),
        max_ttl_secs: view.max_ttl_secs,
        max_live: view.max_live,
        inject_allowed: view.inject_allowed,
        inject_ask: view.inject_ask,
        first_on_account: view.first_on_account,
        proxy_base_version: view.proxy_base_version,
        issuer_base_version: view.issuer_base_version,
        issuer_changes: view.issuer_changes,
        proxy_changes: view.proxy_changes,
        warnings: view
            .warnings
            .iter()
            .map(|w| crate::grants::report_text(w))
            .collect(),
    }
}

/// What an issuer change did. Both grants or neither is the goal; running
/// the same change again finishes one that stopped halfway.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProxyIssuerReportInfo {
    /// The issuer, as it is now.
    pub issuer: crate::types::AgentItem,
    /// The issuer's grant was uploaded (or had nothing to change).
    pub issuer_done: bool,
    /// The proxy's grant was uploaded (or had nothing to change).
    pub proxy_done: bool,
    /// Both grants are as the person asked.
    pub complete: bool,
    /// What stopped it, in English from `klav-client`.
    pub failed: Option<String>,
}

pub(crate) fn report_info(report: &IssuerReport) -> ProxyIssuerReportInfo {
    ProxyIssuerReportInfo {
        issuer: crate::agent_item(report.issuer.clone()),
        issuer_done: report.issuer_done,
        proxy_done: report.proxy_done,
        complete: report.complete(),
        failed: report.failed.as_deref().map(crate::grants::report_text),
    }
}

/// One issuer on the account's credential proxy, as its verified grant
/// signs it. `url` comes from the issuer's own signed grant when that grant
/// names this proxy; empty when this device cannot read it or it names no
/// proxy (a half-done change, or the account changed proxies).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyIssuerRowInfo {
    /// The issuer's agent ID.
    pub agent_id: String,
    /// Its name, as the server lists it (empty when it no longer does).
    pub name: String,
    /// The proxy's profiles its sandboxes may use.
    pub profiles: Vec<String>,
    /// Where a sandbox reaches the proxy (`tls://host:port`); empty when unknown.
    pub url: String,
    /// Longest TTL it may give a sandbox, in seconds.
    pub max_ttl_secs: u64,
    /// Most of its sandboxes alive at once.
    pub max_live: u32,
    /// The server lists it as active: a share can give it a profile in the
    /// same grant (`grant_to_issuers`). Pending (a change that stopped
    /// halfway), or no longer listed, it can't until that is fixed. False
    /// unless said: a row that doesn't say is never offered.
    #[uniffi(default = false)]
    pub active: bool,
    /// A pause is in effect on it, its own or the account-wide one (ADR
    /// 0033 §7): its sandboxes can't start until it is resumed, so a share
    /// doesn't check it by default.
    #[uniffi(default = false)]
    pub paused: bool,
    /// Its sandboxes may ask the person for credentials (ADR 0053 Q3).
    #[uniffi(default = false)]
    pub secret_requests: bool,
}

pub(crate) fn row_info(view: &ProxyIssuerView) -> ProxyIssuerRowInfo {
    ProxyIssuerRowInfo {
        agent_id: view.agent_id.to_string(),
        name: view
            .name
            .as_deref()
            .map(|n| klav_core::text::shown(n, 64))
            .unwrap_or_default(),
        profiles: view.profiles.clone(),
        url: view.url.clone().unwrap_or_default(),
        max_ttl_secs: view.max_ttl_secs,
        max_live: view.max_live,
        active: view.status == Some(klav_proto::agent::AgentStatus::Active),
        paused: view.paused,
        secret_requests: view.secret_requests,
    }
}

#[cfg(feature = "daemon")]
mod engine {
    use klav_client::issuers::IssuerReport;
    use klav_client::ops::SecretText;
    use klav_daemon::protocol::Request;

    use super::{
        ProxyIssuerPreviewInfo, ProxyIssuerReportInfo, ProxyIssuerSpecInput, issuer_spec,
        preview_info, report_info,
    };
    use crate::daemon::DaemonEngine;
    use crate::error::{KlavError, KlavResult};
    use crate::pause::agent_id;

    /// A `klavd` older than sandbox issuers.
    fn update_klavd() -> KlavError {
        KlavError::NotSupported {
            message: "The klavd running is older than managing sandbox issuers from the app. Update Klav, or use `klav proxy issuer` in the terminal.".into(),
        }
    }

    #[uniffi::export]
    impl DaemonEngine {
        /// What letting `agent` start sandboxes with `spec` would sign, with
        /// every check but the person's: profiles, limits, the proxy's
        /// address, the issuer's words while it is pending, and the warnings.
        /// Signs nothing and asks for nothing.
        pub fn proxy_issuer_preview(
            &self,
            agent: String,
            spec: ProxyIssuerSpecInput,
        ) -> KlavResult<ProxyIssuerPreviewInfo> {
            let view: Option<klav_client::issuers::IssuerChangeView> =
                self.call_new(Request::ProxyIssuerPreview {
                    agent,
                    issuer: issuer_spec(&spec),
                })?;
            view.as_ref().map(preview_info).ok_or_else(update_klavd)
        }

        /// Signs the issuer change the preview showed: `klavd` prepares it
        /// again and refuses if either grant's version, the issuer, the
        /// proxy or a pending issuer's words changed, refuses the account's
        /// first issuer without `every_device_updated`, and asks for Touch ID
        /// (or takes `password`).
        #[allow(clippy::too_many_arguments)]
        pub fn proxy_issuer_add_with_password(
            &self,
            agent: String,
            spec: ProxyIssuerSpecInput,
            proxy_base_version: u64,
            issuer_base_version: u64,
            shown_issuer: String,
            shown_proxy: String,
            every_device_updated: bool,
            shown_words: Option<String>,
            password: Option<String>,
        ) -> KlavResult<ProxyIssuerReportInfo> {
            let report: Option<IssuerReport> = self.call_new(Request::ProxyIssuerAdd {
                agent,
                issuer: issuer_spec(&spec),
                proxy_base_version,
                issuer_base_version,
                shown_issuer: agent_id(&shown_issuer)?,
                shown_proxy: agent_id(&shown_proxy)?,
                every_device_updated,
                shown_words,
                password: password.map(SecretText::new),
            })?;
            report.as_ref().map(report_info).ok_or_else(update_klavd)
        }

        /// Stops `agent` from starting sandboxes through the account's proxy,
        /// after Touch ID (or with the master password). Removing only takes
        /// access away; running it again finishes a half-done one.
        pub fn proxy_issuer_remove_with_password(
            &self,
            agent: String,
            password: Option<String>,
        ) -> KlavResult<ProxyIssuerReportInfo> {
            let report: Option<IssuerReport> = self.call_new(Request::ProxyIssuerRemove {
                agent,
                password: password.map(SecretText::new),
            })?;
            report.as_ref().map(report_info).ok_or_else(update_klavd)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_grant::{CredentialProxyMode, credential_proxy_info};
    use klav_client::proxy_admin::{ProxyAgentView, ProxyStatus};
    use klav_core::ids::AgentId;
    use klav_core::model::preferences::ProxyMode;
    use klav_proto::agent::AgentStatus;

    #[test]
    fn the_input_becomes_the_clis_spec_trimmed() {
        let spec = issuer_spec(&ProxyIssuerSpecInput {
            profiles: vec![" northflank ".into(), " ".into(), "maple".into()],
            url: " tls://proxy.example:9443 ".into(),
            max_ttl_secs: Some(3_600),
            max_live: Some(2),
            inject_ask: true,
        });
        assert_eq!(spec.profiles, ["northflank", "maple"]);
        assert_eq!(spec.url, "tls://proxy.example:9443");
        assert_eq!(spec.max_ttl_secs, Some(3_600));
        assert_eq!(spec.max_live, Some(2));
        assert!(spec.inject_ask);
    }

    #[test]
    fn the_preview_carries_everything_signed_back() {
        let issuer = AgentId::generate();
        let proxy = AgentId::generate();
        let view = IssuerChangeView {
            issuer_id: issuer,
            issuer: "t3code".into(),
            pending: true,
            pairing_code: "one two three four five six".into(),
            proxy_id: proxy,
            proxy: "proxy-fly".into(),
            remove: false,
            url: "tls://proxy.example:9443".into(),
            profiles: vec!["northflank".into()],
            max_ttl_secs: 8 * 3_600,
            max_live: 3,
            inject_allowed: true,
            inject_ask: false,
            first_on_account: true,
            proxy_base_version: 7,
            issuer_base_version: 0,
            issuer_changes: true,
            proxy_changes: true,
            warnings: vec!["update every device".into()],
            secret_requests: false,
            secret_requests_changes: false,
            turns_sandbox_secret_requests_on: false,
            sandbox_secret_requests_first: false,
            live_limit_first: false,
        };
        let info = preview_info(&view);
        assert_eq!(info.issuer_id, issuer.to_string());
        assert_eq!(info.proxy_id, proxy.to_string());
        assert_eq!(info.pairing_words, "one two three four five six");
        assert_eq!(info.profiles, ["northflank"]);
        assert_eq!((info.proxy_base_version, info.issuer_base_version), (7, 0));
        assert!(info.pending && info.first_on_account && info.inject_allowed);
        assert_eq!(info.warnings, ["update every device"]);
    }

    fn issuer_row(url: Option<String>) -> ProxyIssuerView {
        ProxyIssuerView {
            agent_id: AgentId::generate(),
            name: Some("t3code".into()),
            status: Some(AgentStatus::Active),
            paused: false,
            profiles: vec!["northflank".into(), "maple".into()],
            max_ttl_secs: 8 * 3_600,
            max_live: 3,
            url,
            secret_requests: false,
        }
    }

    #[test]
    fn a_row_uses_the_signed_url_or_empty() {
        let row = row_info(&issuer_row(Some("tls://proxy.example:9443".into())));
        assert_eq!(row.name, "t3code");
        assert_eq!(row.url, "tls://proxy.example:9443");
        assert_eq!(row.profiles.len(), 2);
        assert_eq!(row_info(&issuer_row(None)).url, "");
    }

    /// Only an issuer the server lists as active can get a profile in a
    /// share's grant: pending, revoked or no longer listed, it says so.
    #[test]
    fn a_row_says_whether_its_issuer_is_active() {
        let mut view = issuer_row(None);
        assert!(row_info(&view).active);
        for status in [Some(AgentStatus::Pending), Some(AgentStatus::Revoked), None] {
            view.status = status;
            assert!(!row_info(&view).active, "{status:?}");
        }
    }

    /// A paused issuer says so, for the share not to check it by default.
    #[test]
    fn a_row_says_whether_its_issuer_is_paused() {
        let mut view = issuer_row(None);
        assert!(!row_info(&view).paused);
        view.paused = true;
        view.secret_requests = true;
        let row = row_info(&view);
        assert!(row.paused && row.secret_requests);
        assert!(row.active, "paused is still active");
    }

    #[test]
    fn the_credential_proxy_carries_its_issuer_rows() {
        let proxy = AgentId::generate();
        let mut row = issuer_row(Some("tls://proxy.example:9443".into()));
        row.name = Some("t3\u{202e}code".into());
        let status = ProxyStatus {
            mode: ProxyMode::Own,
            agent_id: Some(proxy),
            agent: Some(ProxyAgentView {
                id: proxy,
                name: "proxy-fly".into(),
                status: AgentStatus::Active,
                pairing_code: String::new(),
                paused: false,
                last_seen_at: None,
            }),
            credentials: vec![],
            problems: vec![],
            lost: vec![],
            issuers: Some(vec![row]),
            local_clients: vec![],
            hosted: None,
            auth_none: Vec::new(),
        };
        let info = credential_proxy_info(&status, None);
        assert_eq!(info.mode, CredentialProxyMode::Own);
        assert_eq!(info.issuers.len(), 1);
        assert_eq!(info.issuers[0].url, "tls://proxy.example:9443");
        assert!(!info.issuers[0].name.contains('\u{202e}'));
    }
}
