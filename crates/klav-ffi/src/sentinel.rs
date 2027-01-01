//! Klav Cloud Sentinel, or the person's own credential proxy, from the
//! iPhone (ADR 0068 §9): what it holds, sharing and taking back a
//! credential, the sandbox issuers and their profiles, and the MCP servers,
//! on this device's unlocked account.
//!
//! The Mac has the same operations through `klavd` ([`crate::proxy_grant`],
//! [`crate::proxy_issuer`], [`crate::mcp`]), with the same records, so a
//! screen written for one reads the other's answers. The checks are the same
//! too, `klav-client`'s: a change is built again when it is signed, and
//! refused if it is no longer the one the preview showed.
//!
//! Nothing here asks for presence. The app checks Face ID before every
//! method that signs, as for the rest of [`KlavCore`]; each one says so.
//! Viewing and stopping sandboxes are `sandbox_list_checked`,
//! `revoke_sandbox` and `revoke_all_sandboxes`.

use klav_client::issuers::IssuerShown;
use klav_client::proxy_admin::{OLDER_CLIENTS_MCP, PairingCheck};
use klav_core::model::preferences::ProxyMode;

use crate::error::{KlavError, KlavResult};
use crate::mcp::McpServersInfo;
use crate::pause::agent_id;
use crate::proxy_grant::{
    CredentialProxyInfo, ProxyGrantPreviewInfo, ProxyGrantReportInfo, ProxyGrantSpecInput,
    credential_proxy_info, credential_spec,
};
use crate::proxy_issuer::{
    ProxyIssuerPreviewInfo, ProxyIssuerReportInfo, ProxyIssuerSpecInput, issuer_spec,
};
use crate::{KlavCore, item_id, proxy_grant, proxy_issuer};

#[uniffi::export]
impl KlavCore {
    /// The account's credential proxy: who it is, what it holds, its sandbox
    /// issuers, and Klav Cloud's row, from one read and one attestation.
    /// Takes a moment, without holding up the vault.
    pub fn credential_proxy(&self) -> KlavResult<CredentialProxyInfo> {
        self.split_sync()?;
        self.polling(|u| {
            let status = self.runtime.block_on(u.proxy_status_after_sync())?;
            let entitled = if status.mode == ProxyMode::Klav {
                None
            } else {
                self.runtime
                    .block_on(u.hosted_proxy_entitlement())
                    .ok()
                    .flatten()
            };
            Ok(credential_proxy_info(&status, entitled))
        })
    }

    /// What sharing `item_id` with the proxy would sign, with every check
    /// but the person's: the profile and rules, the proxy's words while it
    /// is pending, and the warnings. With `spec.mcp`, a remote MCP server.
    /// Signs nothing.
    pub fn proxy_grant_preview(
        &self,
        item_id: String,
        spec: ProxyGrantSpecInput,
    ) -> KlavResult<ProxyGrantPreviewInfo> {
        let item = self::item_id(&item_id)?.to_string();
        let spec = credential_spec(&spec)?;
        self.with(|u| {
            let view = self.runtime.block_on(u.preview_proxy_grant(&item, &spec))?;
            Ok(proxy_grant::preview_info(&view))
        })
    }

    /// Shares `item_id` with the proxy, as the preview showed (Face ID
    /// first). Refused if the proxy's grant (`base_version`) or a pending
    /// proxy's words changed since, or if older devices would break and
    /// `every_device_updated` is false. Klav Cloud's attestation is verified
    /// again before anything is wrapped. The issuers in
    /// `spec.grant_to_issuers` gain the profile in the same grant.
    pub fn proxy_grant(
        &self,
        item_id: String,
        spec: ProxyGrantSpecInput,
        base_version: u64,
        shown_words: Option<String>,
        every_device_updated: bool,
    ) -> KlavResult<ProxyGrantReportInfo> {
        let item = self::item_id(&item_id)?;
        let spec = credential_spec(&spec)?;
        self.writing(|u| {
            let report = self.runtime.block_on(async {
                let prepared = Box::pin(u.prepare_proxy_grant(
                    &item.to_string(),
                    &spec,
                    PairingCheck::InPrompt,
                ))
                .await?;
                prepared.check_shown(
                    base_version,
                    Some(item),
                    shown_words.as_deref(),
                    every_device_updated,
                )?;
                Box::pin(u.commit_proxy_change(prepared)).await
            })?;
            Ok(proxy_grant::report_info(&report))
        })
    }

    /// Stops sharing `item_id` with the proxy (Face ID first): signs the
    /// grant without it, changes the item's key and re-issues the grants of
    /// the agents that still hold it. Also how a remote MCP server is
    /// removed. It only takes access away; running it again finishes a
    /// half-done one.
    pub fn proxy_revoke(&self, item_id: String) -> KlavResult<ProxyGrantReportInfo> {
        let item = self::item_id(&item_id)?.to_string();
        self.writing(|u| {
            let report = self.runtime.block_on(async {
                let prepared = Box::pin(u.prepare_proxy_revoke(&item)).await?;
                Box::pin(u.commit_proxy_change(prepared)).await
            })?;
            Ok(proxy_grant::report_info(&report))
        })
    }

    /// What replacing the profiles that `agent`'s sandboxes may use would
    /// sign: only that list changes, so its limits, address and opt-in need
    /// not be typed again. Signs nothing.
    pub fn proxy_issuer_profiles_preview(
        &self,
        agent: String,
        profiles: Vec<String>,
    ) -> KlavResult<ProxyIssuerPreviewInfo> {
        let agent = agent_id(&agent)?.to_string();
        self.with(|u| {
            let prepared = self
                .runtime
                .block_on(u.prepare_issuer_profiles(&agent, &profiles))?;
            Ok(proxy_issuer::preview_info(prepared.view()))
        })
    }

    /// Replaces the profiles that `agent`'s sandboxes may use (Face ID
    /// first), refused if the proxy's grant changed since the preview
    /// (`proxy_base_version`). Sandboxes already running keep theirs.
    pub fn set_proxy_issuer_profiles(
        &self,
        agent: String,
        profiles: Vec<String>,
        proxy_base_version: u64,
    ) -> KlavResult<ProxyIssuerReportInfo> {
        let agent = agent_id(&agent)?;
        self.writing(|u| {
            let report = self.runtime.block_on(async {
                let prepared = u
                    .prepare_issuer_profiles(&agent.to_string(), &profiles)
                    .await?;
                prepared.check_shown(
                    &IssuerShown {
                        issuer: agent,
                        proxy: prepared.view().proxy_id,
                        proxy_base_version,
                        issuer_base_version: prepared.view().issuer_base_version,
                        words: None,
                    },
                    false,
                )?;
                Box::pin(u.commit_issuer_change(prepared)).await
            })?;
            Ok(proxy_issuer::report_info(&report))
        })
    }

    /// Lets `agent`'s sandboxes ask the person for a credential, or stops
    /// them (ADR 0053 Q3; Face ID first). Turning on the account's first one
    /// needs `every_device_updated` when the account may hold an older
    /// device or proxy.
    pub fn set_proxy_issuer_secret_requests(
        &self,
        agent: String,
        on: bool,
        every_device_updated: bool,
    ) -> KlavResult<ProxyIssuerReportInfo> {
        let agent = agent_id(&agent)?.to_string();
        self.writing(|u| {
            let report = self.runtime.block_on(async {
                let prepared = u.prepare_issuer_secret_requests(&agent, on).await?;
                prepared.require_updated_devices(every_device_updated)?;
                Box::pin(u.commit_issuer_change(prepared)).await
            })?;
            Ok(proxy_issuer::report_info(&report))
        })
    }

    /// What letting `agent` start sandboxes with `spec` would sign: profiles,
    /// limits, the proxy's address, the agent's words while it is pending,
    /// and the warnings. Signs nothing.
    pub fn proxy_issuer_preview(
        &self,
        agent: String,
        spec: ProxyIssuerSpecInput,
    ) -> KlavResult<ProxyIssuerPreviewInfo> {
        let spec = issuer_spec(&spec);
        self.with(|u| {
            let view = self.runtime.block_on(u.preview_issuer_add(&agent, &spec))?;
            Ok(proxy_issuer::preview_info(&view))
        })
    }

    /// Signs the issuer change the preview showed (Face ID first): refused if
    /// either grant's version, the agent, the proxy or a pending agent's
    /// words changed since, or for the account's first issuer without
    /// `every_device_updated`.
    #[allow(clippy::too_many_arguments)]
    pub fn proxy_issuer_add(
        &self,
        agent: String,
        spec: ProxyIssuerSpecInput,
        proxy_base_version: u64,
        issuer_base_version: u64,
        shown_issuer: String,
        shown_proxy: String,
        every_device_updated: bool,
        shown_words: Option<String>,
    ) -> KlavResult<ProxyIssuerReportInfo> {
        let spec = issuer_spec(&spec);
        let shown = IssuerShown {
            issuer: agent_id(&shown_issuer)?,
            proxy: agent_id(&shown_proxy)?,
            proxy_base_version,
            issuer_base_version,
            words: shown_words.as_deref(),
        };
        self.writing(|u| {
            let report = self.runtime.block_on(async {
                let prepared =
                    Box::pin(u.prepare_issuer_add(&agent, &spec, PairingCheck::InPrompt)).await?;
                prepared.check_shown(&shown, every_device_updated)?;
                Box::pin(u.commit_issuer_change(prepared)).await
            })?;
            Ok(proxy_issuer::report_info(&report))
        })
    }

    /// Stops `agent` from starting sandboxes through the proxy (Face ID
    /// first). It only takes access away; running it again finishes a
    /// half-done one.
    pub fn proxy_issuer_remove(&self, agent: String) -> KlavResult<ProxyIssuerReportInfo> {
        self.writing(|u| {
            let report = self.runtime.block_on(async {
                let prepared = u.prepare_issuer_remove(&agent).await?;
                Box::pin(u.commit_issuer_change(prepared)).await
            })?;
            Ok(proxy_issuer::report_info(&report))
        })
    }

    /// The proxy's remote MCP servers with their tool rules, the local
    /// clients its grant names, and the account's MCP gateway switch (ADR
    /// 0049 §9). One is added with [`Self::proxy_grant`] and `spec.mcp`, and
    /// removed with [`Self::proxy_revoke`]. Never a value.
    pub fn mcp_servers(&self) -> KlavResult<McpServersInfo> {
        self.split_sync()?;
        self.polling(|u| {
            let status = self.runtime.block_on(u.proxy_status_after_sync())?;
            let gateway_on = self.runtime.block_on(u.mcp_gateway_state())?;
            let needs_update_warning = gateway_on == Some(false)
                && self
                    .runtime
                    .block_on(u.may_hold_older_than_mcp_gateway_after_sync());
            Ok(crate::mcp::mcp_servers_info(
                status,
                gateway_on,
                needs_update_warning,
            ))
        })
    }

    /// Turns the account's MCP gateway on (Face ID first), which nothing
    /// turns off: `every_device_updated` is the person's answer to
    /// `McpServersInfo.needs_update_warning`, checked again here.
    pub fn turn_mcp_gateway_on(&self, every_device_updated: bool) -> KlavResult<bool> {
        self.writing(|u| {
            match self.runtime.block_on(u.mcp_gateway_state())? {
                None => {
                    return Err(KlavError::invalid(
                        "this Klav server is older than the MCP gateway: update the server first",
                    ));
                }
                Some(true) => return Ok(true),
                Some(false) => {}
            }
            if !every_device_updated && self.runtime.block_on(u.may_hold_older_than_mcp_gateway()) {
                return Err(KlavError::invalid(OLDER_CLIENTS_MCP));
            }
            Ok(self.runtime.block_on(u.turn_mcp_gateway_on())?.mcp_gateway)
        })
    }
}
