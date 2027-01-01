//! Answering a request with an item or a proxy profile the person has (ADR
//! 0068 §8), for the card: what it offers, and the preview of what an answer
//! signs. Every check is `klav-client`'s; this only words it for the apps.

use klav_client::proxy_access::{
    ExistingItemChoice, ExistingProxyProfile, ProxyAccessView, ProxyIssuerChoice, SiteCheck,
};
use klav_client::proxy_admin::ProxyRuleView;
use klav_core::policy::Effect;

use crate::types::{
    ExistingProxyProfileItem, ExistingVaultItem, ProxyAccessPreview, ProxyIssuerChoiceItem,
    SiteCheckInfo,
};
use crate::{MAX_AGENT_TEXT, wire_name};

/// Longest item title or place shown.
const MAX_TITLE: usize = 120;

/// The methods that go through, those that ask first, and the paths, from
/// the rules that govern plain calls (a tool, tunnel or SQL rule governs
/// something else).
fn rule_lists(rules: &[ProxyRuleView]) -> [Vec<String>; 3] {
    let [mut allowed, mut asked, mut paths]: [Vec<String>; 3] = Default::default();
    for rule in rules {
        if !rule.mcp_tools.is_empty() || !rule.upgrades.is_empty() || !rule.sql_classes.is_empty() {
            continue;
        }
        match rule.effect {
            Effect::Allow => allowed.extend(rule.methods.iter().cloned()),
            Effect::Ask => asked.extend(rule.methods.iter().cloned()),
            Effect::Deny => continue,
        }
        paths.extend(rule.path_prefixes.iter().cloned());
    }
    for list in [&mut allowed, &mut asked, &mut paths] {
        list.sort();
        list.dedup();
    }
    // A call that one rule lets through and another asks for asks.
    allowed.retain(|m| !asked.contains(m));
    [allowed, asked, paths]
}

pub(crate) fn profile_item(p: ExistingProxyProfile) -> ExistingProxyProfileItem {
    let [allowed_methods, ask_methods, path_prefixes] = rule_lists(&p.rules);
    ExistingProxyProfileItem {
        name: p.name,
        item_id: p.item_id.to_string(),
        title: klav_core::text::shown(&p.title, MAX_TITLE),
        upstream: p.upstream,
        allowed_methods,
        ask_methods,
        path_prefixes,
        attachable: p.attachable,
        future_available: p.future_available,
        issuer_has: p.issuer_has,
    }
}

pub(crate) fn vault_item(i: ExistingItemChoice) -> ExistingVaultItem {
    ExistingVaultItem {
        item_id: i.item_id.to_string(),
        title: klav_core::text::shown(&i.title, MAX_TITLE),
        place: klav_core::text::shown(&i.place, MAX_TITLE),
        kind: wire_name(&i.kind),
    }
}

pub(crate) fn issuer_item(i: ProxyIssuerChoice) -> ProxyIssuerChoiceItem {
    ProxyIssuerChoiceItem {
        agent_id: i.agent_id.to_string(),
        name: klav_core::text::shown(&i.name, MAX_AGENT_TEXT),
        asking: i.asking,
        room: i.room,
        profiles: i.profiles,
    }
}

pub(crate) fn preview(view: &ProxyAccessView) -> ProxyAccessPreview {
    let [allowed_methods, ask_methods, path_prefixes] = rule_lists(&view.rules);
    let name = |n: &str| klav_core::text::shown(n, MAX_AGENT_TEXT);
    ProxyAccessPreview {
        proxy: name(&view.proxy),
        title: klav_core::text::shown(&view.title, MAX_TITLE),
        place: klav_core::text::shown(&view.place, MAX_TITLE),
        upstream: view.upstream.clone(),
        site: match view.site {
            SiteCheck::Matches => SiteCheckInfo::Matches,
            SiteCheck::Unknown => SiteCheckInfo::Unknown,
            SiteCheck::Other => SiteCheckInfo::Other,
        },
        profile: view.profile.clone(),
        existing: view.existing,
        allowed_methods,
        ask_methods,
        path_prefixes,
        sandbox: view.sandbox.as_deref().map(name),
        issuers: view.issuers.iter().map(|i| name(i)).collect(),
        base_version: view.base_version,
        first: view.first,
        pairing_words: view.pairing_code.clone(),
        needs_every_device_updated: view.needs_every_device_updated,
        warnings: view
            .warnings
            .iter()
            .map(|w| crate::grants::report_text(w))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(effect: Effect, methods: &[&str], paths: &[&str]) -> ProxyRuleView {
        ProxyRuleView {
            effect,
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            hosts: vec!["api.github.com".into()],
            path_prefixes: paths.iter().map(|p| (*p).to_owned()).collect(),
            mcp_tools: vec![],
            upgrades: vec![],
            sql_classes: vec![],
        }
    }

    /// A method in both lanes asks, and a refusal or a tunnel handshake is
    /// not something the profile lets through.
    #[test]
    fn the_card_says_what_the_profile_lets_through() {
        let mut tunnel = rule(Effect::Allow, &["CONNECT"], &["/tunnel"]);
        tunnel.upgrades = vec!["websocket".into()];
        let [allowed, asked, paths] = rule_lists(&[
            rule(Effect::Allow, &["GET", "DELETE"], &["/"]),
            rule(Effect::Ask, &["DELETE"], &["/"]),
            rule(Effect::Deny, &["PUT"], &["/admin"]),
            tunnel,
        ]);
        assert_eq!(allowed, ["GET"]);
        assert_eq!(asked, ["DELETE"]);
        assert_eq!(paths, ["/"]);
    }
}
