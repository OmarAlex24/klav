//! Structured validation of `ItemKind::OAuth` details (ADR 0059 §1).

use serde::{Deserialize, Serialize};

use super::item::{FieldKind, FieldValue, Item, ModelError};

/// OAuth2 grant type of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthGrantType {
    /// Refresh-token exchange (rotating or not).
    RefreshToken,
    /// Client-credentials exchange.
    ClientCredentials,
}

impl OAuthGrantType {
    /// Wire and stored text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::ClientCredentials => "client_credentials",
        }
    }

    /// Parses [`Self::as_str`].
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "refresh_token" => Self::RefreshToken,
            "client_credentials" => Self::ClientCredentials,
            _ => return None,
        })
    }
}

/// How the client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthTokenAuthMethod {
    /// `Authorization: Basic` client authentication.
    ClientSecretBasic,
    /// `client_secret` in the form body.
    ClientSecretPost,
    /// Public client (PKCE), no client secret.
    None,
}

impl OAuthTokenAuthMethod {
    /// Wire and stored text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::None => "none",
        }
    }

    /// Parses [`Self::as_str`].
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "client_secret_basic" => Self::ClientSecretBasic,
            "client_secret_post" => Self::ClientSecretPost,
            "none" => Self::None,
            _ => return None,
        })
    }

    /// Whether a client secret is required with this method.
    pub const fn uses_client_secret(self) -> bool {
        matches!(self, Self::ClientSecretBasic | Self::ClientSecretPost)
    }
}

/// A strictly parsed OAuth token endpoint (ADR 0059 §1–§2).
///
/// The text form is the canonical form: no userinfo, query, fragment,
/// whitespace, control characters, backslashes, IP literals, non-ASCII host
/// names or dot segments. `https` endpoints carry their normalized host,
/// port and canonical path; `bridge` endpoints carry strict bridge and
/// target names and a canonical path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthTokenUrl {
    /// `https://<ascii-normalized-host>[:<valid-port>]/<canonical-path>`.
    Https {
        /// Normalized ASCII host name, never an IP literal.
        host: String,
        /// TCP port (443 when omitted).
        port: u16,
        /// Canonical path, beginning with `/`.
        path: String,
    },
    /// `bridge://<bridge_name>/<target_name>/<canonical-path>`.
    Bridge {
        /// Bridge identifier, in the bridge-target grammar.
        bridge: String,
        /// Target identifier, in the bridge-target grammar.
        target: String,
        /// Canonical path, beginning with `/`.
        path: String,
    },
}

fn url_text_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 2048
        && text.is_ascii()
        && !text.chars().any(char::is_whitespace)
        && !text.chars().any(crate::text::is_hidden)
        && !text.contains('\\')
}

fn https_parts(rest: &str) -> Option<(String, u16, String)> {
    let slash = rest.find('/')?;
    let authority = &rest[..slash];
    let path = &rest[slash..];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            // One canonical endpoint text: the default port is omitted, and
            // no port carries leading zeros (`:0443` is not `:443`).
            if port == "443" || (port.len() > 1 && port.starts_with('0')) {
                return None;
            }
            let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
            (host, port)
        }
        None => (authority, 443),
    };
    if host.is_empty()
        || crate::policy::normalize_host(host).as_deref() != Some(host)
        || crate::policy::is_ip_literal(host)
        || !crate::policy::is_canonical_path(path)
    {
        return None;
    }
    Some((host.to_owned(), port, path.to_owned()))
}

/// Parses the one strict token endpoint form accepted for an OAuth item
/// and for a signed [`klav_proto`] OAuth profile. Both sides call this
/// same parser, so item validation and grant validation cannot diverge.
pub fn parse_oauth_token_url(text: &str) -> Option<OAuthTokenUrl> {
    if !url_text_ok(text) {
        return None;
    }
    if let Some(rest) = text.strip_prefix("https://") {
        let (host, port, path) = https_parts(rest)?;
        return Some(OAuthTokenUrl::Https { host, port, path });
    }
    let rest = text.strip_prefix("bridge://")?;
    let (bridge, rest) = rest.split_once('/')?;
    let (target, path) = rest.split_once('/')?;
    let path = format!("/{path}");
    if !crate::bridge::bridge_target_name_ok(bridge)
        || !crate::bridge::bridge_target_name_ok(target)
        || !crate::policy::is_canonical_path(&path)
    {
        return None;
    }
    Some(OAuthTokenUrl::Bridge {
        bridge: bridge.to_owned(),
        target: target.to_owned(),
        path,
    })
}

/// Whether `text` is a strict OAuth token endpoint.
pub fn validate_oauth_token_url(text: &str) -> bool {
    parse_oauth_token_url(text).is_some()
}

fn invalid(field: &str, reason: &'static str) -> ModelError {
    ModelError::InvalidFieldValue {
        field: field.to_owned(),
        reason,
    }
}

fn value<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.field(name).map(|f| match f.value() {
        FieldValue::Plain(text) => text.as_str(),
        FieldValue::Secret(secret) => secret.expose(),
        FieldValue::File(_) => "",
    })
}

fn required_text<'a>(item: &'a Item, name: &'static str) -> Result<&'a str, ModelError> {
    let field = item.field(name).ok_or(invalid(name, "required"))?;
    if field.kind() != FieldKind::Text {
        return Err(invalid(name, "must be a text field"));
    }
    match value(item, name) {
        Some(text) if !text.is_empty() => Ok(text),
        _ => Err(invalid(name, "required")),
    }
}

fn optional_text<'a>(item: &'a Item, name: &'static str) -> Result<Option<&'a str>, ModelError> {
    let Some(field) = item.field(name) else {
        return Ok(None);
    };
    if field.kind() != FieldKind::Text {
        return Err(invalid(name, "must be a text field"));
    }
    Ok(value(item, name).filter(|s| !s.is_empty()))
}

fn optional_secret<'a>(item: &'a Item, name: &'static str) -> Result<Option<&'a str>, ModelError> {
    let Some(field) = item.field(name) else {
        return Ok(None);
    };
    if field.kind() != FieldKind::Concealed {
        return Err(invalid(name, "must be a concealed secret field"));
    }
    Ok(value(item, name).filter(|s| !s.is_empty()))
}

fn hidden_or_long(text: &str, max: usize) -> bool {
    text.len() > max || text.chars().any(crate::text::is_hidden)
}

fn edge_whitespace_or_control(text: &str) -> bool {
    text.trim() != text || text.chars().any(char::is_control)
}

/// Validates the fixed structured fields of an `ItemKind::OAuth` item
/// (ADR 0059 §1): required fields, closed sets, the strict endpoint URL,
/// the refresh-token / client-credentials and token-auth conditionals, the
/// secret types and the `oauth_epoch` text form.
///
/// Empty conditional fields count as absent. This helper never exposes or
/// returns secret values; it only checks their presence and shape.
pub fn validate_oauth_details(item: &Item) -> Result<(), ModelError> {
    if item.kind() != super::item::ItemKind::OAuth {
        return Ok(());
    }
    let provider = required_text(item, "provider")?;
    if hidden_or_long(provider, 64)
        || !provider.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && matches!(b, b'-' | b'_'))
        })
    {
        return Err(invalid(
            "provider",
            "1–64 of a-z, 0-9, - or _, starting with a letter or digit",
        ));
    }
    let grant = required_text(item, "grant_type").and_then(|text| {
        OAuthGrantType::parse(text).ok_or(invalid("grant_type", "unknown grant type"))
    })?;
    let token_url = required_text(item, "token_url")?;
    if !validate_oauth_token_url(token_url) {
        return Err(invalid(
            "token_url",
            "must be a strict https:// or bridge:// endpoint",
        ));
    }
    if let Some(authorize_url) = optional_text(item, "authorize_url")? {
        match parse_oauth_token_url(authorize_url) {
            Some(OAuthTokenUrl::Https { .. }) => {}
            _ => {
                return Err(invalid(
                    "authorize_url",
                    "must be a strict https:// endpoint",
                ));
            }
        }
    }
    let client_id = required_text(item, "client_id")?;
    if hidden_or_long(client_id, 512) || edge_whitespace_or_control(client_id) {
        return Err(invalid(
            "client_id",
            "at most 512 bytes, without hidden or control characters or whitespace around it",
        ));
    }
    let method = required_text(item, "token_auth_method").and_then(|text| {
        OAuthTokenAuthMethod::parse(text)
            .ok_or(invalid("token_auth_method", "unknown token auth method"))
    })?;
    if method == OAuthTokenAuthMethod::None && grant == OAuthGrantType::ClientCredentials {
        return Err(invalid(
            "token_auth_method",
            "client_credentials requires a client secret method",
        ));
    }

    let client_secret = optional_secret(item, "client_secret")?;
    match (method.uses_client_secret(), client_secret) {
        (true, None) => {
            return Err(invalid(
                "client_secret",
                "required by this token auth method",
            ));
        }
        (true, Some(secret)) => {
            if secret.trim().is_empty() {
                return Err(invalid("client_secret", "must not be whitespace-only"));
            }
            if edge_whitespace_or_control(secret) {
                return Err(invalid(
                    "client_secret",
                    "no leading or trailing whitespace and no control characters",
                ));
            }
        }
        (false, Some(_)) => {
            return Err(invalid(
                "client_secret",
                "forbidden when token_auth_method is none",
            ));
        }
        _ => {}
    }

    let refresh_token = optional_secret(item, "refresh_token")?;
    match grant {
        OAuthGrantType::RefreshToken => {
            let Some(token) = refresh_token else {
                return Err(invalid("refresh_token", "required for refresh_token"));
            };
            if token.trim().is_empty() {
                return Err(invalid("refresh_token", "must not be whitespace-only"));
            }
            if edge_whitespace_or_control(token) {
                return Err(invalid(
                    "refresh_token",
                    "no leading or trailing whitespace and no control characters",
                ));
            }
        }
        OAuthGrantType::ClientCredentials if refresh_token.is_some() => {
            return Err(invalid("refresh_token", "forbidden for client_credentials"));
        }
        _ => {}
    }
    let epoch = optional_text(item, "oauth_epoch")?;
    match grant {
        OAuthGrantType::RefreshToken => {
            let Some(epoch) = epoch else {
                return Err(invalid("oauth_epoch", "required for refresh_token"));
            };
            if !crate::crypto::oauth::oauth_epoch_ok(epoch) {
                return Err(invalid(
                    "oauth_epoch",
                    "32 lowercase hexadecimal characters",
                ));
            }
        }
        OAuthGrantType::ClientCredentials if epoch.is_some() => {
            return Err(invalid("oauth_epoch", "forbidden for client_credentials"));
        }
        _ => {}
    }
    if let Some(scopes) = optional_text(item, "scopes")?
        && hidden_or_long(scopes, 1024)
    {
        return Err(invalid(
            "scopes",
            "at most 1024 bytes, without hidden characters",
        ));
    }
    // An OAuth grant never becomes a static password or a TOTP seed: those
    // stray fields would make the item look usable outside its OAuth flow.
    for stray in ["password", "totp"] {
        if item.field(stray).is_some() {
            return Err(invalid(stray, "not allowed on an OAuth item"));
        }
    }
    for field in item.fields() {
        if matches!(field.kind(), FieldKind::Password | FieldKind::Totp) {
            return Err(invalid(
                field.name(),
                "password and TOTP fields are not allowed on an OAuth item",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::item::ItemKind;

    fn oauth_item(grant_type: &str) -> Item {
        let mut item = Item::from_template(ItemKind::OAuth, "Boat").expect("template");
        for (name, value) in [
            ("provider", "boat"),
            ("grant_type", grant_type),
            ("token_url", "https://boat.dev/oauth/token"),
            ("authorize_url", "https://boat.dev/oauth/authorize"),
            ("client_id", "client"),
            ("client_secret", "secret"),
            ("refresh_token", "refresh"),
            ("oauth_epoch", "0123456789abcdef0123456789abcdef"),
            ("scopes", "sandboxes:write"),
            ("token_auth_method", "client_secret_post"),
        ] {
            item.field_mut(name)
                .expect("field")
                .set_value(value)
                .expect("value");
        }
        item
    }

    fn client_credentials_item() -> Item {
        let mut item = oauth_item("client_credentials");
        item.field_mut("refresh_token")
            .expect("field")
            .set_value("")
            .expect("value");
        item.field_mut("oauth_epoch")
            .expect("field")
            .set_value("")
            .expect("value");
        item
    }

    #[test]
    fn validates_refresh_token_items() {
        assert_eq!(validate_oauth_details(&oauth_item("refresh_token")), Ok(()));
    }

    #[test]
    fn strict_token_urls_are_the_only_accepted_ones() {
        for good in [
            "https://boat.dev/api/v1/oauth/token",
            "https://boat.dev:444/api/v1/oauth/token",
            "https://xn--80a.xn--p1ai/token",
            "bridge://lan/idp/token",
            "bridge://lan/idp/",
        ] {
            assert!(parse_oauth_token_url(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "https://",
            "https:///token",
            "https://user:pw@boat.dev/token",
            "https://backboard.railway.app@evil/token",
            "https://boat.dev/token#frag",
            "https://boat.dev/token?query",
            "https://boat.dev /token",
            "https://boat.dev/a\\b",
            "https://127.0.0.1/token",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/token",
            "https://boat.dev:99999/token",
            "https://boat.dev:0/token",
            "https://boat.dev:443/token",
            "https://boat.dev:00000443/token",
            "https://boat.dev:08443/token",
            "https://boat.dev/a/../token",
            "https://boat.dev/a//token",
            "https://boat.dev/..",
            "https://bоat.dev/token", // Cyrillic о.
            "https://BOAT.dev/token",
            "https://boat.dev./token",
            "bridge://lan/idp/token?x",
            "bridge://lan//token",
            "bridge:///idp/token",
            "bridge://lan/idp/../token",
        ] {
            assert!(parse_oauth_token_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn enforces_conditionals_closed_sets_and_secret_types() {
        let mut item = client_credentials_item();
        assert_eq!(validate_oauth_details(&item), Ok(()));
        item.field_mut("token_auth_method")
            .expect("field")
            .set_value("none")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());

        let mut item = oauth_item("refresh_token");
        item.field_mut("client_secret")
            .expect("field")
            .set_value("")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());
        item.field_mut("token_auth_method")
            .expect("field")
            .set_value("none")
            .expect("value");
        assert_eq!(validate_oauth_details(&item), Ok(()));
        item.field_mut("client_secret")
            .expect("field")
            .set_value("secret")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());
    }

    #[test]
    fn rejects_whitespace_control_and_type_tricks() {
        for (field, value) in [
            ("refresh_token", " refresh"),
            ("refresh_token", "refresh "),
            ("refresh_token", "re\nfresh"),
            ("refresh_token", "   "),
            ("client_secret", "   "),
            ("client_secret", " secret"),
            ("client_secret", "secret\u{a0}"),
            ("client_secret", "sec\nret"),
            ("client_id", " client"),
            ("client_id", "client\u{a0}"),
            ("client_id", "cli\nent"),
            ("oauth_epoch", "ZZ3456789abcdef0123456789abcdef"),
            ("oauth_epoch", ""),
            ("token_url", "https://user:pw@boat.dev/token"),
            ("authorize_url", "bridge://lan/idp/authorize"),
        ] {
            let mut item = oauth_item("refresh_token");
            item.field_mut(field)
                .expect("field")
                .set_value(value)
                .expect("value");
            assert!(validate_oauth_details(&item).is_err(), "{field}={value:?}");
        }
        let mut item = oauth_item("client_credentials");
        item.field_mut("refresh_token")
            .expect("field")
            .set_value("")
            .expect("value");
        item.field_mut("oauth_epoch")
            .expect("field")
            .set_value("")
            .expect("value");
        assert_eq!(validate_oauth_details(&item), Ok(()));
        item.field_mut("refresh_token")
            .expect("field")
            .set_value(" ")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());

        for (name, kind, value) in [
            ("password", FieldKind::Password, "static-password"),
            ("totp", FieldKind::Totp, "JBSWY3DPEHPK3PXP"),
            ("other_password", FieldKind::Password, "static-password"),
            ("other_totp", FieldKind::Totp, "JBSWY3DPEHPK3PXP"),
        ] {
            let mut item = oauth_item("refresh_token");
            item.add_field(crate::model::item::Field::new(name, "", kind, value).expect("field"))
                .expect("add field");
            assert!(validate_oauth_details(&item).is_err(), "stray {name}");
        }
    }
}
