//! Structured validation of `ItemKind::OAuth` details (ADR 0059 §1).

use super::item::{FieldValue, Item, ModelError};

/// OAuth2 grant type of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

fn required<'a>(item: &'a Item, name: &'static str) -> Result<&'a str, ModelError> {
    match value(item, name) {
        Some(text) if !text.is_empty() => Ok(text),
        _ => Err(invalid(name, "required")),
    }
}

fn hidden_or_long(text: &str, max: usize) -> bool {
    text.len() > max || text.chars().any(crate::text::is_hidden)
}

/// Validates the fixed structured fields of an `ItemKind::OAuth` item
/// (ADR 0059 §1): required fields, closed sets, the refresh-token /
/// client-credentials conditionals and the `oauth_epoch` text form.
///
/// Empty conditional fields count as absent. This helper never exposes or
/// returns secret values; it only checks their presence and shape.
pub fn validate_oauth_details(item: &Item) -> Result<(), ModelError> {
    if item.kind() != super::item::ItemKind::OAuth {
        return Ok(());
    }
    let provider = required(item, "provider")?;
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
    let grant = required(item, "grant_type").and_then(|text| {
        OAuthGrantType::parse(text).ok_or(invalid("grant_type", "unknown grant type"))
    })?;
    let token_url = required(item, "token_url")?;
    if hidden_or_long(token_url, 2048)
        || !(token_url.starts_with("https://") || token_url.starts_with("bridge://"))
    {
        return Err(invalid(
            "token_url",
            "must be an https:// or bridge:// endpoint",
        ));
    }
    if let Some(authorize_url) = value(item, "authorize_url")
        && !authorize_url.is_empty()
        && (hidden_or_long(authorize_url, 2048) || !authorize_url.starts_with("https://"))
    {
        return Err(invalid("authorize_url", "must be an https:// endpoint"));
    }
    let client_id = required(item, "client_id")?;
    if hidden_or_long(client_id, 512) {
        return Err(invalid(
            "client_id",
            "at most 512 bytes, without hidden characters",
        ));
    }
    let client_secret = value(item, "client_secret").filter(|s| !s.is_empty());
    if grant == OAuthGrantType::ClientCredentials && client_secret.is_none() {
        return Err(invalid("client_secret", "required for client_credentials"));
    }
    let refresh_token = value(item, "refresh_token").filter(|s| !s.is_empty());
    match grant {
        OAuthGrantType::RefreshToken if refresh_token.is_none() => {
            return Err(invalid("refresh_token", "required for refresh_token"));
        }
        OAuthGrantType::ClientCredentials if refresh_token.is_some() => {
            return Err(invalid("refresh_token", "forbidden for client_credentials"));
        }
        _ => {}
    }
    let epoch = value(item, "oauth_epoch").filter(|s| !s.is_empty());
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
    if let Some(scopes) = value(item, "scopes")
        && hidden_or_long(scopes, 1024)
    {
        return Err(invalid(
            "scopes",
            "at most 1024 bytes, without hidden characters",
        ));
    }
    let method = required(item, "token_auth_method")?;
    if OAuthTokenAuthMethod::parse(method).is_none() {
        return Err(invalid("token_auth_method", "unknown token auth method"));
    }
    if method == "none" && grant == OAuthGrantType::ClientCredentials {
        return Err(invalid(
            "token_auth_method",
            "client_credentials requires a client secret method",
        ));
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

    #[test]
    fn validates_refresh_token_items() {
        assert_eq!(validate_oauth_details(&oauth_item("refresh_token")), Ok(()));
    }

    #[test]
    fn enforces_conditionals_and_closed_sets() {
        let mut item = oauth_item("client_credentials");
        assert!(validate_oauth_details(&item).is_err());
        item.field_mut("refresh_token")
            .expect("field")
            .set_value("")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());
        item.field_mut("oauth_epoch")
            .expect("field")
            .set_value("")
            .expect("value");
        assert_eq!(validate_oauth_details(&item), Ok(()));
        item.field_mut("grant_type")
            .expect("field")
            .set_value("password")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());
        item.field_mut("grant_type")
            .expect("field")
            .set_value("client_credentials")
            .expect("value");
        item.field_mut("token_auth_method")
            .expect("field")
            .set_value("none")
            .expect("value");
        assert!(validate_oauth_details(&item).is_err());
    }
}
