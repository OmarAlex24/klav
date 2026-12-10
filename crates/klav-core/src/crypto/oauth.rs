//! OAuth2 token state (ADR 0059 §3.2, spec §3) and PKCE helpers.
//!
//! A rotating provider's newest refresh token is kept in a companion blob of
//! kind `0x17`, sealed under the item key and bound to the item's
//! `oauth_epoch` and sequence number. Access tokens never enter this blob.

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::context::ItemContext;
use super::encoding::{Kind, Tuple};
use super::keys::{ItemKey, sealed::Sealed};
use super::{CryptoError, aead, random};

/// AAD label of an OAuth token-state blob (spec §2.3).
pub const LABEL_TOKEN_STATE: &str = "klav/v1/oauth/token-state";
/// Largest plaintext of a token-state blob.
pub const MAX_TOKEN_STATE: usize = 16 * 1024;
/// Bytes of an `oauth_epoch`.
pub const OAUTH_EPOCH_LEN: usize = 16;
/// XChaCha20-Poly1305 envelope overhead: header, nonce and tag.
pub const TOKEN_STATE_BLOB_OVERHEAD: usize = 2 + aead::NONCE_LEN + aead::TAG_LEN;

/// Whether `text` is an `oauth_epoch`: 32 lowercase hexadecimal characters.
pub fn oauth_epoch_ok(text: &str) -> bool {
    text.len() == OAUTH_EPOCH_LEN * 2
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses the lowercase hexadecimal text form of an `oauth_epoch`.
pub fn parse_oauth_epoch(text: &str) -> Option<[u8; OAUTH_EPOCH_LEN]> {
    if !oauth_epoch_ok(text) {
        return None;
    }
    let bytes = HEXLOWER.decode(text.as_bytes()).ok()?;
    bytes.try_into().ok()
}

/// The lowercase hexadecimal text form of an `oauth_epoch`.
pub fn oauth_epoch_text(epoch: &[u8; OAUTH_EPOCH_LEN]) -> String {
    HEXLOWER.encode(epoch)
}

pub(crate) fn token_state_tuple(
    ctx: &ItemContext,
    oauth_epoch: &[u8; OAUTH_EPOCH_LEN],
    seq: u64,
) -> Tuple {
    let mut t = Tuple::new(LABEL_TOKEN_STATE);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(ctx.project.as_bytes())
        .push(ctx.item.as_bytes())
        .push(oauth_epoch)
        .push_u64(seq);
    t
}

/// The exact AAD of a token-state blob (test vectors).
pub fn token_state_aad(
    ctx: &ItemContext,
    oauth_epoch: &[u8; OAUTH_EPOCH_LEN],
    seq: u64,
) -> Vec<u8> {
    super::encoding::aad(
        &Kind::OAuthTokenState.header(),
        &token_state_tuple(ctx, oauth_epoch, seq),
    )
}

/// Plaintext of a token-state blob. Not `Debug`, not `Display`, not `Clone`:
/// `refresh_token` is a secret.
pub struct OAuthTokenState {
    refresh_token: SecretBox<String>,
    rotated_at_ms: u64,
    scopes: Option<String>,
}

fn refresh_token_shape_ok(text: &str) -> bool {
    !text.is_empty()
        && !text.trim().is_empty()
        && text.trim() == text
        && !text.chars().any(char::is_control)
}

impl OAuthTokenState {
    /// Builds a token state. The refresh token must not be empty, whitespace
    /// at an edge or control-character-bearing: every state this type seals
    /// can be opened again.
    pub fn new(
        refresh_token: impl Into<String>,
        rotated_at_ms: u64,
        scopes: Option<String>,
    ) -> Result<Self, CryptoError> {
        let refresh_token = refresh_token.into();
        if !refresh_token_shape_ok(&refresh_token) {
            return Err(CryptoError::Malformed(
                "OAuth refresh token has whitespace or control characters",
            ));
        }
        Ok(Self {
            refresh_token: SecretBox::new(Box::new(refresh_token)),
            rotated_at_ms,
            scopes,
        })
    }

    /// The refresh token. Callers must not log or display it.
    pub fn refresh_token(&self) -> &str {
        self.refresh_token.expose_secret()
    }

    /// When the provider rotated the token (Unix ms).
    pub const fn rotated_at_ms(&self) -> u64 {
        self.rotated_at_ms
    }

    /// The scopes the provider returned, if any.
    pub fn scopes(&self) -> Option<&str> {
        self.scopes.as_deref()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTokenState {
    v: u32,
    refresh_token: String,
    rotated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scopes: Option<String>,
}

impl Drop for RawTokenState {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
        self.scopes.zeroize();
    }
}

fn plaintext(state: &OAuthTokenState) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let raw = RawTokenState {
        v: 1,
        refresh_token: state.refresh_token().to_owned(),
        rotated_at_ms: state.rotated_at_ms,
        scopes: state.scopes.clone(),
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&raw)
            .map_err(|_| CryptoError::Malformed("OAuth token state serialization"))?,
    );
    if bytes.len() > MAX_TOKEN_STATE {
        return Err(CryptoError::Malformed("OAuth token state over 16 KiB"));
    }
    Ok(bytes)
}

fn parse_plaintext(bytes: &[u8]) -> Result<OAuthTokenState, CryptoError> {
    if bytes.len() > MAX_TOKEN_STATE {
        return Err(CryptoError::Malformed("OAuth token state over 16 KiB"));
    }
    if !bytes
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| b == b'{')
    {
        return Err(CryptoError::Malformed(
            "OAuth token state is not a JSON object",
        ));
    }
    let mut raw: RawTokenState = serde_json::from_slice(bytes)
        .map_err(|_| CryptoError::Malformed("invalid OAuth token state JSON"))?;
    if raw.v != 1 {
        return u8::try_from(raw.v).map_or_else(
            |_| {
                Err(CryptoError::Malformed(
                    "unsupported OAuth token state version",
                ))
            },
            |v| Err(CryptoError::UnsupportedVersion(v)),
        );
    }
    if !refresh_token_shape_ok(&raw.refresh_token) {
        return Err(CryptoError::Malformed(
            "OAuth refresh token has whitespace or control characters",
        ));
    }
    OAuthTokenState::new(
        std::mem::take(&mut raw.refresh_token),
        raw.rotated_at_ms,
        raw.scopes.take(),
    )
}

/// Seals a token state as blob kind `0x17` for `(oauth_epoch, seq)`.
pub fn seal_token_state(
    key: &ItemKey,
    ctx: &ItemContext,
    oauth_epoch: &[u8; OAUTH_EPOCH_LEN],
    seq: u64,
    state: &OAuthTokenState,
) -> Result<Vec<u8>, CryptoError> {
    let plaintext = plaintext(state)?;
    Ok(aead::seal(
        key.secret_bytes(),
        Kind::OAuthTokenState,
        &token_state_tuple(ctx, oauth_epoch, seq),
        &plaintext,
    ))
}

#[cfg(test)]
pub(crate) fn seal_token_state_with_nonce(
    key: &ItemKey,
    ctx: &ItemContext,
    oauth_epoch: &[u8; OAUTH_EPOCH_LEN],
    seq: u64,
    nonce: &[u8; aead::NONCE_LEN],
    state: &OAuthTokenState,
) -> Result<Vec<u8>, CryptoError> {
    let plaintext = plaintext(state)?;
    Ok(aead::seal_with_nonce(
        key.secret_bytes(),
        Kind::OAuthTokenState,
        &token_state_tuple(ctx, oauth_epoch, seq),
        nonce,
        &plaintext,
    ))
}

/// Opens a blob kind `0x17` for exactly `(ctx, oauth_epoch, seq)`. Any other
/// account, vault, project, item, epoch or sequence fails authentication.
pub fn open_token_state(
    key: &ItemKey,
    ctx: &ItemContext,
    oauth_epoch: &[u8; OAUTH_EPOCH_LEN],
    seq: u64,
    blob: &[u8],
) -> Result<OAuthTokenState, CryptoError> {
    if blob.len() > TOKEN_STATE_BLOB_OVERHEAD + MAX_TOKEN_STATE {
        return Err(CryptoError::Malformed("OAuth token state over 16 KiB"));
    }
    let plaintext = aead::open(
        key.secret_bytes(),
        Kind::OAuthTokenState,
        &token_state_tuple(ctx, oauth_epoch, seq),
        blob,
    )?;
    parse_plaintext(&plaintext)
}

// ------------------------------------------------------------- PKCE --------

/// Shortest RFC 7636 verifier.
pub const MIN_PKCE_VERIFIER_LEN: usize = 43;
/// Longest RFC 7636 verifier.
pub const MAX_PKCE_VERIFIER_LEN: usize = 128;

fn pkce_char_ok(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Whether `text` is a valid RFC 7636 verifier: 43–128 unreserved characters.
pub fn pkce_verifier_ok(text: &str) -> bool {
    (MIN_PKCE_VERIFIER_LEN..=MAX_PKCE_VERIFIER_LEN).contains(&text.len())
        && text.bytes().all(pkce_char_ok)
}

/// A PKCE verifier. Not `Debug`, not `Display`, not `Clone`.
pub struct PkceVerifier(SecretBox<String>);

impl PkceVerifier {
    /// Generates a verifier: 32 random bytes as 43 base64url characters.
    pub fn generate() -> Self {
        Self(SecretBox::new(Box::new(
            BASE64URL_NOPAD.encode(&random::array::<32>()),
        )))
    }

    /// Wraps an existing verifier after checking the RFC 7636 grammar.
    pub fn new(text: impl Into<String>) -> Result<Self, CryptoError> {
        let text = text.into();
        if !pkce_verifier_ok(&text) {
            return Err(CryptoError::Malformed("invalid PKCE verifier"));
        }
        Ok(Self(SecretBox::new(Box::new(text))))
    }

    /// The verifier. Callers must not log or display it.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// Its RFC 7636 `S256` challenge: `BASE64URL-NOPAD(SHA256(verifier))`.
    pub fn s256_challenge(&self) -> String {
        s256_challenge(self)
    }
}

/// The RFC 7636 `S256` challenge of a validated verifier. Taking
/// [`PkceVerifier`] rather than text makes an ungrammatical verifier
/// unhashable.
pub fn s256_challenge(verifier: &PkceVerifier) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(verifier.expose().as_bytes()))
}

/// Generates an OAuth `state`: 32 random bytes as 43 base64url characters.
pub fn generate_oauth_state() -> String {
    BASE64URL_NOPAD.encode(&random::array::<32>())
}

fn state_shape_ok(text: &str) -> bool {
    text.len() >= 32
        && text.is_ascii()
        && !text
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

/// Constant-time equality for OAuth `state` values. Empty, short or
/// malformed states never match, not even themselves.
pub fn state_eq(expected: &str, received: &str) -> bool {
    state_shape_ok(expected)
        && state_shape_ok(received)
        && bool::from(expected.as_bytes().ct_eq(received.as_bytes()))
}

#[cfg(test)]
mod tests {
    static_assertions::assert_not_impl_any!(OAuthTokenState: std::fmt::Debug, std::fmt::Display, Clone);
    static_assertions::assert_not_impl_any!(PkceVerifier: std::fmt::Debug, std::fmt::Display, Clone);

    use super::*;
    use crate::ids::{AccountId, ItemId, ProjectId, VaultId};

    fn ctx() -> ItemContext {
        ItemContext {
            account: AccountId::from_bytes([1; 16]),
            vault: VaultId::from_bytes([2; 16]),
            project: ProjectId::from_bytes([3; 16]),
            item: ItemId::from_bytes([4; 16]),
        }
    }

    #[test]
    fn token_state_roundtrip_and_aad_binding() {
        let key = ItemKey::generate();
        let epoch = [9; 16];
        let state = OAuthTokenState::new("refresh", 123, Some("scope".into())).expect("state");
        let blob = seal_token_state(&key, &ctx(), &epoch, 7, &state).expect("seal");
        let opened = open_token_state(&key, &ctx(), &epoch, 7, &blob).expect("open");
        assert_eq!(opened.refresh_token(), "refresh");
        assert_eq!(opened.rotated_at_ms(), 123);
        assert_eq!(opened.scopes(), Some("scope"));
        for (field, value) in [
            ("account", 0usize),
            ("vault", 1),
            ("project", 2),
            ("item", 3),
        ] {
            let mut wrong = ctx();
            let bytes = match field {
                "account" => wrong.account.as_bytes(),
                "vault" => wrong.vault.as_bytes(),
                "project" => wrong.project.as_bytes(),
                _ => wrong.item.as_bytes(),
            };
            let mut mutated = *bytes;
            mutated[0] ^= 1;
            match value {
                0 => wrong.account = AccountId::from_bytes(mutated),
                1 => wrong.vault = VaultId::from_bytes(mutated),
                2 => wrong.project = ProjectId::from_bytes(mutated),
                _ => wrong.item = ItemId::from_bytes(mutated),
            }
            assert!(open_token_state(&key, &wrong, &epoch, 7, &blob).is_err());
        }
        let mut wrong_epoch = epoch;
        wrong_epoch[0] ^= 1;
        assert!(open_token_state(&key, &ctx(), &wrong_epoch, 7, &blob).is_err());
        assert!(open_token_state(&key, &ctx(), &epoch, 8, &blob).is_err());
    }

    #[test]
    fn token_state_rejects_bad_plaintext_and_size() {
        let key = ItemKey::generate();
        let epoch = [9; 16];
        for json in [
            br#"[1,"x",1]"#.as_slice(),
            br#"{"v":257,"refresh_token":"x","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":2,"refresh_token":"x","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":1,"refresh_token":"","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":1,"refresh_token":" x","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":1,"refresh_token":"x ","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":1,"refresh_token":"x\u0000y","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":1,"refresh_token":"x\ny","rotated_at_ms":1}"#.as_slice(),
            br#"{"v":1,"refresh_token":"x","rotated_at_ms":1,"extra":true}"#.as_slice(),
        ] {
            let blob = aead::seal(
                key.secret_bytes(),
                Kind::OAuthTokenState,
                &token_state_tuple(&ctx(), &epoch, 1),
                json,
            );
            assert!(open_token_state(&key, &ctx(), &epoch, 1, &blob).is_err());
        }
        assert!(
            open_token_state(
                &key,
                &ctx(),
                &epoch,
                1,
                &[0u8; TOKEN_STATE_BLOB_OVERHEAD + MAX_TOKEN_STATE + 1]
            )
            .is_err()
        );
    }

    #[test]
    fn token_state_enforces_the_plaintext_size_boundary_on_seal() {
        let key = ItemKey::generate();
        let epoch = [9; 16];
        let fixed = r#"{"v":1,"refresh_token":"","rotated_at_ms":1}"#.len();
        let exact = "x".repeat(MAX_TOKEN_STATE - fixed);
        let state = OAuthTokenState::new(exact, 1, None).expect("state");
        assert!(seal_token_state(&key, &ctx(), &epoch, 1, &state).is_ok());
        let over = "x".repeat(MAX_TOKEN_STATE - fixed + 1);
        let state = OAuthTokenState::new(over, 1, None).expect("state");
        assert!(seal_token_state(&key, &ctx(), &epoch, 1, &state).is_err());
    }

    #[test]
    fn token_state_constructor_rejects_tokens_it_cannot_open() {
        for token in ["", " ", " x", "x ", "x\ny", "x\u{0}y"] {
            assert!(OAuthTokenState::new(token, 1, None).is_err(), "{token:?}");
        }
    }

    #[test]
    fn rfc7636_appendix_b_vector() {
        let verifier = PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
            .expect("valid verifier");
        assert_eq!(
            s256_challenge(&verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(pkce_verifier_ok(verifier.expose()));
        let state = "s".repeat(32);
        assert!(state_eq(&state, &state));
        assert!(!state_eq(&state, &"t".repeat(32)));
        for (a, b) in [
            ("", ""),
            ("short", "short"),
            (
                "has space".repeat(8).as_str(),
                "has space".repeat(8).as_str(),
            ),
        ] {
            assert!(!state_eq(a, b));
        }
        let generated = generate_oauth_state();
        assert_eq!(generated.len(), 43);
        assert!(state_eq(&generated, &generated));
    }

    #[test]
    fn generated_verifier_has_the_rfc_shape() {
        let verifier = PkceVerifier::generate();
        assert!(pkce_verifier_ok(verifier.expose()));
        assert_eq!(verifier.expose().len(), 43);
    }
}
