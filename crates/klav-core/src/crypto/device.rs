//! Adding a device with a QR code (ADR 0029, spec §16).
//!
//! The offer (`kind = 0x08`) is public: it carries no secret. The package
//! (`kind = 0x22`) is sealed with HPKE in `base` mode to the new device's
//! ephemeral X25519 key and carries the account Secret Key, so the payload
//! type is zeroized, never `Debug`, never `Display` and never `Clone`.

use std::borrow::Cow;

use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use hpke::Deserializable;
use hpke::rand_core::CryptoRng;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::encoding::{FORMAT_VERSION_V1, Kind, Tuple, strip_header};
use super::identity::{IdentityKeyPair, PublicIdentity, x25519_keypair};
use super::secret_key::SecretKey;
use super::share::{ENC_LEN, hpke_open, hpke_seal};
use super::sign::{self, SIGNATURE_LEN, Signature};
use super::{CryptoError, agent, random};
use crate::ids::{AccountId, DeviceId};

/// Label of the slot/claim digest derived from a fetch key.
pub const LABEL_LINK_ID: &str = "klav/v1/link/id";
/// Label of the server digest carried by a mode A offer.
pub const LABEL_SERVER: &str = "klav/v1/link/server";
/// Label of the digest from which the six verification words are read.
pub const LABEL_WORDS: &str = "klav/v1/link/words";
/// HPKE `info` label of a sealed device-link package.
pub const LABEL_PAYLOAD: &str = "klav/v1/link/payload";
/// Signature label of the account's device-link approval.
pub const LABEL_DEVICE_LINK_SIGNATURE: &str = "klav/v1/sig/device-link";

/// Length of a link slot ID.
pub const LINK_ID_LEN: usize = 16;
/// Length of the key that collects a package once.
pub const FETCH_KEY_LEN: usize = 32;
/// Length of the server digest in a mode A offer.
pub const SERVER_HASH_LEN: usize = 8;
/// Length of the nonce that binds mode B words to the QR code that was seen.
pub const QR_NONCE_LEN: usize = 16;
/// Length of an ephemeral X25519 public key.
pub const EPHEMERAL_PUBLIC_KEY_LEN: usize = 32;
/// Mode byte of an offer shown by the new device.
pub const MODE_A_BYTE: u8 = b'A';
/// Mode byte of an offer shown by the signed-in device.
pub const MODE_B_BYTE: u8 = b'B';
/// Exact length of a binary mode A offer.
pub const OFFER_A_LEN: usize = 59;
/// Fixed part of a binary mode B offer, before the server URL.
pub const OFFER_B_FIXED_LEN: usize = 39;
/// Longest canonical server URL in an offer or package, in bytes.
pub const MAX_SERVER_URL_LEN: usize = 2048;
const MAX_OFFER_BINARY_LEN: usize = OFFER_B_FIXED_LEN + MAX_SERVER_URL_LEN;
const MAX_OFFER_TEXT_LEN: usize = 4 + (MAX_OFFER_BINARY_LEN * 8).div_ceil(5);
/// Longest JSON plaintext of a package, in bytes.
pub const MAX_PAYLOAD_PLAINTEXT_LEN: usize = 4096;
/// Fixed overhead of a package blob: header(2) ‖ enc(32) ‖ tag(16).
pub const PAYLOAD_BLOB_OVERHEAD: usize = 2 + ENC_LEN + 16;
/// Longest package blob accepted.
pub const MAX_PAYLOAD_BLOB_LEN: usize = PAYLOAD_BLOB_OVERHEAD + MAX_PAYLOAD_PLAINTEXT_LEN;
/// Prefix of the text form of an offer.
pub const OFFER_TEXT_PREFIX: &str = "KD1-";
/// Version of the JSON document inside a package.
pub const PAYLOAD_FORMAT_VERSION: u32 = 1;

/// A link slot ID (16 bytes). In mode A it is derived from the fetch key;
/// in mode B it is random.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkId([u8; LINK_ID_LEN]);

impl LinkId {
    /// Generates a random slot ID (mode B).
    pub fn generate() -> Self {
        Self(random::array())
    }

    /// Builds an ID from its bytes.
    pub const fn from_bytes(bytes: [u8; LINK_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; LINK_ID_LEN] {
        &self.0
    }

    /// Canonical base64url text, as inside the package JSON.
    pub fn to_base64url(&self) -> String {
        BASE64URL_NOPAD.encode(&self.0)
    }

    /// Parses the canonical base64url form of exactly 16 bytes.
    pub fn from_base64url(text: &str) -> Result<Self, CryptoError> {
        Ok(Self(b64_decode::<LINK_ID_LEN>(
            text,
            "device link id encoding",
        )?))
    }
}
impl Serialize for LinkId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64url())
    }
}

impl<'de> Deserialize<'de> for LinkId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Cow::<'de, str>::deserialize(deserializer)?;
        Self::from_base64url(&text).map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for LinkId {
    type Err = CryptoError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_base64url(text)
    }
}

impl std::fmt::Display for LinkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64url())
    }
}

/// The one-time key that collects a package. It stays on the new device
/// until the claim request; treat it as a secret until then.
pub struct FetchKey(SecretBox<[u8; FETCH_KEY_LEN]>);

impl FetchKey {
    /// Generates a fresh fetch key from the OS CSPRNG.
    pub fn generate() -> Self {
        Self(SecretBox::init_with_mut(|k: &mut [u8; FETCH_KEY_LEN]| {
            random::fill(k)
        }))
    }

    /// Builds a fetch key from the bytes presented in a claim request.
    /// Treat them as secret until the single use they are for.
    pub fn from_bytes(bytes: [u8; FETCH_KEY_LEN]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    /// The bytes to present in the single claim request. Never log them.
    pub fn as_bytes(&self) -> &[u8; FETCH_KEY_LEN] {
        self.0.expose_secret()
    }
}

/// `SHA-256(tuple("klav/v1/link/id", fetch_key))[0..16]`: the slot ID of
/// mode A, also sent as `claim_hash` by the new device in mode B.
pub fn link_id_from_fetch_key(fetch_key: &FetchKey) -> LinkId {
    let mut tuple = Tuple::new(LABEL_LINK_ID);
    tuple.push(fetch_key.as_bytes());
    let bytes = Zeroizing::new(tuple.into_bytes());
    let digest = Sha256::digest(bytes.as_slice());
    let mut out = [0u8; LINK_ID_LEN];
    out.copy_from_slice(&digest[..LINK_ID_LEN]);
    LinkId(out)
}

/// Whether `fetch_key` is the key whose digest is `link_id` (mode A), in
/// constant time.
pub fn fetch_key_matches_link_id(fetch_key: &FetchKey, link_id: &LinkId) -> bool {
    bool::from(
        link_id_from_fetch_key(fetch_key)
            .as_bytes()
            .ct_eq(link_id.as_bytes()),
    )
}

/// Whether `fetch_key` is the key whose digest is `claim_hash` (mode B),
/// in constant time.
pub fn fetch_key_matches_claim_hash(fetch_key: &FetchKey, claim_hash: &[u8; LINK_ID_LEN]) -> bool {
    bool::from(
        link_id_from_fetch_key(fetch_key)
            .as_bytes()
            .ct_eq(claim_hash),
    )
}

/// Validates and canonicalizes a server base URL.
///
/// The canonical form is the `url` crate's serialization without trailing
/// slashes. Credentials, queries, fragments and schemes other than HTTPS are
/// rejected, with plain HTTP accepted only for localhost and loopback
/// addresses (ADR 0029 §6).
pub fn canonical_server_url(input: &str) -> Result<String, CryptoError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SERVER_URL_LEN {
        return Err(CryptoError::Malformed("device link server URL length"));
    }
    let url =
        url::Url::parse(trimmed).map_err(|_| CryptoError::Malformed("device link server URL"))?;
    let loopback = url.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !scheme_ok || url.host_str().is_none_or(str::is_empty) {
        return Err(CryptoError::Malformed("device link server URL scheme"));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(CryptoError::Malformed("device link server URL parts"));
    }
    let canonical = url.as_str().trim_end_matches('/').to_owned();
    if canonical.is_empty() || canonical.len() > MAX_SERVER_URL_LEN {
        return Err(CryptoError::Malformed("device link server URL length"));
    }
    Ok(canonical)
}

/// `SHA-256(tuple("klav/v1/link/server", canonical_server_url))[0..8]`.
pub fn server_hash(server_url: &str) -> Result<[u8; SERVER_HASH_LEN], CryptoError> {
    let canonical = canonical_server_url(server_url)?;
    let mut tuple = Tuple::new(LABEL_SERVER);
    tuple.push(canonical.as_bytes());
    let digest = Sha256::digest(tuple.as_bytes());
    let mut out = [0u8; SERVER_HASH_LEN];
    out.copy_from_slice(&digest[..SERVER_HASH_LEN]);
    Ok(out)
}

/// Generates the nonce carried by a mode B offer.
pub fn generate_qr_nonce() -> [u8; QR_NONCE_LEN] {
    random::array()
}

/// A mode A offer: shown by the new device and scanned by the signed-in one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLinkOfferA {
    /// Slot ID derived from the new device's fetch key.
    pub link_id: LinkId,
    /// The new device's ephemeral X25519 public key.
    pub pk_n: [u8; EPHEMERAL_PUBLIC_KEY_LEN],
    /// First 8 bytes of the canonical server digest.
    pub server_hash: [u8; SERVER_HASH_LEN],
}

impl DeviceLinkOfferA {
    /// Builds a mode A offer for a canonical server URL.
    pub fn for_server(
        link_id: LinkId,
        pk_n: [u8; EPHEMERAL_PUBLIC_KEY_LEN],
        server_url: &str,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            link_id,
            pk_n,
            server_hash: server_hash(server_url)?,
        })
    }
}

/// A mode B offer: shown by the signed-in device and scanned by the new one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLinkOfferB {
    /// Slot ID chosen by the signed-in device.
    pub link_id: LinkId,
    /// Binds the words to the exact QR code that was seen.
    pub qr_nonce: [u8; QR_NONCE_LEN],
    /// Canonical server URL.
    pub server_url: String,
}

impl DeviceLinkOfferB {
    /// Builds a mode B offer, canonicalizing its server URL.
    pub fn new(
        link_id: LinkId,
        qr_nonce: [u8; QR_NONCE_LEN],
        server_url: &str,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            link_id,
            qr_nonce,
            server_url: canonical_server_url(server_url)?,
        })
    }
}

/// Which device shows the offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceLinkMode {
    /// The new device shows it.
    A,
    /// The signed-in device shows it.
    B,
}

/// A device-link offer (`kind = 0x08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceLinkOffer {
    /// Mode A: `0x01 ‖ 0x08 ‖ 'A' ‖ link_id ‖ pk_N ‖ server_hash`.
    A(DeviceLinkOfferA),
    /// Mode B: `0x01 ‖ 0x08 ‖ 'B' ‖ link_id ‖ qr_nonce ‖ lp(server_url)`.
    B(DeviceLinkOfferB),
}

impl DeviceLinkOffer {
    /// The mode byte.
    pub fn mode(&self) -> DeviceLinkMode {
        match self {
            Self::A(_) => DeviceLinkMode::A,
            Self::B(_) => DeviceLinkMode::B,
        }
    }

    /// The slot ID.
    pub fn link_id(&self) -> LinkId {
        match self {
            Self::A(offer) => offer.link_id,
            Self::B(offer) => offer.link_id,
        }
    }

    /// The exact versioned binary offer.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::A(offer) => {
                let mut out = Vec::with_capacity(OFFER_A_LEN);
                out.extend_from_slice(&Kind::LinkOffer.header());
                out.push(MODE_A_BYTE);
                out.extend_from_slice(offer.link_id.as_bytes());
                out.extend_from_slice(&offer.pk_n);
                out.extend_from_slice(&offer.server_hash);
                debug_assert_eq!(out.len(), OFFER_A_LEN);
                out
            }
            Self::B(offer) => encode_offer_b(FORMAT_VERSION_V1, offer),
        }
    }

    /// Strictly decodes a binary offer.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let body = strip_header(bytes, Kind::LinkOffer)?;
        let (&mode, rest) = body
            .split_first()
            .ok_or(CryptoError::Malformed("device link offer missing mode"))?;
        match mode {
            MODE_A_BYTE => {
                if rest.len() != OFFER_A_LEN - 3 {
                    return Err(CryptoError::Malformed("device link offer A length"));
                }
                let mut link_id = [0u8; LINK_ID_LEN];
                let mut pk_n = [0u8; EPHEMERAL_PUBLIC_KEY_LEN];
                let mut server_hash = [0u8; SERVER_HASH_LEN];
                link_id.copy_from_slice(&rest[..16]);
                pk_n.copy_from_slice(&rest[16..48]);
                server_hash.copy_from_slice(&rest[48..]);
                Ok(Self::A(DeviceLinkOfferA {
                    link_id: LinkId(link_id),
                    pk_n,
                    server_hash,
                }))
            }
            MODE_B_BYTE => decode_offer_b(rest).map(Self::B),
            _ => Err(CryptoError::Malformed("unknown device link offer mode")),
        }
    }

    /// `SHA-256(offer)`: the exact binary offer bytes bound into words and HPKE.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Whether this offer points at `server_url` (canonicalized here). Mode A
    /// compares its 8-byte digest; mode B compares the whole canonical URL.
    pub fn matches_server(&self, server_url: &str) -> Result<bool, CryptoError> {
        match self {
            Self::A(offer) => Ok(offer.server_hash == server_hash(server_url)?),
            Self::B(offer) => Ok(offer.server_url == canonical_server_url(server_url)?),
        }
    }

    /// Text for the QR itself: `KD1-` followed by unbroken uppercase BASE32.
    pub fn to_qr_text(&self) -> String {
        offer_qr_text(OFFER_TEXT_PREFIX, &self.encode())
    }

    /// Copied text form: the QR text with the BASE32 body in groups of four.
    pub fn to_text(&self) -> String {
        offer_text(OFFER_TEXT_PREFIX, &self.encode())
    }

    /// Parses a `KD1-…` offer. Case, hyphens and whitespace are ignored;
    /// the decoded BASE32 must otherwise be canonical. A `KD2-…` offer
    /// (ADR 0057 §4.1) is [`CryptoError::UnsupportedVersion`].
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        Self::decode(&parse_offer_text(text, FORMAT_VERSION_V1)?)
    }
}

/// A mode B offer of `version` (spec §16.1, §17.6):
/// `version ‖ 0x08 ‖ 'B' ‖ link_id(16) ‖ qr_nonce(16) ‖ lp(server_url)`.
/// Versions 1 and 2 carry the same fields.
pub(crate) fn encode_offer_b(version: u8, offer: &DeviceLinkOfferB) -> Vec<u8> {
    let url = offer.server_url.as_bytes();
    let mut out = Vec::with_capacity(OFFER_B_FIXED_LEN + url.len());
    out.extend_from_slice(&Kind::LinkOffer.header_for(version));
    out.push(MODE_B_BYTE);
    out.extend_from_slice(offer.link_id.as_bytes());
    out.extend_from_slice(&offer.qr_nonce);
    out.extend_from_slice(&u32::try_from(url.len()).expect("bounded URL").to_be_bytes());
    out.extend_from_slice(url);
    out
}

/// The body of a mode B offer after its header and mode byte, read
/// strictly: the exact length and a canonical UTF-8 URL of 1 to 2048 bytes.
pub(crate) fn decode_offer_b(rest: &[u8]) -> Result<DeviceLinkOfferB, CryptoError> {
    if rest.len() < 16 + 16 + 4 {
        return Err(CryptoError::Malformed("device link offer B length"));
    }
    let mut link_id = [0u8; LINK_ID_LEN];
    let mut qr_nonce = [0u8; QR_NONCE_LEN];
    link_id.copy_from_slice(&rest[..16]);
    qr_nonce.copy_from_slice(&rest[16..32]);
    let len = u32::from_be_bytes(rest[32..36].try_into().expect("length")) as usize;
    if len == 0 || len > MAX_SERVER_URL_LEN || rest.len() != 36 + len {
        return Err(CryptoError::Malformed("device link offer B URL length"));
    }
    let server_url = std::str::from_utf8(&rest[36..])
        .map_err(|_| CryptoError::Malformed("device link server URL is not UTF-8"))?;
    let canonical = canonical_server_url(server_url)?;
    if canonical != server_url {
        return Err(CryptoError::Malformed(
            "device link server URL is not canonical",
        ));
    }
    Ok(DeviceLinkOfferB {
        link_id: LinkId(link_id),
        qr_nonce,
        server_url: canonical,
    })
}

/// `prefix` and the offer's bytes in unbroken uppercase BASE32 (the QR).
pub(crate) fn offer_qr_text(prefix: &str, offer: &[u8]) -> String {
    let mut out = String::with_capacity(prefix.len() + BASE32_NOPAD.encode_len(offer.len()));
    out.push_str(prefix);
    BASE32_NOPAD.encode_append(offer, &mut out);
    out
}

/// [`offer_qr_text`] with the BASE32 body in groups of four.
pub(crate) fn offer_text(prefix: &str, offer: &[u8]) -> String {
    let qr = offer_qr_text(prefix, offer);
    let body = &qr[prefix.len()..];
    let mut out = String::with_capacity(qr.len() + body.len() / 4);
    out.push_str(prefix);
    for (i, group) in body.as_bytes().chunks(4).enumerate() {
        if i != 0 {
            out.push('-');
        }
        out.push_str(std::str::from_utf8(group).expect("base32 is ASCII"));
    }
    out
}

/// The version digit of a `KD<version>-…` text (case, hyphens and
/// whitespace ignored), before anything else is read.
pub(crate) fn offer_text_version(text: &str) -> Result<u8, CryptoError> {
    let mut prefix = text
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase());
    match (prefix.next(), prefix.next(), prefix.next()) {
        (Some('K'), Some('D'), Some(digit)) if digit.is_ascii_digit() => {
            Ok(u8::try_from(digit).expect("an ASCII digit") - b'0')
        }
        _ => Err(CryptoError::Malformed(
            "device link offer must start with KD and its version",
        )),
    }
}

/// The binary offer in a `KD<version>-…` text, for a reader of `version`.
/// Case, hyphens and whitespace are ignored; the BASE32 must be canonical.
/// A `KD` text of another version digit is
/// [`CryptoError::UnsupportedVersion`] (update Klav), before its length or
/// its body is read: another version's offer may be longer than this one's.
pub(crate) fn parse_offer_text(text: &str, version: u8) -> Result<Vec<u8>, CryptoError> {
    let found = offer_text_version(text)?;
    if found != version {
        return Err(CryptoError::UnsupportedVersion(found));
    }
    let mut cleaned = String::with_capacity(text.len().min(MAX_OFFER_TEXT_LEN));
    for c in text.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        if cleaned.len() >= MAX_OFFER_TEXT_LEN {
            return Err(CryptoError::Malformed("device link offer text length"));
        }
        cleaned.push(c.to_ascii_uppercase());
    }
    if !cleaned.is_ascii() {
        return Err(CryptoError::Malformed("device link offer is not base32"));
    }
    let body = &cleaned[3..];
    let bytes = BASE32_NOPAD
        .decode(body.as_bytes())
        .map_err(|_| CryptoError::Malformed("device link offer is not base32"))?;
    if BASE32_NOPAD.encode(&bytes) != body {
        return Err(CryptoError::Malformed(
            "device link offer base32 is not canonical",
        ));
    }
    Ok(bytes)
}

/// The new device's ephemeral X25519 key pair. Not `Debug`, not `Display`,
/// not `Clone`; the private half is zeroized on drop.
pub struct DeviceLinkKeyPair {
    x25519: SecretBox<[u8; 32]>,
    public: [u8; EPHEMERAL_PUBLIC_KEY_LEN],
}

impl DeviceLinkKeyPair {
    /// Generates a fresh ephemeral pair from the OS CSPRNG.
    pub fn generate() -> Self {
        let seed = Zeroizing::new(random::array::<32>());
        Self::from_secret_bytes(&seed)
    }

    #[cfg(test)]
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self::from_secret_bytes(seed)
    }

    fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        let (clamped, public) = x25519_keypair(secret);
        Self {
            x25519: SecretBox::new(clamped),
            public,
        }
    }

    /// The ephemeral public key (`pk_N`).
    pub fn public_key(&self) -> &[u8; EPHEMERAL_PUBLIC_KEY_LEN] {
        &self.public
    }

    pub(crate) fn hpke_private_key(&self) -> super::share::HpkePrivateKey {
        super::share::HpkePrivateKey::from_bytes(self.x25519.expose_secret())
            .expect("stored X25519 key is 32 bytes")
    }
}

/// Digest from which the six verification words are read:
/// `SHA-256(tuple("klav/v1/link/words", offer, pk_N))`, where `offer` is the
/// exact binary offer, not its `KD1-…` spelling.
pub fn words_digest(offer: &DeviceLinkOffer, pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN]) -> [u8; 32] {
    let mut tuple = Tuple::new(LABEL_WORDS);
    tuple.push(&offer.encode()).push(pk_n);
    Sha256::digest(tuple.as_bytes()).into()
}

/// The six verification words of a device link (same EFF list and mapping as
/// agent pairing, spec §13.1).
pub fn verification_words(
    offer: &DeviceLinkOffer,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
) -> [&'static str; agent::PAIRING_WORDS] {
    agent::words_from_digest(&words_digest(offer, pk_n))
}

/// The six verification words joined by spaces.
pub fn verification_code(offer: &DeviceLinkOffer, pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN]) -> String {
    verification_words(offer, pk_n).join(" ")
}

/// Whether `typed` is this link's verification code, ignoring case and
/// spaces, hyphens and commas as separators.
pub fn verification_code_matches(
    offer: &DeviceLinkOffer,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    typed: &str,
) -> bool {
    agent::words_match(&verification_words(offer, pk_n), typed)
}

/// The signed fields of a device-link approval, in order (spec §16.4):
/// `pk_n` is 32 bytes in v1 and 1216 in v2.
pub(crate) fn signature_fields<'a>(
    account_id: &'a AccountId,
    link_id: &'a LinkId,
    pk_n: &'a [u8],
    approved_by_device_id: &'a DeviceId,
    server: &'a str,
    issued: &'a [u8; 8],
) -> [&'a [u8]; 6] {
    [
        account_id.as_bytes(),
        link_id.as_bytes(),
        pk_n,
        approved_by_device_id.as_bytes(),
        server.as_bytes(),
        issued,
    ]
}

#[cfg(test)]
pub(crate) fn device_link_signature_message(
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
) -> Result<Vec<u8>, CryptoError> {
    let server = canonical_server_url(server)?;
    let issued = issued_at_ms.to_be_bytes();
    sign::signed_message(
        LABEL_DEVICE_LINK_SIGNATURE,
        &signature_fields(
            &account_id,
            &link_id,
            pk_n,
            &approved_by_device_id,
            &server,
            &issued,
        ),
    )
}

/// Signs a device-link approval with the account identity (spec §9):
/// `tuple("klav/v1/sig/device-link", account_id, link_id, pk_N,
/// approved_by_device_id, server, u64_be(issued_at_ms))`.
pub fn sign_device_link(
    account: &IdentityKeyPair,
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
) -> Result<Signature, CryptoError> {
    let server = canonical_server_url(server)?;
    let issued = issued_at_ms.to_be_bytes();
    sign::sign(
        account,
        LABEL_DEVICE_LINK_SIGNATURE,
        &signature_fields(
            &account_id,
            &link_id,
            pk_n,
            &approved_by_device_id,
            &server,
            &issued,
        ),
    )
}

/// Verifies a signature made by [`sign_device_link`].
#[allow(clippy::too_many_arguments)]
pub fn verify_device_link(
    account: &PublicIdentity,
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
    signature: &Signature,
) -> Result<(), CryptoError> {
    let server = canonical_server_url(server)?;
    let issued = issued_at_ms.to_be_bytes();
    sign::verify(
        account,
        LABEL_DEVICE_LINK_SIGNATURE,
        &signature_fields(
            &account_id,
            &link_id,
            pk_n,
            &approved_by_device_id,
            &server,
            &issued,
        ),
        signature,
    )
}

/// Who approved the link on the signed-in device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedBy {
    device_id: DeviceId,
    device_name: String,
}

impl ApprovedBy {
    /// Builds the approver description after validating the display name.
    pub fn new(device_id: DeviceId, device_name: String) -> Result<Self, CryptoError> {
        validate_device_name(&device_name)?;
        Ok(Self {
            device_id,
            device_name,
        })
    }

    /// Device ID of the approver.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Display name of the approver.
    pub fn device_name(&self) -> &str {
        &self.device_name
    }
}

fn validate_device_name(name: &str) -> Result<(), CryptoError> {
    let count = name.chars().count();
    if (1..=64).contains(&count) && !name.chars().any(crate::text::is_hidden) {
        Ok(())
    } else {
        Err(CryptoError::Malformed("device link approver name"))
    }
}

fn validate_email(email: &str) -> Result<(), CryptoError> {
    let valid = (3..=254).contains(&email.len())
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
        && matches!(email.split_once('@'), Some((local, domain))
            if !local.is_empty() && !domain.is_empty() && !domain.contains('@'));
    if valid {
        Ok(())
    } else {
        Err(CryptoError::Malformed("device link email"))
    }
}

fn deserialize_secret_key<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretKey, D::Error> {
    let text = Cow::<'de, str>::deserialize(deserializer)?;
    let key = SecretKey::parse(&text).map_err(serde::de::Error::custom)?;
    let canonical = key.to_text();
    if text != canonical.expose_secret() {
        return Err(serde::de::Error::custom(
            "device link secret key is not canonical",
        ));
    }
    Ok(key)
}

struct SecretKeyRef<'a>(&'a SecretKey);

impl Serialize for SecretKeyRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let text = self.0.to_text();
        serializer.serialize_str(text.expose_secret())
    }
}

#[derive(Serialize)]
struct PayloadJsonRef<'a> {
    v: u32,
    link_id: String,
    server: String,
    email: String,
    account_id: AccountId,
    secret_key: SecretKeyRef<'a>,
    approved_by: ApprovedBy,
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadJson {
    v: u32,
    link_id: String,
    server: String,
    email: String,
    account_id: AccountId,
    #[serde(deserialize_with = "deserialize_secret_key")]
    secret_key: SecretKey,
    approved_by: ApprovedBy,
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: String,
}

/// The decrypted contents of a device-link package. Not `Debug`, not
/// `Display`, not `Clone`: it carries the account Secret Key.
pub struct DeviceLinkPayload {
    link_id: LinkId,
    server: String,
    email: String,
    account_id: AccountId,
    secret_key: SecretKey,
    approved_by: ApprovedBy,
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: Signature,
}

impl DeviceLinkPayload {
    /// Builds and validates a payload. `server` is canonicalized; `signature`
    /// must come from [`sign_device_link`] over the same fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        link_id: LinkId,
        server: &str,
        email: String,
        account_id: AccountId,
        secret_key: SecretKey,
        approved_by: ApprovedBy,
        issued_at_ms: u64,
        expires_at_ms: u64,
        signature: Signature,
    ) -> Result<Self, CryptoError> {
        let server = canonical_server_url(server)?;
        validate_email(&email)?;
        validate_device_name(&approved_by.device_name)?;
        if expires_at_ms <= issued_at_ms {
            return Err(CryptoError::Malformed(
                "device link expiry is not after issuance",
            ));
        }
        Ok(Self {
            link_id,
            server,
            email,
            account_id,
            secret_key,
            approved_by,
            issued_at_ms,
            expires_at_ms,
            signature,
        })
    }

    /// Slot ID this package belongs to.
    pub fn link_id(&self) -> LinkId {
        self.link_id
    }
    /// Canonical server URL.
    pub fn server(&self) -> &str {
        &self.server
    }
    /// Account email.
    pub fn email(&self) -> &str {
        &self.email
    }
    /// Account ID.
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }
    /// The account Secret Key. Never log or display it.
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }
    /// Who approved the link.
    pub fn approved_by(&self) -> &ApprovedBy {
        &self.approved_by
    }
    /// Issuance time, Unix milliseconds.
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }
    /// Expiry, Unix milliseconds.
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
    /// Account signature embedded in the payload.
    pub fn signature(&self) -> Signature {
        self.signature
    }

    pub(crate) fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let json = PayloadJsonRef {
            v: PAYLOAD_FORMAT_VERSION,
            link_id: self.link_id.to_base64url(),
            server: self.server.clone(),
            email: self.email.clone(),
            account_id: self.account_id,
            secret_key: SecretKeyRef(&self.secret_key),
            approved_by: self.approved_by.clone(),
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            signature: BASE64URL_NOPAD.encode(&self.signature.to_bytes()),
        };
        serde_json::to_vec(&json)
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Malformed("device link payload JSON"))
    }

    pub(crate) fn from_plaintext(plaintext: &[u8]) -> Result<Self, CryptoError> {
        if plaintext.is_empty() || plaintext.len() > MAX_PAYLOAD_PLAINTEXT_LEN {
            return Err(CryptoError::Malformed("device link payload length"));
        }
        let json: PayloadJson = serde_json::from_slice(plaintext)
            .map_err(|_| CryptoError::Malformed("device link payload JSON"))?;
        if json.v != PAYLOAD_FORMAT_VERSION {
            return Err(CryptoError::Malformed("device link payload version"));
        }
        let link_id = LinkId::from_base64url(&json.link_id)?;
        let signature =
            b64_decode::<SIGNATURE_LEN>(&json.signature, "device link signature encoding")?;
        let server = json.server.clone();
        let payload = Self::new(
            link_id,
            &server,
            json.email,
            json.account_id,
            json.secret_key,
            json.approved_by,
            json.issued_at_ms,
            json.expires_at_ms,
            Signature::from_bytes(signature),
        )?;
        if payload.plaintext()?.as_slice() != plaintext {
            return Err(CryptoError::Malformed(
                "device link payload JSON is not canonical",
            ));
        }
        Ok(payload)
    }
}

fn b64_decode<const N: usize>(text: &str, error: &'static str) -> Result<[u8; N], CryptoError> {
    let raw = BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|_| CryptoError::Malformed(error))?;
    if raw.len() != N || BASE64URL_NOPAD.encode(&raw) != text {
        return Err(CryptoError::Malformed(error));
    }
    raw.try_into().map_err(|_| CryptoError::Malformed(error))
}

pub(crate) fn payload_info(
    link_id: LinkId,
    offer_digest: &[u8; 32],
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
) -> Tuple {
    let mut tuple = Tuple::new(LABEL_PAYLOAD);
    tuple.push(link_id.as_bytes()).push(offer_digest).push(pk_n);
    tuple
}

fn check_recipient_key(
    offer: &DeviceLinkOffer,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
) -> Result<(), CryptoError> {
    if let DeviceLinkOffer::A(a) = offer
        && &a.pk_n != pk_n
    {
        return Err(CryptoError::DeviceLinkMismatch("ephemeral public key"));
    }
    Ok(())
}

pub(crate) fn seal_payload_with_rng(
    payload: &DeviceLinkPayload,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    offer: &DeviceLinkOffer,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    if payload.link_id != offer.link_id() {
        return Err(CryptoError::DeviceLinkMismatch("link_id"));
    }
    check_recipient_key(offer, pk_n)?;
    let plaintext = payload.plaintext()?;
    if plaintext.is_empty() || plaintext.len() > MAX_PAYLOAD_PLAINTEXT_LEN {
        return Err(CryptoError::Malformed("device link payload length"));
    }
    let header = Kind::LinkPayload.header();
    let info = payload_info(offer.link_id(), &offer.digest(), pk_n);
    let (enc, ciphertext) = hpke_seal(pk_n, info.as_bytes(), &header, &plaintext, rng)?;
    let mut out = Vec::with_capacity(2 + enc.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Seals a payload (`kind = 0x22`) to `pk_N` with HPKE `base` mode:
/// `header(2) ‖ enc(32) ‖ ct(n+16)`, `aad = header` and
/// `info = tuple("klav/v1/link/payload", link_id, SHA-256(offer), pk_N)`.
pub fn seal_device_link_payload(
    payload: &DeviceLinkPayload,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    offer: &DeviceLinkOffer,
) -> Result<Vec<u8>, CryptoError> {
    seal_payload_with_rng(
        payload,
        pk_n,
        offer,
        &mut hpke::rand_core::UnwrapErr(getrandom::SysRng),
    )
}

/// Opens a sealed payload and applies the binding checks of ADR 0029 §5.2:
/// same `link_id`, same canonical server as used for the claim, and not
/// expired at `now_ms`. The account signature is verified separately with
/// [`verify_device_link_payload`] after login.
pub fn open_device_link_payload(
    recipient: &DeviceLinkKeyPair,
    offer: &DeviceLinkOffer,
    blob: &[u8],
    expected_server: &str,
    now_ms: u64,
) -> Result<DeviceLinkPayload, CryptoError> {
    let body = strip_header(blob, Kind::LinkPayload)?;
    if blob.len() <= PAYLOAD_BLOB_OVERHEAD || blob.len() > MAX_PAYLOAD_BLOB_LEN {
        return Err(CryptoError::Malformed("device link payload blob length"));
    }
    check_recipient_key(offer, recipient.public_key())?;
    let (enc, ciphertext) = body.split_at(ENC_LEN);
    let info = payload_info(offer.link_id(), &offer.digest(), recipient.public_key());
    let plaintext = hpke_open(
        &recipient.hpke_private_key(),
        enc,
        info.as_bytes(),
        &Kind::LinkPayload.header(),
        ciphertext,
    )?;
    let payload = DeviceLinkPayload::from_plaintext(&plaintext)?;
    check_opened_payload(&payload, offer.link_id(), expected_server, now_ms)?;
    Ok(payload)
}

/// The binding checks of an opened package (ADR 0029 §5.2), in v1 and v2:
/// the offer's `link_id`, the canonical server used for the claim, and not
/// expired at `now_ms`.
pub(crate) fn check_opened_payload(
    payload: &DeviceLinkPayload,
    link_id: LinkId,
    expected_server: &str,
    now_ms: u64,
) -> Result<(), CryptoError> {
    if payload.link_id != link_id {
        return Err(CryptoError::DeviceLinkMismatch("link_id"));
    }
    let expected_server = canonical_server_url(expected_server)?;
    if payload.server != expected_server {
        return Err(CryptoError::DeviceLinkMismatch("server"));
    }
    if now_ms >= payload.expires_at_ms {
        return Err(CryptoError::DeviceLinkExpired);
    }
    Ok(())
}

/// Verifies the account signature embedded in an opened payload against the
/// public identity the new device checked during login.
pub fn verify_device_link_payload(
    payload: &DeviceLinkPayload,
    account: &PublicIdentity,
    pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
) -> Result<(), CryptoError> {
    verify_device_link(
        account,
        payload.account_id,
        payload.link_id,
        pk_n,
        payload.approved_by.device_id,
        &payload.server,
        payload.issued_at_ms,
        &payload.signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(
        mode: DeviceLinkMode,
    ) -> (
        DeviceLinkKeyPair,
        FetchKey,
        DeviceLinkOffer,
        DeviceLinkPayload,
        IdentityKeyPair,
    ) {
        let recipient = DeviceLinkKeyPair::from_seed(&[0x11; 32]);
        let fetch = FetchKey::from_bytes([0x22; 32]);
        let account = IdentityKeyPair::generate();
        let link_id = match mode {
            DeviceLinkMode::A => link_id_from_fetch_key(&fetch),
            DeviceLinkMode::B => LinkId::from_bytes([0x33; 16]),
        };
        let offer = match mode {
            DeviceLinkMode::A => DeviceLinkOffer::A(
                DeviceLinkOfferA::for_server(
                    link_id,
                    *recipient.public_key(),
                    "https://api.klav.dev",
                )
                .unwrap(),
            ),
            DeviceLinkMode::B => DeviceLinkOffer::B(
                DeviceLinkOfferB::new(link_id, [0x44; 16], "https://klav.example.com/base")
                    .unwrap(),
            ),
        };
        let server = match &offer {
            DeviceLinkOffer::A(_) => "https://api.klav.dev",
            DeviceLinkOffer::B(b) => b.server_url.as_str(),
        };
        let account_id = AccountId::from_bytes([0x55; 16]);
        let approver = DeviceId::from_bytes([0x66; 16]);
        let signature = sign_device_link(
            &account,
            account_id,
            link_id,
            recipient.public_key(),
            approver,
            server,
            1_800_000_000_000,
        )
        .unwrap();
        let payload = DeviceLinkPayload::new(
            link_id,
            server,
            "person@example.com".into(),
            account_id,
            SecretKey::from_bytes([0x77; 16]),
            ApprovedBy::new(approver, "Mac de Omar".into()).unwrap(),
            1_800_000_000_000,
            1_800_000_300_000,
            signature,
        )
        .unwrap();
        (recipient, fetch, offer, payload, account)
    }

    #[test]
    fn secrets_do_not_implement_debug_display_or_clone() {
        static_assertions::assert_not_impl_any!(FetchKey: std::fmt::Debug, std::fmt::Display, Clone);
        static_assertions::assert_not_impl_any!(DeviceLinkKeyPair: std::fmt::Debug, std::fmt::Display, Clone);
        static_assertions::assert_not_impl_any!(DeviceLinkPayload: std::fmt::Debug, std::fmt::Display, Clone);
    }

    #[test]
    fn mode_a_offer_roundtrip_and_text_rules() {
        let (recipient, _fetch, offer, _payload, _account) = fixture(DeviceLinkMode::A);
        let bytes = offer.encode();
        assert_eq!(bytes.len(), OFFER_A_LEN);
        assert_eq!(&bytes[..3], &[0x01, 0x08, b'A']);
        assert_eq!(DeviceLinkOffer::decode(&bytes), Ok(offer.clone()));
        assert_eq!(offer.to_qr_text().len(), 99);
        assert!(offer.to_text().starts_with("KD1-"));
        assert_eq!(DeviceLinkOffer::parse(&offer.to_text()), Ok(offer.clone()));
        let messy = format!(" {} ", offer.to_text().to_lowercase().replace('-', " "));
        assert_eq!(DeviceLinkOffer::parse(&messy), Ok(offer));
        assert!(recipient.public_key().iter().any(|b| *b != 0));
    }

    #[test]
    fn mode_b_offer_roundtrip_and_canonical_server() {
        let offer = DeviceLinkOffer::B(
            DeviceLinkOfferB::new(LinkId::generate(), [9; 16], "https://EXAMPLE.com:443/base/")
                .unwrap(),
        );
        let DeviceLinkOffer::B(b) = &offer else {
            panic!("mode B")
        };
        assert_eq!(b.server_url, "https://example.com/base");
        let bytes = offer.encode();
        assert_eq!(bytes.len(), OFFER_B_FIXED_LEN + b.server_url.len());
        assert_eq!(&bytes[..3], &[0x01, 0x08, b'B']);
        assert_eq!(DeviceLinkOffer::decode(&bytes), Ok(offer.clone()));
        assert_eq!(DeviceLinkOffer::parse(&offer.to_text()), Ok(offer));
    }

    #[test]
    fn offer_parser_rejects_bad_version_kind_mode_and_lengths() {
        let (_recipient, _fetch, offer, _payload, _account) = fixture(DeviceLinkMode::A);
        let good = offer.encode();
        for (index, value) in [(0, 0x02), (1, 0x07), (2, b'C')] {
            let mut bad = good.clone();
            bad[index] = value;
            assert!(DeviceLinkOffer::decode(&bad).is_err(), "index {index}");
        }
        assert!(DeviceLinkOffer::decode(&good[..good.len() - 1]).is_err());
        let mut extra = good.clone();
        extra.push(0);
        assert!(DeviceLinkOffer::decode(&extra).is_err());
        assert!(DeviceLinkOffer::parse("K1-AAAA").is_err());
        assert!(DeviceLinkOffer::parse("KD1-!!!!").is_err());
        assert!(DeviceLinkOffer::parse(&offer.to_text()[..offer.to_text().len() - 1]).is_err());
    }

    #[test]
    fn mode_b_parser_rejects_bad_url_length_and_noncanonical_url() {
        let (_recipient, _fetch, offer, _payload, _account) = fixture(DeviceLinkMode::B);
        let good = offer.encode();
        assert!(DeviceLinkOffer::decode(&good[..good.len() - 1]).is_err());
        let mut extra = good.clone();
        extra.push(0);
        assert!(DeviceLinkOffer::decode(&extra).is_err());
        let mut bad_len = good.clone();
        let len = bad_len.len() - OFFER_B_FIXED_LEN;
        bad_len[35..39].copy_from_slice(&u32::try_from(len + 1).unwrap().to_be_bytes());
        assert!(DeviceLinkOffer::decode(&bad_len).is_err());

        let oversized = vec![0u8; OFFER_B_FIXED_LEN + MAX_SERVER_URL_LEN + 1];
        assert!(DeviceLinkOffer::decode(&oversized).is_err());
    }

    #[test]
    fn words_are_bound_to_offer_and_key_and_compare_leniently() {
        let (recipient, _fetch, offer, _payload, _account) = fixture(DeviceLinkMode::A);
        let words = verification_words(&offer, recipient.public_key());
        assert_eq!(words.len(), 6);
        assert!(
            words
                .iter()
                .all(|w| crate::generator::wordlist().contains(w))
        );
        let code = verification_code(&offer, recipient.public_key());
        assert!(verification_code_matches(
            &offer,
            recipient.public_key(),
            &code.replace(' ', "-")
        ));
        let other = DeviceLinkKeyPair::generate();
        assert!(!verification_code_matches(
            &offer,
            other.public_key(),
            &code
        ));
    }

    #[test]
    fn mode_a_and_b_roundtrip_open_and_verify_signature() {
        for mode in [DeviceLinkMode::A, DeviceLinkMode::B] {
            let (recipient, _fetch, offer, payload, account) = fixture(mode);
            let server = match &offer {
                DeviceLinkOffer::A(_) => "https://api.klav.dev",
                DeviceLinkOffer::B(b) => b.server_url.as_str(),
            };
            let blob = seal_device_link_payload(&payload, recipient.public_key(), &offer).unwrap();
            assert_eq!(&blob[..2], &[0x01, 0x22]);
            assert!(blob.len() <= MAX_PAYLOAD_BLOB_LEN);
            let opened =
                open_device_link_payload(&recipient, &offer, &blob, server, payload.issued_at_ms())
                    .unwrap();
            assert_eq!(opened.link_id(), payload.link_id());
            assert_eq!(opened.server(), payload.server());
            assert_eq!(opened.email(), payload.email());
            assert_eq!(opened.secret_key().bytes(), payload.secret_key().bytes());
            verify_device_link_payload(&opened, account.public(), recipient.public_key()).unwrap();
            assert!(offer.matches_server(server).unwrap());
        }
    }

    #[test]
    fn tampered_ciphertext_key_link_or_offer_fails() {
        let (recipient, _fetch, offer, payload, _account) = fixture(DeviceLinkMode::A);
        let blob = seal_device_link_payload(&payload, recipient.public_key(), &offer).unwrap();
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(
            open_device_link_payload(
                &recipient,
                &offer,
                &tampered,
                "https://api.klav.dev",
                1_800_000_000_000
            )
            .is_err()
        );
        assert!(
            open_device_link_payload(
                &DeviceLinkKeyPair::generate(),
                &offer,
                &blob,
                "https://api.klav.dev",
                1_800_000_000_000
            )
            .is_err()
        );

        let mut other_offer = offer.clone();
        let DeviceLinkOffer::A(a) = &mut other_offer else {
            panic!("mode A")
        };
        a.link_id = LinkId::generate();
        assert!(
            open_device_link_payload(
                &recipient,
                &other_offer,
                &blob,
                "https://api.klav.dev",
                1_800_000_000_000
            )
            .is_err()
        );
        assert!(matches!(
            seal_device_link_payload(&payload, &[9; 32], &offer),
            Err(CryptoError::DeviceLinkMismatch(_))
        ));
    }

    #[test]
    fn wrong_server_expired_package_and_bad_json_are_rejected() {
        let (recipient, _fetch, offer, payload, account) = fixture(DeviceLinkMode::A);
        let blob = seal_device_link_payload(&payload, recipient.public_key(), &offer).unwrap();
        assert!(matches!(
            open_device_link_payload(
                &recipient,
                &offer,
                &blob,
                "https://other.example.com",
                1_800_000_000_000
            ),
            Err(CryptoError::DeviceLinkMismatch("server")) | Err(CryptoError::Decryption)
        ));
        assert!(matches!(
            open_device_link_payload(
                &recipient,
                &offer,
                &blob,
                "https://api.klav.dev",
                payload.expires_at_ms()
            ),
            Err(CryptoError::DeviceLinkExpired)
        ));

        let plaintext = payload.plaintext().unwrap();
        let mut unknown: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        unknown["v"] = 2.into();
        assert!(DeviceLinkPayload::from_plaintext(unknown.to_string().as_bytes()).is_err());
        unknown["v"] = 1.into();
        unknown["extra"] = true.into();
        assert!(DeviceLinkPayload::from_plaintext(unknown.to_string().as_bytes()).is_err());

        let wrong_account = IdentityKeyPair::generate();
        assert!(matches!(
            verify_device_link(
                wrong_account.public(),
                payload.account_id(),
                payload.link_id(),
                recipient.public_key(),
                payload.approved_by.device_id(),
                payload.server(),
                payload.issued_at_ms(),
                &payload.signature(),
            ),
            Err(CryptoError::Signature)
        ));
        assert!(account.public().verifying_key().is_ok());
    }

    #[test]
    fn payload_inside_json_mismatch_is_rejected_after_decryption() {
        let (recipient, _fetch, offer, payload, _account) = fixture(DeviceLinkMode::A);
        let mut plaintext = payload.plaintext().unwrap().to_vec();
        let replacement = LinkId::generate().to_base64url();
        let text = String::from_utf8(plaintext.split_off(0)).unwrap();
        let text = text.replacen(&payload.link_id().to_base64url(), &replacement, 1);
        plaintext = text.into_bytes();
        let header = Kind::LinkPayload.header();
        let info = payload_info(offer.link_id(), &offer.digest(), recipient.public_key());
        let (enc, ct) = hpke_seal(
            recipient.public_key(),
            info.as_bytes(),
            &header,
            &plaintext,
            &mut hpke::rand_core::UnwrapErr(getrandom::SysRng),
        )
        .unwrap();
        let mut blob = header.to_vec();
        blob.extend_from_slice(&enc);
        blob.extend_from_slice(&ct);
        assert!(matches!(
            open_device_link_payload(
                &recipient,
                &offer,
                &blob,
                "https://api.klav.dev",
                1_800_000_000_000
            ),
            Err(CryptoError::DeviceLinkMismatch("link_id"))
        ));
    }

    #[test]
    fn package_header_truncation_and_oversize_are_rejected() {
        let (recipient, _fetch, offer, payload, _account) = fixture(DeviceLinkMode::A);
        let blob = seal_device_link_payload(&payload, recipient.public_key(), &offer).unwrap();
        for (index, value) in [(0, 0x02), (1, 0x23)] {
            let mut bad = blob.clone();
            bad[index] = value;
            assert!(
                open_device_link_payload(
                    &recipient,
                    &offer,
                    &bad,
                    "https://api.klav.dev",
                    1_800_000_000_000
                )
                .is_err()
            );
        }
        assert!(
            open_device_link_payload(
                &recipient,
                &offer,
                &blob[..PAYLOAD_BLOB_OVERHEAD],
                "https://api.klav.dev",
                1_800_000_000_000
            )
            .is_err()
        );
        let mut oversized = blob.clone();
        oversized.resize(MAX_PAYLOAD_BLOB_LEN + 1, 0);
        assert!(matches!(
            open_device_link_payload(
                &recipient,
                &offer,
                &oversized,
                "https://api.klav.dev",
                1_800_000_000_000
            ),
            Err(CryptoError::Malformed("device link payload blob length"))
        ));
        assert!(
            DeviceLinkPayload::from_plaintext(&vec![b' '; MAX_PAYLOAD_PLAINTEXT_LEN + 1]).is_err()
        );
    }

    #[test]
    fn modified_server_digest_or_signature_field_is_rejected() {
        let (recipient, _fetch, offer, payload, account) = fixture(DeviceLinkMode::A);
        let blob = seal_device_link_payload(&payload, recipient.public_key(), &offer).unwrap();
        let mut bad_offer = offer.clone();
        let DeviceLinkOffer::A(a) = &mut bad_offer else {
            panic!("mode A")
        };
        a.server_hash[0] ^= 1;
        assert!(!bad_offer.matches_server("https://api.klav.dev").unwrap());
        assert!(
            open_device_link_payload(
                &recipient,
                &bad_offer,
                &blob,
                "https://api.klav.dev",
                1_800_000_000_000
            )
            .is_err()
        );

        let opened = open_device_link_payload(
            &recipient,
            &offer,
            &blob,
            "https://api.klav.dev",
            1_800_000_000_000,
        )
        .unwrap();
        verify_device_link_payload(&opened, account.public(), recipient.public_key()).unwrap();
        let mut signature = opened.signature().to_bytes();
        signature[0] ^= 1;
        assert!(matches!(
            verify_device_link(
                account.public(),
                opened.account_id(),
                opened.link_id(),
                recipient.public_key(),
                opened.approved_by().device_id(),
                opened.server(),
                opened.issued_at_ms(),
                &Signature::from_bytes(signature),
            ),
            Err(CryptoError::Signature)
        ));
        for (other_link, other_key, other_server, other_device, other_time) in [
            (true, false, false, false, false),
            (false, true, false, false, false),
            (false, false, true, false, false),
            (false, false, false, true, false),
            (false, false, false, false, true),
        ] {
            let link = if other_link {
                LinkId::generate()
            } else {
                opened.link_id()
            };
            let key = if other_key {
                [9; 32]
            } else {
                *recipient.public_key()
            };
            let server = if other_server {
                "https://other.example.com"
            } else {
                opened.server()
            };
            let device = if other_device {
                DeviceId::generate()
            } else {
                opened.approved_by().device_id()
            };
            let time = if other_time {
                opened.issued_at_ms() + 1
            } else {
                opened.issued_at_ms()
            };
            assert!(matches!(
                verify_device_link(
                    account.public(),
                    opened.account_id(),
                    link,
                    &key,
                    device,
                    server,
                    time,
                    &opened.signature()
                ),
                Err(CryptoError::Signature)
            ));
        }
    }

    #[test]
    fn offer_text_rejects_noncanonical_base32_and_huge_input() {
        let key = DeviceLinkKeyPair::from_seed(&[0x31; 32]);
        let offer = DeviceLinkOfferA::for_server(
            LinkId::from_bytes([0x32; 16]),
            *key.public_key(),
            "https://klav.example.com",
        )
        .unwrap();
        let mut bad = DeviceLinkOffer::A(offer).to_qr_text().into_bytes();
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let last = bad.len() - 1;
        let pos = ALPHABET.iter().position(|c| *c == bad[last]).unwrap();
        let changed = if pos == 0 { pos + 1 } else { pos - 1 };
        bad[last] = ALPHABET[changed];
        let bad = String::from_utf8(bad).unwrap();
        assert!(DeviceLinkOffer::parse(&bad).is_err());

        let huge = format!("KD1-{}", "A".repeat(MAX_OFFER_TEXT_LEN));
        assert!(matches!(
            DeviceLinkOffer::parse(&huge),
            Err(CryptoError::Malformed("device link offer text length"))
        ));
        // Another version is told apart before the length: its offers may
        // be longer than this version's.
        let huge_v2 = format!("kd2-{}", "A".repeat(MAX_OFFER_TEXT_LEN));
        assert_eq!(
            DeviceLinkOffer::parse(&huge_v2),
            Err(CryptoError::UnsupportedVersion(2))
        );
        assert!(matches!(
            DeviceLinkOffer::parse("KDX-AAAA"),
            Err(CryptoError::Malformed(_))
        ));
        assert!(matches!(
            DeviceLinkOffer::parse("K"),
            Err(CryptoError::Malformed(_))
        ));
    }

    #[test]
    fn noncanonical_payload_json_is_rejected() {
        let (_recipient, _fetch, _offer, payload, _account) = fixture(DeviceLinkMode::A);
        let plaintext = payload.plaintext().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        let reordered = serde_json::to_vec(&value).unwrap();
        assert_ne!(reordered, plaintext.as_slice());
        assert!(matches!(
            DeviceLinkPayload::from_plaintext(&reordered),
            Err(CryptoError::Malformed(
                "device link payload JSON is not canonical"
            ))
        ));
    }
}
