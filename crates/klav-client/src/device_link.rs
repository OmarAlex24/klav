//! Adding a device with a QR code (ADR 0029), in v1 (`KD1-`) and v2
//! (`KD2-`, ADR 0057 §4.1).
//!
//! `klav-core` owns every format and primitive. This module moves the
//! versioned offer and the sealed package between the server and memory:
//! the fetch key and the ephemeral private key never leave the new device's
//! pending link, and the received Secret Key stays inside
//! [`klav_core::crypto::device::DeviceLinkPayload`].
//!
//! Stage A (ADR 0057 §5): this build shows `KD2-` codes in both modes and
//! reads `KD1-` ones from older devices. The new device's key decides the
//! package's version: an X-Wing key (1216 bytes) gets a v2 `0x22`, an
//! X25519 key (32 bytes) a v1 one, and the approving device never seals v1
//! to a `KD2-` code. Releases up to 0.16.0 reject a `KD2-` code as an
//! unrecognized `KD1-` code (in the apps, scanned or pasted, and as
//! `malformed data` in the CLI); later pre-`KD2-` builds report
//! `UnsupportedVersion(2)` ("update Klav") when pasted or passed to the CLI,
//! never "corrupt". A server from before
//! `KD2-` codes gets "update the server" ([`OLDER_SERVER`]), never a
//! fallback to `KD1-`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use klav_core::crypto::device::{
    self, ApprovedBy, DeviceLinkKeyPair, DeviceLinkMode, DeviceLinkOffer, DeviceLinkPayload,
    FetchKey, LinkId,
};
use klav_core::crypto::kdf::{KdfParams, MasterPassword, derive_account_keys};
use klav_core::crypto::v2::{
    self, AnyDeviceLinkOffer, DeviceLinkOfferAV2, DeviceLinkOfferV2, DeviceLinkPublicKey,
    XWING_PUBLIC_KEY_LEN, XWingKeyPair,
};
use klav_proto::Blob;
use klav_proto::auth::{DeviceKind, DeviceList, PreloginRequest, PreloginResponse};
use klav_proto::link::{
    LinkClaimRequest, LinkClaimResponse, LinkOfferRequest, LinkPayloadRequest, LinkState,
    OpenLinkRequest,
};
use reqwest::{Method, StatusCode};
use serde::Serialize;

use crate::api::{self, Api};
use crate::auth::{finish_login, read_secret_key, refuse_existing};
use crate::error::{ClientError, ClientResult};
use crate::home::Home;
use crate::session::Unlocked;
use crate::url::ServerUrl;

/// How long a link waits for its package (ADR 0029 Q3).
pub const DEVICE_LINK_TTL: Duration = Duration::from_secs(5 * 60);
/// Each long-poll asks less than the server's 60 s ceiling, so the HTTP
/// client's own 60 s timeout does not race the answer.
const CLAIM_WAIT_SECS: u64 = 45;

fn now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn canonical(server: &str) -> ClientResult<String> {
    Ok(device::canonical_server_url(server)?)
}

/// What the new device says when the server predates `KD2-` links.
pub const OLDER_SERVER: &str = "this Klav server is older than KD2- device codes (ADR 0057): update the server before adding a device with this version of Klav";

/// A server from before `KD2-` links (ADR 0057 §4.1, layer 09) refuses the
/// 1216-byte key with a `400` that names `pk_n`: an unknown field in a
/// mode-A claim, a 32-byte length in a mode-B offer. Said as such, and
/// never retried as a `KD1-` link, which would put the Secret Key on the
/// relay under X25519 alone without the person choosing it.
fn older_server(e: ClientError) -> ClientError {
    match e {
        ClientError::Api {
            status: 400,
            ref message,
            ..
        } if message.contains("unknown field `pk_n`") || message == "pk_n: expected 32 bytes" => {
            ClientError::Invalid(OLDER_SERVER.into())
        }
        e => e,
    }
}

/// What the person compares on both devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceLinkWords {
    /// Six EFF words joined by spaces.
    pub code: String,
}

/// The new device's offer and its ephemeral key, by version. Not `Debug`:
/// it holds the private key until the package opens.
enum NewLink {
    /// A mode-B `KD1-` code from an older signed-in device: X25519.
    V1 {
        offer: DeviceLinkOffer,
        keypair: DeviceLinkKeyPair,
    },
    /// A `KD2-` link: X-Wing (boxed: its public key alone is 1216 bytes).
    V2 {
        offer: DeviceLinkOfferV2,
        keypair: Box<XWingKeyPair>,
    },
}

impl NewLink {
    fn link_id(&self) -> LinkId {
        match self {
            Self::V1 { offer, .. } => offer.link_id(),
            Self::V2 { offer, .. } => offer.link_id(),
        }
    }

    fn public_key(&self) -> DeviceLinkPublicKey {
        match self {
            Self::V1 { keypair, .. } => DeviceLinkPublicKey::V1(*keypair.public_key()),
            Self::V2 { keypair, .. } => DeviceLinkPublicKey::V2(Box::new(*keypair.public_key())),
        }
    }

    fn qr_text(&self) -> String {
        match self {
            Self::V1 { offer, .. } => offer.to_qr_text(),
            Self::V2 { offer, .. } => offer.to_qr_text(),
        }
    }

    fn text(&self) -> String {
        match self {
            Self::V1 { offer, .. } => offer.to_text(),
            Self::V2 { offer, .. } => offer.to_text(),
        }
    }

    fn words(&self) -> String {
        match self {
            Self::V1 { offer, keypair } => device::verification_code(offer, keypair.public_key()),
            Self::V2 { offer, keypair } => {
                v2::link_verification_code_v2(offer, keypair.public_key())
            }
        }
    }

    /// What a mode-A v2 claim uploads: the key the `KD2-` code commits to.
    fn upload(&self) -> Option<Blob> {
        match self {
            Self::V2 {
                offer: DeviceLinkOfferV2::A(_),
                keypair,
            } => Some(keypair.public_key().as_slice().into()),
            _ => None,
        }
    }

    /// Opens the package with the version of this link; a package of the
    /// other version fails here (`UnsupportedVersion`).
    fn open(&self, blob: &[u8], server: &str, now_ms: u64) -> ClientResult<DeviceLinkPayload> {
        Ok(match self {
            Self::V1 { offer, keypair } => {
                device::open_device_link_payload(keypair, offer, blob, server, now_ms)?
            }
            Self::V2 { offer, keypair } => {
                v2::open_device_link_payload_v2(keypair, offer, blob, server, now_ms)?
            }
        })
    }
}

/// A new device's pending link. Not `Debug`: it holds the one-time fetch
/// key and the ephemeral private key until the package opens.
pub struct DeviceLinkNew {
    link: NewLink,
    fetch_key: FetchKey,
    server: String,
    api: Api,
    deadline: std::time::Instant,
}

impl DeviceLinkNew {
    /// Starts mode A: the new device shows a `KD2-` code on `server`
    /// (ADR 0057 §4.1), with no network yet. The code carries only a
    /// commitment to this device's 1216-byte X-Wing key; the key goes to
    /// the server with every claim, where the fetch key authenticates it.
    /// The first claim opens the slot with the key in it, so a slot the
    /// approving device finds always has it, and before that claim there
    /// is no slot at all (`404`, "nobody is waiting").
    pub fn mode_a(server: &str) -> ClientResult<Self> {
        let server = canonical(server)?;
        let keypair = XWingKeyPair::generate();
        let fetch_key = FetchKey::generate();
        let link_id = device::link_id_from_fetch_key(&fetch_key);
        let offer = DeviceLinkOfferV2::A(DeviceLinkOfferAV2::for_server(
            link_id,
            keypair.public_key(),
            &server,
        )?);
        let api = Api::new(ServerUrl::parse(&server)?)?;
        Ok(Self {
            link: NewLink::V2 {
                offer,
                keypair: Box::new(keypair),
            },
            fetch_key,
            server,
            api,
            deadline: std::time::Instant::now() + DEVICE_LINK_TTL,
        })
    }

    /// Starts mode B from the `KD2-…` (or an older device's `KD1-…`) text
    /// the signed-in device shows, and submits this device's
    /// unauthenticated offer with a key of the code's version.
    pub async fn mode_b(
        qr_text: &str,
        device_name: &str,
        device_kind: DeviceKind,
    ) -> ClientResult<Self> {
        let other_direction = || {
            ClientError::Invalid(
                "this code is for the other direction: scan or paste the code shown by the signed-in device".into(),
            )
        };
        let (link, server) = match AnyDeviceLinkOffer::parse(qr_text)? {
            AnyDeviceLinkOffer::V1(DeviceLinkOffer::B(offer_b)) => {
                let server = offer_b.server_url.clone();
                let link = NewLink::V1 {
                    offer: DeviceLinkOffer::B(offer_b),
                    keypair: DeviceLinkKeyPair::generate(),
                };
                (link, server)
            }
            AnyDeviceLinkOffer::V2(DeviceLinkOfferV2::B(offer_b)) => {
                let server = offer_b.server_url.clone();
                let link = NewLink::V2 {
                    offer: DeviceLinkOfferV2::B(offer_b),
                    keypair: Box::new(XWingKeyPair::generate()),
                };
                (link, server)
            }
            _ => return Err(other_direction()),
        };
        let fetch_key = FetchKey::generate();
        let claim_hash = device::link_id_from_fetch_key(&fetch_key);
        let api = Api::new(ServerUrl::parse(&server)?)?;
        let request = LinkOfferRequest {
            pk_n: link.public_key().as_bytes().into(),
            claim_hash: claim_hash.as_bytes().as_slice().into(),
            device_name: device_name.to_owned(),
            device_kind,
        };
        let res = api
            .send(
                Method::POST,
                &format!("/v1/links/{}/offer", link.link_id()),
                None,
                Some(&request),
            )
            .await?;
        if res.status() != StatusCode::CREATED {
            return Err(older_server(api::error(res).await));
        }
        Ok(Self {
            link,
            fetch_key,
            server,
            api,
            deadline: std::time::Instant::now() + DEVICE_LINK_TTL,
        })
    }

    /// The exact text inside the QR code (unbroken BASE32).
    pub fn qr_text(&self) -> String {
        self.link.qr_text()
    }

    /// The copyable text form (BASE32 in groups of four).
    pub fn text(&self) -> String {
        self.link.text()
    }

    /// Slot ID.
    pub fn link_id(&self) -> LinkId {
        self.link.link_id()
    }

    /// Canonical server this link uses.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The six verification words of this device.
    pub fn words(&self) -> String {
        self.link.words()
    }

    /// When this client-side wait expires (Unix milliseconds).
    pub fn expires_at_ms(&self) -> u64 {
        now_u64().saturating_add(
            u64::try_from(
                self.deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_millis(),
            )
            .unwrap_or(u64::MAX),
        )
    }

    /// One claim: the package if it is there, `None` after a wait of
    /// `wait_secs` without one. A mode-A v2 claim carries the key the code
    /// commits to, every time; the fetch key authenticates it.
    async fn claim_once(&self, wait_secs: u64) -> ClientResult<Option<Blob>> {
        let request = LinkClaimRequest {
            link_id: self.link.link_id(),
            fetch_key: self.fetch_key.as_bytes().as_slice().into(),
            wait_secs: Some(wait_secs),
            pk_n: self.link.upload(),
        };
        let res = self
            .api
            .send(Method::POST, "/v1/links/claim", None, Some(&request))
            .await?;
        match res.status() {
            StatusCode::OK => {
                let body: LinkClaimResponse = api::json(res).await?;
                Ok(Some(body.blob))
            }
            StatusCode::NO_CONTENT => Ok(None),
            StatusCode::NOT_FOUND => Err(ClientError::Invalid(
                "the device link expired, was already collected, or was closed".into(),
            )),
            _ => Err(older_server(api::error(res).await)),
        }
    }

    /// Waits for the sealed package, opens it and validates the ADR 0029
    /// §5.2 bindings. The ephemeral private key is dropped with `self`;
    /// the returned snapshot keeps only the public key needed for the
    /// post-login signature check.
    pub async fn claim(self) -> ClientResult<DeviceLinkReceived> {
        let this = self;
        loop {
            if std::time::Instant::now() >= this.deadline {
                return Err(ClientError::Invalid(
                    "the device link expired before the other device approved it".into(),
                ));
            }
            let left = this
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            let wait = left.as_secs().min(CLAIM_WAIT_SECS);
            if let Some(blob) = this.claim_once(wait.max(1)).await? {
                let payload = this.link.open(blob.as_bytes(), &this.server, now_u64())?;
                let pk_n = this.link.public_key();
                // `this` (fetch key and private ephemeral key) is dropped here.
                return Ok(DeviceLinkReceived { payload, pk_n });
            }
        }
    }
}

/// The opened package a new device received. Not `Debug` and not `Clone`:
/// it carries the account Secret Key inside `klav-core`'s zeroizing type.
pub struct DeviceLinkReceived {
    payload: DeviceLinkPayload,
    pk_n: DeviceLinkPublicKey,
}

impl DeviceLinkReceived {
    /// Canonical server URL.
    pub fn server(&self) -> &str {
        self.payload.server()
    }
    /// Account e-mail.
    pub fn email(&self) -> &str {
        self.payload.email()
    }
    /// Account ID.
    pub fn account_id(&self) -> klav_core::ids::AccountId {
        self.payload.account_id()
    }
    /// Who approved the link, as the approving device declared its name.
    pub fn approved_by_name(&self) -> &str {
        self.payload.approved_by().device_name()
    }
    /// Who approved the link.
    pub fn approved_by_device_id(&self) -> klav_core::ids::DeviceId {
        self.payload.approved_by().device_id()
    }
    /// Slot ID.
    pub fn link_id(&self) -> LinkId {
        self.payload.link_id()
    }
    /// Issuance time (Unix milliseconds).
    pub fn issued_at_ms(&self) -> u64 {
        self.payload.issued_at_ms()
    }
    /// Account signature embedded in the package.
    pub fn signature(&self) -> klav_core::crypto::sign::Signature {
        self.payload.signature()
    }
    /// The new device's ephemeral public key bound into the signature (32
    /// bytes in v1, 1216 in v2).
    pub fn pk_n(&self) -> &DeviceLinkPublicKey {
        &self.pk_n
    }
    /// The link's format version (1 or 2).
    pub fn version(&self) -> u8 {
        self.pk_n.version()
    }
    /// The account Secret Key, kept inside `klav-core`'s `SecretBox` type.
    pub fn secret_key(&self) -> &klav_core::crypto::secret_key::SecretKey {
        self.payload.secret_key()
    }
}

/// Logs in with a received device-link package: the usual OPAQUE login,
/// with `link_id` in `login/finish`, then the ADR 0029 §5.3 signature is
/// verified against the account identity checked while opening the sealed
/// identity (T9). A bad signature signs out and deregisters the device in
/// `finish_login` before any account file is written.
pub async fn login_with_device_link(
    home: &Home,
    received: &DeviceLinkReceived,
    password: &MasterPassword,
    device_name: &str,
    device_kind: DeviceKind,
) -> ClientResult<Unlocked> {
    refuse_existing(home)?;
    let server = ServerUrl::parse(&crate::server::resolve(received.server())?)?;
    if canonical(server.as_str())? != received.server() {
        return Err(ClientError::Security(format!(
            "the device-link server {} canonicalizes differently",
            received.server()
        )));
    }
    let api = Api::new(server)?;
    let email = received.email().trim().to_lowercase();
    let prelogin: PreloginResponse = api
        .call(
            Method::POST,
            "/v1/auth/prelogin",
            &PreloginRequest {
                email: email.clone(),
            },
        )
        .await?;
    let params = KdfParams::decode(prelogin.kdf_params.as_bytes())?;
    let keys = derive_account_keys(password, received.secret_key(), &params)?;
    let mut unlocked = finish_login(
        home,
        api,
        &email,
        keys,
        received.secret_key(),
        &params,
        device_name,
        device_kind,
        Some((&received.payload, &received.pk_n)),
    )
    .await?;
    unlocked.sync().await?;
    Ok(unlocked)
}

/// The six words of an offer and a key of the same version. A key of the
/// other version is a server swapping a classical key into a `KD2-` link
/// (or the other way round): refused, never sealed to.
fn words_for(offer: &AnyDeviceLinkOffer, pk_n: &DeviceLinkPublicKey) -> ClientResult<String> {
    match (offer, pk_n) {
        (AnyDeviceLinkOffer::V1(offer), DeviceLinkPublicKey::V1(pk)) => {
            Ok(device::verification_code(offer, pk))
        }
        (AnyDeviceLinkOffer::V2(offer), DeviceLinkPublicKey::V2(pk)) => {
            Ok(v2::link_verification_code_v2(offer, pk))
        }
        _ => Err(mixed_versions(offer, pk_n)),
    }
}

fn mixed_versions(offer: &AnyDeviceLinkOffer, pk_n: &DeviceLinkPublicKey) -> ClientError {
    ClientError::Security(format!(
        "the new device's key is for a version {} link, but the code is version {}; nothing was approved",
        pk_n.version(),
        offer.version()
    ))
}

/// What mode A inspection shows the signed-in device.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceLinkPreview {
    /// Slot ID.
    pub link_id: LinkId,
    /// Six verification words.
    pub words: String,
    /// Whether N has a claim long-poll open.
    pub waiting: bool,
    /// Network hint; absent when unknown.
    pub same_network: Option<bool>,
    /// Slot expiry (Unix ms).
    pub expires_at: i64,
    /// The code's format version: 1 (`KD1-`) or 2 (`KD2-`).
    pub version: u8,
    /// The exact offer, needed to seal the package after approval.
    #[serde(skip)]
    offer: AnyDeviceLinkOffer,
    /// N's key: from the QR code in v1; in v2 the one N uploaded, already
    /// checked against the code's commitment.
    #[serde(skip)]
    pk_n: DeviceLinkPublicKey,
}

impl DeviceLinkPreview {
    /// Whether `typed` is this link's six words (case, spaces, hyphens and
    /// commas ignored).
    pub fn words_match(&self, typed: &str) -> bool {
        match (&self.offer, &self.pk_n) {
            (AnyDeviceLinkOffer::V1(offer), DeviceLinkPublicKey::V1(pk)) => {
                device::verification_code_matches(offer, pk, typed)
            }
            (AnyDeviceLinkOffer::V2(offer), DeviceLinkPublicKey::V2(pk)) => {
                v2::link_verification_code_matches_v2(offer, pk, typed)
            }
            _ => false,
        }
    }
}

/// A mode-B slot opened by the signed-in device.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceLinkSlot {
    /// Slot ID.
    pub link_id: LinkId,
    /// QR contents.
    pub qr_text: String,
    /// Copyable text.
    pub text: String,
    /// Slot expiry (Unix ms).
    pub expires_at: i64,
    /// The exact offer.
    #[serde(skip)]
    offer: AnyDeviceLinkOffer,
}

/// N's mode-B offer as E reads it.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceLinkOfferState {
    /// Whether N submitted its key.
    pub ready: bool,
    /// Unauthenticated device name, if present.
    pub device_name: Option<String>,
    /// Unauthenticated device kind, if present.
    pub device_kind: Option<DeviceKind>,
    /// Six words, once `ready`.
    pub words: Option<String>,
    /// Network hint.
    pub same_network: Option<bool>,
    /// Whether N is waiting in a claim long-poll.
    pub waiting: bool,
    /// Slot expiry (Unix ms).
    pub expires_at: i64,
    /// N's ephemeral key, kept for approval.
    #[serde(skip)]
    pub(crate) pk_n: Option<DeviceLinkPublicKey>,
}

impl DeviceLinkOfferState {
    /// N's ephemeral public key (a public key, bound into the HPKE package
    /// and the account signature; never the private key): 32 bytes for a
    /// `KD1-` code, 1216 for a `KD2-` one.
    pub fn pk_n(&self) -> Option<&DeviceLinkPublicKey> {
        self.pk_n.as_ref()
    }
}

fn parse_pk(blob: &Blob) -> ClientResult<DeviceLinkPublicKey> {
    DeviceLinkPublicKey::from_bytes(blob.as_bytes()).map_err(|_| {
        ClientError::Security("the server returned a malformed device-link public key".into())
    })
}

impl Unlocked {
    /// Devices of the account, including QR provenance (`added_from_*`).
    pub async fn devices(&self) -> ClientResult<DeviceList> {
        self.get("/v1/devices").await
    }

    /// Inspects a mode-A `KD2-…` (or an older device's `KD1-…`) offer
    /// scanned or pasted on this signed-in device. Refuses a QR whose
    /// server digest is not this account's canonical server, naming this
    /// device's host. For `KD2-`, the key the new device uploaded must be
    /// the one the code commits to, in constant time: a server that swaps
    /// it gets [`klav_core::crypto::CryptoError::DeviceLinkMismatch`], and
    /// nothing is ever sealed to it.
    pub async fn inspect_device_link(&self, qr_text: &str) -> ClientResult<DeviceLinkPreview> {
        let offer = AnyDeviceLinkOffer::parse(qr_text)?;
        if offer.mode() != DeviceLinkMode::A {
            return Err(ClientError::Invalid(
                "this code is shown by a signed-in device; scan it on the new device instead"
                    .into(),
            ));
        }
        if !offer.matches_server(&self.account.server)? {
            return Err(ClientError::Invalid(format!(
                "this device is waiting on another server; your account is on {}",
                self.account.server
            )));
        }
        let link_id = offer.link_id();
        let state: LinkState = self.get(&format!("/v1/links/{link_id}")).await?;
        let pk_n = match &offer {
            AnyDeviceLinkOffer::V1(DeviceLinkOffer::A(a)) => DeviceLinkPublicKey::V1(a.pk_n),
            AnyDeviceLinkOffer::V2(offer_v2) => {
                // N's first claim opens the slot with its key, so a slot
                // without one is not N's: a server that dropped it.
                let uploaded = state.pk_n.as_ref().ok_or_else(|| {
                    ClientError::Security(
                        "the server lists no key for this KD2- code; nothing was approved".into(),
                    )
                })?;
                let key: [u8; XWING_PUBLIC_KEY_LEN] =
                    uploaded.as_bytes().try_into().map_err(|_| {
                        ClientError::Security(
                            "the server returned a malformed device-link public key".into(),
                        )
                    })?;
                offer_v2.check_pk_n(&key)?;
                DeviceLinkPublicKey::V2(Box::new(key))
            }
            AnyDeviceLinkOffer::V1(DeviceLinkOffer::B(_)) => {
                unreachable!("the mode was checked above")
            }
        };
        Ok(DeviceLinkPreview {
            link_id,
            words: words_for(&offer, &pk_n)?,
            waiting: state.waiting,
            same_network: state.same_network,
            expires_at: state.expires_at,
            version: offer.version(),
            offer,
            pk_n,
        })
    }

    /// Opens a mode-B slot and returns the `KD2-` QR/text this device
    /// shows. The new device answers with a 1216-byte X-Wing key.
    pub async fn open_device_link(&self) -> ClientResult<DeviceLinkSlot> {
        let link_id = LinkId::generate();
        let res = self
            .authed(
                Method::POST,
                "/v1/links",
                &crate::api::Body::json(&OpenLinkRequest { link_id })?,
            )
            .await?;
        if res.status() != StatusCode::CREATED {
            return Err(api::error(res).await);
        }
        let state: LinkState = api::json(res).await?;
        let server = canonical(&self.account.server)?;
        let offer = AnyDeviceLinkOffer::V2(DeviceLinkOfferV2::B(device::DeviceLinkOfferB::new(
            link_id,
            klav_core::crypto::device::generate_qr_nonce(),
            &server,
        )?));
        Ok(DeviceLinkSlot {
            link_id,
            qr_text: offer.to_qr_text(),
            text: offer.to_text(),
            expires_at: state.expires_at,
            offer,
        })
    }

    /// Rebuilds the mode-B slot whose QR/text this device showed. The slot
    /// itself stays server-side; this is the exact offer needed for words
    /// and HPKE.
    pub fn device_link_slot(&self, qr_text: &str) -> ClientResult<DeviceLinkSlot> {
        let offer = AnyDeviceLinkOffer::parse(qr_text)?;
        if offer.mode() != DeviceLinkMode::B {
            return Err(ClientError::Invalid(
                "this code is shown by a new device; inspect it as a mode-A link instead".into(),
            ));
        }
        Ok(DeviceLinkSlot {
            link_id: offer.link_id(),
            qr_text: offer.to_qr_text(),
            text: offer.to_text(),
            expires_at: 0,
            offer,
        })
    }

    /// Polls a mode-B slot for N's unauthenticated offer. A key of the
    /// other version than the code this device showed is refused.
    pub async fn poll_device_link(
        &self,
        slot: &DeviceLinkSlot,
    ) -> ClientResult<DeviceLinkOfferState> {
        let state: LinkState = self.get(&format!("/v1/links/{}", slot.link_id)).await?;
        let (ready, device_name, device_kind, words, pk_n) = match state.offer {
            Some(offer) => {
                let pk = parse_pk(&offer.pk_n)?;
                (
                    true,
                    Some(offer.device_name),
                    Some(offer.device_kind),
                    Some(words_for(&slot.offer, &pk)?),
                    Some(pk),
                )
            }
            None => (false, None, None, None, None),
        };
        Ok(DeviceLinkOfferState {
            ready,
            device_name,
            device_kind,
            words,
            same_network: state.same_network,
            waiting: state.waiting,
            expires_at: state.expires_at,
            pk_n,
        })
    }

    /// Seals and uploads the package for a mode-A preview. The caller must
    /// already have asked for explicit approval and presence.
    pub async fn approve_device_link_a(&self, preview: &DeviceLinkPreview) -> ClientResult<()> {
        self.seal_and_upload(&preview.offer, &preview.pk_n).await
    }

    /// Seals and uploads the package for a mode-B offer. The caller must
    /// already have shown the words and asked for explicit approval and
    /// presence.
    pub async fn approve_device_link_b(
        &self,
        slot: &DeviceLinkSlot,
        state: &DeviceLinkOfferState,
    ) -> ClientResult<()> {
        let pk_n = state.pk_n.as_ref().ok_or_else(|| {
            ClientError::Invalid("the new device has not offered a key yet".into())
        })?;
        self.seal_and_upload(&slot.offer, pk_n).await
    }

    /// Signs and seals the package in the version of the offer: v1 with
    /// `klav/v1/sig/device-link` to an X25519 key, v2 with
    /// `klav/v2/sig/device-link` to an X-Wing key. A key of the other
    /// version is refused before anything is signed.
    async fn seal_and_upload(
        &self,
        offer: &AnyDeviceLinkOffer,
        pk_n: &DeviceLinkPublicKey,
    ) -> ClientResult<()> {
        let server = canonical(&self.account.server)?;
        let issued = now_u64();
        let expires = issued.saturating_add(5 * 60 * 1000);
        let link_id = offer.link_id();
        let signature = match (offer, pk_n) {
            (AnyDeviceLinkOffer::V1(_), DeviceLinkPublicKey::V1(pk)) => device::sign_device_link(
                &self.identity,
                self.account.account_id,
                link_id,
                pk,
                self.account.device_id,
                &server,
                issued,
            )?,
            (AnyDeviceLinkOffer::V2(_), DeviceLinkPublicKey::V2(pk)) => v2::sign_device_link_v2(
                &self.identity,
                self.account.account_id,
                link_id,
                pk,
                self.account.device_id,
                &server,
                issued,
            )?,
            _ => return Err(mixed_versions(offer, pk_n)),
        };
        let payload = DeviceLinkPayload::new(
            link_id,
            &server,
            self.account.email.clone(),
            self.account.account_id,
            read_secret_key(&self.home)?,
            ApprovedBy::new(self.account.device_id, self.account.device_name.clone())?,
            issued,
            expires,
            signature,
        )?;
        let blob = match (offer, pk_n) {
            (AnyDeviceLinkOffer::V1(offer), DeviceLinkPublicKey::V1(pk)) => {
                device::seal_device_link_payload(&payload, pk, offer)?
            }
            (AnyDeviceLinkOffer::V2(offer), DeviceLinkPublicKey::V2(pk)) => {
                v2::seal_device_link_payload_v2(&payload, pk, offer)?
            }
            _ => return Err(mixed_versions(offer, pk_n)),
        };
        let body = LinkPayloadRequest {
            blob: blob.into(),
            signature: signature.to_bytes().as_slice().into(),
            pk_n: pk_n.as_bytes().into(),
            issued_at_ms: issued,
            approved_by_device_id: self.account.device_id,
            server,
        };
        let res = self
            .authed(
                Method::PUT,
                &format!("/v1/links/{link_id}/payload"),
                &crate::api::Body::json(&body)?,
            )
            .await?;
        if res.status() != StatusCode::CREATED {
            return Err(api::error(res).await);
        }
        Ok(())
    }
}
