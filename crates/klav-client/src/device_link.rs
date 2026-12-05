//! Adding a device with a QR code (ADR 0029).
//!
//! `klav-core` owns every format and primitive. This module moves the
//! versioned offer and the sealed package between the server and memory:
//! the fetch key and the ephemeral private key never leave the new device's
//! pending link, and the received Secret Key stays inside
//! [`klav_core::crypto::device::DeviceLinkPayload`].

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use klav_core::crypto::device::{
    self, ApprovedBy, DeviceLinkKeyPair, DeviceLinkOffer, DeviceLinkOfferB, DeviceLinkPayload,
    EPHEMERAL_PUBLIC_KEY_LEN, FetchKey, LinkId,
};
use klav_core::crypto::kdf::{KdfParams, MasterPassword, derive_account_keys};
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

/// What the person compares on both devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceLinkWords {
    /// Six EFF words joined by spaces.
    pub code: String,
}

/// A new device's pending link. Not `Debug`: it holds the one-time fetch
/// key and the ephemeral private key until the package opens.
pub struct DeviceLinkNew {
    offer: DeviceLinkOffer,
    keypair: DeviceLinkKeyPair,
    fetch_key: FetchKey,
    server: String,
    api: Api,
    deadline: std::time::Instant,
}

impl DeviceLinkNew {
    /// Starts mode A: the new device shows the QR code on `server`.
    pub fn mode_a(server: &str) -> ClientResult<Self> {
        let server = canonical(server)?;
        let keypair = DeviceLinkKeyPair::generate();
        let fetch_key = FetchKey::generate();
        let link_id = device::link_id_from_fetch_key(&fetch_key);
        let offer = DeviceLinkOffer::A(device::DeviceLinkOfferA::for_server(
            link_id,
            *keypair.public_key(),
            &server,
        )?);
        let api = Api::new(ServerUrl::parse(&server)?)?;
        Ok(Self {
            offer,
            keypair,
            fetch_key,
            server,
            api,
            deadline: std::time::Instant::now() + DEVICE_LINK_TTL,
        })
    }

    /// Starts mode B from the `KD1-…` text the signed-in device shows,
    /// and submits this device's unauthenticated offer.
    pub async fn mode_b(
        qr_text: &str,
        device_name: &str,
        device_kind: DeviceKind,
    ) -> ClientResult<Self> {
        let parsed = DeviceLinkOffer::parse(qr_text)?;
        let DeviceLinkOffer::B(offer_b) = parsed else {
            return Err(ClientError::Invalid(
                "this code is for the other direction: scan or paste the code shown by the signed-in device".into(),
            ));
        };
        let keypair = DeviceLinkKeyPair::generate();
        let fetch_key = FetchKey::generate();
        let claim_hash = device::link_id_from_fetch_key(&fetch_key);
        let server = offer_b.server_url.clone();
        let api = Api::new(ServerUrl::parse(&server)?)?;
        let request = LinkOfferRequest {
            pk_n: keypair.public_key().as_slice().into(),
            claim_hash: claim_hash.as_bytes().as_slice().into(),
            device_name: device_name.to_owned(),
            device_kind,
        };
        let res = api
            .send(
                Method::POST,
                &format!("/v1/links/{}/offer", offer_b.link_id),
                None,
                Some(&request),
            )
            .await?;
        if res.status() != StatusCode::CREATED {
            return Err(api::error(res).await);
        }
        Ok(Self {
            offer: DeviceLinkOffer::B(offer_b),
            keypair,
            fetch_key,
            server,
            api,
            deadline: std::time::Instant::now() + DEVICE_LINK_TTL,
        })
    }

    /// The exact text inside the QR code (unbroken BASE32).
    pub fn qr_text(&self) -> String {
        self.offer.to_qr_text()
    }

    /// The copyable text form (BASE32 in groups of four).
    pub fn text(&self) -> String {
        self.offer.to_text()
    }

    /// Slot ID.
    pub fn link_id(&self) -> LinkId {
        self.offer.link_id()
    }

    /// Canonical server this link uses.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The six verification words of this device.
    pub fn words(&self) -> String {
        device::verification_code(&self.offer, self.keypair.public_key())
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
            let request = LinkClaimRequest {
                link_id: this.offer.link_id(),
                fetch_key: this.fetch_key.as_bytes().as_slice().into(),
                wait_secs: Some(wait.max(1)),
            };
            let res = this
                .api
                .send(Method::POST, "/v1/links/claim", None, Some(&request))
                .await?;
            match res.status() {
                StatusCode::OK => {
                    let body: LinkClaimResponse = api::json(res).await?;
                    let payload = device::open_device_link_payload(
                        &this.keypair,
                        &this.offer,
                        body.blob.as_bytes(),
                        &this.server,
                        now_u64(),
                    )?;
                    let pk_n = *this.keypair.public_key();
                    // `this` (fetch key and private ephemeral key) is dropped here.
                    return Ok(DeviceLinkReceived { payload, pk_n });
                }
                StatusCode::NO_CONTENT => continue,
                StatusCode::NOT_FOUND => {
                    return Err(ClientError::Invalid(
                        "the device link expired, was already collected, or was closed".into(),
                    ));
                }
                _ => return Err(api::error(res).await),
            }
        }
    }
}

/// The opened package a new device received. Not `Debug` and not `Clone`:
/// it carries the account Secret Key inside `klav-core`'s zeroizing type.
pub struct DeviceLinkReceived {
    payload: DeviceLinkPayload,
    pk_n: [u8; EPHEMERAL_PUBLIC_KEY_LEN],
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
    /// The new device's ephemeral public key bound into the signature.
    pub fn pk_n(&self) -> &[u8; EPHEMERAL_PUBLIC_KEY_LEN] {
        &self.pk_n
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
    /// The exact offer, needed to seal the package after approval.
    #[serde(skip)]
    offer: DeviceLinkOffer,
    /// N's ephemeral public key from the QR.
    #[serde(skip)]
    #[doc(hidden)]
    pub pk_n: [u8; EPHEMERAL_PUBLIC_KEY_LEN],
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
    offer: DeviceLinkOffer,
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
    pub(crate) pk_n: Option<[u8; EPHEMERAL_PUBLIC_KEY_LEN]>,
}

impl DeviceLinkOfferState {
    /// N's ephemeral public key (a public key, bound into the HPKE package
    /// and the account signature; never the private key).
    pub fn pk_n(&self) -> Option<&[u8; EPHEMERAL_PUBLIC_KEY_LEN]> {
        self.pk_n.as_ref()
    }
}

fn parse_pk(blob: &Blob) -> ClientResult<[u8; EPHEMERAL_PUBLIC_KEY_LEN]> {
    blob.as_bytes().try_into().map_err(|_| {
        ClientError::Security("the server returned a malformed device-link public key".into())
    })
}

impl Unlocked {
    /// Devices of the account, including QR provenance (`added_from_*`).
    pub async fn devices(&self) -> ClientResult<DeviceList> {
        self.get("/v1/devices").await
    }

    /// Inspects a mode-A `KD1-…` offer scanned or pasted on this signed-in
    /// device. Refuses a QR whose server digest is not this account's
    /// canonical server, naming this device's host.
    pub async fn inspect_device_link(&self, qr_text: &str) -> ClientResult<DeviceLinkPreview> {
        let offer = DeviceLinkOffer::parse(qr_text)?;
        let DeviceLinkOffer::A(a) = offer.clone() else {
            return Err(ClientError::Invalid(
                "this code is shown by a signed-in device; scan it on the new device instead"
                    .into(),
            ));
        };
        if !offer.matches_server(&self.account.server)? {
            return Err(ClientError::Invalid(format!(
                "this device is waiting on another server; your account is on {}",
                self.account.server
            )));
        }
        let state: LinkState = self.get(&format!("/v1/links/{}", a.link_id)).await?;
        Ok(DeviceLinkPreview {
            link_id: a.link_id,
            words: device::verification_code(&offer, &a.pk_n),
            waiting: state.waiting,
            same_network: state.same_network,
            expires_at: state.expires_at,
            offer,
            pk_n: a.pk_n,
        })
    }

    /// Opens a mode-B slot and returns the QR/text this device shows.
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
        let offer = DeviceLinkOffer::B(DeviceLinkOfferB::new(
            link_id,
            klav_core::crypto::device::generate_qr_nonce(),
            &server,
        )?);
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
        let offer = DeviceLinkOffer::parse(qr_text)?;
        let DeviceLinkOffer::B(_) = offer else {
            return Err(ClientError::Invalid(
                "this code is shown by a new device; inspect it as a mode-A link instead".into(),
            ));
        };
        Ok(DeviceLinkSlot {
            link_id: offer.link_id(),
            qr_text: offer.to_qr_text(),
            text: offer.to_text(),
            expires_at: 0,
            offer,
        })
    }

    /// Polls a mode-B slot for N's unauthenticated offer.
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
                    Some(device::verification_code(&slot.offer, &pk)),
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
        let pk_n = state.pk_n.ok_or_else(|| {
            ClientError::Invalid("the new device has not offered a key yet".into())
        })?;
        self.seal_and_upload(&slot.offer, &pk_n).await
    }

    async fn seal_and_upload(
        &self,
        offer: &DeviceLinkOffer,
        pk_n: &[u8; EPHEMERAL_PUBLIC_KEY_LEN],
    ) -> ClientResult<()> {
        let server = canonical(&self.account.server)?;
        let issued = now_u64();
        let expires = issued.saturating_add(5 * 60 * 1000);
        let signature = device::sign_device_link(
            &self.identity,
            self.account.account_id,
            offer.link_id(),
            pk_n,
            self.account.device_id,
            &server,
            issued,
        )?;
        let payload = DeviceLinkPayload::new(
            offer.link_id(),
            &server,
            self.account.email.clone(),
            self.account.account_id,
            read_secret_key(&self.home)?,
            ApprovedBy::new(self.account.device_id, self.account.device_name.clone())?,
            issued,
            expires,
            signature,
        )?;
        let blob = device::seal_device_link_payload(&payload, pk_n, offer)?;
        let body = LinkPayloadRequest {
            blob: blob.into(),
            signature: signature.to_bytes().as_slice().into(),
            pk_n: pk_n.as_slice().into(),
            issued_at_ms: issued,
            approved_by_device_id: self.account.device_id,
            server,
        };
        let res = self
            .authed(
                Method::PUT,
                &format!("/v1/links/{}/payload", offer.link_id()),
                &crate::api::Body::json(&body)?,
            )
            .await?;
        if res.status() != StatusCode::CREATED {
            return Err(api::error(res).await);
        }
        Ok(())
    }
}
