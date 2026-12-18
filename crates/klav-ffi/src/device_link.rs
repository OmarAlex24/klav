//! Device linking with QR codes (ADR 0029), for the iOS engine and, with
//! the `daemon` feature, the Mac app's `klavd` engine. This build shows
//! `KD2-` codes (ADR 0057 §4.1) and reads the `KD1-` codes of older
//! devices; the FFI only carries the codes and the words as text.

use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use klav_client::device_link::{DeviceLinkNew, DeviceLinkReceived, login_with_device_link};
use klav_core::crypto::device::DeviceLinkMode;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::v2::AnyDeviceLinkOffer;

use crate::types::{
    DeviceInfo, DeviceLinkOfferStateInfo, DeviceLinkPreviewInfo, DeviceLinkReceivedInfo,
    DeviceLinkSlotInfo,
};
use crate::{KlavCore, KlavError, KlavResult, guard};

#[cfg(feature = "daemon")]
use crate::daemon::DaemonEngine;
#[cfg(feature = "daemon")]
use klav_daemon::protocol::Request;

enum Pending {
    Waiting(DeviceLinkNew),
    Received(DeviceLinkReceived),
    Done,
}

/// A new device's pending device-link login. The Secret Key it receives
/// never crosses the FFI as a string: it stays in this Rust object until
/// [`KlavCore::finish_device_link_login`] uses it, and is zeroized when the
/// object is dropped or cancelled.
#[derive(uniffi::Object)]
pub struct DeviceLinkLogin {
    state: Mutex<Pending>,
    /// Every request of the link runs here, mode B's offer included: the
    /// link's HTTP client keeps its connections, and a kept connection is
    /// driven by a task on the runtime that opened it. On another runtime,
    /// idle outside its own calls, the claim would sit on that connection
    /// until the request timed out. `Option` so [`Drop`] can call
    /// [`tokio::runtime::Runtime::shutdown_background`] without blocking
    /// the releasing thread (Swift's `@MainActor`) on an in-flight DNS
    /// lookup after cancellation.
    runtime: Option<tokio::runtime::Runtime>,
    /// Set by [`DeviceLinkLogin::cancel`], under `state`'s lock; ends a
    /// claim that is waiting.
    cancelled: tokio::sync::watch::Sender<bool>,
}

impl Drop for DeviceLinkLogin {
    fn drop(&mut self) {
        *guard(&self.state) = Pending::Done;
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl DeviceLinkLogin {
    fn from_pending(pending: DeviceLinkNew, runtime: tokio::runtime::Runtime) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(Pending::Waiting(pending)),
            runtime: Some(runtime),
            cancelled: tokio::sync::watch::Sender::new(false),
        })
    }

    /// Creates the link's own runtime and runs `make` on it, so every HTTP
    /// request of the link (mode B's offer and every claim) shares the same
    /// runtime by construction.
    fn start_async<F>(make: F) -> KlavResult<Arc<Self>>
    where
        F: std::future::Future<Output = klav_client::ClientResult<DeviceLinkNew>>,
    {
        let runtime = crate::one_shot()?;
        let pending = runtime.block_on(make)?;
        Ok(Self::from_pending(pending, runtime))
    }

    fn waiting(&self) -> KlavResult<DeviceLinkNew> {
        let mut state = guard(&self.state);
        match std::mem::replace(&mut *state, Pending::Done) {
            Pending::Waiting(pending) => Ok(pending),
            other => {
                *state = other;
                Err(KlavError::invalid("this device link is not waiting"))
            }
        }
    }
}

#[uniffi::export]
impl DeviceLinkLogin {
    /// Exact QR contents (`KD2-…`, or `KD1-…` after an older device's code).
    pub fn qr_text(&self) -> KlavResult<String> {
        match &*guard(&self.state) {
            Pending::Waiting(p) => Ok(p.qr_text()),
            _ => Err(KlavError::invalid("this device link is not waiting")),
        }
    }

    /// Copyable grouped `KD2-…` text.
    pub fn text(&self) -> KlavResult<String> {
        match &*guard(&self.state) {
            Pending::Waiting(p) => Ok(p.text()),
            _ => Err(KlavError::invalid("this device link is not waiting")),
        }
    }

    /// Six verification words of this device.
    pub fn words(&self) -> KlavResult<String> {
        match &*guard(&self.state) {
            Pending::Waiting(p) => Ok(p.words()),
            _ => Err(KlavError::invalid("this device link is not waiting")),
        }
    }

    /// Slot ID, base64url.
    pub fn link_id(&self) -> KlavResult<String> {
        match &*guard(&self.state) {
            Pending::Waiting(p) => Ok(p.link_id().to_string()),
            _ => Err(KlavError::invalid("this device link is not waiting")),
        }
    }

    /// Client-side wait expiry (Unix ms).
    pub fn expires_at_ms(&self) -> KlavResult<u64> {
        match &*guard(&self.state) {
            Pending::Waiting(p) => Ok(p.expires_at_ms()),
            _ => Err(KlavError::invalid("this device link is not waiting")),
        }
    }

    /// Blocks in a long-poll until the other device approves, then opens
    /// and validates the package. The Secret Key stays in this object.
    /// [`DeviceLinkLogin::cancel`], from another thread, ends it at once.
    pub fn claim(&self) -> KlavResult<DeviceLinkReceivedInfo> {
        let pending = self.waiting()?;
        let mut cancelled = self.cancelled.subscribe();
        let received = self
            .runtime
            .as_ref()
            .expect("runtime lives until drop")
            .block_on(async {
                let mut claim = pin!(pending.claim());
                let mut cancel = pin!(cancelled.wait_for(|c| *c));
                // `poll_fn` instead of `tokio::select!`: `klav-ffi` does not
                // enable tokio's `macros` feature.
                std::future::poll_fn(|cx| {
                    if cancel.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    claim.as_mut().poll(cx).map(Some)
                })
                .await
            });
        let received = received.ok_or_else(cancelled_link)??;
        let mut state = guard(&self.state);
        // A cancel that came as the package arrived drops it here.
        if *self.cancelled.borrow() {
            return Err(cancelled_link());
        }
        let info = DeviceLinkReceivedInfo {
            server: received.server().to_owned(),
            email: received.email().to_owned(),
            account_id: received.account_id().to_string(),
            approved_by_device_id: received.approved_by_device_id().to_string(),
            approved_by_name: received.approved_by_name().to_owned(),
            link_id: received.link_id().to_string(),
            issued_at_ms: received.issued_at_ms(),
        };
        *state = Pending::Received(received);
        Ok(info)
    }

    /// Cancels before, during or after the wait; a waiting
    /// [`DeviceLinkLogin::claim`] ends at once, and the received Secret
    /// Key, if any, is zeroized here.
    pub fn cancel(&self) {
        let mut state = guard(&self.state);
        *state = Pending::Done;
        self.cancelled.send_replace(true);
    }
}

fn cancelled_link() -> KlavError {
    KlavError::invalid("the device link was cancelled")
}

#[uniffi::export]
impl KlavCore {
    /// Starts mode A on a new device: this device shows the returned
    /// `KD2-` QR, with no network yet. Its X-Wing key goes to the server
    /// with [`DeviceLinkLogin::claim`], authenticated by the fetch key.
    pub fn start_device_link_login(&self, server: String) -> KlavResult<Arc<DeviceLinkLogin>> {
        let pending = DeviceLinkNew::mode_a(&server)?;
        Ok(DeviceLinkLogin::from_pending(pending, crate::one_shot()?))
    }

    /// Starts mode B on a new device from the signed-in device's `KD2-…`
    /// (or an older device's `KD1-…`). The offer goes out on the link's own
    /// runtime, which its claim uses too: not this engine's.
    pub fn submit_device_link_code(
        &self,
        qr_text: String,
        device_name: String,
    ) -> KlavResult<Arc<DeviceLinkLogin>> {
        DeviceLinkLogin::start_async(DeviceLinkNew::mode_b(
            &qr_text,
            &device_name,
            crate::DEVICE_KIND,
        ))
    }

    /// Finishes a linked login with the master password. This runs the
    /// usual OPAQUE login with `link_id` and verifies the ADR 0029 §5.3
    /// account signature; a bad signature signs out and deregisters the
    /// device in `klav-client`. On success the account is unlocked here and
    /// Face ID is enrolled when a keystore is given. The pending object is
    /// consumed either way.
    pub fn finish_device_link_login(
        &self,
        link: Arc<DeviceLinkLogin>,
        password: String,
        device_name: String,
        keystore: Option<Arc<dyn crate::PlatformKeystore>>,
    ) -> KlavResult<bool> {
        let password = zeroize::Zeroizing::new(password);
        let received = {
            let mut state = guard(&link.state);
            match std::mem::replace(&mut *state, Pending::Done) {
                Pending::Received(received) => received,
                other => {
                    *state = other;
                    return Err(KlavError::invalid(
                        "the device-link package has not arrived",
                    ));
                }
            }
        };
        let unlocked = self.runtime.block_on(login_with_device_link(
            &self.home,
            &received,
            &MasterPassword::new(password.as_str()),
            &device_name,
            crate::DEVICE_KIND,
        ))?;
        drop(received);
        self.opened(unlocked, keystore)
    }

    /// Devices of the account, including QR provenance.
    pub fn devices(&self) -> KlavResult<Vec<DeviceInfo>> {
        self.polling(|u| {
            let list = self.runtime.block_on(u.devices())?;
            Ok(list
                .devices
                .into_iter()
                .map(|d| DeviceInfo {
                    id: d.id.to_string(),
                    name: d.name,
                    kind: format!("{:?}", d.kind).to_lowercase(),
                    created_at: d.created_at,
                    last_seen_at: d.last_seen_at,
                    revoked_at: d.revoked_at,
                    this_device: d.current,
                    added_from_device_id: d.added_from_device_id.map(|id| id.to_string()),
                    added_from_device_name: d.added_from_device_name,
                })
                .collect())
        })
    }

    /// Inspects a mode-A `KD2-…` (or `KD1-…`) scanned or pasted on this
    /// signed-in device.
    pub fn inspect_device_link(&self, qr_text: String) -> KlavResult<DeviceLinkPreviewInfo> {
        self.with(|u| {
            let p = self.runtime.block_on(u.inspect_device_link(&qr_text))?;
            Ok(DeviceLinkPreviewInfo {
                link_id: p.link_id.to_string(),
                words: p.words,
                waiting: p.waiting,
                same_network: p.same_network,
                expires_at_ms: p.expires_at,
            })
        })
    }

    /// Opens a mode-B slot; this signed-in device shows the QR.
    pub fn open_device_link(&self) -> KlavResult<DeviceLinkSlotInfo> {
        self.with(|u| {
            let s = self.runtime.block_on(u.open_device_link())?;
            Ok(DeviceLinkSlotInfo {
                link_id: s.link_id.to_string(),
                qr_text: s.qr_text,
                text: s.text,
                expires_at_ms: s.expires_at,
            })
        })
    }

    /// Polls the mode-B slot identified by its QR text.
    pub fn poll_device_link(&self, qr_text: String) -> KlavResult<DeviceLinkOfferStateInfo> {
        self.with(|u| {
            let slot = u.device_link_slot(&qr_text)?;
            let s = self.runtime.block_on(u.poll_device_link(&slot))?;
            Ok(DeviceLinkOfferStateInfo {
                ready: s.ready,
                device_name: s.device_name,
                device_kind: s.device_kind.map(|k| format!("{k:?}").to_lowercase()),
                words: s.words,
                same_network: s.same_network,
                waiting: s.waiting,
                expires_at_ms: s.expires_at,
            })
        })
    }

    fn approve_link_inner(&self, qr_text: &str, words: &str) -> KlavResult<()> {
        self.with(|u| {
            let parsed = AnyDeviceLinkOffer::parse(qr_text)?;
            match parsed.mode() {
                DeviceLinkMode::A => {
                    let preview = self.runtime.block_on(u.inspect_device_link(qr_text))?;
                    if preview.words != words {
                        return Err(KlavError::Security {
                            message: "the device-link words changed; nothing was approved".into(),
                        });
                    }
                    self.runtime.block_on(u.approve_device_link_a(&preview))?;
                }
                DeviceLinkMode::B => {
                    let slot = u.device_link_slot(qr_text)?;
                    let state = self.runtime.block_on(u.poll_device_link(&slot))?;
                    if state.words.as_deref() != Some(words) {
                        return Err(KlavError::Security {
                            message: "the device-link words changed; nothing was approved".into(),
                        });
                    }
                    self.runtime
                        .block_on(u.approve_device_link_b(&slot, &state))?;
                }
            }
            Ok(())
        })
    }

    /// Approves after Face ID/device-owner presence. The app must already
    /// have shown the words and received the person's explicit confirmation.
    pub fn approve_device_link(
        &self,
        qr_text: String,
        words: String,
        keystore: Arc<dyn crate::PlatformKeystore>,
        reason: String,
    ) -> KlavResult<()> {
        let account = klav_client::account(&self.home)?;
        crate::biometric::confirm(&self.home, account.local_context(), &keystore, &reason)?;
        self.approve_link_inner(&qr_text, &words)
    }

    /// Approves with the master password instead of biometrics. A wrong
    /// password approves nothing.
    pub fn approve_device_link_with_password(
        &self,
        qr_text: String,
        words: String,
        password: String,
    ) -> KlavResult<()> {
        let password = zeroize::Zeroizing::new(password);
        klav_client::unlock_with_password(&self.home, &MasterPassword::new(password.as_str()))
            .map(drop)?;
        self.approve_link_inner(&qr_text, &words)
    }
}

#[cfg(feature = "daemon")]
fn daemon_preview(p: klav_daemon::protocol::DeviceLinkPreviewInfo) -> DeviceLinkPreviewInfo {
    DeviceLinkPreviewInfo {
        link_id: p.link_id,
        words: p.words,
        waiting: p.waiting,
        same_network: p.same_network,
        expires_at_ms: p.expires_at,
    }
}

#[cfg(feature = "daemon")]
#[uniffi::export]
impl DaemonEngine {
    /// Devices of the account, including QR provenance.
    pub fn devices(&self) -> KlavResult<Vec<DeviceInfo>> {
        let list: klav_proto::auth::DeviceList = self.call(Request::Devices)?;
        Ok(list
            .devices
            .into_iter()
            .map(|d| DeviceInfo {
                id: d.id.to_string(),
                name: d.name,
                kind: format!("{:?}", d.kind).to_lowercase(),
                created_at: d.created_at,
                last_seen_at: d.last_seen_at,
                revoked_at: d.revoked_at,
                this_device: d.current,
                added_from_device_id: d.added_from_device_id.map(|id| id.to_string()),
                added_from_device_name: d.added_from_device_name,
            })
            .collect())
    }

    /// Inspects a mode-A `KD2-…` (or `KD1-…`) scanned or pasted on this Mac.
    pub fn inspect_device_link(&self, qr_text: String) -> KlavResult<DeviceLinkPreviewInfo> {
        self.call::<klav_daemon::protocol::DeviceLinkPreviewInfo>(Request::DeviceLinkInspect {
            qr_text,
        })
        .map(daemon_preview)
    }

    /// Opens a mode-B slot; this Mac shows the QR.
    pub fn open_device_link(&self) -> KlavResult<DeviceLinkSlotInfo> {
        let s: klav_daemon::protocol::DeviceLinkSlotInfo = self.call(Request::DeviceLinkOpen)?;
        Ok(DeviceLinkSlotInfo {
            link_id: s.link_id,
            qr_text: s.qr_text,
            text: s.text,
            expires_at_ms: s.expires_at,
        })
    }

    /// Polls the mode-B slot identified by its QR text.
    pub fn poll_device_link(&self, qr_text: String) -> KlavResult<DeviceLinkOfferStateInfo> {
        let s: klav_daemon::protocol::DeviceLinkOfferStateInfo =
            self.call(Request::DeviceLinkPoll { qr_text })?;
        Ok(DeviceLinkOfferStateInfo {
            ready: s.ready,
            device_name: s.device_name,
            device_kind: s.device_kind.map(|k| format!("{k:?}").to_lowercase()),
            words: s.words,
            same_network: s.same_network,
            waiting: s.waiting,
            expires_at_ms: s.expires_at,
        })
    }

    /// Approves with `klavd`'s Touch ID/presence policy.
    pub fn approve_device_link(&self, qr_text: String, words: String) -> KlavResult<()> {
        self.approve_device_link_with_password(qr_text, words, None)
    }

    /// Approves with the master password when Touch ID is unavailable or
    /// the person chooses it.
    pub fn approve_device_link_with_password(
        &self,
        qr_text: String,
        words: String,
        password: Option<String>,
    ) -> KlavResult<()> {
        let password = password.map(zeroize::Zeroizing::new);
        let password = password.as_deref().map(klav_client::ops::SecretText::new);
        let _: serde_json::Value = self.call(Request::DeviceLinkApprove {
            qr_text,
            words,
            password,
        })?;
        Ok(())
    }
}
