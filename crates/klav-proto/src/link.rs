//! Device-link relay slots (ADR 0029, and v2 in ADR 0057 §4.1).
//!
//! The server is a blind relay: it stores the sealed `0x22` package and the
//! account signature that proves who approved it, never the account Secret
//! Key in the clear. `fetch_key` only appears in a claim request and is never
//! stored.
//!
//! The new device's key `pk_n` is 32 bytes (X25519, a `KD1-` link) or 1216
//! bytes (X-Wing, a `KD2-` link), and the package's version follows it. In
//! mode A v2 the QR code carries only a commitment, so the new device
//! uploads its key in its claim, where the fetch key authenticates it.

use klav_core::crypto::device::LinkId;
use klav_core::ids::DeviceId;
use serde::{Deserialize, Serialize};

use crate::Blob;
use crate::auth::DeviceKind;

/// Slot mode (ADR 0029 §2): the new device shows the QR (`a`) or the existing
/// device shows it (`b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceLinkMode {
    /// The new device opened the slot by waiting for its package.
    A,
    /// The existing device opened the slot and the new device submitted an offer.
    B,
}

/// `POST /v1/links` (mode B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLinkRequest {
    /// Random slot ID the existing device put in its QR code.
    pub link_id: LinkId,
}

/// The unauthenticated offer of the new device (mode B),
/// `POST /v1/links/{id}/offer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkOfferRequest {
    /// N's ephemeral public key: X25519 (32 bytes) for a `KD1-` code, or
    /// X-Wing (1216 bytes) for a `KD2-` code.
    pub pk_n: Blob,
    /// `SHA-256(tuple("klav/v1/link/id", fetch_key))[0..16]` (16 bytes).
    pub claim_hash: Blob,
    /// Device name as N claims it. It is not authenticated.
    pub device_name: String,
    /// Device kind as N claims it. It is not authenticated.
    pub device_kind: DeviceKind,
}

/// A mode-B offer as the existing device reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkOffer {
    /// N's ephemeral public key (32 or 1216 bytes).
    pub pk_n: Blob,
    /// Device name as N claims it. It is not authenticated.
    pub device_name: String,
    /// Device kind as N claims it. It is not authenticated.
    pub device_kind: DeviceKind,
    /// When the offer arrived (Unix ms).
    pub created_at: i64,
}

/// `GET /v1/links/{id}` and the response body of `POST /v1/links`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkState {
    /// Slot ID.
    pub link_id: LinkId,
    /// Relay mode.
    pub mode: DeviceLinkMode,
    /// When the slot expires (Unix ms).
    pub expires_at: i64,
    /// Whether the new device has a claim long-poll open right now.
    pub waiting: bool,
    /// Whether the new device and this requesting device appear to be on the
    /// same public network. Absent when N has not offered or waited yet, or
    /// when either address is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_network: Option<bool>,
    /// The new device's mode-B offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<LinkOffer>,
    /// Mode A v2: the 1216-byte X-Wing key the new device uploaded with its
    /// fetch key. The approving device checks it against the commitment in
    /// the `KD2-` code it scanned before it seals anything. Absent in mode
    /// B and for a `KD1-` link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_n: Option<Blob>,
    /// Whether the sealed package is ready to collect.
    pub payload_ready: bool,
}

/// `PUT /v1/links/{id}/payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkPayloadRequest {
    /// Sealed `0x22` package, v1 or v2. The server never opens it.
    pub blob: Blob,
    /// Ed25519 account signature of ADR 0029 §5.3 (64 bytes):
    /// `klav/v1/sig/device-link` for a v1 package,
    /// `klav/v2/sig/device-link` for a v2 one.
    pub signature: Blob,
    /// N's ephemeral public key bound into the signature: 32 bytes with a
    /// v1 package, 1216 with a v2 one.
    pub pk_n: Blob,
    /// `issued_at_ms` bound into the signature.
    pub issued_at_ms: u64,
    /// Existing device that approved the link; it must be the session device.
    pub approved_by_device_id: DeviceId,
    /// Canonical server URL the package is for, as signed.
    pub server: String,
}

/// `POST /v1/links/claim`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkClaimRequest {
    /// Slot ID.
    pub link_id: LinkId,
    /// N's one-time fetch key (32 bytes). The server never stores or logs it.
    pub fetch_key: Blob,
    /// How long to wait, capped by the server at 60 seconds (default 60).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_secs: Option<u64>,
    /// Mode A v2 only: N's 1216-byte X-Wing key, which the `KD2-` code
    /// commits to. The fetch key in this request authenticates the upload,
    /// so whoever photographed the code cannot preempt the slot. The server
    /// keeps the first key and refuses another (`409`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_n: Option<Blob>,
}

impl std::fmt::Debug for LinkClaimRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkClaimRequest { .. }")
    }
}

/// Successful `POST /v1/links/claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkClaimResponse {
    /// Sealed `0x22` package, handed over exactly once.
    pub blob: Blob,
}
