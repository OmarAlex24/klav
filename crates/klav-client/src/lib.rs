//! Klav client library.
//!
//! Everything a Klav client needs besides the user interface: sign-up and
//! log-in (OPAQUE), the session and its refresh, the encrypted local cache,
//! delta sync with rollback detection (threat T7) and item CRUD. All
//! cryptography is delegated to `klav-core`; this crate only moves blobs
//! between the server, the disk and memory.
//!
//! Used by the `klav` CLI (direct mode) and by the `klavd` daemon, which
//! keeps an [`Unlocked`] vault in memory.
//!
//! Local state lives in a [`Home`] directory (see `docs/cli.md`):
//!
//! | File | Contents | Protection |
//! |---|---|---|
//! | `account.json` | server, e-mail, IDs, account keyset, local identity | mode 0600; secrets inside are ciphertext |
//! | `secret-key` | the Secret Key (text form) | mode 0600 |
//! | `session.bin` | access and refresh tokens | sealed with the local key |
//! | `cache.bin` | synced vaults (ciphertext) and high-water marks | sealed with the local key |
//! | `deletion.bin` | the account's deletion as this device knows it, and whether the server already deleted it (ADR 0037 §3) | sealed with the local key (purpose `deletion`) |
//! | `revocations.bin` | revocations whose key rotation the person asked for here and that are not finished (ADR 0033, amendment of 2026-11-10, F4) | sealed with the local key (purpose `revocations`) |
//! | `sandbox-marks.bin` | the highest heartbeat `seq` this device accepted per credential proxy, under its current store epoch (ADR 0036 E3.3) | sealed with the local key (purpose `sandbox-marks`) |
//! | `vault-keys.bin` | the newest owner vault-key wrap generation (`0x09`) this device trusted per vault, and the SHA-256 of the wrap at it (ADR 0057 §2, layer 11) | sealed with the local key (purpose `vault-keys`) |
//! | `pqc-cutover.bin` | what this device still owes of the post-quantum cutover it ran: projects and items to rotate, grants to issue again (ADR 0057 stage B) | sealed with the local key (purpose `pqc-cutover`) |
//! | `generator-outbox.bin` | generated passwords not uploaded yet (ADR 0022 §2) | sealed with the local key (`0x43`) |
//! | `outbox.bin` | passkeys registered and used without network, on iOS (ADR 0020 §11) | sealed with the local key (`0x43`) |
//! | `health.json` | health settings: the breach check, off by default (ADR 0022 §4) | mode 0600; not secret |
//! | `server-moved` | the server URL the account moved off, until `klav status` reports it (ADR 0028 §4) | mode 0600; not secret |

pub mod activity;
pub mod agent_labels;
pub mod agent_passkeys;
pub mod agents;
pub mod api;
mod attach;
pub mod audit;
mod auth;
pub mod bridges;
pub mod cutover;
pub mod deletion;
pub mod device_link;
pub mod environments;
mod error;
pub mod fill;
pub mod grant_change;
#[cfg(feature = "health")]
pub mod health;
pub mod history;
pub mod home;
pub mod hosted_proxy;
pub mod import;
pub mod issuers;
pub mod item_grants;
pub mod kit;
#[cfg(unix)]
pub mod local_proxy;
pub mod offer;
pub mod ops;
pub mod passkey_outbox;
pub mod passkeys;
pub mod pause;
pub mod permission_requests;
pub mod pg_approval;
pub mod preferences;
pub mod proxy_access;
pub mod proxy_admin;
mod push;
pub mod revoke;
pub mod rotate;
pub mod sandbox_revoke;
pub mod sandbox_state;
pub mod sandboxes;
pub mod secret_requests;
pub mod server;
mod session;
mod state;
mod sync;
pub mod tasks;
mod url;
mod vault_key;

pub use attach::MAX_ATTACHMENT_BYTES;
pub use auth::{
    LoginRequest, PasswordCheck, SignupRequest, account, emergency_kit, forget_account, login,
    set_server, signup, signup_with, unlock_with_local_key, unlock_with_password,
};
pub use error::{ClientError, ClientResult};
pub use home::Home;
pub use server::DEFAULT_SERVER;
pub use session::{
    ItemFilter, ItemLocation, ItemSummary, ProjectSummary, Resolved, SessionRead, SyncFetch,
    SyncPlan, Unlocked, VaultSummary,
};
pub use state::AccountFile;
pub use sync::SyncReport;
pub use url::ServerUrl;

/// The import formats and merge rules (ADR 0024).
pub use klav_import;

/// Name of the vault created at sign-up.
pub const DEFAULT_VAULT: &str = "Personal";
/// Name of the project created in every new vault (design §12: items go to
/// "General" unless a project is given).
pub const DEFAULT_PROJECT: &str = "General";
/// The coarse format version this build reports to a server that tracks
/// them (`PUT /v1/devices/current/format`, ADR 0057 §5):
/// [`DEVICE_FORMAT_V2`](klav_proto::auth::DEVICE_FORMAT_V2). From layer
/// 10 on, this build reads every format of ADR 0057 §3.4 a device meets:
/// the owner's `0x09` wrap, the v2 public identity (`0x05`), proposals and
/// sealed statements (`0x25`, `0x29`), device-link offers and packages
/// (`KD2-`, `0x22`), with `0x21` and `0x23` read by agents and `0x28` by
/// the enclave. Reporting `2` means "ready for stage B", never that it
/// started: only the person starts it (layer 11), and once every active
/// device reports `2`, agents and `klav-proxy` seal `0x25` and `0x29` in
/// v2 (T334, T339).
pub const CLIENT_FORMAT_VERSION: u32 = klav_proto::auth::DEVICE_FORMAT_V2;
