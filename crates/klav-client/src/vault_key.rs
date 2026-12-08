//! Who chose a vault key (ADR 0030 §1, spec §8.3), and which wrap opens it
//! (ADR 0057 §2, spec §5.3).
//!
//! HPKE only proves the shared vault key was sealed **for** this account,
//! and the server knows the account's public identity. So the account signs
//! its own shared key and the client only uses a vault whose key:
//!
//! * belongs to this account (`owner_account_id == account_id`, while
//!   sharing with people does not exist);
//! * carries a signature that verifies with this account's identity (the
//!   one sealed with the KEK, never one the server hands out);
//! * or, for vaults created before the signature, is unsigned **and** this
//!   device has not finished its one-time signing pass (TOFU) nor ever seen
//!   that vault signed.
//!
//! A vault key may also come as the owner's symmetric wrap (`kind = 0x09`,
//! ADR 0057 §2), which opens with the account wrap key and no public-key
//! cryptography: beside the `0x20` in stage A ([`Vault::owner_wrap`], which
//! this device writes for every vault of the account that lacks one,
//! [`owner_wrap`]), or as the `shared_key` itself once stage B removes the
//! `0x20`. Where there is one, this device uses it and not the `0x20`. A
//! `0x09`:
//!
//! * must come with its generation and a signature by this account over it
//!   (`klav/v2/sig/vault-key`): never trusted on first use;
//! * may never go below the newest generation this device trusted for
//!   that vault, and once one is trusted the vault never goes back to a
//!   `0x20` alone ([`VAULT_KEYS_FILE`]). As in T7, a device that never saw
//!   the vault cannot tell a consistent rollback before its first sync.

use std::collections::BTreeMap;

use klav_core::crypto::context::VaultContext;
use klav_core::crypto::encoding::{FORMAT_VERSION_V1, Kind, peek_header};
use klav_core::crypto::identity::{IdentityKeyPair, PublicIdentity};
use klav_core::crypto::keys::{AccountWrapKey, LocalKey, VaultKey};
use klav_core::crypto::local::{LocalContext, open_local_data, seal_local_data};
use klav_core::crypto::share::{open_shared_vault_key, verify_vault_key};
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::crypto::wrap::{
    open_owner_vault_key, sign_owner_vault_key, verify_owner_vault_key, wrap_owner_vault_key,
};
use klav_core::ids::{AccountId, VaultId};
use klav_proto::Blob;
use klav_proto::vault::{OwnerWrap, Vault};
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, ClientResult};
use crate::home::Home;
use crate::state::Marks;

/// `$KLAV_HOME/vault-keys.bin`: the newest owner-wrap generation this
/// device trusted for each vault (spec §12.2, ADR 0057 §2). Sealed with the
/// local key (purpose `vault-keys`); kept apart from `cache.bin`, whose
/// closed schema an older client would refuse with a new field, so
/// `klav sync --reset-cache` keeps it too. Removed with the account.
pub(crate) const VAULT_KEYS_FILE: &str = "vault-keys.bin";
/// The purpose of [`VAULT_KEYS_FILE`]'s sealing.
const PURPOSE_VAULT_KEYS: &str = "vault-keys";
/// Format of [`VAULT_KEYS_FILE`]'s contents.
const VAULT_KEYS_VERSION: u32 = 1;
/// The generation of the owner wrap stage A writes beside a `0x20` (ADR
/// 0057 §5): the same key as the `0x20`, never rotated here. Rotations
/// (stage B, layer 11) take it up from there.
pub(crate) const STAGE_A_GENERATION: u32 = 1;

/// Why a vault key may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyTrust {
    /// A `0x20` signed by this account.
    Signed,
    /// A `0x20` created before the signature: usable until this device
    /// signs it.
    Unsigned,
    /// A `0x09` signed by this account at this generation, not below the
    /// newest one this device trusted.
    Wrapped(u32),
}

/// Why a vault key is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyRefusal {
    /// It goes back from what this device already trusted: an owner wrap
    /// of an older generation, or an HPKE share after an owner wrap (ADR
    /// 0057 §2). The sync that brings it fails, as any rollback does (T7).
    Rollback(String),
    /// Anything else: another account's, unsigned, damaged or newer.
    Refused(String),
}

impl std::fmt::Display for KeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rollback(why) | Self::Refused(why) => f.write_str(why),
        }
    }
}

/// What [`VAULT_KEYS_FILE`] was when it was read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum FileState {
    /// Read, or written since.
    #[default]
    Read,
    /// There was none.
    Missing,
    /// It does not open or parse at this format: written again.
    Damaged,
    /// A later format: never written by this one.
    Newer,
}

/// The newest `0x09` generation this device trusted per vault, as
/// [`VAULT_KEYS_FILE`] keeps it, raised by the owner wraps that this
/// device's sealed `cache.bin` holds ([`Generations::witness`]).
///
/// Only reads trust a generation here. When ADR 0057's layer 11 rotates
/// vault keys, two devices could both write generation `g + 1` with
/// different keys: the server must then compare and swap the generation,
/// so the second writer is refused, because this floor only catches a
/// generation going down.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Generations {
    trusted: BTreeMap<VaultId, u32>,
    file: FileState,
    /// Why the file could not be used, for the vault list's warnings.
    pub(crate) warning: Option<String>,
}

/// One entry of [`VAULT_KEYS_FILE`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    vault: VaultId,
    generation: u32,
}

/// [`VAULT_KEYS_FILE`]'s contents: `{v: 1, vaults: [{vault, generation}]}`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationsFile {
    v: u32,
    vaults: Vec<Entry>,
}

impl Generations {
    /// The newest generation trusted for `vault`, if any.
    pub(crate) fn get(&self, vault: VaultId) -> Option<u32> {
        self.trusted.get(&vault).copied()
    }

    /// Trusts `generation` for `vault` in memory only (tests).
    #[cfg(test)]
    pub(crate) fn pin_for_tests(&mut self, vault: VaultId, generation: u32) {
        raise_into(&mut self.trusted, &[(vault, generation)]);
    }

    /// Reads [`VAULT_KEYS_FILE`] (its `v` first, so a later layout is
    /// never misread). When it cannot be used, [`Generations::warning`]
    /// says so; [`Generations::witness`] then takes the floor from this
    /// device's cache.
    pub(crate) fn load(home: &Home, key: &LocalKey, ctx: &LocalContext) -> Self {
        #[derive(Deserialize)]
        struct Format {
            v: u32,
        }
        let blob = match std::fs::read(home.file(VAULT_KEYS_FILE)) {
            Ok(blob) => blob,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Self {
                    file: FileState::Missing,
                    ..Self::default()
                };
            }
            Err(_) => return Self::damaged(),
        };
        let Ok(json) = open_local_data(key, ctx, PURPOSE_VAULT_KEYS, &blob) else {
            return Self::damaged();
        };
        match serde_json::from_slice::<Format>(&json) {
            Ok(f) if f.v > VAULT_KEYS_VERSION => {
                return Self {
                    file: FileState::Newer,
                    warning: Some(format!(
                        "{VAULT_KEYS_FILE} is of a newer version of Klav (format {}): vault keys \
                         are checked against the owner-wrap generations in this device's cache \
                         only, and the file is left as it is. Update Klav",
                        f.v
                    )),
                    ..Self::default()
                };
            }
            Ok(f) if f.v == VAULT_KEYS_VERSION => {}
            _ => return Self::damaged(),
        }
        serde_json::from_slice::<GenerationsFile>(&json).map_or_else(
            |_| Self::damaged(),
            |file| Self {
                trusted: file
                    .vaults
                    .into_iter()
                    .map(|e| (e.vault, e.generation))
                    .collect(),
                ..Self::default()
            },
        )
    }

    fn damaged() -> Self {
        Self {
            file: FileState::Damaged,
            warning: Some(format!(
                "{VAULT_KEYS_FILE} cannot be read: vault keys are checked against the owner-wrap \
                 generations in this device's cache only, and the file is written again with them"
            )),
            ..Self::default()
        }
    }

    /// At unlock, this device's sealed `cache.bin` is a second witness:
    /// the owner wraps it holds that verify (`cached`, at generations not
    /// below the file's) raise the floor and are written back. So a
    /// [`VAULT_KEYS_FILE`] that is missing or damaged never resets the
    /// floor of a vault the cache still holds, and a missing one while the
    /// cache holds owner wraps gets its own warning.
    pub(crate) fn witness(
        &mut self,
        cached: &[(VaultId, u32)],
        home: &Home,
        key: &LocalKey,
        ctx: &LocalContext,
    ) -> ClientResult<()> {
        if cached.is_empty() {
            return Ok(());
        }
        if self.file == FileState::Missing {
            self.warning = Some(format!(
                "{VAULT_KEYS_FILE} was missing while this device's cache held vaults with an \
                 owner key wrap: their newest generations come from the cache and are written \
                 again"
            ));
        }
        self.raise(cached, home, key, ctx)
    }

    /// Merges what [`VAULT_KEYS_FILE`] holds now: another process of this
    /// device (the CLI next to `klavd`) may have raised a generation since
    /// this one read it. Never lowers anything and never writes. It takes
    /// no lock: every write replaces the file whole with a rename
    /// ([`crate::home::write_private`]), so a read sees one complete
    /// version or the other, and an async sync never waits on another
    /// process's lock here.
    pub(crate) fn refresh(&mut self, home: &Home, key: &LocalKey, ctx: &LocalContext) {
        let stored = Self::load(home, key, ctx);
        if stored.file == FileState::Newer {
            self.file = FileState::Newer;
        }
        let stored: Vec<(VaultId, u32)> = stored.trusted.into_iter().collect();
        raise_into(&mut self.trusted, &stored);
    }

    /// Raises the generations of `seen` (never lowers one), here and in
    /// [`VAULT_KEYS_FILE`], read again under the home's lock so another
    /// process of this device that stored a later one keeps it. A file of
    /// a later format is never written.
    pub(crate) fn raise(
        &mut self,
        seen: &[(VaultId, u32)],
        home: &Home,
        key: &LocalKey,
        ctx: &LocalContext,
    ) -> ClientResult<()> {
        let raised = raise_into(&mut self.trusted, seen);
        let rewrite = matches!(self.file, FileState::Missing | FileState::Damaged);
        if !(raised || rewrite && !self.trusted.is_empty()) || self.file == FileState::Newer {
            return Ok(());
        }
        let _lock = home.lock()?;
        let stored = Self::load(home, key, ctx);
        if stored.file == FileState::Newer {
            self.file = FileState::Newer;
            return Ok(());
        }
        let stored: Vec<(VaultId, u32)> = stored.trusted.into_iter().collect();
        raise_into(&mut self.trusted, &stored);
        let json = serde_json::to_vec(&GenerationsFile {
            v: VAULT_KEYS_VERSION,
            vaults: self
                .trusted
                .iter()
                .map(|(vault, generation)| Entry {
                    vault: *vault,
                    generation: *generation,
                })
                .collect(),
        })
        .map_err(|e| ClientError::Invalid(format!("vault key generations: {e}")))?;
        let blob = seal_local_data(key, ctx, PURPOSE_VAULT_KEYS, &json)?;
        crate::home::write_private(&home.file(VAULT_KEYS_FILE), &blob)?;
        // Written again. A warning stays for this session: the person
        // should know the file was missing or damaged.
        self.file = FileState::Read;
        Ok(())
    }
}

/// Raises `trusted` to `seen`; whether anything went up.
fn raise_into(trusted: &mut BTreeMap<VaultId, u32>, seen: &[(VaultId, u32)]) -> bool {
    let mut raised = false;
    for &(vault, generation) in seen {
        if trusted.get(&vault).is_none_or(|&known| known < generation) {
            trusted.insert(vault, generation);
            raised = true;
        }
    }
    raised
}

/// Checks the owner, the format and the signature of a vault's key, and
/// for a `0x09` its generation against `generations`. `Err` is the reason
/// to refuse the vault; a [`KeyRefusal::Rollback`] is also a reason to fail
/// the sync that brought it.
pub(crate) fn check(
    account: &PublicIdentity,
    account_id: AccountId,
    vault_id: VaultId,
    vault: &Vault,
    marks: &Marks,
    generations: &Generations,
) -> Result<KeyTrust, KeyRefusal> {
    let refused = |why: String| Err(KeyRefusal::Refused(why));
    if vault.id != vault_id {
        return refused(format!("the server answered for vault {}", vault.id));
    }
    if vault.owner_account_id != account_id {
        return refused(format!(
            "it belongs to account {}, not to this account",
            vault.owner_account_id
        ));
    }
    let ctx = VaultContext {
        account: account_id,
        vault: vault_id,
    };
    let pinned = generations.get(vault_id);
    match peek_header(vault.shared_key.as_bytes()) {
        Ok((FORMAT_VERSION_V1, kind)) if kind == Kind::VaultKeyWrap as u8 => {
            if vault.owner_wrap.is_some() {
                return refused("its key is an owner wrap and comes with a second one".to_owned());
            }
            check_wrap(account, &ctx, &WrapParts::of(vault), pinned)
        }
        Ok((FORMAT_VERSION_V1, kind)) if kind == Kind::SharedVaultKey as u8 => {
            // Stage A: the owner wrap beside the `0x20` is what this device
            // uses; the `0x20` stays for devices that do not read it.
            if let Some(wrap) = &vault.owner_wrap {
                if vault.shared_key_generation.is_some() {
                    return refused(
                        "its HPKE key comes with a generation, which only an owner key wrap has"
                            .to_owned(),
                    );
                }
                // The `0x20` kept for older devices must still be this
                // account's, as ADR 0030 §1 asks of any `0x20`: a signature
                // that does not verify, or one the server strips after this
                // device saw it, is refused. One that comes unsigned beside
                // the wrap no honest client writes: this device opens the
                // vault with the wrap and never signs that `0x20`
                // ([`unsigned_share_beside_wrap`]).
                if vault.shared_key_signature.is_some() || marks.signed_vaults.contains(&vault_id) {
                    check_shared(account, &ctx, vault, marks)?;
                }
                return check_wrap(account, &ctx, &WrapParts::beside(wrap), pinned);
            }
            if let Some(generation) = pinned {
                return Err(KeyRefusal::Rollback(format!(
                    "its key went back to an HPKE share after this device trusted its owner \
                     wrap at generation {generation}"
                )));
            }
            // Only an owner wrap has a generation: fail closed on a server
            // whose answer does not hold together.
            if vault.shared_key_generation.is_some() {
                return refused(
                    "its HPKE key comes with a generation, which only an owner key wrap has"
                        .to_owned(),
                );
            }
            check_shared(account, &ctx, vault, marks)
        }
        Ok((FORMAT_VERSION_V1, kind)) => refused(format!("its key is of kind {kind:#04x}")),
        Ok((version, _)) => refused(
            match klav_core::crypto::CryptoError::UnsupportedVersion(version).newer_format() {
                Some(newer) => ClientError::UnsupportedVersion(newer).to_string(),
                None => format!("its key is damaged (format version {version})"),
            },
        ),
        Err(_) => refused("its key is empty".to_owned()),
    }
}

/// The 64 bytes of a listed signature.
fn signature(blob: &Blob) -> Result<Signature, KeyRefusal> {
    let bytes: [u8; SIGNATURE_LEN] = blob
        .as_bytes()
        .try_into()
        .map_err(|_| KeyRefusal::Refused("its key signature is not 64 bytes".to_owned()))?;
    Ok(Signature::from_bytes(bytes))
}

/// A `0x20` (spec §8.3): signed by this account, or unsigned before the
/// signing pass (TOFU).
fn check_shared(
    account: &PublicIdentity,
    ctx: &VaultContext,
    vault: &Vault,
    marks: &Marks,
) -> Result<KeyTrust, KeyRefusal> {
    let refused = |why: &str| Err(KeyRefusal::Refused(why.to_owned()));
    match &vault.shared_key_signature {
        Some(sig) => verify_vault_key(account, ctx, vault.shared_key.as_bytes(), &signature(sig)?)
            .map_or_else(
                |_| refused("its key is not signed by this account"),
                |()| Ok(KeyTrust::Signed),
            ),
        None if marks.signed_vaults.contains(&ctx.vault) => {
            refused("its key was signed and now comes without a signature")
        }
        None if marks.vault_keys_signed => refused("its key is not signed by this account"),
        None => Ok(KeyTrust::Unsigned),
    }
}

/// A `0x09` as a vault record carries it: as its `shared_key` (stage B's
/// layout) or beside a `0x20` (stage A's, [`Vault::owner_wrap`]).
struct WrapParts<'a> {
    blob: &'a [u8],
    generation: Option<u32>,
    signature: Option<&'a Blob>,
}

impl<'a> WrapParts<'a> {
    /// The record's `shared_key` is the wrap.
    fn of(vault: &'a Vault) -> Self {
        Self {
            blob: vault.shared_key.as_bytes(),
            generation: vault.shared_key_generation,
            signature: vault.shared_key_signature.as_ref(),
        }
    }

    /// The wrap beside a `0x20`.
    fn beside(wrap: &'a OwnerWrap) -> Self {
        Self {
            blob: wrap.wrapped_key.as_bytes(),
            generation: Some(wrap.generation),
            signature: Some(&wrap.signature),
        }
    }
}

/// The `0x09` blob of a vault whose key [`check`] trusted as wrapped.
fn wrap_blob(vault: &Vault) -> &[u8] {
    vault
        .owner_wrap
        .as_ref()
        .map_or(vault.shared_key.as_bytes(), |w| w.wrapped_key.as_bytes())
}

/// A `0x09` (spec §5.3, §8.3): its generation listed, signed by this
/// account at that generation, and not below `pinned`. Never TOFU.
fn check_wrap(
    account: &PublicIdentity,
    ctx: &VaultContext,
    wrap: &WrapParts<'_>,
    pinned: Option<u32>,
) -> Result<KeyTrust, KeyRefusal> {
    let refused = |why: String| KeyRefusal::Refused(why);
    let generation = wrap
        .generation
        .ok_or_else(|| refused("its key wrap comes without a generation".to_owned()))?;
    let sig = wrap
        .signature
        .ok_or_else(|| refused("its key wrap is not signed by this account".to_owned()))?;
    verify_owner_vault_key(account, ctx, generation, wrap.blob, &signature(sig)?).map_err(
        |_| {
            refused(format!(
                "its key wrap is not signed by this account at generation {generation}"
            ))
        },
    )?;
    match pinned {
        Some(newest) if generation < newest => Err(KeyRefusal::Rollback(format!(
            "its key wrap went back from generation {newest} to {generation}"
        ))),
        _ => Ok(KeyTrust::Wrapped(generation)),
    }
}

/// The owner wraps among `cache`'s vault records that [`check`] trusts
/// against `generations`, with their generations: what a sync raises the
/// floor to, and the witness of the sealed cache at unlock.
pub(crate) fn wrapped_in(
    account: &PublicIdentity,
    account_id: AccountId,
    cache: &crate::state::Cache,
    generations: &Generations,
) -> Vec<(VaultId, u32)> {
    cache
        .vaults
        .iter()
        .filter_map(|(vault_id, cached)| {
            let vault = cached.vault.as_ref()?;
            match check(
                account,
                account_id,
                *vault_id,
                vault,
                &cache.marks,
                generations,
            ) {
                Ok(KeyTrust::Wrapped(generation)) => Some((*vault_id, generation)),
                _ => None,
            }
        })
        .collect()
}

/// Opens the vault key [`check`] trusted, with the format it names: the
/// account wrap key for a `0x09` (the `shared_key` or the wrap beside it),
/// HPKE for a `0x20`. The context is always this account's.
pub(crate) fn open(
    identity: &IdentityKeyPair,
    ctx: &VaultContext,
    vault: &Vault,
    trust: KeyTrust,
) -> ClientResult<VaultKey> {
    Ok(match trust {
        KeyTrust::Wrapped(generation) => open_owner_vault_key(
            &AccountWrapKey::derive(identity, ctx.account),
            ctx,
            generation,
            wrap_blob(vault),
        )?,
        KeyTrust::Signed | KeyTrust::Unsigned => {
            open_shared_vault_key(identity, ctx, vault.shared_key.as_bytes())?
        }
    })
}

/// Stage A's owner wrap of `key` (ADR 0057 §5): the `0x09` at
/// [`STAGE_A_GENERATION`] and this account's signature over it, to store
/// beside the `0x20` of the same key.
pub(crate) fn owner_wrap(
    identity: &IdentityKeyPair,
    ctx: &VaultContext,
    key: &VaultKey,
) -> ClientResult<OwnerWrap> {
    let blob = wrap_owner_vault_key(
        &AccountWrapKey::derive(identity, ctx.account),
        ctx,
        STAGE_A_GENERATION,
        key,
    );
    let signature = sign_owner_vault_key(identity, ctx, STAGE_A_GENERATION, &blob)?;
    Ok(OwnerWrap {
        wrapped_key: Blob::new(blob),
        generation: STAGE_A_GENERATION,
        signature: Blob::new(signature.to_bytes().to_vec()),
    })
}

/// Whether `vault` lists an unsigned `0x20` beside its owner wrap. No honest
/// client writes that: stage A only wraps a `0x20` the account signed,
/// `POST /v1/vaults` needs a signature and no route removes one. So that
/// `0x20` is the server's: this device opens the vault with the wrap and
/// never signs it, which would vouch, to the devices that only read `0x20`,
/// for a key the server may have chosen (T335).
pub(crate) fn unsigned_share_beside_wrap(vault: &Vault) -> bool {
    vault.owner_wrap.is_some() && vault.shared_key_signature.is_none()
}

/// Whether this device writes stage A's owner wrap for `vault`: a vault of
/// this account whose only key is a `0x20` that [`check`] trusts as signed
/// by this account. An unsigned `0x20` waits for the signing pass, so the
/// wrap always holds a key the account vouched for.
pub(crate) fn needs_owner_wrap(trust: &Result<KeyTrust, KeyRefusal>, vault: &Vault) -> bool {
    matches!(trust, Ok(KeyTrust::Signed)) && vault.owner_wrap.is_none()
}

/// TOFU (ADR 0030 §1): may this device sign the key of an unsigned vault?
/// `previous` is the vault record in this device's sealed cache before the
/// sync. If there was one, the listed key must be that one byte for byte:
/// there the device does not trust the server. `Ok(true)` if it matched
/// this device's copy, `Ok(false)` if the vault is new to this device
/// (trusted as listed: residual risk 32).
pub(crate) fn tofu(previous: Option<&Vault>, listed: &Vault) -> Result<bool, String> {
    match previous {
        Some(p) if p.shared_key.as_bytes() == listed.shared_key.as_bytes() => Ok(true),
        Some(_) => Err(format!(
            "vault {}: the server lists another key than the one this device had; \
             it was not signed and will not be used",
            listed.id
        )),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use klav_core::crypto::identity::IdentityKeyPair;
    use klav_core::crypto::keys::VaultKey;
    use klav_core::crypto::share::{share_vault_key, sign_vault_key};
    use klav_core::crypto::wrap::{sign_owner_vault_key, wrap_owner_vault_key};
    use klav_proto::Blob;
    use klav_proto::vault::Role;

    use super::*;

    fn vault(account: &IdentityKeyPair, account_id: AccountId, id: VaultId, sign: bool) -> Vault {
        let ctx = VaultContext {
            account: account_id,
            vault: id,
        };
        let shared = share_vault_key(account.public(), &ctx, &VaultKey::generate()).unwrap();
        let sig = sign.then(|| {
            Blob::new(
                sign_vault_key(account, &ctx, &shared)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
        });
        Vault {
            id,
            owner_account_id: account_id,
            role: Role::Owner,
            revision: 1,
            version: 1,
            meta: Blob::new(vec![1]),
            shared_key: Blob::new(shared),
            shared_key_signature: sig,
            shared_key_generation: None,
            owner_wrap: None,
            created_at: 0,
            updated_at: 0,
            deleted_at: None,
        }
    }

    /// A vault whose key is the owner's `0x09` wrap of `key` at
    /// `generation`, signed by `signer` at `signed_at`.
    fn wrapped(
        owner: &IdentityKeyPair,
        signer: &IdentityKeyPair,
        account_id: AccountId,
        id: VaultId,
        key: &VaultKey,
        generation: u32,
        signed_at: u32,
    ) -> Vault {
        let ctx = VaultContext {
            account: account_id,
            vault: id,
        };
        let blob = wrap_owner_vault_key(
            &AccountWrapKey::derive(owner, account_id),
            &ctx,
            generation,
            key,
        );
        let sig = sign_owner_vault_key(signer, &ctx, signed_at, &blob).unwrap();
        Vault {
            shared_key: Blob::new(blob),
            shared_key_signature: Some(Blob::new(sig.to_bytes().to_vec())),
            shared_key_generation: Some(generation),
            owner_wrap: None,
            ..vault(owner, account_id, id, false)
        }
    }

    /// Whether two vault keys are the same key: one opens what the other
    /// wrapped (their bytes never leave `klav-core`).
    fn same(a: &VaultKey, b: &VaultKey) -> bool {
        use klav_core::crypto::context::ProjectContext;
        use klav_core::crypto::keys::ProjectKey;
        use klav_core::crypto::wrap::{unwrap_project_key, wrap_project_key};
        let ctx = ProjectContext {
            account: AccountId::generate(),
            vault: VaultId::generate(),
            project: klav_core::ids::ProjectId::generate(),
        };
        let blob = wrap_project_key(a, &ctx, &ProjectKey::generate());
        unwrap_project_key(b, &ctx, &blob).is_ok()
    }

    fn pinned(vault: VaultId, generation: u32) -> Generations {
        let mut generations = Generations::default();
        generations.pin_for_tests(vault, generation);
        generations
    }

    #[test]
    fn only_this_accounts_signature_and_owner_are_accepted() {
        let me = IdentityKeyPair::generate();
        let server = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let marks = Marks::default();
        let none = Generations::default();
        let good = vault(&me, account, id, true);
        assert_eq!(
            check(me.public(), account, id, &good, &marks, &none),
            Ok(KeyTrust::Signed)
        );

        // A key the server chose and sealed for this account, signed by
        // the server or with a signature copied from another vault.
        let mut forged = vault(&me, account, id, false);
        forged.shared_key_signature = Some(Blob::new(
            sign_vault_key(
                &server,
                &VaultContext { account, vault: id },
                forged.shared_key.as_bytes(),
            )
            .unwrap()
            .to_bytes()
            .to_vec(),
        ));
        assert!(check(me.public(), account, id, &forged, &marks, &none).is_err());
        forged.shared_key_signature = good.shared_key_signature.clone();
        assert!(check(me.public(), account, id, &forged, &marks, &none).is_err());

        // Another owner, even with a valid signature by that owner.
        let other = AccountId::generate();
        let theirs = vault(&me, other, id, true);
        assert!(check(me.public(), account, id, &theirs, &marks, &none).is_err());
        // A record for another vault.
        assert!(
            check(
                me.public(),
                account,
                VaultId::generate(),
                &good,
                &marks,
                &none
            )
            .is_err()
        );
    }

    #[test]
    fn unsigned_vaults_only_before_the_signing_pass() {
        let me = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let none = Generations::default();
        let legacy = vault(&me, account, id, false);
        let mut marks = Marks::default();
        assert_eq!(
            check(me.public(), account, id, &legacy, &marks, &none),
            Ok(KeyTrust::Unsigned)
        );
        // Seen signed once: never again without a signature.
        marks.signed_vaults.insert(id);
        assert!(check(me.public(), account, id, &legacy, &marks, &none).is_err());
        // After the signing pass, no unsigned vault at all.
        let mut marks = Marks {
            vault_keys_signed: true,
            ..Marks::default()
        };
        assert!(check(me.public(), account, id, &legacy, &marks, &none).is_err());
        marks.vault_keys_signed = false;
        assert!(check(me.public(), account, id, &legacy, &marks, &none).is_ok());
    }

    #[test]
    fn tofu_only_signs_the_key_this_device_had() {
        let me = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let cached = vault(&me, account, id, false);
        // Same bytes as in the sealed cache.
        assert_eq!(tofu(Some(&cached), &cached.clone()), Ok(true));
        // The server swapped the key for one it chose (sealed for us too).
        let swapped = vault(&me, account, id, false);
        assert!(tofu(Some(&cached), &swapped).is_err());
        // A device that never had it: trusted as listed (residual risk 32).
        assert_eq!(tofu(None, &swapped), Ok(false));
    }

    /// ADR 0057 §2: a signed `0x09` opens at generation 0 and 1, and an
    /// existing `0x20` opens exactly as before.
    #[test]
    fn a_signed_owner_wrap_opens_and_a_shared_key_still_does() {
        let me = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let ctx = VaultContext { account, vault: id };
        let marks = Marks::default();
        for generation in [0, 1] {
            let key = VaultKey::generate();
            let v = wrapped(&me, &me, account, id, &key, generation, generation);
            let trust = check(
                me.public(),
                account,
                id,
                &v,
                &marks,
                &pinned(id, generation),
            )
            .expect("trusted");
            assert_eq!(trust, KeyTrust::Wrapped(generation));
            let opened = open(&me, &ctx, &v, trust).expect("opens");
            assert!(same(&opened, &key), "generation {generation}");
            assert!(!same(&opened, &VaultKey::generate()));
        }
        // The same vault key, still as a signed `0x20`.
        let key = VaultKey::generate();
        let shared = share_vault_key(me.public(), &ctx, &key).unwrap();
        let legacy = Vault {
            shared_key_signature: Some(Blob::new(
                sign_vault_key(&me, &ctx, &shared)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )),
            shared_key: Blob::new(shared),
            ..vault(&me, account, id, false)
        };
        let trust = check(
            me.public(),
            account,
            id,
            &legacy,
            &marks,
            &Generations::default(),
        )
        .expect("trusted");
        assert_eq!(trust, KeyTrust::Signed);
        assert!(same(&open(&me, &ctx, &legacy, trust).expect("opens"), &key));
    }

    /// No TOFU for a `0x09`, and every binding of its signature counts.
    #[test]
    fn an_owner_wrap_needs_this_accounts_signature_at_its_generation() {
        let me = IdentityKeyPair::generate();
        let server = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let key = VaultKey::generate();
        let none = Generations::default();
        let marks = Marks::default();
        // Refused, and never as a rollback: none of these is one.
        let refused = |v: &Vault| match check(me.public(), account, id, v, &marks, &none) {
            Err(KeyRefusal::Refused(why)) => why,
            other => panic!("not refused: {other:?}"),
        };

        let good = wrapped(&me, &me, account, id, &key, 2, 2);
        // Unsigned, even before the signing pass.
        let unsigned = Vault {
            shared_key_signature: None,
            ..good.clone()
        };
        assert!(
            refused(&unsigned).contains("not signed"),
            "{}",
            refused(&unsigned)
        );
        // Signed by someone else.
        assert!(refused(&wrapped(&me, &server, account, id, &key, 2, 2)).contains("not signed"));
        // Signed at another generation than the one listed.
        assert!(refused(&wrapped(&me, &me, account, id, &key, 2, 1)).contains("generation 2"));
        let mismatched = Vault {
            shared_key_generation: Some(3),
            ..good.clone()
        };
        assert!(refused(&mismatched).contains("not signed"));
        // No generation listed.
        let silent = Vault {
            shared_key_generation: None,
            ..good.clone()
        };
        assert!(refused(&silent).contains("without a generation"));
        // Another vault's wrap and signature, listed for this vault.
        let elsewhere = wrapped(&me, &me, account, VaultId::generate(), &key, 2, 2);
        let moved = Vault { id, ..elsewhere };
        assert!(refused(&moved).contains("not signed"));
        // Another account's wrap and signature (same identity), listed for
        // this account.
        let other_account = AccountId::generate();
        let foreign = Vault {
            owner_account_id: account,
            ..wrapped(&me, &me, other_account, id, &key, 2, 2)
        };
        assert!(refused(&foreign).contains("not signed"));
        // And it opens with nothing but its own account and vault.
        let trust = check(me.public(), account, id, &good, &marks, &none).expect("trusted");
        let other_ctx = VaultContext {
            account,
            vault: VaultId::generate(),
        };
        assert!(open(&me, &other_ctx, &good, trust).is_err());
    }

    /// ADR 0057 §2: once a generation is trusted, an older one and a
    /// `0x20` are refused as rollbacks; a newer one is fine.
    #[test]
    fn a_trusted_generation_never_goes_back() {
        let me = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let key = VaultKey::generate();
        let marks = Marks::default();
        let trusted = pinned(id, 1);
        let at = |g: u32| wrapped(&me, &me, account, id, &key, g, g);
        let check_at = |v: &Vault| check(me.public(), account, id, v, &marks, &trusted);
        assert_eq!(check_at(&at(1)), Ok(KeyTrust::Wrapped(1)));
        assert_eq!(check_at(&at(2)), Ok(KeyTrust::Wrapped(2)));
        let Err(KeyRefusal::Rollback(back)) = check_at(&at(0)) else {
            panic!("not a rollback");
        };
        assert!(back.contains("from generation 1 to 0"), "{back}");
        let Err(KeyRefusal::Rollback(shared)) = check_at(&vault(&me, account, id, true)) else {
            panic!("not a rollback");
        };
        assert!(shared.contains("went back to an HPKE share"), "{shared}");
        // An HPKE key with a generation (only owner wraps have one), even
        // before any pin: inconsistent, refused.
        let mut tagged = vault(&me, account, id, true);
        tagged.shared_key_generation = Some(0);
        assert!(matches!(
            check(me.public(), account, id, &tagged, &marks, &Generations::default()),
            Err(KeyRefusal::Refused(why)) if why.contains("only an owner key wrap has")
        ));
        // Another vault's pin says nothing about this one.
        assert_eq!(
            check(
                me.public(),
                account,
                id,
                &at(0),
                &marks,
                &pinned(VaultId::generate(), 5)
            ),
            Ok(KeyTrust::Wrapped(0))
        );
    }

    /// The owner wrap of `key` at `generation`, signed by `signer` at
    /// `signed_at`, as stage A stores it beside a `0x20`.
    fn beside(
        owner: &IdentityKeyPair,
        signer: &IdentityKeyPair,
        ctx: &VaultContext,
        key: &VaultKey,
        generation: u32,
        signed_at: u32,
    ) -> OwnerWrap {
        let blob = wrap_owner_vault_key(
            &AccountWrapKey::derive(owner, ctx.account),
            ctx,
            generation,
            key,
        );
        let sig = sign_owner_vault_key(signer, ctx, signed_at, &blob).unwrap();
        OwnerWrap {
            wrapped_key: Blob::new(blob),
            generation,
            signature: Blob::new(sig.to_bytes().to_vec()),
        }
    }

    /// ADR 0057 stage A: a signed `0x20` gets an owner wrap of the same
    /// key beside it, which this device then uses; once its generation is
    /// pinned, the vault never goes back to the `0x20` alone or to a lower
    /// generation.
    #[test]
    fn stage_a_uses_the_owner_wrap_beside_the_0x20() {
        let me = IdentityKeyPair::generate();
        let server = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let ctx = VaultContext { account, vault: id };
        let marks = Marks::default();
        let none = Generations::default();
        let key = VaultKey::generate();
        let shared = share_vault_key(me.public(), &ctx, &key).unwrap();
        let legacy = Vault {
            shared_key_signature: Some(Blob::new(
                sign_vault_key(&me, &ctx, &shared)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )),
            shared_key: Blob::new(shared),
            ..vault(&me, account, id, false)
        };
        let check_with = |v: &Vault, g: &Generations| check(me.public(), account, id, v, &marks, g);

        // A signed `0x20` alone wants a wrap; an unsigned one waits.
        let trust = check_with(&legacy, &none);
        assert_eq!(trust, Ok(KeyTrust::Signed));
        assert!(needs_owner_wrap(&trust, &legacy));
        let unsigned = vault(&me, account, id, false);
        assert!(!needs_owner_wrap(&check_with(&unsigned, &none), &unsigned));

        // The wrap this device writes: the same key, at generation 1.
        let opened = open(&me, &ctx, &legacy, KeyTrust::Signed).unwrap();
        let wrap = owner_wrap(&me, &ctx, &opened).unwrap();
        assert_eq!(wrap.generation, STAGE_A_GENERATION);
        let dual = Vault {
            owner_wrap: Some(wrap),
            ..legacy.clone()
        };
        let trust = check_with(&dual, &none).expect("trusted");
        assert_eq!(trust, KeyTrust::Wrapped(STAGE_A_GENERATION));
        assert!(!needs_owner_wrap(&Ok(trust), &dual));
        assert!(same(&open(&me, &ctx, &dual, trust).unwrap(), &key));
        // Only the `0x09` opens it now: the `0x20` beside it is not read.
        let mut other_share = dual.clone();
        other_share.shared_key =
            Blob::new(share_vault_key(me.public(), &ctx, &VaultKey::generate()).unwrap());
        assert!(same(&open(&me, &ctx, &other_share, trust).unwrap(), &key));

        // Pinned at 1: the `0x20` alone is a rollback, the pair is fine.
        let one = pinned(id, 1);
        assert!(matches!(
            check_with(&legacy, &one),
            Err(KeyRefusal::Rollback(why)) if why.contains("HPKE share")
        ));
        assert_eq!(check_with(&dual, &one), Ok(KeyTrust::Wrapped(1)));
        // A wrap at generation 0, properly signed at 0, after a pin at 1.
        let at0 = Vault {
            owner_wrap: Some(beside(&me, &me, &ctx, &key, 0, 0)),
            ..legacy.clone()
        };
        assert_eq!(check_with(&at0, &none), Ok(KeyTrust::Wrapped(0)));
        assert!(matches!(
            check_with(&at0, &one),
            Err(KeyRefusal::Rollback(why)) if why.contains("from generation 1 to 0")
        ));

        // Refused, never trusted on first use: signed by someone else, at
        // another generation, a `0x20` with a generation beside a wrap, and
        // a `0x09` `shared_key` with a second wrap beside it.
        let refused = |v: &Vault| match check_with(v, &none) {
            Err(KeyRefusal::Refused(why)) => why,
            other => panic!("not refused: {other:?}"),
        };
        let forged = Vault {
            owner_wrap: Some(beside(&me, &server, &ctx, &key, 1, 1)),
            ..legacy.clone()
        };
        assert!(refused(&forged).contains("not signed"));
        let elsewhere = Vault {
            owner_wrap: Some(beside(&me, &me, &ctx, &key, 1, 2)),
            ..legacy.clone()
        };
        assert!(refused(&elsewhere).contains("generation 1"));
        let tagged = Vault {
            shared_key_generation: Some(1),
            ..dual.clone()
        };
        assert!(refused(&tagged).contains("only an owner key wrap has"));
        let double = Vault {
            owner_wrap: dual.owner_wrap.clone(),
            ..wrapped(&me, &me, account, id, &key, 1, 1)
        };
        assert!(refused(&double).contains("second one"));

        // An unsigned `0x20` beside the wrap, which no honest client
        // writes, never stands between this device and the wrap, before
        // the signing pass or after it (which never signs it); once this
        // device saw that `0x20` signed, a stripped signature is refused,
        // wrap or not.
        let stripped = Vault {
            shared_key_signature: None,
            ..dual.clone()
        };
        assert!(unsigned_share_beside_wrap(&stripped));
        assert!(!unsigned_share_beside_wrap(&dual));
        assert_eq!(
            check_with(&stripped, &none),
            Ok(KeyTrust::Wrapped(STAGE_A_GENERATION))
        );
        let passed = Marks {
            vault_keys_signed: true,
            ..Marks::default()
        };
        assert_eq!(
            check(me.public(), account, id, &stripped, &passed, &none),
            Ok(KeyTrust::Wrapped(STAGE_A_GENERATION))
        );
        let mut seen = Marks::default();
        seen.signed_vaults.insert(id);
        assert!(matches!(
            check(me.public(), account, id, &stripped, &seen, &none),
            Err(KeyRefusal::Refused(why)) if why.contains("comes without a signature")
        ));
        let forged_share = Vault {
            shared_key_signature: Some(Blob::new(
                sign_vault_key(&server, &ctx, dual.shared_key.as_bytes())
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )),
            ..dual.clone()
        };
        assert!(refused(&forged_share).contains("not signed by this account"));
    }

    #[test]
    fn a_newer_format_asks_for_an_update() {
        let me = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let id = VaultId::generate();
        let mut v = wrapped(&me, &me, account, id, &VaultKey::generate(), 0, 0);
        let mut bytes = v.shared_key.as_bytes().to_vec();
        bytes[0] = 0x02;
        v.shared_key = Blob::new(bytes);
        let why = check(
            me.public(),
            account,
            id,
            &v,
            &Marks::default(),
            &Generations::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(why.contains("Update Klav on this device"), "{why}");
        // A zeroed version byte is damage, not a newer Klav.
        let mut bytes = v.shared_key.as_bytes().to_vec();
        bytes[0] = 0x00;
        v.shared_key = Blob::new(bytes);
        let why = check(
            me.public(),
            account,
            id,
            &v,
            &Marks::default(),
            &Generations::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(why.contains("damaged"), "{why}");
        assert!(!why.contains("Update Klav"), "{why}");
    }

    /// 163-1: the sealed cache is a second witness. A `vault-keys.bin`
    /// that is missing or damaged at unlock takes the floor from the cache
    /// and is written again, with a warning; one that another process
    /// raised is merged by `refresh`.
    #[test]
    fn the_cache_witnesses_a_missing_or_damaged_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().to_path_buf());
        let key = LocalKey::generate();
        let ctx = LocalContext {
            account: AccountId::generate(),
            device: klav_core::ids::DeviceId::generate(),
        };
        let (a, b) = (VaultId::generate(), VaultId::generate());

        // Missing, and the cache holds nothing wrapped: nothing to say.
        let mut quiet = Generations::load(&home, &key, &ctx);
        quiet.witness(&[], &home, &key, &ctx).unwrap();
        assert_eq!(quiet.warning, None);
        assert!(!home.file(VAULT_KEYS_FILE).exists());

        // Missing while the cache holds an owner wrap: warned, raised,
        // written.
        let mut missing = Generations::load(&home, &key, &ctx);
        missing.witness(&[(a, 4)], &home, &key, &ctx).unwrap();
        assert_eq!(missing.get(a), Some(4));
        assert!(missing.warning.as_deref().unwrap().contains("was missing"));
        assert_eq!(Generations::load(&home, &key, &ctx).get(a), Some(4));

        // Damaged: the cache's floor is kept and written back.
        std::fs::write(home.file(VAULT_KEYS_FILE), [0u8; 40]).unwrap();
        let mut damaged = Generations::load(&home, &key, &ctx);
        assert_eq!(damaged.get(a), None);
        damaged.witness(&[(a, 4)], &home, &key, &ctx).unwrap();
        assert_eq!(damaged.get(a), Some(4));
        assert!(
            damaged
                .warning
                .as_deref()
                .unwrap()
                .contains("cannot be read")
        );
        assert_eq!(Generations::load(&home, &key, &ctx).get(a), Some(4));

        // The witness never lowers what the file holds.
        let mut read = Generations::load(&home, &key, &ctx);
        read.witness(&[(a, 1)], &home, &key, &ctx).unwrap();
        assert_eq!(read.get(a), Some(4));
        assert_eq!(read.warning, None);

        // Another process raises `b`; refresh merges it, never lowers `a`.
        let mut other = Generations::load(&home, &key, &ctx);
        other.raise(&[(b, 7)], &home, &key, &ctx).unwrap();
        let mut long_lived = Generations::default();
        long_lived.pin_for_tests(a, 9);
        long_lived.refresh(&home, &key, &ctx);
        assert_eq!((long_lived.get(a), long_lived.get(b)), (Some(9), Some(7)));
        // Refresh writes nothing: the file still says 4 for `a`.
        assert_eq!(Generations::load(&home, &key, &ctx).get(a), Some(4));
    }

    #[test]
    fn generations_only_go_up_and_survive_in_their_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().to_path_buf());
        let key = LocalKey::generate();
        let ctx = LocalContext {
            account: AccountId::generate(),
            device: klav_core::ids::DeviceId::generate(),
        };
        let (a, b) = (VaultId::generate(), VaultId::generate());
        let mut generations = Generations::load(&home, &key, &ctx);
        assert_eq!(
            (generations.get(a), generations.warning.clone()),
            (None, None)
        );
        generations
            .raise(&[(a, 2), (b, 0)], &home, &key, &ctx)
            .unwrap();
        // Lower or equal generations change nothing.
        generations
            .raise(&[(a, 1), (b, 0)], &home, &key, &ctx)
            .unwrap();
        let loaded = Generations::load(&home, &key, &ctx);
        assert_eq!((loaded.get(a), loaded.get(b)), (Some(2), Some(0)));
        assert_eq!(loaded.warning, None);
        // Another process raised one meanwhile: neither lowers the other.
        let mut stale = Generations::default();
        let mut other = Generations::load(&home, &key, &ctx);
        other.raise(&[(b, 4)], &home, &key, &ctx).unwrap();
        stale.raise(&[(a, 3)], &home, &key, &ctx).unwrap();
        let loaded = Generations::load(&home, &key, &ctx);
        assert_eq!((loaded.get(a), loaded.get(b)), (Some(3), Some(4)));
        // Damaged: read as none, with a warning, and written again.
        std::fs::write(home.file(VAULT_KEYS_FILE), b"garbage").unwrap();
        let mut damaged = Generations::load(&home, &key, &ctx);
        assert_eq!(damaged.get(a), None);
        assert!(
            damaged
                .warning
                .as_deref()
                .unwrap()
                .contains("cannot be read")
        );
        damaged.raise(&[(a, 3)], &home, &key, &ctx).unwrap();
        // Written again; the warning stays for this session.
        assert!(damaged.warning.is_some());
        assert_eq!(Generations::load(&home, &key, &ctx).get(a), Some(3));
        assert_eq!(Generations::load(&home, &key, &ctx).warning, None);
        // A later format: read as none and never written.
        let later = seal_local_data(&key, &ctx, PURPOSE_VAULT_KEYS, br#"{"v":2}"#).unwrap();
        std::fs::write(home.file(VAULT_KEYS_FILE), &later).unwrap();
        let mut newer = Generations::load(&home, &key, &ctx);
        assert!(newer.warning.as_deref().unwrap().contains("Update Klav"));
        newer.raise(&[(a, 9)], &home, &key, &ctx).unwrap();
        assert_eq!(std::fs::read(home.file(VAULT_KEYS_FILE)).unwrap(), later);
    }
}
