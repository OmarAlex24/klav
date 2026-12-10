# 0060 · Post-quantum local keystore wrap (`kind = 0x42`) on iOS and macOS

- Status: proposed (awaiting Omar's decision, Phase 3). Nothing here changes Klav's behavior until Omar answers the questions below.
- Date: 2026-12-09
- Builds on: Touch ID and the Secure Enclave ([ADR 0013](0013-touch-id-secure-enclave.md)), the iOS app and Face ID ([ADR 0018](0018-app-ios.md) §3), the post-quantum migration ([ADR 0057](0057-post-quantum-cryptography.md) §6 and layer 12), and [`docs/especificacion-cripto.md`](../especificacion-cripto.md) §12.2–§12.3.

## Context

ADR 0057 §6 left the local keystore wrap (`kind = 0x42`) out of the post-quantum migration on purpose: it is local, it depends on what Apple's Secure Enclave can do, and layer 12 was to check the platform's real post-quantum APIs before anyone designs a change. This ADR is that check and a draft of the options. It changes no code.

### What `0x42` is today

The same construction is used by `klavd` on a Mac (Touch ID, `touchid.json`) and by the iPhone and Mac apps through `KlavFFI` (Face ID or Touch ID, `faceid.json`):

- **The keystore key** is a non-exportable P-256 key-agreement key created in the Secure Enclave with `SecAccessControlCreateWithFlags(kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet])` (`apps/ios/Shared/Keystore.swift`, `SecureEnclaveKeystore.createKey`; `crates/klav-touchid/swift/shim.swift`, `klav_se_create`). Klav keeps only its enclave-encrypted `dataRepresentation` (the "handle") and its public point, in the enrolment file. No Keychain entitlement is used (ADR 0013).
- **Wrapping** needs no prompt: CryptoKit makes an ephemeral software P-256 key and computes `ss = ECDH(ephemeral, keystore_public)` (`wrap`, `klav_se_wrap`). The ephemeral private key is dropped.
- **Unwrapping** asks for Face ID or Touch ID, then the Secure Enclave computes `ss = ECDH(keystore_private, ephemeral_public)` (`unwrap`, `klav_se_unwrap`). A changed biometric set invalidates the key (`biometryCurrentSet`), and Klav falls back to the master password.
- **In `klav-core`** (`crates/klav-core/src/crypto/keystore.rs`, spec §12.3), `ss` becomes `wrap_key = HKDF-SHA256(ikm = ss, info = tuple("klav/v1/kdf/keystore-wrap", account_id, device_id, keystore_public, ephemeral_public))`, which seals the device's **local key** with XChaCha20-Poly1305 (`0x01 ‖ 0x42`, 74 bytes), with `password_at_ms` and `boot_time_s` in the AAD. All-zero shared secrets and non-SEC1 points are refused.
- **The enrolment file** (`touchid.json` in `klavd`, `faceid.json` in `KlavFFI`, mode 0600 in `$KLAV_HOME`) holds the handle, `enclave_public`, `ephemeral_public`, the `0x42` blob, `password_at_ms` and `boot_time_s`. Every master-password unlock wraps again with a new ephemeral key.

The local key is what the wrap protects, and it is a lot: it is derived from the KEK (spec §12.2), so it does not change for a device, and it seals the device's copy of the account's private identity (`0x40`: `x25519_sk ‖ ed25519_seed`) as well as the cache and session (`0x41`). Whoever opens `0x42` opens the account: every vault, the `0x09` owner wraps of ADR 0057 §2 (derived from those same private halves), and every agent grant the account can sign.

### The threat, and how it differs from the network HNDL of ADR 0057

`0x42` never leaves the device through Klav's server, and its key agreement is never on the network. It is not a harvest-now-decrypt-later target in the sense of ADR 0057's TLS or HPKE blobs. It is a **disk and backup** target:

1. The adversary needs a copy of the enrolment file: a stolen or imaged disk, a Time Machine or other backup of `~/Library/Application Support/klav`, or an iPhone backup that includes the app's container. Klav does not exclude its folder from backups today (public docs, "On your devices"). A copy taken today keeps its value, because the local key does not change.
2. The adversary needs a cryptographically relevant quantum computer that solves the P-256 discrete logarithm of `enclave_public`. With the keystore's private scalar, it computes `ECDH(scalar, ephemeral_public)` itself: the Secure Enclave, Face ID, Touch ID and `biometryCurrentSet` play no part offline, because the attack never asks the enclave for anything.
3. `password_at_ms` and `boot_time_s` do not help against this adversary. They are in the AAD so that editing the file cannot stretch the "master password every 14 days and after a restart" policy on the live device; an offline attacker reads the values from the same file and uses them as they are. The policy is enforced by the client before it asks for biometrics, not by the cryptography.

Today the same folder copy already holds the Secret Key in plain text, so the master password, behind Argon2id, is the only barrier between a stolen backup and the account. A quantum break of `0x42` removes that barrier entirely. After ADR 0057's Stage B, `0x42` becomes the last place where a classical-only key agreement guards the account's private keys at rest.

### What Apple's platforms can do (verified on 2026-12-09)

Checked against Apple's CryptoKit reference documentation (the DocC data for `CryptoKit/SecureEnclave`, `SecureEnclave/MLKEM768/PrivateKey`) and the WWDC25 session "Get ahead with quantum-secure cryptography":

- **iOS 18 and macOS 15**, Klav's deployment targets today (`apps/ios/project.yml`): the Secure Enclave offers P-256 only (signing and key agreement). There is no hardware-backed post-quantum key.
- **iOS 26, iPadOS 26, macOS 26, Mac Catalyst 26, tvOS 26, visionOS 26 and watchOS 26:** CryptoKit adds Secure Enclave types for ML-KEM and ML-DSA: `SecureEnclave.MLKEM768`, `SecureEnclave.MLKEM1024`, `SecureEnclave.MLDSA65` and `SecureEnclave.MLDSA87`. `SecureEnclave.MLKEM768.PrivateKey` has `init(accessControl: SecAccessControl, authenticationContext: LAContext?)`, `init(dataRepresentation:authenticationContext:)`, `dataRepresentation`, `publicKey` (a software `MLKEM768.PublicKey`) and `decapsulate(_:) -> SymmetricKey`. That is the same shape as the P-256 key Klav uses today: created with an access-control object, kept as an opaque handle, used after an `LAContext` authenticates.
- **X-Wing** (`XWingMLKEM768X25519`) and post-quantum HPKE (`HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256`) exist in software CryptoKit from iOS 26. There is **no** `SecureEnclave.XWing…` type, and no Secure Enclave X25519 or Curve25519.
- Not checked, and needed before any code: whether `.biometryCurrentSet` invalidates an ML-KEM Secure Enclave key exactly as it does a P-256 one; whether one `LAContext` evaluation authorizes both keys of a hybrid without a second prompt; which chips support the Secure Enclave ML-KEM types (`SecureEnclave.isAvailable` does not say); and decapsulation time on the oldest supported devices.
- Not checked either, for want of a primary Apple or Android source read for this ADR (two assumptions the options below rest on): whether the Keychain's Data Protection keeps an item of class `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` under symmetric keys only, with no quantum-vulnerable step on the way (Option C1 assumes so); and whether Android Keystore or StrongBox offers ML-KEM (Option D assumes it does not).

So the premise in ADR 0057 §6, "no hardware-backed post-quantum KEM in the Secure Enclave", holds for the platforms Klav targets today and stops holding on the 26 releases.

## Options

All options keep `0x42` v1 readable for migration, keep biometric unlock, and never weaken the classical security of today's wrap. None adds a Rust dependency except where it says so.

### Option A: keep `0x42` v1, and stop it from reaching backups

Leave the P-256 wrap as it is until Klav's deployment targets reach the 26 releases. Meanwhile, reduce where the enrolment file can be copied: mark `touchid.json` and `faceid.json` excluded from backups (`URLResourceValues.isExcludedFromBackup`, and `NSURLIsExcludedFromBackupKey` for Time Machine), which costs only a re-enrolment after a restore.

- **Security:** no post-quantum protection for `0x42`. Excluding the file shrinks the copies that exist (backups) but not a stolen or imaged disk.
- **Cost:** a few lines in Swift (or Rust, for `klavd`), no format change.

### Option B (recommended): hybrid `0x42` v2 with two Secure Enclave keys, on the 26 releases

On a device where `SecureEnclave.MLKEM768` is available, enroll two Secure Enclave keys under the same access control (`.privateKeyUsage`, `.biometryCurrentSet`): today's P-256 key-agreement key and an ML-KEM-768 key. Wrapping, without a prompt, computes the P-256 ECDH as today and encapsulates to the ML-KEM public key; unwrapping, after one biometric check, asks the enclave for both. `klav-core` combines the two secrets:

```text
wrap_key = HKDF-SHA256(salt = ∅,
                       ikm  = ss_p256(32) ‖ ss_mlkem(32),
                       info = tuple("klav/v2/kdf/keystore-wrap", account_id, device_id,
                                    keystore_p256_public(65), ephemeral_public(65),
                                    SHA-256(mlkem_public(1184)), mlkem_ciphertext(1088)),
                       L = 32)
blob     = 0x02 ‖ 0x42 ‖ nonce(24) ‖ XChaCha20-Poly1305(wrap_key, local_key(32), AAD)
AAD      = 0x02 ‖ 0x42 ‖ tuple("klav/v2/local/keystore-wrap", account_id, device_id,
                               keystore_p256_public, ephemeral_public, SHA-256(mlkem_public),
                               mlkem_ciphertext, u64_be(password_at_ms), u64_be(boot_time_s))
```

The ML-KEM ciphertext and both public keys go into the enrolment file beside the blob. Binding the ciphertext and the public keys into `info` follows the reasoning of X-Wing's combiner: each half is tied to its own inputs, so neither can be swapped.

- **Security:** an attacker must break both P-256 (classical) and ML-KEM-768 (post-quantum), and the ML-KEM decapsulation key never leaves the Secure Enclave, like the P-256 one. If ML-KEM failed outright, the wrap is no weaker than today's. Apple states its ML-KEM implementation is formally verified against FIPS 203 and runs isolated in the Secure Enclave.
- **Fallback:** on iOS 18 and macOS 15, or a chip without the new types, Klav keeps writing v1 (Option A applies there), and says so on the security screen.
- **Cost:** a new format (`0x02 ‖ 0x42`), spec section, vectors with a fixed ML-KEM seed and ciphertext, `klav-core` gaining `wrap_local_key_v2`/`unwrap_local_key_v2`, the Swift shim and `SecureEnclaveKeystore` gaining the ML-KEM half behind `#available(iOS 26, macOS 26, *)`, an `enrolment v: 2`, and a re-enrolment at the next master-password unlock. Encapsulation can run in CryptoKit (`MLKEM768.PublicKey`, software) on the wrap side, as ECDH does today, so no Rust dependency is needed; doing it in `klav-core` instead would use `ml-kem` directly, outside `hpke`, which ADR 0057 §3.1 does not cover (Q3).

### Option C: software hybrid for devices without Secure Enclave ML-KEM

For devices that stay on iOS 18 and macOS 15, add a post-quantum secret that does not depend on the Secure Enclave's algorithms, combined with today's P-256 ECDH as in Option B:

- **C1, a symmetric secret in the Keychain:** 32 random bytes stored as a Keychain item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and a biometric access control. At rest it is protected by the Data Protection class keys the Secure Enclave holds; this option assumes they are symmetric (AES-256) all the way, so it would have no quantum-vulnerable step, which is in the "not checked" list above. It needs a signed app identity to reach the data-protection Keychain, which ADR 0013 avoided for `klavd` (a `klavd` built with `cargo install` has none); the Mac and iPhone apps are signed, so they could use their default access group, but neither uses the Keychain for this today.
- **C2, a software ML-KEM or X-Wing key in the Keychain:** the same storage, holding a decapsulation key instead of a secret. It brings nothing over C1 for a local wrap (no one else needs to encapsulate to it) and adds ML-KEM code on the device.

- **Security:** C1 is as strong as the Keychain's protection, which is outside Klav's code and Apple's to keep; its "this device only" class is not restored onto another device from a backup. It is not hardware-isolated in the same way as a Secure Enclave key: the secret is decrypted into the app's memory to be used.
- **Cost:** C1 is small in code but changes the entitlement story for `klavd`, which has none today.

### Option D: Android Keystore parity (evaluation only)

Klav has no Android app yet (phase 7). This option assumes Android Keystore and StrongBox offer no ML-KEM (in the "not checked" list above), but hardware-backed AES-256 keys that require user authentication. An Android `0x42` could therefore wrap the local key under a symmetric Keystore key, with no public-key step at all, which is post-quantum by construction. This ADR records it so phase 7 starts from a symmetric design rather than copying Apple's P-256 one.

## Questions for Omar

- **Q1. Which option for Apple devices?** (a) Option B on the 26 releases with Option A where it is not available (recommended); (b) Option A only, until Klav's deployment targets reach the 26 releases; (c) Option C1 everywhere, so devices on iOS 18 and macOS 15 get it too; (d) leave `0x42` as it is.
- **Q2. Backups, independent of Q1.** Should Klav exclude `touchid.json` and `faceid.json` from backups now? The cost is enrolling Touch ID or Face ID again after a restore; the gain is that old backups stop holding a wrap of a key that never changes.
- **Q3. Where does ML-KEM encapsulation run (Option B)?** (a) In CryptoKit, on the wrap side, as P-256 ECDH runs today (recommended: no new Rust dependency); (b) in `klav-core`, with `ml-kem` 0.3.x used directly, which would need its own approval under ADR 0005.
- **Q4. Deployment targets.** Option B needs `#available(iOS 26, macOS 26, *)` checks while Klav supports iOS 18 and macOS 15. Should the security screen say which devices still use the classical wrap, as `klav device ls` says which devices need an update?
- **Q5. One prompt for two keys (Option B).** If one `LAContext` cannot authorize both Secure Enclave keys, is a second prompt acceptable, or should Klav fall back to Option A on that device?
- **Q6. Migration.** Re-enroll silently at the next master-password unlock on a device that supports v2 (recommended), or only when the person turns Face ID or Touch ID off and on again?

## Plan, if Q1 is (a)

1. Spec (§12.3) and vectors for `0x02 ‖ 0x42` with fixed inputs, cross-checked by independent code as layer 05 did for X-Wing.
2. `klav-core`: the v2 wrap and unwrap, version first then length, `UnsupportedVersion` for an older reader.
3. Swift: the ML-KEM half in `SecureEnclaveKeystore` and the Touch ID shim, behind `#available`, with the open points of "What Apple's platforms can do" measured on real devices.
4. `klavd` and `KlavFFI`: enrolment `v: 2`, re-enrolment, the fallback and its notice; tests on a device that has the new types and one that does not.
5. Threat model: a row for the backup-plus-quantum adversary of this ADR, and the residual risk for devices that stay on v1.

## Consequences

Until Omar decides, nothing changes: `0x42` stays a P-256 wrap, and the threat model records the gap (risk added with this ADR). If Option B ships, a device on the 26 releases has no classical-only step between a stolen backup and its account keys; one that stays on iOS 18 or macOS 15 keeps today's protection, and only the person's master password guards a copied folder against a quantum adversary.
