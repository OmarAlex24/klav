# 0057 · Post-quantum cryptography: hybrid transport first, a symmetric owner vault-key wrap, and hybrid X-Wing HPKE

- Status: accepted (2026-12-07). Omar approved the phased rollout and design decisions recorded in §1–§6.
- Date: 2026-12-07
- Builds on: cryptographic dependencies ([ADR 0005](0005-dependencias-criptograficas.md)), OPAQUE ([ADR 0009](0009-opaque.md)), client TLS and the local key hierarchy ([ADR 0011](0011-cliente-tls-y-jerarquia-local.md)), adding a device with a QR code ([ADR 0029](0029-anadir-dispositivo-con-qr.md)), sandboxes and the pinned channel ([ADR 0036](0036-sandboxes-de-agentes.md)), the hosted Nitro enclave proxy ([ADR 0051](0051-hosted-nitro-enclave-proxy.md)), WebSocket tunnels and the Postgres SQL guard ([ADR 0052](0052-websocket-tunnels-and-postgres-sql-guard.md)), the Vault/Sentinel architecture ([ADR 0055](0055-vault-and-sentinel-architecture.md)), and [`docs/especificacion-cripto.md`](../especificacion-cripto.md).

## Context

In December 2026 the public post-quantum migration timeline accelerated again. Cloudflare's Project Quantum Leap moved its full-transition target to 2027, and joint guidance from the US ONCD, NSA and CISA, echoed by major technology vendors, treats migration of long-lived confidentiality as current operational work rather than a distant standards exercise. Klav is a password manager whose ciphertexts are explicitly designed to be synchronised, copied, backed up and retained; it must assume that traffic and databases copied today may still matter when a cryptographically relevant quantum computer exists.

The right distinction is between **harvest-now-decrypt-later** (HNDL) and **online authentication**:

- HNDL is a confidentiality attack. An adversary records ciphertext today and waits for a machine that can break the key-establishment primitive. Recorded traffic cannot be re-authenticated later, but it can perhaps be decrypted later.
- Authentication is different. A classical Ed25519 or WebAuthn signature does not become retroactively forgeable in a recorded connection merely because a quantum computer appears later. Authentication has to be post-quantum before quantum adversaries are online; key establishment for long-lived secrets has to be post-quantum much earlier because of HNDL.

Klav's **symmetric vault data** is already quantum-resistant for practical purposes: XChaCha20-Poly1305 with 256-bit keys, STREAM attachments, Argon2id, HKDF-SHA256 and SHA-256 are affected at most by Grover-style square-root speedups, and their margins remain large. The exposure is concentrated in classical asymmetric key establishment:

- `shared-vault-key` (`kind = 0x20`), currently used for the owner's own vault key in `klav-client/src/session.rs`;
- project, item and Sentinel sharing (`kind = 0x21` and `kind = 0x23`);
- QR device-link payloads (`kind = 0x22`);
- secret-request proposals (`kind = 0x25`);
- the Nitro enclave seed hand-off (`kind = 0x28`);
- sealed Postgres SQL statements (`kind = 0x29`);
- TLS connections whose key establishment is classical X25519 first or X25519 only.

All of those use HPKE with DHKEM(X25519, HKDF-SHA256) or classical TLS key exchange. A recorded HPKE blob, together with the corresponding public identity, is a long-lived HNDL target. The local Secure Enclave keystore wrap (`kind = 0x42`) also relies on P-256 ECIES, but it is local-only and has different platform constraints; §6 defers it deliberately.

The migration must not trade an unaudited post-quantum primitive for the vault's root of trust. It must also preserve biometric unlock, existing account/agent identity derivations, deterministic test vectors and the ability of old and new clients to fail closed rather than mis-decrypt.

## Decision

### 1. Phase 1 — Hybrid post-quantum transport (`X25519MLKEM768`)

Every TLS endpoint owned by this workspace prefers the hybrid TLS 1.3 key-exchange group `X25519MLKEM768`. The mechanism is rustls's `prefer-post-quantum` feature with the existing `aws-lc-rs` provider. It is transport only: ADR 0011's rule is unchanged, `aws-lc-rs` never protects vault objects and never enters `klav-core`.

The feature is enabled in every crate whose build graph owns a TLS client or server endpoint:

- `klav-client` and everything built on it, including the CLI and `klavd`;
- `klav-sdk` and `klav-ffi` through their non-optional `klav-client` dependency;
- `klav-server` (its APNs client);
- `klav-proxy` (upstream HTTPS, hosted-proxy traffic and Postgres TLS);
- `klav-forward` (the sandbox channel and mode (b)'s local TLS server).

The sandbox channel between `klav-forward` and `klav-proxy` remains TLS 1.3 only. Layer 1 enables preference there because both endpoints compile the same workspace feature set. A follow-up layer, `pqc/02-channel-hybrid`, verifies real negotiated groups and then, after a compatibility window for already deployed forwarders and proxies, decides whether the pinned channel may require a hybrid group. That enforcement is deliberately not part of layer 1: a mixed deployment must not strand a sandbox merely because one side is older.

Preference is not a guarantee. A client that prefers `X25519MLKEM768` still interoperates with a TLS 1.3 peer that only offers classical groups, and a TLS 1.2 connection cannot use this hybrid group. Operators therefore have to verify the edge they control:

- **Tailscale Serve:** Tailscale Serve terminates TLS in `tailscaled`; verify its negotiated group with the `openssl` check below. Separately, Tailscale's WireGuard tunnel negotiates hybrid ML-KEM-768 only when both peers run v1.106.3 or newer (`tailscale status --verbose` reports `hybrid-pq` from v1.106.4).
- **Caddy:** Caddy built with Go 1.24 or newer (Caddy 2.10 or newer in the ordinary release line) supports `X25519MLKEM768` through Go's TLS stack.
- **Cloudflare:** Cloudflare's edge supports hybrid post-quantum key exchange on proxied hostnames; the origin connection still has to be checked separately.
- Verification can use a client build of OpenSSL with the group, for example `openssl s_client -connect example.com:443 -groups X25519MLKEM768 -tls1_3`, together with the proxy's own logs or status output.

Postgres is a documented residual risk. `klav-proxy` intentionally accepts TLS 1.2 for `direct` Postgres transports because managed databases still require it (ADR 0052 §8). TLS 1.2 has no `X25519MLKEM768` negotiation in this design. Operators who need post-quantum transport to Postgres must require TLS 1.3 at the database or put the database behind a private network or tunnel that itself negotiates hybrid TLS. This limitation is recorded in the threat model rather than silently claimed away.

### 2. Phase 2a — Symmetric owner vault-key wrap (`kind = 0x09`, 74 bytes)

`0x20` (`shared-vault-key`) is a mis-fit for Klav's highest-value key. Despite its name, it is only ever a self-wrap for the vault's owner: `klav-client/src/session.rs` seals the vault key to the account identity that owns the vault. It does not need public-key delivery to another party. Replacing that self-wrap removes the most valuable HNDL target from both classical X25519 and any new, not yet independently audited post-quantum dependency.

For personal vaults, the owner wrap becomes a symmetric XChaCha20-Poly1305 envelope, allocated as `kind = 0x09` and exactly 74 bytes long:

```text
wrap_key = HKDF-SHA256(
    salt = ∅,
    ikm  = x25519_sk ‖ ed25519_seed,
    info = tuple("klav/v1/kdf/account-wrap", account_id),
    L    = 32
)

blob = 0x01 ‖ 0x09 ‖ nonce(24) ‖ XChaCha20-Poly1305_enc(
    key        = wrap_key,
    nonce      = nonce,
    plaintext  = vault_key(32),
    aad        = 0x01 ‖ 0x09 ‖ tuple(
        "klav/v1/wrap/vault-key",
        account_id,
        vault_id,
        u32_be(generation)
    )
)
```

`x25519_sk` is the canonical clamped X25519 secret already specified for an identity, and `ed25519_seed` is the 32-byte seed already stored in the sealed private identity. The concatenation is input keying material, not a new public primitive. The total is 74 bytes because it is the existing symmetric envelope shape: 2 bytes of header, a 24-byte XChaCha20 nonce, a 32-byte plaintext key and a 16-byte Poly1305 tag.

The owner account signs the wrap under the vault-key signature rule of [`docs/especificacion-cripto.md`](../especificacion-cripto.md) §8.3, so the existing protection against a server substituting a vault key still applies. That section signs a tuple with `klav/v1/sig/vault-key` over the exact `0x20` bytes and already says a rotated vault key needs a generation number or a new label. The `0x09` implementation therefore adds `u32_be(generation)` to the signed tuple (or uses a new label) rather than reusing `klav/v1/sig/vault-key` over bare bytes. The implementing layer writes the exact tuple into the specification, records the newest accepted generation in the vault-key trust state and rejects a regression rather than silently replaying an older wrap. As in T7, a brand-new device with no trust state cannot detect a consistent rollback before its first synchronization. No asymmetric key establishment is needed to open the blob. `generation` is a monotonically increasing `u32` vault-key generation: existing vaults start at the migration-defined initial generation, and every re-wrap or rotation increments it.

This is deliberately stronger than "hybrid" for the owner's vault key: even if X-Wing or ML-KEM later fails completely, a personal vault whose `0x20` has been retired does not depend on that primitive. It also does not weaken biometric unlock. The identity's private halves are still opened exactly as today; `0x09` is derived in memory after unlock and is never stored as a separate secret.

Using the Ed25519 seed has a key-reuse trade-off, and it is accepted explicitly. RFC 8032 expands the seed with SHA-512 before using the scalar. Even a future Shor-capable adversary that solves the Ed25519 public-key discrete-log problem learns an equivalent signing scalar, not the original 32-byte seed: recovering the seed still requires reversing SHA-512. The seed therefore remains useful as post-quantum input keying material. The trade-off is that one seed now contributes both to signing identity and to wrap-key derivation. Domain separation (`klav/v1/kdf/account-wrap` versus RFC 8032's expansion), the account binding and the vault/generation AAD prevent cross-protocol use, but layer implementation must never expose the derived wrap key or reuse this exact HKDF input for another purpose.

`kind = 0x20` remains the format for any future non-owner vault sharing, if that product feature ever exists. This ADR does not design sharing a personal vault with another person. It only removes the asymmetric self-wrap from the owner's own vaults.

### 3. Phase 2b — Hybrid HPKE (`X-Wing`) for sharing, agents, QR device linking, and Nitro enclaves

#### 3.1 Approved dependency change

ADR 0005's HPKE row said "no ML-KEM or NIST". This ADR supersedes that note for one precisely bounded use.

Approved for layer 5, and not added before layer 5:

```toml
hpke = { version = "=0.15.2", features = ["mlkem"] }
```

The `mlkem` feature brings `ml-kem`, `x-wing`, `kem`, `module-lattice`, `sha3`, `shake`, `turboshake`, `keccak` and `sponge-cursor`. Their licenses are MIT/Apache-2.0. The same layer must add a `deny.toml` ban on `ml-kem` versions below 0.3.4:

- `ml-kem` 0.3.3 removed secret-dependent table lookups;
- `ml-kem` 0.3.4 hardened reduction and zeroization.

`ml-kem` and `x-wing` are not yet independently audited. That is accepted only because Klav never relies on ML-KEM alone:

1. X-Wing is hybrid: the shared secret combines ML-KEM-768 and X25519, so classical X25519 security remains a floor if the new primitive fails.
2. The owner's personal vault-key wrap is `0x09` (§2) and does not depend on ML-KEM or X-Wing at all.
3. Every new format carries `version = 0x02` and old readers fail closed.

#### 3.2 Suite

Version-2 HPKE uses:

| Parameter | Value |
|---|---|
| KEM | `hpke::kem::XWingRejectNonContrib` |
| KEM ID | `0x647a` |
| Components | ML-KEM-768 + X25519 |
| Public key | 1216 bytes |
| Encapsulated key | 1120 bytes |
| Private-key seed | 32 bytes |
| KDF | HKDF-SHA256 (`0x0001`) |
| AEAD | ChaCha20-Poly1305 (`0x0003`) |
| Mode | `Base` |

`RejectNonContrib` is required: it rejects a non-contributory X25519 share at decapsulation (`decap`) rather than silently removing the classical half of the hybrid construction. Recipient-key validation at encapsulation is the job of the `klav/v2/sig/identity` cross-signature.

#### 3.3 Deterministic identity derivation

Accounts and agents keep one identity. The X-Wing private key is deterministically derived from the same sealed private identity material:

```text
kem_seed = HKDF-SHA256(
    salt = ∅,
    ikm  = x25519_sk ‖ ed25519_seed,
    info = tuple("klav/v2/identity/kem-seed"),
    L    = 32
)
```

The key is instantiated with `<XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(kem_seed)`, not with `Kem::derive_keypair`. This is deliberate: the seed is already high-entropy keying material, and using the crate's byte constructor avoids depending on a second, implementation-specific derivation expansion inside `derive_keypair`.

This preserves the existing product properties:

- biometric unlock still opens the sealed identity (`kind = 0x40`) without an additional KEK or user secret;
- `kag1_` agent keys keep their current format and recovery properties;
- no device has to store a second independent private key that could be lost or diverge;
- rotating nothing at rest is required merely to calculate the X-Wing public key on an updated client.

The Ed25519-seed reuse trade-off is the one analysed in §2 and is accepted for the same reason, with domain separation by `klav/v2/identity/kem-seed`.

#### 3.4 Version-2 formats

Every changed kind carries `version = 0x02` as its first byte. Readers that do not implement v2 reject it as `UnsupportedVersion` and must present that as "update Klav", not as corruption. The implementing layers add exact byte layouts and vectors to the crypto specification; this ADR fixes the sizes and allocation decisions:

| Kind | v2 size | Notes |
|---|---:|---|
| `0x05` public-identity | 1250 bytes | `0x02 ‖ 0x05 ‖ xwing_pk(1216) ‖ ed25519_pk(32)`; the X-Wing key is stored as `Box<[u8; 1216]>` in the FFI-facing representation so iOS AutoFill does not copy it implicitly and can control its memory hygiene |
| `0x21` shared-project-key | 1170 bytes | header + 1120-byte encapsulated key + 32-byte plaintext key + 16-byte tag |
| `0x23` shared-item-key | 1170 bytes | same envelope, item binding unchanged except for v2 labels |
| `0x22` link-payload | 1138+n bytes, maximum 5234 | QR device-link payload with the existing maximum plaintext budget |
| `0x25` secret-request-proposal | 1138+n bytes, maximum 9280 | existing proposal maximum retained |
| `0x28` enclave-handoff | 1170+n bytes | the fixed 32-byte seed plus the enclave state JSON |
| `0x29` pg-statement | 1138+n bytes | exact SQL and parameters, same maximum plaintext rules as v1 unless the implementing layer tightens them |

The `0x20` owner self-wrap is not carried forward into v2 for personal vaults: it is replaced by `0x09` (§2). Existing `0x20` blobs remain readable only for migration.

Peer and agent identities gain a cross-signature with the label `klav/v2/sig/identity`. The Ed25519 identity signs the X-Wing public key and the identity context so a server cannot substitute one half of the pair, present an unsigned post-quantum key, or silently downgrade a peer to a classical-only identity. The exact tuple encoding, generation rules and negative vectors are written into the crypto specification in the format layer before any client sends a v2 blob.

Before cutover, clients track the client version of every device on the account. The server may store only the coarse version or capability bit required for this compatibility decision; it must never infer support from silence. Stage B (§5) is unavailable until every active device has a version known to understand v2 and `0x09`.

### 4. Special protocol adaptations

#### 4.1 QR device linking (ADR 0029)

A mode-A QR code cannot carry a 1216-byte X-Wing public key without becoming much denser. Mode A therefore changes to a commitment scheme and keeps the existing 59-byte binary payload:

```text
v2 mode A offer = 0x02 ‖ 0x08 ‖ 0x41 ('A') ‖ link_id(16) ‖ commitment(32) ‖ server_hash(8)
commitment      = SHA-256(tuple("klav/v2/link/pk", pk_N))
text prefix     = "KD2-"
```

The new device `N` uploads the real 1216-byte `pk_N` into `device_links.offer_pk_n` when it claims or waits on the link. The signed-in device `E` recomputes the commitment and refuses the offer if it does not match the QR code it scanned. A photographed QR code remains as useless as in ADR 0029: it contains no secret and no fetch key.

Mode B needs no commitment compression because it never carries `pk_N` in the QR code: `N` posts the 1216-byte key to `/v1/links/{id}/offer` in the relayed offer flow, with the v2 format and labels. The six-word comparison and presence approval rules from ADR 0029 do not change.

#### 4.2 Hosted Nitro Enclave Proxy (ADR 0051)

AWS NSM limits the attestation document's `public_key` field to 1–1024 bytes (`user_data` and `nonce` are 0–512 bytes each; only `public_key` matters for this hand-off), so a 1216-byte X-Wing encapsulation public key cannot be placed directly in `public_key`.

A joining enclave `J` instead attests a 34-byte commitment in the size-limited field:

```text
commitment = 0x02 ‖ 0x28 ‖ SHA-256(tuple("klav/v2/proxy/handoff-key", xwing_ek))
```

The joining enclave sends the full `xwing_ek` alongside the document. The holder verifies the attestation, recomputes the commitment and only then seals the seed to that key.

The length is security-critical, not cosmetic. A v1 holder expecting a 32-byte X25519 key must fail closed when it sees 34 bytes. If the commitment were exactly 32 bytes, an old implementation could mistake the hash for a key and seal the seed to a value whose private key does not exist. The explicit `0x02 ‖ 0x28` prefix binds both the format version and the hand-off kind.

After the v2 hand-off is deployed, Klav executes a planned `seed_epoch + 1` rotation during beta. The rotation bounds the amount of live state ever protected by the transitional v1 hand-off and exercises the disaster-recovery path before the hosted proxy leaves beta.

### 5. Existing account cutover and the App Store gate

Existing accounts migrate in two stages. No server response or single device may silently trigger the second stage.

**Stage A — dual-read/dual-write compatibility.**

- New clients read v1 and v2 formats and read both `0x20` and `0x09` owner wraps.
- New writes prefer v2 and `0x09` only where the receiving set is known to support them; otherwise clients keep writing v1 for shared objects.
- Every unsupported object surfaces an `UnsupportedVersion` path whose user-facing meaning is "update Klav on this device", never "the vault is corrupt".
- Devices report or derive a coarse client-version/capability floor, and the account view tracks the oldest active device.
- Agents, Sentinel, QR linking, secret requests, the enclave and Postgres sealed SQL keep their v1 behavior until their own v2 layer is deployed.

**Stage B — person-triggered cutover.**

Once every active device is updated, the person explicitly starts the cutover with presence. The client then:

1. rotates every personal `VaultKey` to `0x09` only and deletes the owner `0x20` blob;
2. re-seals the objects encrypted directly with each rotated vault key: `0x02` (`project-key-wrap`), `0x12` vault metadata, `0x15` passkey private keys and `0x16` password records, as applicable;
3. rotates every `ProjectKey` in the rotated vault, so an adversary who breaks a pre-cutover `0x20` cannot decrypt post-cutover items in otherwise non-rotated projects, and rotates `ItemKey` material where grants require it;
4. re-grants agents and Sentinel shares in v2;
5. removes obsolete v1 sharing ciphertexts;
6. records the account's version floor `2`, so older clients fail closed rather than partially interpreting the account.

The HNDL limit is explicit: cutover cannot retroactively protect ciphertexts an adversary has already copied. A copied pre-cutover database plus a recorded classical HPKE blob may become decryptable later if X25519 falls. For secrets that still matter, the person must rotate the passwords, API keys or database credentials at their providers. Klav can inventory and assist that rotation, but it cannot make already exposed provider credentials unexposed.

Before any X-Wing build ships to iOS or macOS, the App Store export-compliance answer for `ITSAppUsesNonExemptEncryption` must be reviewed and, if required, the export declaration updated. Phase 1 TLS uses standard/exempt platform or industry-standard transport encryption and is unaffected by that gate. The review gate applies to application bundles that include the X-Wing implementation.

### 6. Deferred to Phase 3 (a future ADR)

This ADR deliberately does not decide:

- a 256-bit Secret Key format (`K2`) or migration from the current Secret Key;
- post-quantum OPAQUE or another post-quantum password-authenticated key exchange;
- hybrid or post-quantum account signatures (`Ed25519 + ML-DSA-65` or another construction);
- external standards and services Klav does not control: WebAuthn/passkeys, AWS Nitro's P-384 attestation chain, APNs provider authentication, operating-system trust stores and certificate ecosystems;
- the local Secure Enclave keystore wrap (`kind = 0x42`).

`0x42` currently relies on P-256 ECIES through the platform keystore. It is local-only and does not sync as a long-lived vault object, but it protects unlock material on iOS and macOS. Layer 12 is conditional research and implementation preparation only after verifying the post-quantum or hybrid key APIs actually available in Apple platforms (iOS 18+/macOS 15+ or later). If those APIs cannot provide the required properties, the future ADR must choose a software hybrid wrap or a different local-unlock design rather than pretending the platform primitive changed.

### 7. Layered rollout

The migration is a `gh stack` series. Each layer is one reviewable branch; layers after 01 are checked off only as their own PRs land.

| Branch | Scope |
|---|---|
| `pqc/00-adr` | this ADR, the decisions index, the roadmap, the glossary and the dependency-approval note; no Cargo or code changes |
| `pqc/01-tls-hybrid` | workspace-wide rustls `prefer-post-quantum`, negotiated-group tests, reverse-proxy operator documentation and threat-model rows |
| `pqc/02-channel-hybrid` | enforcement decision for the pinned sandbox channel after the compatibility window, with mixed-version tests |
| `pqc/03-spec-v2-vectors` | exact v2 byte layouts, labels, `UnsupportedVersion` semantics, cross-signature tuple and deterministic vectors; no production cutover |
| `pqc/04-owner-wrap-09` | symmetric owner vault-key wrap (`0x09`) in `klav-core`, vectors and read support |
| `pqc/05-xwing-core` | `hpke = "=0.15.2"` with `mlkem`, the `deny.toml` floor on `ml-kem`, deterministic X-Wing identity derivation and core v2 HPKE primitives |
| `pqc/06-compat-stage-a` | dual-read/dual-write account behavior, per-device version tracking and the user-facing update-required paths |
| `pqc/07-sharing-v2` | project/item/Sentinel v2 sharing and re-grant machinery |
| `pqc/08-requests-postgres-v2` | secret-request proposals and sealed Postgres statements in v2 |
| `pqc/09-device-link-v2` | `KD2-` mode A commitments and mode B v2 device linking |
| `pqc/10-enclave-v2` | Nitro hand-off commitments, deployment support and the planned beta `seed_epoch + 1` rotation |
| `pqc/11-cutover-stage-b` | person-triggered account cutover, deletion of owner `0x20`, key rotations, version floor `2` and provider-rotation inventory |
| `pqc/12-keystore` | conditional investigation and preparation for the local keystore wrap (`0x42`), followed by its own future ADR before behavior ships |

Layer 5 must add cross-checked deterministic vectors for `XWingRejectNonContrib + HKDF-SHA256 + ChaCha20Poly1305`: `hpke`'s own known-answer tests use TurboSHAKE128, so they do not cover Klav's selected suite. Layer 9 must authenticate the mode-A `pk_N` upload with `fetch_key`, so a bystander who photographs the QR cannot preempt the slot.

## Security consequences

Phase 1 reduces exposure of network traffic without claiming that every connection is post-quantum: preference can still fall back to classical groups, reverse proxies may terminate TLS classically, and Postgres TLS 1.2 remains classical. Those are explicit residual risks, not hidden exceptions.

Phase 2 removes the owner's vault key from asymmetric transport entirely and uses hybrid X-Wing for sharing paths that genuinely need public-key delivery. The design avoids making unaudited ML-KEM code a single point of failure. It also avoids breaking biometric unlock or forcing an immediate account-wide flag day.

The migration does not solve post-quantum authentication, PQ OPAQUE, passkeys, external certificate authorities or Apple keystore limitations. Those are Phase 3 questions and require their own ADRs.

The most important residual risk is historical exposure. HNDL is about copies already made. Deleting v1 ciphertexts from the live database during Stage B prevents future copying by that server, but it cannot erase copies an adversary or backup system already holds. Provider-level rotation remains necessary for high-value secrets.
