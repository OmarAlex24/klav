# 0059 · OAuth2 profiles with auto-refresh in Sentinel (`kind = 0x17`), `ItemKind::OAuth`, and orchestrator caller profiles

- Status: accepted (2026-12-07). Omar approved the recommended option `(a)` on all decisions (Q1–Q2, Q8–Q10, Q12 of the 2026-12-07 architecture review), recorded under "Omar's answers" below. Hardened on 2026-12-07 after an adversarial review by Claude Fable 5.2 (`high`) against `c7646eb3` (closing findings A1–A2, A8–A10, A14–A15, A17, B1, B3, B5–B9; see "Adversarial review resolutions").
- Date: 2026-12-07
- Read on: `main` at `c7646eb3` (8 commits after tag `v0.16.0`, 2026-12-07). File paths and line numbers below are from that commit.
- Amends:
  - [ADR 0042](0042-sandboxes-for-daily-use.md) §2 ("Later: the proxy makes the trade itself; never served by `forward`, on the loopback listener or on the channel") and §6(a) ("A `boat` profile on the proxy, used through the signed issuer API"): designs generic OAuth2 profiles (`refresh_token` and `client_credentials`) and explicitly lifts §2's channel ban **solely for `/_klav/caller/*` orchestrator callers** (while keeping `caller_only` and `client_credentials` admin profiles strictly forbidden on sandboxes and unauthenticated loopback).
  - [ADR 0049](0049-mcp-gateway.md) §4 ("OAuth out of v1" — explicitly resolves all five open points listed there, §2.1 below) and [ADR 0051](0051-hosted-nitro-enclave-proxy.md) §12 ("OAuth MCP servers").
  - [ADR 0051](0051-hosted-nitro-enclave-proxy.md) §19 ("The fallback reaches no provider from an issuer's connection"): preserves that refusal on the sandbox fallback while adding an explicit, default-deny signed caller route (`/_klav/caller/<profile>/...`) for approved non-sandbox orchestrator agents.
  - [ADR 0057](0057-post-quantum-cryptography.md) §5 Stage B (adds `0x17` re-sealing under rotated `ItemKey` during Stage B cutover and `pqc/07` v2 re-grants for `callers[]`).
- Builds on and does not replace:
  - per-item grants (`0x23`) and `klav-proxy` (ADR 0036, ADR 0051),
  - local client tokens `klc1_` (ADR 0049 §3.2),
  - structured item types excluded from browser autofill (`ItemKind::Database`, ADR 0054),
  - authenticated item expiry (`expires_at_ms`, ADR 0056),
  - `klav-bridge` and `GrantPayload` `v: 7` ([ADR 0058](0058-private-bridge-and-long-streaming.md)).
- Grant version: **`GrantPayload` `v: 8`** (`GRANT_PAYLOAD_VERSION_OAUTH_CALLERS = 8`), linear superset of ADR 0058's `v: 7` (audit B1; swap numbers if merge order flips).

## Context

### Why static API keys are not enough
Modern cloud platforms, orchestrators, and remote MCP servers increasingly require **OAuth2** rather than static bearer tokens:

1. **External orchestrator dogfooding (`OmarAlex24/t3-boat-sentinel` on `pve-home` LXC `101`):** currently stores `boat-oauth.json` (live `refresh_token`) and `provider.clientSecret` on disk on LXC `101`. Moving LXC `101` to `secretsMode: klav` cleanly requires Sentinel to hold and auto-refresh Boat OAuth2 tokens and expose them **only** to LXC `101` (never to Boat sandboxes).
2. **Tailscale API (`auth_keys`, ADR 0042 §2):** requires an OAuth2 `client_credentials` form-body exchange for a 1-hour access token. Because `klav-proxy` only injected static headers, ADR 0042 left the Tailscale OAuth client in a `0600` file on the issuer host.
3. **Remote OAuth2 MCP servers and SaaS APIs** (Linear, Cloudflare, Notion, Sentry, GitHub Apps/OAuth, etc.): require `refresh_token` exchanges — often with **single-use refresh-token rotation** and **reuse detection** (replaying a spent `refresh_token` revokes the entire token family).

### What the code at `c7646eb3` does (verified against the repository)
1. **Proxies cannot update vault items:** `crates/klav-server/src/routes/agent_access.rs:2199-2258` (`PUT /v1/agent/items/{item_id}`) requires `Permission::Update` and checks `grant.projects` (`L1766`). A credential proxy never holds project keys or `update` permission (`Policy::check_proxy`, `crates/klav-core/src/policy.rs:1484-1496`). It **does** hold the 256-bit symmetric `ItemKey` (`0x23`) for each granted item, allowing it to encrypt rotated refresh tokens E2EE in a separate companion blob (`0x17`) without ever touching `items`/`item_versions`.
2. **`write_version` cannot distinguish metadata edits from re-connects (`crates/klav-server/src/routes/items.rs:409-465`):** `items` stores opaque encrypted blobs and bumps `version + 1` on every rename, tag edit, `expires_at` change, or `ItemKey` rotation. Binding `0x17` to `item.version` (and deleting on every update) would destroy live rotated refresh tokens on a simple rename (audit A1). Therefore `0x17` is bound to an authenticated `oauth_epoch` inside `details`, changed **only** on re-connect (§3.2).
3. **Enclave hand-offs are snapshot-only (`crates/klav-proxy/src/enclave/registry.rs:21,68-77`):** `SharedState` (`STATE_VERSION = 2`, `deny_unknown_fields`) replicates only at hand-off time (1 active zone + 1 standby; ADR 0051 §16/§18). Persisting rotated refresh tokens on `klav-server` (`0x17`) plus bumping `SharedState` to `STATE_VERSION = 3` (carrying watermarks + any in-flight `sync_pending` state across rolling upgrades) prevents token loss.
4. **Caller identity lives outside `Claims` (`crates/klav-proto/src/agent.rs:1991-1996,2304-2314`):** `AccessRequest` carries `sandbox` and `local_client` outside `claims`, and `ApprovalCaller` represents exactly one caller. Orchestrator callers follow that exact model via `AccessRequest.caller` + a third `ApprovalCaller` variant behind a dedicated `proxy_callers` switch (audit A9).
5. **Enclave quotas skip `/_klav/*` (`crates/klav-proxy/src/enclave/quota.rs:231-233`):** `is_call` returns `!path.starts_with("/_klav/")`, which would let `/_klav/caller/<profile>/...` bypass all quotas unless explicitly classified as a call (audit A8).
6. **Honest boundary for local CLI OAuth sessions:** External coding-agent CLIs with proprietary or device-bound local session files (such as `antigravity` and `acpRegistry_devin` sessions managed via `persistProviderSessions`) cannot be transparently proxied via standard OAuth2 endpoints today and remain outside Sentinel (§8).

### Goals
- First-class **OAuth2 profiles** in Sentinel (Klav Cloud Nitro Enclave and self-hosted `klav-proxy`) supporting `refresh_token` (rotating and non-rotating) and `client_credentials`.
- **Zero-knowledge persistence of rotated `refresh_token`s (`kind = 0x17`)** encrypted symmetrically under `ItemKey` with an `oauth_epoch` AAD binding (immune to ordinary item edits) and a **three-state refresh lease** (`idle | leased | indeterminate`) preventing split-brain reuse-detection revocations across replicas and surviving restarts/upgrades/total enclave loss (`seed_epoch + 1`).
- **One-click "Connect `<provider>`"** (`ItemKind::OAuth`) on Mac, iPhone, and CLI (PKCE S256 + Device Authorization Grant RFC 8628 for headless Linux).
- **Orchestrator caller profiles** on the pinned TLS 1.3 channel (`/_klav/caller/*`) behind a dedicated `proxy_callers` switch so orchestrators like `t3-boat-sentinel` call `boat` and `tailscale` through `klav caller up` (in `klav-cli`, never `klav-forward`) while keeping `caller_only` profiles strictly unreachable from all sandboxes.
- Clean, zero-downtime cutover runbook for `pve-home` LXC `101` to `secretsMode: klav`.

### Non-goals
- Moving proprietary local CLI sessions (`antigravity`, `acpRegistry_devin`) into Sentinel (§8).
- Storing short-lived `access_token`s on `klav-server` (access tokens live strictly in proxy/enclave RAM in `SecretBox`).
- Hosting a shared Client ID Metadata Document (CIMD) at `klav.dev` in v1 (deferred due to MCP `2025-11-25` confused-deputy obligations; §2.1).
- Running interactive browser consent inside the Nitro Enclave or a sandbox.

---

## Decision

### 1. `ItemKind::OAuth` in the vault (Q9 (a), audit A17, B5)

Following `ItemKind::Database` (ADR 0054), `crates/klav-core/src/model/item.rs` adds:
```rust
#[serde(rename = "oauth")]
OAuth,
```
*(Explicit `#[serde(rename = "oauth")]` is required because `ItemKind` uses `rename_all = "snake_case"`, which would otherwise serialize `OAuth` as `"o_auth"`, audit B5. Covered by a vector in `docs/vectores/oauth-proxy.json`.)*

- **Overview (`0x10`):** title, tags, `kind: "oauth"`, optional `expires_at_ms` (ADR 0056). **Must have empty `urls`** (enforced at validation, matching `ItemKind::Database` T313 — never offered in browser autofill).
- **Details (`0x11`):** structured fields encrypted with `ItemKey`:

| Field key | Kind | Required | Purpose |
|---|---|---|---|
| `provider` | `Text` | Yes | Provider identifier (`boat`, `tailscale`, `github`, `linear`, `custom`) |
| `grant_type` | `Text` | Yes | Closed set: `refresh_token` or `client_credentials` |
| `token_url` | `Text` | Yes | Exact HTTPS OAuth2 token endpoint (or `bridge://<bridge>/<target>/<path>` via ADR 0058) |
| `authorize_url` | `Text` | No | Authorization endpoint (for "Reconnect" UX) |
| `client_id` | `Text` | Yes | OAuth2 `client_id` |
| `client_secret` | `Concealed` | Conditional | Required for `client_credentials`; optional for `refresh_token` (confidential clients like Boat vs public PKCE) |
| `refresh_token` | `Concealed` | Conditional | Required for `refresh_token`; must be absent for `client_credentials` |
| `oauth_epoch` | `Text` | Conditional | Required for `refresh_token` (32 lowercase hex chars = 16 random bytes); generated at connect and **changed ONLY when the person re-connects / replaces `refresh_token`** (fixes audit A1) |
| `scopes` | `Text` | No | Space-separated scopes |
| `token_auth_method` | `Text` | Yes | Closed set: `client_secret_basic`, `client_secret_post`, or `none` (public PKCE) |

- **Non-OAuth path guards (fixes audit A17):**
  1. **`Profile::credential` (`crates/klav-proxy/src/profiles.rs:506`) refuses `ItemKind::OAuth`** on any plain non-OAuth header profile, so a misconfigured static profile can never inject `refresh_token` or `client_secret` as an API key.
  2. **`inject` refuses `ItemKind::OAuth`** (just like TOTP seeds in ADR 0030), because handing a rotating `refresh_token` to a subprocess creates split-brain revocation; `reveal` on a rotating `ItemKind::OAuth` displays an explicit split-brain warning.
  3. **Agents with `update` may not modify `ItemKind::OAuth` security-critical fields** (`token_url`, `grant_type`, `token_auth_method`, `oauth_epoch`), and `secret_request.rs:211` (`is_allowed_kind`) refuses `ItemKind::OAuth` proposals from agents/sandboxes (audit A17, B5).
- **Mandatory codebase touchpoints (audit B5):** `crates/klav-ffi/src/types.rs:33` (exhaustive match), `apps/extension/src/shared/protocol.ts:13` & `ui/filters.ts:14` (closed TS union; excluded from autofill), Swift `Kind` enum, `crates/klav-core/src/secret_request.rs:211`, and `crates/klav-client/src/proxy_admin.rs` kind checks. Older clients display the standard per-item `UnknownKind` ("update Klav") warning, identical to ADR 0054 (`database`).
- **"Connect `<provider>`" flows (Mac, iPhone, CLI):**
  - Interactive: `klav oauth connect <preset|custom>` runs Authorization Code + **PKCE S256** (RFC 7636) with ephemeral loopback (`http://127.0.0.1:<port>/callback`) or `ASWebAuthenticationSession` (`klav://oauth/callback`) and constant-time 32-byte `state` verification.
  - Headless Linux / SSH: **Device Authorization Grant** (RFC 8628, `--device-code`), one-time redirect paste, or `klav oauth import-client` for `client_credentials` (e.g., Tailscale `tskey-client-...`).
  - Optional **"Allow in Sentinel"** checkbox in the same sheet/command wraps `ItemKey` (`0x23`) and signs the profile with Touch ID / Face ID.

---

### 2. OAuth2 `ProxyProfile` in Grant `v: 8` and resolving ADR 0049 §4

`ProxyProfile` (`crates/klav-proto/src/agent.rs:665-706`) adds in **`GrantPayload` `v: 8`**:
- `oauth: Option<OAuthProfile>`
- `caller_only: bool` (omitted when false, §5)

```json
"oauth": {
  "grant_type": "refresh_token",
  "token_url": "https://boat.dev/api/v1/oauth/token",
  "token_auth_method": "client_secret_post",
  "rotating_refresh": true,
  "extra_params": { "audience": "..." },
  "min_ttl_secs": 60,
  "max_ttl_secs": 86400
}
```

**Security invariants enforced at signing, server validation, and proxy runtime:**
1. **`token_url`, `grant_type`, and `token_auth_method` are signed in `ProxyProfile.oauth`** and verified byte-equal against the decrypted `ItemKind::OAuth` item (`403 klav_oauth_config_mismatch` on mismatch).
2. **`token_url` transport & SSRF rules:** HTTPS only, `net::is_public` (and parent egress refusal in Nitro), redirects disabled, `Accept-Encoding: identity`, response ≤ `64 KiB`, `application/json` (or explicit preset-tested parser where needed, §10), `access_token` validated as safe HTTP header bytes (no CR/LF/control chars, ≤ `16 KiB`), `expires_in` clamped to `60s..=86400s` (default `3600s` if omitted, capped at `3600s`). A private IdP `token_url` must explicitly bind a signed `token_bridge: BridgeTarget` (ADR 0058) with `VerifyFull` or `PinnedSpki` (never `BridgeTls::Off`, audit A5).
3. **Token endpoint isolation (fixes audit A10):** **`klav-proxy` unconditionally refuses** any sandbox or caller profile call whose upstream `(host, path)` equals `OAuthProfile.token_url` (`403 klav_not_allowed`), even when `token_url` shares the same host as the API!
4. **Header injection & composability:** defaults to `header: "authorization"`, `prefix: "Bearer "`, stripping any caller-supplied credential header. Works with mode (a), mode (b), WebSocket tunnels (ADR 0052), and MCP profiles (ADR 0049). Mutually exclusive with `pg` and `auth_none`.
5. **`extra_params`:** at most 4 static ASCII key/value pairs (≤ 256 B each), forbidden from overriding `grant_type`, `refresh_token`, `client_id`, or `client_secret`.

#### 2.1 Explicit answers to ADR 0049 §4's five open points (audit B9)
1. **Who signs in:** The person's own device (Mac, iPhone, CLI), never the proxy or sandbox (§1).
2. **Where the refresh token lives:** Vault item `ItemKind::OAuth`, shared to Sentinel via `0x23` (§1).
3. **Rotation write-back permission:** Authorized strictly by the account-signed `ProxyProfile.oauth.rotating_refresh: true` flag under **`Permission::Proxy`** (gated by the `oauth_profiles` switch) on dedicated `/v1/agent/proxy/oauth-state/{item_id}/*` endpoints writing **only** `0x17` companion blobs. It **never** grants `Permission::Update` and can never touch `items`, `item_versions`, `overview`, or `details` (§3).
4. **Client registration (DCR / CIMD):** Built-in presets use user-configured `client_id` / provider OAuth apps. For remote MCP servers requiring Dynamic Client Registration (RFC 7591), DCR runs **on the person's device** during `klav oauth connect --mcp-url <url>` (storing the resulting `client_id`/`client_secret` in `ItemKind::OAuth`), never inside the proxy/enclave. Hosting a shared Client ID Metadata Document (CIMD) at `klav.dev` is explicitly deferred to a future ADR because of MCP `2025-11-25`'s confused-deputy obligations.
5. **Concurrent refresh race:** Solved by per-item single-flight mutex + server-side three-state refresh lease (§3.3).

---

### 3. Zero-knowledge persistence of rotated `refresh_token`s: blob `kind = 0x17` and three-state refresh lease (Q8 (a), audit A1, A2, A14, B6)

#### 3.1 Why `kind = 0x17` bound to `oauth_epoch` (fixes audit A1)
- **Survives ordinary item edits:** Renaming an item, adding a tag, changing `expires_at_ms`, or rotating `ItemKey` increments `item.version` but leaves `oauth_epoch` untouched — so `klav-server` **never deletes `item_oauth_state` on ordinary `UpdateItem`**, preserving the live `RT_42`!
- **Resets cleanly on manual re-connect:** When the person runs "Reconnect" on Mac/iPhone/CLI, the device generates a **new random 16-byte `oauth_epoch`** inside `details` and passes `reset_oauth_state: true` together with the new epoch in `reset_oauth_epoch` (atomically replacing the old row). Even if a malicious server kept the old `0x17`, its AAD check against the new `oauth_epoch` fails closed!
- **Survives `ItemKey` rotation atomically (proxy revoke / ADR 0057 Stage B):** The person's device takes the refresh lease on `item_id` (§3.3), reads the latest `0x17`, re-seals it under the new `ItemKey` (same `oauth_epoch`, `seq + 1`), and commits the rotated `ItemKey` + re-sealed `0x17` atomically inside `UpdateItem` with `expected_seq` (closing both audit A1 and A2's device-vs-proxy race!).

#### 3.2 Cryptographic format of `kind = 0x17` (spec §3, reserved range updated to `0x18–0x1F`)
Standard XChaCha20-Poly1305 envelope (spec §3.1) under the item's existing 256-bit `ItemKey`:

```text
header    = 0x01 ‖ 0x17
aad       = header ‖ tuple(
                "klav/v1/oauth/token-state",
                account_id(16),
                vault_id(16),
                project_id(16),
                item_id(16),
                oauth_epoch(16),
                u64_be(seq)
            )
blob      = header ‖ nonce(24) ‖ XChaCha20-Poly1305_enc(ItemKey, nonce, plaintext, aad)
```

Plaintext (strict JSON, `deny_unknown_fields`, max `16 KiB`):
```json
{
  "v": 1,
  "refresh_token": "<rotated refresh token>",
  "rotated_at_ms": 1796603600000,
  "scopes": "sandboxes:write"
}
```

- **Honest Post-Quantum scope (audit A14):** `0x17` itself uses symmetric 256-bit XChaCha20-Poly1305 under `ItemKey` (zero new asymmetric HNDL surface and no v2 blob format needed). However, end-to-end PQ confidentiality of rotated refresh tokens against a harvested database depends on `ItemKey` delivery (`0x23`), which remains classical HPKE until ADR 0057 `pqc/07-sharing-v2`. Accordingly, **ADR 0057 Stage B (`pqc/11-cutover-stage-b`) MUST re-seal `0x17` under each rotated `ItemKey`** alongside `0x02`/`0x12`/`0x15`/`0x16`.
- **No `access_token` in `0x17`:** Short-lived `access_token`s stay strictly in proxy RAM (`SecretBox`). Non-rotating providers never write `0x17`.
- **Temporary items (ADR 0056):** When an `ItemKind::OAuth` expires, is trashed, or is purged, `klav-server` hard-deletes `item_oauth_state` and `klav-proxy` zeroes its RAM cache.

#### 3.3 Three-state server-coordinated refresh lease (fixes audit A2)
Migration `0035_oauth_profiles.sql` adds `item_oauth_state`:
`(item_id PK, account_id, oauth_epoch, seq, ciphertext, updated_at, updated_by_agent_id, lease_state ['idle'|'leased'|'indeterminate'], lease_id, lease_holder_agent_id, lease_expires_at, indeterminate_since, last_access_expires_at, recovery_used, reauth_required_at)`.

```text
  klav-proxy (enclave or self-hosted)                          klav-server (api.klav.dev)             OAuth2 Provider
  ───────────────────────────────────                          ──────────────────────────             ───────────────
  1. Per-item single-flight mutex acquired
  2. POST /v1/agent/proxy/oauth-state/{item_id}/lease  ──────▶ Lock item row (verify oauth_profiles switch,
     { oauth_epoch, expected_seq, ttl_secs: 30,                grant OAuthProfile.rotating_refresh,
       current_access_expires_at? }                            item live/not expired, proxy not paused):
                                                               • if epoch mismatch               → 409 (re-read item)
                                                               • if server seq > expected_seq    → 409 + latest 0x17
                                                               • if lease_state == 'leased' &    → 423 + retry_after: 2
                                                                    now < lease_expires_at
                                                               • if lease_state == 'leased' &    → transition to 'indeterminate'!
                                                                    now >= lease_expires_at        (see rules below)
                                                               • if lease_state == 'idle'        → set 'leased' (30 s),
                                                                                                   return lease_id + current 0x17
  3. Verify 0x17 AAD & highest_seq_seen watermark; decrypt latest RT_n
  4. POST token_url (grant_type=refresh_token, RT_n)   ─────────────────────────────────────────────▶ 200 { access_token,
                                                                                                            expires_in,
                                                                                                            refresh_token: RT_{n+1}? }
  5. If RT_{n+1} present and != RT_n:
     Seal RT_{n+1} into 0x17 (oauth_epoch, seq+1)
     POST /v1/agent/proxy/oauth-state/{item_id}/commit ──────▶ Verify lease_id (accepted in 'leased' OR
     { lease_id, oauth_epoch, seq: seq+1, blob,                'indeterminate' from same holder!) & seq == cur+1:
       access_expires_at }                                     Store 0x17, set lease_state='idle',
                                                               clear lease, log audit event → 200
     Else (non-rotating):
     POST /v1/agent/proxy/oauth-state/{item_id}/release ─────▶ Set lease_state='idle' → 200
  6. Store access_token in RAM SecretBox; release single-flight mutex
```

**How `indeterminate` prevents split-brain token-family revocation (audit A2):**
1. **Slow commit recovery:** If Replica A receives `RT_{n+1}` from the provider, hits a transient `klav-server` outage > 30 s, and keeps `RT_{n+1}` in RAM as `sync_pending`, the server transitions the expired lease to **`indeterminate`** (never straight back to `idle`). When `klav-server` comes back, Replica A's background retry presents its original `lease_id` + `seq + 1` and **commits cleanly**, returning the row to `idle`!
2. **No premature replay by Replica B:** While `lease_state == 'indeterminate'`, another replica (or restarted process) is **refused** (`423`, wait) until `max(indeterminate_since + 60s, last_access_expires_at)` has passed — giving Replica A the full remaining access-token lifetime to commit `RT_{n+1}` before anyone touches `RT_n`!
3. **Bounded single recovery probe:** Only after that wait elapses does the server issue a one-shot recovery lease (`recovery: true`, tracked by `recovery_used`) allowing **at most one** attempt with `RT_n`. If the provider returns `invalid_grant`, the proxy immediately latches `reauth_required`, notifies `klav-server` (which sends a push alert to iPhone/Mac), and stops refreshing until the person reconnects.
4. **Enclave hand-off (`SharedState` `STATE_VERSION = 3`, audit A2 & B6):** Bumps `crates/klav-proxy/src/enclave/registry.rs` `STATE_VERSION` from `2` to `3` (backwards-compatible reader accepts v1, v2, and v3), adding optional `oauth_watermarks` (`item_id → (oauth_epoch, highest_seq)`) and `oauth_sync_pending` (any uncommitted `RT_{n+1}` + `lease_id`, sealed inside the `0x28` HPKE hand-off blob!). A rolling upgrade mid-refresh never loses `RT_{n+1}`. Before export the holder prunes OAuth state whose item is no longer granted and caps watermarks plus pending commits at 1,024 entries (prioritizing pending commits), so a hand-off never becomes undecodable for the joiner.
5. **Device re-seals take the same lease:** When a device rotates `ItemKey`, it calls `/v1/account/items/{item_id}/oauth-lease` (under the same `lease_state` machine) before reading `0x17` and submitting the rotated `UpdateItem` + re-sealed `0x17`.
6. **Total enclave loss mid-commit:** Remains an explicit residual risk (154): if every enclave dies in the ~50 ms window before `/commit` and before any hand-off, the person gets a 1-click "Reconnect" alert on iPhone/Mac (no secret leaks).
7. **`client_credentials`:** No `0x17` blob and no lease; RAM-only single-flight exchange.

---

### 4. Runtime token lifecycle, refresh authorization, redaction, and audit (audit A10)

- **RAM-only `access_token` cache:** One `SecretBox<String>` per `item_id` (with `expires_at`, `oauth_epoch`, and `Redactor` entries for current `access_token`, previous `access_token` during a 60 s overlap, `refresh_token`, and `client_secret`). Protected by ADR 0044 §3 (`mlockall`, `PR_SET_DUMPABLE=0`, no core dumps) and Nitro Enclave memory isolation.
- **Proactive refresh and bounded `401` retry (fixes audit A10):**
  - Proactively refreshes at ≥ 80 % of `expires_in` (or ≤ 60 s remaining). *(Clarified 2026-12-10 in Layer 3: for tokens with TTL ≤ 300 s, 80 % already leaves ≤ 60 s remaining, so 80 % is the single freshness cutoff and a clamped 60 s minimum-TTL token stays fresh for its first 48 s rather than expiring immediately.)*
  - On upstream `401 Unauthorized`, forces a refresh **only** if at least **60 s** have elapsed since the last refresh (with exponential backoff `60s → 120s → 300s` and a hard cap of **10 forced refreshes per hour per item**). This prevents a hostile upstream returning `401` from causing refresh storms, excessive `0x17` rotations, or audit floods.
- **Dedicated refresh authorization (fixes audit A10):**
  - Token refreshes are authorized on `klav-server` **directly against the signed `OAuthProfile.token_url`** (via the lease endpoint or `POST /v1/agent/proxy/oauth-refresh` with `Claims.oauth_refresh = true`, **no `sandbox` and no `caller`**, **never `ask`**) — completely decoupled from sandbox/caller `Scope.domains`/`path_prefixes` rules so sandboxes can never inherit `POST` access to `token_url` and background refreshes never trigger `ask` cards.
  - Every upstream API call still sends `POST /v1/agent/access`, checking policy, pause, revocation, `expires_at_ms`, and `item.version`. Because the proxy compares `oauth_epoch` (on version change), any re-connect, expiry, pause, or revocation immediately zeroes the RAM `SecretBox`.
- **Response redaction:** `StreamRedactor` scrubs current + previous `access_token`, `refresh_token`, and `client_secret`, and strips `Set-Cookie` and `WWW-Authenticate` on both sandbox and caller responses.

---

### 5. Orchestrator caller profiles on the pinned channel (Q10 (a), audit A8, A9, A15, A17)

To avoid colliding with `ApprovalRequest.caller` in `docs/glossary.md:253`, these agents are named **orchestrator callers** (`ProxyCaller`) in the glossary.

```text
  Orchestrator host (e.g. LXC 101 running t3-boat-sentinel)          Klav Cloud Sentinel (Nitro Enclave)
 ┌─────────────────────────────────────────────┐     TLS 1.3        ┌───────────────────────────────────┐
 │ Orchestrator process (Node/TS)              │    (RFC 7250,      │ klav-proxy --enclave (account A)  │
 │   BOAT_API_URL=http://127.0.0.1:8792/boat   │     PQ hybrid)     │ • POST /_klav/caller/attach       │
 │   (or Unix socket klav-caller.sock)         │                    │ • /_klav/caller/<profile>/<path>  │
 │     │  Authorization: Bearer klc1_…         │                    │ • counted by quota::is_call()!    │
 │     ▼                                       │                    │ • default-deny all other routes   │
 │ klav caller up (in klav-cli, holds caller   │═══════════════════▶│ • AccessRequest.caller (outside   │
 │   agent key — NEVER in klav-forward)        │                    │   claims) + proxy_callers switch  │
 └─────────────────────────────────────────────┘                    │ • injects Boat OAuth2 access_tok  │
                                                                    └──────────────────┬────────────────┘
                                                                                       │ HTTPS (public)
                                                                                       ▼
                                                                             https://boat.dev/api/v1/…
```

#### 5.1 Grant schema (`v: 8`) and default-deny isolation (audit A17)
- `GrantPayload` (`v: 8`) adds optional `callers: Vec<ProxyCaller>`:
  ```json
  "callers": [
    {
      "agent_id": "<uuid>",
      "public_identity": "<base64url 0x05 (v1 66 B or v2 1250 B)>",
      "label": "t3-boat-sentinel",
      "profiles": ["boat", "tailscale"],
      "rate_per_minute": 120
    }
  ]
  ```
- **Default-deny route isolation (fixes audit A17):**
  1. `ProxyProfile.caller_only: true` **forbids** the profile from appearing in `issuers[].profiles`, `klav sandbox start`, and `attach_sandbox` (ADR 0053). No sandbox can ever invoke `boat` or `tailscale`.
  2. A channel connection bound to a caller key (`KeyState::LiveCaller`) is allowed to call **ONLY** `POST /_klav/caller/attach` and `/_klav/caller/<profile>/*` (for profiles in its signed `ProxyCaller.profiles`). **Every other route and method is refused by default** (`403 klav_not_allowed`): `CONNECT`, `/_klav/pg/*`, `/_klav/status`, `/_klav/release`, `/_klav/claim`, `/_klav/sandbox`, `/_klav/secret-requests`, `/_klav/bridge/*`, and the `/<profile>/*` sandbox fallback!
  3. A sandbox key (`KeyState::LiveSandbox`) is refused on `/_klav/caller/*` (`403 klav_not_allowed`).
  4. The same agent may be listed in both `issuers[]` and `callers[]` (or kept separate for independent revocation).
- **Enclave quotas apply fully (fixes audit A8):** `crates/klav-proxy/src/enclave/quota.rs` updates `is_call(path)` to return `true` for `/_klav/caller/<profile>/...` (excluding `/_klav/caller/attach`), so caller traffic obeys per-minute rate limits, daily egress, body caps, SSE slots, and `sse_max`.

#### 5.2 Caller channel binding, `AccessRequest.caller`, and local listener security (audit A9, A15, A17)
- **Channel attach (`POST /_klav/caller/attach?channel=<channel_name>`):**
  - `klav caller up` (inside `klav-cli`, **never** `klav-forward`) opens a pinned TLS 1.3 connection with an ephemeral `TlsSigner::channel_key()` and signs:
    ```text
    message = tuple(
        "klav/v1/sig/caller-attach",
        account_id(16),
        proxy_agent_id(16),
        caller_agent_id(16),
        channel_key_digest(32),
        channel_name,
        u64_be(at_ms),
        nonce(16)
    )
    ```
  - On `200 OK`, `klav-proxy` calls **`admission.bind_key(&peer.key)`** (not single-connection `ticket.bind()`, so pooled connections sharing that key stay bound, audit A17) and binds `KeyState::LiveCaller`, re-checking every 5 s against `grant.callers`, pause, and revocation (revocation window ≤ 35 s, wired to `cuts.rs`).
  - **Reconnect backoff (fixes audit A15):** starts at `5 s` (`5 s → 10 s → 20 s → 60 s`), honors `Retry-After`, and halts on `403 klav_caller_revoked`.
- **Server-side caller verification and approval model (fixes audit A9):**
  - `AccessRequest` adds `pub caller: Option<AgentId>` **outside `claims`** (right beside `sandbox` and `local_client`, byte-identical when `None`).
  - `ApprovalCaller` adds a third variant `caller: Option<AgentId>` (still exactly one of `sandbox`, `local_client`, or `caller`).
  - On every caller access, `klav-server` checks the `proxy_callers` switch, verifies `caller` is in `grant.callers[]`, is `active`, and **neither the account nor the caller agent is paused** (returning `423 klav_agents_paused` if paused).
- **Local listener on the orchestrator host (closes ADR 0042 §3's unauthenticated loopback gap):**
  - Default: **Unix domain socket** (`$XDG_RUNTIME_DIR/klav-caller.sock`, mode `0600`, same-UID peer check).
  - Optional loopback TCP (`--listen 127.0.0.1:8792`, for tools like `BOAT_API_URL`): requires a per-process ephemeral `klc1_`-style bearer token written once to a `0600` file (stripped before upstream forwarding) + `from_a_page` browser guard.

---

### 6. Built-in presets (each ships only after its hand test, ADR 0049 §2.3)

| Preset | Kind | Grant type | `caller_only` | Default rules |
|---|---|---|---|---|
| `boat` | `ItemKind::OAuth` | `refresh_token` (`client_secret_post`, rotating) | **Yes** (`true`) | `GET`, `POST`, `DELETE` on `boat.dev/api/v1/` (`DELETE` configurable `allow`/`ask`) |
| `tailscale-authkeys` | `ItemKind::OAuth` | `client_credentials` (`client_secret_post`) | **Yes** (`true`) | `POST /api/v2/tailnet/-/keys` on `api.tailscale.com` (replaces ADR 0042's host OAuth file!) |
| `github-oauth` | `ItemKind::OAuth` | `refresh_token` | No | `GET`, `POST`, `PATCH` on `api.github.com/`; `DELETE` asks |
| `mcp-oauth` (`--mcp-url`) | `ItemKind::OAuth` + `mcp` | `refresh_token` (PKCE + device-side DCR if needed) | No | Per-tool rules (`allow`/`ask`/`deny`, ADR 0049 §5.3) |

---

### 7. Formats, two independent account switches, and compatibility (audit A9, B1, B3)

- **Grant `v: 8` (`GRANT_PAYLOAD_VERSION_OAUTH_CALLERS = 8`):** linear superset of `v: 7` (ADR 0058). Adds `GrantPayload.callers`, `ProxyProfile.oauth`, and `ProxyProfile.caller_only`. Older proxies and servers reject `v: 8` (`deny_unknown_fields`).
- **Two independent account switches** (each person-only, one-way, behind `--every-device-is-updated`, migration `0035_oauth_profiles.sql`):
  1. **`oauth_profiles`:** guards `ProxyProfile.oauth`, `Claims.oauth_refresh`, and `/v1/agent/proxy/oauth-state/{item_id}/{lease,commit,release}` (while off: `400 oauth_profiles_off`).
  2. **`proxy_callers`:** guards `GrantPayload.callers`, `ProxyProfile.caller_only`, `AccessRequest.caller`, and the third `ApprovalCaller` variant (while off: `400 proxy_callers_off`). Keeping `proxy_callers` separate lets non-OAuth `caller_only` profiles work independently (audit A9).
- **New blob kind and labels (spec §2.3 & §3):**
  - Blob `kind = 0x17` (`oauth-token-state`, XChaCha20-Poly1305 under `ItemKey`; spec §3 reserved range updates to `0x18–0x1F`)
  - Label `klav/v1/oauth/token-state` (AAD of `0x17`)
  - Label `klav/v1/sig/caller-attach` (caller channel binding signature)
  - Test vectors: `docs/vectores/oauth-proxy.json` (covering `ItemKind::OAuth` `"oauth"` serialization & empty-`urls` check, `0x17` round-trip, `oauth_epoch` & `seq` AAD rejection, `caller-attach` signature).
- **Dependencies:** **0 new crates in `Cargo.lock`**, **0 new cryptographic dependencies**, **0 `unsafe` blocks**.

---

### 8. Honest boundaries: what moves into Sentinel vs what stays in local CLI sessions

| Service / Credential (external orchestrator LXC `101` & Boat sandboxes) | Moves 100% into Sentinel (ADR 0058 + 0059)? | Mechanism |
|---|---|---|
| `northflank` API + WS tunnels + Postgres SQL guard | **Yes (live)** | Klav Cloud Sentinel (ADR 0051 + 0052) |
| `cliproxy` (`192.168.1.248:8317`) | **Yes (ADR 0058)** | `klav-bridge` outbound tunnel (`auth_none` or `PinnedSpki` TLS) + long SSE streaming |
| `Splash/Qwen4` (`192.168.1.211:8012`) | **Yes (ADR 0058)** | `klav-bridge` (`auth_none`, long SSE/TTFT) |
| Private LAN/VPC Postgres & internal APIs | **Yes (ADR 0058)** | `klav-bridge` + `PgTransport::Bridge` / `PinnedSpki` |
| `boat-oauth.json` + `provider.clientSecret` | **Yes (ADR 0059)** | `ItemKind::OAuth` (`boat`, `0x17` rotation) + `klav caller up` on LXC `101` |
| Tailscale OAuth client (`auth_keys`, ADR 0042) | **Yes (ADR 0059)** | `ItemKind::OAuth` (`client_credentials`, `caller_only`) — and optional once `klav-bridge` replaces Tailscale for LAN reach |
| Remote OAuth2 MCP servers (Linear, Cloudflare, Notion, etc.) | **Yes (ADR 0059)** | `ItemKind::OAuth` + `ProxyProfile.mcp` |
| **Proprietary CLI sessions (`antigravity`, `acpRegistry_devin` via `persistProviderSessions`)** | **No (honest boundary today)** | These external CLIs manage proprietary/device-bound local session files and non-standard auth flows. They remain in `persistProviderSessions` until those vendors expose standard OAuth2 API tokens or workload federation (ADR 0045). |

---

### 9. Threats and residual risks

Threat model §5.33, numbered from `T356` and risk `154` (aligned after ADR 0058 moved to `T344`–`T355` and risks `148`–`153`):

| ID | Threat | Mitigation |
|---|---|---|
| T356 | Split-brain or slow-commit refresh burns a single-use rotating `refresh_token`, triggering provider reuse-detection revocation | Per-item single-flight mutex + three-state server refresh lease (`idle \| leased \| indeterminate`): expired uncommitted lease transitions to `indeterminate`, still accepts original holder's commit, blocks other replicas until grace/old-AT expiry before one recovery probe, carries `sync_pending` in `SharedState` v3 (`0x28`), and serializes device `ItemKey` re-seals under the same lease (§3.3) |
| T357 | Malicious `klav-server` reads rotated `refresh_token`s or swaps `0x17` across items/epochs | `0x17` is XChaCha20-Poly1305 encrypted under `ItemKey` with AAD binding `account_id`, `vault_id`, `project_id`, `item_id`, `oauth_epoch`, and `seq` (§3.2) |
| T358 | Ordinary item edit (rename, tag, `expires_at`, `ItemKey` rotation) destroys live `0x17`, or malicious server replays stale `0x17` | `0x17` binds `oauth_epoch` (changed only on manual re-connect), never `item.version`; `klav-server` does not delete `0x17` on ordinary edits; proxy tracks monotonic `highest_seq_seen` per `(item_id, oauth_epoch)` carried in `SharedState` v3 (`0x28`) (§3.1–§3.3) |
| T359 | Redirect, item tampering, or sandbox call diverts `refresh_token`/`client_secret` or abuses `token_url` rules | `token_url`, `grant_type`, `token_auth_method` signed in `ProxyProfile.oauth` and verified equal to authenticated item; agents cannot edit those fields; redirects disabled; `net::is_public` SSRF enforced; `klav-proxy` refuses profile calls to `token_url`; refreshes authorized directly against `OAuthProfile.token_url` (never `ask`, never sandbox-usable rules) (§1, §2, §4) |
| T360 | A Boat sandbox escalates to call `boat` or `tailscale`, or a caller abuses sandbox/bridge routes | `caller_only: true` forbidden in `issuers[]`, `sandbox start`, `attach_sandbox`; caller keys are default-deny on every route except `/_klav/caller/attach` and `/_klav/caller/<profile>/*`; sandbox keys blocked on `/_klav/caller/*`; caller traffic counted in enclave `quota::is_call()` (§5.1) |
| T361 | Another OS user or browser page on LXC `101` invokes `klav caller up`'s local listener | Defaults to `0600` Unix domain socket (same-UID check); TCP loopback requires ephemeral `0600` `klc1_` bearer token + `from_a_page` guard (§5.2) |
| T362 | Upstream API echoes injected OAuth `access_token`, or plain header profile / `inject` leaks `refresh_token` | `StreamRedactor` scrubs current + previous `access_token` (60 s overlap), `refresh_token`, and `client_secret`; drops `Set-Cookie`/`WWW-Authenticate`; `Profile::credential` refuses `ItemKind::OAuth` on non-OAuth profiles; `inject` refuses `ItemKind::OAuth` (§1, §4) |
| T363 | Revoked, paused, or expired `ItemKind::OAuth` (or paused caller agent) continues serving from RAM cache | Every upstream call hits `POST /v1/agent/access`, checking account/proxy/caller pause, revocation, `expires_at_ms`, and `oauth_epoch`; any mismatch immediately zeroes RAM `SecretBox`; purge deletes `item_oauth_state` (§4, §5.2) |
| T364 | `ItemKind::OAuth` leaks secrets into browser autofill | Overview `urls` forbidden on `ItemKind::OAuth` (matching `ItemKind::Database` T313, §1) |
| T365 | Hostile token endpoint returns huge body, CRLF header injection, absurd `expires_in`, or `401` refresh storm | Body ≤ `64 KiB`, `application/json`, header-byte check ≤ `16 KiB`, `expires_in` clamped `60s..=86400s`; forced `401` refresh has 60 s floor, exponential backoff, and 10/hr cap (§2, §4) |
| T366 | Endless `invalid_grant` retry loop hammers provider or locks out account | Proxy latches `reauth_required` after one `invalid_grant`, returns `503 klav_oauth_reauth_required`, notifies iPhone/Mac, halts until re-connect (§3.3) |
| T367 | `klav-forward` inside a sandbox accidentally gains agent-signing capability for callers | `klav caller up` lives exclusively in `klav-cli`; `klav-forward`'s compile-time zero-vault/zero-SDK test stays intact (§5.2) |

**Residual risks (154–160):**
- **154. Hard total enclave loss in the ~50 ms commit window of rotating refresh tokens** (§3.3): if every enclave dies after receiving `RT_{n+1}` and before `/commit` or hand-off, the person receives a 1-click "Reconnect" alert on iPhone/Mac. No secret leaks.
- **155. First-sync rollback of `0x17` after total enclave loss (`seed_epoch + 1`)** (T358): a cold enclave has no `highest_seq_seen` watermark (same boundary as T7); a replayed old `RT` yields `invalid_grant` (availability), not secret exposure.
- **156. Classical `0x23` HNDL window until ADR 0057 `pqc/07` & Stage B** (audit A14): `0x17` is symmetric PQ-resistant, but its `ItemKey` travels via classical HPKE `0x23` until `pqc/07-sharing-v2` and Stage B rotates and re-seals `0x17`.
- **157. Metadata on `klav-server`:** server observes `token_url` in grants, refresh counts/timestamps (`item_oauth_state.seq`, `updated_at`), and `AccessRequest.caller` in audit logs — never tokens, scopes, or payloads.
- **158. Already-minted `access_token` at providers without RFC 7009 revocation:** bounded by provider `expires_in` if an enclave were breached.
- **159. Compromise of the orchestrator host (LXC `101`):** root on LXC `101` holds the caller agent key and can use `boat` within signed rules until revoked from iPhone/Mac (≤ 35 s window) — never obtains `refresh_token` or `client_secret`.
- **160. Proprietary CLI sessions (`antigravity`, `acpRegistry_devin`) remain outside Sentinel** (§8).

---

### 10. Not verified (checked at its layer; stop rules)

| Claim | Checked at | Stop rule if false |
|---|---|---|
| Exact token endpoint, `token_auth_method`, response format (`application/json` vs form-encoded, presence of `expires_in`), and rotation semantics for each preset (`boat`, `tailscale-authkeys`, `github-oauth`, `mcp-oauth`) | Layer 5/6 (hand test per preset, ADR 0049 §2.3) | Never ship an untested preset; adjust preset fields or add narrow provider response handling before enabling |
| External orchestrator `t3-boat-sentinel` honors custom `BOAT_API_URL` without running its own local `boat-oauth.json` refresh loop in `secretsMode: klav` | Layer 7 (`t3-boat-sentinel` integration) | Patch `t3-boat-sentinel` Boat client to use `klav.boatCallerUrl` + `klc1_` token header directly |
| Remote OAuth2 MCP servers (Linear, Cloudflare) accept Bearer `access_token` from `ItemKind::OAuth` via device-side RFC 7591 DCR | Layer 6 (hand test) | Document vendor-specific client-ID setup or open a CIMD follow-up ADR |

---

### 11. Plan in layers (`gh stack`) and zero-downtime LXC `101` migration

| Layer | Branch | Scope | Verification |
|---|---|---|---|
| 1 | `oauth/01-core-proto` | `klav-core`: `ItemKind::OAuth` (`#[serde(rename = "oauth")]`, empty `urls`, `oauth_epoch`, forbid `inject` & `secret_request`), blob `0x17` seal/open (`klav/v1/oauth/token-state`), `klav/v1/sig/caller-attach`, PKCE S256 helper, vectors (`docs/vectores/oauth-proxy.json`); `klav-proto`: `GrantPayload` `v: 8` (`callers`, `OAuthProfile`, `caller_only`), `AccessRequest.caller`, `ApprovalCaller` third variant, `Claims.oauth_refresh`, lease/commit wire types | Vectors + unit tests (`"oauth"` serialization, `oauth_epoch` AAD rejection); `v: 1..7` bytes unchanged |
| 2 | `oauth/02-server` | `klav-server`: migration `0035_oauth_profiles.sql` (`item_oauth_state`), switches `oauth_profiles` and `proxy_callers`, `/v1/agent/proxy/oauth-state/{item_id}/{lease,commit,release}` + device lease & atomic re-seal in `UpdateItem` (preserving `0x17` across ordinary edits!), refresh authorization directly against `OAuthProfile.token_url`, `AccessRequest.caller` + pause check, `caller_only` enforcement on `sandbox.issued`, `klav log verify` support | "Safe with older clients" review; SQLite + `test (postgres)` (rename keeps `0x17`; reconnect resets `0x17`; `indeterminate` blocks replica B) |
| 3 | `oauth/03-proxy-oauth` | `klav-proxy`: RAM `OAuthCache` (`SecretBox`), per-item single-flight mutex, three-state lease + `0x17` commit + `SharedState` v3 (`oauth_watermarks` + `oauth_sync_pending`), proactive 80 % refresh + rate-limited `401` retry (60 s floor, 10/hr cap), `reauth_required` latch + push, full secret redaction, `Profile::credential` refusing `ItemKind::OAuth` on non-OAuth profiles, refusing profile calls to `token_url`, `client_credentials` | E2E tests against mock rotating & non-rotating OAuth2 servers (concurrency race, `indeterminate` slow-commit recovery, `invalid_grant` latch, rename preserving `RT_42`, reconnect resetting via `oauth_epoch`, hand-off preserving `sync_pending`) |
| 4 | `oauth/04-proxy-callers` | `klav-proxy`: `POST /_klav/caller/attach` + `/_klav/caller/<profile>/*`, `KeyState::LiveCaller` + `admission.bind_key` + Caller Guard, default-deny on all other routes, `quota::is_call()` covering `/_klav/caller/<profile>/*`, `caller_only` checks | E2E tests through `klav-nitro-parent` tap (quota enforced on caller; default-deny on `CONNECT`/`/_klav/pg`/sandbox fallback; paused caller refused; revoke cuts active caller) |
| 5 | `oauth/05-cli-connect-caller` | `klav-client`, `klavd`, `klav-cli`: `klav oauth connect` (PKCE + Device Code + `client_credentials` + device-side DCR), `klav caller up` (0600 Unix socket + `klc1_` loopback fallback, `5 s` backoff floor + halt on `403`), presets (`boat`, `tailscale-authkeys`, `github-oauth` — each after hand test), `klav proxy caller add/remove`, `ItemKey` rotation re-sealing `0x17` under lease | Unit + E2E tests with mock OAuth2 provider + real `klav-server` and `klav-proxy` |
| 6 | `oauth/06-mac-ios-ext` | `klav-ffi` (`types.rs:33`), Mac & iOS apps (`ASWebAuthenticationSession` connect/reconnect, status badge, `reauth_required` push, Sentinel › Callers), extension (`protocol.ts`/`filters.ts` excluding `oauth` from autofill), `apps/docs` | FFI + Swift + extension `pnpm test`; native EN/ES strings |
| 7 | `oauth/07-lxc101-cutover` | **Zero-downtime migration of `pve-home` LXC `101` (`t3-boat-sentinel`) to `secretsMode: klav`:** (1) upgrade Nitro Enclave image + manifest; (2) verify ADR 0058 `klav-bridge.service` exposing `cliproxy` and `qwen4`; (3) run `klav oauth connect boat` on Mac and grant `boat` (`caller_only: true`) to `t3-boat-sentinel`; (4) start `klav caller up` systemd unit on LXC `101`; (5) run canary Boat thread end-to-end (`northflank`, `cliproxy` Claude Opus `xhigh`, `qwen4` via `pi`, Boat API via `klav caller up`, auto-verified `klav-forward` download); (6) switch `t3-boat-sentinel` to `secretsMode: klav` while active threads drain cleanly; (7) shred `boat-oauth.json` and remove `provider.clientSecret` from `/opt/t3-boat-sentinel/sentinel.yaml` | Full E2E checklist + `klav log verify` + zero dropped active threads |

---

## Adversarial review resolutions (2026-12-07, Claude Fable 5.2 `high`)
All findings audited against `c7646eb3` were incorporated: **A1** (replaced `base_item_version` with `oauth_epoch` inside `details` so ordinary item edits/renames never wipe `RT_42`, with atomic device re-seal on `ItemKey` rotation), **A2** (three-state lease `idle | leased | indeterminate`, original-holder commit recovery, `SharedState` v3 carrying `sync_pending` + `oauth_watermarks`, device re-seals taking the same lease), **A8** (`quota::is_call()` covers `/_klav/caller/<profile>/*`), **A9** (`AccessRequest.caller` outside `claims`, third `ApprovalCaller` variant, separate `proxy_callers` switch, per-caller pause check), **A10** (refreshes authorized directly against `OAuthProfile.token_url`, profile calls to `token_url` refused, `401` forced-refresh 60 s cooldown + backoff + 10/hr cap), **A14** (honest PQ scope of `0x17` + `0x23`, added `0x17` to ADR 0057 Stage B, v1/v2 identity note), **A15** (`5 s` backoff floor + halt on `403`), **A17** (`admission.bind_key`, default-deny caller routes, `Profile::credential` & `inject` refusing `ItemKind::OAuth`, agents forbidden from mutating `token_url`, ≤ 35 s revocation latency), **B1** (Grant `v: 8` separate from 0058's `v: 7`), **B5** (`#[serde(rename = "oauth")]` + all 5 codebase touchpoints), **B6** (`SharedState` `STATE_VERSION = 3`), **B9** (explicit answers to all 5 open points of ADR 0049 §4 and amendment to ADR 0042 §2).

## Omar's answers (2026-12-07)
Omar approved the recommended option `(a)` on all questions: **Q1 (a)** coordinated ADR `0059` alongside `0058`, **Q2 (a)** symmetric `0x17` PQ-resistant companion blob + ADR 0057 Stage B integration, **Q8 (a)** `0x17` on `klav-server` with server-coordinated refresh lease + RAM-only `access_token`, **Q9 (a)** dedicated `ItemKind::OAuth` (no browser autofill) with PKCE/Device Code/`client_credentials`, **Q10 (a)** orchestrator caller profiles on the pinned channel via `klav caller up` (never `klav-forward`), **Q12 (a)** free in invite-only beta with aggregate metrics for future Sentinel pricing.
