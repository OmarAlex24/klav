# 0058 · Private outbound bridge (`klav-bridge`), long-running LLM SSE streaming, and verified binary distribution

- Status: accepted (2026-12-07). Omar approved the recommended option `(a)` on all decisions (Q1–Q7, Q11–Q12 of the 2026-12-07 architecture review), recorded under "Omar's answers" below. Hardened on 2026-12-07 after an adversarial review by Claude Fable 5.2 (`high`) against `c7646eb3` (closing findings A3–A7, A11–A17, B1–B4, B6–B9; see "Adversarial review resolutions").
- Date: 2026-12-07
- Read on: `main` at `c7646eb3` (8 commits after tag `v0.16.0`, 2026-12-07). File paths and line numbers below are from that commit.
- Amends:
  - [ADR 0036](0036-sandboxes-de-agentes.md) §2 and §7 (allows a credential-less bridge profile with `auth_none: true` and `item_id: None`, raises streaming/header timeouts with per-profile bounds and event-boundary SSE keepalives).
  - [ADR 0051](0051-hosted-nitro-enclave-proxy.md) §1.2, §3.3, and §18 (keeps AWS parent egress strictly public-only while routing private targets over an authenticated outbound bridge tunnel; enables `connection_termination = true` and `tcp_idle_timeout_seconds = 660` on the channel NLB target group/listener; updates beta quotas and admits SSE streams before calling upstream rather than evicting the oldest stream).
  - [ADR 0052](0052-websocket-tunnels-and-postgres-sql-guard.md) §7–§8 (adds `PgTransport::Bridge` and WebSocket tunnels over a bridge stream, reusing SCRAM and the SQL guard unchanged).
- Builds on and does not replace:
  - the pinned TLS 1.3 RFC 7250 channel (`klav_forward::channel`, ADR 0036 §6),
  - Klav Cloud Sentinel's Nitro Enclave attestation and SNI routing (ADR 0051, ADR 0055),
  - `cuts.rs` teardown, `StreamRedactor::by_lines`, and the MCP gateway (ADR 0036, ADR 0049),
  - the account-switch pattern for backwards-safe server rollouts (ADR 0049 §9, ADR 0052 §10, ADR 0053 §9),
  - post-quantum hybrid transport (`X25519MLKEM768`, [ADR 0057](0057-post-quantum-cryptography.md) §1).
- Coordinated with: [ADR 0059](0059-oauth2-profiles-and-orchestrator-callers.md) (OAuth2 profiles with auto-refresh and orchestrator caller profiles). **Separate grant versions:** ADR 0058 allocates **`GrantPayload` `v: 7`**; ADR 0059 allocates **`GrantPayload` `v: 8`** (linear supersets, each gated by its own account switch; if merge order reverses, swap the two numbers at merge).

## Context

### The gap in daily use today
Connecting a cloud sandbox (for example, a Boat VM managed by an external orchestrator such as `OmarAlex24/t3-boat-sentinel`) to private services on a person's LAN, Mac, or VPC — such as a local LLM proxy (`cliproxy` at `192.168.1.248:8317`), a local inference server (`Splash/Qwen4` at `192.168.1.211:8012`, Ollama at `127.0.0.1:11434`), a private PostgreSQL database, or an internal API — currently forces the user to bolt on external networking infrastructure:

1. **Tailscale** requires managing OAuth clients, ACL `tagOwners`, ephemeral auth keys, `tailscaled` inside sandboxes, and manual LAN routing (ADR 0042).
2. **Cloudflare Tunnel** decrypts TLS at Cloudflare's edge (rejected in ADR 0036 §6), adds a third-party account, and requires configuring tunnel tokens and Access rules.
3. **Custom Boat template snapshots** are required just to place a verified `klav-forward` binary inside each sandbox, because `klav-forward` is not published as a signed release asset on `klav.dev`.

### What the code at `c7646eb3` does (verified against the repository)

1. **Private addresses and plain HTTP are blocked everywhere (by design for public egress):**
   - `crates/klav-proxy/src/net.rs:37-87,186` rejects all non-public IPs (RFC 1918, loopback, CGNAT `100.64.0.0/10`, link-local `169.254.0.0/16`, IPv6 outside `2000::/3`, etc.) and hardcodes `.https_only(true)`.
   - `crates/klav-proxy/src/parent.rs:42,47,107` restricts Klav Cloud's parent egress to public IPs and ports `443` / `5432`.
   - `crates/klav-proxy/src/profiles.rs:17-35` hardcodes `https://` in `Upstream::origin()`.
   - `crates/klav-core/src/policy.rs:1209,1473-1481` requires every allow/ask `Proxy` rule to name at least one `item_id`, forbids IP literals in `Scope.domains`, and treats empty `Scope.items` as unconstrained.
   - `crates/klav-proto/src/agent.rs:665-706,1969-1972` requires `item_id: ItemId` on every `ProxyProfile` and `AccessRequest`, preventing credential-less private services (Ollama, LAN Qwen4) without dummy vault items.
2. **Hardcoded timeouts and concurrency limits break long-running LLM SSE streams** (e.g., Claude Opus `xhigh` extended thinking or local Qwen4 prefill with TTFT > 60–120 s):
   - `crates/klav-proxy/src/proxy.rs:46,1945`: `DEFAULT_REQUEST_TIMEOUT = 120s` bounds waiting for upstream response headers (TTFB). A slow prefill or delayed-header response > 120 s aborts with `502 klav_upstream_blocked`.
   - `crates/klav-proxy/src/proxy.rs:50,53`: `STREAM_MAX = 15 min` and `STREAM_IDLE = 120s` (2 min). **Confirmed mismatch:** `crates/klav-proxy/src/enclave/quota.rs:80` sets `sse_max = 60 min`, but `crates/klav-proxy/src/enclave/engine.rs:458-485` never overrides `ProxyState`'s `stream_limits`, so the 15-minute `ProxyState` cap and 2-minute idle cap silently win in production.
   - `crates/klav-forward/src/forward.rs:58`: `RELAY_IDLE = 240s` (4 min), with zero `SO_KEEPALIVE` configuration anywhere in the workspace (`grep -rn SO_KEEPALIVE crates` = 0 matches).
   - `crates/klav-proxy/src/parent.rs:55` and `crates/klav-proxy/src/enclave/run.rs:40`: `RELAY_IDLE = 300s` and `EGRESS_IDLE = 300s` (5 min).
   - **AWS NLB configuration (`deploy/nitro/terraform/nlb.tf:36-44,55-59`):** the channel listener is a **TCP** listener (`protocol = "TCP"`), where AWS's default idle timeout is **350 s** (and *is* configurable via `tcp_idle_timeout_seconds`, unlike TLS listeners where 350 s is fixed), and `aws_lb_target_group.channel` currently sets `deregistration_delay = 60` with **no `connection_termination = true`**, meaning persistent bridge flows stay pinned to a drained standby enclave after failover!
   - `crates/klav-proxy/src/proxy.rs:71`: `SANDBOX_IN_FLIGHT = 4`; `crates/klav-proxy/src/enclave/quota.rs:78,178-182,303-319`: `sse_streams = 8`, checked *after* `next.run`, where opening a 9th SSE stream **silently closes the oldest live stream**.
   - `crates/klav-proxy/src/enclave/quota.rs:76-77,81`: the enclave already uses `max_body = 32 MiB`, `upstream_calls = 32`, and `egress_bytes_per_day = 2 GiB`; self-hosted `ProxyState` defaults to `DEFAULT_MAX_BODY = 10 MiB` (`proxy.rs:43`) and `MAX_IN_FLIGHT = 16` (`proxy.rs:58`) with no total buffer budget.
3. **Channel eviction guard and account start budget:**
   - `crates/klav-proxy/src/channel.rs:104-125,464,659-773`: `ChannelLimits::unbound_deadline = 30s` and `max_unbound = 32` close any channel connection whose key is not bound to a live sandbox. `KeyState` only models sandboxes (`Live`, `Ended`, `Unbound`).
   - `crates/klav-proxy/src/enclave/engine.rs:82,421-430`: `SERVES_PER_MINUTE = 12` counts every channel connection attempt to an account whose proxy cannot start (e.g., while paused). Aggressive sub-second reconnect loops would exhaust this budget and block sandboxes when the pause ends.
4. **Release distribution gap:**
   - `.github/workflows/release-linux.yml:14-17` builds `klav-sandbox-linux-x86_64.tar.gz` (`klav-forward` + `klav-proxy`) only for `linux/amd64` as a 1-day CI artifact, not as a GitHub Release asset.
   - `apps/web/server.mjs:55-62` has no `/download/forward-*` or `/download/bridge-*` route and no signature over `SHA256SUMS`.

### Goals
- Reach private LAN/Mac/VPC services (HTTP/SSE, WebSockets, MCP, and Postgres with SQL guard) from cloud sandboxes through Sentinel (Klav Cloud Nitro Enclave or self-hosted `klav-proxy`) with **zero open inbound ports**, zero Cloudflare Tunnel, and zero Tailscale setup.
- Enforce **strict double-barrier SSRF protection** and keep **zero vault keys and zero plaintext vault secrets** in `klav-bridge`.
- Support long-running LLM SSE streams (TTFT up to 5–10 min, silent thinking pauses, 60-minute total stream duration, high parallel agent concurrency) without corrupting SSE events or dropping connections across `klav-forward`, AWS NLB, `klav-nitro-parent`, the enclave, and `klav-bridge`.
- Ship **1-click Mac app integration** (LaunchAgent toggle "Share local services with my sandboxes") and **Linux/LXC `systemd` daemon mode**, with instant revocation from iPhone/Mac and signed audit logging.
- Distribute `klav-forward` and `klav-bridge` (`linux-x86_64` and `linux-arm64`) from `klav.dev` with SHA-256 + Ed25519 release-authority verification and minimum-version rollback enforcement.
- Require **post-quantum hybrid TLS 1.3 (`X25519MLKEM768`)** on the `klav-bridge ↔ Sentinel` hop from day 1 (ADR 0057) and add **zero new crates** to `Cargo.lock` (with explicit `AGENTS.md` approvals for newly promoted direct dependencies).

### Non-goals
- General-purpose L3 VPN, raw UDP forwarding, or arbitrary port-range/CIDR tunneling into a user's LAN.
- Letting sandboxes discover or enumerate LAN hosts or services not explicitly exposed and signed into the grant.
- Active-active multi-zone enclave replication (ADR 0051 §16/§18 remains 1 active + 1 standby; bridges re-attach to the new active zone on failover via NLB `connection_termination` + periodic probe).
- Item-less `ask` approval cards for `auth_none` bridge profiles in v1 (`auth_none` rules support `allow` and `deny` only, §3).
- OAuth2 auto-refresh and orchestrator caller profiles (designed in [ADR 0059](0059-oauth2-profiles-and-orchestrator-callers.md)).

---

## Decision

### 1. Topology and terminology

To avoid colliding with existing glossary terms ("egress bridge" in ADR 0051 §16), this feature is named **private bridge** (`klav-bridge`, CLI `klav bridge`) in `docs/glossary.md`.

```text
  Cloud Sandbox (Boat)             Klav Cloud Sentinel (Nitro Enclave)           User's LAN / Mac / LXC
 ┌────────────────────┐  TLS 1.3  ┌─────────────────────────────────────┐  TLS 1.3  ┌─────────────────────────┐
 │ klav-forward       │═(RFC7250,▶│ klav-proxy --enclave (account A)    │◀═(RFC7250,│ klav-bridge             │
 │ 127.0.0.1:8790/…   │  PQ pref, │ • SNI: a<agent_id>.proxy.klav.dev   │  PQ MAND.,│ • dials OUT to :443     │
 │ 127.0.0.1:15432 pg │  SO_KA)   │ • verifies sandbox grant + policy   │  outbound)│ • verifies proxy pin    │
 └────────────────────┘           │ • injects secret (over TLS/SCRAM)   │           │ • never talks to api.*  │
                                  │   or auth_none (LAN HTTP opt-in)    │  H2 mux   │ • H2 server (h2 crate)  │
   AWS NLB (:443 TCP passthrough, │ • event-boundary SSE keepalive      │  RFC 8441 │ • STRICT local target   │
   tcp_idle_timeout=660s,         │ • WS frame relay / PG SQL guard     │  CONNECT  │   allowlist (read-only  │
   connection_termination=true)   │ • H2 client over klav-bridge/1      │  /<target>│   root-owned/MAC'd)     │
   + klav-nitro-parent (SO_KA)    │ • api.klav.dev audit + cuts.rs      │           │ • blocks unsafe/IMDS    │
                                  └─────────────────────────────────────┘           └───────────┬─────────────┘
                                                                                                │ LAN / loopback
                                                                                                ▼
                                                                                     cliproxy  (192.168.1.248:8317)
                                                                                     qwen4     (192.168.1.211:8012)
                                                                                     ollama    (127.0.0.1:11434)
                                                                                     pg-lan    (192.168.1.50:5432)
```

- **Same binary, both Sentinels:** `klav-bridge` works identically against **Klav Cloud Sentinel** (Nitro Enclave at `a<agent_id>.proxy.klav.dev:443`) and a **self-hosted `klav-proxy`** (`klav-proxy serve --channel`).
- **Minimal NLB changes (updated after audit A6, A12):** `klav-bridge` reuses the existing TCP-passthrough channel NLB on port `443` and `klav-nitro-parent` (no new NLB, no TLS termination on parent, public-only egress refusal list untouched). `deploy/nitro/terraform/nlb.tf` makes two targeted settings on the existing channel NLB: `tcp_idle_timeout_seconds = 660` on `aws_lb_listener.channel` and `connection_termination = true` on `aws_lb_target_group.channel`.
- **All Klav security enforcement stays inside `klav-proxy`:** `klav-bridge` multiplexes **raw L4 TCP streams per logical `target_name`** and never parses HTTP, WebSockets, or Postgres. `klav-proxy` remains the single engine that parses HTTP, terminates TLS toward credentialed targets, strips `DROPPED_REQUEST_HEADERS`, blocks redirects, runs `StreamRedactor::by_lines`, enforces MCP JSON-RPC tool rules, relays WebSocket frames with detect-and-cut, and runs Postgres SCRAM-SHA-256 + the SQL guard.

---

### 2. `klav-bridge`: identity, zero-server-talk architecture, and transport protocol

#### 2.1 Bridge identity and clean dependency boundary (Q4 (a), Q7 (a), audit A13)
A bridge is a **lightweight Klav agent** with its own Ed25519 + X25519 identity (local secret file `kag1_`, blob `kind = 0x07`; public identity in the grant is `kind = 0x05`, 66 bytes in v1 / 1250 bytes in ADR 0057 v2) and **zero vault, project, or item keys** — the same trust separation as a `SandboxIssuer` (ADR 0036 §4).

**Key simplification (closing audit A13):** **`klav-bridge` never talks to `api.klav.dev` in steady state and never verifies grants itself.**
- **Pairing (`klav bridge setup` on the person's device, or Mac app 1-click):**
  1. `klav-bridge init` generates its Ed25519 keypair locally (`0600` file or macOS Keychain) and outputs a public pairing descriptor (`bridge_agent_id`, `public_identity` `0x05`, and 6 verification words). For headless Linux setups where the person runs `klav-bridge init` on the LXC host, either:
     - `klav bridge pair` on the person's device registers the bridge agent with `api.klav.dev` (or imports the descriptor), verifies the 6 words with Touch ID / Face ID, signs the proxy's grant `v: 7` with `bridges[]`, and emits a non-secret **bridge connection descriptor** (`kbr1_`, containing `account_id`, `proxy_agent_id`, `bridge_agent_id`, `proxy_url`, and `proxy_pin` — identical in spirit to `ksb1_`, carrying zero secrets); **or**
     - on the Mac app, the app runs `klav-bridge` locally as a LaunchAgent, auto-verifies the words (ADR 0033 §3.1), signs the grant, and writes the descriptor automatically.
  2. `klav-bridge serve` reads only its local `kag1_` key, its `kbr1_` descriptor (`proxy_url`, `proxy_pin`, IDs), and its read-only local target allowlist (`targets.json`, §3).
  3. **`klav-proxy` is the sole verifier** against the account-signed `grant.bridges[]` and `api.klav.dev` (checking bridge active/not-paused/not-revoked state on attach and every `GRANT_REFRESH` = 30 s).
- **Resulting compile-time isolation:** `crates/klav-bridge` needs **zero `reqwest`**, **zero `klav-client`**, **zero `klav-sdk`**, **zero `klav-server`**, **zero `klav-daemon`**, and **zero `klav-proxy`** — enforced by a unit test parsing `Cargo.toml` (mirroring `crates/klav-forward/src/lib.rs:29-53`). Of Klav's crates it depends only on `klav-core`, `klav-proto` (the attach's body) and `klav-forward` (its `channel` module and TCP keepalive); its other direct dependencies are `h2`, `http`, `bytes`, `rustls`, `tokio-rustls`, `tokio`, `clap`, `serde`, `serde_json`, `data-encoding`, `nix`, `tracing`, `tracing-subscriber`, and `zeroize`. `socket2` is not a direct dependency: it comes in through `klav-forward`. The test reads `[dependencies]`, every `[dependencies.<name>]` table, and every `package = "…"` rename, and refuses any platform-specific dependency table.
- **Proxy's grant (`v: 7`):** Adds optional top-level `bridges: Vec<BridgeGrant>`:
  ```json
  "bridges": [
    {
      "agent_id": "<uuid>",
      "public_identity": "<base64url 0x05 (v1 66 B or v2 1250 B)>",
      "label": "home-lan",
      "targets": ["cliproxy", "qwen4", "pg-lan"],
      "max_streams": 64
    }
  ]
  ```
  - `targets`: 1–32 logical target names, each 1–32 lowercase ASCII `[a-z0-9-]`, starting with a letter (`bridge_target_name_ok`, same grammar as `profile_name_ok`).
  - `max_streams`: optional concurrent stream cap on this bridge (default `64`, max `64` in v1).
  - **Grant size budget (audit A14):** up to 4 bridges in Klav Cloud × 1250 B (ADR 0057 v2 identity) = ~5 KiB, comfortably inside existing grant payload limits.
  - **Neither `klav-server` nor the signed grant ever contains private LAN IP addresses or ports.** Only logical target names appear in the grant and audit log.
- **Bridge's own grant (`v: 7`, keyless):** the person approves a bridge with a grant that carries only `bridge: { proxy }` (`BridgeSelfGrant`, `deny_unknown_fields`), naming the proxy it attaches to, or `null` while it has none (mirroring `IssuerGrant.proxy`), and never the bridge itself. Such a grant carries **no** projects, items, profiles, issuers, `sandbox`, local clients, `bridges`, or policy rules, so the bridge becomes an active agent holding zero vault, project, or item keys. The server also checks that the named proxy is an agent of the account, and refuses the grant with `400 private_bridges_off` while the switch is off. A proxy grant with `bridges` needs no item or project either: one whose bridges serve only `auth_none` profiles shares none.
- **Pause and revocation on `GET /v1/agent/me`:** while the switch is on and the proxy's grant has `bridges`, `AgentMe` carries `gone_bridges` (revoked, denied, lapsed, or no longer agents of the account) and `paused_bridges` (paused alone or with every agent), both in grant order and omitted when empty, so every other answer stays byte-identical. The proxy reads them on every `GRANT_REFRESH` (30 s) and the Bridge Guard cuts those bridges within ≤ 35 s without waiting for a proxied call.

#### 2.2 Outbound TLS 1.3 handshake and PQ enforcement (Q2 (a), Q3 (a))
1. `klav-bridge` generates an **ephemeral** Ed25519 channel key (`TlsSigner::channel_key()`) per process — its long-term agent Ed25519 key **never** signs TLS `CertificateVerify`.
2. `klav-bridge` opens an outbound TCP connection with `SO_KEEPALIVE` (`60 s` idle, `15 s` interval via `socket2`) and performs a TLS 1.3 RFC 7250 handshake via `klav_forward::channel`:
   - Verifies the proxy's raw public key against `proxy_pin` (`PinnedProxy`);
   - Sends the channel's SNI (`a<proxy_agent_id>.proxy.klav.dev`);
   - Presents its ephemeral channel raw public key.
3. **Mandatory Post-Quantum hybrid key exchange on the bridge hop:** Both `klav-bridge` (before sending the attach request) and `klav-proxy` (before accepting `/_klav/bridge/attach`) check `conn.negotiated_key_exchange_group().map(|g| g.name()) == Some(NamedGroup::X25519MLKEM768)` (the exact `rustls 0.23.46` API already used in `crates/klav-proxy/src/pg/upstream.rs:844`). A classical-only TLS 1.3 connection fails closed (`426 Upgrade Required`, `klav_pq_required`).

#### 2.3 Signed attach handshake and upgrade to reversed HTTP/2 (`klav-bridge/1`)
Over the established TLS 1.3 connection, `klav-bridge` sends:

```http
POST /_klav/bridge/attach?channel=<channel_name> HTTP/1.1
Host: <channel_name>
Connection: upgrade
Upgrade: klav-bridge/1
Content-Type: application/json
Content-Length: <n>
```

*(Note from audit A17: Layer 5 verifies `POST` + JSON body + `Upgrade` handling on `hyper 1.12` first; if `hyper`'s HTTP/1.1 upgrade path forbids a request body, the signed attach JSON moves cleanly to a dedicated `X-Klav-Bridge-Attach` base64url header ≤ 4 KiB on a body-less `POST` with zero protocol logic change. Verified in layer 5: `hyper 1.12` takes the body, the proxy reads it whole before its `101`, and the upgraded stream carries HTTP/2 cleanly, so the header fallback is not used.)*

Body (strict JSON, `deny_unknown_fields`, max 8 KiB):
```json
{
  "v": 1,
  "bridge_agent_id": "<uuid>",
  "instance_id": "<uuid-v4-per-process>",
  "conn_seq": 1,
  "at_ms": 1796600000000,
  "nonce": "<base64url 16 random bytes>",
  "targets": ["cliproxy", "pg-lan", "qwen4"],
  "signature": "<base64url 64-byte Ed25519>"
}
```

**Signature (`klav-core`, new labels in spec §2.3):**
```text
targets_digest = SHA-256(tuple("klav/v1/bridge/targets", target_1, ..., target_k))  // sorted by bytes; duplicates refused (strict ascending order in `BridgeAttachRequest.targets`)
message = tuple(
    "klav/v1/sig/bridge-attach",
    account_id(16),
    proxy_agent_id(16),
    bridge_agent_id(16),
    channel_key_digest(32),     // SHA-256 of the bridge's live TLS client raw SPKI
    channel_name,               // exact SNI / Host name
    instance_id(16),
    u64_be(conn_seq),
    u64_be(at_ms),
    nonce(16),
    targets_digest(32)
)
```

**What `klav-proxy` verifies before answering `101 Switching Protocols`:**
1. Browser guard (`from_a_page`), `Host == channel_name`, query `channel == channel_name`, and negotiated TLS group is `X25519MLKEM768`.
2. `peer.key` is not bound to any sandbox or caller (`403 klav_not_allowed`).
3. `bridge_agent_id` is in the proxy's current signed `grant.bridges`, and at least one of the attach's `targets` is in that entry's `targets` (`403 klav_not_allowed` when none is). The proxy serves only `attached ∩ granted`: a target the person took off the grant (while the bridge's `targets.json` still exposes it) never keeps the bridge's other targets from attaching. The Bridge Guard recomputes the intersection on every refresh: a target that leaves the grant cuts only the streams to it, and the bridge closes only when it leaves `grant.bridges` or the intersection becomes empty. The server (`POST /v1/agent/bridge/attached`) and `klav log verify` apply the same rule.
4. `at_ms` is within ±5 minutes of the proxy's clock and `nonce` is unused in the proxy's nonce cache (reusing ADR 0051 §19's replay guard).
5. `signature` verifies under `BridgeGrant.public_identity` over the live `peer.key` (`channel_key_digest`).
6. The proxy calls `POST /v1/agent/bridge/attached` on `klav-server` (signed as the proxy, forwarding the bridge's signed attach payload so `klav log verify` checks **both** signatures, audit B3). The server checks the `private_bridges` switch, verifies `bridge_agent_id` is in `grant.bridges`, is `active`, not revoked, and neither the account nor the bridge agent is paused; records `bridge.connected` in the audit chain. If the bridge is revoked, the proxy answers **`403 klav_bridge_revoked`** (telling `klav-bridge` to stop retrying, audit A15).
7. **Concurrent / clone handling (within the active enclave):**
   - Same `instance_id` with higher `conn_seq`: cleanly supersede the old H2 connection (`GOAWAY` to old).
   - Different `instance_id`: proxy sends an H2 `PING` (2 s timeout) to the existing connection. If dead, supersede; if alive, refuse newcomer with `409 klav_bridge_conflict`, close both connections, emit `bridge.conflict` (the proxy's signed report `POST /v1/agent/bridge/conflict`, `klav_proto::bridge::PATH_CONFLICT`, carrying `bridge_agent_id` and both `instance_id`s) + push alert to iPhone/Mac. *(Honest limit per audit A6: cross-enclave conflict detection is not achievable while two zones lack continuous replication.)*
8. **Response & upgrade (`101 Switching Protocols`):**
   - `101` carries header `X-Klav-Enclave-Boot: <random 16-byte boot_id hex>` (allowing make-before-break failover detection, §2.5).
   - `channel.rs` extends `KeyState` to `LiveSandbox | LiveBridge | LiveCaller | Ended | Unbound` (audit A17), calls `admission.bind_key(&peer.key)` (leaving `max_unbound` immediately so 32 rogue unbound connections cannot evict a live bridge), and hands the connection to the **Bridge Guard** (checking every 5 s against `grant.bridges`, pause/revocation refreshed every `GRANT_REFRESH = 30s`, `cuts.rs`, and H2 `PING`).
   - **Revocation latency (stated honestly, audit A17):** revoking or pausing a bridge from iPhone/Mac is detected within `GRANT_REFRESH` (30 s) + Bridge Guard (5 s) ≤ 35 s (or immediately on the next proxied call's `POST /v1/agent/access`), and immediately wired into `cuts.rs` to tear down the H2 tunnel and every in-flight stream/WS/Postgres session on that bridge.
   - **Reversed HTTP/2 (`h2` 0.4.20) with anti-stall flow control (audit A4, A11):**
     - `klav-proxy` runs `h2::client::handshake(upgraded)`; `klav-bridge` runs `h2::server::handshake(tls_stream)`.
     - **Window sizing (fixes audit A4):** `initial_window_size = 128 KiB` per stream and `initial_connection_window_size = 8 MiB` (`= 64 × 128 KiB`, guaranteeing **`connection_window >= max_concurrent_streams × stream_window`** so even all 64 streams stalled simultaneously can never block another stream or Postgres session!).
     - **Proxy-side concurrency cap (fixes audit A11):** Because `SETTINGS_MAX_CONCURRENT_STREAMS` is controlled by the H2 server (`klav-bridge`) and `h2` silently queues above it, `klav-proxy` enforces `min(BridgeGrant.max_streams, 64, the bridge's SETTINGS_MAX_CONCURRENT_STREAMS)` (read once its first `SETTINGS` arrive) with its own **`tokio::sync::Semaphore`** before calling `send_request`, so `h2` never queues a stream: a queued one that times out is reset, and enough resets trip `h2`'s rapid-reset guard (`GOAWAY(ENHANCE_YOUR_CALM)`), which would close the whole bridge (layer 5 review), plus a per-sandbox cap of `SANDBOX_BRIDGE_STREAMS = 12`, and wraps opening each stream in a `10 s` timeout mapping to `503 klav_bridge_busy`. If `klav-bridge` advertises `max_concurrent_streams < 1`, `klav-proxy` rejects the connection.
     - `klav-proxy` sends an H2 `PING` every **30 s** (`10 s` timeout), keeping traffic moving well under NLB/parent idle limits and detecting half-open drops in ≤ 40 s.
     - Slow-reader protection: per-stream read buffers are bounded (`128 KiB`); a stream whose sandbox stops draining past `STREAM_IDLE` is reset with `RST_STREAM(CANCEL)`.

#### 2.4 Opening a stream to a private target (RFC 8441 Extended CONNECT, audit B9)
To stay 100 % compliant with RFC 9113 §8.5 and RFC 8441 (`h2 0.4.20` supports `h2::ext::Protocol` natively):
1. `klav-bridge` enables Extended CONNECT (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`) in its H2 server settings.
2. `klav-proxy` opens each stream with an RFC 8441 Extended CONNECT request:
   - `:method = CONNECT`
   - `:protocol = klav-bridge`
   - `:scheme = https`
   - `:authority = bridge.klav.invalid`
   - `:path = /<target_name>`
   - `x-klav-stream-kind = http | ws | pg`
   *(Validated strictly in `klav-bridge` with `bridge_target_name_ok`, rejecting uppercase, underscores, slashes, or unknown names.)*
3. `klav-bridge` checks:
   - `<target_name>` is valid, exists in its local read-only `targets.json`, and is `enabled: true`;
   - `x-klav-stream-kind` matches the target's `kind` (`http` allows `http` and `ws`; `pg` allows `pg` only — preventing cross-protocol smuggling, T350);
   - Per-target stream cap is not exceeded;
   - Target address passes the full unsafe-address deny-list (§3);
   - Connects via TCP (`10 s` connect timeout, `TCP_NODELAY`), answers H2 `200 OK`, and pipes raw bytes bidirectionally.
4. On refusal, `klav-bridge` answers H2 `403` / `502` with `klav-bridge-error: unknown_target | protocol_mismatch | address_refused | unreachable | busy` and closes the stream.
5. Inside `klav-proxy`, the H2 `SendStream` + `RecvStream` pair is adapted into `BridgeStream: crate::transport::Io` (`AsyncRead + AsyncWrite + Unpin + Send + 'static`):
   - **HTTP / SSE / MCP bridge profiles:** `klav-proxy` introduces a thin `UpstreamResponse` adapter in `proxy.rs` (unifying `reqwest::Response` for public upstreams and `hyper::Response<hyper::body::Incoming>` for `BridgeStream`, audit B4), running `hyper::client::conn::http1::handshake` over `BridgeStream` (wrapped in `tokio-rustls` whenever `BridgeTls` is `VerifyFull` or `PinnedSpki`). Header stripping, redirect refusal, `Accept-Encoding: identity`, `StreamRedactor::by_lines`, MCP JSON-RPC filtering, and `cuts.rs` teardown run identically. Right before the stream opens, a call that carries a credential is refused if its route says `none` (defence in depth: the grant's check and the profiles' load refuse it first).
   - **WebSocket tunnels over bridge:** the handshake runs on the same `hyper` HTTP/1.1 client over `BridgeStream` (with optional `tokio-rustls`), with the proxy's own request and `101` checks; the upgraded connection then takes the same `tokio-tungstenite` codec as a public tunnel, keeping frame relay, extension stripping, pings, and detect-and-cut unchanged (as built in layer 5, below).
   - **Postgres over bridge (`PgTransport::Bridge`):** `crates/klav-proxy/src/pg/upstream.rs` adds `Dialer::Bridge(BridgeHandle)`, returning `BridgeStream`. Postgres startup, TLS (`verify-full` / `pinned-spki` / `none` over the encrypted bridge tunnel), SCRAM-SHA-256, Layer A, Layer B SQL guard, and `0x29` HPKE write approvals run completely unchanged.

#### 2.5 Reconnection, failover, and `SERVES_PER_MINUTE` hygiene (audit A6, A15)
- **Backoff floor (fixes audit A15):** `klav-bridge` starts reconnect backoff at **`5 s`** (full-jitter `5 s → 10 s → 20 s → 60 s`), honors `Retry-After` headers, and **halts retries permanently** on `403 klav_bridge_revoked`. This prevents 4 bridges from burning the enclave's `SERVES_PER_MINUTE = 12` account start budget while an account is paused.
- **Zero-hang failover across AWS NLB (fixes audit A6):**
  1. `deploy/nitro/terraform/nlb.tf` sets **`connection_termination = true`** on `aws_lb_target_group.channel` (so deregistering zone A terminates lingering bridge flows after `deregistration_delay`, freeing zone A's account proxy/heartbeat per ADR 0051 §18).
  2. On graceful drain / `SIGTERM`, `klav-proxy enclave` stops opening streams on every connected bridge; `h2::client` sends the H2 `GOAWAY` once the connection's last stream ends (or the grace runs out), and the connection is closed after the grace (`shutdown_grace`). A bridge that reads the `GOAWAY` or the close dials again (step 3).
  3. **Periodic make-before-break probe:** every **10 minutes** (or after any `GOAWAY`), `klav-bridge` opens a quick probe TLS connection to `a<agent_id>.proxy.klav.dev:443` and sends **`GET /_klav/bridge/boot?channel=<channel_name>`** (`klav_proto::bridge::PATH_BOOT`). The proxy answers `200` with an empty body and `X-Klav-Enclave-Boot`, the same boot ID its `101`s carry, with the attach's checks before its body (no browser headers, `Host` and `channel` equal to the SNI, `X25519MLKEM768` or `426 klav_pq_required`, never a live sandbox's key: `403 klav_not_allowed`) and no side effect: no live bridge is superseded, and no server call, `bridge.connected` or nonce is spent. The boot ID is 16 random bytes drawn **per account's proxy state** when it starts, never shared by two accounts of an enclave (it links nothing across them), and it changes whenever the NLB moves the account to another enclave or the proxy restarts. If it differs from its current connection's boot ID (meaning NLB shifted to the other zone!), `klav-bridge` attaches on a new connection and drains the old one; if identical, it closes the probe.
  4. `deploy/nitro/runbook.md` §7 documents both the NLB setting and bridge drain step.
- **Offline fast-fail:** calls to a profile on an offline bridge fail immediately with `503 klav_bridge_offline`.

**As built in layer 5 (2026-12-08):**

- **Attach.** Refusals answer with the proxy's `Klav-Error` codes: `426 klav_pq_required` (classical key exchange), `403 klav_not_allowed` (a browser's headers, a `Host` or `channel` that is not the SNI, a key bound to a live sandbox or on record for one, a bridge the grant does not list or an attach that names no target it lists, an attach that is stale, replayed or signed for another channel, key, account or proxy), `429 klav_rate_limited` (Klav Cloud's fifth distinct bridge), `403 klav_bridge_revoked`, `423 klav_agents_paused` with `Retry-After: 30`, `503 klav_server_unreachable`, and `409 klav_bridge_conflict` (an older `conn_seq` of the same instance, or a clone; the clone's answer carries `Connection: close`). The proxy keeps its own single-use nonce cache (4,096 entries, kept past the ±5 min window) on top of the server's. The `101` carries `Connection: upgrade`, `Upgrade: klav-bridge/1` and `X-Klav-Enclave-Boot`, the same value `GET /_klav/bridge/boot` answers (§2.5 step 3). On a self-hosted proxy the channel name is the SNI the bridge dialed; on Klav Cloud it must also be the account's name. The enclave's own acceptor reads the SNI and the negotiated group, so the check is the same in both.
- **Key isolation.** A middleware on the channel's routes answers `403 klav_not_allowed` to a live bridge's key on every route but the attach (claim, status, view, release, secret requests, Postgres, any profile) and to a live sandbox's key on the attach; a bridge key's `CONNECT` is refused the same way.
- **The connection.** A bridge whose settings do not enable Extended CONNECT, or that allows no stream, is closed once its settings arrive; otherwise its `SETTINGS_MAX_CONCURRENT_STREAMS` lowers the proxy's semaphore before any stream opens. A supersede or a drain is graceful (no new stream, a `GOAWAY` once its streams end, closed after a 5 s grace); every other end (revoked, paused, removed from the grant, a clone, a missed ping) cuts every call through the bridge at once through `cuts.rs`, then closes the connection. A `BridgeStream` does not watch its bridge itself: what uses it is cut through `cuts.rs`, and the connection's end ends the stream. The Bridge Guard runs on every refresh and every 5 s on each bridge; a call's own `403 bridge_revoked` closes its bridge at once. The server's `403 agents_paused` on a bridge call does not say whose pause it is: the proxy refreshes at once (the grant's refusal says the proxy is paused, `paused_bridges` the bridge) and closes the bridge only then; otherwise the pause is the sandbox's issuer's, and only that issuer's sandboxes' calls are cut, as for a public profile, while the bridge keeps serving every other caller.
- **Attach races.** The account's bridge quota and the channel key are decided again under the attach lock, right before the bridge's entry is made: two attaches at once never both take the last place (one gets `429`), and an attach and a claim of the same key never both win (the key is decided under the sandbox store's lock, which a claim holds too; a live bridge's key claiming gets `403 klav_not_allowed`). An attach of the live instance with its `conn_seq` or an older one is refused (`409`) before the server is asked, so a stale retry logs no `bridge.connected`.
- **Streams.** The per-sandbox share (12) is per bridge. Klav Cloud counts every byte through a bridge's streams toward the account's egress, besides the call's own bytes, which the quota middleware counts as before (the bridge hop also crosses the parent). On `SIGTERM`, `klav-proxy enclave` drains every account's bridges before it stops; a self-hosted proxy's channel drains its bridges with its other connections.
- **WebSockets** through a bridge use the proxy's own HTTP/1.1 client (`hyper`) on the stream for the handshake, with the same request and the same checks of the `101` as a public tunnel host, then the same `tokio-tungstenite` codec; not `tokio_tungstenite::client_async`, whose handshake and refusal path differ from the proxy's.
- **Postgres** uses `Dialer::Bridge`: the session's connections (and cancels) open a `pg` stream; on Klav Cloud, an account that spent the day's egress opens no new session (`429 klav_rate_limited` on `/_klav/pg/<profile>`); `verify-full` checks the transport's `host` against the system's roots, `pinned-spki` the signed pin (the same verifier as HTTP's), and `none` puts the startup in the stream.
- **Clients.** Layer 7 wraps what layer 5's tests needed from `klav-client`: `ItemGrantRequest.bridges` (kept when the credentials change), `approve_bridge` (the bridge's keyless grant) and `turn_private_bridges_on`. `klav-sdk` gained the credential-less access (`proxy_access_bridge`) and keeps the `bridge_revoked` code of a `403`.

---

### 3. Double-barrier SSRF protection, credential isolation, and `auth_none` (Q4 (a), Q5 (a), audit A5, A7, B2)

#### 3.1 Strict TLS ownership and zero plaintext credentials on `klav-bridge` (fixes audit A5)
- **Single TLS owner:** **`klav-proxy` (inside the enclave) is the ONLY component that terminates TLS to the LAN target.** `klav-bridge` is strictly an L4 byte pipe and never terminates or re-encrypts TLS.
- **`BridgeTls` on `ProxyProfile.bridge` (signed in grant `v: 7`):**
  - `VerifyFull { sni: String }` — enclave runs TLS 1.3/1.2 over `BridgeStream` using system/webpki roots against `sni`.
  - `PinnedSpki { sni: String, spki_sha256: [u8; 32] }` — enclave runs TLS over `BridgeStream` verifying the LAN service's self-signed or private-CA leaf certificate against the account-signed SPKI SHA-256 pin (reusing `spki_matches_pin` in `klav-core`, zero new crypto!). This lets any LAN HTTPS service (e.g., Caddy local TLS, internal API) receive injected Klav vault secrets **end-to-end encrypted through the bridge**, so even a compromised `klav-bridge` host **never sees any vault credential in plaintext**.
  - `Off` — plaintext HTTP on the final LAN hop. **Permitted ONLY when `auth_none: true` (zero vault secret injected)!** Any grant combining `item_id: Some(...)` with `BridgeTls::Off` is **rejected at signing, server validation, and proxy runtime** (closing audit A5 completely: a compromised `klav-bridge` host can NEVER steal a Klav vault secret!).
  - *(For Postgres `PgTransport::Bridge`, `PgProfile.tls` is `PgTls::VerifyFull`, `PgTls::PinnedSpki { spki_sha256 }` (new in `v: 7`, only on the `bridge` transport, the same pin format as `BridgeTls::PinnedSpki` without `sni`: the name checked is the transport's `host`) or `PgTls::Off`, and `allow_cleartext_over_tls` is always refused. With `PgTls::Off`, SCRAM-SHA-256 still keeps the database password off the wire, but SQL queries and their results cross the bridge host in plaintext; `PgTls::PinnedSpki` or `VerifyFull` is recommended on any LAN Postgres that supports TLS, so the bridge host sees neither.)*

#### 3.2 Hardened local target allowlist (`targets.json`) and SSRF deny-list (audit A5, A17)
Stored at `/etc/klav-bridge/targets.json` (Linux) or `~/Library/Application Support/Klav/bridge/targets.json` (macOS):
```json
{
  "v": 1,
  "targets": [
    { "name": "cliproxy", "kind": "http", "addr": "192.168.1.248:8317", "enabled": true, "max_streams": 32 },
    { "name": "qwen4",    "kind": "http", "addr": "192.168.1.211:8012", "enabled": true, "max_streams": 16 },
    { "name": "pg-lan",   "kind": "pg",   "addr": "192.168.1.50:5432",  "enabled": true, "max_streams": 8 }
  ]
}
```
- **Read-only to `klav-bridge` (fixes audit A5):**
  - **Linux (`systemd`):** `targets.json` is owned by `root:klav-bridge` with mode **`0640`** (read-only to the `klav-bridge` service user). `klav-bridge` refuses symlinks, world-readable/writable files, or a file writable by its own UID (unless `--allow-user-config` is explicitly passed in local dev mode). Adding/editing targets requires `sudo klav-bridge expose …`.
  - **macOS (LaunchAgent), amended 2026-12-08 after hardware testing (approved by Omar):** `targets.json` is accompanied by an HMAC-SHA256 tag (`targets.json.mac`, spec §13.19) with a 32-byte key `klavd` keeps in the **login keychain**. The Developer ID app has no provisioning profile (`KlavMac.entitlements` is an empty `<dict/>`), so there is no Data Protection keychain and the item has no biometric ACL. `klavd` signs a file only after checking it as `klav-bridge` would (`TargetsFile::check`). Unless the new file strictly takes targets away from the verified file on disk, it also signs only after presence: Touch ID, or the master password on a Mac without it, whose sheet shows the same text. That prompt names, in full, every target the new file adds, moves, turns on, gives more streams, gives another kind or drops `require_tls` from; disabled targets are named too, as turned off (§5.1 as built). `klav-bridge` verifies the MAC before it parses a byte. **This is defense in depth against accidental and naive edits, and a prompt that shows the person every target they widen, not OS isolation from the person's own user.** Any program of the same UID can delete the keychain item and add another (`security delete-generic-password`, then `add-generic-password`). It can also put back an older `targets.json`/`targets.json.mac` pair the key signed, or read `bridge.key` (a `0600` file of that UID) directly: the same boundary as T120 and §6 of the threat model (residual risk 161). Full OS-level T351 isolation is the Linux `systemd` service's: a `targets.json` the bridge's user cannot change and no configuration it can replay, `root:klav-bridge` `0640`. Hardening a Mac bridge against its own user is left to a future ADR (the Data Protection keychain with a provisioning profile).
- **IP literals by default (closes LAN DNS spoofing, audit A5):** `addr` **must** be an IP literal (`IPv4:port` or `[IPv6]:port`). A hostname in `addr` (never one whose last label is a number, decimal, octal, or `0x` hex, which the system resolver reads as an IPv4 address: `2130706433` or `0x7f000001` is `127.0.0.1`) is rejected unless the target marks `"require_tls": true` (and the proxy's profile uses `VerifyFull` or `PinnedSpki`, so DNS spoofing fails TLS verification inside the enclave!).
- **Full unsafe-address deny-list (parity with `net.rs`, audit A17):** `klav-bridge` unwraps IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), and 6to4 (`2002::/16`) addresses and **unconditionally refuses**:
  - `0.0.0.0/8`, `169.254.0.0/16` (AWS/GCP/Azure link-local IMDS), `100.100.100.200/32` (Alibaba IMDS), `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved/broadcast),
  - `::/128`, `fe80::/10`, `ff00::/8` (IPv6 multicast), `fd00:ec2::254/128` (AWS IPv6 IMDS), `2001::/23` (IETF protocol assignments, Teredo included: its IPv4 is not unwrapped),
  - its own loopback/management sockets (no self-dial loop, no `klavd` Unix socket).
  Private RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), ULA (`fc00::/7` except `fd00:ec2::254`), loopback (`127.0.0.0/8`, `::1`), and CGNAT (`100.64/10` except `100.100.100.200`) are permitted **only** when explicitly listed in `targets.json`.

#### 3.3 Credential-less bridge profiles (`auth_none`) — strict bidirectional policy & wire touchpoints (audit A7, B2)
- **`ProxyProfile` (`v: 7`):** `item_id: Option<ItemId>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`). `item_id: None` is valid **only** when `bridge.is_some()`, `auth_none: true`, `header.is_empty()`, `prefix.is_empty()`, `pg.is_none()`, and (in `v: 8`) `oauth.is_none()`. All existing `v: 2..6` grants carry `item_id: Some(id)` and remain byte-identical.
- **Bidirectional `Scope.bridge_targets` isolation (fixes audit A7):**
  - `Scope` gains `bridge_targets: Vec<BridgeTargetRef>` (canonical `"<bridge_id_hex>/<target>"`, up to 16 entries).
  - **`Policy::check_proxy()` forbids mixing `items` and `bridge_targets` in the same rule.**
  - **`Scope::matches` is strict in BOTH directions:**
    - A rule with non-empty `bridge_targets` matches **ONLY** requests carrying a matching `request.bridge_target` (it **never** matches an item-bearing request, even if `rule.scope.items` is empty!).
    - A request with `item: None` and `bridge_target: Some(t)` matches **ONLY** rules with non-empty `bridge_targets` containing `t`, OR a `Deny` rule with both `items` and `bridge_targets` empty (strict deny-only isolation).
  - **Effects for `auth_none` rules:** only `allow` and `deny` are valid in v1 (`ask` is rejected by `Policy::check_proxy()` because `ApprovalRequest` requires `vault_id` and `project_id`; item-less approvals are left for a future ADR). `policy::evaluate` also fails closed on its own: a bridge call whose decision would be `ask` (an unchecked `ask` rule with `bridge_targets`, or an inherited rule tightening an `allow`) is denied.
  - **No MCP or tunnels on `auth_none` in v1:** a rule with `bridge_targets` never carries `mcp_tools` or `upgrades`, so no rule could ever let an MCP tool call or a WebSocket upgrade through a credential-less profile; an `auth_none` profile therefore never carries `mcp` or `tunnel`. Supporting them needs a later ADR.
  - **`upstream` stays a nominal URL:** an `auth_none` (or any bridge) profile keeps `ProxyProfile.upstream = "https://<host>[:port]"`. Its host is what the policy's `domains` match and the `Host` header the proxy writes; it is never resolved or dialed. `klav-bridge` routes the bytes to the local target named by `bridge.target`, whatever that host says.
- **All six `item_id: Option<ItemId>` wire touchpoints (fixes audit B2):**
  1. `klav-proto::agent::AccessRequest.item_id`: `Option<ItemId>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`, byte-identical for `Some`). Accepted by `klav-server` **only** when `private_bridges` is on, `permission == Permission::Proxy`, and `Claims.bridge_id`/`bridge_target` match an `auth_none` profile in `grant.bridges`.
  2. `klav-proto::agent::AccessGranted`: `item: Option<Item>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`); returns `item: None` (HTTP `200 { "decision": "allow", "access_id": "…" }`) for `auth_none` bridge calls.
  3. `crates/klav-server/src/routes/agent_access.rs`: adds an explicit `auth_none` branch before `granted_proxy_item` that verifies the bridge is in `grant.bridges`, active, and not paused, evaluates `Policy` with `item: None, bridge_target: Some(...)`, and logs `audit_events` with `item_id = NULL` (already nullable in SQLite and Postgres).
  4. `local_client_may_use` and `check_tunnel_target`: accept `Option<ItemId>` + `Option<&BridgeTargetRef>`, checking profile ownership for both item-backed and `auth_none` bridge profiles.
  5. `klav-proxy`'s `seen` / `profiles` maps: key by `ProfileResource::Item(ItemId) | ProfileResource::BridgeTarget(AgentId, String)`.
  6. `crates/klav-client/src/audit.rs` (`klav log verify`): accepts `req.item_id == None` **only** on `agent.access` when `Claims.bridge_id` and `Claims.bridge_target` are set, checking `e.item_id == req.item_id` (`None == None`).

---

### 4. Long-running LLM SSE streaming, timeouts, and quotas (Q6 (a), audit A3, A12, A16, A17, B8)

| Layer / Knob | Before (`c7646eb3`) | After (ADR 0058) | Why |
|---|---|---|---|
| `ProxyProfile.request_timeout_secs` (signed, optional) | Fixed `120s` (`proxy.rs:46`) | Default `120s` (REST); **`300s`** LLM/bridge presets; max signed **`600s`** (clamped to `200s` for legacy `klav-forward` without capability, audit A12) | Covers slow prefill / TTFT > 120 s on Claude Opus `xhigh` & Qwen4 without hanging REST calls or stranding old forwarders |
| `ProxyState` `STREAM_MAX` & `STREAM_IDLE` | `15m` / `120s` (`proxy.rs:50-53`), overriding enclave `sse_max = 60m` | **`60 min`** (`enclave/engine.rs` aligns `ProxyState` with `QuotaLimits.sse_max`) / **`300s`** (up to `600s` on streaming profiles). `mcp::PENDING_TTL` stays explicitly decoupled (`mcp/mod.rs:65`, audit A17) | Fixes real 15-min mismatch bug and survives silent thinking pauses |
| Event-boundary SSE keepalive (`klav-proxy`, fixes audit A3) | None | Dedicated **2-state SSE Event-Boundary Tracker** (`AtBoundary` vs `InEvent`) operating **after** `StreamRedactor` and **after** MCP `BodyTransform` on emitted bytes. Emits static `b": \n\n"` after **`30s`** in which the caller received no byte (the provider silent, or a line the redactor still holds) **ONLY when `state == AtBoundary`** (start of body or immediately after `\n\n` / `\r\n\r\n` / `\r\r`). **Never resets upstream `STREAM_IDLE` timer** | 100 % WHATWG SSE compliant; never splits `event:`/`data:` pairs, never corrupts `auth_none` mid-line chunks, never interferes with MCP JSON-RPC framing |
| `klav-forward` `RELAY_IDLE` + `SO_KEEPALIVE` + capability | `240s`, no keepalive | **`660s`** + `SO_KEEPALIVE` (`60s` idle, `15s` intvl via `socket2`) + advertises `relay_idle_secs: 660` in `POST /_klav/claim` | Protects pre-header TTFB up to 600 s; backwards-safe with old forwarders (clamped to 200 s) |
| AWS NLB channel listener (`deploy/nitro/terraform/nlb.tf`) | Default `350s` TCP idle, no `connection_termination` | **`tcp_idle_timeout_seconds = 660`**, **`connection_termination = true`** on `aws_lb_target_group.channel` | Protects pre-header TTFB up to 600 s without relying solely on keepalives, and fixes failover pinning (audit A6, A12) |
| `klav-nitro-parent` `RELAY_IDLE` (`parent.rs:55`) & `enclave/run.rs` `EGRESS_IDLE` | `300s`, no keepalive | **`660s`** (both); `SO_KEEPALIVE` (`60s` idle) on `klav-nitro-parent`'s **TCP** sockets only (never vsock, audit B8) | Matches NLB and `klav-forward` |
| Concurrency & self-hosted memory budget (audit A17) | `SANDBOX_IN_FLIGHT = 4`; self-hosted `MAX_IN_FLIGHT = 16`, `DEFAULT_MAX_BODY = 10 MiB` (no buffer budget); enclave `upstream_calls = 32`, `max_body = 32 MiB` | `SANDBOX_IN_FLIGHT = 12`; self-hosted `MAX_IN_FLIGHT = 32`, `DEFAULT_MAX_BODY = 32 MiB` **with a `128 MiB` total request-body buffer budget** (preventing `32 × 32 MiB = 1 GiB` RAM spike on small VPSs!); enclave `upstream_calls = 64` (keeps `max_body = 32 MiB`, `buffer_bytes = 64 MiB`) | Supports parallel subagents + large multimodal prompts without OOM |
| Enclave `sse_streams` admission (fixes audit A16) | `8` (checked *after* `next.run`, silently evicts oldest!) | **`24`** per account, **admitted BEFORE calling upstream** (reserving a slot whenever the request carries `Accept: text/event-stream` or targets a streaming/LLM profile, releasing immediately if the response is not `text/event-stream`), refusing excess with **`429 klav_rate_limited`** | Never wastes a billed upstream LLM call and never silently kills an active Claude Opus generation |
| Enclave beta quotas (`enclave/quota.rs`) | `egress_bytes_per_day = 2 GiB`; no bridge quota | **`10 GiB`/day** in invite-only beta; **`4` concurrent bridges** per account; bridge bytes count toward daily egress; aggregate per-account metrics (no content) calibrate future Sentinel pricing (Q12 (a)) | Sized for daily multi-sandbox LLM + LAN dogfooding |

**As built in layer 4 (review of 2026-12-08, Claude Fable 5.2 `high`):**

- **Keepalive.** It fires on silence toward the caller, not only on the provider's silence: a line the provider sends in pieces, which the redactor holds until it ends, still gets keepalives between events. Only the provider's bytes reset `STREAM_IDLE`. When a keepalive went out before the provider's first byte, the proxy drops one leading UTF-8 BOM from the stream (also split across chunks), which would otherwise land mid-stream and spoil the first field line.
- **Pre-upstream admission** happens when the call carries `Accept: text/event-stream` or goes to a profile signed to wait more than `120 s` (a model's), in mode (a) and mode (b) alike (mode (b) takes the profile its `CONNECT` chose). A stream nobody asked for, from a short REST profile, is only seen at its headers: over the cap it gets the same `429`, though its provider was called. No open stream is ever closed to make room.
- **Request-body budget.** A body holds its share of the budget (self-hosted `max(128 MiB, --max-body)`, so one `--max-body` body always fits an idle proxy; enclave `buffer_bytes`) only while it is in memory: from its first byte until it has been handed to the connection to the provider in full (hyper took its last piece) or the call ends, never for a stream's 60 minutes. A provider that answers before it reads the body keeps it counted (review of layer 4, N1).
- **`relay_idle_secs`** outside `60..=86 400` is refused with `400 klav_bad_request`. The proxy keeps it in its channels file, which a proxy from before this ADR does not read: rolling back means ending the sandboxes current forwarders claimed first.
- **Known limits.** A caller that goes away before the provider's headers holds its call (one of `SANDBOX_IN_FLIGHT`) until the provider answers or the call's timeout (at most `600 s`) passes. Through an MCP profile, a forwarded request still waits at most `15 min` for its response (`mcp::PENDING_TTL`) inside a stream that may stay open `60 min`; a later response is dropped.

---

### 5. Packaging, Mac app 1-click UX, and verified binary distribution (Q7 (a), Q11 (a))

#### 5.1 `klav-bridge` binary, Mac LaunchAgent, and Linux `systemd`
- **Standalone crate `crates/klav-bridge`** with zero vault/server/SDK/HTTP-client code (§2.1).
- **Commands:**
  - `klav-bridge init --name <name>` (generates `kag1_`, prints pairing descriptor + 6 words)
  - `sudo klav-bridge expose <name> <http|pg>://<ip:port>` (writes `0640` `root:klav-bridge` `targets.json` on Linux) / `unexpose` / `ls` / `status [--json]` / `serve`
  - `klav bridge setup|pair|expose|ls|revoke|reconnect` on the person's CLI.
- **Mac app 1-click UX (ADR 0055):** Sentinel › Setup gains a **Local services (Bridge)** card with a 1-click toggle **"Share local services with my sandboxes"** managing `dev.klav.bridge` LaunchAgent (bundled in `Klav.app/Contents/Helpers/`). Quick presets: **Ollama** (`127.0.0.1:11434`), **Local OpenAI/Anthropic-compatible LLM**, **Local Postgres** (`127.0.0.1:5432`), and **Custom** — Touch ID required to add or widen any target (`targets.json.mac` signed via Keychain). iPhone & Mac show live bridge status with instant **Pause** and **Revoke** (no biometrics to revoke).
- **Linux `systemd` unit (`deploy/bridge/klav-bridge.service`):** dedicated `klav-bridge` user, `root:klav-bridge` `0640` `targets.json`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, `ReadOnlyPaths=/etc/klav-bridge`.

**As built in layer 6 (2026-12-08):**

- **Dependencies.** Of Klav's crates, `klav-bridge` depends on `klav-core`, `klav-proto` and `klav-forward` only, and a unit test reading its `Cargo.toml` refuses `reqwest`, `klav-client`, `klav-sdk`, `klav-server`, `klav-daemon`, `klav-proxy`, `hyper` and `socket2` there. `SO_KEEPALIVE` is `klav_forward::keepalive` (`socket2` stays `klav-forward`'s). The HTTP/1.1 of the attach and the probe is written by hand over the TLS stream. `Cargo.lock` gains only the local package; no `unsafe`.
- **State.** `init` writes `bridge.key` (`kag1_`, `0600`) and `bridge.json` (agent ID, name, public identity) in a `0700` state directory, refusing a directory others may write into, a symlink, and an existing key without `--force`; `pair` keeps `descriptor` (`kbr1_`, `0600`) only when it names this bridge and the proxy by a **host name** (an IP literal sends no SNI, and the proxy attaches a bridge only on a named channel). `serve` writes `status.json` for `status`. Default paths: `/var/lib/klav-bridge` and `/etc/klav-bridge/targets.json` on Linux; `~/Library/Application Support/Klav/bridge/` on a Mac.
- **`targets.json`** is read with `O_NOFOLLOW`, refused when world-accessible or group-writable, and, on a non-root `serve`, when the bridge's own user owns it, unless `--allow-user-config` or a verified `targets.json.mac`. The MAC is `klav-core`'s (`sign_targets_mac`/`verify_targets_mac`: `0x01 ‖ HMAC-SHA256(key, tuple("klav/v1/bridge/targets-mac", targets_json))`, constant-time, spec §13.19, case `targets-mac` in `docs/vectores/bridge.json`); `--targets-mac-key` names a `0600` file with the 32-byte key in hex until layer 7 hands it from the Keychain. An edit without the key of a MAC'd file, and signing an edit of a file that has no MAC yet, are refused. A file may list 0–32 targets; `serve` needs one enabled. `serve` reads it once: restart it after an edit.
- **The hop.** Each connection has a fresh ephemeral channel key; the client offers only `X25519MLKEM768` (`klav_forward::channel::client_config_with_policy` with `RequireHybrid`, now public) and checks the negotiated group again before any HTTP byte, so a classical proxy fails the handshake and gets nothing. The bridge pings the proxy every 30 s (10 s timeout) to find a half-open connection.
- **Streams** also check `:scheme https` and `:authority bridge.klav.invalid`, and refuse a query in `:path` or a repeated `x-klav-stream-kind`. A refused stream is answered and left to the proxy to reset. A disabled target is `unknown_target`.
- **The loop.** Backoff is uniform between the floor and `floor × (1, 2, 4, 12)` capped at 60 s (`5 → 10 → 20 → 60 s`); `Retry-After` is kept within `5 s..5 min`. A connection that served at least a minute dials again at once when it ends (a drain or a move is not a fault). `403 klav_bridge_revoked` exits `5` and any `409` exits `3`, for good; missing or refused files exit `78`. The make-before-break probe keeps the live connection on the same boot ID, and on a new one attaches first and drains the old (`GOAWAY`, 10 s grace); a terminal refusal of that attach stops the bridge too. `SIGTERM` drains and exits `0`. Core dumps are off and the process is not dumpable (Linux) before the key is read.
- **The unit** adds `RestartPreventExitStatus=3 5 78`, `StateDirectory=klav-bridge` (`0700`), `RestrictAddressFamilies=AF_INET AF_INET6`, `LockPersonality=yes`, an empty capability set and the usual `Protect*` settings (`systemd-analyze security`: 3.0, OK).

**As built in layer 7 (2026-12-08):**

- **The person's side.** `klav-client`'s `bridges` module (the `private_bridges` switch, the list, pairing with the words checked against the bridge's key, the `kbr1_` descriptor, the proxy's grant changes and `auth_none` profiles, revoking), `klavd`'s requests, `klav bridge …` and `klav proxy grant --bridge …`, and `klav-ffi`'s records. Pairing, the switch, widening the proxy's grant and signing local targets ask for presence; pausing, narrowing and revoking never do.
- **What `klavd` signs for a Mac (amended 2026-12-08 after the layer-7 adversarial review).** `bridge_targets_mac` takes only `targets_json`. `klavd` reads the file it replaces itself, from the Mac bridge's folder (`targets.json` in `~/Library/Application Support/Klav/bridge` under `HOME`, or `KLAV_BRIDGE_TARGETS`, never through a symlink), with its `targets.json.mac`, and verifies the pair with its key: a caller can no longer name an older signed file to skip the prompt. Before any prompt it checks the new file with `TargetsFile::check`. That is the one owner of the format: the format, the address parser and the deny-list live in `klav_core::bridge::targets` (pure, no new dependency), which `klav-bridge` and `klavd` both call. `klavd` does not depend on `klav-bridge`, so the bridge stays out of `klav-sdk`, `klav-proxy` and the enclave. So `klavd` refuses what the bridge would never serve: `0.0.0.0`, the metadata addresses, a host name without `require_tls`, unknown fields, repeated names. It signs without presence only when the verified file parses and every target of the new file is in it with the same name, kind, address and TLS requirement, no more streams, and enabled there if it is enabled here. That allows disabling, removing and fewer streams, nothing else: adding a disabled target or moving one asks. Otherwise the prompt names every target added, moved, turned on, given more streams or another kind, or that lost `require_tls` (`name (address)`), uncut and never "and N more". With no verified file there, it names every target of the new file and says when the file on disk couldn't be verified; the answer's `unverified` carries that to the app. Disabled targets are always named, as turned off. `bridge_targets_check` gives the same answer (verified or not, whether it asks, every target it names and the prompt's text) without asking or signing. The Mac app shows that text on its password sheet where there is no Touch ID, and doesn't start a change from a file on disk it doesn't verify. It vouches for nothing a person did not sign already, and for no more than the login keychain allows (residual risk 161).
- **The Keychain key.** `klav-bridge serve --targets-mac-keychain` reads the key from the login keychain, where `klavd` keeps it (`dev.klav.bridge.targets-mac`, account `targets-mac-key`, names now in `klav_core::bridge`), into memory only, never a file; it conflicts with `--targets-mac-key`, and off a Mac it is a usage error (exit `2`). This amends §2.1: on macOS only, `klav-bridge` also depends on `klav-touchid` (a crate of this workspace with `zeroize` as its only dependency; its Swift shim holds the FFI's `unsafe`, as ADR 0013 allows). The dependency test admits exactly that one platform table with exactly that crate, and refuses every other way a manifest can name a dependency: another `target` table in any spelling, a dotted key at TOML's root, `[build-dependencies]`. Linux, the `systemd` unit and the enclave build none of it. `--if-configured` exits `0` while there is no identity, no descriptor, no enabled target or no key in the keychain. It also exits `0` when the bridge stops for good: revoked and a clone, which `status.json` already records, and missing or refused files (the MAC included), after writing why to `status.json` (state `refused`) and to standard error. So launchd's `KeepAlive { SuccessfulExit: false }` never relaunches it every 30 seconds; the app starts it again when the person changes something. Without `--if-configured` the codes stay `5`, `3` and `78`, which the Linux unit's `RestartPreventExitStatus=3 5 78` reads.
- **One helper.** `klav-bridge`'s command line moved to its library (`klav_bridge::cli::main`), and `klav` started as `klav-bridge` (`argv[0]`) runs it, as it runs `klav-proxy`: the Mac app ships no helper of its own for the bridge (§10). `dev.klav.bridge.plist` runs `Contents/Helpers/klav` as `klav-bridge serve --if-configured --targets-mac-keychain`, with the Mac defaults (`~/Library/Application Support/Klav/bridge`, from the `HOME` launchd sets). The app runs `init`, `pair` and `status` the same way, through `posix_spawn` (Foundation's `Process` always passes the path as `argv[0]`).
- **The Mac app** (Sentinel › Setup, step 3): «Share local services with my sandboxes» makes the bridge, pairs it with the account's proxy (Touch ID in `klavd`; the words are checked by the app when its helpers are Klav's, otherwise the person compares them), saves the descriptor (`0600`, by `klav-bridge pair`) and registers the LaunchAgent; turning it off unregisters it and revokes nothing. Presets: Ollama (`127.0.0.1:11434`) and a local OpenAI/Anthropic-compatible LLM get an `auth_none` profile (`GET`, `POST`, `/api` and `/v1` or `/v1`, `300 s`, nominal upstream `https://<name>.localhost`, which local servers such as Ollama accept as `Host`); Local Postgres and Custom with a credential are exposed for a credential shared afterwards (the app shows the `klav proxy grant` command). «Add» checks the proxy's grant first, while the sheet is open and again before anything is signed. For a service with a credential, `bridge_expose_check` says, as a state, whether the grant changes. If it already lists the target, or Sentinel holds no profile yet, only this Mac's file is signed, and the app shows the exact `klav proxy grant --bridge` command that shares its credential. If Sentinel itself has no grant yet (not approved), the sheet says so and nothing is signed. If the target already goes through the bridge without a credential, a service with a credential under that name is refused: a target is reached with a credential or without one. Otherwise, and for a profile without a credential, `bridge_change_preview` previews the change. Nothing is signed or written while Sentinel has no grant. When the change makes the grant one older apps can't read (the first service), the sheet asks for «Every device and proxy is updated» before «Add». Adding a service then asks twice: this Mac's file, naming the service and its address, then the proxy's grant. The files are written `0600` and the LaunchAgent is restarted to read them. A `targets.json` with no MAC, or one the app can't read, is never merged into the next file: it starts a new one, and the card says so. Custom switched to Postgres takes a credential. The address field refuses the bridge's deny-list and a host name `klav-bridge` wouldn't take before Touch ID. The card shows `status`'s `targets.error` and the `refused` state, never «Starting…». Revoking this Mac's bridge, or seeing it revoked or cloned since the app started it, takes its LaunchAgent off. Every bridge of the account shows with its state, proxy and targets, and «Pause», «Resume» (presence) and «Revoke…».
- **The iPhone** shows the account's bridges in Agents with «Pause» and «Revoke…», with no Face ID; «Resume» asks, as for any agent.
- **Not verified here** (Linux): the Swift is compiled and its tests run on a Mac, including the changes after the layer-7 review; the first time the LaunchAgent reads the key, macOS may ask whether `klav` may use the item `klavd` made (choose «Always Allow»).

#### 5.2 Verified binary distribution from `klav.dev` (Q11 (a), audit A17)
1. **`.github/workflows/release-linux.yml`:** builds `klav-forward` and `klav-bridge` for both `linux/amd64` (`x86_64`) and `linux/arm64` (`aarch64`) (glibc 2.36 floor, verified by `glibc.txt`), promoted to official GitHub Release assets (`klav-forward-linux-{x86_64,aarch64}.tar.gz`, `klav-bridge-linux-{x86_64,aarch64}.tar.gz`) included in `SHA256SUMS`.
2. **Offline Ed25519 signature (`SHA256SUMS.sig`):** signed on the release authority's device with Klav's pinned Ed25519 release-authority key (`RELEASE_AUTHORITY_KEYS`, ADR 0051 §14) over:
   ```text
   tuple("klav/v1/sig/release-checksums", release_tag, SHA-256(sha256sums_bytes))
   ```
3. **Rollback protection & verifying command (fixes audit A17):** `klav release verify-download --tag <tag> --min-version <semver> --file <tarball> --checksums SHA256SUMS --sig SHA256SUMS.sig` (and an equivalent standalone `scripts/release/verify-download.sh` using `openssl pkeyutl` + pinned public key for clean sandboxes without `klav`) verifies the Ed25519 signature, checks `release_tag >= min_version` (stopping downgrade attacks on `/latest` redirects), and checks the tarball's SHA-256.
4. **`apps/web/server.mjs`:** serves `/download/forward-linux-{amd64,arm64}`, `/download/bridge-linux-{amd64,arm64}`, `/download/checksums`, and `/download/checksums.sig`, gated by `KLAV_WEB_OPEN` (`linux`).

**As built in layer 8.** The four tarballs are cross-built in the same pinned Debian 12 Docker builder (the aarch64 binaries with `aarch64-linux-gnu-gcc`, no QEMU) and travel from the workflow's `klav-bridge-dist` artifact into `kit.mjs assemble --bridge-dist`. `kit.mjs seal` writes the final `SHA256SUMS` first, prints the offline `scripts/release/sign-checksums.sh` command, and prints no upload command until a rerun verifies the raw 64-byte `SHA256SUMS.sig` against a pinned release-authority key. `RELEASE_AUTHORITY_KEYS` lives unconditionally in `klav_core::crypto::release` (the Nitro manifest re-exports it), so the CLI verifier does not enable `nitro-attestation` or X.509, and `klav-wasm` is unchanged. `klav release verify-download` and `scripts/release/verify-download.sh` both enforce strict semver tags, `release_tag >= --min-version` with semver prerelease ordering, the exact signed checksum bytes, strict checksum-file format, exactly one matching basename and the tarball SHA-256. The verifier is local-only and needs no vault unlock, account, server or daemon. The release tests reproduce the `release-checksums` vector byte for byte and exercise positive, tampered-file, tampered-signature, wrong-tag and rollback cases.

---

### 6. Post-Quantum Cryptography scope (ADR 0057, audit A14)

Stated precisely, hop by hop:
- **`klav-bridge ↔ Sentinel` hop:** **mandatory `X25519MLKEM768`** hybrid TLS 1.3 from day 1 (fail-closed; no legacy bridges exist).
- **`klav-forward ↔ Sentinel` hop:** prefers `X25519MLKEM768` today (ADR 0057 Layer 01) and becomes mandatory in `pqc/02-channel-hybrid`. Until `pqc/02` lands, traffic over a bridge profile has mandatory PQ on the bridge hop and preferred PQ on the sandbox hop.
- **Bridge identity (`0x05`) and item grants (`0x23`):** `bridges[].public_identity` carries `0x05` v1 (66 bytes) today and upgrades to `0x05` v2 (1250 bytes) in `pqc/07-sharing-v2` alongside `0x23` X-Wing v2 re-grants.
- **Release checksums signature (`SHA256SUMS.sig`):** Ed25519 (online authentication, outside HNDL; upgrades uniformly with Phase 3 hybrid signatures in ADR 0057 §6).
- **Final LAN hop (`klav-bridge → LAN target`):** plaintext (`auth_none`) or LAN TLS — documented as residual risk 149 (analogous to Postgres TLS 1.2 in ADR 0057 §1 / risk 137).

---

### 7. Formats, account switch, audit backing, and version-skew compatibility (audit A12, B1–B3)

- **Grant `v: 7` (`GRANT_PAYLOAD_VERSION_BRIDGES = 7`):** linear superset of `v: 6`. Adds `GrantPayload.bridges`, `GrantPayload.bridge` (a bridge's own keyless grant, §2.1), `ProxyProfile.bridge`, `ProxyProfile.auth_none`, `ProxyProfile.request_timeout_secs`, `PgTransport::Bridge` (with `PgTls::PinnedSpki`, only on that transport), `Scope.bridge_targets`, and `ProxyProfile.item_id: Option<ItemId>`. Older proxies and servers reject `v: 7` (`deny_unknown_fields`) and fail closed.
- **Account switch `private_bridges`** (migration `0033_private_bridges.sql`, person-only, one-way, behind `--every-device-is-updated`):
  - Guards `v: 7` grants, `AccessRequest.item_id: None`, `Claims.bridge_id` / `Claims.bridge_target`, `POST /v1/agent/bridge/attached`, and the `bridge.connected` / `bridge.conflict` audit events.
  - While off, the server refuses all of these with `400 private_bridges_off` and every existing response stays byte-identical.
  - While on, `GET /v1/agent/me` adds `private_bridges: true` and, for a proxy whose grant has `bridges`, `gone_bridges` and `paused_bridges` when non-empty (§2.1).
- **Closed audit table (`crates/klav-client/src/audit.rs`, spec §13.7, audit B3):**
  - `bridge.connected`: `AgentRoute` backed by **both** the proxy's signed `POST /v1/agent/bridge/attached` request AND the embedded bridge-signed `klav/v1/sig/bridge-attach` payload (`klav log verify` verifies both signatures!).
  - `bridge.conflict`: `AgentRoute` backed by the proxy's signed conflict report carrying both `instance_id`s.
  - `agent.access` with `item_id: None` + `Claims.bridge_id`/`bridge_target`: verified only when `private_bridges` is enabled.
- **New cryptographic labels (spec §2.3):** `klav/v1/bridge/targets`, `klav/v1/sig/bridge-attach`, `klav/v1/sig/release-checksums`. Vectors in `docs/vectores/bridge.json`.

| Server | Proxy / Enclave | Forwarder | Devices | Result |
|---|---|---|---|---|
| Older | New | Any | Any | `private_bridges` off; bridge attach refused (`400`); existing profiles unchanged |
| New, switch off | New | Any | Any | Byte-identical to `c7646eb3` |
| New, switch on | Older | Any | New | Older proxy refuses `v: 7` grant (fails closed) |
| New, switch on | New | Older (no `relay_idle_secs` in claim) | New | Proxy clamps `request_timeout_secs` to `200 s` so old forwarder never cuts a running upstream call; bridge profiles work |
| New, switch on | New | New (`relay_idle_secs: 660`) | One older left | Older device fails `klav log verify` on first bridge event (warned by switch sheet) |
| New, switch on | New | New | All updated | Full `klav-bridge` + 600 s TTFT + 60 m SSE |

---

### 8. Dependencies and `AGENTS.md` approvals (audit B4)

Verified against `Cargo.lock` at `c7646eb3`: **0 new crates added to `Cargo.lock`**, **0 new cryptographic crates**, **0 `unsafe` blocks**. Because four already-locked crates enter new normal build graphs (including the enclave image), Layer 1 adds explicit approval entries to `AGENTS.md` (following the 2026-11-11 `hyper` precedent):

| Need | Crate / Feature | `Cargo.lock` delta | Approval note for `AGENTS.md` |
|---|---|---|---|
| Reversed H2 mux (`klav-proxy` client + `klav-bridge` server) | `h2 = "0.4.20"` | **0 new crates** | New direct dep of `klav-proxy` (enters enclave image) and `klav-bridge`; transport framing only, never `klav-core` or `klav-wasm` |
| HTTP/1.1 client over `BridgeStream` in `klav-proxy` | `hyper = { version = "1.12", features = ["server", "client", "http1"] }` + `http-body-util = "0.1"` | **0 new crates** | Extends approved `hyper` in `klav-proxy` with `client`, promotes `http-body-util` from dev-dep to normal dep |
| TCP `SO_KEEPALIVE` in `klav-forward`, `klav-bridge`, `klav-nitro-parent` | `socket2 = "0.6.5"` (default features: `with_time` + `with_interval`; `all` only if Layer 4 confirms probe-count is needed) | **0 new crates** | New direct non-crypto transport dep for `SO_KEEPALIVE` on TCP sockets |
| Mandatory PQ TLS 1.3 (`X25519MLKEM768`) | `rustls` workspace (`prefer-post-quantum`, `aws_lc_rs`) + `tokio-rustls` | **0 new crates** | Already approved (ADR 0011, ADR 0057) |

---

### 9. Threats and residual risks

Threat model §5.32, numbered from `T344` and risk `148` (aligned after current `main` numbered through `T343` and residual risk `147`):

| ID | Threat | Mitigation |
|---|---|---|
| T344 | Compromised enclave or malicious server attempts SSRF into the user's LAN (Proxmox `:8006`, router, SSH, cloud IMDS) through `klav-bridge` | Enclave sends only logical `:path = /<target_name>`; `klav-bridge` enforces read-only local `targets.json` and unconditionally blocks all unsafe/metadata ranges (§3.2) |
| T345 | DNS rebinding or LAN DNS spoofing redirects `klav-bridge` to a metadata IP or attacker server | IP literals required by default in `targets.json`; hostnames allowed only with enclave-verified TLS (`VerifyFull`/`PinnedSpki`), plus per-dial unsafe-range check on the resolved IP (§3.2) |
| T346 | Compromised `klav-bridge` host or stolen `kag1_` attempts to steal Klav vault secrets injected by Sentinel | `BridgeTls::Off` (`tls: none`) is **forbidden** on credentialed profiles; Sentinel terminates TLS (`VerifyFull`/`PinnedSpki`) or Postgres SCRAM inside the enclave over `BridgeStream`. Same-host clone triggers H2 `PING` conflict + `bridge.conflict` teardown + push alert; iPhone revocation cuts the tunnel in ≤ 35 s via `cuts.rs` (§2.3, §3.1) |
| T347 | Stolen `bridge-attach` signature replayed on another TLS connection or another account's channel | Signature binds `account_id`, `proxy_agent_id`, `bridge_agent_id`, live `channel_key_digest`, `channel_name`, `instance_id`, `conn_seq`, `at_ms` (±5 m), and single-use `nonce` (§2.3) |
| T348 | Downgrade of `klav-bridge ↔ Sentinel` tunnel to classical-only TLS 1.3 (HNDL on recorded WAN bridge traffic) | Both ends require `NamedGroup::X25519MLKEM768` and fail closed (`426 klav_pq_required`) on classical TLS 1.3 (§2.2, §6) |
| T349 | Flood of 32 unbound connections evicts a live `klav-bridge` tunnel (`max_unbound`), or reconnect loops exhaust `SERVES_PER_MINUTE` during pause | Authenticated attach calls `admission.bind_key(&peer.key)` + Bridge Guard; reconnect backoff starts at `5 s`, honors `Retry-After`, and halts permanently on `403 klav_bridge_revoked` (§2.3, §2.5) |
| T350 | Cross-protocol confusion: sandbox uses an HTTP bridge profile to smuggle raw Postgres bytes (or vice versa) | `x-klav-stream-kind` verified against target `kind` in `klav-bridge`; `klav-proxy` only opens `pg` streams from `PgTransport::Bridge` (§2.4) |
| T351 | Same-UID malware on bridge host edits `targets.json` to hijack a target | **Linux (`systemd`):** `targets.json` is `root:klav-bridge` `0640`, read-only to the bridge's UID: full OS-level isolation. **macOS (amended 2026-12-08):** `targets.json.mac` with a login-keychain key, and `klavd`'s presence prompt (Touch ID, or the same text on the password sheet) naming in full every target widened against the verified file it reads from disk. Defense in depth against accidental and naive edits, not against same-UID malware, which can replace the keychain item, put back an older signed pair or read `bridge.key` (residual risk 161). Symlinks and loose modes are refused everywhere (§3.2) |
| T352 | SSE keepalive (`: \n\n`) corrupts mid-event or mid-line SSE chunks (especially on `auth_none` profiles or MCP `BodyTransform`) | Dedicated 2-state event-boundary tracker placed *after* `StreamRedactor` and `BodyTransform`; injects `: \n\n` only when `state == AtBoundary`; never resets `STREAM_IDLE` (§4) |
| T353 | Slow sandbox readers stall the whole bridge via H2 connection-window exhaustion, or 25th stream aborts an active LLM turn | `initial_connection_window_size (8 MiB) >= max_concurrent_streams (64) × initial_window_size (128 KiB)`; proxy enforces semaphore cap + `SANDBOX_BRIDGE_STREAMS = 12`; enclave admits SSE slots *before* calling upstream and returns `429` without evicting oldest (§2.3, §4) |
| T354 | Supply-chain tampering or downgrade of downloaded `klav-forward` / `klav-bridge` binaries | Verified against `SHA256SUMS` + offline Ed25519 `SHA256SUMS.sig` signed by pinned release-authority key, with `release_tag >= min_version` rollback check (§5.2) |
| T355 | Credential-less `auth_none` bridge rule accidentally widens item-bearing profiles or lets sandboxes abuse local GPUs | `Scope.bridge_targets` is strictly bidirectional (forbids mixing with `items`; never matches item-bearing requests); enforces methods, paths, rates, per-call `POST /v1/agent/access` audit, and instant revocation (§3.3) |

**Residual risks (148–153, and 161 from the 2026-12-08 amendment; 154–160 are ADR 0059's):**
- **148. A compromised `klav-bridge` host sees traffic on plaintext LAN targets** (T346): no Klav vault secret travels on `BridgeTls::Off` profiles, but prompts/responses for `auth_none` local LLMs (`cliproxy`, `qwen4`) pass through the bridge host in clear. The same holds for Postgres over `PgTransport::Bridge` with `PgTls::Off`: the database password never crosses in clear (SCRAM-SHA-256), but SQL queries and their results do. Use `PinnedSpki`/`VerifyFull` (`BridgeTls` or `PgTls`) to hide payloads too.
- **149. Plaintext or classical TLS on the final LAN hop, and preferred (not yet mandatory) PQ on the sandbox hop until `pqc/02`** (T348, ADR 0057): stated honestly; running `klav-bridge` on loopback closes the LAN network hop.
- **150. AWS parent sees bridge timing, sizes, source IP, and account SNI** (ADR 0051 §1.1, risk 110): unchanged; never sees target names, headers, tokens, or bodies.
- **151. Enclave failover / rolling upgrade window and no cross-enclave conflict detection:** in-flight streams on a draining zone end after `shutdown_grace`; bridges migrate to the new active zone via NLB `connection_termination` + periodic probe; revocation latency is ≤ 35 s (`GRANT_REFRESH` + guard).
- **152. `bridge-attach` clock skew:** bridge hosts drifting > ±5 min from the enclave fail closed until NTP syncs.
- **153. Upstream ignoring `Accept-Encoding: identity`:** compressed LAN responses are refused (`Blocked::Encoded`) until compression is disabled on that service.
- **161. Same-UID malware on a Mac bridge host** (T351; amendment of 2026-12-08, approved by Omar after hardware testing): the Mac app's bridge runs as the person, and `bridge.key` is a `0600` file of that UID. The `targets.json.mac` key is a login-keychain item (Developer ID with no provisioning profile: no Data Protection keychain, no biometric ACL). A program of the same user can therefore delete that item and add another (`security delete-generic-password`, then `add-generic-password`), put back any `targets.json`/`targets.json.mac` pair the key signed before, or read `bridge.key` and act as the bridge: the same boundary as T120 and threat model §6. The MAC and `klavd`'s Touch ID prompt stop accidental and naive edits and show the person every target they widen. OS-level isolation needs the Linux `systemd` service (`root:klav-bridge` `0640`). Hardening a Mac bridge against its own user is left to a future ADR (the Data Protection keychain with a provisioning profile).

---

### 10. Not verified (checked at its layer; stop rules)

| Claim | Checked at | Stop rule if false |
|---|---|---|
| `hyper 1.12` HTTP/1.1 `POST` with JSON body + `Upgrade: klav-bridge/1` succeeds cleanly | Layer 5: **verified** (`bridge_e2e_tests`, self-hosted and through the enclave) | Move attach JSON to `X-Klav-Bridge-Attach` base64url header (≤ 4 KiB) on a body-less `POST` |
| `h2 0.4.20` RFC 8441 Extended CONNECT (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, `ext::Protocol`) interoperates cleanly between `h2::client` and `h2::server` with `128 KiB` / `8 MiB` windows | Layer 5: **verified** (8 stalled streams with full windows never block a ninth) | Fall back to standard `CONNECT` with synthetic `target.bridge.invalid:443` authority + strict target validation |
| `socket2 0.6.5` default features provide `TcpKeepalive::with_time` and `with_interval` on Linux and macOS without `features = ["all"]` | Layer 4 | Request explicit `socket2` `all` feature approval if probe count is required |
| `cliproxy` (`192.168.1.248:8317`) and `Splash/Qwen4` (`192.168.1.211:8012`) honor `Accept-Encoding: identity` and stream cleanly through `hyper` client + event-boundary `: \n\n` keepalive | Layer 9 (hand test) | Document required upstream flag or design bounded decompression in a separate ADR |
| `Klav.dmg` stays within the 26 MB cap (ADR 0051 §17) with `klav-bridge` bundled | Layer 7 (Mac app): bundled inside `klav` (`argv[0]`), no helper of its own; `klav` grows 515 KiB in release with `build-app.sh`'s settings (about 228 KiB with `gzip -9`, 148 KiB with `xz`) on Linux x86_64. `build-app.sh` checks the DMG on the Mac | Ask Omar to raise cap or invoke bridge entry point from `klav-proxy` on macOS only |

---

### 11. Rejected alternatives
- **Tailscale or Cloudflare Tunnel as the built-in connector:** third-party ACLs/OAuth/root daemon in sandboxes (ADR 0042) or edge TLS termination (ADR 0036 §6).
- **`klav-bridge` talking to `api.klav.dev` directly:** duplicates `klav-sdk` TOFU/grant-verification code or pulls `klav-client`/`klav-daemon` into a minimal binary (audit A13).
- **Allowing `BridgeTls::Off` on credentialed profiles:** lets a compromised bridge host or same-UID malware exfiltrate Klav vault secrets in plaintext (audit A5).
- **Sharing Grant `v: 7` with ADR 0059:** breaks older `v: 7` devices/verifiers with `deny_unknown_fields` tampering errors (audit B1).
- **Evicting oldest SSE stream on quota overflow or checking SSE quota after `next.run`:** kills active Claude Opus generations or wastes billed upstream LLM calls (audit A16).
- **`yamux` or per-request dial-back TLS connections:** unnecessary new crate or extra handshake latency / parent per-IP rate pressure.

---

### 12. Plan in layers (`gh stack`) and LXC `101` Phase 1 migration

| Layer | Branch | Scope | Verification |
|---|---|---|---|
| 1 | `bridge/01-docs` | ADRs 0058 & 0059 accepted, threat model §5.32–5.33, glossary (`private bridge`, `orchestrator caller`), roadmap, `AGENTS.md` approvals (§8) | Links, leak grep, `docs` CI task |
| 2 | `bridge/02-core-proto` | `klav-core`: `Scope.bridge_targets` (strict bidirectional matching, forbid mixing with `items`, `allow`/`deny` only), `Policy::check_proxy`, `BridgeTls::{VerifyFull, PinnedSpki, Off}`, labels + vectors (`docs/vectores/bridge.json`); `klav-proto`: `GrantPayload` `v: 7`, `bridges`, `ProxyProfile.{bridge, auth_none, request_timeout_secs}`, `item_id: Option<ItemId>`, `AccessRequest.item_id: Option<ItemId>`, `AccessGranted.item: Option<Item>`, `PgTransport::Bridge`, `Claims.bridge_*` | Unit + negative vectors (bidirectional isolation, credentialed+`Off` rejected); `v: 1..6` bytes unchanged |
| 3 | `bridge/03-server` | `klav-server`: migration `0033_private_bridges.sql`, `private_bridges` switch, `POST /v1/agent/bridge/attached`, `auth_none` access path (`item_id: NULL`), `bridge.connected` (dual-signature checked) & `bridge.conflict` in `AgentRoute` / `klav log verify` | "Safe with older clients" review; SQLite + `test (postgres)` |
| 4 | `bridge/04-streaming-limits` | `klav-proxy`, `klav-forward`, `klav-nitro-parent`, `deploy/nitro/terraform/nlb.tf`: per-profile `request_timeout_secs` (clamped to `200s` for legacy forwarders), align enclave `STREAM_MAX = 60m` / `STREAM_IDLE = 300s`, 2-state post-transform event-boundary SSE keepalive, `RELAY_IDLE = 660s` + `socket2` `SO_KEEPALIVE` on TCP sockets, `tcp_idle_timeout_seconds = 660` & `connection_termination = true` in `nlb.tf`, `SANDBOX_IN_FLIGHT = 12`, self-hosted `128 MiB` body budget, pre-upstream SSE admission (`24`, `429`), beta egress `10 GiB` | Streaming & SSE parser E2E tests (mid-event, `auth_none`, MCP `BodyTransform`, slow TTFT >150 s, legacy forwarder clamp, 25th stream rejected *before* upstream call) |
| 5 | `bridge/05-proxy-bridge` | `klav-proxy`: `POST /_klav/bridge/attach` (`Upgrade: klav-bridge/1`), mandatory `X25519MLKEM768`, `KeyState::LiveBridge` + `admission.bind_key` + Bridge Guard, conflict `PING` detection, `h2` client (`128 KiB` stream / `8 MiB` conn window, semaphore cap, RFC 8441 Extended CONNECT), `UpstreamResponse` adapter + `hyper` HTTP/1.1 client (+ `VerifyFull`/`PinnedSpki` TLS), WS & `PgTransport::Bridge`, `4` bridges/account quota, `GOAWAY` on drain | E2E tests through `klav-nitro-parent` tap (zero LAN targets/headers leaked to parent; 8 stalled streams do NOT block 9th; conflict kills both; revoke cuts active streams via `cuts.rs`) |
| 6 | `bridge/06-klav-bridge` | New crate `crates/klav-bridge`: `init`, `expose`, `unexpose`, `ls`, `status`, `serve`, `kbr1_` descriptor (zero `api.klav.dev` calls!), mandatory `X25519MLKEM768`, `h2` server (RFC 8441), `0640` root-owned / Keychain-MAC'd `targets.json`, full unsafe-address SSRF blocker, IP-literal default, `5 s..60 s` backoff + stop on `403`, make-before-break boot-ID failover probe, compile-time dependency boundary test, `deploy/bridge/klav-bridge.service` | SSRF negative suite (`169.254.169.254`, `100.100.100.200`, `ff00::/8`, `240/4`, 6to4, symlink/writable config, unknown target, protocol mismatch); full sandbox → enclave → bridge → HTTP/SSE/WS/PG E2E |
| 7 | `bridge/07-cli-mac-ios` | `klav-client`, `klavd`, `klav-cli` (`klav bridge setup/pair/expose/ls/revoke/reconnect`, `klav proxy grant --bridge ...`), `klav-ffi`, Mac app 1-click LaunchAgent toggle + quick presets + Touch ID MAC signing + iPhone/Mac instant revoke | Unit + FFI + Mac tests; DMG size check |
| 8 | `bridge/08-release-dist` | `.github/workflows/release-linux.yml` (`amd64` + `arm64` for `klav-forward` & `klav-bridge`), `SHA256SUMS.sig` offline signing + `klav release verify-download` / `verify-download.sh` with `--min-version`, `apps/web/server.mjs` `/download/*`, `apps/docs` & `setup.md` | Release kit + web server + rollback-rejection tests |
| 9 | `bridge/09-handtest-lxc101` | Rebuild Nitro EIF + publish manifest + apply `nlb.tf`; live hand test on `pve-home` LXC `101`: deploy `klav-bridge.service` exposing `cliproxy` (`192.168.1.248:8317`) and `Splash/Qwen4` (`192.168.1.211:8012`), run a real Boat sandbox streaming Claude Opus `xhigh` and `pi` on Qwen4 through Klav Cloud Sentinel with zero Cloudflare Tunnel / Tailscale, test failover cutover + instant iPhone revoke + `klav log verify` | Evidence recorded in PR; LXC `101` stays parallel with `standalone` until ADR 0059 completes `secretsMode: klav` cutover |

---

## Adversarial review resolutions (2026-12-07, Claude Fable 5.2 `high`)
All findings audited against `c7646eb3` were incorporated: **A3** (dedicated post-transform SSE event-boundary tracker; keepalive never resets `STREAM_IDLE`), **A4** (`128 KiB` stream × `64` = `8 MiB` conn window + per-sandbox bridge cap), **A5** (`BridgeTls::Off` restricted to `auth_none`; enclave-terminated `PinnedSpki`/`VerifyFull` for credentialed targets; root-owned `0640` / Keychain-MAC'd `targets.json`; IP literals by default), **A6** (`connection_termination = true` on NLB + `GOAWAY` drain + make-before-break boot-ID probe), **A7 & B2** (strict bidirectional `Scope.bridge_targets`, forbid mixing with `items`, `allow`/`deny` only, all 6 `item_id: Option<ItemId>` wire touchpoints specified), **A11** (proxy-side semaphore + 10 s open timeout), **A12** (corrected NLB TCP `tcp_idle_timeout_seconds = 660`, legacy forwarder capability & `200 s` clamp), **A13** (`klav-bridge` never calls `api.klav.dev`, uses `kbr1_` descriptor), **A14** (honest hop-by-hop PQ scope & v2 identity size budget), **A15** (`5 s` backoff floor + halt on `403`), **A16** (pre-upstream SSE admission), **A17** (`KeyState`, `128 MiB` self-hosted buffer budget, `mcp::PENDING_TTL` decoupled, full deny-list parity, release `--min-version` rollback check, ≤ 35 s revocation latency, `POST`+body+`Upgrade` stop rule), **B1** (split Grant `v: 7` vs `v: 8`), **B3** (dual-signed `bridge.connected` + `AgentRoute`), **B4** (explicit `AGENTS.md` approvals + `UpstreamResponse` adapter), **B8–B9** (RFC 8441 Extended CONNECT, citations & glossary terms).

## Layer 7 adversarial review (2026-12-08, Claude Fable 5.2)
`REQUEST CHANGES` on `bridge/07-cli-mac-ios`; every finding was fixed on that branch.

- **1.1, 1.2 and 1.6 (the Mac's targets):** `klavd` reads the file it replaces from disk instead of taking it from the caller. It checks the new file with `klav-bridge`'s own `TargetsFile::check` before any prompt, and names every widened target in full. Narrowing is strict (§5.1 as built).
- **1.3:** the honest macOS boundary of T351 (§3.2, §9, residual risk 161).
- **1.4:** the app checks the proxy's grant before signing anything, and asks for «Every device and proxy is updated» on the first service.
- **1.5:** `--if-configured` exits `0` on terminal outcomes, refusals go to `status.json` as `refused`, and the app takes the LaunchAgent off a revoked or cloned bridge and shows the failure.
- **1.7–1.10:**
  - Custom Postgres takes a credential.
  - `revoke_bridge` refuses an agent that is not a private bridge.
  - The app's `posix_spawn` runner drains both pipes at once, checks every call and has a timeout.
  - The docs say adding a service asks twice.
  - The layer stays unchecked in the roadmap until its hand test on a Mac.
- **Section 2:**
  - The dependency test refuses every other way to name a platform dependency.
  - The signing handler is tested with an injected key store, disk and prompt.
  - The FFI methods no app called are gone.

### Re-check (2026-12-08, Claude Fable 5.2)
A narrow `REQUEST CHANGES` on `198eb160`, fixed on the same branch:

- **1.1:** the Mac's «Add» for a service with a credential no longer stops when the grant needs no change (`bridge_expose_check`, structured states, §5.1).
- **1.2:** the password sheet shows `klavd`'s text from `bridge_targets_check`, the app doesn't start from a file `klavd` can't verify, and the notes no longer claim Touch ID.
- **1.3:** two stale "Touch ID" lines.
- **1.4:** the app reads a port and brackets as `klav-bridge` does.
- **2.1:** the format moved to `klav_core::bridge::targets`, and `klavd` no longer depends on `klav-bridge`.
- **2.2:** disabled targets are named in every case.
- **2.5:** §3.2's wording matches §5.1.
- **App budget:** the Mac app's budget went from 66 to 72 MB (67.6 MB measured on macOS arm64; the DMG, 29.9 MB, stays under 32 MB). After the move to `klav-core`: 67.8 MB and 30.0 MB.
- **Approval with minor fixes (D1, D2):** `bridge_expose_check` reports an unapproved Sentinel (`no_grant_yet`) and a target that already goes without a credential (`listed_without_credential`) as their own states, and the Mac refuses both.

## Omar's answers (2026-12-07)
Omar approved the recommended option `(a)` on all questions: **Q1 (a)** two coordinated ADRs (`0058` + `0059`), **Q2 (a)** PQ-native from day 1, **Q3 (a)** existing SNI `:443` + `Upgrade: klav-bridge/1` + reversed `h2` L4 mux, **Q4 (a)** lightweight bridge agent + double-barrier SSRF + instant iPhone revoke, **Q5 (a)** optional `auth_none` + LAN HTTP opt-in, **Q6 (a)** aligned streaming timeouts + SSE keepalive + expanded beta quotas, **Q7 (a)** standalone `klav-bridge` binary + Mac LaunchAgent + Linux systemd, **Q11 (a)** verified Release assets + `SHA256SUMS.sig` on `klav.dev`, **Q12 (a)** free in invite-only beta with aggregate metrics for future Sentinel pricing.
