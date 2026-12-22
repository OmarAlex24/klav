# Klav

**Your agents use your keys. They never see them.**

Klav is an open-source, zero-knowledge vault and credential broker for AI agents. It works for agents on your machine and in cloud sandboxes, through **Klav Sentinel** in hardware-attested AWS Nitro Enclaves. It also includes a full password manager for Mac, iPhone and the browser.

Agents get **actions, not values**. Connect Claude Code, Claude Desktop, Codex, Cursor or VS Code, and your agents can sign in to websites, run commands with API keys, query a database and ask you for a missing key without ever seeing your secrets. Sensitive steps wait for Touch ID or Face ID, and every action lands in a verifiable audit log.

[Website (`klav.dev`)](https://klav.dev) · [Documentation (`docs.klav.dev`)](https://docs.klav.dev) · [What Klav does](docs/features.md) · [Security (`SECURITY.md`)](SECURITY.md) · [Contributing](CONTRIBUTING.md)

[![Klav in 34 seconds: a key in plain text under a lamp, with the words “Your agent can read this.” Click to play the film.](apps/web/public/film.png)](https://klav.dev/#film)

> **Before you rely on it:** Klav has not yet had an external security audit (planned before `1.0`). Use it with care while it matures, and report any security issue privately via [`SECURITY.md`](SECURITY.md).

---

## Why Klav?

Every coding agent you run usually gets a raw copy of your `.env` files, long-lived API keys or browser logins, and a key pasted into a chat stays in the model's context and its logs.

Klav treats each agent as its own cryptographic principal:

- **Zero-knowledge vault:** your master password and 128-bit Secret Key never leave your devices. The server stores only ciphertext.
- **Scoped agent identities:** pair an agent once by comparing 6 words, and approve it with Touch ID or Face ID. Grant per-project permissions (`allow`, `ask`, `deny`) for `list`, `fill`, `inject`, `totp`, `create`, `update`, `delete`, `passkey`, `rotate` and `reveal`. `reveal` is denied by default.
- **Actions instead of raw secrets:** Klav types the login into your browser, puts the key into the command's environment, or adds the token on the way out of a sandbox. The model gets field names, redacted output or a reference, never the value.
- **Human-in-the-loop approvals & tasks:** sensitive calls wait for you on your Mac (Touch ID) or iPhone (Face ID). Approve once, for a time window, or bundle a multi-site job into one revocable task.
- **Tamper-evident audit log & kill switch:** every agent action is signed and hash-chained. Pause every agent in one click, even while Klav is locked, or revoke one and get an exact report of what it used.

---

## What works today (`v0.17`)

### Agents on your machine

- **One-command client setup:** `klav client connect claude-code|claude-desktop|codex|cursor|vscode` adds Klav's MCP server with a backup of the client's settings, installs Klav's agent skills and registers the agent. `klav client rules` adds Klav's rules block to a repository's `AGENTS.md` or `CLAUDE.md`.
- **MCP server, CLI and SDKs:** `klav mcp`, `klav agent …`, `klav-sdk` (Rust) and `@klav/sdk` (Node).
- **Ask, don't paste (`request_secret`):** when a key or a database URL is missing, the agent asks you for it. You type the value into a hidden field on your Mac, iPhone, browser extension or terminal. Klav encrypts it into your vault, and the agent gets back only a reference.
- **No `.env` on disk:** `klav run -- <command>` resolves the `klav://` references in a committed `klav.toml` when the process starts. `klav inject` writes a `0600` file (or a `--fifo` that can be read once, with `--ttl`). For agents, `run_with_secrets` / `klav agent run` return the output with every value replaced by `[redacted by klav]`. That's a safety net for accidents, not a sealed channel.
- **Per-repository environments (preview):** `klav env import` brings in a `.env` (or an Infisical export) without printing a value. `klav run --env development` just runs, and `klav run --env production` asks for Touch ID or your master password. An agent needs your approval every time it uses `production`. The CLI, `klavd`, the agents' side and the environment pages in the apps are built. The approval cards' last details and two end-to-end checks are still in progress ([ADR 0032](docs/decisiones/0032-entornos-por-repositorio.md)).
- **Temporary credentials:** `klav item add … --expires 8h`, `klav env set … --ttl 1h`, or the Expiry picker in the Mac and iPhone apps. An expired item is refused everywhere, even offline, and its ciphertext is purged.
- **Sign in without the password:** `fill_login` and `fill_card` type into the page through the browser extension or Chrome DevTools. They check the page's origin first and return only field names. `passkey_sign_in` uses your passkey inside an approved task.
- **Assisted password rotation:** Vault Health finds reused, weak, old and (opt-in) breached passwords, and "Fix my reused passwords" hands the job to an approved agent. The agent changes them with `rotate_password` without seeing either password.
- **Pause, revoke, audit:** `klav agent pause|resume|revoke` (also in the Mac and iPhone apps), and `klav log`, `klav log verify` and `klav agent show` for the hash-chained audit log.

### Agents in sandboxes: Klav Sentinel (early preview)

Sentinel is the only part of Klav outside your devices that uses a credential for you, and only the ones you share with it. A disposable sandbox gets a one-time credential that dies with it, and Sentinel adds the real token on the way out, only for the hosts, paths and methods you allowed.

- **Two ways to run it:**
  - **Self-hosted:** `klav-proxy`, as a Docker image or systemd unit, or as a LaunchAgent on your Mac.
  - **Klav Cloud Sentinel** (invited beta): the same proxy inside an AWS Nitro Enclave behind `proxy.klav.dev`, so sandboxes keep working while your devices are off. Before your devices share anything, they verify a fresh hardware attestation and check `PCR0`–`PCR2` against a manifest signed by the release authority. The signed manifests are public in [`deploy/nitro/manifests/`](deploy/nitro/manifests/), and anyone can rebuild the image and compare with [`deploy/nitro/verify-release.sh`](deploy/nitro/verify-release.sh).
- **Pinned channel:** `klav-forward` in the sandbox claims its credential over a pinned TLS 1.3 channel that ends inside Sentinel. You can revoke a sandbox at once from the Mac app or with `klav proxy sandboxes revoke`. Presets cover Northflank, Maple, Anthropic, OpenAI and GitHub, and any other HTTPS API works as a custom profile.
- **Sandbox MCP:** `klav-forward mcp` gives the sandbox's agent `sandbox_info` (what this sandbox was given, nothing else of your vault) and `request_secret`. The value goes from your Mac or iPhone to Sentinel, never into the sandbox.
- **Postgres with SQL approval:** this is for sandboxes. `psql` connects to `127.0.0.1` with no password, and Sentinel logs in with the vault item. Reads run in read-only transactions (and with `--pg-write-item`, as a read-only role). A write, a schema change or anything it can't classify waits until you approve its exact SQL on your iPhone or Mac with Face ID or Touch ID. `--read-only` refuses writes outright instead. Tested with `psql` in CI and live; `node-postgres` and `psycopg` are untested.
- **WebSocket tunnels:** `northflank forward` and other tunnels through `HTTPS_PROXY`, with exact hosts you list (`klav proxy grant --tunnels --tunnel-host …`).
- **Private Bridge (`klav-bridge`):** a small outbound connector on your LAN, Mac or VPC. It lets approved sandboxes reach a local LLM, a private Postgres or an internal API without opening a port. On a Mac, Sentinel › Setup runs it for you. Pause or revoke any bridge from the Mac, the iPhone or `klav bridge`. Its first hand test on real hardware is still pending.

### The password manager built in

- **Mac app:** a menu bar app and window, unlocked with Touch ID through `klavd`, with the vault editor, Vault Health, Sentinel, agent approvals and activity, and automatic Sparkle updates (`Klav.dmg`, Apple silicon, macOS 15+).
- **iPhone app:** Face ID, AutoFill for passwords, one-time codes and passkeys, and agent approvals as push notifications ([App Store](https://apps.apple.com/app/id6830935135), iOS 18+; not in the EU yet).
- **Browser extension:** for Chromium (Chrome, Brave, Edge, Arc, Dia; [Chrome Web Store](https://chromewebstore.google.com/detail/klav/aoabckikmlcaffgipfcaoeccgclbpbph)) and Firefox (signed `.xpi`). Multi-step login autofill, one-time codes, passkeys, cards, addresses and the generator.
- **CLI (`klav`) + local daemon (`klavd`):** on macOS and Linux (`x86_64`, glibc 2.36+).
- **Importers:** Bitwarden JSON (including passkeys) & CSV, 1Password `.1pux` & CSV, Google Authenticator export QR codes, and Chrome/Edge/Brave/Firefox/Safari CSVs.

See [`docs/features.md`](docs/features.md) for the full feature-by-feature matrix across every surface.

---

## Quick start

### 1. Pick where your vault syncs

The encryption is the same either way. The only difference is who keeps the server running.

| | **Klav Cloud** | **Self-host** |
|---|---|---|
| Server | `api.klav.dev`, the default in every app | `klav-server` on your own machine |
| Cost | Free during the invite-only beta; then 20 USD a year, announced at least 60 days ahead | Free, for good |
| Get started | [Request a free beta invite](https://klav.dev/#beta); the code arrives by email | `docker compose up` (below) |
| Sentinel | Klav Cloud Sentinel, turned on per beta account (a higher tier after the beta, price not set yet) | Your own `klav-proxy` |

**Self-host** with the published image, SQLite and invite mode (no Rust build). Postgres, Railway and installing without Docker are in [`docs/self-hosting.md`](docs/self-hosting.md) and [docs.klav.dev/self-hosting](https://docs.klav.dev/self-hosting/):

```sh
mkdir klav && cd klav
curl -fsSLO https://raw.githubusercontent.com/OmarAlex24/klav/v0.17.0/docker-compose.yml
docker compose up -d
# Create the invite you sign up with; nobody registers without one
docker compose exec klav klav-server invite create --email you@example.com
```

Put TLS in front before connecting from other devices: `tailscale serve --bg 8080` (private, your tailnet only) or `caddy reverse-proxy --from klav.example.com --to 127.0.0.1:8080` (public).

### 2. Install Klav

- **macOS:** download `Klav.dmg` from [klav.dev/#download](https://klav.dev/#download) (or GitHub Releases, or `brew install --cask omaralex24/tap/klav`), drag Klav to Applications, and run **Set up this Mac**. It installs `klavd`, `/usr/local/bin/klav`, browser native messaging and the agent skills.
- **Linux:** download `klav-linux-x86_64.tar.gz` from [klav.dev/#download](https://klav.dev/#download) (it contains `klav`, `klavd` and `klav-native-host`), or `brew install omaralex24/tap/klav-cli`.
- **From source:** `cargo build --release -p klav-cli -p klav-daemon` (requires the Rust toolchain in `rust-toolchain.toml`).

### 3. Create your account

In the Mac app, **Set up this Mac** › **Create an account**, with your invite code. From the terminal:

```sh
klav signup --email you@example.com                                   # Klav Cloud; it asks for the invite code
klav signup --server https://klav.example.com --email you@example.com # your own server
```

Keep the emergency kit it shows you: it holds your Secret Key.

### 4. Connect an agent

```sh
klav client connect claude-code   # or codex, cursor, vscode, claude-desktop
```

Approve it on your Mac (Requests), your iPhone, or with `klav agent approve`, after checking that the six words match.

---

## Security & architecture

All cryptography lives in a single Rust crate ([`crates/klav-core`](crates/klav-core)) with versioned binary formats and test vectors in [`docs/vectores/`](docs/vectores/):

- **Key derivation:** Argon2id + 128-bit Secret Key → account KEK
- **Authentication:** OPAQUE (`opaque-ke`). The server never sees your master password.
- **Encryption:** XChaCha20-Poly1305 with bound AAD (`account‖vault‖project‖item‖version`), STREAM-chunked attachments, and HPKE (RFC 9180) for sharing project and item keys with agents and Sentinel, in hybrid X-Wing (ML-KEM-768 + X25519) for every agent that publishes an X-Wing identity
- **Signing & passkeys:** Ed25519 for signed agent requests, grants, revocations and the hash-chained audit log; ES256 (`p256`) for synced WebAuthn passkeys
- **Sentinel attestation:** ECDSA P-384 up to the pinned AWS Nitro Enclaves root, with `PCR0`–`PCR2` checked against a release-signed manifest before any key is shared
- **Transport:** TLS 1.3 preferring the hybrid post-quantum `X25519MLKEM768` group
- **Safety:** secrets wrapped in `secrecy::SecretBox` / `zeroize`; `unsafe` forbidden outside `klav-ffi` and the macOS Touch ID shim

Read the full architecture and security docs:
- [Public security overview](https://docs.klav.dev/security/) · [Klav Cloud Sentinel and its attestation](https://klav.dev/security)
- [Cryptography specification](docs/especificacion-cripto.md) · [Threat model](docs/modelo-de-amenazas.md) · [Design doc](docs/diseno.md)

---

## On the way

Accepted designs and planned work, without dates (see [docs.klav.dev/on-the-way](https://docs.klav.dev/on-the-way/) and [`docs/features.md`](docs/features.md#accepted-not-built)):

- **Remote MCP gateway:** your agents reach remote MCP servers (Maple, GitHub, Cloudflare…) through Sentinel with per-tool rules, without the provider's key in their config. It's built, but every server preset stays refused until it passes a hand test against the real server. Sealed tool arguments on the approval card come later ([ADR 0049](docs/decisiones/0049-mcp-gateway.md)).
- **OAuth2 profiles in Sentinel:** OAuth apps whose access tokens Sentinel refreshes on its own, with an interactive setup (`klav oauth connect`) and orchestrator callers ([ADR 0059](docs/decisiones/0059-oauth2-profiles-and-orchestrator-callers.md)).
- **More for sandboxes:** transparent `HTTPS_PROXY` interception for other tools, the iPhone's active-sandboxes panel, and egress pinning ([ADR 0036](docs/decisiones/0036-sandboxes-de-agentes.md)).
- **Klav Cloud Sentinel beyond the beta:** replication across both zones (failover is manual today), and a higher hosted tier ([ADR 0051](docs/decisiones/0051-hosted-nitro-enclave-proxy.md)).
- **Deployed services:** domain-challenged enrollment tokens, key ratcheting, clone detection and keyless workload federation, so a leaked PaaS environment leaves nothing long-lived to rotate ([ADR 0038](docs/decisiones/0038-deployed-services.md)).
- **Stores and open sign-up:** the Firefox add-on on Mozilla Add-ons, the iPhone app in the European Union's App Store, and `api.klav.dev` open to everyone (20 USD a year, announced to beta accounts at least 60 days ahead).
- **Android:** a planned phase of the roadmap, not designed yet.
- **An external security audit,** before `1.0`.

---

## Repository docs

User-facing documentation is in English at [`apps/docs`](apps/docs) ([docs.klav.dev](https://docs.klav.dev)) and [`docs/self-hosting.md`](docs/self-hosting.md). Several internal reference documents and older ADRs under [`docs/`](docs/) are still migrating from Spanish to English ([ADR 0031](docs/decisiones/0031-repositorio-en-ingles-y-open-source.md)).

## License

- [`crates/klav-server`](crates/klav-server): [`AGPL-3.0-only`](crates/klav-server/LICENSE)
- Everything else (core, CLI, daemon, proxy, forwarder, bridge, SDK, browser extension, macOS & iOS apps): [`Apache-2.0`](LICENSE-APACHE)

The film on klav.dev (`apps/web/public/film.mp4` and `film.png`), music included, isn't covered by these licenses.

See [ADR 0003](docs/decisiones/0003-licencias.md) for the licensing rationale.
