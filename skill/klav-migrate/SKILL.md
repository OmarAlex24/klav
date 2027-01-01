---
name: klav-migrate
description: Move all of a repository's secrets into Klav, eliminate loose `.env` and key files, split credentials cleanly by environment (development, staging, production), wire `klav.toml` and `klav run`, and set up `klav-proxy` for anything that runs in a sandbox. Use whenever the person asks to migrate a project to Klav, move secrets into Klav, get rid of `.env` or loose key files, or organize a repo's credentials by environment.
metadata:
  klav-skill-version: "0.3.0"
---

# Migrate a project to Klav (no loose files, split by environment)

The person wants every secret for this repository to live in Klav — nothing left in loose `.env` files, key files, `/tmp` scripts or provider dotfiles — and organized cleanly by environment (`development`, `staging`, `production`).

## Non-negotiable rules

1. **Never read, print or ask for secret values.**
   - Do **not** `cat`, `head`, `tail`, `grep` or open `.env`, `.env.*`, `.pem`, `.p8`, `.key`, `.p12`, service-account JSONs or any file that holds real credentials.
   - To inspect a `.env` file, extract **variable names only** (never values), e.g.:
     ```sh
     awk -F= '/^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=/{gsub(/^[[:space:]]+/, "", $1); print $1}' .env
     ```
   - Never ask the person to paste a secret into the chat, and never put a secret in command arguments (`argv`).
2. **Only the person runs vault-writing and proxy commands** (`klav project create`, `klav env import`, `klav env set`, `klav item add`, `klav item attach`, `klav proxy grant`, `klav proxy issuer add`). You prepare the exact commands and let the person run them in their own terminal.
3. **Never delete a loose file until Klav is verified working** for that command/environment.

## Step 1 · Inventory the repository (names and paths only)

Scan the repo (without reading secret values) to find:

- **Env files:** `.env`, `.env.local`, `.env.development`, `.env.staging`, `.env.production`, `.env.*`, `.env.example`.
- **Key/cert/credential files:** `*.p8`, `*.pem`, `*.key`, `*.p12`, `*.jks`, service-account JSONs, `.npmrc` tokens, `~/.northflank` or similar CLI config files.
- **Secret consumers in code and scripts:** references to `process.env.*` / `std::env` / `os.environ`, scripts that read key files or write `/tmp/...` files, `klav agent inject` + `rm` workarounds, CI workflows, and sandbox setup scripts.
- **Git history exposure:** run `git ls-files` on any discovered secret file. If a real secret file is tracked by git, flag it immediately so the person knows to **rotate** those credentials, not just delete the file.

If you are already connected to Klav (`search_items`), search first so existing items are reused instead of duplicated.

Present a concise plan table to the person before making changes, classifying every variable/file into one of four buckets:

| Bucket | Examples | Where it goes |
|---|---|---|
| **Non-secret config** | `PORT`, `NODE_ENV`, public URLs, feature flags | Stays in `.env.example` / app config (not in Klav) |
| **Local / runtime secret** | `DATABASE_URL`, `JWT_SECRET`, API keys used locally | Klav environment (`klav env import`) → `klav run` / `klav agent run` |
| **Binary / key file** | APNs `.p8`, TLS `.pem`, signing keys | Klav attachment (`klav item attach`) → `klav.toml` `[files]` (auto-deleted when `klav run` exits) |
| **Sandbox / remote-agent API key** | Provider or AI gateway keys called from a sandbox | **Same Klav vault item**, granted to `klav-proxy` (`klav proxy grant`), never injected into the sandbox |

Confirm the vault name, project name and environment list (`development`, `staging`, `production`) with the person if anything is ambiguous.

## Step 2 · Split by environment

Organize credentials so environments never mix and agents never touch production:

- **One Klav project per repository** inside the person's chosen vault (for example `<Vault>/<app>`), and **one environment per set of values** in it: `development`, `staging`, `production`. An environment holds variables by name; each one has its own value or points to a field of another item.
  - `production` and `prod` are protected from the start: every use asks the person. Protect any other with `--protected`.
  - Agent access is set per environment, so an agent can have `development=allow`, `staging=ask` and `production=deny` in the same project.
  - If an API key is genuinely shared across environments, keep it in one item (or reuse the one `search_items` found) and point to it from each environment rather than duplicating it.
  - **A repository already split in one project per environment** keeps working. Don't move it unless the person asks.
- **One committed `klav.toml`** (references only, zero secrets):
  ```toml
  project     = "<Vault>/<app>"
  default_env = "development"

  [files]
  "secrets/AuthKey.p8" = "klav://<Vault>/<app>/APNs/key"
  ```
  The variables come from the environment, so they aren't listed here. Run another one by name:
  ```sh
  klav run --env production -- <command>
  ```

## Step 3 · Move secrets into Klav (person runs these in their terminal)

Give the person copy-pasteable commands tailored to the inventory from Step 1:

1. **Create the project** (skip it if it already exists):
   ```sh
   klav project create --vault "<Vault>" "<app>"
   ```
2. **Import each `.env` file into its environment.** `klav env import` reads the file itself and prints no value: it shows which names are new or change, offers to point a variable at an item that already holds the same value, asks before saving and offers to delete the file.
   ```sh
   klav env import .env.development --env development --project "<Vault>/<app>"
   klav env import .env.staging --env staging --project "<Vault>/<app>"
   klav env import .env.production --env production --project "<Vault>/<app>"
   ```
   - **The import is the person's.** With `KLAV_AGENT` set, Klav refuses it before opening the file (`klav_env_import_human_only`) and prints the command to hand over. You may add `--dry-run` to review the names. Never work around the refusal, and never read the file to build the import yourself.
   - Non-secret settings in the file come along. To keep them out, the person removes those lines first.
   - Tell the person to answer **no** when it offers to delete the file, until Step 5 has verified that environment.
   - From Infisical, use `klav env import - --from infisical` (see `klav env import --help`).
3. **Add a secret that is in no file:** send a native secret request card with `request_secret` (including `proxy_proposal` for sandbox keys), so the person types the value in a hidden field on their device, or give them the terminal command (interactive hidden prompt with `-s`, never in `argv`):
   ```sh
   klav env set development --project "<Vault>/<app>" -s API_KEY
   ```
4. **Upload key/certificate files as encrypted attachments:**
   ```sh
   klav item add note --vault "<Vault>" --project "<app>" --title "APNs"
   klav item attach "klav://<Vault>/<app>/APNs" key ./secrets/AuthKey.p8
   ```
5. **For credentials used from sandboxes** (granted to `klav-proxy` instead of injected into the sandbox). The proxy takes an item, not a variable of an environment, so give the key an item of its own and point the environment at it:
   ```sh
   klav item add api-key --vault "<Vault>" --project "<app>" --title "<Service>" -s api_key
   klav env set development --project "<Vault>/<app>" --ref "API_KEY=klav://<Vault>/<app>/<Service>/api_key"
   klav proxy grant "klav://<Vault>/<app>/<Service>" \
     --profile <profile> \
     --upstream https://<provider-host> \
     --header authorization --prefix "Bearer " \
     --method GET,POST --path-prefix /v1
   klav proxy issuer add <issuer> --profile <profile> --url tls://<proxy-host>:<port>
   ```
   *(If a preset exists, e.g. `--preset northflank` or `--preset github`, prefer it. With `github`, `gh` works in the sandbox with no login.)*

Wait for the person to confirm the items (and any proxy profiles) are saved before moving to verification.

## Step 4 · Wire the repository to Klav (zero loose files)

1. **Write `klav.toml`** as in Step 2, with exact `klav://…` references only. Verify that every `[files]` path is relative to the `klav.toml` directory and stays inside it.
2. **Keep `.env.example`** with variable names and placeholder comments only (never real values).
3. **Update scripts and code:**
   - Replace manual `.env` loading dependencies or `/tmp/...` key-file hacks with standard environment variables (delivered via `klav run` / `klav agent run`) or `[files]` in `klav.toml` (which Klav creates as `0600` before starting and deletes automatically when the command exits).
   - For tools that will run inside a **sandbox**, make the API base URL configurable (e.g. an env var like `*_BASE_URL`) so the tool points at `klav-forward` without ever needing the real API key inside the sandbox.
   - Update `package.json`, `Makefile` or docs commands to launch through `klav run -- …` (and `klav run --env <environment> -- …` for the others).
4. **Harden `.gitignore`:** ensure it ignores `.env`, `.env.*` (with `!.env.example`), any key/cert paths used by `[files]`, and `*.klav-tmp` (temporary files left only on a crash/`SIGKILL`).

## Step 5 · Verify, then remove loose files

1. Ask the person to verify each environment works through Klav:
   ```sh
   klav run -- <dev command>
   klav run --env staging -- <staging check>
   ```
   (Remember: the first time `klav run` sees a new or changed `klav.toml`, it shows the references and asks the person to confirm.)
2. Only **after** the person confirms it works, give them the exact `rm` commands to delete the old `.env*` and loose key files (plus any leftovers in `/tmp`), and remind them to rotate any credential that was ever committed to git.
3. **Final check on agent access:** remind the person to give local agents only what they need ("Change permissions" in the Mac app, or `klav agent approve` with `--env development=allow --env production=deny`, which replaces the agent's whole grant, so it must name every project the agent keeps), keep `reveal` denied, and let sandboxes talk only through `klav-proxy`.
