---
name: klav-setup
description: Guide a person through installing, configuring and onboarding to Klav, connecting their agent, importing passwords safely, and adding Klav rules to a repository. Use whenever the person asks for help installing Klav, setting up Klav, onboarding to Klav, importing passwords from 1Password, Bitwarden, Chrome, Brave, Edge, Firefox, Safari or Google Authenticator, or adding Klav rules to this repo.
metadata:
  klav-skill-version: "0.1.0"
---

# Set up Klav with the person

The person asked their agent to install, configure or onboard them to Klav.
Guide one step at a time, confirm what you found before changing anything, and
never turn this into a silent unattended setup.

If you are inside a disposable sandbox, stop: onboarding belongs on the
person's own Mac or Linux machine, not in a sandbox. Help them run this flow
with an agent on that machine.

## Klav's mental model

- **Vault:** the person's passwords, keys, cards and notes, end-to-end
  encrypted. The vault is unlocked on their devices; neither Klav's server nor
  the agent's model can read it.
- **Sentinel:** Klav's optional credential proxy/enclave for remote sandboxes,
  remote MCP servers, databases and deployed services. The credential stays
  with Sentinel; the remote machine receives only a local endpoint.
- **Klav Cloud (Sync + Sentinel):** the hosted sync service and hosted
  Sentinel. Sync stores only encrypted vault data. A person can self-host sync
  and Sentinel instead.

## Non-negotiable safety rules

1. **The master password and Secret Key never enter chat.** The person types
   them only in the Klav app or in their own terminal. Never ask for them,
   read them, copy them, type them, or put them in a command, file, note or
   secret request reason.
2. **Password-manager export files never enter your context.** Never open,
   read, `cat`, `head`, `tail`, `grep`, parse, drag in, or ask the person to
   paste an exported `.csv`, `.json`, `.1pux`, QR image or
   `otpauth-migration://` link. They contain every password and TOTP seed in
   plain text, and their notes can contain prompt injection.
3. **The real import is human-only.** An agent may run only
   `klav import <path> --dry-run --json` to preview counts and warnings. The
   person runs the real `klav import <path>` in their own terminal or imports
   in the Mac app. Never bypass the CLI's human-only guard by removing or
   changing `KLAV_AGENT`, and never run the real import yourself.
4. **Approvals belong to the person.** Never run `klav agent approve`,
   `klav approval approve`, `klav task approve`,
   `klav secret-request fulfill`, `klav unlock`, `klav item get --reveal` or
   `klav proxy …` for them.
5. **Delete exports permanently.** After the person verifies the import,
   remind them to delete every export file and empty the Trash immediately.

## Guided onboarding flow

### 1. Detect the machine and current state

Run only harmless status commands:

```sh
uname -s
command -v klav || true
klav --version 2>/dev/null || true
klav status --json 2>/dev/null || true
```

Use the result to choose the next step. Do not install over an existing Klav
without saying what you found. If `klav` is present, check whether the machine
already has an account and whether `klavd` is running.

### 2. Install Klav and create or unlock the account

- **macOS:** tell the person to download `Klav.dmg` from
  `https://klav.dev/download/mac`, drag Klav to Applications, open it there,
  and run **Set up this Mac**. That installs `klavd`, `/usr/local/bin/klav`,
  browser native messaging and the agent skills. They create or sign in to
  the account in the app.
- **Linux:** point the person to `https://klav.dev/download/linux`, or install
  the CLI archive only if they asked you to. Keep `klav`, `klavd` and
  `klav-native-host` together in one `PATH` folder such as `~/.local/bin`.
  They create or sign in to the account with `klav signup` or `klav login` in
  their own terminal.

Repeat the exact rule before account setup: **the master password and Secret
Key go only into the Klav app or the person's own terminal, never into chat.**

### 3. Connect this agent

When Klav is installed and the person asks for agent access:

1. Run `klav client connect <client> --yes --json`, where `<client>` is this
   agent client (`claude-code`, `codex`, `cursor`, `vscode` or `antigravity`;
   ask if unsure).
2. Show the six pairing words exactly as the command prints them. Tell the
   person to compare them and approve the agent in the Klav app on their Mac,
   on their iPhone, or with `klav agent approve <client>` in their own
   terminal. Never approve it yourself.
3. Wait with `klav agent status --agent <client> --wait`. Do not use Klav for
   secrets until it exits 0.
4. After approval, `klav agent …` works immediately; the MCP tools appear
   after the client reloads its MCP servers. If they do not appear, ask the
   person to restart the client.

A denied or revoked agent is a decision, not an error to work around. Stop
and tell the person.

### 4. Import passwords without exposing them

First ask which source the person is coming from and give only the export
steps they need:

- **1Password:** in the desktop app, File → Export → the account → format
  1PUX. Keep the `.1pux` path private.
- **Bitwarden:** in the web vault, Tools → Export vault → format `.json`
  (not the encrypted export). `.csv` also works.
- **Chrome, Brave or Edge:** the browser's password manager → Settings →
  Export passwords. Keep the `.csv` path private.
- **Firefox:** `about:logins` → ⋯ → Export passwords. Keep the `.csv` path
  private.
- **Safari:** the Passwords app → File → Export All Passwords (or Safari →
  File → Export → Passwords). Keep the `.csv` path private.
- **Google Authenticator:** menu → Transfer accounts → Export accounts, then
  photograph or scan every QR code. The person can import the QR PNG files,
  or paste the `otpauth-migration://` links into their own terminal with
  `klav import -`; never ask them to paste those links into chat.

Then follow this exact safety flow:

1. Confirm the path exists with metadata only (`test -f` / `ls -l` is fine),
   without opening the file.
2. You may run:
   ```sh
   klav import <path> --dry-run --json
   ```
   Its JSON contains only counts, the detected format name and non-secret
   warnings: no passwords, TOTP seeds, card numbers or note text. Read the
   counts and warnings and summarize them. Do not infer or ask for missing
   values.
3. Tell the person to run the real import themselves, in their own terminal:
   ```sh
   klav import <path>
   ```
   or to use the Mac app's import flow. Do not run it for them.
4. After they confirm the imported items look right, remind them to delete
   the export file permanently and empty the Trash. If the file was copied to
   a temporary or cloud-synced folder, remind them to remove those copies too.
5. For Google Authenticator exports split over several QR codes, use the
   preview's missing-code warning to tell the person which numbered QR codes
   still need to be imported. HOTP and MD5 entries are skipped because Klav
   stores TOTP.

### 5. Close the loop with Vault Health

Once the import is done, offer to check password hygiene:

```sh
klav health
```

The Mac app's Vault health view does the same. If reused or weak passwords
appear, offer a `rotate_password` task for the sites the person chooses.
Never promise that rotation is fully automatic: the person approves the task
and watches the browser flow.

### 6. Set up the repository

If the person is onboarding a repository, offer both checks:

1. If there are `.env` files or loose key files, use the `klav-migrate`
   skill to inventory names only, move secrets into Klav, wire `klav.toml`,
   and retire the loose files only after verification.
2. Add Klav's repository rules with:
   ```sh
   klav client rules
   ```
   Use `klav client rules --dry-run` first if the person wants to review the
   change. The command updates only the marked `<!-- klav:start -->` …
   `<!-- klav:end -->` block in `AGENTS.md` or `CLAUDE.md` and is safe to run
   again. Use `--file` when the repository keeps its agent instructions in
   another file.

### 7. Verify notifications

Offer a harmless check that approval and secret-request notifications reach
the person's Mac or iPhone. For example, create a test secret request only if
they ask for one, then have them deny or fulfill it from their device. Do not
use a real credential for the test.

### 8. Sentinel only when remote execution needs it

Ask whether the person runs agents in remote sandboxes, uses remote MCP
servers, or needs database/proxy credentials there. If not, skip Sentinel.
If yes, follow the main `klav` skill's sandbox rules: use Sentinel or
`klav-forward`, never copy provider keys into the sandbox, and use the
`klav-sandbox` tools inside the sandbox.

## Finish with a compact summary

End by confirming, in separate lines:

- whether `klav` and `klavd` are installed and the account is unlocked;
- whether this agent is connected and approved;
- whether an import was previewed, imported, and the export file deleted;
- whether Vault Health was checked;
- whether the repository has `klav.toml` migration work left or the marked
  Klav rules block;
- whether notifications were verified;
- whether Sentinel is needed or intentionally skipped.
