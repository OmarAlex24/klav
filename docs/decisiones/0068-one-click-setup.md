# 0068 · One click and an agent: simpler setup for the Mac, repositories and sandboxes

- Status: accepted (the owner answered the six questions below before it was written). Phase 1 ships with the pull request that adds it; each later phase has its own.
- Date: 2027-01-01
- Requested by the owner: setting Klav up, moving a repository's `.env` files in and giving a cloud sandbox a credential should take one click and an agent, without weakening what Klav promises.
- Amends: [ADR 0032](0032-entornos-por-repositorio.md) §6, [ADR 0033](0033-agentes-desde-la-app-de-mac.md) §3.1 and E2.2, [ADR 0055](0055-vault-and-sentinel-architecture.md) §4 and its amendment of 2026-12-04, and [ADR 0067](0067-agent-permission-requests.md) §4. It also extends [ADR 0053](0053-sandbox-mcp.md) §5, [ADR 0052](0052-websocket-tunnels-and-postgres-sql-guard.md) §1.1 and [ADR 0036](0036-sandboxes-de-agentes.md) §7. "What this amends" says what changes in each.

## Context

Klav does the hard parts, and asks the person to do the plumbing:

- **Connecting agents on a Mac** is one approval per client. Two clients are
  two dialogs, each with six words to compare, even when the Mac app itself
  launched both registrations a second earlier.
- **Moving a repository in** had two answers. `klav env import` (ADR 0032)
  brings a whole `.env` in without printing a value, but the `klav-migrate`
  skill still taught one project per environment and a shell loop that read
  each value with `awk`. And nothing stopped an agent from running the import.
- **Giving a sandbox a credential** takes a card on the phone and then, for the
  next sandbox, a command on the Mac: a profile approved on the card reaches
  only the sandbox that asked (ADR 0053 §5).
- **`gh` didn't work in a sandbox** that had a GitHub profile. It takes no base
  URL: it speaks only HTTPS, to any host, and makes no call without a token.
- **`--every-device-is-updated`** asks the person for something Klav could
  check, every time a feature needs a newer client.
- **Railway's preset** was refused for a reason that stopped being true when
  mode (b) shipped (ADR 0052).

## Decision

### 1. What doesn't change

Every phase keeps these. A simplification that needs one of them relaxed is
out of scope here and needs its own ADR.

- **The master password, the Secret Key, secret values and export files never
  enter an agent's context.** An agent gets names, references and the command
  to hand to the person.
- **Only the person widens access.** Each widening is signed with the account's
  key on one of their devices, after Touch ID, Face ID or the master password.
  A server, a proxy, an issuer or a sandbox can ask, never grant.
- **The person sees what they sign:** which agents or issuers, which projects,
  hosts, methods and for how long. One approval may cover several things only
  if the dialog names each one.
- **Broad options start off.** Anything that outlives what was asked, or
  reaches more than who asked, is a choice the person turns on.
- **No new cryptography and no new format** in Phase 1.

### 2. Connecting agents on this Mac (Phase 2)

- **One approval for several clients.** "Set up this Mac" registers the clients
  the person picks and asks for Touch ID once. The dialog names every client
  and the projects they get.
- **Without comparing six words, only when the Mac app started the
  registration on that same Mac.** The app launched the child process, so it
  holds each new agent's ID and public identity in memory and compares them
  itself with the server's request, under the four conditions ADR 0033 §3.1
  already sets for one client. If one of them doesn't match, nothing is
  approved. Every other way in keeps the six words, compared by the person:
  a registration the person or an agent started in a terminal, another machine,
  a proxy, an issuer, a bridge, and any approval from the iPhone.
- **Default permissions:** searching is allowed, using a secret asks, `reveal`
  is denied, and only in the projects the person chose. There is no "all
  projects" default, and the person can change any of it before approving.

### 3. Moving a repository's `.env` in

- **`klav env import` is the person's** (Phase 1). With `KLAV_AGENT` set it
  refuses before opening the file, as `klav import` does, and its answer gives
  the exact command for the person's terminal. `--dry-run` stays open to an
  agent: it prints variable names and what would change, never a value. This
  is a guard against mistakes, not a boundary: a process can unset a variable,
  and what protects the vault is still the person's session and presence.
- **The `klav-migrate` skill and `/setup.md` use environments** (Phase 1): one
  project per repository, one environment per `.env` file, and
  `klav env import` in place of the loop. An agent's access is set per
  environment (ADR 0032 §4), so `production` no longer needs a project of its
  own to be kept apart.
- **The Mac app imports a dropped `.env`** (Phase 2), with the same review
  without values and the same offer to delete the file. ADR 0032 §6 had left it
  to the CLI.

### 4. One card for a sandbox's credential

- **"Also for future sandboxes"** (Phase 1). A card from a sandbox that
  proposes a proxy profile already offers to attach it to that sandbox. Under
  that toggle there is now a third, **off by default**: let the sandboxes its
  issuer starts from now on use the profile too. It is on the iPhone with Face
  ID, on the Mac, and in the terminal as `--future-sandboxes`.
  - **How.** The profile joins that issuer's list in the same proxy grant that
    creates the profile (`grant_to_issuers`, ADR 0036 §4), built and signed on
    the person's device. The decision keeps its format. The server, the proxy
    and the issuer change nothing.
  - **Who.** The issuer is the one this device's verified log says started the
    sandbox, never one the request names. It has to be active, still in the
    proxy's signed grant and below its limit of profiles. All of that is
    checked before the item is saved.
  - **What the person confirms.** `klavd`'s dialog names the sandbox and the
    issuer. The iPhone's Face ID reason says it covers future sandboxes, in
    fixed words. An edited profile that names issuers on its own is refused,
    because no dialog would show them.
  - **What doesn't move:** the issuer's limits, its opt-ins and its other
    profiles. A profile approved for one sandbox stays with that sandbox.
- **Fewer trips for the first credential** (Phase 3). The card that grants a
  profile also covers what today is a separate step: making the issuer one and
  giving it the proxy's address. One card, one presence, every part named.
- **From 6 to 16 profiles per issuer** (Phase 3). `MAX_ISSUER_PROFILES` is 6 so
  that one dialog can name them all. Sixteen need a dialog that groups them,
  and devices and proxies that accept the longer list before anyone signs one,
  so it ships behind the check of §6.

### 5. `gh` in a sandbox (Phase 1)

- **A shim, like `northflank`'s** (ADR 0052 §1.1). When a profile opens
  `api.github.com`, `klav-forward up` writes `bin/gh`. It runs the real `gh`
  with mode (b)'s `HTTPS_PROXY` and the sandbox's CA, for that command only.
- **By host, not by name.** A profile called `github-2` gets it. An MCP profile
  called `github` doesn't, because mode (b) never opens an MCP profile's host.
- **The token is the placeholder.** The shim sets `GH_TOKEN=klav-placeholder`,
  because `gh` stops before calling without one. It wins over a token or a
  login the sandbox may already have, so none is sent to the proxy. The proxy
  drops it and adds the real one.
- **`git` too.** `gh` runs `git`, which inherits `HTTPS_PROXY` but on Debian
  and Ubuntu doesn't read `SSL_CERT_FILE`, so the shim sets `GIT_SSL_CAINFO`.
- **Its limits are the profile's.** With the `github` preset, a `DELETE` asks
  and a `PUT` is refused. Two profiles for `api.github.com` in one sandbox are
  ambiguous, and the proxy refuses the connection. A GitHub profile attached to
  a running sandbox works at its local URL, but `gh` needs a new sandbox: the
  CA that signs mode (b)'s hosts is already gone (ADR 0053 §5).

### 6. Asking about old devices only when there is one (Phase 2)

- **Klav reads the client version each device reports** to the server, and asks
  for `--every-device-is-updated` only when one is older than the feature needs
  or has never reported one.
- **The server could lie.** The version isn't signed by the device. A server
  that reports an old device as new makes the person skip the question, and
  that device then can't read something until it updates. It gains no secret, no
  permission and no downgrade: what is signed and how it is verified don't
  depend on the version. The owner accepted that risk to availability.
- **It is never used for more than that question.** Nothing that decides who
  can read or sign may look at it.

### 7. Railway, through its MCP server (after ADR 0059, layers 5 and 6)

- **No preset for its API.** Railway's public API is one endpoint,
  `POST /graphql/v2`. A profile's rules see the method and the path, so they
  can't tell a query from a mutation that deletes a service, or from a query
  that returns variables. Reading the GraphQL in the proxy would be a parser to
  keep in step with a schema Klav doesn't control.
- **Its remote MCP server has a tool per action,** which is what the MCP
  gateway's rules are for (ADR 0049). Reading and querying are allowed,
  deploying and every other change ask, and `list-variables` and
  `railway-agent` are denied. The first would put values in the agent's
  context. The second takes instructions in plain words, so a rule on its name
  says nothing about what it will do. A tool no rule names is refused and
  hidden, as always.
- **It waits for OAuth.** The server signs in with OAuth and refuses project
  tokens ([docs.railway.com/ai/mcp-server](https://docs.railway.com/ai/mcp-server),
  read on 2027-01-01), so it needs the OAuth profiles that ADR 0059's layers 5
  and 6 finish. That page doesn't list a `list-variables` tool today. The
  preset's hand test reads the real list, as ADR 0049 §2.3 asks of each one.
- **Meanwhile** (Phase 1), `--preset railway` says this instead of blaming a
  missing mode (b), and suggests sealing the variables that matter: a sealed
  value isn't given back by Railway's dashboard, API or CLI.

## What this amends

| ADR | Before | Now |
|---|---|---|
| [0032](0032-entornos-por-repositorio.md) §6 | `klav env import` has no rule about who runs it; the Mac app doesn't import a `.env` | Only the person imports; an agent may `--dry-run` (§3). The Mac app will import a dropped file |
| [0033](0033-agentes-desde-la-app-de-mac.md) §3.1, E2.2 | One approval per client; the app compares the identity itself only for a registration it launched, with the words on the card (collapsed since 2026-11-24) | One approval for several clients it launched on that Mac, without the words (§2). Everything else keeps them |
| [0055](0055-vault-and-sentinel-architecture.md) §4, 2026-12-04 | Sharing a credential with Sentinel and letting an issuer use it are two steps; 6 profiles per issuer | One card may do both (§4). 16 profiles, in Phase 3 |
| [0067](0067-agent-permission-requests.md) §4 | A first grant starts from what the person picks | A first connection starts from search allowed, use asks, `reveal` denied, chosen projects only (§2). Requests for more access are decided as they were |
| [0053](0053-sandbox-mcp.md) §5 | A profile granted on the card reaches the asking sandbox only, and the next one needs `klav proxy issuer add` | The person may also add it to that sandbox's issuer on the same card (§4) |
| [0052](0052-websocket-tunnels-and-postgres-sql-guard.md) §1.1 | Shims by profile name; only `northflank` | Also by the host a profile opens; `gh` (§5) |
| [0036](0036-sandboxes-de-agentes.md) §7 | The `railway` preset is mode (b) over its GraphQL API | No such preset; its remote MCP server (§7) |

## Phases

| Phase | What | Depends on |
|---|---|---|
| 1 | The `env import` guard, the updated skill and setup page, "Also for future sandboxes", `gh` in a sandbox, Railway's message | — |
| 2 | One Touch ID for several clients on this Mac with the default permissions, dropping a `.env` on the Mac app, the version check | This ADR |
| 3 | One card for a sandbox's first credential, 16 profiles per issuer | The version check |
| 4 | Railway through the MCP gateway | ADR 0059, layers 5 and 6, and its hand test |

## Threats

| ID | Threat | What stops it |
|---|---|---|
| T388 | A sandbox's request, written by a compromised agent, turns into lasting access for every later sandbox of its issuer | Off by default and under another toggle that is off too; the issuer comes from the verified log; the dialog names it; the profile keeps its hosts, methods and rate; it can be taken from the issuer at any time |
| T389 | An edited profile slips an issuer in without the dialog naming it | `grant_to_issuers` inside a fulfillment is refused, before anything is saved |
| T390 | An agent imports a `.env` and reads what it holds on the way | Refused with `KLAV_AGENT` set, before the file is opened; the review and every error name variables, never values. A process that unsets the variable still meets the person's session and presence |
| T391 | `gh`'s shim sends a token the sandbox already had to the proxy, or the real one reaches the sandbox | `GH_TOKEN` is always the placeholder; the proxy drops what the tool sends and redacts what comes back (ADR 0036) |
| T392 | The server reports an old device as updated (Phase 2) | Accepted: the device can't read something until it updates. The version decides nothing about access |
| T393 | Another program on the Mac gets its own registration into the single approval (Phase 2) | Only the agent IDs and public identities the app's own child processes returned; one mismatch approves none |

**Residual risk 170** (accepted): a person who turns on "Also for future
sandboxes" gives a profile to sandboxes that don't exist yet, whose work they
haven't seen. The profile's own rules are the limit, and `klav proxy status`
and Sentinel show which issuers have it.

## The owner's decisions (2027-01-01)

1. **Roadmap.** Ship Phase 1 now and write this ADR, amending 0032, 0033, 0055
   and 0067, before Phase 2.
2. **Several agents on the Mac with one tap.** One Touch ID for several agents
   without comparing six words, only when the Mac app itself starts the
   registration on that Mac. Every other flow keeps the six words.
3. **Default permissions when connecting.** Search allowed, using a secret asks
   the person, `reveal` denied, only in the chosen projects.
4. **Future sandboxes from the iPhone.** "Also for future sandboxes" can be
   approved on the iPhone with Face ID, and that toggle starts off.
5. **Version check.** Trust the client version the server reports, so
   `--every-device-is-updated` is asked only when an old or unknown device
   exists. A forged version can only affect availability, and that is accepted.
6. **Railway.** Through its remote MCP server behind Klav's MCP gateway: reads
   and queries allowed, deploys and changes ask, `list-variables` and
   `railway-agent` denied. Once ADR 0059's layers 5 and 6 are complete.

## Alternatives

- **Let the agent run the import, since no value is printed.** The review needs
  a person to say that those names belong in that environment, and the command
  offers to delete the file.
- **A new field in the signed decision for future sandboxes.** An older device
  would read the log as tampered with, so it would need a switch and every
  device updated. The proxy grant already says which issuer gets which profile,
  and every device reads it.
- **Point `gh` at the local URL with `GH_HOST`.** `gh` calls
  `https://HOST/api/v3`, and the local port speaks HTTP. It would also need a
  certificate for a loopback name, and would take its remotes for another
  server's.
- **Put a fake login in `gh`'s config file.** It would outlive the sandbox's
  forwarder, and could overwrite the person's.
- **Parse Railway's GraphQL in the proxy.** See §7.
