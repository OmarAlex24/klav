# 0068 · One click and an agent: simpler setup for the Mac, repositories and sandboxes

- Status: accepted (the owner answered the six questions below before it was written). Phase 1 ships with the pull request that adds it; each later phase has its own.
- Date: 2027-01-01
- Amended 2027-01-01: the owner often works away from the Mac, so running Sentinel from the iPhone and answering a request with something they already have come before the Mac's Phase 2 (§8, §9 and Phase 1b). Nothing decided above changes.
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
  so it ships behind the check of §6. §10 says in which order, and why it isn't
  part of Phase 1b.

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

### 8. Answering with what the person already has (Phase 1b)

A sandbox that needs GitHub usually needs a token the person saved long ago.
Until now the card asked them to paste it again, which on a phone means finding
it, copying it and leaving a second copy in the vault.

- **The agent asks for a service, not for a credential.** `request_proxy_access`
  (in `klav-forward mcp`, and in `klav mcp` for a local agent) takes a preset or
  a base URL, the methods and paths it needs, and a reason. It becomes an
  ordinary ADR 0046 request with a `proxy_proposal`: the same JSON, the same
  routes and the same limits, so nothing that is deployed has to change. An app
  that doesn't know this section shows the card it always showed.
- **The card offers two answers besides typing.** The person's device works
  them out from its own vault and from the proxy's grant, which it verifies:
  - **A profile the proxy already has** for that exact scheme, host and port.
    Approving gives it to the sandbox that asked, to its issuer's next
    sandboxes, or to both. For the sandbox alone, only the decision is signed.
    For the issuer, the proxy's grant is signed again with one more name in that
    issuer's list. The profile, its item and its rules stay as they are.
  - **An item of the vault.** The proxy gets it under the proposed profile. It
    isn't copied or changed. The card suggests the API keys and logins whose
    saved sites cover that host, and the person can pick any other.
- **A local agent's request reaches issuers, not a sandbox.** The person picks
  them from the proxy's own list, with the agent that asks first if it is one.
  The agent can't name an issuer: it can only say in its reason who needs it.
- **What the agent is told is the same as before**: pending, denied, or the name
  of the profile it may call. A decision names the field the agent asked for,
  not the one in the vault, unless the item is in the agent's own grant.

What is refused, always before presence and before anything is written:

| Case | Why |
|---|---|
| An item the proxy already holds | An item has one profile. Sharing it again would replace that profile for every sandbox that uses it (ADR 0053 Q7, T300). The card says which profile to answer with |
| A new profile under a name in use | The same |
| An item saved for another site, or a profile for another host than the one asked for | It could be a look-alike address. The person can accept it, as a separate answer |
| A card built on an older version of the proxy's grant | What it showed may no longer be true. The version is required, not optional |
| A typed value, a title or a place next to an existing item, or both sources at once | A toggle left on from another choice must never be obeyed, nor silently ignored |
| An MCP, Postgres or tunnel profile for the sandbox that is already running | It needs a new sandbox (ADR 0053 §5). Its issuer can get it |
| An `update` request | It asks for a new value of a credential it has. Another item in its place would re-point it |

### 9. Sentinel from the iPhone (Phase 1b)

`KlavCore`, the engine inside the iPhone app, gets what only the Mac could do
through `klavd`, with the same records and the same checks:

- what the proxy holds and its issuers (`credential_proxy`);
- sharing an item and taking it back (`proxy_grant_preview`, `proxy_grant`,
  `proxy_revoke`), which is also how a remote MCP server is added and removed
  (`mcp_servers`, `turn_mcp_gateway_on`);
- an issuer's profiles alone (`proxy_issuer_profiles_preview`,
  `set_proxy_issuer_profiles`), without typing its address and limits again;
- whether an issuer's sandboxes may ask (`set_proxy_issuer_secret_requests`),
  which only the terminal could turn on;
- adding and removing an issuer (`proxy_issuer_preview`, `proxy_issuer_add`,
  `proxy_issuer_remove`), with the six words while it is pending.

Seeing and stopping sandboxes was already there. Every method that signs says
that the app asks for Face ID first, as the rest of the engine does. A change is
built again when it is signed and refused if it isn't the one that was shown.
Those checks moved from `klavd` to `klav-client`, so both apps run the same ones.

### 10. What the enclave and the server need

- **For §8 and §9, nothing.** The server and the enclave of manifest 16 already
  take a signed decision that attaches any base-URL profile of the proxy's
  grant, whether or not it is new (ADR 0053 §5), and a grant whose issuers
  change. No new field crosses the channel or the API. This doesn't need a new
  manifest.
- **16 profiles per issuer do, so they get a pull request of their own.** The
  server checks the limit when it takes the grant, and the enclave and every
  device when they open it, and a grant over it is refused whole. If the server
  took a seventh profile while the enclave was still on manifest 16, Sentinel
  would stop serving every credential of the account. The list a sandbox is
  issued with has the same limit, on the server too. The order is the one that
  took live sandboxes from 50 to 100:
  1. raise the constant and keep the old one beside it
     (`OLDER_MAX_ISSUER_PROFILES`), with a gate like `live_limit_first` before
     the first grant that goes over;
  2. build that commit's enclave, publish its signed manifest (17), and deploy
     the server and the enclave;
  3. only then release apps, CLI and `klavd` that can sign more than 6.

  The person can't update Klav Cloud's enclave, so for it their word isn't
  enough: the gate has to read the sequence of the manifest the device
  verified.

## What this amends

| ADR | Before | Now |
|---|---|---|
| [0032](0032-entornos-por-repositorio.md) §6 | `klav env import` has no rule about who runs it; the Mac app doesn't import a `.env` | Only the person imports; an agent may `--dry-run` (§3). The Mac app will import a dropped file |
| [0033](0033-agentes-desde-la-app-de-mac.md) §3.1, E2.2 | One approval per client; the app compares the identity itself only for a registration it launched, with the words on the card (collapsed since 2026-11-24) | One approval for several clients it launched on that Mac, without the words (§2). Everything else keeps them |
| [0055](0055-vault-and-sentinel-architecture.md) §4, 2026-12-04 | Sharing a credential with Sentinel and letting an issuer use it are two steps; 6 profiles per issuer | One card may do both (§4). 16 profiles, in Phase 3 |
| [0067](0067-agent-permission-requests.md) §4 | A first grant starts from what the person picks | A first connection starts from search allowed, use asks, `reveal` denied, chosen projects only (§2). Requests for more access are decided as they were |
| [0053](0053-sandbox-mcp.md) §5 | A profile granted on the card reaches the asking sandbox only, and the next one needs `klav proxy issuer add` | The person may also add it to that sandbox's issuer on the same card (§4) |
| [0052](0052-websocket-tunnels-and-postgres-sql-guard.md) §1.1 | Shims by profile name; only `northflank` | Also by the host a profile opens; `gh` (§5) |
| [0046](0046-agent-secret-requests.md) §2, [0053](0053-sandbox-mcp.md) §3.3 | The person answers a request by typing a value | Or with an item or a proxy profile they have (§8) |
| [0053](0053-sandbox-mcp.md) Q7 | A taken profile name is refused, and the card offers `<name>-2` | Unchanged for a new profile. The person may also choose to give the existing one, as it is, to who asked (§8) |
| [0036](0036-sandboxes-de-agentes.md) §7 | The `railway` preset is mode (b) over its GraphQL API | No such preset; its remote MCP server (§7) |

## Phases

| Phase | What | Depends on |
|---|---|---|
| 1 | The `env import` guard, the updated skill and setup page, "Also for future sandboxes", `gh` in a sandbox, Railway's message | — |
| 1b | iPhone first. The engine: answering with an existing item or profile, `request_proxy_access`, Sentinel's operations in `KlavCore` (§8, §9). Then the screens: the card, and Sentinel on the iPhone; the same card on the Mac | Phase 1 |
| 2 | One Touch ID for several clients on this Mac with the default permissions, dropping a `.env` on the Mac app, the version check | This ADR |
| 3 | One card for a sandbox's first credential, 16 profiles per issuer | The version check |
| 4 | Railway through the MCP gateway | ADR 0059, layers 5 and 6, and its hand test |

## Threats

| ID | Threat | What stops it |
|---|---|---|
| T388 | A sandbox's request, written by a compromised agent, turns into lasting access for every later sandbox of its issuer | Off by default and under another toggle that is off too; the issuer comes from the verified log; the dialog names it; the profile keeps its hosts, methods and rate; it can be taken from the issuer at any time |
| T389 | An edited profile slips an issuer in without the dialog naming it | `grant_to_issuers` inside the edited profile is refused, before anything is saved. The issuers the person picks on a local agent's request (§8) travel apart, and the dialog names each one |
| T390 | An agent imports a `.env` and reads what it holds on the way | Refused with `KLAV_AGENT` set, before the file is opened; the review and every error name variables, never values. A process that unsets the variable still meets the person's session and presence |
| T391 | `gh`'s shim sends a token the sandbox already had to the proxy, or the real one reaches the sandbox | `GH_TOKEN` is always the placeholder; the proxy drops what the tool sends and redacts what comes back (ADR 0036) |
| T392 | The server reports an old device as updated (Phase 2) | Accepted: the device can't read something until it updates. The version decides nothing about access |
| T393 | Another program on the Mac gets its own registration into the single approval (Phase 2) | Only the agent IDs and public identities the app's own child processes returned; one mismatch approves none |

| T394 | An agent in a sandbox learns what the vault or the proxy holds, by asking for services and comparing the answers | It names a service and gets "pending" either way. Matches are worked out on the person's device and never sent. No answer, a denial and an expiry included, says whether there was a match. Once approved it learns one profile's name, and never an item, a vault or the vault's name for a field |
| T395 | A request borrows a trusted name (`github`) for another address, so that the card offers the real credential | Profiles match by exact scheme, host and port, and items by the sites the person saved, never by a name or a title. A site an agent added doesn't count. `preset` and `upstream` can't go together |
| T396 | The agent picks which field of the person's item is sent | The request's field is never used to read an item: it is the main secret or the one the person names. A one-time password seed is refused |
| T397 | A toggle left on from another choice, or an old card, shares more than what is on screen | One source per answer; anything with no meaning for it is refused; the grant's version is required; the preview is built from what will be signed |
| T398 | Answering re-points a profile that other sandboxes use | An item the proxy holds and a name in use are refused. An existing profile is only ever added to an issuer's list |
| T399 | An agent passes for a trusted issuer by taking its name | For a sandbox, the issuer is the one in the verified log. For a local agent, the person picks by ID from the proxy's signed grant; the apps show the start of the ID next to the name |
| T400 | An existing profile lets through more than what was asked | The card shows the profile's own rules, not the request's |

**Residual risk 170** (accepted): a person who turns on "Also for future
sandboxes" gives a profile to sandboxes that don't exist yet, whose work they
haven't seen. The profile's own rules are the limit, and `klav proxy status`
and Sentinel show which issuers have it.

**Residual risk 171** (accepted): a new profile whose name was taken is granted
as `<name>-2`, so a sandbox that is approved can guess that `<name>` exists. It
learns this once per approval, never by asking. With §8 the person will usually
answer with the existing profile instead.

**Residual risk 172** (accepted): most API keys have no site saved. Klav then
says that it can't tell whether the key belongs to that address, shows the whole
address, and lets the person decide.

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

**Amendment, 2027-01-01.** The owner asked for two things ahead of Phase 2:
everything Sentinel needs day to day must be doable from the iPhone with Face
ID, and an agent must be able to ask for access to a credential that exists,
approved in one tap, without a sandbox ever seeing or listing the vault.

## Alternatives

- **Let the sandbox list the proxy's profiles, or search by name, and ask for
  one of them.** It would be simpler to approve, and it would tell any
  compromised agent which services the person uses.
- **A new request mode, `proxy_access`.** The server and the proxy read `mode`
  strictly, so it would need a server, an enclave and every device updated
  before the first request. A request for a new API key already says all of it.
- **Tell the agent that a match exists, so it can word its message better.**
  The same leak, for a nicer sentence.
- **Suggest items by title.** A request for `github.attacker.example` would
  bring up the GitHub token.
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
