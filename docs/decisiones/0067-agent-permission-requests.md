# 0067 · Agent permission requests: an agent asks for what its grant doesn't give it, and the person decides on their phone

- Status: proposed (2026-12-30). Merging the pull request that adds it accepts it.
- Date: 2026-12-30
- Amended by [ADR 0068](0068-one-click-setup.md) §2: the permissions an agent's first connection starts from
- Requested by Omar on 2026-12-30: an agent should be able to ask for any permission the app shows, as the other requests do, saying which agent asks, for what and why, so that deciding never needs a laptop.
- Builds on: [ADR 0046](0046-agent-secret-requests.md) (sealed requests and signed decisions), [ADR 0033](0033-agentes-desde-la-app-de-mac.md) (changing a grant, and the sheet of differences) and [ADR 0006](0006-semantica-de-politicas.md) (what a policy means).

## Context

An agent told Omar that Klav answered «project not found» for a project called
Atlas and that it couldn't ask for access to it. It suggested a command
instead: `klav agent approve claude-code --project Personal/Atlas …`. That
command replaces the whole grant, so running it would have taken away the two
projects the agent did have.

Three things were missing:

- **The agent couldn't ask.** `request_access` asks for one item it can already
  see. `request_task` covers items for a while. Nothing asked for a project or
  for a permission the policy denies.
- **The person couldn't decide away from the Mac.** Only the Mac app and the
  terminal change an agent's grant. The iPhone shows agents but can't.
- **The error guessed.** An agent can't tell a project that isn't shared with
  it from one that doesn't exist, and the message said only "not found". There
  was no project called Atlas: its keys were in a project the agent had.

## Decision

### 1. One request for everything «Change permissions» shows

An agent asks with `request_permissions` (MCP) or `klav agent
permission-request create`. One request can carry:

| What | Limits |
|---|---|
| Projects to share, by the name the agent knows | 10 |
| Permissions, each as `ask` or `allow`: `list`, `fill`, `inject`, `totp`, `reveal`, `create`, `update`, `delete` | each once |
| Sites to fill, when the grant limits them | 20 |
| Working at any hour, when the grant has a schedule | |
| More days, when the grant ends | 365 |

and a reason of 1 to 500 characters. What the agent has already is left out,
and if nothing is left the person isn't asked.

Not in it: `passkey` and `rotate` (only inside a task, ADR 0021 §5), `proxy`,
the profiles of Klav Cloud Sentinel and the agents that may start sandboxes
(ADR 0036: each has its own command and its own warnings), and rules by
environment. Those stay where they are today.

### 2. It travels as a secret request, so nothing on the server changes

The sealed JSON of a secret request (kind `0x25`, spec §13.14) gets a second
shape, with `"mode": "permissions"`. The envelope, routes, limits (5 pending
per agent, 1 hour), push notification, signed decision and log events are the
ones of ADR 0046. The server sees a request to create something, and its
reason. It never sees projects, permissions or sites.

Why not a new route and new events: a device that doesn't know a log action
reads it as tampering, so a new one needs a switch and every device updated
first (as in ADR 0053 §9). With this shape there is nothing to switch on. A
device that hasn't been updated can't read the proposal, says so, and can only
deny it.

The decision says that the person answered, with `field: "permissions"` and no
project or item. It doesn't say what they gave.

### 3. The card is the person's, not the agent's

The person's device opens the proposal and compares it with the grant in force,
which it verifies again, and with its own vault:

- **Who and why.** The agent's name, the start of its ID, and its reason marked
  as the agent's words.
- **Projects.** One the person has, with its real name. One the agent has
  already. Or one the person doesn't have: they choose another of theirs,
  create it from the card (empty, in the vault the agent named or their default
  one), or leave it out. The agent learns none of this unless it is approved.
- **Permissions.** What the agent wants and what it has today. They are the
  agent's, not one project's, so the card lists every project they count in,
  with the ones checked on it. The person can give `ask` where it asked for
  `allow`.
- **What starts unchecked:** `reveal`, `delete`, and `inject` without asking
  for an agent that starts sandboxes (T171). Checked on the card, `reveal` and
  `delete` are given as `ask` until the person says otherwise.
- **What stays:** the projects the agent has now, listed on the card.

### 4. Approving only adds, and always asks for presence

The approval names the proposal's digest, the version of the grant the card was
built from, and projects by ID. The device refuses if any changed, and refuses
anything looser than what was asked. The new grant is the one in force plus
what the person left checked, so nothing the agent had is lost. Rules that a
protected environment adds (ADR 0032) stay.

Every approval widens, so every one asks for Face ID, Touch ID or the master
password. On the Mac the dialog says what the agent gets, built by `klavd`.

The grant is signed first and the decision second. If the connection drops in
between, or the person gives the same from Agents meanwhile, the card says the
agent has it all already, and answering only signs the decision.

A grant with rules written by hand takes projects from a card, never
permissions. The credential proxy's grant takes nothing (ADR 0036 §2).

### 5. The agent reads its grant, never the decision

After a decision, the agent reads its signed grant again and gets `access`: the
projects and permissions it has now. The person may have given part of it, or
another project. A denial tells the agent to stop, not to ask again.

### 6. Where it shows

- **iPhone and Mac:** a card in Requests, with the notification of ADR 0046.
  Its text says that an agent needs something, since the server can't say what.
- **Terminal:** `klav permission-request list|show|approve|deny`.
- **Extension:** the popup shows who asks, for what and why, and can deny.
  Approving needs the whole card and presence, which are on the other devices.

## Consequences

- An agent that hits a missing project or a denial has one way on, and the
  person can answer it from anywhere.
- The phone can now widen a grant. It could already approve items, tasks and
  secrets there, with the same Face ID.
- An agent can ask for too much. The limits, the reason, the unchecked boxes
  and the presence are the brakes, and «Pause agents» stops all of it.
- The Mac and iPhone apps need a new version to show the card. The server
  doesn't change.

## Alternatives

- **A route, a table and log events of its own.** Cleaner to name, but it needs
  a server deploy, a migration, a switch and every device updated before the
  first request. Rejected for now. If the server ever needs to tell the two
  apart, `mode` can grow then.
- **Change permissions on the iPhone, with no request.** It helps the person who
  already knows what to change. It doesn't tell them what the agent needs. It
  can come later, over the same engine.
- **Give the agent a command for the person to run.** What happened. It sends
  the person to a computer, and one wrong command takes access away.
