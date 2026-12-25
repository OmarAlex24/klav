# 0063 · Per-account daily traffic limits for Klav Cloud Sentinel, with usage the person can see

- Status: proposed
- Date: 2026-12-16
- Requested by Omar on 2026-12-16: unlimited daily traffic for his own account only, operator-set limits per account, and the account's usage in the apps.
- Amends the egress row of [ADR 0051 §3.3](0051-hosted-nitro-enclave-proxy.md#33-per-account-quotas-enforced-inside-the-enclave) and the beta egress in [ADR 0058 §4](0058-private-bridge-and-long-streaming.md#4-long-running-llm-sse-streaming-timeouts-and-quotas-q6-a-audit-a3-a12-a16-a17-b8). Every other quota of both ADRs stays as it is.

## Context

Klav Cloud Sentinel (the hosted `klav-proxy` in an AWS Nitro Enclave) counts
each account's bytes up and down and refuses new calls, and new Postgres
sessions, with `429 klav_rate_limited` once the account has used 10 GiB in a
24-hour window (`crates/klav-proxy/src/enclave/quota.rs`). The window starts
when the enclave first creates the account's counters and rolls 24 hours
later, at the first check after that. Every account has the same limit. The
bytes of calls, WebSocket tunnels, Postgres sessions and private bridges all
count.

Omar uses Sentinel every day across many sandboxes, LLM streams and private
bridges, and reaches the limit. He asked for his own account to have no daily
limit, with every other account unchanged. He also asked that operators be
able to set a different finite limit for a given account, and that the person
be able to see how much of the day's traffic they used and get warned before
the limit.

ADR 0051 §3.3 said the quotas would be "configurable per plan in the
enclave's signed configuration (§7.4)". No such configuration exists yet:
the limits are compiled into the enclave image. A per-account policy in the
image would change PCR0 with every account and would publish the accounts in
the manifest.

## Decision

### 1. The policy lives in `klav-server`'s operator configuration

The operator sets a map from account ID to a daily limit. Accounts are keyed
only by their `AccountId`, never by e-mail:

```toml
[hosted_proxy.daily_traffic]
"<account id>" = "unlimited"
"<another account id>" = 21474836480   # 20 GiB
```

or, as one environment variable, which replaces the file's map:

```text
KLAV_HOSTED_PROXY_DAILY_TRAFFIC=<account id>=unlimited,<another account id>=21474836480
```

- A value is the literal `unlimited` or a whole number of bytes greater than
  zero. Nothing else is accepted: no `0` (which means "no limit" elsewhere in
  `klav-server`), no units, no signs and no empty entries. A malformed ID or
  value, or the same account named twice, stops the server at start-up, the
  same as a malformed `hosted_proxy.service_key`. An empty variable means no
  overrides.
- Account IDs aren't secrets, but the map is private to the operator. It is
  never logged (`Debug` prints only how many overrides there are), never
  written to the database, and never in the repository or the enclave image.
- An account without an override gets the enclave's default, 10 GiB.
- `klav-server hosted-proxy ls` prints each entitled account's limit, and it
  warns about overrides that name no entitled account, so the operator can
  check the configuration before restarting the server.

### 2. Only that account's hosted agent receives it, on the existing refresh

`GET /v1/agent/me` already sends `hosted_proxy: {entitled}` only to agents the
enclave registered (ADR 0051 §3.5). It gains one optional field,
`daily_traffic`, sent only when all of these hold:

- the agent is marked `hosted`;
- its account is entitled;
- the operator's map has an entry for the account ID the request was
  authenticated as (`AgentAuth.account_id`).

`daily_traffic` is `{"limit_bytes": N}` or `{"unlimited": true}`, never both.
Every other answer, including a hosted agent's without an override, stays
byte for byte what it was.

Inside the enclave, an account's proxy reads `GET /v1/agent/me` on its
existing `GRANT_REFRESH` (30 s), and once before it first serves. Until now
it read `me` only while its grant named issuers, MCP profiles, tunnels,
Postgres profiles, bridges or callers. The hosted proxy now always reads it,
on the same tick, so no call to a profile ever waits for the server. Only the
enclave does this: a self-hosted proxy behaves as before.

| What the enclave reads | Daily limit it enforces |
|---|---|
| `daily_traffic: {"unlimited": true}` | none, and it keeps counting |
| `daily_traffic: {"limit_bytes": N}`, `N > 0` | `N` |
| no `daily_traffic`, no `hosted_proxy`, or an older server | 10 GiB |
| anything else (both fields, neither, `0`, wrong types, unknown keys) | 10 GiB |
| `me` failed (network, `5xx`, pause) | the last limit it read, or 10 GiB if it never read one |

Unreadable input never raises the limit. A `daily_traffic` the enclave can't
read never makes the rest of `me` unreadable: the field is read on its own,
and any failure counts as absent. The limit applies to the account's
existing counters at once: lowering it below what was already used refuses
the next call, and raising it, or setting `unlimited`, lets the next call
through without a new window.

### 3. Counting doesn't change

The enclave keeps counting every byte it counts today, the same way, also
for an unlimited account: request and response bodies of profile calls and
orchestrator callers, WebSocket tunnel bytes both ways, Postgres session
bytes, and every byte through a private bridge. The window stays 24 hours
from when the counters were created. A new enrollment of the account starts
new counters, as it does today. The check before each call and each new
Postgres session stays where it is. Reading the usage (§4) also rolls the
window when 24 hours have passed, so it never reports yesterday's bytes.

These quotas stay, for every account, unlimited or not: 50 live sandboxes
(100 since 2026-12-24, ADR 0051 §3.3),
300 requests per minute, 32 MiB request bodies, 24 SSE streams of at most
1 hour each, 32 WebSocket tunnels, 64 upstream calls at once with a 5 s
queue, 64 MiB of request bodies in memory, 4 private bridges, the
per-sandbox rate, the per-instance and per-IP limits of the parent and the
load balancer, and the signed host lists of each grant.

### 4. Usage: an advisory aggregate from the enclave, through the server

The enclave reports each account's usage to the server with a new agent
route, `PUT /v1/agent/hosted-proxy/traffic`, signed like every agent request
(spec §13.3). The body has no content of any call:

```json
{ "v": 1, "account_id": "…", "proxy_id": "…", "used_bytes": 123,
  "limit_bytes": 10737418240, "resets_in_ms": 3600000 }
```

`limit_bytes` is replaced by `"unlimited": true` for an unlimited account.
The report is sent from the existing refresh task, not from calls: the first
tick after the proxy starts, then every 5 minutes, and sooner (at most once a
minute) when the limit changes or the account crosses 80 % or 100 % of it.
A failed report is dropped and the next one goes at the normal time. A server
that doesn't know the route answers `404` and the enclave tries again 5
minutes later.

The server accepts a report only if:

- the request is signed by an active hosted agent (not paused, its account not
  being deleted) of an entitled account, checked under the account's lock;
- `account_id` and `proxy_id` are the account and the agent the signature
  authenticated;
- `v` is `1`, exactly one of `limit_bytes` (greater than zero) and `unlimited`
  is present, and `resets_in_ms` is between 1 ms and 24 hours.

Otherwise it answers `400` or `403` and keeps nothing. It keeps one row per
hosted agent, the last report: the agent, its account, the bytes, the limit,
`resets_at_ms` (the server's clock plus `resets_in_ms`) and `reported_at_ms`
(the server's clock). It adds no audit event and logs no value. The row goes
with the account.

The person's devices read it from the route they already use,
`GET /v1/account/hosted-proxy`. It adds `traffic`: the last report of each
active hosted agent of the account, read with
`WHERE account_id = <the session's account>`, each with its `account_id`
and `proxy_id`. An older server answers `{entitled}` only. `klav-client` keeps
a report only if:

- its `account_id` is the session's and its `proxy_id` is the hosted agent the
  account's preferences name;
- it is well formed;
- it is at most 20 minutes old;
- its window hasn't ended.

Otherwise the usage is unknown (`None`), never zero.

The usage is advisory and authorizes nothing. The enclave never reads it back
and enforces only its own counters. The server never refuses or allows
anything because of it. The apps show it and warn with it, nothing more. An
enclave that restarts, hands an account to another enclave, or re-enrolls an
account starts counting again from zero, as it does today, and its next
report says so.

### 5. In the apps

`klav-client`'s `HostedProxyView` gains `traffic`, passed through `klavd`
unchanged. `klav-ffi`'s `HostedProxyInfo` gains a last field,
`traffic: Option<HostedTrafficInfo>`:

```rust
pub struct HostedTrafficInfo {
    pub used_bytes: u64,
    /// `None` only when the operator set no daily limit (`unlimited`).
    pub limit_bytes: Option<u64>,
    /// When the window rolls (Unix ms, the server's clock).
    pub resets_at_ms: i64,
    /// When the server received the enclave's report (Unix ms).
    pub reported_at_ms: i64,
}
```

`traffic` is `None` when the usage is unknown (§4), when the account doesn't
use Klav Cloud Sentinel, and with an older `klavd` or server. The apps warn
from 80 % of a finite limit and say when the day rolls. `klav proxy cloud
status` prints the same.

### 6. Safe with older clients

- `HostedProxyStatus` and `AgentMe` have no `deny_unknown_fields`: an older
  enclave ignores `daily_traffic` and keeps 10 GiB; an older device ignores
  `traffic`.
- An older server sends neither: the enclave keeps 10 GiB, its reports get
  `404`, and the apps show no usage.
- The heartbeat (`PUT /v1/agent/sandboxes/state`), its signed format, grants,
  and every signature format stay as they are. No new cryptography, no new
  dependency and no `unsafe`.
- Migration `0036` adds the reports table to SQLite and Postgres. No existing
  migration changes.

## Threats

| ID | Threat | Mitigation |
|---|---|---|
| T374 | An override meant for one account reaches another | Keyed by `AccountId`, looked up with the ID the agent's signature authenticated, sent only to a `hosted` agent of an entitled account. A test checks that an account without an override gets no field next to one with an override |
| T375 | A typo or a malformed value gives an account unlimited traffic | Only the literal `unlimited` means no limit. The server refuses to start with a malformed map. The enclave reads anything it can't parse as the 10 GiB default |
| T376 | A compromised server sets `unlimited` for an account it controls, to use Klav's egress | The quota bounds Klav's bill and egress reputation, not the person's security. The server already decides entitlement. Every other quota, the signed host lists and the parent's per-IP limits stay. Residual risk 168 |
| T377 | Another agent, another account, or a replay writes or reads a usage report | Agent-signed with single-use nonces. `account_id` and `proxy_id` must equal the authenticated agent's. Only active `hosted` agents of entitled accounts write. Devices read only their session's account. The client also checks the account and the proxy |
| T378 | A stale or forged usage report makes the person or Klav act on wrong numbers | Advisory only: never read back by the enclave, never used to authorize. The client shows nothing older than 20 minutes or past its window, and nothing malformed |
| T379 | The usage reveals what the person did | Only a byte count, the limit and the window's end: no profile, host, path, sandbox or body. Readable only by the account's own sessions |

## Consequences

- Omar's account can run without a daily limit once the operator adds his
  account ID to `KLAV_HOSTED_PROXY_DAILY_TRAFFIC` and restarts `klav-server`.
  No enclave rebuild, manifest or device update is needed. The apps show
  usage once the server, the enclave and the app are updated.
- An unlimited account still costs Klav egress, and the usage reports show
  how much.
- The hosted proxy reads `GET /v1/agent/me` every 30 s for each account it
  serves, and writes one small report every 5 minutes.
- The per-plan signed configuration of ADR 0051 §3.3 stays unbuilt. When plans
  exist, they can feed the same `daily_traffic` field.

## Operator activation

1. Find the account's ID: `klav-server hosted-proxy ls` prints `<id>  <email>`
   for each entitled account.
2. Set `KLAV_HOSTED_PROXY_DAILY_TRAFFIC=<id>=unlimited` (or `<id>=<bytes>`;
   several entries separated by commas) in the server's environment, or the
   `[hosted_proxy.daily_traffic]` table in its file.
3. Restart `klav-server`. A malformed map stops it with a message naming the
   variable. `klav-server hosted-proxy ls` (with the same environment) shows
   the limit each entitled account gets.
4. Within 30 s, the account's enclave applies it. Removing the entry and
   restarting restores the 10 GiB default at the next refresh.
