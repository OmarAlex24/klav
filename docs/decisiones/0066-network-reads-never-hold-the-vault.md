# 0066 · Network reads and syncs never hold the vault

- Status: accepted (2026-12-18). Approved by Omar.
- Date: 2026-12-18
- Amended: 2026-12-22, «The lists of Requests»; 2026-12-23, «The network's
  own thread».
- Amends [ADR 0026](0026-lecturas-sin-esperar-al-servidor.md) §2 and §5, and resolves its «Pending».

## Context

On a slow connection Klav was unusable. Requests took long to show, the
search box found nothing, and nothing could be copied or shown until the
activity log had loaded. Failing tests against a server that hangs
reproduced it in both engines:

- `klavd` (`crates/klav-daemon/tests/concurrencia.rs`): while `item_activity`
  (an item's «Who used it»), `audit_log`, `verify_audit`, `sync` or
  `vault_health` (with a stale copy) waited on the server, `list` and `view`
  with `reveal` waited too. They ran under the session's exclusive hold, network
  included, and so did the inline sync before them.
- `KlavCore` (`crates/klav-ffi/tests/ffi.rs`): one mutex serialised every
  call, so `items()` and `field_value()` waited for `item_activity()`,
  `audit_log()` or `sync()`.

The apps added two more delays. They ran each blocking engine call on
Swift's cooperative pool, which has about one thread per core, so a few
stuck calls could hold every thread. They also read the four lists of
Requests one after the other, and showed none of them until the last one
answered.

On 2026-12-18 the shared hold still blocked every writer in production.
Opening Sentinel started a sandbox poll that downloaded thousands of events
from the beginning. A poll could outlast the caller's timeout, blocking
issuer changes, decisions and the apply step of a sync. Unlocking started
another poll.

## Decision

1. **Audit and sandbox reads release the session for HTTP** (amended
   2026-12-19). After poll admission, both engines use the same client
   reader for log views, task and agent reports, verification, all three
   sandbox lists and secret request cards that need the log. It borrows
   the current session briefly for an API handle and a zeroizing access
   token, refreshing if due. It drops
   the hold before sending or reading a response, including agent and
   task lookups, heartbeat state and the signed head upload. On a 401
   it refreshes under a shared hold and retries once. No vault or signing
   key goes into a download. Views still resolve names from the local
   copy and refresh stale vaults in the background (ADR 0026 §1).
   Warnings about the local chain appear in `Unlocked::warnings()`
   immediately and the next sync folds them in.
2. **A sync holds the vault only to apply.** `klav sync`, a stale copy
   before `vault_health`, the background sync and the reads that need a
   fresh copy all plan under the shared hold, fetch with no hold, and apply
   with the vault to themselves, with the same checks as before (T7). An
   access token about to expire is renewed while planning, under the shared
   hold (`sync_plan_refreshed`). The renewal owns no vault state. A token
   just renewed is used even inside the refresh margin. A token the server
   refuses is renewed the same way and the sync plans again. It no longer
   syncs with the vault held. A fetch that another sync overtook is
   planned again, up to three times.
3. **Polls let decisions go first, not syncs.** The writers' queue has two
   parts. The person's writes (`lock`) hold the polls' turn: a poll that
   comes after one waits for it, as before. A sync that applies what it
   fetched (`lock_quietly`) queues only with other writers. Polls can
   proceed while it waits.
4. **`KlavCore` follows the same rules** (`klav-ffi`, `hold.rs`). Local reads
   share the session and never wait for a network call, or for a writer
   waiting for one. Network reads first wait for the person's queued
   writes. The person's writes run one at a time. `sync()` plans, fetches
   and applies as `klavd` does. It applies only to the session it
   planned on, so a move (ADR 0028 §4) or a new unlock plans again. `lock()`
   still never waits. A call in flight on a locked session still gives
   nothing back, and its keys still go when it ends.
5. **The apps never block Swift's pool** (`EngineQueue`). Blocking engine
   calls run on GCD queues: one for what the person waits on (search,
   reveal, copy, decisions), one for polls. The lists of Requests are read
   together, and each shows as it lands. Requests no longer wait for the
   sync, the site offer or push after an unlock.

### Audit verification and publication

- A sandbox poll reads heartbeat watermarks before `/v1/sync`, then
  extends the account's sealed copy as log views do (ADR 0033 §8.4).
  Ask for `after = last_verified_seq - 1` so even an idle server must
  return the pinned event byte for byte with the same hash. Compare any
  later events already downloaded by a view too. Check page positions,
  advertised length and hash continuity. Start at zero without a pin or
  a usable copy that reaches it. An inconsistent tail triggers a full
  reread and remains evidence of tampering even if the reread succeeds.
- Only the download is incremental. Replay the entire verifier with one
  fresh agent list and the signed heads on every poll (ADR 0030 §4).
  This includes grants, nonces across the boundary, sandbox lifecycles
  and store epochs. Use those same identities for the heartbeat (ADR 0036
  E3.3). The cache can contain events a view has never verified.
  Explicit `klav log verify` always downloads from zero. Only that full
  read can expose a server serving different historical bytes on earlier
  pages while replaying the correct overlap.
- The cards of secret requests that come from a sandbox read the log the
  same way (amended 2027-01-02). They downloaded it from zero on every
  read of the list, which the apps repeat every few seconds while a
  request waits, and again to open and to answer one: more than 200 MB
  each time on a log of 150,000 events. The checks don't change: the
  entire verifier still runs over the sealed copy and what is new.
- On the iPhone every screen shares one read of the sandbox list, as on
  the Mac (amended 2027-01-02). Each screen used to start its own, they
  ran one after the other, and only the last one's answer was shown.
- Serialize sandbox polls and explicit verifications with a separate
  mutex. A secret request decision can already hold the session
  exclusively. If a verifier is active, the card still checks the full
  chain but leaves head publication to that verifier. Waiting for it
  here could deadlock when it needs the session again.
- Recheck the current copy and pin before publication. The copy only
  grows and an unchanged copy needs no resealing. Sign locally, release
  for the upload and pin only after acknowledgement. In `klavd`,
  `unless_locked` covers the entire request. In `KlavCore`, retiring a
  session cancels its pending downloads. Replacing the verification
  mutex on log reset invalidates earlier readers before they can write
  the copy, pin or heartbeat watermark.

**Rejected:**

- **Shorter HTTP timeouts.** 10 s to connect and 60 s per request are bounded
  already, and a slow link needs them for large log pages. A local read must
  not wait for the network at all, however short the wait.
- **A shared hold across the download.** This protected local reads but
  left writes waiting behind every background poll.
- **Trusting a cached verification result.** It would miss changes to the
  agent list or signed heads and lose checks that span multiple pages.

### The lists of Requests (2026-12-22)

The apps read approvals, tasks and agents again and again (the iPhone every
8 s). Those reads still kept the shared hold while they waited on the
server, and a decision needs the exclusive hold. One read stuck on a dead
connection therefore kept "Approve" waiting until the read's 60 s timeout.
In both engines the three lists now use the same reader as the audit log
and the secret requests (decision 1): the hold is borrowed only between
requests, and locking cancels them. In `KlavCore` that covers
`approvals()`, `tasks()`, `agents()` and `dev_agents()`. In `klavd` it
covers `approvals`, `tasks` and `agents`.

The names of the MCP profiles on a card and in Activity come from the
proxy's verified grant in both, not from `proxy_status`. That read keeps
the shared hold while it asks the hosted proxy.

### The network's own thread (2026-12-23)

On Omar's iPhone, Klav 0.17.5 stopped for good: an edit stayed on "Saving…",
codes stayed blank and an item showed nothing until the app was closed. A
crash report taken in that state shows two calls waiting for each other:

- A sync was applying what it fetched. It held the vault to itself and waited
  for an answer from the server.
- A list of Requests had its answer and waited for the vault, to read it.

`KlavCore` ran on a current-thread runtime. There, one of the calls in flight
moves the network for all of them, and here it was the list. While it waited
for the vault, blocking its thread, nobody received the sync's answer. The
borrows between requests of decision 1 opened this on 2026-12-19, and reading
the lists of Requests the same way, every 8 s, made it common.

`KlavCore` now runs on a multi-thread runtime with one worker, which moves
the network. A call can wait for the vault without stopping anyone's answer.
Nothing spawned on that runtime may wait for the vault. `klavd` never had the
problem: its runtime was already multi-thread, and its session lock suspends
the task instead of blocking the thread.

**Rejected:** making `KlavCore`'s session lock asynchronous. Most of its
calls block their thread by design, and the runtime alone removes the cause.

## Consequences

- An item added on another device seconds ago can show by ID in the log
  until the background sync brings it, as every other read already does
  (ADR 0026, «one read of delay»).
- A person's write can still wait for token renewal and other network
  reads that share the session: the device list, an environment's detail
  or value and, in `klavd`, the state of the proxy and its switches. Audit
  downloads, sandbox polls and the lists of Requests no longer delay it or
  a sync applying its changes.
- Writes that talk to the server keep the vault to themselves while they
  do (create, edit, decide). That includes uploading the outboxes after a
  sync, which only uses the network when something is queued.
