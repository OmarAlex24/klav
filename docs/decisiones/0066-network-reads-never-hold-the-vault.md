# 0066 · Network reads and syncs never hold the vault

- Status: accepted (2026-12-18). Approved by Omar.
- Date: 2026-12-18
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

## Decision

1. **The audit log's views are network reads.** `audit_log`,
   `item_activity`, `verify_audit`, `task_log` and `agent_exposure` take
   `&Unlocked`. They go through `klavd`'s shared hold as the polls do. They
   answer from the local copy, and a stale copy syncs in the background
   (ADR 0026 §1). The chain copy they share only grows, and memory and disk
   change together. What they notice (a copy of the chain that does not open)
   shows at once in `Unlocked::warnings()`, and the next sync folds it in.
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
   fetched (`lock_quietly`) waits only behind the other writers. It may
   wait long for a slow network read to let go, and the polls don't wait
   with it.
4. **`KlavCore` follows the same rules** (`klav-ffi`, `hold.rs`). Local reads
   share the session and never wait for a network call, or for a writer
   waiting for one. Network reads also share it, after the person's writes
   already waiting. The person's writes run one at a time. `sync()` plans,
   fetches and applies as `klavd` does. It applies only to the session it
   planned on, so a move (ADR 0028 §4) or a new unlock plans again. `lock()`
   still never waits. A call in flight on a locked session still gives
   nothing back, and its keys still go when it ends.
5. **The apps never block Swift's pool** (`EngineQueue`). Blocking engine
   calls run on GCD queues: one for what the person waits on (search,
   reveal, copy, decisions), one for polls. The lists of Requests are read
   together, and each shows as it lands. Requests no longer wait for the
   sync, the site offer or push after an unlock.

**Rejected:**

- **Shorter HTTP timeouts.** 10 s to connect and 60 s per request are bounded
  already, and a slow link needs them for large log pages. A local read must
  not wait for the network at all, however short the wait.
- **Downloading the log without the session**, as a sync does. It would
  free writers too, but it needs the session's token renewal outside
  `Unlocked`. The shared hold is enough to stop holding up reads.

## Consequences

- An item added on another device seconds ago can show by ID in the log
  until the background sync brings it, as every other read already does
  (ADR 0026, «one read of delay»).
- A person's write still waits for the network reads already in flight on
  that session, and the polls that come after it wait for the write. Local
  reads never wait for either.
- Writes that talk to the server keep the vault to themselves while they
  do (create, edit, decide). That includes uploading the outboxes after a
  sync, which only uses the network when something is queued.
