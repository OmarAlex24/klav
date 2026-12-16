# 0065. One approved environment change while the Mac is offline

**Status** Proposed for review on 2026-12-16. Only the local failure simulation is implemented. This proposal grants no authority and leaves the production rules in [ADR 0032](0032-entornos-por-repositorio.md) and [ADR 0064](0064-infisical-migration.md) unchanged.

## The failure to prevent

An operator approves version B for a service running A. The request times out. A read still shows A. If another worker resends B and an operator restores A, the first request can arrive last and overwrite the recovery. An earlier read cannot disprove an outstanding request. One active load balancer target cannot prevent a standby from sending outbound traffic.

The [isolated rehearsal](../../scripts/infisical/README.md) now exercises both a destination that checks the generation on each write and one that accepts delayed writes unconditionally. The latter stays blocked. Its SQLite reservation assumes a single consistent database. A hostile relay could fork a database, withhold a revocation or replay old state. This exercise cannot prove a hosted writer is safe.

## Owner decision on 2026-12-16: wait for a trusted device

A previous approval alone never allows an offline send. With the Mac off, the executor must get fresh confirmation from an enrolled trusted device, such as the iPhone, for this exact attempt. If none is available or the answer is lost before dispatch, keep the last verified version in the destination, leave the current workload running and show **Waiting for a trusted device**. Do not send, restart a service, rotate a key or restore a previous version. If there is no verified version yet, keep the new deployment pending. The last verified credential may expire independently. Warn the operator about expiring credentials without extending them.

Reconnection does not release pending writes. Recheck eligibility and require a fresh response for the specific attempt, even after a restart or hand-off. Discard stale responses. A withdrawn or expired approval needs a new review. A device confirmation cannot lift a block on a request that may already have reached the provider. In that case the outcome remains **indeterminate** and we cannot promise that the previous version is still running.

The local test uses a distinct in-process object per attempt and a synthetic clock. It checks that a fresh consumer can still read the previous version while the device is absent. It exercises the decision only. Authenticating the device, proving the response is current, and preventing competing sends from independent replicas still require protocol review.

## Proposed approval on a trusted device

1. Show the source account, project, environment and folder, selected names, exact item versions, intended recipient and the consumer that will restart. State which platform, administrators, builds and workloads could receive the values. Show the effect on existing overrides. Block missing mappings, implicit deletion, partial replacement of a full map and broadening across environments. Use an isolated synthetic source for Preview, never production. A mutable label cannot identify a destination.
2. Each operation on a protected source needs presence. Bind one approval to one account, connection, provider origin and operation, exact provider IDs and selectors, key mapping, versions, predecessor generation, expiry and attested recipient. Reject both older and newer versions. Require a separate approval to restore a previously reviewed snapshot as a new generation. No task window, implicit rollback, standing rotation authority or emergency bypass.
3. The device should seal only that snapshot for a dedicated delivery identity. Reusing the long-lived proxy item key would expose later versions. Never issue a vault key or a generic request capability. Exclude profiles, sandboxes, callers, tunnels, MCP and reveal. Use a separate, narrowly scoped provider credential. Never give an agent the body. Bind the recipient to the reviewed enclave measurements and account generation, including during hand-off.
4. The control service should see opaque operation and connection identifiers, scheduling state and bounded outcomes. Keep project paths, key names, provider requests and values inside the approved boundary. Record the target and versions in the device's encrypted audit trail. No response bodies, raw provider errors or secret fingerprints in logs.

## Dispatch and recovery

- The approving device may go offline if another trusted device can confirm the attempt. Before dispatch the executor must prove freshness, current account entitlement, recipient identity and the absence of a pause or revocation. Missing proof blocks the operation. A local clock and the relay's last reply cannot establish these guarantees. Bind the device response to the complete operation and a fresh challenge. Recheck eligibility at dispatch after the response.
- Consume a single authorization durably before sending. An expired lease, a restart, hand-off, selection of another replica or a lost response must never reopen it. Also require an independent fence that prevents competing writes even when the relay forks state. A provider might enforce an exact generation atomically or recognize a single operation ID with equivalent guarantees. Test the documented semantics for each connector. A local lease alone is insufficient.
- In the absence of a proven fence, exclude the provider from automatic delivery. If a send might have occurred, mark the target **indeterminate**. Block new writes, retries and rollback even after an ordinary read or a timeout. Obtain definitive provider evidence that no earlier write can still take effect and verify the consumer before allowing a fresh decision. Keep the freeze if evidence is unavailable. Revocation stops new sends but cannot retract a request already accepted.
- Distinguish accepted, applied and verified by a fresh consumer. Resolve each destination independently. A restore needs a new approval against the confirmed current state. The original writer must remain stopped until reconciliation is complete.

For example, [Vercel's edit endpoint](https://vercel.com/docs/rest-api/projects/edit-an-environment-variable) documents a branch selector. The review found no documented conditional write guarantee there. Keep the provider in isolated testing until a mechanism is proved. Check [variable visibility](https://vercel.com/docs/environment-variables/sensitive-environment-variables) and test a new deployment separately.

## Before implementation

Specify a bounded confirmation lifetime, trusted time source, replay resistance across replicas and an independent fence. The wait policy above does not allow any offline grace period. Specify the new protected permission, device confirmation, signed messages, relay API, revocation protocol, metadata disclosure and retention. Review changes to the threat model. Define versioned envelopes, recipient separation and test vectors in the cryptographic specification before changing `klav-core`. Revisit [ADR 0051](0051-hosted-nitro-enclave-proxy.md) for attestation, time and hand-off. No server API, grant, key derivation or production writer is introduced here.

Run independent isolation tests for account, recipient measurement, version, destination, wrong connection, expiry, pause and revocation between steps. Attempt replay across a restart, standby and hand-off, including a forked relay. Verify redaction, unrelated variables, a fresh consumer and recovery in each isolated provider. Preserve separate decisions for CI identities, scheduled rotation and any live cutover.
