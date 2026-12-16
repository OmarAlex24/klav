# Review an Infisical migration

Run this on a trusted Mac or Linux machine from a reviewed checkout with Python 3.10+ and a trusted Infisical CLI on your PATH. Sign in to Infisical Cloud first. Use the intended organization with permission to list the projects and their sync and rotation metadata. The script uses your CLI session with the US endpoint at `app.infisical.com`. Other regions, machine tokens and self-hosted installations are outside this first step.

```sh
python3 -B scripts/infisical/inventory.py --org "Example" --out "$HOME/infisical-review.json"
```

Choose a new path outside any repository. The report is private (0600). It contains infrastructure names, paths, IDs and schedules. Keep it out of logs, tickets and git. If a read fails, resolve the error before continuing. Make sure the project and connection counts match what an administrator sees. The API may hide projects from your session.

Review each entry in `deliveries` next to its source environment and path. Keep every destination for a shared path. Leave paused syncs paused, including when their last run succeeded. Check whether a staging group points to a production project. Verify each Workers account separately. For `rotations`, confirm scope and next run and keep the existing scheduler in place. Times are UTC.

The script lists only metadata. It does not enumerate secret keys, read their values, run a sync or import anything. Even an empty `holds` list requires review. Check the tasks in `manualReview` independently, including any runtime fetches from CI. Never use the report as write authorization.

Run the tests with `python3 -B -m unittest discover -s scripts/infisical`. See [ADR 0064](../../docs/decisiones/0064-infisical-migration.md) for the exit conditions.

## Review the destination scope

Generate a fresh version 2 report with the same provider checks each time. Version 1 could drop branch selectors, so the rehearsal refuses it. Changing the version number cannot recover the missing information.

A production source requires a production project target on Vercel, even without a team lookup. On Railway the environment must be named `prod` or `production` (case insensitive). Confirm its ID independently. Any extra destination field outside the supported set puts the route on hold. Review the original configuration with the operator. The report omits the field name and value. Vercel's optional `sensitive` flag is a boolean and stays separate from project identity. Two routes differing only in this flag still compete for the same destination.

## Rehearse a change locally

```sh
python3 -B scripts/infisical/rehearse.py "$HOME/infisical-review.json"
```

This command needs Python with SQLite. It works offline. The report supplies the routing pattern only. Test versions 1 and 2 go into a temporary database, one entry per eligible sync. Each source keeps its own project, environment and folder identity. Paused, held and potentially competing connections stay out, even when the last sync succeeded. An empty selection stops the run. Protect the original report and regenerate it if the connections change.

A new reader checks the initial version. The rehearsal interrupts the largest group before one write and after another commit, replays that source, and checks that each destination received exactly one update. It exercises an unavailable read, starts a fresh reader, restores the first version and starts the reader again. A local override must survive. This scenario ends by revoking writes and verifying that no subsequent update commits.

A separate scenario simulates a provider that accepts late writes without checking a generation. First, an approved change waits because a trusted device is unavailable. A new reader must see the previous version. Compare `offlinePreserved` with `destinations`. They should match. The scenario then makes an explicit new attempt with a fresh simulated confirmation. The test uses a local callback and synthetic time. It never contacts a real device.

A second connection reads the previous version while an update is in flight. It must refuse both a retry and a separately approved restore. Even after the delayed update arrives, an ordinary read cannot lift the block. Compare `indeterminateBlocked` with `destinations`. They should match. This checks the reservation against a shared SQLite database. [ADR 0065](../../docs/decisiones/0065-hosted-environment-delivery.md) describes the remaining work for an offline delivery. The database disappears on exit.

Compare `destinations` and `held` with the review. `replayed` counts destinations reconsidered for a retry. `updates` counts applied changes. `liveWrites` is always zero. The local store checks a generation atomically. A provider must demonstrate its own concurrency control and recovery before a cutover. This exercise does not authorize a writer, connect to an account, check a provider's API, simulate a rotation or prove that a deployed app received a secret.

## Confirm Vercel projects before rehearsing

A past sync can still show success after a project has moved or become inaccessible. To check one Vercel team, sign in with the Vercel CLI, confirm the team ID with the operator, then run a new inventory with a trusted `vercel` on your PATH.

```sh
python3 -B scripts/infisical/inventory.py --org "Example" --vercel-team team_EXAMPLE --out "$HOME/infisical-with-vercel.json"
python3 -B scripts/infisical/rehearse.py "$HOME/infisical-with-vercel.json"
```

Use the second command only after the first succeeds and you have reviewed the new report. With this option, the CLI sends the selected team's project IDs to [Vercel's project list endpoint](https://vercel.com/docs/rest-api/projects/retrieve-a-list-of-projects). The check compares team, project ID and exact name. It never asks for environment variable values. A failed read, incomplete page, or no eligible project ID stops the inventory. Omitting the option skips the Vercel lookup.

| Hold | What to review |
| --- | --- |
| `vercel-project-unconfirmed` | Vercel did not return the ID. Check access and project history before deciding what to do. |
| `vercel-project-renamed` | The ID exists with a different name. Confirm the intended consumer. |
| `vercel-scope-unconfirmed` | Review a different team, unsupported scope, missing identifier or environment other than production separately. |

These checks only add holds. A matching project still needs review of access, actual consumers, overrides and recovery. Never substitute a project by name.

## Confirm Cloudflare Workers before rehearsing

Use a trusted Wrangler installation with a current interactive login. Confirm the expected account ID independently. Pass it as 32 lowercase hexadecimal characters. You can combine this option with `--vercel-team`.

```sh
python3 -B scripts/infisical/inventory.py --org "Example" --cloudflare-account "$ACCOUNT_ID" --out "$HOME/infisical-workers.json"
```

The sync names the script. Its [Cloudflare connection](https://infisical.com/docs/integrations/app-connections/cloudflare) supplies the account. The check reads that connection's sanitized metadata, checks its ID, organization and project scope, and compares the account to the ID you supplied. Only a match can trigger a [Wrangler deployment lookup](https://developers.cloudflare.com/workers/wrangler/commands/workers/#deployments-list) by exact script name in that account. The CLI runs in an empty directory without inherited API tokens or endpoint overrides. It needs permission to list deployments. A failed lookup or inconsistent response stops this inventory before it writes a report.

A matching Worker with a single version receiving all traffic in the latest deployment gets a `workerCheck` record of the IDs in the private report. Only this evidence clears `confirm-worker-account` for a local rehearsal. The check leaves pauses, competing writers and other holds in effect. A missing account match, an unknown selector, no deployments or split traffic keeps the Worker out of the rehearsal.

Review the report before running `rehearse.py`. The record describes one observation. It does not verify the Worker's bindings, test delivery to Cloudflare or authorize a write. Recheck the account and deployment before making a separate decision about a live connection.


## Review Northflank consumers

Check the Northflank CLI context on a trusted machine. Find the intended project UID in `northflank list projects --noDefaults --loadAll --output json` and confirm it against the project you manage. Pass the 24-character UID, not the name. Repeat the option for each project. You can combine these checks with the Vercel and Cloudflare checks.

```sh
python3 -B scripts/infisical/inventory.py --org "Example" --northflank-project "$PROJECT_UID" --out "$HOME/review-northflank.json"
```

The script checks the UID and project ID before and after reading the [group list](https://northflank.com/docs/v1/api/project/secrets/list-project-secrets), services and jobs. It uses only list commands in an empty directory and ignores inherited API tokens. It never requests the contents of a secret group. A failed list, unexpected pagination, duplicate resource, unknown UID or changed project identity aborts the report.

Each matched route has a private `northflankCheck`. Review the project UID, group ID, scope, priority and each possible consumer's type, ID and UID. `otherGroups` lists additional groups reaching that consumer, including groups outside the migration. Unrestricted groups can reach every visible service and job. A service and job with the same ID remain distinct.

| Hold | What to review |
| --- | --- |
| `northflank-project-unconfirmed` | Check the project selection and any extra destination fields. Unselected projects stay out of this run. |
| `northflank-group-unconfirmed` | Verify the exact secret group ID and type. Never substitute a similarly named group. |
| `northflank-access-unresolved` | Review tags, stages, unknown selectors and stale resource IDs. Any of these could hide overlapping access across the project. |
| `northflank-no-consumers` | Check whether the group is still needed. Do not attach a consumer just to clear this hold. |

A matching group never clears another hold. A staging connection in a production project still blocks both routes, even when paused. Recheck the resource owners, local overrides, and actual runtime or build use separately. A list can be limited by the operator's permissions. This check cannot prove which values reached an application or which Northflank account a separate Infisical token can access.
