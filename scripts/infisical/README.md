# Review an Infisical migration

Run this on a trusted Mac or Linux machine from a reviewed checkout with Python 3.10+ and a trusted Infisical CLI on your PATH. Sign in to Infisical Cloud first. Use the intended organization with permission to list the projects and their sync and rotation metadata. The script uses your CLI session with the US endpoint at `app.infisical.com`. Other regions, machine tokens and self-hosted installations are outside this first step.

```sh
python3 -B scripts/infisical/inventory.py --org "Example" --out "$HOME/infisical-review.json"
```

Choose a new path outside any repository. The report is private (0600). It contains infrastructure names, paths, IDs and schedules. Keep it out of logs, tickets and git. If a read fails, resolve the error before continuing. Make sure the project and connection counts match what an administrator sees. The API may hide projects from your session.

Review each entry in `deliveries` next to its source environment and path. Keep every destination for a shared path. Leave paused syncs paused, including when their last run succeeded. Check whether a staging group points to a production project. Verify each Workers account separately. For `rotations`, confirm scope and next run and keep the existing scheduler in place. Times are UTC.

The script lists only metadata. It does not enumerate secret keys, read their values, run a sync or import anything. Even an empty `holds` list requires review. Check the tasks in `manualReview` independently, including any runtime fetches from CI. Never use the report as write authorization.

Run the tests with `python3 -B -m unittest discover -s scripts/infisical`. See [ADR 0064](../../docs/decisiones/0064-infisical-migration.md) for the exit conditions.
