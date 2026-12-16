"""Worker identity checks use synthetic metadata, never credentials or a network."""
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import inventory
from rehearse import groups
from test_inventory import item, run, uid

ACCOUNT = "a" * 32


def route(n=6, script="example", **config):
    return item(n) | dict(destination="cloudflare-workers",
                          destinationConfig={"scriptId": script, **config})


def connection(**changes):
    return {"appConnection": dict(id=uid(8), orgId=uid(1), projectId=None, app="cloudflare",
                method="api-token", credentials={"accountId": ACCOUNT}, description="OMIT") | changes}


def deployment(n=1):
    return dict(id=uid(80 + n), created_on=f"2026-01-0{n}T00:00:00Z", author_email="OMIT",
                versions=[dict(version_id=uid(30 + n), percentage=100)])


class WorkersTests(unittest.TestCase):
    def check(self, report, metadata=None, deployments=None):
        lookup = Mock(return_value=metadata or connection())
        probe = Mock(return_value=[deployment(2), deployment()] if deployments is None else deployments)
        inventory.check_workers(report, ACCOUNT, lookup, probe)
        return lookup, probe

    def test_scoped_deployment_is_sufficient_for_local_rehearsal_only(self):
        report = run([route(), route(7, "another"), item(9)])
        self.assertEqual(groups(report)[1], {uid(6), uid(7)})
        lookup, probe = self.check(report)
        lookup.assert_called_once_with(uid(8))
        self.assertEqual([c.args for c in probe.call_args_list],
                         [(ACCOUNT, "example"), (ACCOUNT, "another")])
        first = report["deliveries"][0]
        self.assertEqual(first["workerCheck"], dict(accountId=ACCOUNT, scriptId="example",
                         connectionId=uid(8), deploymentId=uid(82), versionId=uid(32)))
        self.assertNotIn("OMIT", json.dumps(report))
        self.assertFalse(groups(report)[1])

    def test_no_probe_for_another_account_and_no_unrelated_holds_removed(self):
        report = run([route(), route(7, "test") | {"isAutoSyncEnabled": False}])
        _, probe = self.check(report, connection(credentials={"accountId": "b" * 32}))
        probe.assert_not_called()
        self.assertEqual(groups(report)[1], {uid(6), uid(7)})
        self.check(report)
        self.assertEqual(report["deliveries"][1]["holds"], ["paused"])
        self.assertEqual(groups(report)[1], {uid(7)})

    def test_unknown_scope_or_selector_is_not_a_worker_name(self):
        for row in [route(script="--env"), route(script="x/y"), route(script="x\narg"),
                    route(script="x:y"), route(previewId="preview"), route(script="")]:
            if "\n" in row["destinationConfig"]["scriptId"]:
                with self.assertRaises(ValueError):
                    run([row])
                continue
            report = run([row])
            _, probe = self.check(report)
            probe.assert_not_called()
            self.assertEqual(groups(report)[1], {uid(6)})

    def test_invalid_account_cannot_reach_provider(self):
        for raw in ("", "-other", "A" * 32, ACCOUNT + "/workers"):
            lookup = Mock()
            probe = Mock()
            with self.assertRaises(ValueError):
                inventory.check_workers(run([route()]), raw, lookup, probe)
            lookup.assert_not_called()
            probe.assert_not_called()

    def test_mismatched_connection_or_project_aborts(self):
        for changes in [dict(orgId=uid(9)), dict(id=uid(7)), dict(projectId=uid(10)),
                        dict(app="other"), dict(method="other"), dict(credentials={}),
                        dict(credentials={"accountId": ACCOUNT, "apiToken": "OMIT"})]:
            with self.assertRaises((ValueError, KeyError)):
                self.check(run([route()]), connection(**changes))
        self.check(run([route()]), connection(projectId=uid(2)))

    def test_missing_or_split_latest_deployment_stays_held(self):
        split = deployment(2) | {"versions": [dict(version_id=uid(n), percentage=50) for n in (3, 4)]}
        for replies in [[], [split, deployment()], [deployment() | {"versions": []}]]:
            report = run([route()])
            self.check(report, deployments=replies)
            self.assertEqual(groups(report)[1], {uid(6)})

    def test_malformed_or_ambiguous_deployments_do_not_produce_evidence(self):
        for reply in [[deployment(), deployment()], [deployment() | {"created_on": "now"}],
                      [deployment() | {"id": "unknown"}], [deployment() | {"versions": {}}],
                      [deployment(), deployment(2) | {"created_on": deployment()["created_on"]}],
                      {"error": "OMIT"}]:
            with self.assertRaises((ValueError, KeyError, TypeError)):
                self.check(run([route()]), deployments=reply)

    def test_erasing_the_hold_or_reusing_evidence_does_not_enable_a_route(self):
        report = run([route()])
        row = report["deliveries"][0]
        row["holds"] = []
        self.assertEqual(groups(report)[1], {uid(6)})
        for change in [dict(scriptId="other"), dict(connectionId=uid(9)),
                       dict(accountId=""), dict(deploymentId=""), dict(versionId="")]:
            report = run([route()])
            self.check(report)
            report["deliveries"][0]["workerCheck"].update(change)
            self.assertEqual(groups(report)[1], {uid(6)})

    def test_even_a_paused_second_writer_blocks_the_worker(self):
        report = run([route(), route(7) | {"isAutoSyncEnabled": False}])
        self.check(report)
        self.assertEqual(groups(report)[1], {uid(6), uid(7)})

    def test_lookup_has_pinned_origin_and_no_export_or_credentials_in_wrangler(self):
        with patch("inventory.shutil.which", return_value="/usr/bin/wrangler"), \
             patch.dict(os.environ, {"CLOUDFLARE_API_TOKEN": "OMIT", "CLOUDFLARE_API_BASE_URL": "OMIT",
                                     "CLOUDFLARE_ACCOUNT_ID": "OMIT", "NODE_OPTIONS": "OMIT"}), \
             patch("inventory.subprocess.run", return_value=subprocess.CompletedProcess(
                 [], 0, stdout=b"[]")) as command:
            self.assertEqual(inventory.worker_deployments(ACCOUNT, "worker"), [])
            self.assertEqual(command.call_args.args[0], [
                "/usr/bin/wrangler", "deployments", "list", "--name", "worker", "--json"])
            options = command.call_args.kwargs
            self.assertEqual(options["env"]["CLOUDFLARE_ACCOUNT_ID"], ACCOUNT)
            self.assertNotIn("OMIT", str(options))
            self.assertFalse(Path(options["cwd"]).exists())
        with patch("http.client.HTTPSConnection") as connect:
            session = connect.return_value
            session.getresponse.return_value.status = 200
            session.getresponse.return_value.read.return_value = b"{}"
            inventory.worker_connection("synthetic", uid(8))
            self.assertEqual(connect.call_args.args, ("app.infisical.com",))
            self.assertEqual(session.request.call_args.args,
                             ("GET", "/api/v1/app-connections/cloudflare/" + uid(8)))

    def test_failure_on_second_script_emits_no_partial_report(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root, "private.json")
            args = ["inventory", "--org", "test", "--cloudflare-account", ACCOUNT, "--out", str(out)]
            def cli(*args, **kwargs):
                return subprocess.CompletedProcess([], 0, stdout=b"[]" if "sm" in args[0] else b"OMIT")
            console = io.StringIO()
            with patch("sys.argv", args), patch("inventory.shutil.which", return_value="/bin/example"), \
                 patch("inventory.subprocess.run", side_effect=cli), \
                 patch("inventory.inventory", return_value=run([route(), route(7, "other")])), \
                 patch("inventory.worker_connection", return_value=connection()), \
                 patch("inventory.worker_deployments", side_effect=[[deployment()], OSError("OMIT")]), \
                 contextlib.redirect_stdout(console), self.assertRaises(SystemExit) as error:
                inventory.main()
            self.assertNotIn("OMIT", str(error.exception))
            self.assertFalse(console.getvalue())
            self.assertFalse(out.exists())
