"""Vercel project checks using synthetic responses only."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess

import inventory
from rehearse import groups
from test_inventory import item, run, uid


def route(n, **changes):
    target = dict(teamId="team_One", app="prj_ABC", appName="example",
                  scope="project", env="production")
    return item(n) | dict(destination="vercel", destinationConfig=target | changes)


def response(*projects):
    return {"projects": [dict(accountId="team_One", id=i, name=n, env=["SYNTHETIC"])
                         for i, n in projects], "pagination": {"count": len(projects), "next": None}}


class VercelTests(unittest.TestCase):
    def test_last_success_does_not_prove_identity(self):
        report = run([route(6), route(7, app="prj_X"), route(8, app="prj_Y"),
                      route(9, teamId="team_Two"), route(10, app="prj_A", scope="team"),
                      route(11, app="prj_B", env="preview"), item(12)])
        def get(team, ids):
            self.assertEqual((team, ids), ("team_One", ["prj_ABC", "prj_X", "prj_Y"]))
            return response(("prj_ABC", "example"), ("prj_Y", "different"))
        inventory.check_vercel(report, "team_One", get)
        self.assertEqual([r["holds"] for r in report["deliveries"]], [
            [], ["vercel-project-unconfirmed"], ["vercel-project-renamed"],
            ["vercel-scope-unconfirmed"], ["vercel-scope-unconfirmed"],
            ["vercel-scope-unconfirmed"], []])
        self.assertEqual(groups(report)[1], {uid(n) for n in range(7, 12)})
        self.assertNotIn("SYNTHETIC", json.dumps(report))
        self.assertNotIn("different", json.dumps(report))

    def test_receipt_never_lifts_a_hold_or_allows_a_second_writer(self):
        report = run([route(6) | {"isAutoSyncEnabled": False}, route(7)])
        def get(team, ids):
            self.assertEqual(ids, ["prj_ABC"])
            return response(("prj_ABC", "example"))
        inventory.check_vercel(report, "team_One", get)
        self.assertEqual(report["deliveries"][0]["holds"], ["paused"])
        self.assertEqual(groups(report)[1], {uid(6), uid(7)})

    def test_fail_closed_on_partial_wrong_team_or_duplicate_replies(self):
        one = ("prj_ABC", "example")
        wrong = response(one)
        wrong["projects"][0]["accountId"] = "team_Two"
        for reply in [wrong, response(one, one), response(("prj_Z", "example")),
                      response(one) | {"pagination": {"count": 1, "next": 123}},
                      response(one) | {"pagination": {"count": 2, "next": None}},
                      {"projects": []}, {"error": "SYNTHETIC"}]:
            with self.assertRaises(ValueError):
                inventory.check_vercel(run([route(6)]), "team_One", lambda *_: reply)

    def test_only_explicitly_scoped_ids_reach_the_cli(self):
        def never(*args):
            self.fail("unexpected API call")
        for team in ("--token", "team_A&scope=other", "team_Two", "team_"):
            with self.assertRaises(ValueError):
                inventory.check_vercel(run([route(6)]), team, never)
        for project_id in ("prj_a?b=c", "prj_X,prj_Y", "../other", "prj_"):
            with self.assertRaises(ValueError):
                inventory.check_vercel(run([route(6, app=project_id)]), "team_One", never)

    def test_batching_and_no_persisted_provider_objects(self):
        report = run([route(n, app="prj_" + str(n)) for n in range(10, 111)])
        calls = []
        def get(team, ids):
            calls.append(len(ids))
            return response(*[(i, "example") for i in ids])
        inventory.check_vercel(report, "team_One", get)
        self.assertEqual(calls, [100, 1])
        self.assertFalse(groups(report)[1])

    def test_incomplete_second_page_leaves_no_report_or_credential_in_output(self):
        report = run([route(n, app="prj_" + str(n)) for n in range(10, 111)])
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "report.json"
            console = io.StringIO()
            args = ["inventory", "--org", "demo", "--vercel-team", "team_One", "--out", str(path)]
            with patch("sys.argv", args), patch("inventory.discover", return_value=report), \
                    patch("inventory.vercel_projects", side_effect=[response(), OSError("SYNTHETIC")]), \
                    contextlib.redirect_stdout(console), self.assertRaises(SystemExit) as error:
                inventory.main()
            self.assertNotIn("SYNTHETIC", str(error.exception))
            self.assertFalse(console.getvalue())
            self.assertFalse(path.exists())

    def test_temporary_cwd_and_read_only_command(self):
        with patch("inventory.shutil.which", return_value="/usr/bin/vercel"), \
             patch("inventory.subprocess.run", return_value=CompletedProcess(
                 [], 0, stdout=json.dumps(response()).encode())) as cmd:
            inventory.check_vercel(run([route(6)]), "team_One", inventory.vercel_projects)
        self.assertEqual(cmd.call_args.args[0], [
            "/usr/bin/vercel", "api", "/v10/projects?limit=100&ids=prj_ABC",
            "--scope", "team_One", "--non-interactive", "--raw", "--method", "GET"])
        self.assertIsNotNone(cmd.call_args.kwargs["cwd"])
