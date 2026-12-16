"""Synthetic Northflank metadata. No live credentials or provider requests."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import inventory
from rehearse import groups
from test_inventory import item, run, uid

PROJECT = "a" * 24
SERVICE = "b" * 24
JOB = "c" * 24


def group(name, *objects, **changes):
    return dict(projectId="example", id=name, type="secret", secretType="environment",
                description="OMIT", priority=10, restrictions=dict(
                    restricted=True, nfObjects=[dict(type=t, id=i) for t, i in objects],
                    tags=[], stageIds=[])) | changes


def fixture():
    return dict(projects=[dict(id="example", uid=PROJECT, lifecycleStatus="created")],
                services=[dict(id="api", uid=SERVICE, projectId="example", description="OMIT")],
                jobs=[dict(id="api", uid=JOB, projectId="example")],
                secrets=[group("group", ("service", "api")), group("other", ("job", "api")),
                         group("shared", restrictions=dict(restricted=False, tags=[], stageIds=[]))])


class NorthflankTests(unittest.TestCase):
    def review(self, data, entries=None):
        report = run([item()] if entries is None else entries)
        inventory.check_northflank(report, [PROJECT], lambda k, p: {k: data[k]})
        return report

    def test_distinguishes_services_and_jobs_and_includes_other_groups(self):
        data = fixture()
        row, = self.review(data)["deliveries"]
        self.assertEqual(row["holds"], [])
        evidence = row["northflankCheck"]
        self.assertEqual(evidence["projectUid"], PROJECT)
        self.assertEqual(evidence["consumers"], [
            dict(type="service", id="api", uid=SERVICE, otherGroups=["shared"])])
        self.assertNotIn("OMIT", json.dumps(row))
        data["secrets"][0]["restrictions"]["restricted"] = False
        row, = self.review(data)["deliveries"]
        self.assertFalse(row["northflankCheck"]["restricted"])
        self.assertEqual([x["type"] for x in row["northflankCheck"]["consumers"]], ["job", "service"])
        self.assertEqual(row["northflankCheck"]["consumers"][0]["otherGroups"], ["other", "shared"])

    def test_empty_group_cannot_clear_a_pause_or_cross_environment_hold(self):
        paused = item(7, 1) | dict(isAutoSyncEnabled=False,
            destinationConfig=dict(projectId="example", secretGroupId="staging"))
        data = fixture()
        data["secrets"].append(group("staging"))
        report = self.review(data, [item(), paused])
        active, stopped = report["deliveries"]
        self.assertIn("shared-northflank-project", active["holds"])
        self.assertTrue({"northflank-no-consumers", "paused"} <= set(stopped["holds"]))
        self.assertEqual(stopped["northflankCheck"]["consumers"], [])
        self.assertEqual(groups(report), ({}, {uid(6), uid(7)}))
        # Older snapshots could lack a hold. Never trust a modified list.
        active["holds"].clear()
        self.assertEqual(groups(report), ({}, {uid(6), uid(7)}))

    def test_selectors_stale_resources_and_unknown_fields_never_guess_access(self):
        for override in (dict(tags=["OMIT"]), dict(stageIds=["OMIT"]), dict(branch="OMIT"),
                         dict(nfObjects=[dict(type="service", id="gone")]),
                         dict(nfObjects=[dict(type="job", id="api", condition="OMIT")])):
            data = fixture()
            data["secrets"][1]["restrictions"].update(override)
            report = self.review(data)
            self.assertEqual(groups(report), ({}, {uid(6)}))
            self.assertNotIn("OMIT", json.dumps(report))
            self.assertNotIn("northflankCheck", report["deliveries"][0])

    def test_does_not_accept_a_similarly_named_group_or_a_config(self):
        for change in (dict(id="recreated", name="group"), dict(type="config")):
            data = fixture()
            data["secrets"][0].update(change)
            self.assertEqual(groups(self.review(data)), ({}, {uid(6)}))

    def test_pins_uid_before_and_after_read_and_never_queries_an_unselected_project(self):
        calls = []
        data = fixture()
        def listing(kind, project):
            calls.append((kind, project))
            if calls.count(("projects", None)) == 2:
                data["projects"][0]["uid"] = "d" * 24
            return {kind: data[kind]}
        other = item(7) | dict(destinationConfig=dict(projectId="other", secretGroupId="group"))
        with self.assertRaises(ValueError):
            inventory.check_northflank(run([item(), other]), [PROJECT], listing)
        self.assertNotIn("other", {p for _, p in calls})
        self.assertEqual(calls.count(("projects", None)), 2)
        self.assertEqual(groups(self.review(fixture(), [item(), other]))[1], {uid(7)})

    def test_incomplete_or_ambiguous_replies_abort_before_a_report(self):
        for kind in ("projects", "jobs", "services", "secrets"):
            data = fixture()
            data[kind].append(data[kind][0].copy())
            with self.assertRaises(ValueError):
                self.review(data)
        for patch_row in (dict(projectId="foreign"), dict(uid="")):
            data = fixture()
            data["jobs"][0].update(patch_row)
            with self.assertRaises(ValueError):
                self.review(data)
        with self.assertRaises(ValueError):
            inventory.check_northflank(run([item()]), [PROJECT],
                lambda k, p: {k: fixture()[k], "nextCursor": "more"})
        for pins in ([PROJECT, PROJECT], ["wrong"], ["d" * 24]):
            with self.assertRaises(ValueError):
                inventory.check_northflank(run([item()]), pins, lambda k, p: {k: fixture()[k]})

    def test_only_metadata_lists_in_an_empty_directory(self):
        def cli(args, **opts):
            self.assertEqual(args[1:3], ["list", "secrets"])
            self.assertIn("--loadAll", args)
            self.assertIn("--noDefaults", args)
            self.assertEqual(args[args.index("--projectId")+1], "example")
            self.assertEqual(os.listdir(opts["cwd"]), [])
            self.assertNotIn("NORTHFLANK_API_TOKEN", opts["env"])
            self.assertEqual(opts["stderr"], subprocess.DEVNULL)
            return subprocess.CompletedProcess(args, 0, b'{"secrets":[]}')
        with patch("shutil.which", return_value="/bin/northflank"), \
                patch("subprocess.run", side_effect=cli) as command, \
                patch.dict(os.environ, NORTHFLANK_API_TOKEN="OMIT"):
            self.assertEqual(inventory.northflank_list("secrets", "example"), {"secrets": []})
            for kind, project in (("secret", "example"), ("jobs", "--help"), ("secrets", "../a")):
                with self.assertRaises(ValueError):
                    inventory.northflank_list(kind, project)
            command.assert_called_once()

    def test_cli_failure_keeps_private_input_and_response_out_of_logs(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "no-report"
            out = io.StringIO()
            with patch("sys.argv", ["inventory", "--org", "OMIT", "--out", str(dest),
                                    "--northflank-project", PROJECT]), \
                    patch("inventory.discover", return_value=run([item()])), \
                    patch("inventory.northflank_list", side_effect=ValueError("OMIT")), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                    self.assertRaises(SystemExit) as error:
                inventory.main()
            self.assertFalse(dest.exists())
            self.assertNotIn("OMIT", str(error.exception) + out.getvalue())
