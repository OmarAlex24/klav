"""Only synthetic metadata. The tests do not call the CLI or network."""
import contextlib
import io
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import inventory


def uid(n):
    return str(uuid.UUID(int=n))


def project():
    return {"orgId": uid(1), "id": uid(2), "name": "example", "environments": [
        {"id": uid(3), "slug": "prod"}, {"id": uid(4), "slug": "staging"}]}


def item(n=6, env=0):
    return {"id": uid(n), "projectId": uid(2), "folderId": uid(5),
            "folder": {"id": uid(5), "path": "/backend"},
            "environment": project()["environments"][env], "connectionId": uid(8),
            "name": "route", "isAutoSyncEnabled": True, "syncStatus": "succeeded",
            "destination": "northflank", "syncOptions": {"disableSecretDeletion": True},
            "destinationConfig": {"projectId": "example", "secretGroupId": "group"},
            "lastSyncMessage": "OMIT",
            "description": "OMIT"}


def run(syncs, rotations=None):
    def query(path, pid):
        if path == "v1/secret-syncs":
            return {"secretSyncs": syncs}
        return {"secretRotations": rotations or []}
    return inventory.inventory([project()], query)


class InventoryTests(unittest.TestCase):
    def test_conflicting_staging_stays_paused_even_after_success(self):
        paused = item(7, 1)
        paused["isAutoSyncEnabled"] = False
        paused["destinationConfig"]["secretGroupId"] = "staging"
        deliveries = run([paused, item()])["deliveries"]
        self.assertTrue(all("shared-northflank-project" in r["holds"] for r in deliveries))
        self.assertEqual([r["automatic"] for r in deliveries], [True, False])
        self.assertIn("paused", deliveries[1]["holds"])

    def test_fanout_and_destination_fields(self):
        targets = {
            "railway": dict(projectId="p", projectName="project", environmentId="e",
                            environmentName="production"),
            "github": dict(owner="myorg", repo="repo", scope="repository", secretType="actions"),
            "vercel": dict(teamId="t", app="a", appName="website", env="production", scope="team"),
            "cloudflare-workers": dict(scriptId="worker"),
        }
        deliveries = run([item(i) | dict(destination=d, destinationConfig=cfg)
                          for i, (d, cfg) in enumerate(targets.items(), 20)])["deliveries"]
        self.assertEqual(len(deliveries), 4)
        self.assertTrue(all(r["source"] == deliveries[0]["source"] for r in deliveries))
        for r in deliveries:
            self.assertEqual(r["target"], targets[r["destination"]])
        self.assertIn("confirm-worker-account", deliveries[-1]["holds"])

    def test_omits_arbitrary_fields_and_credential_material(self):
        rotation = item(9) | dict(type="open-router-api-key", rotationStatus="success",
            nextRotationAt="2027-01-01T04:00:00Z", isAutoRotationEnabled=True,
            parameters={"adminKey": "OMIT"}, secretsMapping={"arbitrary": "OMIT"})
        entry = item()
        entry["destinationConfig"]["unknown"] = "OMIT"
        result = run([entry], [rotation])
        self.assertIn("unknown-destination-fields", result["deliveries"][0]["holds"])
        self.assertNotIn("OMIT", json.dumps(result))
        self.assertEqual(result["rotations"][0]["nextRotationAt"], "2027-01-01T04:00:00+00:00")

    def test_rejects_cross_project_wrong_environment_and_duplicate_records(self):
        for changed in (dict(projectId=uid(9)), dict(environment={"slug":"prod","id":uid(4)}),
                        dict(folderId=uid(10)), dict(isAutoSyncEnabled=1), dict(name="a\nb"),
                        dict(folder={"id": uid(5), "path": "/../backend"})):
            with self.assertRaises(ValueError):
                run([item() | changed])
        with self.assertRaises(ValueError):
            run([item(), item()])
        with self.assertRaises(ValueError):
            inventory.inventory([project(), project() | dict(orgId=uid(9))], None)

    def test_incomplete_or_unrecognized_destinations(self):
        changed = item() | dict(includeAllSubFolders=True, syncStatus="failed",
                                destinationConfig={}, syncOptions={})
        holds = run([changed])["deliveries"][0]["holds"]
        self.assertEqual(set(holds), {"last-delivery-unconfirmed", "review-deletion",
            "review-subfolders", "missing-projectId", "missing-secretGroupId"})
        other = item() | dict(destination="unknown")
        self.assertIn("unsupported-destination", run([other])["deliveries"][0]["holds"])

    def test_duplicate_json_keys_and_partial_results(self):
        with self.assertRaises(ValueError):
            inventory.read_json(b'{"secretSyncs":[],"secretSyncs":[]}')
        with self.assertRaises(ValueError):
            inventory.rows({"secretSyncs": [], "hasMore": True}, "secretSyncs")

    def test_report_is_private_and_refuses_replacement(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "out")
            with patch("sys.argv", ["inventory", "--org", "demo", "--out", str(path)]), \
                    patch.object(inventory, "discover", return_value=run([item()])), \
                    contextlib.redirect_stdout(io.StringIO()):
                inventory.main()
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
                with self.assertRaises(SystemExit):
                    inventory.main()

    def test_error_cannot_echo_remote_body_or_create_partial_report(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "out")
            with patch("sys.argv", ["inventory", "--org", "demo", "--out", str(path)]), \
                    patch.object(inventory, "discover", side_effect=ValueError("OMIT")), \
                    self.assertRaises(SystemExit) as error:
                inventory.main()
            self.assertNotIn("OMIT", str(error.exception))
            self.assertFalse(path.exists())

    def test_refuses_redirects_without_reading_the_reply(self):
        with patch("http.client.HTTPSConnection") as connect:
            handle = connect.return_value
            handle.getresponse.return_value.status = 302
            with self.assertRaises(ValueError):
                inventory.fetch("fake", "v1/secret-syncs", uid(2))
            self.assertEqual(connect.call_args.args, ("app.infisical.com",))
            self.assertEqual(handle.request.call_args.args[0], "GET")
            handle.getresponse.return_value.read.assert_not_called()
            handle.close.assert_called_once()
