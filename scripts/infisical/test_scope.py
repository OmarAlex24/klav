"""The local rehearsal must not broaden or silently change an imported target."""
import json
import unittest

import inventory
from rehearse import groups
from test_inventory import item, run, uid
from test_vercel import route, response


def railway(env):
    return item() | dict(destination="railway", destinationConfig=dict(
        projectId="project", projectName="Project", environmentId="ENV", environmentName=env))


class ScopeTests(unittest.TestCase):
    def test_source_production_never_makes_preview_or_staging_production(self):
        for entry in [route(6, env="preview"), route(6, env="development"),
                      route(6, scope="team"), railway("staging"), railway("prod-copy")]:
            with self.subTest(destination=entry["destination"]):
                report = run([entry])
                self.assertTrue(report["deliveries"][0]["holds"])
                self.assertEqual(groups(report)[1], {uid(6)})
                report["deliveries"][0]["holds"].clear()
                self.assertEqual(groups(report)[1], {uid(6)})

    def test_extra_selectors_hold_every_provider_without_recording_contents(self):
        for entry in (route(6), railway("production"), item(), item() | dict(
                destination="github", destinationConfig=dict(
                    owner="team", repo="repo", scope="repository", secretType="actions"))):
            entry["destinationConfig"]["branch"] = "OMIT"
            report = run([entry])
            self.assertIn("unknown-destination-fields", report["deliveries"][0]["holds"])
            self.assertNotIn("OMIT", json.dumps(report))
            self.assertEqual(groups(report)[1], {uid(6)})

    def test_worker_scope_extras_stay_held_without_a_lookup(self):
        entry = item() | dict(destination="cloudflare-workers",
                              destinationConfig=dict(scriptId="worker", preview="OMIT"))
        report = run([entry])
        self.assertIn("unknown-destination-fields", report["deliveries"][0]["holds"])
        self.assertNotIn("OMIT", json.dumps(report))

    def test_project_match_does_not_clear_a_branch_or_hide_a_competing_writer(self):
        report = run([route(6, gitBranch="OMIT"), route(7)])
        inventory.check_vercel(report, "team_One", lambda *_: response(("prj_ABC", "example")))
        self.assertIn("unknown-destination-fields", report["deliveries"][0]["holds"])
        self.assertEqual(groups(report), ({}, {uid(6), uid(7)}))

    def test_sensitive_is_metadata_not_part_of_the_writer_identity(self):
        report = run([route(6, sensitive=False), route(7, sensitive=True)])
        self.assertEqual([r["sensitive"] for r in report["deliveries"]], [False, True])
        self.assertTrue(all(not r["holds"] for r in report["deliveries"]))
        self.assertEqual(groups(report), ({}, {uid(6), uid(7)}))
        with self.assertRaises(ValueError):
            run([route(6, sensitive="false")])

    def test_unknown_scope_cannot_be_added_to_a_saved_report(self):
        report = run([railway("production")])
        self.assertFalse(groups(report)[1])
        report["deliveries"][0]["target"]["branch"] = "OMIT"
        self.assertEqual(groups(report)[1], {uid(6)})

    def test_reports_that_may_have_dropped_a_selector_require_a_new_inventory(self):
        for version in (1, True, 2.0, 3):
            with self.assertRaises(ValueError):
                groups(run([route(6)]) | {"version": version})
