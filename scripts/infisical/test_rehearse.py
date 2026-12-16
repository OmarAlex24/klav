"""A local fake, including lost acknowledgements, cold starts and rollbacks."""
import contextlib
import io
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rehearse import (Conflict, LocalDestination, Unconfirmed, check_consumer,
                      deliver, groups, main, rehearse)
from test_inventory import item, run, uid


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name).resolve() / "test.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)

    def test_cold_starts_after_partial_update_and_rollback(self):
        routes = [item(n) for n in range(7, 11)]
        for i, route in enumerate(routes):
            route["destinationConfig"]["secretGroupId"] = f"group-{i}"
        routes[-1]["isAutoSyncEnabled"] = False
        result = rehearse(run(routes), self.db, self.path)
        self.assertEqual(result, {"mode": "isolated", "sources": 1, "destinations": 3,
            "held": 1, "largestFanout": 3, "replayed": 3, "updates": 3, "rollbacks": 3,
            "revoked": 3, "consumerStarts": 3, "liveWrites": 0})
        self.assertEqual(self.db.execute("SELECT count(*) FROM changes").fetchone(), (6,))
        self.assertIsNone(self.db.execute("SELECT * FROM deployed WHERE target=?",
                                          (uid(10),)).fetchone())

    def test_single_destination_loses_first_request_then_second_reply(self):
        self.assertEqual(rehearse(run([item()]), self.db, self.path)["updates"], 1)

    def test_source_identity_and_hold(self):
        variants = [item(11), item(12), item(13)]
        variants[1]["folder"]["id"] = variants[1]["folderId"] = uid(14)
        variants[1]["destinationConfig"]["secretGroupId"] = "second"
        variants[2]["destination"] = "unsupported"
        groups_found, held = groups(run(variants))
        self.assertEqual(len(groups_found), 2)
        self.assertEqual(held, {uid(13)})

    def test_paused_writer_on_same_target_blocks_both(self):
        other = item(15)
        other["isAutoSyncEnabled"] = False
        other["connectionId"] = uid(17)
        other["destinationConfig"]["secretGroupId"] = "GROUP"
        self.assertEqual(groups(run([item(), other])), ({}, {uid(6), uid(15)}))

    def test_damaged_report_does_not_authorize_a_rehearsal(self):
        report = run([item()])
        report["deliveries"][0]["automatic"] = "yes"
        with self.assertRaises(ValueError):
            groups(report)
        report = run([item()])
        report["deliveries"] *= 2
        with self.assertRaises(ValueError):
            groups(report)
        report = run([item()])
        report["deliveries"][0]["source"]["projectId"] = uid(555)
        with self.assertRaises(ValueError):
            groups(report)
        report = run([item()])
        report["deliveries"][0]["holds"].append("hold")
        with self.assertRaises(ValueError):
            rehearse(report, self.db, self.path)

    def test_lost_reply_and_unavailable_read_never_double_write(self):
        store = LocalDestination(self.db)
        store.provision("a")
        store.after_commit.add("a")
        read = store.read
        def fail_second_read(t):
            result = read(t)
            if result[0] == 1:
                raise Unconfirmed
            return result
        with patch.object(store, "read", side_effect=fail_second_read):
            with self.assertRaises(Unconfirmed):
                deliver(store, "a", (0, 1), 2)
        self.assertEqual(deliver(store, "a", (0, 1), 2), "already-applied")
        self.assertEqual(self.db.execute("SELECT count(*) FROM changes").fetchone(), (1,))

    def test_stale_rollback_and_revocation_race_blocked_at_write(self):
        store = LocalDestination(self.db)
        store.provision("a")
        self.assertEqual(deliver(store, "a", (0, 1), 2), "applied")
        store.publish("a", (1, 2), 3)
        with self.assertRaises(Conflict):
            deliver(store, "a", (1, 2), 1)
        store.revoke("a")
        with self.assertRaises(Conflict):
            store.publish("a", (2, 3), 1)
        self.assertEqual(store.read("a"), (2, 3))

    def test_cold_consumer_detects_lost_local_override(self):
        store = LocalDestination(self.db)
        store.provision("a")
        with self.db:
            self.db.execute("UPDATE deployed SET local_override='lost'")
        with self.assertRaises(subprocess.CalledProcessError):
            check_consumer(self.path, (0, 1), 1)

    def test_bad_input_never_echoed(self):
        path = self.path.with_name("private")
        path.write_text('{"v":"DO-NOT-PRINT", "v": 1}')
        out = io.StringIO()
        with patch("sys.argv", ["rehearse", str(path)]), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out), self.assertRaises(SystemExit) as error:
            main()
        self.assertNotIn("DO-NOT-PRINT", str(error.exception))
        self.assertNotIn(str(path), str(error.exception))
        self.assertEqual(out.getvalue(), "")
