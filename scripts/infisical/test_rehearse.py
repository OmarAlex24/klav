"""A local fake, including lost acknowledgements, cold starts and rollbacks."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import io
import sqlite3
import subprocess
import tempfile
from threading import Barrier
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from rehearse import (Conflict, LocalDestination, Unconfirmed, check_consumer,
                      deliver, groups, main, online, rehearse, delayed_arrival)
from dispatch import provision, reserve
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
            "revoked": 3, "consumerStarts": 4, "offlinePreserved": 3, "liveWrites": 0, "indeterminateBlocked": 3})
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

    def test_absence_timeout_and_old_answers_leave_the_verified_version_in_place(self):
        provision(self.db, ["a"], expires=10)
        seen = []
        def disconnected(challenge):
            self.assertFalse(self.db.in_transaction)
            seen.append(challenge)
            raise TimeoutError

        with contextlib.closing(sqlite3.connect(self.path)) as standby:
            for confirm in [None, disconnected, lambda _: seen[0], lambda _: None,
                            lambda c: c._replace(target="b"),
                            lambda c: c._replace(generation=1),
                            lambda c: c._replace(version=1)]:
                self.assertFalse(reserve(standby, "a", 0, 2, confirm=confirm, clock=lambda: 2))
                self.assertEqual(self.db.execute("SELECT * FROM indeterminate").fetchall(), [])
                self.assertEqual(self.db.execute("SELECT * FROM unconditional").fetchall(),
                                 [("a", 1)])
        # Reconnecting alone has no side effect. A fresh decision is required.
        self.assertTrue(reserve(self.db, "a", 0, 2, confirm=lambda c: c, clock=lambda: 3))
        self.assertFalse(reserve(self.db, "a", 1, 1, confirm=lambda c: c, clock=lambda: 4))

    def test_no_prompt_for_blocked_expired_or_unapproved_changes(self):
        provision(self.db, ["a", "b"], expires=10)
        confirm = Mock(side_effect=online)
        self.assertFalse(reserve(self.db, "a", 0, 1, confirm=confirm, clock=lambda: 2))
        self.assertFalse(reserve(self.db, "b", 0, 2, confirm=confirm, clock=lambda: 10))
        self.assertTrue(reserve(self.db, "a", 0, 2, confirm=confirm, clock=lambda: 3))
        self.assertFalse(reserve(self.db, "a", 1, 1, confirm=confirm, clock=lambda: 4))
        confirm.assert_called_once()

    def test_expiry_and_withdrawal_during_confirmation_stop_the_send(self):
        provision(self.db, ["a", "b"], expires=10)
        ticks = [2]
        def elapsed(challenge):
            ticks[0] = 10
            return challenge

        def withdraw(challenge):
            with contextlib.closing(sqlite3.connect(self.path, timeout=0)) as device, device:
                device.execute("UPDATE approvals SET active=0 WHERE target='b'")
            return challenge

        self.assertFalse(reserve(self.db, "a", 0, 2, confirm=elapsed, clock=lambda: ticks[0]))
        self.assertFalse(reserve(self.db, "b", 0, 2, confirm=withdraw, clock=lambda: 3))
        self.assertEqual(self.db.execute("SELECT * FROM indeterminate").fetchall(), [])

    def test_late_unconditional_write_stays_blocked_across_restart(self):
        self.assertEqual(delayed_arrival(self.db, self.path, ["a", "b"]), 2)
        with contextlib.closing(sqlite3.connect(self.path)) as standby:
            self.assertFalse(reserve(standby, "a", 0, 2, confirm=online, clock=lambda: 3))
            self.assertFalse(reserve(standby, "b", 1, 1, confirm=online, clock=lambda: 3))

    def test_conditional_replay_never_sends_to_an_unconditional_store(self):
        store = Mock(conditional=False)
        store.read.return_value = (0, 1)
        with self.assertRaises(Unconfirmed):
            deliver(store, "a", (0, 1), 2)
        store.publish.assert_not_called()

    def test_only_one_writer_can_dispatch_even_with_an_active_standby(self):
        provision(self.db, ["a"], expires=10)
        start = Barrier(2, timeout=5)
        def compete(_):
            with contextlib.closing(sqlite3.connect(self.path)) as db:
                start.wait()
                return reserve(db, "a", 0, 2, confirm=online, clock=lambda: 1)
        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sorted(workers.map(compete, range(2))), [False, True])

    def test_expiry_revocation_and_exact_scope_checked_before_dispatch(self):
        provision(self.db, ["a", "b", "expired"], expires=3)
        for args in [("a", 1, 2), ("a", 0, 1), ("a", 0, 3), ("c", 0, 2)]:
            self.assertFalse(reserve(self.db, *args, confirm=online, clock=lambda: 1))
        self.assertTrue(reserve(self.db, "a", 0, 2, confirm=online, clock=lambda: 2))
        with self.db:
            self.db.execute("UPDATE approvals SET active=0 WHERE target='b'")
        self.assertFalse(reserve(self.db, "b", 0, 2, confirm=online, clock=lambda: 2))
        self.assertFalse(reserve(self.db, "expired", 0, 2, confirm=online, clock=lambda: 3))
