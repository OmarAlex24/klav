"""Exercise a migration in private local storage. No credentials or external clients."""
import argparse
import collections
import json
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from dispatch import provision, reserve
from inventory import (MAX_REPLY, REPORT_VERSION, SCOPE, flag, identifier, label,
                       read_json, require, scope_hold, shared_northflank_routes, worker_confirmed)

# Only synthetic versions ever enter the destination. Real values and provider
# URLs are intentionally absent from both the input contract and the transport.
FIRST, SECOND = 1, 2


class Conflict(Exception):
    pass


class Unconfirmed(Exception):
    pass


class LocalDestination:
    """One isolated database per rehearsal. Simulate both sides of a lost reply."""

    conditional = True

    def __init__(self, db):
        self.db = db
        db.executescript("""
          CREATE TABLE deployed (target TEXT PRIMARY KEY, generation INTEGER, version INTEGER,
                                 local_override TEXT NOT NULL DEFAULT 'preserve',
                                 enabled INTEGER NOT NULL DEFAULT 1);
          CREATE TABLE changes (target TEXT, generation INTEGER, version INTEGER,
                                PRIMARY KEY (target, generation));
        """)
        self.unreadable = set()
        self.before_commit = set()
        self.after_commit = set()

    def provision(self, target):
        self.db.execute("INSERT INTO deployed(target,generation,version) VALUES (?,0,?)",
                        (target, FIRST))

    def revoke(self, target):
        with self.db:
            self.db.execute("UPDATE deployed SET enabled=0 WHERE target=?", (target,))

    def read(self, target):
        if target in self.unreadable:
            raise Unconfirmed
        return self.db.execute(
            "SELECT generation, version FROM deployed WHERE target=?", (target,)).fetchone()

    def publish(self, target, expected, version):
        if target in self.before_commit:
            self.before_commit.remove(target)
            raise TimeoutError
        generation, previous = expected
        with self.db:
            updated = self.db.execute(
                "UPDATE deployed SET generation=generation+1,version=? "
                "WHERE target=? AND generation=? AND version=? AND enabled=1",
                (version, target, generation, previous))
            if updated.rowcount != 1:
                raise Conflict
            self.db.execute("INSERT INTO changes VALUES (?,?,?)",
                            (target, generation + 1, version))
        if target in self.after_commit:
            self.after_commit.remove(target)
            raise TimeoutError


def deliver(store, target, expected, version):
    """Reconcile only when the destination enforces a generation at write time."""
    if getattr(store, "conditional", False) is not True:
        raise Unconfirmed
    goal = (expected[0] + 1, version)
    initial = store.read(target)
    if initial == goal:
        return "already-applied"
    if initial != expected:
        raise Conflict
    try:
        store.publish(target, expected, version)
    except TimeoutError:
        pass
    current = store.read(target)
    if current == goal:
        return "applied"
    if current == expected:
        return "unchanged"
    raise Conflict


def online(challenge):
    """A trusted fixture answering only this attempt."""
    return challenge


def delayed_arrival(db, path, targets):
    """Model a second provider which never checks the expected generation."""
    provision(db, targets, expires=10)
    # There is a valid approval but no trusted device can confirm it now.
    # Even a restarted consumer must see the last verified version.
    for target in targets:
        require(not reserve(db, target, 0, SECOND, confirm=None, clock=lambda: 0))
    require(db.execute("SELECT count(*) FROM indeterminate").fetchone() == (0,))
    check_consumer(path, (0, FIRST), len(targets), unconditional=True)

    # A separate explicit attempt with a fresh confirmation.
    for target in targets:
        require(reserve(db, target, 0, SECOND, confirm=online, clock=lambda: 1))
    # The reply was lost. A fresh worker can still read the old version.
    with closing(sqlite3.connect(path)) as standby:
        def observed(target):
            return standby.execute("SELECT version FROM unconditional WHERE target=?",
                                   (target,)).fetchone()[0]

        for target in targets:
            require(observed(target) == FIRST)
            require(not reserve(standby, target, 0, SECOND, confirm=online, clock=lambda: 2))
            require(not reserve(standby, target, 1, FIRST, confirm=online, clock=lambda: 2))

        # The original requests arrive after the read. This target ignores
        # generations. Seeing the new value alone cannot resolve the incident.
        with db:
            db.execute("UPDATE unconditional SET version=(SELECT version FROM indeterminate "
                       "WHERE target=unconditional.target)")
        for target in targets:
            require(observed(target) == SECOND)
            require(not reserve(standby, target, 1, FIRST, confirm=online, clock=lambda: 3))
    return len(targets)


def groups(report):
    require(type(report["version"]) is int and report["version"] == REPORT_VERSION)
    org = identifier(report["organizationId"])
    ids = {identifier(p["id"]): {label(e) for e in p["environments"]}
           for p in report["projects"]}
    require(ids and len(ids) == len(report["projects"]))
    by_source = collections.defaultdict(list)
    held = {identifier(key) for key in shared_northflank_routes(report["deliveries"])}
    seen = set()
    # Never model two different writers as independent if they could refer
    # to the same remote target. This is conservative across connections.
    writers = collections.defaultdict(list)
    for route in report["deliveries"]:
        target = identifier(route["id"])
        require(target not in seen)
        seen.add(target)
        src = route["source"]
        source = (org, identifier(src["projectId"]), identifier(src["environmentId"]),
                  identifier(src["folderId"]))
        require(source[1] in ids and label(src["environment"]) in ids[source[1]])
        require(type(route["holds"]) is list)
        provider = label(route["destination"])
        scope = route["target"]
        if provider in SCOPE:
            key = tuple(label(scope[k]).casefold() for k in SCOPE[provider]
                        if k in scope and not k.endswith("Name"))
            writers[(provider, key)].append(target)
        if (not flag(route["automatic"]) or route["holds"] or scope_hold(provider, scope)
                or (provider == "cloudflare-workers" and not worker_confirmed(route))
                or src["environment"].casefold() not in ("prod", "production")
                or not all(scope.get(k) for k in SCOPE[provider])):
            held.add(target)
        else:
            by_source[source].append(target)
    for connections in writers.values():
        if len(connections) > 1:
            held.update(connections)
    active = {source: [t for t in targets if t not in held]
              for source, targets in by_source.items()}
    return {key: value for key, value in active.items() if value}, held


def check_consumer(path, expected, count, *, unconditional=False):
    # Start a new process without inherited credentials or provider clients.
    # It sees only the synthetic table through a read-only database connection.
    probe = """
import sqlite3, sys
with sqlite3.connect(sys.argv[1], uri=True) as db:
    if sys.argv[5] == "unconditional":
        total, matching = db.execute(
            "SELECT count(*),sum(version=?) FROM unconditional", (int(sys.argv[3]),)).fetchone()
    else:
        total, matching = db.execute(
            "SELECT count(*),sum(generation=? AND version=? AND local_override='preserve') "
            "FROM deployed", tuple(map(int, sys.argv[2:4]))).fetchone()
sys.exit(0 if total == matching == int(sys.argv[4]) else 1)
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", probe, path.as_uri() + "?mode=ro",
                    *map(str, expected), str(count), "unconditional" if unconditional else "conditional"],
                   env={}, timeout=10, check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def rehearse(report, db, path):
    by_source, held = groups(report)
    store = LocalDestination(db)
    targets = [target for group in by_source.values() for target in group]
    require(targets)
    for target in targets:
        store.provision(target)
    db.commit()
    check_consumer(path, (0, FIRST), len(targets))

    # Inject a failure at the last target of the largest group. A replay of
    # that source must leave the first destinations alone.
    largest = max(by_source.values(), key=len)
    store.before_commit.add(largest[-1])
    store.after_commit.add(largest[0])
    for group in by_source.values():
        for target in group:
            outcome = deliver(store, target, (0, FIRST), SECOND)
            require((outcome == "unchanged") == (target == largest[-1]))
    for target in largest:
        outcome = deliver(store, target, (0, FIRST), SECOND)
        require(outcome == ("applied" if target == largest[-1] else "already-applied"))

    # Lose a read and verify the complete generation from a cold start.
    store.unreadable.add(largest[0])
    try:
        deliver(store, largest[0], (0, FIRST), SECOND)
    except Unconfirmed:
        store.unreadable.clear()
    else:
        raise Conflict
    require(all(store.read(t) == (1, SECOND) for t in targets))
    check_consumer(path, (1, SECOND), len(targets))
    for target in targets:
        require(deliver(store, target, (1, SECOND), FIRST) == "applied")
    require(all(store.read(t) == (2, FIRST) for t in targets))
    check_consumer(path, (2, FIRST), len(targets))
    for target in targets:
        store.revoke(target)
        try:
            deliver(store, target, (2, FIRST), SECOND)
        except Conflict:
            continue
        raise Conflict
    require(all(store.read(t) is None for t in held))
    writes, = db.execute("SELECT count(*) FROM changes").fetchone()
    require(writes == 2 * len(targets))
    blocked = delayed_arrival(db, path, targets)
    return {"mode": "isolated", "sources": len(by_source), "destinations": len(targets),
            "held": len(held), "largestFanout": len(largest), "replayed": len(largest),
            "updates": len(targets), "rollbacks": len(targets), "revoked": len(targets),
            "consumerStarts": 4, "liveWrites": 0, "offlinePreserved": len(targets),
            "indeterminateBlocked": blocked}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", help="Private report from inventory.py")
    args = parser.parse_args()
    try:
        with open(args.report, "rb") as file:
            report = read_json(file.read(MAX_REPLY + 1))
        with tempfile.TemporaryDirectory() as root:
            path = Path(root).resolve() / "isolated.db"
            with closing(sqlite3.connect(path)) as db:
                result = rehearse(report, db, path)
        print(json.dumps(result))
    except (Conflict, Unconfirmed, sqlite3.Error, TypeError, AttributeError, OSError,
            KeyError, RecursionError, ValueError, subprocess.SubprocessError):
        sys.exit("Rehearsal could not finish. Regenerate the inventory and review held connections.")


if __name__ == "__main__":
    main()
