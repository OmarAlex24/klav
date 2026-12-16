"""Offline failure injection only. All identities, permissions and versions are fixtures."""

from typing import NamedTuple


class Challenge(NamedTuple):
    target: str
    generation: int
    version: int
    attempt: object


def provision(db, targets, expires):
    # Two possible approvals per target. Even a separately approved rollback
    # cannot overtake a request with an unknown outcome.
    db.executescript("""
        CREATE TABLE approvals (
            target TEXT, generation INTEGER, version INTEGER, expires INTEGER,
            active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (target, generation)
        );
        CREATE TABLE indeterminate (target TEXT PRIMARY KEY, version INTEGER);
        CREATE TABLE unconditional (target TEXT PRIMARY KEY, version INTEGER);
    """)
    with db:
        db.executemany("INSERT INTO unconditional VALUES (?,1)", [(t,) for t in targets])
        db.executemany(
            "INSERT INTO approvals(target,generation,version,expires) VALUES (?,?,?,?)",
            [(t, g, v, expires) for t in targets for g, v in [(0, 2), (1, 1)]])


def reserve(db, target, generation, version, *, confirm, clock):
    """Commit the uncertainty before dispatch. No automatic retry or release."""
    # Skip unnecessary prompts. This read cannot authorize a send.
    eligible = """
        SELECT target, version FROM approvals
        WHERE target=? AND generation=? AND version=? AND expires>? AND active=1
        AND NOT EXISTS (SELECT 1 FROM indeterminate WHERE target=approvals.target)
    """
    if confirm is None or not db.execute(eligible, (target, generation, version, clock())).fetchone():
        return False
    # An object identity stands in for one round trip in this local fixture.
    # It cannot authenticate a device or travel over a network.
    challenge = Challenge(target, generation, version, object())
    try:
        answer = confirm(challenge)
    except (ConnectionError, TimeoutError):
        return False
    if not isinstance(answer, Challenge) or answer != challenge:
        return False

    # Hold no write lock while waiting. Read the clock and check the approval
    # again under the same lock as the reservation, even after a valid reply.
    with db:
        db.execute("BEGIN IMMEDIATE")
        result = db.execute("INSERT INTO indeterminate(target, version) " + eligible,
                            (target, generation, version, clock()))
        return result.rowcount == 1
