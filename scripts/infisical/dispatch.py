"""Offline failure injection only. All identities, permissions and versions are fixtures."""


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


def reserve(db, target, generation, version, now):
    """Commit the uncertainty before dispatch. No automatic retry or release."""
    with db:
        result = db.execute("""
            INSERT INTO indeterminate(target, version)
            SELECT target, version FROM approvals
            WHERE target=? AND generation=? AND version=? AND expires>? AND active=1
            ON CONFLICT(target) DO NOTHING
        """, (target, generation, version, now))
        return result.rowcount == 1
