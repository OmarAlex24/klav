-- The Postgres credential proxy and the sealed-blob route (ADR 0052 §9.6,
-- §10, layer 14).
--
-- `accounts.pg_guard_at`: when the person turned the account's `pg_guard`
-- switch on (Unix ms); NULL while it is off, the default for every account,
-- old or new. Only `POST /v1/account/pg-guard` sets it, and nothing clears
-- it. While it is NULL the server refuses the `pg_*` claims and grants with
-- a Postgres profile or SQL rules with `400 pg_guard_off`, and every other
-- answer stays what it was.
ALTER TABLE accounts ADD COLUMN pg_guard_at INTEGER;

-- A pending approval that waits for a sealed blob (the generic form of ADR
-- 0041 §5.3's route, `PUT /v1/agent/approvals/{id}/sealed`):
--
-- * `sealed_kind`: the blob kind the approval needs (`0x29` for a Postgres
--   statement), or NULL for every approval that needs none, which is every
--   approval asked before this migration. While it is set and
--   `sealed_at` is NULL the approval is hidden from the person's devices
--   and not notified.
-- * `sealed_at`: when the agent uploaded it (Unix ms). Set once; it stays
--   after the blob is deleted, so a decided approval stays listed.
-- * `sealed_blob`: the blob, opaque to the server (HPKE to the account).
--   Deleted when the approval is decided or expires, or by the periodic
--   purge for one that expired unread.
ALTER TABLE approvals ADD COLUMN sealed_kind INTEGER;
ALTER TABLE approvals ADD COLUMN sealed_at INTEGER;
ALTER TABLE approvals ADD COLUMN sealed_blob BLOB;
CREATE INDEX approvals_sealed_blob ON approvals (expires_at) WHERE sealed_blob IS NOT NULL;
