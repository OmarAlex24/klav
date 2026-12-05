-- Device-link relay slots (ADR 0029): single-use, five-minute slots whose
-- sealed payload the server cannot open. The payload blob is nulled when the
-- new device collects it; the row lives until its expiry so `login/finish`
-- can attach the provenance once, and the purge deletes it afterwards.
CREATE TABLE device_links (
    link_id                       TEXT PRIMARY KEY,
    mode                          TEXT NOT NULL,
    account_id                    TEXT REFERENCES accounts (id) ON DELETE CASCADE,
    creator_device_id             TEXT,
    creator_ip                    TEXT,
    created_at                    INTEGER NOT NULL,
    expires_at                    INTEGER NOT NULL,
    failed_claims                 INTEGER NOT NULL,
    waiting_since                 INTEGER,
    waiting_ip                    TEXT,
    offer_pk_n                    BLOB,
    offer_claim_hash              BLOB,
    offer_device_name             TEXT,
    offer_device_kind             TEXT,
    offer_created_at              INTEGER,
    payload_blob                  BLOB,
    payload_signature             BLOB,
    payload_pk_n                  BLOB,
    payload_issued_at_ms          INTEGER,
    payload_approved_by_device_id TEXT,
    payload_server                TEXT,
    payload_created_at            INTEGER,
    consumed_at                   INTEGER,
    linked_device_id              TEXT,
    linked_at                     INTEGER
);
CREATE INDEX device_links_account_open ON device_links (account_id, expires_at);
CREATE INDEX device_links_expires ON device_links (expires_at);

-- Provenance of a device added through another device (ADR 0029 §7). The
-- name is copied so the list still reads the same when the approver is
-- renamed or revoked later.
ALTER TABLE devices ADD COLUMN added_from_device_id TEXT;
ALTER TABLE devices ADD COLUMN added_from_device_name TEXT;
