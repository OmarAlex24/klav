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
    created_at                    BIGINT NOT NULL,
    expires_at                    BIGINT NOT NULL,
    failed_claims                 BIGINT NOT NULL,
    waiting_since                 BIGINT,
    waiting_ip                    TEXT,
    offer_pk_n                    BYTEA,
    offer_claim_hash              BYTEA,
    offer_device_name             TEXT,
    offer_device_kind             TEXT,
    offer_created_at              BIGINT,
    payload_blob                  BYTEA,
    payload_signature             BYTEA,
    payload_pk_n                  BYTEA,
    payload_issued_at_ms          BIGINT,
    payload_approved_by_device_id TEXT,
    payload_server                TEXT,
    payload_created_at            BIGINT,
    consumed_at                   BIGINT,
    linked_device_id              TEXT,
    linked_at                     BIGINT
);
CREATE INDEX device_links_account_open ON device_links (account_id, expires_at);
CREATE INDEX device_links_expires ON device_links (expires_at);

-- Provenance of a device added through another device (ADR 0029 §7). The
-- name is copied so the list still reads the same when the approver is
-- renamed or revoked later.
ALTER TABLE devices ADD COLUMN added_from_device_id TEXT;
ALTER TABLE devices ADD COLUMN added_from_device_name TEXT;
