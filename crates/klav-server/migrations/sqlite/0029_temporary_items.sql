-- Temporary items (ADR 0056): the plaintext expiry the server needs to
-- enforce expiry and purge ciphertext autonomously. Permanent items, and
-- every item written before this migration, keep NULL.
ALTER TABLE items ADD COLUMN expires_at INTEGER;
CREATE INDEX items_expires_at ON items (expires_at) WHERE expires_at IS NOT NULL;
