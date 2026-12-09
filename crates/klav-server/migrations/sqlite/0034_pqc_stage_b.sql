-- ADR 0057 stage B (layer 11): the person's cutover. Nothing here starts
-- it: only a device of the person, with presence, rotates the vault keys
-- and then raises the floor.

-- The account's format version floor: 1 until the person's cutover ends,
-- then 2. Raised only by `PUT /v1/account/format-floor`, after the server
-- checked that every active device reads version 2, every vault the
-- account owns has an owner wrap (0x09) as its only key and every active
-- agent's grant holds version-2 keys. Never lowered. From 2 on, devices
-- that report less are refused (426 `update_required`), new vaults are
-- 0x09 only and grants carry no version-1 key.
ALTER TABLE accounts ADD COLUMN format_version_floor INTEGER NOT NULL DEFAULT 1;
-- When the floor went to 2 (Unix ms): what the provider-rotation inventory
-- compares item changes with. NULL before.
ALTER TABLE accounts ADD COLUMN pqc_cutover_at INTEGER;

-- The generation of a 0x09 `shared_key` (stage B's layout, spec §5.3): the
-- owner's row once `POST /v1/vaults/{id}/rotate-key` replaced its 0x20
-- (and the owner wrap beside it) under a compare-and-swap of the
-- generation, or a vault created 0x09-only after the floor went to 2 (at
-- generation 1). NULL while `shared_key` is a 0x20.
ALTER TABLE vault_members ADD COLUMN shared_key_generation INTEGER;
