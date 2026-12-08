-- ADR 0057 stage A (layer 06): what the account needs to know before the
-- person starts the cutover (stage B), and the owner's symmetric wrap kept
-- beside the HPKE `0x20` that older devices still read. Nothing here starts
-- stage B.

-- Each device's coarse format version, as the device itself reports it
-- (`PUT /v1/devices/current/format`). 1 for every existing device and for
-- any device that never reports one: support is never inferred from
-- silence (ADR 0057 §3.4). 2 means the device reads every v2 format and the
-- owner wrap (0x09), so it is ready for stage B.
ALTER TABLE devices ADD COLUMN format_version BIGINT NOT NULL DEFAULT 1;

-- The account's v2 public identity (kind 0x05, 1250 bytes, spec §17.4) and
-- the v1 identity's `klav/v2/sig/identity` cross-signature over it (64
-- bytes, spec §17.5), once a device publishes them. Both or neither; the
-- server checks the signature against `public_identity` before storing.
ALTER TABLE accounts ADD COLUMN public_identity_v2 BYTEA;
ALTER TABLE accounts ADD COLUMN public_identity_v2_signature BYTEA;

-- The owner's symmetric vault-key wrap (kind 0x09, 74 bytes, spec §5.3),
-- its generation (>= 1) and the owner's `klav/v2/sig/vault-key` signature
-- (64 bytes), on the owner's own row beside its 0x20 `shared_key`. All
-- three or none. Set once per vault through `POST /v1/vaults` or
-- `PUT /v1/vaults/{id}/owner-wrap`, and never removed or replaced in stage
-- A: the 0x20 stays until the person's stage B rotates the key.
ALTER TABLE vault_members ADD COLUMN owner_wrap BYTEA;
ALTER TABLE vault_members ADD COLUMN owner_wrap_generation BIGINT;
ALTER TABLE vault_members ADD COLUMN owner_wrap_signature BYTEA;
