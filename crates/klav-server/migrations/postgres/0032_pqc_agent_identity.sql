-- ADR 0057 layer 07: an agent's v2 public identity (kind 0x05, 1250
-- bytes, spec §17.4) and its v1 identity's `klav/v2/sig/identity`
-- cross-signature over it (64 bytes, spec §17.5, with the agent ID as the
-- subject), once the agent publishes them (`PUT /v1/agent/identity-v2`).
-- Both or neither; the server checks the signature against
-- `public_identity` before storing, and never replaces or removes them.
-- A person's device seals the agent's project and item keys (0x21, 0x23)
-- in v2 only to an agent that has them and whose signature it verified
-- with the v1 identity it pinned; every other agent keeps getting v1.
ALTER TABLE agents ADD COLUMN public_identity_v2 BYTEA;
ALTER TABLE agents ADD COLUMN public_identity_v2_signature BYTEA;
