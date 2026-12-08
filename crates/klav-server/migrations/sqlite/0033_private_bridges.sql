-- Private bridges (ADR 0058 §2.3, §3.3, §7, layer 3).
--
-- `accounts.private_bridges_at`: when the person turned the account's
-- `private_bridges` switch on (Unix ms); NULL while it is off, the default
-- for every account, old or new. Only `POST /v1/account/private-bridges`
-- sets it, and nothing clears it. While it is NULL the server refuses grants
-- `v: 7`, an access without `item_id`, the `claims.bridge_*` claims and
-- the bridge reports (`POST /v1/agent/bridge/attached` and `/conflict`)
-- with `400 private_bridges_off`, and every other answer stays what it was.
ALTER TABLE accounts ADD COLUMN private_bridges_at INTEGER;

-- The nonces of the attaches a credential proxy reported
-- (`bridge.connected`): each attach a bridge signs carries a single-use
-- nonce, so a proxy can never report the same attach twice, an old one
-- included. Kept past the attach's clock window (±5 minutes) and then
-- purged: an older attach is refused by its time anyway. An access without
-- an item is already single-use through the proxy's own `agent_nonces`.
-- Like `agent_nonces`, a row goes with its bridge agent, and so with the
-- account: no `account_id` column, so no unindexed cascading key.
CREATE TABLE bridge_attach_nonces (
    bridge_agent_id TEXT NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    nonce           TEXT NOT NULL,
    expires_at      INTEGER NOT NULL,
    PRIMARY KEY (bridge_agent_id, nonce)
);
CREATE INDEX bridge_attach_nonces_expiry ON bridge_attach_nonces (expires_at);
