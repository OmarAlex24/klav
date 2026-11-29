-- WebSocket tunnels through the credential proxy (ADR 0052 §10, layer 4).
--
-- `accounts.proxy_tunnels_at`: when the person turned the account's
-- `proxy_tunnels` switch on (Unix ms); NULL while it is off, the default
-- for every account, old or new. Only `POST /v1/account/proxy-tunnels`
-- sets it, and nothing clears it. While it is NULL the server refuses
-- `claims.upgrade` and grants that use tunnels (`v: 5`) with
-- `400 proxy_tunnels_off`, and every other answer stays what it was.
ALTER TABLE accounts ADD COLUMN proxy_tunnels_at INTEGER;
