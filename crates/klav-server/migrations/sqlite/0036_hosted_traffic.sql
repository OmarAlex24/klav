-- Klav Cloud Sentinel's daily traffic, as its enclave reports it (ADR 0063
-- §4).
--
-- One row per hosted agent: the last report its enclave sent with
-- `PUT /v1/agent/hosted-proxy/traffic`, which the agent signed and whose
-- `account_id` and `proxy_id` the server checked against the signature.
-- No content of any call: the bytes counted in the window, up and down, the
-- limit the enclave enforces (`limit_bytes`, NULL only with `unlimited`
-- = 1), when the window rolls (`resets_at`) and when the server received
-- the report (`reported_at`), both on the server's clock (Unix ms).
-- Advisory only: nothing reads it to allow or refuse anything. The person's
-- devices read it from `GET /v1/account/hosted-proxy`. The row goes with
-- its agent and with the account.
CREATE TABLE hosted_traffic_reports (
    proxy_id    TEXT PRIMARY KEY REFERENCES agents (id) ON DELETE CASCADE,
    account_id  TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    used_bytes  INTEGER NOT NULL CHECK (used_bytes >= 0),
    limit_bytes INTEGER,
    unlimited   INTEGER NOT NULL,
    resets_at   INTEGER NOT NULL,
    reported_at INTEGER NOT NULL,
    CHECK ((unlimited = 1 AND limit_bytes IS NULL)
        OR (unlimited = 0 AND limit_bytes IS NOT NULL AND limit_bytes > 0))
);
CREATE INDEX hosted_traffic_reports_account ON hosted_traffic_reports (account_id);
