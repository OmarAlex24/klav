-- Covering indexes for `rotations`'s cascading foreign keys (`accounts` on
-- account deletion and `tasks` on vault purge). `agent_id` is already covered
-- by `rotations_agent`.
CREATE INDEX rotations_account ON rotations (account_id);
CREATE INDEX rotations_task ON rotations (task_id);
