-- Council round 3 follow-ups.

-- When the agent reported that the command started a write that must
-- finish (a restore writing its target, DS 7–8 N6). From then on the
-- control plane keeps waiting for the agent's answer past the command's
-- deadline (bounded by `agent.write_hold`) instead of timing it out and
-- tearing down what the write uses. Older releases never set it.
ALTER TABLE agent_commands ADD COLUMN write_started_at TIMESTAMPTZ;
