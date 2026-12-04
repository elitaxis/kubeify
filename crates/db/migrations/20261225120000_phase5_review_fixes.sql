-- Phase 5 review fixes.

-- A new panel domain prepared while the bootstrap port is closed: served
-- and certified next to the current one until it passes the readiness
-- check, then it replaces the current name (so a change can never lock
-- administrators out).
ALTER TABLE routing_settings
    ADD COLUMN panel_domain_pending TEXT
        CHECK (panel_domain_pending = lower(panel_domain_pending));

-- Phase 4 council: preview comments are claimed for a short time (one
-- statement) instead of holding a row lock and a transaction open while
-- GitHub is called.
ALTER TABLE github_previews ADD COLUMN comment_claimed_until TIMESTAMPTZ;

-- Commit statuses still waiting for a terminal state are synced however
-- old they are (deployments can finish days later).
CREATE INDEX github_commit_statuses_pending_idx ON github_commit_statuses (deployment_id)
    WHERE desired_state = 'pending';
