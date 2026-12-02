-- First-admin setup can never become available again once it ran, whatever
-- happens to orgs and owners later (expand-only: a nullable column that
-- older releases ignore).
ALTER TABLE instance_settings ADD COLUMN setup_completed_at TIMESTAMPTZ;

-- Installs that already completed setup.
UPDATE instance_settings SET setup_completed_at = now()
WHERE setup_completed_at IS NULL
  AND (EXISTS (SELECT 1 FROM orgs) OR EXISTS (SELECT 1 FROM memberships));

COMMENT ON COLUMN instance_settings.setup_completed_at IS
    'When first-admin setup completed; setup stays disabled forever once set.';
