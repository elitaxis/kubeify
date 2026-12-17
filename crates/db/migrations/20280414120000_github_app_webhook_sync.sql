-- Whether a GitHub App's webhook URL at GitHub is the one Kubeify serves
-- (`<server.public_base_url>/api/v1/github/webhooks/<app>`), as last
-- checked: at start-up (the public URL can change, decision n81) or when an
-- admin asks. One row per app; the dashboard warns unless it is `ok` or
-- `updated`.
--
-- Expand-only: a new table the previous release never reads.
CREATE TABLE github_app_webhook_sync (
    app_id       UUID        PRIMARY KEY REFERENCES github_apps (id) ON DELETE CASCADE,
    -- The URL Kubeify serves the app's webhooks on.
    expected_url TEXT        NOT NULL,
    -- The URL GitHub had before this check (NULL: it could not be read).
    github_url   TEXT,
    -- ok: already right; updated: Kubeify changed it; foreign: it points
    -- somewhere Kubeify did not set, left alone; failed: not read or not
    -- changed.
    outcome      TEXT        NOT NULL CHECK (outcome IN ('ok', 'updated', 'foreign', 'failed')),
    -- Plain-language detail (failed, foreign).
    message      TEXT,
    checked_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
