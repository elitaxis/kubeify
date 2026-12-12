-- Zone-wide settings Kubeify changed at Cloudflare (live test 2026-12-12):
-- `tls_client_auth` (global Authenticated Origin Pulls) is turned on only
-- while a proxied name relies on Cloudflare's shared certificate, and
-- turned back off when none does — but only when Kubeify turned it on.
-- This record outlives the zone's state row (which goes with the zone's
-- last name) and is listed among what a connection or an organization
-- leaves at Cloudflare. Rows go with their connection (deleting it is an
-- explicit, audited choice to leave the setting as it is).
SET LOCAL lock_timeout = '5s';

CREATE TABLE cloudflare_zone_settings_set (
    zone_id         TEXT NOT NULL,
    setting         TEXT NOT NULL,
    connection_id   UUID NOT NULL REFERENCES cloudflare_connections (id) ON DELETE CASCADE,
    zone_name       TEXT NOT NULL,
    -- The value before Kubeify changed it (restored when no longer needed).
    previous        JSONB NOT NULL,
    set_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (zone_id, setting)
);

CREATE INDEX cloudflare_zone_settings_set_connection
    ON cloudflare_zone_settings_set (connection_id);
