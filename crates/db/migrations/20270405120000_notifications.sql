-- Notifications (Phase 9, spec §11): org channels (email, Slack, Discord,
-- Telegram, generic signed webhook), routing rules (org defaults and
-- per-project overrides), personal settings, the event outbox and the
-- per-target delivery log. Expand-only (new tables).

-- A destination owned by an org. Credentials (webhook URLs, bot tokens,
-- signing secrets) live only in `secret`, encrypted with the org's data
-- key and bound to the channel's ID; `config` holds what may be shown
-- (an email address, a Telegram chat ID, the URL's host).
CREATE TABLE notification_channels (
    id                   UUID PRIMARY KEY,
    org_id               UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    kind                 TEXT NOT NULL
                             CHECK (kind IN ('email', 'slack', 'discord', 'telegram', 'webhook')),
    name                 TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    config               JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config) = 'object'),
    secret               BYTEA,
    enabled              BOOLEAN NOT NULL DEFAULT TRUE,
    -- Why Kubeify turned the channel off (NULL: on, or turned off by a person).
    disabled_reason      TEXT,
    -- Failed deliveries in a row (reset by a success); at the threshold the
    -- channel is turned off and `notification.channel_disabled` is emitted.
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    -- Most messages per minute (bursts above wait for the next minute).
    rate_limit_per_minute INTEGER NOT NULL DEFAULT 30 CHECK (rate_limit_per_minute BETWEEN 1 AND 600),
    last_success_at      TIMESTAMPTZ,
    last_failure_at      TIMESTAMPTZ,
    last_error           TEXT,
    created_by           UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

-- Which events go to which channel. `project_id` NULL: the org default
-- (every project, and events outside projects); a project rule replaces the
-- org default for that channel and project (an empty `events` list mutes
-- the channel for the project).
CREATE TABLE notification_rules (
    id           UUID PRIMARY KEY,
    org_id       UUID NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    project_id   UUID REFERENCES projects (id) ON DELETE CASCADE,
    channel_id   UUID NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    -- Event kinds (`deploy.failed`) or groups (`deploy.*`).
    events       TEXT[] NOT NULL DEFAULT '{}',
    min_severity TEXT NOT NULL DEFAULT 'info'
                     CHECK (min_severity IN ('info', 'warning', 'error', 'critical')),
    updated_by   UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX notification_rules_org_default
    ON notification_rules (channel_id) WHERE project_id IS NULL;
CREATE UNIQUE INDEX notification_rules_project
    ON notification_rules (channel_id, project_id) WHERE project_id IS NOT NULL;
CREATE INDEX notification_rules_by_org ON notification_rules (org_id, project_id);

-- A person's own notifications (email to their address). No row: the
-- defaults (`approval.requested` for deploys they may approve). Security
-- alerts about their own account are always emailed (by the auth flows).
CREATE TABLE notification_user_settings (
    user_id        UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    email_events   TEXT[] NOT NULL DEFAULT '{}',
    min_severity   TEXT NOT NULL DEFAULT 'info'
                       CHECK (min_severity IN ('info', 'warning', 'error', 'critical')),
    muted_projects UUID[] NOT NULL DEFAULT '{}',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The outbox: one row per event, written in the transaction of the change
-- that caused it. `dispatched_at` is set once deliveries were planned.
CREATE TABLE notification_events (
    id              UUID PRIMARY KEY,
    version         SMALLINT NOT NULL,
    kind            TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
    org_id          UUID REFERENCES orgs (id) ON DELETE CASCADE,
    project_id      UUID,
    environment_id  UUID,
    resource_id     UUID,
    server_id       UUID,
    -- Security events: whose account.
    subject_user_id UUID,
    actor           TEXT,
    title           TEXT NOT NULL,
    detail          TEXT,
    -- Dashboard path (`/resources/<id>/deployments`).
    link            TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Bursts with the same key coalesce per target (`server.offline:<id>`).
    coalesce_key    TEXT,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    dispatched_at   TIMESTAMPTZ
);
CREATE INDEX notification_events_at ON notification_events (occurred_at);
CREATE INDEX notification_events_pending
    ON notification_events (occurred_at) WHERE dispatched_at IS NULL;

-- One row per event and target: an org channel or a person's email.
CREATE TABLE notification_deliveries (
    id           UUID PRIMARY KEY,
    event_id     UUID NOT NULL REFERENCES notification_events (id) ON DELETE CASCADE,
    org_id       UUID REFERENCES orgs (id) ON DELETE CASCADE,
    channel_id   UUID REFERENCES notification_channels (id) ON DELETE CASCADE,
    user_id      UUID REFERENCES users (id) ON DELETE CASCADE,
    status       TEXT NOT NULL
                     CHECK (status IN ('pending', 'sent', 'failed', 'suppressed', 'skipped')),
    attempts     INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT,
    coalesce_key TEXT,
    -- Similar events held back since the previous message to this target.
    coalesced    INTEGER NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at      TIMESTAMPTZ,
    CHECK ((channel_id IS NULL) <> (user_id IS NULL))
);
CREATE UNIQUE INDEX notification_deliveries_channel
    ON notification_deliveries (event_id, channel_id) WHERE channel_id IS NOT NULL;
CREATE UNIQUE INDEX notification_deliveries_user
    ON notification_deliveries (event_id, user_id) WHERE user_id IS NOT NULL;
CREATE INDEX notification_deliveries_by_channel
    ON notification_deliveries (channel_id, created_at DESC);
CREATE INDEX notification_deliveries_by_user
    ON notification_deliveries (user_id, created_at DESC);
CREATE INDEX notification_deliveries_coalesce
    ON notification_deliveries (coalesce_key, created_at DESC) WHERE coalesce_key IS NOT NULL;
CREATE INDEX notification_deliveries_sent
    ON notification_deliveries (channel_id, sent_at) WHERE status = 'sent';
