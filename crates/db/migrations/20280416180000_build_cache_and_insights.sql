-- Shared build cache and build insights (decision n87).
--
-- Expand-only: three new tables the previous release never reads or
-- writes. Builds of the previous release keep their local caches (the
-- same directory keys) and simply record nothing here.

-- One build cache: a resource's image (component) on one branch and
-- architecture, in one place: a build server's local cache volume
-- (`backend` local, `server_id`) or the push registry (`backend`
-- registry, `repository:tag`). Rows are kept after eviction or a clear
-- (`evicted_at`) until the registry collector removed the tag, so a
-- registry cache tag is deleted only when Kubeify no longer uses it.
CREATE TABLE build_cache_entries (
    id             UUID        PRIMARY KEY,
    org_id         UUID        NOT NULL,
    -- No foreign key: a purged resource's registry cache tags must still
    -- reach the registry collector (rows go once their tags are deleted;
    -- local rows of purged resources are pruned by housekeeping).
    resource_id    UUID        NOT NULL,
    component      TEXT        NOT NULL DEFAULT '',
    -- The Git ref as configured (shown), and its cache key.
    branch         TEXT        NOT NULL,
    branch_key     TEXT        NOT NULL,
    arch           TEXT        NOT NULL,
    backend        TEXT        NOT NULL CHECK (backend IN ('local', 'registry')),
    server_id      UUID        REFERENCES servers (id) ON DELETE CASCADE,
    -- Local: the directory key under the resource's cache volume.
    -- Registry: where the cache manifest is (`registry` is the push
    -- registry's address; `managed` or `external`).
    location       TEXT        NOT NULL,
    registry       TEXT        NOT NULL DEFAULT '',
    registry_kind  TEXT        NOT NULL DEFAULT '',
    repository     TEXT        NOT NULL DEFAULT '',
    tag            TEXT        NOT NULL DEFAULT '',
    untrusted      BOOLEAN     NOT NULL DEFAULT FALSE,
    size_bytes     BIGINT      NOT NULL DEFAULT 0,
    builds         INTEGER     NOT NULL DEFAULT 0,
    -- Builds that imported this entry, and the build steps they ran /
    -- found cached (the entry's hit rate).
    hits           INTEGER     NOT NULL DEFAULT 0,
    cached_steps   BIGINT      NOT NULL DEFAULT 0,
    total_steps    BIGINT      NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Evicted (cap) or cleared: never imported again; the registry
    -- collector deletes its tag, then the row.
    evicted_at     TIMESTAMPTZ,
    CHECK ((backend = 'local') = (server_id IS NOT NULL))
);
CREATE UNIQUE INDEX build_cache_entries_key ON build_cache_entries
    (resource_id, component, backend, location, COALESCE(server_id, '00000000-0000-0000-0000-000000000000'::uuid));
CREATE INDEX build_cache_entries_org ON build_cache_entries (org_id);

-- One build a deployment ran: when, where, how it ended and its steps
-- (BuildKit vertices: name, duration, cached, platform), bounded by the
-- agent. History retention of deployments removes them.
CREATE TABLE build_runs (
    deployment_id  UUID        PRIMARY KEY REFERENCES deployments (id) ON DELETE CASCADE,
    org_id         UUID        NOT NULL,
    resource_id    UUID        NOT NULL,
    server_id      UUID        REFERENCES servers (id) ON DELETE SET NULL,
    git_ref        TEXT        NOT NULL DEFAULT '',
    commit_sha     TEXT,
    arch           TEXT        NOT NULL DEFAULT '',
    cache_backend  TEXT        NOT NULL DEFAULT 'none'
                               CHECK (cache_backend IN ('none', 'local', 'registry')),
    state          TEXT        NOT NULL DEFAULT 'running'
                               CHECK (state IN ('running', 'succeeded', 'failed', 'cancelled')),
    error_code     TEXT,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    total_steps    INTEGER     NOT NULL DEFAULT 0,
    cached_steps   INTEGER     NOT NULL DEFAULT 0,
    time_saved_ms  BIGINT      NOT NULL DEFAULT 0,
    -- [{"component", "platform", "name", "duration_ms", "cached", "state",
    --   "index", "saved_ms"}]
    steps          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    steps_truncated BOOLEAN    NOT NULL DEFAULT FALSE
);
CREATE INDEX build_runs_org ON build_runs (org_id, started_at DESC);
CREATE INDEX build_runs_resource ON build_runs (resource_id, started_at DESC);

-- The last uncached duration of each step of a resource's builds, for
-- "time saved" when the step is cached later. `step` is the step without
-- BuildKit's `[n/m]` counter. Pruned when not seen for 30 days.
CREATE TABLE build_step_durations (
    resource_id    UUID        NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    component      TEXT        NOT NULL DEFAULT '',
    platform       TEXT        NOT NULL DEFAULT '',
    step           TEXT        NOT NULL,
    duration_ms    BIGINT      NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (resource_id, component, platform, step)
);
CREATE INDEX build_step_durations_age ON build_step_durations (updated_at);
