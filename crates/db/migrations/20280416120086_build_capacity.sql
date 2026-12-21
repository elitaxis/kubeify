-- Native multi-arch builds and build server capacity (decision n86).
--
-- Expand-only: two new tables the previous release never reads.
--
-- server_build_settings: a server's build limits. No row (or NULL) means
-- automatic concurrency (half the CPU cores, 1-8) and no CPU/memory limit
-- on its BuildKit daemons.
CREATE TABLE server_build_settings (
    server_id   UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    -- Most builds the server runs at once (NULL: automatic).
    concurrency INTEGER CHECK (concurrency BETWEEN 1 AND 64),
    -- CPU limit of each build daemon, millicores (NULL: none).
    cpu_millis  INTEGER CHECK (cpu_millis BETWEEN 100 AND 1024000),
    -- Memory limit of each build daemon, MiB (NULL: none).
    memory_mb   INTEGER CHECK (memory_mb BETWEEN 512 AND 4194304),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- build_slots: one row per platform group of a deployment's build: waiting
-- for a build server (server_id NULL) or holding a slot on one. Claimed
-- under an advisory lock (race-free); rows of deployments that are no
-- longer queued or building do not count, and go with their deployment.
CREATE TABLE build_slots (
    deployment_id UUID NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    -- The platform group (`linux/amd64`; '' for the build server's own).
    group_key     TEXT NOT NULL,
    platforms     TEXT[] NOT NULL DEFAULT '{}',
    server_id     UUID REFERENCES servers(id) ON DELETE CASCADE,
    emulated      BOOLEAN NOT NULL DEFAULT false,
    queued_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    claimed_at    TIMESTAMPTZ,
    -- The group's build ended: the slot is free again.
    released_at   TIMESTAMPTZ,
    -- The plan as first made (n86): the group's position (its command's
    -- idempotency key and build ID) and whether it builds natively. A
    -- resumed build runs this plan, never one made from the servers of the
    -- moment.
    group_index   INTEGER,
    native        BOOLEAN NOT NULL DEFAULT true,
    -- Set together when the group first asks for capacity (NULL while the
    -- build is still being planned: Git lookups, registry preparation;
    -- such rows never compete): since when it waits, and the servers that
    -- may build it (ready, in its pool, of its org). Older waiters that may
    -- use a server count against that server's free slots only.
    waiting_since TIMESTAMPTZ,
    eligible      UUID[],
    PRIMARY KEY (deployment_id, group_key)
);
CREATE INDEX build_slots_server_idx ON build_slots (server_id) WHERE server_id IS NOT NULL AND released_at IS NULL;
CREATE INDEX build_slots_waiting_idx ON build_slots (waiting_since)
    WHERE server_id IS NULL AND waiting_since IS NOT NULL;
