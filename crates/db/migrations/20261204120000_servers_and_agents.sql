-- Phase 2: internal CA, server pool, join tokens, agent sessions and
-- commands, health history. Expand-only (new tables).

-- The internal Kubeify CA (docs/security.md "Node identity"). Root and
-- intermediate certificates with their private keys encrypted by the
-- keyring (instance data key, wrapped by the master key). At most one
-- active row per kind; retired rows stay so certificates they issued keep
-- verifying until they expire.
CREATE TABLE ca_certificates (
    id                 UUID PRIMARY KEY,
    kind               TEXT NOT NULL CHECK (kind IN ('root', 'intermediate')),
    parent_id          UUID REFERENCES ca_certificates (id),
    trust_domain       TEXT NOT NULL,
    cert_der           BYTEA NOT NULL,
    key_ciphertext     BYTEA NOT NULL,
    fingerprint_sha256 BYTEA NOT NULL UNIQUE CHECK (octet_length(fingerprint_sha256) = 32),
    not_before         TIMESTAMPTZ NOT NULL,
    not_after          TIMESTAMPTZ NOT NULL,
    active             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at         TIMESTAMPTZ,
    CHECK ((kind = 'root') = (parent_id IS NULL))
);
CREATE UNIQUE INDEX ca_certificates_one_active ON ca_certificates (kind) WHERE active;

-- Managed servers (nodes running kubeify-agent). Removal is a soft state
-- (`removed`): the row stays so its certificates are rejected at the TLS
-- handshake until they expire, and history stays readable.
CREATE TABLE servers (
    id                 UUID PRIMARY KEY,
    name               TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'pending'
                           CHECK (status IN ('pending', 'online', 'offline', 'removed')),
    is_control_plane   BOOLEAN NOT NULL DEFAULT FALSE,
    labels             JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(labels) = 'object'),
    hostname           TEXT NOT NULL DEFAULT '',
    machine_id         TEXT NOT NULL DEFAULT '',
    agent_version      TEXT NOT NULL DEFAULT '',
    os_id              TEXT NOT NULL DEFAULT '',
    os_version         TEXT NOT NULL DEFAULT '',
    arch               TEXT NOT NULL DEFAULT '',
    -- Latest full host facts (JSON form of HostFacts) and when they were taken.
    facts              JSONB,
    facts_at           TIMESTAMPTZ,
    -- Address the agent enrolled from (as seen by the control plane).
    enrolled_from      TEXT NOT NULL DEFAULT '',
    -- Mesh provider state (owned by the mesh allocator; '{}' without a mesh).
    mesh               JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Current client certificate.
    cert_serial        TEXT,
    cert_not_after     TIMESTAMPTZ,
    -- Session routing: which control-plane instance holds the agent's
    -- stream (NULL when disconnected) and that stream's ID.
    session_instance   UUID,
    session_id         UUID,
    session_started_at TIMESTAMPTZ,
    last_seen_at       TIMESTAMPTZ,
    join_token_id      UUID,
    created_by         UUID REFERENCES users (id) ON DELETE SET NULL,
    enrolled_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at         TIMESTAMPTZ,
    removed_by         UUID REFERENCES users (id) ON DELETE SET NULL,
    CHECK ((status = 'removed') = (removed_at IS NOT NULL))
);
-- Names are unique among servers still in the pool.
CREATE UNIQUE INDEX servers_name_unique ON servers (lower(name)) WHERE removed_at IS NULL;
CREATE INDEX servers_session_instance ON servers (session_instance) WHERE session_instance IS NOT NULL;

-- Every certificate issued to a server (renewals included).
CREATE TABLE server_certificates (
    serial             TEXT PRIMARY KEY,
    server_id          UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    fingerprint_sha256 BYTEA NOT NULL,
    issuer_id          UUID NOT NULL REFERENCES ca_certificates (id),
    not_before         TIMESTAMPTZ NOT NULL,
    not_after          TIMESTAMPTZ NOT NULL,
    reason             TEXT NOT NULL CHECK (reason IN ('enroll', 'renew')),
    issued_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at         TIMESTAMPTZ
);
CREATE INDEX server_certificates_server ON server_certificates (server_id, issued_at DESC);

-- Single-use, short-lived join tokens. Only a SHA-256 of the secret is
-- stored. `used_at` is set atomically on enrollment.
CREATE TABLE join_tokens (
    id                UUID PRIMARY KEY,
    secret_hash       BYTEA NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32),
    ca_fingerprint    BYTEA NOT NULL,
    join_address      TEXT NOT NULL,
    server_name       TEXT,
    labels            JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(labels) = 'object'),
    is_control_plane  BOOLEAN NOT NULL DEFAULT FALSE,
    created_by        UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    used_at           TIMESTAMPTZ,
    used_by_server_id UUID REFERENCES servers (id) ON DELETE SET NULL,
    revoked_at        TIMESTAMPTZ,
    revoked_by        UUID REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX join_tokens_created ON join_tokens (created_at DESC);

-- Live control-plane instances (heartbeat). Sessions held by an instance
-- whose heartbeat stopped are stale and get cleaned up by the leader.
CREATE TABLE control_plane_instances (
    id           UUID PRIMARY KEY,
    hostname     TEXT NOT NULL,
    version      TEXT NOT NULL,
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Commands sent to agents through any control-plane instance. The row is
-- the routing record: the instance holding the agent's stream claims
-- pending rows (LISTEN kubeify_agent_commands), relays progress/logs and
-- the result back here and NOTIFYs kubeify_agent_command_events.
CREATE TABLE agent_commands (
    id                  UUID PRIMARY KEY,
    server_id           UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    kind                TEXT NOT NULL,
    -- Protobuf-encoded `Command` (exactly what is sent to the agent).
    payload             BYTEA NOT NULL,
    idempotency_key     TEXT,
    state               TEXT NOT NULL DEFAULT 'pending'
                            CHECK (state IN ('pending', 'running', 'succeeded', 'failed',
                                             'cancelled', 'timed_out', 'unsupported')),
    holder_instance     UUID,
    requested_by        TEXT NOT NULL DEFAULT 'system',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Fail with `agent_unavailable` if no instance could deliver it by then.
    deliver_by          TIMESTAMPTZ NOT NULL,
    -- Overall deadline (delivery + execution), if any.
    deadline            TIMESTAMPTZ,
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    cancel_requested_at TIMESTAMPTZ,
    cancel_reason       TEXT,
    progress_percent    SMALLINT,
    progress_message    TEXT,
    -- Protobuf-encoded `CommandResult`.
    result              BYTEA,
    error_code          TEXT,
    error_message       TEXT,
    log_bytes           BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX agent_commands_idempotency
    ON agent_commands (server_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX agent_commands_open ON agent_commands (server_id, created_at)
    WHERE state IN ('pending', 'running');
CREATE INDEX agent_commands_finished ON agent_commands (finished_at) WHERE finished_at IS NOT NULL;

-- Output of commands (capped per command).
CREATE TABLE agent_command_logs (
    command_id UUID NOT NULL REFERENCES agent_commands (id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    stream     TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr', 'system')),
    data       BYTEA NOT NULL,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (command_id, seq)
);

-- Health history (retention: agent.metrics_retention).
CREATE TABLE server_metrics (
    server_id              UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    at                     TIMESTAMPTZ NOT NULL,
    cpu_percent            REAL NOT NULL,
    load_1                 REAL NOT NULL,
    memory_total_bytes     BIGINT NOT NULL,
    memory_available_bytes BIGINT NOT NULL,
    disk_total_bytes       BIGINT NOT NULL,
    disk_available_bytes   BIGINT NOT NULL,
    docker_disk_bytes      BIGINT,
    docker_reclaimable_bytes BIGINT,
    PRIMARY KEY (server_id, at)
);
CREATE INDEX server_metrics_at ON server_metrics (at);

-- Server lifecycle events (online/offline, enrollment, renewal, removal,
-- certificate expiry warnings). Phase 9 turns them into notifications.
CREATE TABLE server_events (
    id        BIGSERIAL PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    kind      TEXT NOT NULL CHECK (kind IN ('enrolled', 'online', 'offline', 'cert_renewed',
                                            'cert_expiring', 'removed', 'decommissioned')),
    message   TEXT NOT NULL DEFAULT '',
    at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Which control-plane instance recorded it.
    instance  UUID
);
CREATE INDEX server_events_server ON server_events (server_id, at DESC);
CREATE INDEX server_events_at ON server_events (at);
