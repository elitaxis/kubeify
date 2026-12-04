-- Phase 6 (clusters half): Kubernetes clusters provisioned by Kubeify (k3s on
-- servers of the pool) or imported with a kubeconfig, their nodes, the
-- operations run on them (provision, node changes, upgrades), cluster events,
-- and the environment ↔ cluster binding (an environment without a cluster is
-- in Docker mode).
--
-- Expand-only: new tables and nullable columns.

CREATE TABLE clusters (
    id                UUID        PRIMARY KEY,
    name              TEXT        NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    kind              TEXT        NOT NULL CHECK (kind IN ('k3s', 'imported')),
    -- provisioning → ready ⇄ degraded/unreachable; upgrading; failed;
    -- deleting (uninstall running).
    status            TEXT        NOT NULL DEFAULT 'provisioning'
                      CHECK (status IN ('provisioning', 'ready', 'degraded', 'unreachable',
                                        'upgrading', 'failed', 'deleting')),
    status_message    TEXT        NOT NULL DEFAULT '',
    -- k3s: the version Kubeify installs on new nodes (the cluster's target).
    k3s_version       TEXT,
    -- Observed API server version (`v1.36.6+k3s1`).
    kubernetes_version TEXT,
    -- https:// URL Kubeify reaches the API server at (mesh address for k3s).
    api_url           TEXT        NOT NULL DEFAULT '',
    load_balancer     TEXT        NOT NULL DEFAULT 'servicelb'
                      CHECK (load_balancer IN ('servicelb', 'metallb', 'external')),
    -- MetalLB address pools (`["10.0.0.200-10.0.0.220"]`).
    metallb_addresses JSONB       NOT NULL DEFAULT '[]'::jsonb,
    -- Optional Longhorn (k3s): off / installing / installed / failed.
    longhorn          TEXT        NOT NULL DEFAULT 'off'
                      CHECK (longhorn IN ('off', 'installing', 'installed', 'failed')),
    default_storage_class TEXT,
    -- State of Kubeify's cluster installs (Traefik, MetalLB): pending /
    -- installed / failed, with the last error.
    addons_state      TEXT        NOT NULL DEFAULT 'pending'
                      CHECK (addons_state IN ('pending', 'installed', 'failed')),
    addons_message    TEXT        NOT NULL DEFAULT '',
    cluster_cidr      TEXT,
    service_cidr      TEXT,
    -- k3s: pull-through mirrors per upstream registry host
    -- ({"docker.io": ["https://mirror.gcr.io"]}), written to every node.
    registry_mirrors  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- Credentials: a kubeconfig (YAML) encrypted with the instance data key
    -- (context `cluster.kubeconfig`, bound to the cluster ID). k3s clusters
    -- hold Kubeify's own service-account token; imported ones the uploaded
    -- (validated, normalized) kubeconfig.
    kubeconfig        BYTEA,
    -- Bumped whenever the credentials change (client cache key).
    credentials_revision BIGINT   NOT NULL DEFAULT 0,
    -- k3s join secrets, encrypted (contexts `cluster.server_token` and
    -- `cluster.agent_token`): the server token joins control-plane nodes,
    -- the agent token joins workers only.
    server_token      BYTEA,
    agent_token       BYTEA,
    -- SHA-256 (hex) of the k3s server CA: pinned by secure join tokens.
    ca_hash           TEXT,
    -- What Kubeify may do there (RBAC self-check), e.g.
    -- {"nodes:list": true, "namespaces:create": true}.
    capabilities      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    last_checked_at   TIMESTAMPTZ,
    created_by        UUID,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ
);
CREATE UNIQUE INDEX clusters_name_key ON clusters (name) WHERE deleted_at IS NULL;

COMMENT ON TABLE clusters IS 'Kubernetes clusters: k3s provisioned by Kubeify, or imported.';

CREATE TABLE cluster_nodes (
    id              UUID        PRIMARY KEY,
    cluster_id      UUID        NOT NULL REFERENCES clusters (id) ON DELETE CASCADE,
    -- The Kubeify server (provisioned clusters); NULL for imported clusters.
    server_id       UUID        REFERENCES servers (id),
    -- Kubernetes node name.
    name            TEXT        NOT NULL,
    role            TEXT        NOT NULL CHECK (role IN ('server', 'agent')),
    -- Lifecycle as Kubeify drives it: pending → installing → active;
    -- draining/cordoned/upgrading while operations run; removing → removed;
    -- failed.
    state           TEXT        NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'installing', 'active', 'upgrading',
                                     'removing', 'removed', 'failed')),
    state_message   TEXT        NOT NULL DEFAULT '',
    -- The node runs ServiceLB's pods (k3s, ServiceLB).
    ingress         BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Last observation from the API server.
    unschedulable   BOOLEAN     NOT NULL DEFAULT FALSE,
    kubelet_version TEXT,
    internal_ip     TEXT,
    labels          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    taints          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    conditions      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    capacity        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    observed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- One live record per node name and cluster; a server is in one cluster.
CREATE UNIQUE INDEX cluster_nodes_name_key ON cluster_nodes (cluster_id, name) WHERE state <> 'removed';
CREATE UNIQUE INDEX cluster_nodes_server_key ON cluster_nodes (server_id)
    WHERE server_id IS NOT NULL AND state <> 'removed';

CREATE TABLE cluster_operations (
    id            UUID        PRIMARY KEY,
    cluster_id    UUID        NOT NULL REFERENCES clusters (id) ON DELETE CASCADE,
    kind          TEXT        NOT NULL CHECK (kind IN ('provision', 'add_nodes', 'remove_node',
                                                       'drain', 'upgrade', 'uninstall', 'addons')),
    state         TEXT        NOT NULL DEFAULT 'queued'
                  CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    -- What was asked (nodes, versions, options) and the computed plan.
    request       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- Ordered step log: [{"at", "step", "node", "state", "message"}].
    steps         JSONB       NOT NULL DEFAULT '[]'::jsonb,
    error         TEXT,
    job_id        UUID,
    requested_by  UUID,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ
);
CREATE INDEX cluster_operations_cluster ON cluster_operations (cluster_id, created_at DESC);
-- At most one operation in flight per cluster.
CREATE UNIQUE INDEX cluster_operations_one_active ON cluster_operations (cluster_id)
    WHERE state IN ('queued', 'running');

CREATE TABLE cluster_events (
    id          BIGSERIAL   PRIMARY KEY,
    cluster_id  UUID        NOT NULL REFERENCES clusters (id) ON DELETE CASCADE,
    -- Node name when the event is about one node.
    node        TEXT,
    -- info / warning / error.
    level       TEXT        NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'warning', 'error')),
    message     TEXT        NOT NULL,
    at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cluster_events_cluster ON cluster_events (cluster_id, at DESC);
CREATE INDEX cluster_events_at ON cluster_events (at);

-- Environment runtime target: NULL cluster = Docker mode. The namespace is
-- fixed when the environment is bound (stable across slug renames).
ALTER TABLE environments ADD COLUMN cluster_id UUID REFERENCES clusters (id);
ALTER TABLE environments ADD COLUMN cluster_namespace TEXT;
ALTER TABLE environments ADD CONSTRAINT environments_cluster_namespace
    CHECK ((cluster_id IS NULL) = (cluster_namespace IS NULL));
CREATE INDEX environments_cluster ON environments (cluster_id) WHERE cluster_id IS NOT NULL;
