-- Phase 6 (finish): pulls of Kubeify-built images on cluster nodes, and
-- certificates for names routed only in a cluster.

-- Node credentials of provisioned clusters for the managed registry's token
-- endpoint (basic auth in each node's registries.yaml, exchanged for
-- short-lived pull tokens scoped to the repositories of resources in
-- environments bound to the cluster). At most two live per cluster during
-- a rotation: the current one (expires_at NULL) and the previous one until
-- every node has the new one (expires_at set).
CREATE TABLE cluster_registry_credentials (
    id                UUID        PRIMARY KEY,
    cluster_id        UUID        NOT NULL REFERENCES clusters (id) ON DELETE CASCADE,
    username          TEXT        NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9-]{1,80}$'),
    -- SHA-256 of the password (a random 256-bit secret: no slow hash needed).
    secret_hash       BYTEA       NOT NULL CHECK (length(secret_hash) = 32),
    -- The password under the instance data key, bound to the cluster (sent
    -- to nodes again on every reconfiguration).
    secret_ciphertext BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ,
    last_used_at      TIMESTAMPTZ
);
CREATE INDEX cluster_registry_credentials_cluster ON cluster_registry_credentials (cluster_id);
CREATE UNIQUE INDEX cluster_registry_credentials_current
    ON cluster_registry_credentials (cluster_id) WHERE expires_at IS NULL;

-- Digest of what the cluster's nodes were last configured with (registry
-- address and CA, current credential, HTTP-01 relay upstreams); a change
-- queues a `reconfigure` operation.
ALTER TABLE clusters ADD COLUMN node_config_hash TEXT;

ALTER TABLE cluster_operations DROP CONSTRAINT cluster_operations_kind_check;
ALTER TABLE cluster_operations ADD CONSTRAINT cluster_operations_kind_check
    CHECK (kind IN ('provision', 'add_nodes', 'remove_node', 'drain', 'upgrade',
                    'uninstall', 'addons', 'reconfigure'));

-- Names the Kubernetes reconciler routes over TLS in a cluster (the
-- certificates leader issues them like names routed on a server; delivery
-- is the renderer's TLS Secrets, not an agent command).
CREATE TABLE tls_cluster_routed_hosts (
    cluster_id UUID        NOT NULL REFERENCES clusters (id) ON DELETE CASCADE,
    hostname   TEXT        NOT NULL,
    org_id     UUID        REFERENCES orgs (id) ON DELETE CASCADE,
    domain_id  UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (cluster_id, hostname)
);
CREATE INDEX tls_cluster_routed_hosts_hostname ON tls_cluster_routed_hosts (hostname);
