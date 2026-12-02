-- Phase 3 builds: Git credentials and pinned SSH host keys, build
-- placement, built images per deployment, the Kubeify-managed registry and
-- per-org registry settings.
--
-- Expand-only: new tables, new nullable/defaulted columns, one widened
-- unique constraint. Secrets (deploy keys, HTTPS tokens, registry
-- passwords, the registry's TLS and token-signing keys) are stored only as
-- envelope-encrypted BYTEA.

-- A resource's Git credentials: a Kubeify-generated ed25519 deploy key
-- (the public key is shown to the user to add to their Git host) or an
-- HTTPS token. The private key / token is encrypted with the org key.
CREATE TABLE git_credentials (
    resource_id  UUID        PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    org_id       UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    kind         TEXT        NOT NULL CHECK (kind IN ('deploy_key', 'https_token')),
    public_key   TEXT,
    fingerprint  TEXT,
    https_user   TEXT,
    ciphertext   BYTEA       NOT NULL,
    created_by   UUID        REFERENCES users (id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT git_credentials_kind_shape CHECK (
        (kind = 'deploy_key' AND public_key IS NOT NULL AND fingerprint IS NOT NULL)
        OR (kind = 'https_token' AND public_key IS NULL))
);

-- SSH host keys of Git hosts, recorded on first use (TOFU) per org and
-- host:port. A host presenting a different key afterwards is refused until
-- an admin forgets the recorded keys.
CREATE TABLE git_host_keys (
    id                  UUID        PRIMARY KEY,
    org_id              UUID        NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    host                TEXT        NOT NULL,
    port                INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    key_type            TEXT        NOT NULL,
    public_key          TEXT        NOT NULL,
    fingerprint         TEXT        NOT NULL,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The resource whose build recorded it (informational).
    first_seen_resource UUID,
    last_verified_at    TIMESTAMPTZ,
    CONSTRAINT git_host_keys_type_key UNIQUE (org_id, host, port, key_type)
);

-- Environments may allow builds on their resources' own servers.
ALTER TABLE environments ADD COLUMN builds_on_app_servers BOOLEAN NOT NULL DEFAULT FALSE;

-- What a build produced.
ALTER TABLE deployments ADD COLUMN commit_sha      TEXT;
ALTER TABLE deployments ADD COLUMN build_server_id UUID REFERENCES servers (id) ON DELETE SET NULL;
-- [{"component", "registry", "repository", "tag", "digest", "pinned"}]
ALTER TABLE deployments ADD COLUMN built_images    JSONB;
CREATE INDEX deployments_built_idx ON deployments (resource_id) WHERE built_images IS NOT NULL;

-- Compose services publish ports per service.
ALTER TABLE port_allocations ADD COLUMN component TEXT NOT NULL DEFAULT '';
ALTER TABLE port_allocations DROP CONSTRAINT port_allocations_container_key;
ALTER TABLE port_allocations ADD CONSTRAINT port_allocations_container_key
    UNIQUE (resource_id, component, protocol, container_port);

-- The Kubeify-managed registry (one per install). It runs on `server_id`
-- (NULL: the control-plane host), published only on that server's mesh
-- address. Keys are encrypted with the instance key.
CREATE TABLE managed_registry (
    id                    BOOLEAN     PRIMARY KEY DEFAULT TRUE CHECK (id),
    enabled               BOOLEAN     NOT NULL DEFAULT TRUE,
    server_id             UUID        REFERENCES servers (id) ON DELETE SET NULL,
    port                  INTEGER     NOT NULL DEFAULT 8447 CHECK (port BETWEEN 1 AND 65535),
    -- Where it currently serves (mesh address:port) and on which server.
    address               TEXT,
    running_on            UUID        REFERENCES servers (id) ON DELETE SET NULL,
    tls_cert_pem          TEXT,
    tls_key_ciphertext    BYTEA,
    tls_not_after         TIMESTAMPTZ,
    signer_cert_pem       TEXT,
    signer_key_ciphertext BYTEA,
    config_hash           TEXT,
    ensured_at            TIMESTAMPTZ,
    last_error            TEXT,
    gc_started_at         TIMESTAMPTZ,
    gc_finished_at        TIMESTAMPTZ,
    gc_result             JSONB,
    updated_by            UUID        REFERENCES users (id) ON DELETE SET NULL,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO managed_registry (id) VALUES (TRUE);

-- Where an org's built images go: the managed registry (default) or an
-- external one (credentials encrypted with the org key).
CREATE TABLE registry_settings (
    org_id                 UUID        PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    mode                   TEXT        NOT NULL CHECK (mode IN ('managed', 'external')),
    -- host[:port][/namespace] (images go to <url>/<resource>[-<service>]).
    external_url           TEXT,
    external_username      TEXT,
    credentials_ciphertext BYTEA,
    updated_by             UUID        REFERENCES users (id) ON DELETE SET NULL,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT registry_settings_external CHECK (
        mode = 'managed' OR (external_url IS NOT NULL AND external_username IS NOT NULL
                             AND credentials_ciphertext IS NOT NULL))
);

COMMENT ON TABLE git_credentials IS 'Deploy keys / HTTPS tokens of resources (secret part encrypted).';
COMMENT ON TABLE git_host_keys IS 'SSH host keys recorded on first use; changes are refused.';
COMMENT ON TABLE managed_registry IS 'The Kubeify-managed OCI registry (mesh-only).';
COMMENT ON TABLE registry_settings IS 'Per-org choice of registry for built images.';
