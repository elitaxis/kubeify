-- Phase 2: the private mesh (MeshProvider: built-in WireGuard or
-- Tailscale/Headscale) and per-server network status (mesh + firewall).
-- Expand-only (new tables).

-- Instance mesh settings (one row). The provider is chosen at install and
-- cannot change afterwards; the overlay CIDR is read-only once a node has
-- an address. `revision` increases on every change that alters any node's
-- assignment (join, removal, endpoints, rotation stage, settings);
-- control-plane instances push the new assignment to the agents they hold.
CREATE TABLE mesh_settings (
    id                     BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    provider               TEXT NOT NULL CHECK (provider IN ('none', 'wireguard', 'tailscale')),
    overlay_cidr           TEXT,
    listen_port            INTEGER NOT NULL DEFAULT 51820 CHECK (listen_port BETWEEN 1 AND 65535),
    -- Key rotation interval in seconds (0 = never).
    rotation_interval_secs BIGINT NOT NULL DEFAULT 2592000 CHECK (rotation_interval_secs >= 0),
    revision               BIGINT NOT NULL DEFAULT 1,
    -- Tailscale / Headscale: control server URL (NULL = Tailscale's own),
    -- tags to advertise, and the auth key encrypted by the keyring.
    tailscale_login_server TEXT,
    tailscale_tags         TEXT[] NOT NULL DEFAULT ARRAY['tag:kubeify'],
    tailscale_auth_key     BYTEA,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by             UUID REFERENCES users (id) ON DELETE SET NULL
);

-- Overlay addresses handed out by the WireGuard allocator. Released
-- addresses stay (retired) so they are only reused once the range is
-- otherwise exhausted.
CREATE TABLE mesh_addresses (
    address      INET PRIMARY KEY,
    server_id    UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    allocated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    released_at  TIMESTAMPTZ
);
CREATE UNIQUE INDEX mesh_addresses_one_per_server ON mesh_addresses (server_id)
    WHERE released_at IS NULL;

-- What agents last reported about their mesh interface and host firewall.
CREATE TABLE server_network_status (
    server_id            UUID PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    mesh_status          JSONB,
    mesh_reported_at     TIMESTAMPTZ,
    applied_revision     BIGINT NOT NULL DEFAULT 0,
    firewall_status      JSONB,
    firewall_reported_at TIMESTAMPTZ
);
