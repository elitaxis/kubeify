-- Phase 2 review fixes. Expand-only (new table, trigger, index, nullable
-- columns): previous binaries keep working against this schema.

-- WireGuard public keys in use, one row per key (a node's current key and,
-- during a rotation, its prepared next key). The primary key makes it
-- impossible for two servers to hold the same key in any combination
-- (current/current, current/next, next/next), which would let one node
-- take over another's overlay route. Maintained by a trigger from
-- `servers.mesh`, so every writer (old binaries included) is covered.
CREATE TABLE mesh_keys (
    public_key BYTEA PRIMARY KEY CHECK (octet_length(public_key) = 32),
    server_id  UUID NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('current', 'next'))
);
CREATE INDEX mesh_keys_server ON mesh_keys (server_id);

CREATE FUNCTION kubeify_mesh_keys_sync() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    cur BYTEA;
    nxt BYTEA;
BEGIN
    DELETE FROM mesh_keys WHERE server_id = NEW.id;
    IF NEW.removed_at IS NOT NULL OR NEW.mesh->>'provider' IS DISTINCT FROM 'wireguard' THEN
        RETURN NEW;
    END IF;
    IF NEW.mesh->>'public_key' IS NOT NULL THEN
        cur := decode(NEW.mesh->>'public_key', 'base64');
        INSERT INTO mesh_keys (public_key, server_id, kind) VALUES (cur, NEW.id, 'current');
    END IF;
    IF NEW.mesh->>'next_public_key' IS NOT NULL THEN
        nxt := decode(NEW.mesh->>'next_public_key', 'base64');
        IF cur IS NULL OR nxt <> cur THEN
            INSERT INTO mesh_keys (public_key, server_id, kind) VALUES (nxt, NEW.id, 'next');
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER servers_mesh_keys
    AFTER INSERT OR UPDATE OF mesh, removed_at ON servers
    FOR EACH ROW EXECUTE FUNCTION kubeify_mesh_keys_sync();

-- Backfill (first holder wins; the allocator also drops and flags
-- duplicates when building peer lists).
INSERT INTO mesh_keys (public_key, server_id, kind)
SELECT decode(mesh->>'public_key', 'base64'), id, 'current'
FROM servers
WHERE removed_at IS NULL AND mesh->>'provider' = 'wireguard' AND mesh->>'public_key' IS NOT NULL
ORDER BY enrolled_at, id
ON CONFLICT DO NOTHING;
INSERT INTO mesh_keys (public_key, server_id, kind)
SELECT decode(mesh->>'next_public_key', 'base64'), id, 'next'
FROM servers
WHERE removed_at IS NULL AND mesh->>'provider' = 'wireguard' AND mesh->>'next_public_key' IS NOT NULL
ORDER BY enrolled_at, id
ON CONFLICT DO NOTHING;

-- Tailnet addresses are unique among the servers in the pool.
CREATE UNIQUE INDEX servers_tailnet_address_unique ON servers ((mesh->>'address'))
    WHERE removed_at IS NULL AND mesh->>'provider' = 'tailscale' AND mesh->>'address' IS NOT NULL;

-- Agent commands: the agent stream (servers.session_id) that delivered a
-- running command, and when that stream ended without a result. A command
-- is only claimed by the instance holding the server's current stream; one
-- whose stream ended is failed by the agents leader after a grace period
-- unless the agent re-attaches it on its next stream.
ALTER TABLE agent_commands ADD COLUMN holder_session UUID;
ALTER TABLE agent_commands ADD COLUMN detached_at TIMESTAMPTZ;
CREATE INDEX agent_commands_running ON agent_commands (server_id) WHERE state = 'running';

-- Server events: kinds recorded since Phase 2b (mesh key rotation was
-- already written but refused by the old list) and by the review fixes
-- (refused keys, endpoints and tailnet addresses, Tailscale auth key
-- deliveries, refused certificate renewals, agent-side warnings).
ALTER TABLE server_events DROP CONSTRAINT server_events_kind_check;
ALTER TABLE server_events ADD CONSTRAINT server_events_kind_check
    CHECK (kind IN ('enrolled', 'online', 'offline', 'cert_renewed', 'cert_expiring', 'removed',
                    'decommissioned', 'mesh_key_rotated', 'mesh_key_rejected',
                    'mesh_endpoint_rejected', 'mesh_address_rejected', 'mesh_auth_key_sent',
                    'cert_renew_refused', 'agent_warning'));
