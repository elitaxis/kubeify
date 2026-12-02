-- Phase 2 review fixes.
--
-- The newest node certificate the agent proved it holds: it opened a
-- control stream with it, renewed with it, or acknowledged it after a
-- renewal. Only the current certificate opens control and relay streams;
-- a certificate a renewal replaced may still renew (the agent may have
-- lost the response) only while it is this one and the new certificate
-- was not acknowledged yet.
ALTER TABLE servers ADD COLUMN cert_acked_serial TEXT;
UPDATE servers SET cert_acked_serial = cert_serial;

-- The leader expires servers that enrolled but never connected.
CREATE INDEX servers_pending_idx ON servers (enrolled_at)
    WHERE status = 'pending' AND removed_at IS NULL;

-- New server event kinds: a superseded certificate was refused, the mesh
-- failed on a node, a pending server expired.
ALTER TABLE server_events DROP CONSTRAINT server_events_kind_check;
ALTER TABLE server_events ADD CONSTRAINT server_events_kind_check
    CHECK (kind IN ('enrolled', 'online', 'offline', 'cert_renewed', 'cert_expiring', 'removed',
                    'decommissioned', 'mesh_key_rotated', 'mesh_key_rejected',
                    'mesh_endpoint_rejected', 'mesh_address_rejected', 'mesh_auth_key_sent',
                    'cert_renew_refused', 'agent_warning', 'cert_superseded', 'mesh_error',
                    'pending_expired'));
