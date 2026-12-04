-- Final council round 2 (Sol #1, #2): dedication across the lifecycle.
--
-- 1. The agents leader reports servers dedicated to one org that still
--    hold other orgs' resources (placed before the dedication held on the
--    physical hosts, e.g. nodes that took their cluster's dedication in
--    20271224120000): a `dedication_conflict` server event. Deploys of
--    those resources there are refused.
-- kubeify:expand-safe: only widens the allowed kinds; every kind the previous release writes stays allowed
ALTER TABLE server_events DROP CONSTRAINT server_events_kind_check;
-- kubeify:expand-safe: the widened list accepts every kind the previous release writes
ALTER TABLE server_events ADD CONSTRAINT server_events_kind_check
    CHECK (kind IN ('enrolled', 'online', 'offline', 'cert_renewed', 'cert_expiring', 'removed',
                    'decommissioned', 'mesh_key_rotated', 'mesh_key_rejected',
                    'mesh_endpoint_rejected', 'mesh_address_rejected', 'mesh_auth_key_sent',
                    'cert_renew_refused', 'agent_warning', 'cert_superseded', 'mesh_error',
                    'pending_expired', 'dedication_conflict')) NOT VALID;
-- server_events is large: checked without blocking its writes.
ALTER TABLE server_events VALIDATE CONSTRAINT server_events_kind_check;

-- 2. An org that owns dedicated servers or clusters is never deleted:
--    `ON DELETE SET NULL` on `dedicated_org_id` would return hosts the
--    org could have changed (host-level access) to the shared pool
--    without the release checks and acknowledgement. The API refuses
--    first (`409 dedicated_targets_remain`); this keeps any other path
--    (manual SQL, an older release during a rolling upgrade) from doing
--    it. Removed servers and deleted clusters do not count.
CREATE FUNCTION kubeify_orgs_keep_dedications() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM servers
               WHERE dedicated_org_id = OLD.id AND removed_at IS NULL)
       OR EXISTS (SELECT 1 FROM clusters
                  WHERE dedicated_org_id = OLD.id AND deleted_at IS NULL) THEN
        RAISE EXCEPTION 'organization % still owns dedicated servers or clusters; release the dedications first', OLD.id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER orgs_keep_dedications BEFORE DELETE ON orgs
    FOR EACH ROW EXECUTE FUNCTION kubeify_orgs_keep_dedications();

-- 3. The join question's answer the dashboard chose for a join token
--    (shared between orgs, or not): an agent enrolled without an explicit
--    `--shared` (e.g. `kubeify join --yes`) takes it from the token
--    instead of defaulting to "not shared". NULL: tokens of older
--    releases and the control-plane host's own.
ALTER TABLE join_tokens ADD COLUMN shared BOOLEAN;
