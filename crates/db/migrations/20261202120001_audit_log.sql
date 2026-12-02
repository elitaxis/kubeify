-- Append-only audit log (spec §4).
--
-- No foreign keys: entries outlive the users, orgs and objects they
-- mention. `org_id` is NULL for instance-level events.
CREATE TABLE audit_log (
    id             UUID        PRIMARY KEY,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    org_id         UUID,
    project_id     UUID,
    environment_id UUID,
    actor_type     TEXT        NOT NULL CHECK (actor_type IN ('user', 'api_token', 'system')),
    actor_user_id  UUID,
    actor_token_id UUID,
    -- Snapshot of the actor's email at the time (users can be renamed or deleted).
    actor_label    TEXT        NOT NULL DEFAULT '' CHECK (length(actor_label) <= 320),
    ip             INET,
    user_agent     TEXT        CHECK (length(user_agent) <= 512),
    request_id     TEXT        CHECK (length(request_id) <= 128),
    -- Dotted action name, e.g. project.create, member.role_change, secret.read.
    action         TEXT        NOT NULL CHECK (action <> '' AND length(action) <= 100),
    target_type    TEXT        NOT NULL CHECK (target_type <> '' AND length(target_type) <= 50),
    target_id      TEXT        CHECK (length(target_id) <= 200),
    target_label   TEXT        NOT NULL DEFAULT '' CHECK (length(target_label) <= 200),
    -- {"field": {"before": ..., "after": ...}} with secrets redacted.
    changes        JSONB,
    metadata       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT audit_log_actor_shape CHECK (
        (actor_type = 'system' AND actor_user_id IS NULL AND actor_token_id IS NULL)
        OR (actor_type = 'user' AND actor_user_id IS NOT NULL AND actor_token_id IS NULL)
        OR (actor_type = 'api_token' AND actor_user_id IS NOT NULL AND actor_token_id IS NOT NULL)
    )
);
CREATE INDEX audit_log_org_time_idx ON audit_log (org_id, occurred_at DESC, id DESC);
CREATE INDEX audit_log_time_idx ON audit_log (occurred_at);
CREATE INDEX audit_log_actor_idx ON audit_log (actor_user_id, occurred_at DESC);
CREATE INDEX audit_log_target_idx ON audit_log (target_type, target_id);
CREATE INDEX audit_log_project_idx ON audit_log (project_id, occurred_at DESC) WHERE project_id IS NOT NULL;

COMMENT ON TABLE audit_log IS 'Append-only audit trail. UPDATE/DELETE/TRUNCATE are rejected except the retention purge (kubeify_audit_purge).';

-- Rejects every modification except deletes made by kubeify_audit_purge,
-- which sets the transaction-local flag kubeify.audit_purge. This guards
-- against bugs and accidental writes by the application; it is not a
-- defence against someone holding the database owner role.
CREATE FUNCTION kubeify_audit_log_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('kubeify.audit_purge', TRUE) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only (% rejected)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION kubeify_audit_log_guard();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION kubeify_audit_log_guard();

-- The retention purge: deletes up to max_rows entries older than cutoff and
-- returns how many were deleted.
CREATE FUNCTION kubeify_audit_purge(cutoff TIMESTAMPTZ, max_rows INTEGER) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE
    n BIGINT;
BEGIN
    PERFORM set_config('kubeify.audit_purge', 'on', TRUE);
    DELETE FROM audit_log
    WHERE id IN (
        SELECT id FROM audit_log WHERE occurred_at < cutoff ORDER BY occurred_at LIMIT max_rows
    );
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('kubeify.audit_purge', 'off', TRUE);
    RETURN n;
END
$$;
