-- Project activity feed (`GET /projects/{id}/activity`): reads the audit log
-- by project, newest first.
CREATE INDEX audit_log_project_time_idx ON audit_log (project_id, occurred_at DESC, id DESC)
    WHERE project_id IS NOT NULL;

-- Where Traefik routes the agent control endpoint (`control.kubeify.internal`)
-- on the control-plane host, as reported by `kubeify install` (through
-- `kubeify-server agent control-route`) each time it changes the route:
-- 'public' (the bootstrap and join entrypoints, until the mesh is verified)
-- or 'mesh' (only on this host's mesh address). NULL: never reported
-- (installs from before this column; dev setups).
ALTER TABLE instance_settings
    ADD COLUMN control_route TEXT CHECK (control_route IN ('public', 'mesh')),
    ADD COLUMN control_route_reported_at TIMESTAMPTZ;
