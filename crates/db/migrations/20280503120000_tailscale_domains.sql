-- Domains and projects behind Tailscale (decision n94).
-- Expand-only: columns with defaults and a new table.

-- Who reaches a domain: `public` (everyone) or `tailscale` (only devices on
-- the tailnet of the server that runs the resource). Code reads anything
-- but `public` as private.
ALTER TABLE domains ADD COLUMN access TEXT NOT NULL DEFAULT 'public'
    CHECK (access IN ('public', 'tailscale'));

-- Every domain of the project is Tailscale only, whatever its own `access`
-- says, and nothing in it may be opened to the internet another way.
-- Writes that could open something read this row FOR SHARE, turning it on
-- locks it FOR UPDATE.
ALTER TABLE projects ADD COLUMN tailscale_only BOOLEAN NOT NULL DEFAULT FALSE;

-- What the agent last said about Tailscale on its server (no row: it never
-- said anything).
CREATE TABLE server_tailscale (
    server_id  UUID        PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    state      TEXT        NOT NULL
        CHECK (state IN ('not_installed', 'logged_out', 'too_old', 'conflict', 'ready')),
    version    TEXT        NOT NULL DEFAULT '',
    addresses  TEXT[]      NOT NULL DEFAULT '{}',
    dns_name   TEXT        NOT NULL DEFAULT '',
    message    TEXT        NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Which names a server may still answer on the internet: those of the
-- current routing document and of every earlier one it has not confirmed
-- replaced (NULL: unknown, a release before this one wrote the document).
-- A name that became Tailscale only is `not_applied` while it is listed.
ALTER TABLE server_routing ADD COLUMN public_names TEXT[];
-- The public names of the document of `names_revision`.
ALTER TABLE server_routing ADD COLUMN document_names TEXT[];
ALTER TABLE server_routing ADD COLUMN names_revision BIGINT;

-- An automatic certificate moved from HTTP-01 to DNS-01 only because its
-- name became Tailscale only: it moves back when the name is public again.
ALTER TABLE certificates ADD COLUMN dns_for_tailscale BOOLEAN NOT NULL DEFAULT FALSE;

-- When a resource's containers were last removed from its server (deleted,
-- moved, or its environment or project deleted). Until then what it
-- published may still answer.
ALTER TABLE resources ADD COLUMN torn_down_at TIMESTAMPTZ;
UPDATE resources r SET torn_down_at = now()
WHERE (r.deleted_at IS NOT NULL OR r.desired_state = 'stopped')
  AND NOT EXISTS (
      SELECT 1 FROM jobs j
      WHERE j.kind IN ('resource.teardown', 'k8s.teardown') AND j.state <> 'succeeded'
        AND j.payload ->> 'resource_id' = r.id::text);

-- What each control-plane release that ran here understands (the features
-- of its heartbeat): a rollback to one that does not know Tailscale-only
-- domains is refused while there are any.
CREATE TABLE control_plane_releases (
    version  TEXT        PRIMARY KEY,
    features TEXT[]      NOT NULL DEFAULT '{}',
    seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A main server an admin declared gone for good: nothing waits for it any
-- more. It counts as gone only until its agent reports in again, whatever
-- release takes the report.
ALTER TABLE servers ADD COLUMN declared_gone_at TIMESTAMPTZ;
ALTER TABLE servers ADD COLUMN declared_gone_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN declared_gone_by UUID REFERENCES users (id) ON DELETE SET NULL;
ALTER TABLE servers ADD COLUMN gone BOOLEAN NOT NULL GENERATED ALWAYS AS (
    declared_gone_at IS NOT NULL
    AND (last_seen_at IS NULL OR declared_gone_at > last_seen_at)) STORED;

-- A release that does not know Tailscale-only domains builds a routing
-- document with them among the public ones. It cannot be changed any more,
-- but what it stores goes through here before it is pushed: while anything
-- is Tailscale only, a new revision needs its public names recorded with it
-- (`names_revision`), which only releases that know them do.
CREATE FUNCTION refuse_unaware_routing() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM projects WHERE tailscale_only AND deleted_at IS NULL)
       OR EXISTS (SELECT 1 FROM domains d
                  JOIN resources r ON r.id = d.resource_id AND r.deleted_at IS NULL
                  JOIN environments en ON en.id = d.environment_id AND en.deleted_at IS NULL
                  JOIN projects p ON p.id = d.project_id AND p.deleted_at IS NULL
                  WHERE d.access <> 'public')
    THEN
        RAISE EXCEPTION 'routing refused: this release of Kubeify does not know Tailscale-only domains and would open them to the internet; update it (decision n94)';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER server_routing_unaware BEFORE UPDATE OF revision ON server_routing
    FOR EACH ROW
    WHEN (NEW.revision IS DISTINCT FROM OLD.revision
          AND NEW.names_revision IS DISTINCT FROM NEW.revision)
    EXECUTE FUNCTION refuse_unaware_routing();

COMMENT ON COLUMN servers.gone IS 'Declared gone for good by an admin, and not heard of since.';
COMMENT ON COLUMN server_routing.public_names IS 'Names the server may still answer on the internet (null: unknown).';
COMMENT ON COLUMN certificates.dns_for_tailscale IS 'Moved to DNS-01 only because its name became Tailscale only.';
COMMENT ON COLUMN resources.torn_down_at IS 'When its containers were last removed from its server.';
COMMENT ON TABLE control_plane_releases IS 'Features of the control-plane releases that ran here.';
COMMENT ON COLUMN domains.access IS 'public or tailscale (only the server''s tailnet).';
COMMENT ON COLUMN projects.tailscale_only IS 'Every domain is Tailscale only and nothing may be published to the internet.';
COMMENT ON TABLE server_tailscale IS 'Tailscale on each server as its agent last reported it.';
