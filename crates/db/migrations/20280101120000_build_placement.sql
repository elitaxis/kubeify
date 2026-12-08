-- Build placement (decision n54).
--
-- 1. What a server is for: `apps` (runs workloads and builds its own) or
--    `builds` (a dedicated build server: builds only). Expand: the previous
--    release neither reads nor writes it.
ALTER TABLE servers ADD COLUMN purpose TEXT NOT NULL DEFAULT 'apps'
    CHECK (purpose IN ('apps', 'builds'));
ALTER TABLE join_tokens ADD COLUMN purpose TEXT NOT NULL DEFAULT 'apps'
    CHECK (purpose IN ('apps', 'builds'));

-- 2. Servers labelled `role=builder` that host nothing (no live resource
--    placed there, not a cluster node, not the control plane) become
--    dedicated build servers, and the label, which no longer means
--    anything, is dropped. Only when every org that could use the builder
--    keeps another server to run apps: a shared one, or one dedicated to
--    that org (a server dedicated to another org does not count). An
--    install whose every server is such a builder keeps them all as app
--    servers. Labelled servers that host workloads stay `apps` and
--    keep the label (an instance admin moves the workloads and changes the
--    purpose).
-- kubeify:expand-safe: fills a column added above; the previous release only loses the label's preference for these servers, and its environments now build on the app's server instead
WITH builders AS (
    SELECT s.id FROM servers s
     WHERE s.labels ->> 'role' = 'builder'
       AND s.removed_at IS NULL
       AND NOT s.is_control_plane
       AND NOT EXISTS (SELECT 1 FROM resources r
                        WHERE r.server_id = s.id AND r.deleted_at IS NULL)
       AND NOT EXISTS (SELECT 1 FROM cluster_nodes n
                        WHERE n.server_id = s.id AND n.state <> 'removed')
)
UPDATE servers s
   SET purpose = 'builds', labels = s.labels - 'role', updated_at = now()
  FROM builders b
 WHERE s.id = b.id
   AND (EXISTS (SELECT 1 FROM servers o
                 WHERE o.removed_at IS NULL
                   AND o.dedicated_org_id IS NULL
                   AND o.id NOT IN (SELECT id FROM builders))
        OR NOT EXISTS (SELECT 1 FROM orgs g
                        WHERE (s.dedicated_org_id IS NULL OR g.id = s.dedicated_org_id)
                          AND NOT EXISTS (SELECT 1 FROM servers o
                                           WHERE o.removed_at IS NULL
                                             AND o.dedicated_org_id = g.id
                                             AND o.id NOT IN (SELECT id FROM builders))));

-- Unused join tokens asking for `role=builder` enroll build servers.
-- kubeify:expand-safe: fills a column added above; a server the previous release enrolls with such a token joins without the label, as an app server
UPDATE join_tokens
   SET purpose = 'builds', labels = labels - 'role'
 WHERE labels ->> 'role' = 'builder' AND used_at IS NULL AND revoked_at IS NULL;

-- 3. Builds run on the app's own server unless the environment requires a
--    dedicated build server. `builds_on_app_servers` keeps its name (the
--    API field too); TRUE now means "does not require a build server".
--    Existing FALSE rows become TRUE: before this change a FALSE
--    environment could only fail a build when no `role=builder` server was
--    free, so flipping it turns those failures into builds. Except in orgs
--    that still have a dedicated build server after step 2 (one in the
--    shared pool or dedicated to the org): their owners set up build
--    isolation, so FALSE now means "require a build server", which keeps
--    their builds where they were. (An org whose builders stayed app
--    servers is flipped: requiring a build server it does not have would
--    fail every build.)
-- kubeify:expand-safe: the previous release reads TRUE as "may build on the app's server", which only turns builds it would fail for want of a builder into builds
ALTER TABLE environments ALTER COLUMN builds_on_app_servers SET DEFAULT TRUE;
-- kubeify:expand-safe: same as the default above; the previous release reads the column unchanged
UPDATE environments e SET builds_on_app_servers = TRUE
 WHERE NOT e.builds_on_app_servers
   AND NOT EXISTS (SELECT 1 FROM servers s
                    WHERE s.purpose = 'builds'
                      AND s.removed_at IS NULL
                      AND (s.dedicated_org_id IS NULL OR s.dedicated_org_id = e.org_id));
