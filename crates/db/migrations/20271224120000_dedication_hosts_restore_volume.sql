-- Final council (Sol #1): dedication isolates the physical host.
--
-- A server that is a node of a cluster carries the cluster's dedication
-- (Docker placement, builds and the runtime-policy ceiling read the
-- server's own column); the API keeps both in step from now on. Nodes of
-- clusters dedicated before this release take their cluster's org.
-- kubeify:expand-safe: narrows placement the previous release already refused to the cluster's org for Kubernetes; it reads the column unchanged
UPDATE servers s SET dedicated_org_id = c.dedicated_org_id, updated_at = now()
FROM cluster_nodes n JOIN clusters c ON c.id = n.cluster_id
WHERE n.server_id = s.id AND n.state <> 'removed' AND c.deleted_at IS NULL
  AND c.dedicated_org_id IS NOT NULL AND s.dedicated_org_id IS NULL;

-- Whether workloads of the dedicated org could use host-level access
-- (privileged, host network, host paths, runtime sockets) on the target:
-- set the first time a deploy is checked against a dedication that lets
-- the org loosen those rules. Changing such a target's dedication needs
-- `acknowledge_host_access` (the host should be reprovisioned before it
-- is shared); the acknowledged change clears it.
ALTER TABLE servers ADD COLUMN host_access_org_id UUID;
ALTER TABLE servers ADD COLUMN host_access_at TIMESTAMPTZ;
ALTER TABLE clusters ADD COLUMN host_access_org_id UUID;
ALTER TABLE clusters ADD COLUMN host_access_at TIMESTAMPTZ;
-- Targets dedicated before this release: their history is unknown, so
-- they count as having granted host access.
-- kubeify:expand-safe: fills a column added above, unknown to the previous release
UPDATE servers SET host_access_org_id = dedicated_org_id, host_access_at = now()
WHERE dedicated_org_id IS NOT NULL;
-- kubeify:expand-safe: fills a column added above, unknown to the previous release
UPDATE clusters SET host_access_org_id = dedicated_org_id, host_access_at = now()
WHERE dedicated_org_id IS NOT NULL;

-- Final council (Sol #3): the one volume a restore backs up and
-- overwrites, resolved and checked when the restore is requested (the
-- mount name of the target resource). NULL: database restores, and
-- restores queued by older releases (their job carries it).
ALTER TABLE backup_restores ADD COLUMN target_volume TEXT;
