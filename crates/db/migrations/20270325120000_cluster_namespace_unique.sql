-- kubeify:phase=contract
-- Two environments never share a namespace on one cluster (Phase 6
-- review): the environment-ID suffix makes a clash unlikely, this index
-- makes it impossible. Soft-deleted environments keep their namespace (it
-- exists until they are purged), so they count too. A contract migration:
-- it only guards against a clash, so it can wait until no previous release
-- writes bindings any more (the bind API already avoids taken names).
CREATE UNIQUE INDEX environments_cluster_namespace_key
    ON environments (cluster_id, cluster_namespace)
    WHERE cluster_id IS NOT NULL;
