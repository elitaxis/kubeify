-- Phase 6 council round 1 and Phase 10 security review B (#1) fixes.
--
-- 1. Dedication: an instance admin may dedicate a server or a cluster to
--    one org. Host-escape rules (privileged, host paths, host network,
--    extra capabilities) can be loosened only for workloads on a target
--    dedicated to their org; other orgs cannot place on it. NULL = the
--    shared pool. Deleting the org returns the target to the pool (the
--    stricter state).
ALTER TABLE servers ADD COLUMN dedicated_org_id UUID REFERENCES orgs (id) ON DELETE SET NULL;
ALTER TABLE clusters ADD COLUMN dedicated_org_id UUID REFERENCES orgs (id) ON DELETE SET NULL;
CREATE INDEX servers_dedicated_org_idx ON servers (dedicated_org_id)
    WHERE dedicated_org_id IS NOT NULL;
CREATE INDEX clusters_dedicated_org_idx ON clusters (dedicated_org_id)
    WHERE dedicated_org_id IS NOT NULL;

-- 2. Imported clusters that keep their own Traefik: its namespace (tenant
--    NetworkPolicies admit it) and ingress class (route annotation).
ALTER TABLE clusters ADD COLUMN ingress_namespace TEXT
    CHECK (ingress_namespace IS NULL OR (ingress_namespace <> '' AND length(ingress_namespace) <= 63));
ALTER TABLE clusters ADD COLUMN ingress_class TEXT
    CHECK (ingress_class IS NULL OR (ingress_class <> '' AND length(ingress_class) <= 253));

-- 3. Provisioned clusters: Kubeify's credential is a TokenRequest token
--    (no service-account-token Secret in the cluster); when it expires.
--    NULL on a provisioned cluster = the legacy long-lived Secret token,
--    replaced on the next reconfigure.
ALTER TABLE clusters ADD COLUMN credential_expires_at TIMESTAMPTZ;

-- 4. Kubernetes objects of purged resources and environments: a hard
--    delete records what to remove (claims of a resource; an environment's
--    whole namespace) and the k8s leader removes it. Rows written by a
--    trigger, so every purge path (resource, environment, project, org
--    cascades) is covered and a database restored from an older backup
--    never deletes anything it did not record.
CREATE TABLE k8s_purges (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id     UUID        NOT NULL,
    namespace      TEXT        NOT NULL CHECK (namespace <> '' AND length(namespace) <= 63),
    environment_id UUID        NOT NULL,
    -- NULL: the environment's namespace; else that resource's objects and
    -- claims.
    resource_id    UUID,
    attempts       INTEGER     NOT NULL DEFAULT 0,
    last_error     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX k8s_purges_cluster_idx ON k8s_purges (cluster_id, created_at);

CREATE FUNCTION k8s_purge_resource() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO k8s_purges (cluster_id, namespace, environment_id, resource_id)
    SELECT w.cluster_id, w.namespace, OLD.environment_id, OLD.id
    FROM k8s_workloads w WHERE w.resource_id = OLD.id;
    IF NOT FOUND THEN
        INSERT INTO k8s_purges (cluster_id, namespace, environment_id, resource_id)
        SELECT e.cluster_id, e.cluster_namespace, e.id, OLD.id
        FROM environments e
        WHERE e.id = OLD.environment_id AND e.cluster_id IS NOT NULL
          AND e.cluster_namespace IS NOT NULL;
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER resources_k8s_purge BEFORE DELETE ON resources
    FOR EACH ROW EXECUTE FUNCTION k8s_purge_resource();

CREATE FUNCTION k8s_purge_environment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.cluster_id IS NOT NULL AND OLD.cluster_namespace IS NOT NULL THEN
        INSERT INTO k8s_purges (cluster_id, namespace, environment_id, resource_id)
        VALUES (OLD.cluster_id, OLD.cluster_namespace, OLD.id, NULL);
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER environments_k8s_purge BEFORE DELETE ON environments
    FOR EACH ROW EXECUTE FUNCTION k8s_purge_environment();
