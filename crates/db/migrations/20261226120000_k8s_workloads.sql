-- Phase 6 (workloads half): Kubernetes-mode resources.
--
-- k8s_workloads: what Kubeify last applied for a resource in a cluster
-- (the live release, the blue-green color, the restart nonce) so the drift
-- reconciler re-renders exactly that, plus the status it observed (pods,
-- restarts, events) in plain language.
--
-- k8s_overrides: per-resource override patches (advanced mode). They are
-- copied into each deployment's snapshot (`config.kubernetes.overrides`),
-- so approvals cover them and a rollback re-applies the patches of its
-- release.
--
-- Expand-only: new tables. cluster_id has no foreign key on purpose: the
-- clusters half owns that table and removes bindings first.

CREATE TABLE k8s_workloads (
    resource_id        UUID        PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    cluster_id         UUID        NOT NULL,
    namespace          TEXT        NOT NULL CHECK (namespace <> '' AND length(namespace) <= 63),
    -- The deployment whose snapshot runs (serves traffic).
    release_id         UUID,
    -- The deployment that last changed what runs (deploy, scale, stop, ...).
    deployment_id      UUID,
    strategy           TEXT        NOT NULL DEFAULT 'rolling'
                       CHECK (strategy IN ('rolling', 'blue_green', 'canary')),
    -- Blue-green: the color serving traffic, and the release kept at zero
    -- replicas on the other color (instant switch back).
    active_color       TEXT        CHECK (active_color IN ('blue', 'green')),
    standby_release_id UUID,
    replicas           INTEGER     NOT NULL DEFAULT 1 CHECK (replicas >= 0),
    stopped            BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Set by "restart": rolls the pods without a configuration change.
    restart_nonce      TEXT,
    -- SHA-256 of the last applied object set (drift detection).
    applied_hash       TEXT,
    applied_at         TIMESTAMPTZ,
    drift_corrections  BIGINT      NOT NULL DEFAULT 0,
    last_drift_at      TIMESTAMPTZ,
    last_error         TEXT,
    -- {"summary": "...", "ready": n, "desired": n, "restarts": n, "pods": [...]}
    status             JSONB       NOT NULL DEFAULT '{}'::jsonb,
    status_at          TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX k8s_workloads_cluster ON k8s_workloads (cluster_id);

COMMENT ON TABLE k8s_workloads IS 'What Kubeify applied for a resource in a Kubernetes cluster, and its observed status.';

CREATE TABLE k8s_overrides (
    resource_id UUID        PRIMARY KEY REFERENCES resources (id) ON DELETE CASCADE,
    -- [{"target": "Deployment/web", "type": "json"|"merge", "patch": ...}]
    patches     JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(patches) = 'array'),
    revision    BIGINT      NOT NULL DEFAULT 1,
    updated_by  UUID,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE k8s_overrides IS 'Per-resource override patches applied after rendering (validated, policy re-checked).';
