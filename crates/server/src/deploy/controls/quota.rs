//! Resource quotas (spec §4) per project and per environment.
//!
//! Dimensions and what counts (live resources only; deleted ones and
//! those of deleted environments do not):
//!
//! | dimension        | counts                                                        |
//! |------------------|---------------------------------------------------------------|
//! | `resources`      | every resource (apps, services, databases, cron, volumes)     |
//! | `replicas`       | replicas of deployed, running workloads                       |
//! | `cpu_millicores` | `limits.cpu_millicores` × replicas of those workloads          |
//! | `memory_mb`      | `limits.memory_mb` × replicas of those workloads               |
//! | `storage_mb`     | declared `storage_mb`, else 1 GiB per owned volume             |
//!
//! While a CPU or memory quota applies, a workload without the matching
//! limit cannot run (`quota_exceeded` with `missing_limit`): unlimited
//! usage cannot be accounted. Compose stacks count per service from their
//! current release (their limits come from the compose file; a service
//! without a limit counts 0 — Kubernetes quotas in Phase 6 close this).
//!
//! A deployment in flight (queued, building, pushing or deploying; not a
//! stop) counts from the moment it is queued, with its own snapshot's
//! replicas and limits — a resource's first deploy has no current release
//! yet and a rollback runs an older snapshot — so several resources
//! deployed at once cannot together exceed a quota each fits alone. While
//! a rollout runs, a resource counts the larger of its current release and
//! the deployment in flight in every dimension.
//!
//! Checked at resource create/update/restore, at scale, and at every
//! deploy, redeploy, rollback and start (under a per-project advisory
//! lock, so concurrent changes cannot both fit the last slot).

use std::collections::BTreeMap;

use kubeify_core::deploy::ResourceKind;
use kubeify_core::deploy::spec::{DEFAULT_VOLUME_STORAGE_MB, ResourceSpec};
use kubeify_core::{EnvironmentId, ProjectId, ResourceId};
use kubeify_db::deploy::Resource;
use kubeify_db::deploy_controls::{self as dc, QuotaLimits, QuotaResource};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::error::ApiError;

/// Usage in every dimension.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct Usage {
    /// Resources.
    pub resources: i64,
    /// Replicas.
    pub replicas: i64,
    /// CPU in millicores.
    pub cpu_millicores: i64,
    /// Memory in MiB.
    pub memory_mb: i64,
    /// Storage in MiB.
    pub storage_mb: i64,
    /// Replicas running without a CPU limit.
    #[serde(skip)]
    pub unlimited_cpu: bool,
    /// Replicas running without a memory limit.
    #[serde(skip)]
    pub unlimited_memory: bool,
}

impl Usage {
    /// The larger of two usages, per dimension.
    fn max(&self, o: &Self) -> Self {
        Self {
            resources: self.resources.max(o.resources),
            replicas: self.replicas.max(o.replicas),
            cpu_millicores: self.cpu_millicores.max(o.cpu_millicores),
            memory_mb: self.memory_mb.max(o.memory_mb),
            storage_mb: self.storage_mb.max(o.storage_mb),
            unlimited_cpu: self.unlimited_cpu || o.unlimited_cpu,
            unlimited_memory: self.unlimited_memory || o.unlimited_memory,
        }
    }

    fn add(&mut self, o: &Self) {
        self.resources += o.resources;
        self.replicas += o.replicas;
        self.cpu_millicores += o.cpu_millicores;
        self.memory_mb += o.memory_mb;
        self.storage_mb += o.storage_mb;
        self.unlimited_cpu |= o.unlimited_cpu;
        self.unlimited_memory |= o.unlimited_memory;
    }
}

/// The usage of one resource. `running`: deployed and meant to run
/// (only then do replicas, CPU and memory count).
#[must_use]
pub fn usage_of(
    kind: Option<ResourceKind>,
    spec: &ResourceSpec,
    running: bool,
    compose_services: Option<&serde_json::Value>,
) -> Usage {
    let mut u = Usage {
        resources: 1,
        ..Usage::default()
    };
    let owned_volumes = if kind == Some(ResourceKind::Volume) {
        1
    } else {
        spec.volumes.iter().filter(|v| !v.shared).count()
    };
    u.storage_mb = match spec.storage_mb {
        Some(m) => i64::from(m),
        None => i64::try_from(owned_volumes).unwrap_or(0) * i64::from(DEFAULT_VOLUME_STORAGE_MB),
    };
    if !running || !kind.is_some_and(ResourceKind::runs_containers) {
        return u;
    }
    let services: Vec<ResourceSpec> = compose_services
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| serde_json::from_value(s["spec"].clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    let compose = !services.is_empty();
    let workloads = if compose {
        services
    } else {
        vec![spec.clone()]
    };
    for w in &workloads {
        let r = i64::from(w.replicas);
        u.replicas += r;
        match w.limits.cpu_millicores {
            Some(c) => u.cpu_millicores += i64::from(c) * r,
            None => u.unlimited_cpu |= r > 0 && !compose,
        }
        match w.limits.memory_mb {
            Some(m) => u.memory_mb += i64::from(m) * r,
            None => u.unlimited_memory |= r > 0 && !compose,
        }
    }
    u
}

/// A quota exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exceeded {
    /// `resources`, `replicas`, `cpu_millicores`, `memory_mb`, `storage_mb`.
    pub dimension: &'static str,
    /// The limit.
    pub limit: i64,
    /// Usage after the change.
    pub used: i64,
    /// The change needs a CPU/memory limit set (unlimited usage cannot be
    /// accounted).
    pub missing_limit: bool,
}

/// Checks usage after a change against limits. `subject` is the changed
/// resource's own usage (its missing limits matter; others' were accepted
/// before the quota existed and only count what they declare).
#[must_use]
pub fn check(limits: &QuotaLimits, total: &Usage, subject: &Usage) -> Option<Exceeded> {
    let dims: [(&'static str, Option<i64>, i64); 5] = [
        (
            "resources",
            limits.max_resources.map(i64::from),
            total.resources,
        ),
        (
            "replicas",
            limits.max_replicas.map(i64::from),
            total.replicas,
        ),
        (
            "cpu_millicores",
            limits.max_cpu_millicores,
            total.cpu_millicores,
        ),
        ("memory_mb", limits.max_memory_mb, total.memory_mb),
        ("storage_mb", limits.max_storage_mb, total.storage_mb),
    ];
    for (dimension, limit, used) in dims {
        let Some(limit) = limit else { continue };
        let missing = match dimension {
            "cpu_millicores" => subject.unlimited_cpu,
            "memory_mb" => subject.unlimited_memory,
            _ => false,
        };
        if missing || used > limit {
            return Some(Exceeded {
                dimension,
                limit,
                used,
                missing_limit: missing,
            });
        }
    }
    None
}

/// The changed resource, as quota accounting sees it.
#[derive(Debug, Clone)]
pub struct Subject<'a> {
    /// ID (absent from the stored rows when being created).
    pub id: ResourceId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Kind.
    pub kind: Option<ResourceKind>,
    /// The spec it will have.
    pub spec: &'a ResourceSpec,
    /// Whether it will run (deployed and not stopped).
    pub running: bool,
}

fn row_usage(r: &QuotaResource) -> Usage {
    let kind = ResourceKind::parse(&r.kind);
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone()).unwrap_or_default();
    let current = usage_of(
        kind,
        &spec,
        r.deployed && r.desired_state == "running",
        r.compose_services.as_ref(),
    );
    // A deployment in flight runs its own snapshot (with its replicas).
    let Some(inflight) = r
        .inflight_spec
        .as_ref()
        .and_then(|s| serde_json::from_value::<ResourceSpec>(s.clone()).ok())
    else {
        return current;
    };
    let mut run = inflight;
    run.replicas = r
        .inflight_replicas
        .and_then(|n| u32::try_from(n.max(0)).ok())
        .unwrap_or(run.replicas);
    let services = r
        .inflight_compose_services
        .as_ref()
        .or(r.compose_services.as_ref());
    current.max(&usage_of(kind, &run, true, services))
}

/// Usage of a project and of each of its environments.
#[must_use]
pub fn totals(
    rows: &[QuotaResource],
    skip: Option<ResourceId>,
) -> (Usage, BTreeMap<EnvironmentId, Usage>) {
    let mut project = Usage::default();
    let mut envs: BTreeMap<EnvironmentId, Usage> = BTreeMap::new();
    for r in rows.iter().filter(|r| Some(r.id) != skip) {
        let u = row_usage(r);
        project.add(&u);
        envs.entry(r.environment_id).or_default().add(&u);
    }
    (project, envs)
}

/// Refuses with `quota_exceeded` when `subject` would exceed its project's
/// or environment's quota. Takes the project's quota lock in `conn`'s
/// transaction (call before writing the change).
pub async fn enforce_subject(conn: &mut PgConnection, s: &Subject<'_>) -> Result<(), ApiError> {
    let project_q = dc::quota(&mut *conn, s.project_id, None).await?;
    let env_q = dc::quota(&mut *conn, s.project_id, Some(s.environment_id)).await?;
    if project_q.is_none() && env_q.is_none() {
        return Ok(());
    }
    dc::lock_project_quota(&mut *conn, s.project_id).await?;
    let rows = dc::quota_resources(&mut *conn, s.project_id).await?;
    let (mut project, mut envs) = totals(&rows, Some(s.id));
    let own = usage_of(s.kind, s.spec, s.running, None);
    // Compose stacks: the stored release's services are the best estimate.
    let own = match rows.iter().find(|r| r.id == s.id) {
        Some(r) if r.compose_services.is_some() => {
            usage_of(s.kind, s.spec, s.running, r.compose_services.as_ref())
        }
        _ => own,
    };
    project.add(&own);
    let mut env = envs.remove(&s.environment_id).unwrap_or_default();
    env.add(&own);
    for (scope, q, total) in [("environment", env_q, env), ("project", project_q, project)] {
        if let Some(q) = q
            && let Some(e) = check(&q, &total, &own)
        {
            return Err(super::quota_exceeded(scope, &e));
        }
    }
    Ok(())
}

/// [`enforce_subject`] for an existing resource with a prospective spec.
pub async fn enforce(
    conn: &mut PgConnection,
    r: &Resource,
    spec: &ResourceSpec,
    running: bool,
) -> Result<(), ApiError> {
    enforce_subject(
        conn,
        &Subject {
            id: r.id,
            project_id: r.project_id,
            environment_id: r.environment_id,
            kind: r.kind().ok(),
            spec,
            running,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(v: serde_json::Value) -> ResourceSpec {
        let mut base = json!({"source": {"type": "image", "image": "nginx:1"}});
        if let (Some(b), Some(x)) = (base.as_object_mut(), v.as_object()) {
            b.extend(x.clone());
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn usage_table() {
        let app = Some(ResourceKind::App);
        let cases: Vec<(Option<ResourceKind>, ResourceSpec, bool, Usage)> = vec![
            (
                app,
                spec(json!({"replicas": 3, "limits": {"cpu_millicores": 250, "memory_mb": 128}})),
                true,
                Usage {
                    resources: 1,
                    replicas: 3,
                    cpu_millicores: 750,
                    memory_mb: 384,
                    ..Usage::default()
                },
            ),
            // Not running: only the count and storage.
            (
                app,
                spec(json!({"replicas": 3, "volumes": [{"name": "d", "path": "/d"}]})),
                false,
                Usage {
                    resources: 1,
                    storage_mb: 1024,
                    ..Usage::default()
                },
            ),
            // Shared volumes are owned by the volume resource.
            (
                app,
                spec(
                    json!({"volumes": [{"name": "d", "path": "/d"}, {"name": "s", "path": "/s", "shared": true}],
                            "storage_mb": 5000, "replicas": 0}),
                ),
                true,
                Usage {
                    resources: 1,
                    storage_mb: 5000,
                    ..Usage::default()
                },
            ),
            (
                app,
                spec(json!({"replicas": 2})),
                true,
                Usage {
                    resources: 1,
                    replicas: 2,
                    unlimited_cpu: true,
                    unlimited_memory: true,
                    ..Usage::default()
                },
            ),
            (
                Some(ResourceKind::Volume),
                ResourceSpec::default(),
                true,
                Usage {
                    resources: 1,
                    storage_mb: 1024,
                    ..Usage::default()
                },
            ),
        ];
        for (kind, s, running, want) in cases {
            assert_eq!(usage_of(kind, &s, running, None), want, "{s:?}");
        }
        // Compose: per service, from the release.
        let services = json!([
            {"name": "web", "spec": {"replicas": 2, "limits": {"cpu_millicores": 100}}},
            {"name": "worker", "spec": {"replicas": 1}},
        ]);
        let u = usage_of(app, &ResourceSpec::default(), true, Some(&services));
        assert_eq!(
            (u.replicas, u.cpu_millicores, u.unlimited_cpu),
            (3, 200, false)
        );
    }

    #[test]
    fn check_table() {
        let limits = QuotaLimits {
            max_resources: Some(3),
            max_replicas: Some(4),
            max_cpu_millicores: Some(1000),
            max_memory_mb: None,
            max_storage_mb: Some(2048),
        };
        let u = |resources, replicas, cpu, storage| Usage {
            resources,
            replicas,
            cpu_millicores: cpu,
            storage_mb: storage,
            ..Usage::default()
        };
        let none = Usage::default();
        let cases: Vec<(Usage, Usage, Option<&str>)> = vec![
            (u(3, 4, 1000, 2048), none, None),
            (u(4, 0, 0, 0), none, Some("resources")),
            (u(1, 5, 0, 0), none, Some("replicas")),
            (u(1, 1, 1001, 0), none, Some("cpu_millicores")),
            (u(1, 1, 0, 3000), none, Some("storage_mb")),
            (
                u(1, 1, 0, 0),
                Usage {
                    unlimited_cpu: true,
                    ..none
                },
                Some("cpu_millicores"),
            ),
            // No memory quota: missing memory limits are fine.
            (
                u(1, 1, 0, 0),
                Usage {
                    unlimited_memory: true,
                    ..none
                },
                None,
            ),
        ];
        for (total, subject, want) in cases {
            assert_eq!(
                check(&limits, &total, &subject).map(|e| e.dimension),
                want,
                "{total:?}"
            );
        }
        let e = check(
            &limits,
            &u(1, 1, 0, 0),
            &Usage {
                unlimited_cpu: true,
                ..none
            },
        )
        .unwrap();
        assert!(e.missing_limit);
        assert!(check(&QuotaLimits::default(), &u(99, 99, 99, 99), &none).is_none());
    }

    #[test]
    fn totals_skip_the_subject_and_split_by_environment() {
        let e1 = EnvironmentId::generate();
        let e2 = EnvironmentId::generate();
        let row = |env, replicas: u32, deployed, desired: &str| QuotaResource {
            id: ResourceId::generate(),
            environment_id: env,
            kind: "app".into(),
            spec: json!({"source": {"type": "image", "image": "nginx:1"}, "replicas": replicas}),
            desired_state: desired.into(),
            deployed,
            compose_services: None,
            inflight_spec: None,
            inflight_replicas: None,
            inflight_compose_services: None,
        };
        let rows = vec![
            row(e1, 2, true, "running"),
            row(e1, 5, true, "stopped"),
            row(e2, 3, false, "running"),
            row(e2, 1, true, "running"),
        ];
        let (p, envs) = totals(&rows, None);
        assert_eq!((p.resources, p.replicas), (4, 3));
        assert_eq!(envs[&e1].replicas, 2);
        assert_eq!(envs[&e2].replicas, 1);
        let (p, _) = totals(&rows, Some(rows[0].id));
        assert_eq!((p.resources, p.replicas), (3, 1));
    }

    /// P4 R1: a deployment in flight counts before it lands — a first
    /// deploy (no current release yet), a rollback to a bigger snapshot,
    /// a start of a stopped resource — with its own snapshot's replicas
    /// and limits; during a rollout the larger of both counts.
    #[test]
    fn deployments_in_flight_count() {
        let env = EnvironmentId::generate();
        let snap = |replicas: u32, cpu: u32| {
            json!({"source": {"type": "image", "image": "nginx:1"}, "replicas": replicas,
                   "limits": {"cpu_millicores": cpu, "memory_mb": 64}})
        };
        let row = |deployed, desired: &str, inflight: Option<(u32, i32, u32)>| QuotaResource {
            id: ResourceId::generate(),
            environment_id: env,
            kind: "app".into(),
            spec: snap(1, 100),
            desired_state: desired.into(),
            deployed,
            compose_services: None,
            inflight_spec: inflight.map(|(r, _, cpu)| snap(r, cpu)),
            inflight_replicas: inflight.map(|(_, n, _)| n),
            inflight_compose_services: None,
        };
        // Never deployed, first deploy queued: 2 replicas × 250m.
        let first = row(false, "running", Some((1, 2, 250)));
        let u = row_usage(&first);
        assert_eq!((u.replicas, u.cpu_millicores, u.memory_mb), (2, 500, 128));
        // Without the deployment it counts nothing running.
        assert_eq!(row_usage(&row(false, "running", None)).replicas, 0);
        // Running 1 × 100m, rolling back to 3 × 50m: the larger per
        // dimension (3 replicas, 150m).
        let u = row_usage(&row(true, "running", Some((3, 3, 50))));
        assert_eq!((u.replicas, u.cpu_millicores), (3, 150));
        // Stopped, being started.
        let u = row_usage(&row(true, "stopped", Some((1, 1, 100))));
        assert_eq!(u.replicas, 1);
        // Several first deploys at once add up.
        let rows = vec![first.clone(), row(false, "running", Some((1, 2, 250)))];
        let (p, envs) = totals(&rows, None);
        assert_eq!((p.replicas, p.cpu_millicores), (4, 1000));
        assert_eq!(envs[&env].replicas, 4);
        let limits = QuotaLimits {
            max_replicas: Some(3),
            ..QuotaLimits::default()
        };
        assert_eq!(
            check(&limits, &p, &Usage::default()).map(|e| e.dimension),
            Some("replicas")
        );
    }
}
