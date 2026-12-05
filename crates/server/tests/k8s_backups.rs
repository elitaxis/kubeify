//! Backups of Kubernetes-mode resources end to end (Phase 7): a real
//! kubeify-server (Postgres, an in-process agent that runs the pipeline), a
//! throwaway k3s cluster in Docker (local-path storage) and MinIO as the
//! destination.
//!
//! - PostgreSQL StatefulSet: dump through `pods/exec` with a per-run
//!   ServiceAccount token, automatic restore test in a throwaway namespace,
//!   restore over the live database (typed confirmation, safety backup)
//!   and into a new database in another environment (namespace);
//! - Redis StatefulSet: restore over live data (scaled to zero, the claim
//!   rewritten from a helper pod, scaled back);
//! - a PVC archive of an app's volume: restore over it, into a new volume
//!   resource (new claim), and a restore test;
//! - CSI snapshots refused with the reason (local-path has none);
//! - final council (Sol #2, #3): a claim that carries another resource's
//!   label is never backed up or overwritten; restores record their plan
//!   before the first change and resume from their steps after a crash
//!   (archive: after scaling down; CSI: after deleting the claim);
//! - final council round 2 (Sol #3, #4): a CSI restore whose original
//!   claim is gone stays running while the API server is unreachable (or
//!   another claim holds the name) and completes once it can;
//! - no per-run access objects, helper pods or restore-test namespaces
//!   are left behind.
//!
//! Containers are named `kubeify-p7k8s-*` and removed when the test ends.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::core::v1::{Namespace, PersistentVolumeClaim, Pod, ServiceAccount};
use kube::api::{Api, AttachParams, ListParams, PostParams};
use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::{EnvironmentId, Error as CoreError};
use kubeify_db::testing::TestDatabase;
use kubeify_server::k8s::lock::ResourceLock;
use kubeify_server::k8s::{ApiEndpoint, ClusterAccess, ClusterTarget, EnvironmentTarget};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use common::{Api as Http, expect};

/// k3s v1.36.6 (the clusters half's pinned image).
const K3S_IMAGE: &str = "mirror.gcr.io/rancher/k3s:v1.36.6-k3s1@sha256:88d3fac10eb4a429d3c5275f4868fe4b13620f6bbca5bdb5dca0627ac76ae2a0";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
/// A community MinIO server build (see `tests/backups.rs`).
const MINIO: &str =
    "sourcemation/minio@sha256:538065d2dd0ef360fe3f22f25d2384e6bae9075b6d2603cb5587193bd73e6276";
const S3_KEY: &str = "kubeifytest";
const S3_SECRET: &str = "kubeifytest-secret-0451";
const BUCKET: &str = "kubeify-k8s-backups";

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn host_port(container: &str, port: &str) -> u16 {
    docker(&["port", container, port])
        .unwrap()
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .unwrap()
}

/// Removes the named containers (and their volumes) on drop.
struct Containers(Vec<String>);

impl Drop for Containers {
    fn drop(&mut self) {
        for c in &self.0 {
            let _ = docker(&["rm", "-f", "-v", c]);
        }
    }
}

/// A single-node k3s with local-path storage; returns its kubeconfig.
async fn k3s(guard: &mut Containers) -> String {
    let dir = std::env::temp_dir().join(format!("kubeify-p7k8s-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let reg = dir.join("registries.yaml");
    std::fs::write(
        &reg,
        "mirrors:\n  docker.io:\n    endpoint:\n      - \"https://mirror.gcr.io\"\n",
    )
    .unwrap();
    let name = format!(
        "kubeify-p7k8s-k3s-{}",
        &Uuid::now_v7().simple().to_string()[24..]
    );
    docker(&[
        "run",
        "-d",
        "--privileged",
        "--name",
        &name,
        "--label",
        "dev.kubeify.test=p7-k8s-backups",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/var/run",
        "-v",
        &format!("{}:/etc/rancher/k3s/registries.yaml:ro", reg.display()),
        "-p",
        "127.0.0.1::6443",
        K3S_IMAGE,
        "server",
        "--disable=metrics-server",
        "--disable=traefik",
        "--tls-san=127.0.0.1",
        "--node-name=bk-node",
    ])
    .unwrap();
    guard.0.push(name.clone());
    let api_port = host_port(&name, "6443/tcp");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let ready = docker(&[
            "exec",
            &name,
            "kubectl",
            "-n",
            "kube-system",
            "get",
            "deploy",
            "local-path-provisioner",
            "-o",
            "jsonpath={.status.availableReplicas}",
        ])
        .is_ok_and(|o| o == "1");
        if ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "k3s did not come up: {}",
            docker(&["logs", "--tail", "40", &name]).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    docker(&["exec", &name, "cat", "/etc/rancher/k3s/k3s.yaml"])
        .unwrap()
        .replace(
            "https://127.0.0.1:6443",
            &format!("https://127.0.0.1:{api_port}"),
        )
}

async fn kube_config(kubeconfig: &str) -> Result<kube::Config, CoreError> {
    let kc = kube::config::Kubeconfig::from_yaml(kubeconfig).map_err(CoreError::internal)?;
    kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
        .await
        .map_err(CoreError::internal)
}

/// Test cluster access: environments bound by the test; agents reach the
/// API server at the kubeconfig's address.
#[derive(Debug)]
struct TestAccess {
    kubeconfig: String,
    cluster: Uuid,
    bound: Mutex<HashMap<EnvironmentId, String>>,
    /// Kubeify's clients reach no API server while set (an outage).
    outage: Arc<AtomicBool>,
}

#[async_trait]
impl ClusterAccess for TestAccess {
    async fn environment_target(
        &self,
        env: EnvironmentId,
    ) -> Result<Option<EnvironmentTarget>, CoreError> {
        Ok(self
            .bound
            .lock()
            .unwrap()
            .get(&env)
            .map(|ns| EnvironmentTarget {
                cluster: ClusterTarget::k3s(self.cluster),
                namespace: ns.clone(),
            }))
    }

    async fn client(&self, _cluster: Uuid) -> Result<kube::Client, CoreError> {
        let mut config = kube_config(&self.kubeconfig).await?;
        if self.outage.load(Ordering::SeqCst) {
            // Nothing listens there: every request fails.
            config.cluster_url = "https://127.0.0.1:1".parse().map_err(CoreError::internal)?;
        }
        kube::Client::try_from(config).map_err(CoreError::internal)
    }

    async fn clusters(&self) -> Result<Vec<ClusterTarget>, CoreError> {
        Ok(vec![ClusterTarget::k3s(self.cluster)])
    }

    async fn api_endpoint(&self, _cluster: Uuid) -> Result<ApiEndpoint, CoreError> {
        Ok(ApiEndpoint::of_config(
            &kube_config(&self.kubeconfig).await?,
        ))
    }
}

fn timing() -> Timing {
    Timing {
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(500),
        connect_timeout: Duration::from_secs(5),
        renew_check: Duration::from_secs(3600),
        suspended_backoff: Duration::from_millis(200),
    }
}

fn paths(dir: &Path) -> Paths {
    Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    }
}

async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_state(api: &Http, path: &str, field: &str, pending: &[&str], secs: u64) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let v = expect(&api.get(path).await, 200);
        let st = v[field].as_str().unwrap_or_default().to_owned();
        if !pending.contains(&st.as_str()) {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{path} stuck in {st}: {v}"
        );
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
}

async fn wait_backup(api: &Http, id: &str) -> Value {
    wait_state(
        api,
        &format!("/api/v1/backups/{id}"),
        "status",
        &["queued", "running"],
        900,
    )
    .await
}

async fn wait_restore(api: &Http, id: &str) -> Value {
    wait_state(
        api,
        &format!("/api/v1/backup-restores/{id}"),
        "status",
        &["queued", "running"],
        1200,
    )
    .await
}

async fn wait_restore_test(api: &Http, id: &str) -> Value {
    wait_state(
        api,
        &format!("/api/v1/backups/{id}"),
        "restore_test_status",
        &["pending", "running", ""],
        900,
    )
    .await
}

/// Waits for a resource's latest deployment; panics with its log when it
/// did not succeed.
async fn wait_deployed(api: &Http, rid: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let id = loop {
        let l = expect(
            &api.get(&format!("/api/v1/resources/{rid}/deployments"))
                .await,
            200,
        );
        if let Some(id) = l["items"][0]["id"].as_str() {
            break id.to_owned();
        }
        assert!(tokio::time::Instant::now() < deadline, "no deployment");
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(480);
    loop {
        let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        let st = d["deployment"]["state"].as_str().unwrap().to_owned();
        if st == "succeeded" {
            return;
        }
        if ["failed", "cancelled"].contains(&st.as_str()) {
            let l = expect(
                &api.get(&format!("/api/v1/deployments/{id}/logs?limit=500"))
                    .await,
                200,
            );
            panic!("deployment of {rid} {st}: {d}\n{l}");
        }
        assert!(tokio::time::Instant::now() < deadline, "deployment stuck");
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
}

/// Runs `sh -c script` in a pod's container; returns stdout and success.
async fn sh(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    container: &str,
    script: &str,
) -> (String, bool) {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut p = api
        .exec(
            pod,
            vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()],
            &AttachParams::default()
                .container(container.to_owned())
                .stderr(false),
        )
        .await
        .unwrap();
    let mut out = String::new();
    if let Some(mut so) = p.stdout() {
        let _ = so.read_to_string(&mut out).await;
    }
    let ok = match p.take_status() {
        Some(s) => s
            .await
            .is_some_and(|st| st.status.as_deref() == Some("Success")),
        None => false,
    };
    (out, ok)
}

/// The running, ready pod of a workload.
async fn ready_pod(client: &kube::Client, ns: &str, workload: &str) -> String {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let pods = api
            .list(&ListParams::default().labels(&format!("kubeify.dev/workload={workload}")))
            .await
            .unwrap();
        if let Some(n) = pods.items.into_iter().find_map(|p| {
            let ready = p.metadata.deletion_timestamp.is_none()
                && p.status.as_ref().is_some_and(|s| {
                    s.container_statuses.iter().flatten().all(|c| c.ready)
                        && s.phase.as_deref() == Some("Running")
                });
            if ready { p.metadata.name } else { None }
        }) {
            return n;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no ready pod of {workload}"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Retries a shell command in a workload's pod until it prints `want`.
async fn eventually(client: &kube::Client, ns: &str, workload: &str, script: &str, want: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    let mut last = String::new();
    while tokio::time::Instant::now() < deadline {
        let pod = ready_pod(client, ns, workload).await;
        let (out, _) = sh(client, ns, &pod, "app", script).await;
        if out.trim() == want {
            return;
        }
        last = out;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    panic!("{workload}: `{script}` printed {last:?}, want {want:?}");
}

/// Council R4 (DS 7–8 N12): a restore records, before it dispatches,
/// what any instance needs to clean up after it (helper pod, grant,
/// workloads scaled to zero), and an instance that takes over an
/// interrupted restore runs that cleanup once the agent's command
/// answered and finishes the row from the answer.
async fn takeover_cleanup(
    db: &TestDatabase,
    s: &kubeify_server::RunningServer,
    kube: &kube::Client,
    ns: &str,
    restore: Uuid,
) {
    let rs = kubeify_db::backups::restore_run_state(&db.pool, restore)
        .await
        .unwrap()
        .expect("run state recorded");
    let k = &rs["kubernetes"];
    assert_eq!(k["namespace"], ns, "{rs}");
    let helper = k["helper"].as_str().unwrap();
    assert!(helper.starts_with("kubeify-backup-"), "{rs}");
    assert_eq!(k["grant"], helper, "{rs}");
    assert_eq!(k["scaled"], json!([["StatefulSet", "cache", 1]]), "{rs}");
    // Each step recorded as it was done (final council Sol #2).
    assert_eq!(k["steps"], json!(["scaled", "helper", "grant"]), "{rs}");
    let command: Uuid =
        sqlx::query_scalar("SELECT agent_command_id FROM backup_restores WHERE id = $1")
            .bind(restore)
            .fetch_one(&db.pool)
            .await
            .unwrap();

    // What an instance that died mid-restore left behind.
    let name = "kubeify-backup-takeover";
    let sas: Api<ServiceAccount> = Api::namespaced(kube.clone(), ns);
    let sa: ServiceAccount = serde_json::from_value(json!({
        "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "kubeify",
                                              "kubeify.dev/role": "backup-access"}}
    }))
    .unwrap();
    sas.create(&PostParams::default(), &sa).await.unwrap();
    let pods: Api<Pod> = Api::namespaced(kube.clone(), ns);
    let pod: Pod = serde_json::from_value(json!({
        "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "kubeify",
                                              "kubeify.dev/role": "backup"}},
        "spec": {"containers": [{"name": "helper", "image": BUSYBOX, "command": ["sleep", "600"]}],
                 "terminationGracePeriodSeconds": 0}
    }))
    .unwrap();
    pods.create(&PostParams::default(), &pod).await.unwrap();
    let sets: Api<StatefulSet> = Api::namespaced(kube.clone(), ns);
    sets.patch(
        "cache",
        &kube::api::PatchParams::default(),
        &kube::api::Patch::Merge(json!({"spec": {"replicas": 0}})),
    )
    .await
    .unwrap();
    // Its restore row: the job is gone, the command answered.
    let id = Uuid::now_v7();
    let state = json!({
        "server_id": rs["server_id"],
        "kubernetes": {"cluster_id": k["cluster_id"], "namespace": ns, "grant": name,
                       "helper": name, "scaled": [["StatefulSet", "cache", 1]]},
    });
    sqlx::query(
        "INSERT INTO backup_restores (id, org_id, backup_id, target_resource_id,
             target_resource_name, mode, status, job_id, agent_command_id, run_state,
             started_at, created_at)
         SELECT $1, org_id, backup_id, target_resource_id, target_resource_name, mode,
                'running', $2, $3, $4, now(), now() - interval '5 minutes'
         FROM backup_restores WHERE id = $5",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(command)
    .bind(&state)
    .bind(restore)
    .execute(&db.pool)
    .await
    .unwrap();
    kubeify_server::backup::restore::finish_stuck(s.state(), id)
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM backup_restores WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(status, "succeeded");
    assert_eq!(
        sets.get("cache").await.unwrap().spec.unwrap().replicas,
        Some(1),
        "scaled back"
    );
    assert_no_leftovers(kube, ns).await;
}

/// A restore row of `backup` over the `files` app, `running`, with a
/// recorded run state and `job` (a dead one for the sweep; none for a
/// re-run, which [`rerun`] queues).
async fn restore_row(
    db: &TestDatabase,
    backup: Uuid,
    target: &str,
    run_state: &Value,
    job: Option<Uuid>,
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_restores (id, org_id, backup_id, target_resource_id,
             target_resource_name, mode, status, job_id, run_state, started_at, created_at)
         SELECT $1, org_id, id, $2, 'files', 'same', 'running', $3, $4, now(),
                now() - interval '5 minutes'
         FROM backups WHERE id = $5",
    )
    .bind(id)
    .bind(target.parse::<Uuid>().unwrap())
    .bind(job)
    .bind(run_state)
    .bind(backup)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// Queues the restore job for a row (a re-run after a restart).
async fn rerun(s: &kubeify_server::RunningServer, db: &TestDatabase, restore: Uuid) {
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::backup::restore::RestoreJob;
    let job = s
        .state()
        .queue
        .enqueue(
            &RestoreJob {
                restore_id: restore,
                safety_backup: false,
                target_volume: None,
            },
            EnqueueOptions::new(),
        )
        .await
        .unwrap();
    kubeify_db::backups::set_restore_job(&db.pool, restore, job.id().as_uuid())
        .await
        .unwrap();
}

async fn restore_state(db: &TestDatabase, id: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, error FROM backup_restores WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

/// Final council: Sol #3 (a claim with the target's name but another
/// resource's label is refused before anything changes) and Sol #2
/// (restores resume from the steps they recorded: an archive restore
/// that died after scaling down, a CSI restore that died after deleting
/// the claim — re-run and swept — and one that died before deleting it).
#[allow(clippy::too_many_arguments)]
async fn final_council_restores(
    db: &TestDatabase,
    s: &kubeify_server::RunningServer,
    api: &Http,
    kube: &kube::Client,
    ns: &str,
    files: &str,
    vb_id: &str,
    cluster: &Value,
    outage: &AtomicBool,
) {
    use kube::api::{Patch, PatchParams};
    let deps: Api<Deployment> = Api::namespaced(kube.clone(), ns);
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), ns);
    let replicas = || {
        let deps = deps.clone();
        async move { deps.get("files").await.unwrap().spec.unwrap().replicas }
    };
    let scale = |n: i32| {
        let deps = deps.clone();
        async move {
            deps.patch(
                "files",
                &PatchParams::default(),
                &Patch::Merge(json!({"spec": {"replicas": n}})),
            )
            .await
            .unwrap();
        }
    };
    let owner_label =
        |v: &str| Patch::Merge(json!({"metadata": {"labels": {"kubeify.dev/resource-id": v}}}));
    let vb: Uuid = vb_id.parse().unwrap();

    // Sol #3: `files-data` labelled as another resource's claim.
    claims
        .patch(
            "files-data",
            &PatchParams::default(),
            &owner_label(&Uuid::now_v7().to_string()),
        )
        .await
        .unwrap();
    let r = expect(
        &api.post(
            &format!("/api/v1/backups/{vb_id}/restore"),
            json!({"mode": "same", "confirm": "files"}),
        )
        .await,
        202,
    );
    let r = wait_restore(api, r["id"].as_str().unwrap()).await;
    assert_eq!(r["status"], "failed", "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("belongs to another resource"),
        "{r}"
    );
    assert!(
        r["safety_backup_id"].is_null(),
        "no safety backup of it: {r}"
    );
    assert_eq!(replicas().await, Some(1), "nothing was stopped");
    claims
        .patch("files-data", &PatchParams::default(), &owner_label(files))
        .await
        .unwrap();

    // Sol #2, archive: died right after scaling down (no helper yet).
    let after_scale = |name: &str| {
        json!({"server_id": null, "kubernetes": {"cluster_id": cluster, "namespace": ns,
               "grant": name, "helper": name, "scaled": [["Deployment", "files", 1]],
               "steps": ["scaled"]}})
    };
    scale(0).await;
    let id = restore_row(
        db,
        vb,
        files,
        &after_scale("kubeify-backup-crash1"),
        Some(Uuid::now_v7()),
    )
    .await;
    kubeify_server::backup::restore::finish_stuck(s.state(), id)
        .await
        .unwrap();
    assert_eq!(
        restore_state(db, id).await.0,
        "failed",
        "nothing was written"
    );
    assert_eq!(replicas().await, Some(1), "the recorded replicas, not 0");
    // ... and a re-run of its job completes the restore.
    scale(0).await;
    let id = restore_row(db, vb, files, &after_scale("kubeify-backup-crash2"), None).await;
    rerun(s, db, id).await;
    let r = wait_restore(api, &id.to_string()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    assert_eq!(replicas().await, Some(1));
    eventually(kube, ns, "files", "cat /data/docs/a.txt", "original").await;
    assert_no_leftovers(kube, ns).await;

    // Sol #2, CSI: the replacement claim as recorded before the original
    // was deleted (local-path has no snapshots: a plain claim stands in).
    let snap = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name,
             trigger, source_kind, volume, method, status, dir, finished_at)
         SELECT $1, org_id, project_id, environment_id, id, slug, 'manual', 'volume', 'data',
                'snapshot', 'succeeded', '', now()
         FROM resources WHERE id = $2",
    )
    .bind(snap)
    .bind(files.parse::<Uuid>().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    let current = claims.get("files-data").await.unwrap();
    let mut spec = serde_json::to_value(current.spec.unwrap()).unwrap();
    spec.as_object_mut().unwrap().remove("volumeName");
    let object = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "files-data", "namespace": ns, "labels": current.metadata.labels},
        "spec": spec});
    let csi = |steps: Value| {
        json!({"kubernetes": {"cluster_id": cluster, "namespace": ns,
               "scaled": [["Deployment", "files", 1]], "steps": steps,
               "claim": {"name": "files-data", "object": object, "replace": true}}})
    };
    let delete_claim = || async {
        scale(0).await;
        kubeify_server::backup::kube::delete_claim(kube, ns, "files-data", None)
            .await
            .unwrap();
    };
    let restored = || async {
        let c = claims.get("files-data").await.unwrap();
        assert_eq!(
            c.metadata.labels.unwrap()["kubeify.dev/resource-id"],
            files,
            "the recorded claim"
        );
        assert_eq!(replicas().await, Some(1), "scaled back");
        ready_pod(kube, ns, "files").await;
    };
    // Round 3 (Sol #2): a rollout that got past the API (no recovery
    // recorded yet) is refused where it applies, and a stop scales down
    // without creating the claim from the release.
    let ended = |id: String| async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        loop {
            let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
            let d = d["deployment"].clone();
            if ["succeeded", "failed", "cancelled"].contains(&d["state"].as_str().unwrap()) {
                return d;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "deployment stuck: {d}"
            );
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
    };
    let op = |path: &'static str| async move {
        expect(
            &api.post(&format!("/api/v1/resources/{files}/{path}"), json!({}))
                .await,
            202,
        )["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // Round 4 (Sol): the overlap. The test holds the claim's lock as a
    // restore does while it reads the claim and records its plan; a
    // rollout started before the plan exists cannot apply meanwhile (it
    // would recreate the claim the restore is about to delete)...
    let environment: Uuid =
        sqlx::query_scalar("SELECT environment_id FROM resources WHERE id = $1")
            .bind(files.parse::<Uuid>().unwrap())
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let held = ResourceLock::claims(
        &db.pool,
        environment,
        &["files-data"],
        Duration::from_secs(10),
    )
    .await
    .unwrap()
    .unwrap();
    let deploy = op("deploy").await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let d = expect(
        &api.get(&format!("/api/v1/deployments/{deploy}")).await,
        200,
    );
    assert!(
        !["succeeded", "failed", "cancelled"].contains(&d["deployment"]["state"].as_str().unwrap()),
        "the rollout waits for the claim: {d}"
    );
    // ... the restore records its plan and deletes the claim (died after
    // that; the job runs again below), then lets go of the lock. (An
    // active restore keeps the reconciler from re-creating the claim.)
    let id = restore_row(
        db,
        snap,
        files,
        &csi(json!(["scaled", "claim_deleted"])),
        None,
    )
    .await;
    delete_claim().await;
    held.release().await;
    // The rollout sees the plan once it has the lock.
    let d = ended(deploy).await;
    assert_eq!(d["state"], "failed", "{d}");
    assert!(
        d["error_message"]
            .as_str()
            .unwrap_or_default()
            .contains("replacing the volume claim files-data"),
        "{d}"
    );
    assert!(
        claims.get_opt("files-data").await.unwrap().is_none(),
        "no empty claim under the name"
    );
    let d = ended(op("deploy").await).await;
    assert_eq!(d["state"], "failed", "{d}");
    assert!(
        d["error_message"]
            .as_str()
            .unwrap_or_default()
            .contains("replacing the volume claim files-data"),
        "{d}"
    );
    let d = ended(op("stop").await).await;
    assert_eq!(d["state"], "succeeded", "{d}");
    assert!(
        claims.get_opt("files-data").await.unwrap().is_none(),
        "no empty claim under the name"
    );
    rerun(s, db, id).await;
    let r = wait_restore(api, &id.to_string()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    // Stopped meanwhile: the restore does not start it again (round 4
    // note).
    assert_eq!(
        replicas().await,
        Some(0),
        "a stopped resource stays stopped"
    );
    let d = ended(op("start").await).await;
    assert_eq!(d["state"], "succeeded", "{d}");
    restored().await;
    // Died after deleting the claim; the job died too (the sweep).
    let id = restore_row(
        db,
        snap,
        files,
        &csi(json!(["scaled", "claim_deleted"])),
        None,
    )
    .await;
    delete_claim().await;
    kubeify_server::backup::restore::finish_stuck(s.state(), id)
        .await
        .unwrap();
    assert_eq!(
        restore_state(db, id).await.0,
        "succeeded",
        "completed from its record"
    );
    restored().await;

    // Round 2 (Sol #3): the API server is unreachable after the claim was
    // deleted, through the job's attempt. The restore stays running (the
    // target locked, not cancellable) instead of finishing without the
    // claim; once the cluster is back the sweep recreates the claim from
    // the record and scales back.
    let recovery = |id: Uuid| async move {
        let (_, v) = api.get(&format!("/api/v1/backup-restores/{id}")).await;
        v["recovery"].as_str().map(str::to_owned)
    };
    let id = restore_row(
        db,
        snap,
        files,
        &csi(json!(["scaled", "claim_deleted"])),
        None,
    )
    .await;
    delete_claim().await;
    outage.store(true, Ordering::SeqCst);
    rerun(s, db, id).await;
    wait_for(
        "the recovery to be pending",
        Duration::from_secs(120),
        || async { recovery(id).await.is_some() },
    )
    .await;
    assert_eq!(restore_state(db, id).await.0, "running");
    assert!(claims.get_opt("files-data").await.unwrap().is_none());
    assert_eq!(replicas().await, Some(0), "not started without its claim");
    let refused = expect(
        &api.post(&format!("/api/v1/backup-restores/{id}/cancel"), json!({}))
            .await,
        409,
    );
    assert_eq!(refused["reason"], "restore_recovering", "{refused}");
    // A deploy would render an empty claim under the name: it waits.
    let refused = expect(
        &api.post(&format!("/api/v1/resources/{files}/deploy"), json!({}))
            .await,
        409,
    );
    assert_eq!(refused["reason"], "restore_recovering", "{refused}");
    outage.store(false, Ordering::SeqCst);
    let r = wait_restore(api, &id.to_string()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    assert!(r["recovery"].is_null(), "{r}");
    restored().await;

    // Round 2 (Sol #4): another claim takes the name in the replacement
    // window. It is not accepted as the restored claim: the restore stays
    // pending until that claim is gone, then recreates its own.
    let id = restore_row(
        db,
        snap,
        files,
        &csi(json!(["scaled", "claim_deleted"])),
        None,
    )
    .await;
    delete_claim().await;
    let mut foreign: PersistentVolumeClaim = serde_json::from_value(object.clone()).unwrap();
    foreign.metadata.labels = Some(
        [(
            "kubeify.dev/resource-id".to_owned(),
            Uuid::now_v7().to_string(),
        )]
        .into_iter()
        .collect(),
    );
    claims
        .create(&PostParams::default(), &foreign)
        .await
        .unwrap();
    // Its job died: the scheduler's sweep takes it from here.
    sqlx::query("UPDATE backup_restores SET job_id = $2 WHERE id = $1")
        .bind(id)
        .bind(Uuid::now_v7())
        .execute(&db.pool)
        .await
        .unwrap();
    wait_for(
        "the foreign claim to be refused",
        Duration::from_secs(120),
        || async {
            recovery(id)
                .await
                .is_some_and(|r| r.contains("ownership label"))
        },
    )
    .await;
    assert_eq!(restore_state(db, id).await.0, "running");
    kubeify_server::backup::kube::delete_claim(kube, ns, "files-data", None)
        .await
        .unwrap();
    let r = wait_restore(api, &id.to_string()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    restored().await;
    // Died after scaling down, before deleting: the sweep leaves the claim.
    let uid = claims.get("files-data").await.unwrap().metadata.uid;
    let mut planned = csi(json!(["scaled"]));
    planned["kubernetes"]["claim"]["original_uid"] = json!(uid);
    scale(0).await;
    let id = restore_row(db, snap, files, &planned, Some(Uuid::now_v7())).await;
    kubeify_server::backup::restore::finish_stuck(s.state(), id)
        .await
        .unwrap();
    assert_eq!(restore_state(db, id).await.0, "failed");
    assert_eq!(
        claims.get("files-data").await.unwrap().metadata.uid,
        uid,
        "untouched"
    );
    assert_eq!(replicas().await, Some(1));

    // Round 3 (Sol #3): an older plan without the original's UID that
    // recorded `scaled` only, and its job runs again. Whatever claim holds
    // the name cannot be identified (the original may already be gone):
    // nothing is deleted by name, and the restore stays pending with the
    // reason until someone checks (here: abandons the recovery).
    scale(0).await;
    let id = restore_row(db, snap, files, &csi(json!(["scaled"])), None).await;
    rerun(s, db, id).await;
    wait_for(
        "the unidentified claim to hold the restore",
        Duration::from_secs(120),
        || async {
            recovery(id)
                .await
                .is_some_and(|r| r.contains("cannot be identified"))
        },
    )
    .await;
    assert_eq!(restore_state(db, id).await.0, "running");
    assert_eq!(
        claims.get("files-data").await.unwrap().metadata.uid,
        uid,
        "nothing deleted by name"
    );
    assert_eq!(replicas().await, Some(0), "not started on it either");
    expect(
        &api.post(
            &format!("/api/v1/backup-restores/{id}/cancel?abandon_recovery=true"),
            json!({}),
        )
        .await,
        202,
    );
    assert_eq!(restore_state(db, id).await.0, "failed");
    scale(1).await;

    // Round 4 (Sol): a CSI restore waits for an apply holding the claim
    // before it reads the claim and records its plan, then goes on (here
    // to refuse a claim relabelled meanwhile, so nothing changes).
    let snap2 = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name,
             trigger, source_kind, volume, method, status, dir, finished_at, kubernetes)
         SELECT $1, org_id, project_id, environment_id, id, slug, 'manual', 'volume', 'data',
                'snapshot', 'succeeded', '', now(), $3
         FROM resources WHERE id = $2",
    )
    .bind(snap2)
    .bind(files.parse::<Uuid>().unwrap())
    .bind(
        json!({"snapshot": "files-snap", "cluster_id": cluster, "namespace": ns,
                 "claim": "files-data"}),
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let id = restore_row(db, snap2, files, &json!({}), None).await;
    let backup = kubeify_db::backups::get_backup(&db.pool, snap2)
        .await
        .unwrap()
        .unwrap();
    let target = kubeify_db::deploy::get_resource(
        &db.pool,
        kubeify_core::ResourceId::from_uuid(files.parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let held = ResourceLock::claims(
        &db.pool,
        target.environment_id.as_uuid(),
        &["files-data"],
        Duration::from_secs(10),
    )
    .await
    .unwrap()
    .unwrap();
    let state = s.state().clone();
    let restore = tokio::spawn(async move {
        let journal = kubeify_server::backup::kube_run::Journal {
            state: &state,
            restore: id,
            server: None,
        };
        kubeify_server::backup::kube_run::restore_snapshot(
            &state, &backup, &target, "data", &journal,
        )
        .await
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!restore.is_finished(), "the restore waits for the apply");
    claims
        .patch(
            "files-data",
            &PatchParams::default(),
            &owner_label(&Uuid::now_v7().to_string()),
        )
        .await
        .unwrap();
    held.release().await;
    let res = tokio::time::timeout(Duration::from_secs(120), restore)
        .await
        .expect("goes on once the lock is free")
        .unwrap();
    assert!(
        res.as_ref()
            .is_err_and(|e| e.contains("belongs to another resource")),
        "read the claim after the apply: {res:?}"
    );
    assert_eq!(
        claims.get("files-data").await.unwrap().metadata.uid,
        uid,
        "untouched"
    );
    assert_eq!(replicas().await, Some(1));
    claims
        .patch("files-data", &PatchParams::default(), &owner_label(files))
        .await
        .unwrap();
    sqlx::query("UPDATE backup_restores SET status = 'failed', finished_at = now() WHERE id = $1")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
}

/// Council R5 (DS 7–8 note 1): a restore test whose job died after its
/// agent command answered is finished from that answer by the sweep — not
/// failed as interrupted — and its scratch namespace is removed.
async fn test_takeover_cleanup(
    db: &TestDatabase,
    s: &kubeify_server::RunningServer,
    kube: &kube::Client,
    backup: &str,
) {
    let id: Uuid = backup.parse().unwrap();
    let name = kubeify_server::backup::kube::scratch_namespace_name(id);
    // What an instance that died mid-test left behind.
    let nss: Api<Namespace> = Api::all(kube.clone());
    let ns: Namespace = serde_json::from_value(json!({
        "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "kubeify",
                                              "kubeify.dev/role": "restore-test"}}
    }))
    .unwrap();
    nss.create(&PostParams::default(), &ns).await.unwrap();
    sqlx::query(
        "UPDATE backups SET restore_test_status = 'running', restore_test_message = NULL,
                restore_test_at = now() - interval '5 minutes'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
    kubeify_server::backup::restore::finish_stuck_test(s.state(), id)
        .await
        .unwrap();
    let (status, msg): (String, Option<String>) = sqlx::query_as(
        "SELECT restore_test_status, restore_test_message FROM backups WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(status, "passed", "{msg:?}");
    wait_for(
        "the scratch namespace removed",
        Duration::from_secs(180),
        || async {
            nss.get_opt(&name)
                .await
                .unwrap()
                .is_none_or(|n| n.metadata.deletion_timestamp.is_some())
        },
    )
    .await;
}

/// Nothing of a run stays in the namespace: per-run ServiceAccounts and
/// helper pods (restore-test namespaces terminate in the background).
async fn assert_no_leftovers(client: &kube::Client, ns: &str) {
    wait_for(
        "per-run objects removed",
        Duration::from_secs(120),
        || async {
            let sas: Api<ServiceAccount> = Api::namespaced(client.clone(), ns);
            let pods: Api<Pod> = Api::namespaced(client.clone(), ns);
            let sa = sas
                .list(&ListParams::default().labels("kubeify.dev/role=backup-access"))
                .await
                .unwrap()
                .items
                .len();
            let helpers = pods
                .list(&ListParams::default().labels("kubeify.dev/role=backup"))
                .await
                .unwrap()
                .items
                .into_iter()
                .filter(|p| p.metadata.deletion_timestamp.is_none())
                .count();
            sa == 0 && helpers == 0
        },
    )
    .await;
}

/// Starts MinIO and creates the bucket; returns its port.
async fn minio(guard: &mut Containers) -> u16 {
    let name = format!("kubeify-p7k8s-minio-{}", free_port());
    docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "--user",
        "0",
        "-e",
        &format!("MINIO_ROOT_USER={S3_KEY}"),
        "-e",
        &format!("MINIO_ROOT_PASSWORD={S3_SECRET}"),
        "-p",
        "127.0.0.1::9000",
        MINIO,
        "server",
        "/data",
    ])
    .unwrap();
    guard.0.push(name.clone());
    let port = host_port(&name, "9000");
    let host = format!("127.0.0.1:{port}");
    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let headers = kubeify_backup::destination::s3::sign(
            &kubeify_backup::destination::s3::SignRequest {
                method: "PUT",
                host: &host,
                path: &format!("/{BUCKET}"),
                query: &[],
                headers: &[],
                payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
            S3_KEY,
            S3_SECRET,
            "us-east-1",
            time::OffsetDateTime::now_utc(),
        );
        let mut rb = client.put(format!("http://{host}/{BUCKET}"));
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        if let Ok(r) = rb.send().await
            && (r.status().is_success() || r.status().as_u16() == 409)
        {
            return port;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "minio did not start"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn backup(api: &Http, rid: &str, body: Value) -> Value {
    let b = expect(
        &api.post(&format!("/api/v1/resources/{rid}/backups"), body)
            .await,
        202,
    );
    let b = wait_backup(api, b["id"].as_str().unwrap()).await;
    assert_eq!(b["status"], "succeeded", "{b}");
    b
}

async fn restore(api: &Http, backup: &str, body: Value) -> Value {
    let r = expect(
        &api.post(&format!("/api/v1/backups/{backup}/restore"), body)
            .await,
        202,
    );
    let r = wait_restore(api, r["id"].as_str().unwrap()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    r
}

// The body's poll frame outgrows a test thread's 2 MiB stack in debug
// builds (one slot per awaited future): it runs on its own thread.
#[test]
fn kubernetes_backups_end_to_end() {
    let body = std::thread::Builder::new()
        .name("k8s-backups-e2e".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap()
                .block_on(end_to_end());
        })
        .unwrap();
    if let Err(e) = body.join() {
        std::panic::resume_unwind(e);
    }
}

async fn end_to_end() {
    if docker(&["version"]).is_err() {
        eprintln!("docker unavailable; skipping");
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut guard = Containers(Vec::new());
    let kubeconfig = k3s(&mut guard).await;
    let minio_port = minio(&mut guard).await;
    let kube = kube::Client::try_from(kube_config(&kubeconfig).await.unwrap()).unwrap();

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let (enroll, ctl) = (free_port(), free_port());
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            (
                "KUBEIFY_AGENT_ENROLL_LISTEN",
                &format!("127.0.0.1:{enroll}"),
            ),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", &format!("127.0.0.1:{ctl}")),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", &format!("127.0.0.1:{enroll}")),
            (
                "KUBEIFY_AGENT_CONTROL_ENDPOINTS",
                &format!("127.0.0.1:{ctl}"),
            ),
            ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
            ("KUBEIFY_DEPLOY_ROLLOUT_TIMEOUT", "300s"),
            ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1s"),
        ],
    )
    .await;
    let api = Http::new(&s, Some(&owner));

    // The agent: pins images and runs the backup pipeline.
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id = enrolled.server_id.clone();
    let _ = AgentConfig::load(&p).unwrap();
    let stop = CancellationToken::new();
    let agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>> = tokio::spawn(
        control::run(p.clone(), Arc::new(NoMesh), None, timing(), stop.clone()),
    );
    wait_for("server online", Duration::from_secs(60), || async {
        let v = expect(&api.get(&format!("/api/v1/servers/{server_id}")).await, 200);
        v["status"] == "online" && v["facts"]["docker"]["state"] == "running"
    })
    .await;

    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let prod = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let staging = project["environments"][1]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let suffix = &Uuid::now_v7().simple().to_string()[26..];
    let ns_prod = format!("bk-production-{suffix}");
    let ns_staging = format!("bk-staging-{suffix}");
    let outage = Arc::new(AtomicBool::new(false));
    s.state().k8s.install_access(Arc::new(TestAccess {
        kubeconfig: kubeconfig.clone(),
        cluster: Uuid::now_v7(),
        outage: outage.clone(),
        bound: Mutex::new(
            [
                (
                    EnvironmentId::from_uuid(prod.parse().unwrap()),
                    ns_prod.clone(),
                ),
                (
                    EnvironmentId::from_uuid(staging.parse().unwrap()),
                    ns_staging.clone(),
                ),
            ]
            .into_iter()
            .collect(),
        ),
    }));

    // MinIO on loopback: the instance allows private endpoints.
    expect(
        &api.put(
            "/api/v1/instance/backup-settings",
            json!({"allow_private_endpoints": true, "mesh_store_port": free_port()}),
        )
        .await,
        200,
    );
    let dest = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/backup-destinations"),
            json!({"name": "minio", "config": {"kind": "s3",
                "endpoint": format!("http://127.0.0.1:{minio_port}"), "region": "us-east-1",
                "bucket": BUCKET, "prefix": "k8s", "path_style": true,
                "access_key_id": S3_KEY, "secret_access_key": S3_SECRET}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // ------------------------------------------------- PostgreSQL StatefulSet
    let pg = expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/databases"),
            json!({"name": "Shop DB", "slug": "shopdb", "engine": "postgres"}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_deployed(&api, &pg).await;
    let psql =
        |sql: &str| format!(r#"psql -X -q -t -A -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "{sql}""#);
    let pod = ready_pod(&kube, &ns_prod, "shopdb").await;
    let (_, ok) = sh(
        &kube,
        &ns_prod,
        &pod,
        "app",
        &psql("CREATE TABLE orders (id int); INSERT INTO orders VALUES (1), (2), (3)"),
    )
    .await;
    assert!(ok, "seed the database");

    let b1 = backup(
        &api,
        &pg,
        json!({"destination_ids": [dest], "restore_test": true}),
    )
    .await;
    assert_eq!(b1["method"], "archive");
    assert_eq!(b1["kubernetes"]["namespace"], ns_prod, "{b1}");
    assert_eq!(b1["server_id"], server_id, "ran on the agent");
    assert_eq!(b1["copies"][0]["status"], "stored", "{b1}");
    assert!(b1["plaintext_size"].as_i64().unwrap() > 0);
    let b1_id = b1["id"].as_str().unwrap().to_owned();
    let t = wait_restore_test(&api, &b1_id).await;
    assert_eq!(t["restore_test_status"], "passed", "{t}");
    let out = t["restore_test_output"].as_str().unwrap();
    assert!(
        out.contains("select_1=1") && out.contains("tables=1"),
        "{out}"
    );
    assert!(
        t["restore_test_message"]
            .as_str()
            .unwrap()
            .contains("pod (own namespace)"),
        "{t}"
    );
    assert_no_leftovers(&kube, &ns_prod).await;
    let nss: Api<Namespace> = Api::all(kube.clone());
    wait_for(
        "restore-test namespace deleted",
        Duration::from_secs(180),
        || async {
            nss.list(&ListParams::default().labels("kubeify.dev/role=restore-test"))
                .await
                .unwrap()
                .items
                .is_empty()
        },
    )
    .await;

    // Over the live database: confirmation required, safety backup first.
    let (_, ok) = sh(
        &kube,
        &ns_prod,
        &pod,
        "app",
        &psql("DELETE FROM orders WHERE id > 1; INSERT INTO orders VALUES (99)"),
    )
    .await;
    assert!(ok);
    let refused = api
        .post(
            &format!("/api/v1/backups/{b1_id}/restore"),
            json!({"mode": "same"}),
        )
        .await;
    assert_eq!(refused.0.as_u16(), 422, "{refused:?}");
    let r = restore(&api, &b1_id, json!({"mode": "same", "confirm": "shopdb"})).await;
    let safety = r["safety_backup_id"].as_str().expect("a safety backup");
    let sb = expect(&api.get(&format!("/api/v1/backups/{safety}")).await, 200);
    assert_eq!(sb["status"], "succeeded", "{sb}");
    assert_eq!(sb["trigger"], "pre_restore");
    eventually(
        &kube,
        &ns_prod,
        "shopdb",
        &psql("SELECT string_agg(id::text, ',' ORDER BY id) FROM orders"),
        "1,2,3",
    )
    .await;

    // Into a new database in another environment (namespace).
    let r = restore(
        &api,
        &b1_id,
        json!({"mode": "new", "new": {"environment_id": staging, "name": "shopcopy"}}),
    )
    .await;
    assert_eq!(r["mode"], "new");
    eventually(
        &kube,
        &ns_staging,
        "shopcopy",
        &psql("SELECT count(*) FROM orders"),
        "3",
    )
    .await;
    assert_no_leftovers(&kube, &ns_prod).await;
    assert_no_leftovers(&kube, &ns_staging).await;

    // ------------------------------------------------------ Redis StatefulSet
    let redis = expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/databases"),
            json!({"name": "Cache", "slug": "cache", "engine": "redis"}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_deployed(&api, &redis).await;
    let cli = |cmd: &str| format!(r#"REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli {cmd}"#);
    let rpod = ready_pod(&kube, &ns_prod, "cache").await;
    let (out, _) = sh(&kube, &ns_prod, &rpod, "app", &cli("SET greeting hello")).await;
    assert_eq!(out.trim(), "OK");
    let rb = backup(&api, &redis, json!({"destination_ids": [dest]})).await;
    let rb_id = rb["id"].as_str().unwrap().to_owned();
    sh(&kube, &ns_prod, &rpod, "app", &cli("SET greeting changed")).await;
    sh(&kube, &ns_prod, &rpod, "app", &cli("SET extra 1")).await;
    let rr = restore(
        &api,
        &rb_id,
        json!({"mode": "same", "confirm": "cache", "safety_backup": false,
                   "confirm_no_safety_backup": "no safety backup"}),
    )
    .await;
    Box::pin(test_takeover_cleanup(&db, &s, &kube, &b1_id)).await;
    // Scaled back to one replica, with the backed-up data.
    let sets: Api<StatefulSet> = Api::namespaced(kube.clone(), &ns_prod);
    assert_eq!(
        sets.get("cache").await.unwrap().spec.unwrap().replicas,
        Some(1)
    );
    eventually(&kube, &ns_prod, "cache", &cli("GET greeting"), "hello").await;
    eventually(&kube, &ns_prod, "cache", &cli("EXISTS extra"), "0").await;
    assert_no_leftovers(&kube, &ns_prod).await;
    let rr_id: Uuid = rr["id"].as_str().unwrap().parse().unwrap();
    let cluster_id = kubeify_db::backups::restore_run_state(&db.pool, rr_id)
        .await
        .unwrap()
        .unwrap()["kubernetes"]["cluster_id"]
        .clone();
    Box::pin(takeover_cleanup(&db, &s, &kube, &ns_prod, rr_id)).await;
    eventually(&kube, &ns_prod, "cache", &cli("GET greeting"), "hello").await;

    // ------------------------------------------------------ PVC archive
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/resources"),
            json!({"name": "files", "slug": "files", "kind": "app", "spec": {
                "source": {"type": "image", "image": BUSYBOX},
                "command": ["sleep", "3600"], "replicas": 1, "stop_grace_seconds": 1,
                "volumes": [{"name": "data", "path": "/data"}]}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &api.post(&format!("/api/v1/resources/{app}/deploy"), json!({}))
            .await,
        202,
    );
    wait_deployed(&api, &app).await;
    let fpod = ready_pod(&kube, &ns_prod, "files").await;
    let (_, ok) = sh(
        &kube,
        &ns_prod,
        &fpod,
        "app",
        "mkdir -p /data/docs && echo original > /data/docs/a.txt && echo two > /data/b.txt",
    )
    .await;
    assert!(ok);
    // CSI snapshots need a VolumeSnapshotClass: refused with the reason.
    let snap = api
        .post(
            &format!("/api/v1/resources/{app}/backups"),
            json!({"source": "volume", "volume": "data", "method": "snapshot"}),
        )
        .await;
    assert_eq!(snap.0.as_u16(), 422, "{snap:?}");
    assert!(
        snap.1.to_string().contains("snapshot"),
        "plain reason: {snap:?}"
    );
    let vb = backup(
        &api,
        &app,
        json!({"source": "volume", "volume": "data", "destination_ids": [dest],
               "restore_test": true}),
    )
    .await;
    assert_eq!(vb["kubernetes"]["claim"], "files-data", "{vb}");
    let vb_id = vb["id"].as_str().unwrap().to_owned();
    let t = wait_restore_test(&api, &vb_id).await;
    assert_eq!(t["restore_test_status"], "passed", "{t}");
    assert!(
        t["restore_test_output"]
            .as_str()
            .unwrap()
            .contains("entries=3"),
        "{t}"
    );
    sh(
        &kube,
        &ns_prod,
        &fpod,
        "app",
        "echo changed > /data/docs/a.txt && rm /data/b.txt && touch /data/new",
    )
    .await;
    restore(
        &api,
        &vb_id,
        json!({"mode": "same", "confirm": "files", "safety_backup": false,
                   "confirm_no_safety_backup": "no safety backup"}),
    )
    .await;
    let deps: Api<Deployment> = Api::namespaced(kube.clone(), &ns_prod);
    assert_eq!(
        deps.get("files").await.unwrap().spec.unwrap().replicas,
        Some(1),
        "scaled back"
    );
    eventually(
        &kube,
        &ns_prod,
        "files",
        "cat /data/docs/a.txt /data/b.txt; ls /data | tr '\\n' ' '",
        "original\ntwo\nb.txt docs",
    )
    .await;

    // Into a new PVC (a new volume resource).
    let r = restore(
        &api,
        &vb_id,
        json!({"mode": "new", "new": {"environment_id": prod, "name": "files-copy"}}),
    )
    .await;
    let copy = r["target_resource_id"].as_str().unwrap().to_owned();
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), &ns_prod);
    let c = claims.get("vol-files-copy").await.unwrap();
    assert_eq!(
        c.metadata.labels.unwrap()["kubeify.dev/resource-id"],
        copy,
        "labelled as the new volume resource's"
    );
    // Read it back through a pod mounting the new claim.
    let pods: Api<Pod> = Api::namespaced(kube.clone(), &ns_prod);
    let reader: Pod = serde_json::from_value(json!({
        "metadata": {"name": "reader"},
        "spec": {"containers": [{"name": "app", "image": BUSYBOX, "command": ["sleep", "600"],
                                 "volumeMounts": [{"name": "v", "mountPath": "/v"}]}],
                 "volumes": [{"name": "v", "persistentVolumeClaim": {"claimName": "vol-files-copy"}}],
                 "terminationGracePeriodSeconds": 0}
    }))
    .unwrap();
    pods.create(&PostParams::default(), &reader).await.unwrap();
    wait_for("reader pod", Duration::from_secs(180), || async {
        pods.get("reader")
            .await
            .ok()
            .and_then(|p| p.status)
            .and_then(|s| s.phase)
            .as_deref()
            == Some("Running")
    })
    .await;
    let (out, _) = sh(&kube, &ns_prod, "reader", "app", "cat /v/docs/a.txt").await;
    assert_eq!(out.trim(), "original");
    assert_no_leftovers(&kube, &ns_prod).await;

    Box::pin(final_council_restores(
        &db,
        &s,
        &api,
        &kube,
        &ns_prod,
        &app,
        &vb_id,
        &cluster_id,
        &outage,
    ))
    .await;

    stop.cancel();
    let _ = agent.await;
    drop(guard);
}
