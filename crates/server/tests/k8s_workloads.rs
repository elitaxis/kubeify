//! Kubernetes mode end to end (Phase 6, workloads): a real kubeify-server
//! (Postgres, the in-process agent for image pinning), a throwaway k3s
//! cluster in Docker (Traefik, ServiceLB, local-path storage, the network
//! policy controller), and the deploy pipeline through the public API. Two
//! tests, each with a cluster of its own (CI runs them on separate runners):
//!
//! 1. `kubernetes_workloads_rollouts`: rolling deploy with a domain
//!    (IngressRoute + TLS Secret), environment change → pod restart, scale +
//!    PDB, HPA, blue-green switch (and a failed post-deploy hook), canary
//!    with rollback on failed probes, pre-deploy hook failure and override
//!    patches (privileged refused), one app through them in sequence; and,
//!    concurrently, a crash-looping first release and a crash-looping
//!    update.
//! 2. `kubernetes_workloads_cron_storage_and_isolation`: CronJob runs,
//!    drift correction, pod logs (cluster and store), a pod terminal, a
//!    database as StatefulSet with a claim and NetworkPolicy isolation
//!    between two project namespaces.
//!
//! The cluster containers are named `kubeify-p6wl-k3s-*` and removed (with
//! their volumes) when a test ends; images come from `mirror.gcr.io` (k3s
//! pulls docker.io images through it).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::{SinkExt as _, StreamExt as _};
use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::core::v1::{Namespace, PersistentVolumeClaim, Pod, Secret, Service};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use kube::api::{Api, AttachParams, DeleteParams, DynamicObject, ListParams};
use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::{EnvironmentId, Error as CoreError};
use kubeify_db::testing::TestDatabase;
use kubeify_server::k8s::render::Kind;
use kubeify_server::k8s::{ClusterAccess, ClusterTarget, EnvironmentTarget};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use common::ports::free_port;
use common::{Api as Http, expect};

/// k3s v1.36.6 (the clusters half's pinned image).
const K3S_IMAGE: &str = "mirror.gcr.io/rancher/k3s:v1.36.6-k3s1@sha256:88d3fac10eb4a429d3c5275f4868fe4b13620f6bbca5bdb5dca0627ac76ae2a0";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
const HOST: &str = "web.k8s-test.example.com";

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

/// A single-node k3s with its bundled Traefik, ServiceLB and local-path
/// storage.
struct K3s {
    name: String,
    kubeconfig: String,
    https_port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for K3s {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.name]);
    }
}

impl K3s {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let reg = dir.path().join("registries.yaml");
        std::fs::write(
            &reg,
            "mirrors:\n  docker.io:\n    endpoint:\n      - \"https://mirror.gcr.io\"\n",
        )
        .unwrap();
        let name = format!(
            "kubeify-p6wl-k3s-{}",
            &Uuid::now_v7().simple().to_string()[24..]
        );
        docker(&[
            "run",
            "-d",
            "--privileged",
            "--name",
            &name,
            "--label",
            "dev.kubeify.test=p6-workloads",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var/run",
            "-v",
            &format!("{}:/etc/rancher/k3s/registries.yaml:ro", reg.display()),
            "-p",
            "127.0.0.1::6443",
            "-p",
            "127.0.0.1::443",
            K3S_IMAGE,
            "server",
            "--disable=metrics-server",
            "--tls-san=127.0.0.1",
            "--node-name=wl-node",
        ])
        .unwrap();
        let mut k = Self {
            name,
            kubeconfig: String::new(),
            https_port: 0,
            _dir: dir,
        };
        let port = |p: &str| -> u16 {
            docker(&["port", &k.name, p])
                .unwrap()
                .lines()
                .next()
                .and_then(|l| l.rsplit(':').next())
                .and_then(|p| p.trim().parse().ok())
                .unwrap()
        };
        let api_port = port("6443/tcp");
        k.https_port = port("443/tcp");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        loop {
            let ready = docker(&[
                "exec",
                &k.name,
                "kubectl",
                "-n",
                "kube-system",
                "get",
                "deploy",
                "traefik",
                "-o",
                "jsonpath={.status.availableReplicas}",
            ])
            .is_ok_and(|o| o == "1")
                && docker(&[
                    "exec",
                    &k.name,
                    "kubectl",
                    "get",
                    "crd",
                    "ingressroutes.traefik.io",
                ])
                .is_ok()
                && docker(&[
                    "exec",
                    &k.name,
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
                docker(&["logs", "--tail", "40", &k.name]).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        k.kubeconfig = docker(&["exec", &k.name, "cat", "/etc/rancher/k3s/k3s.yaml"])
            .unwrap()
            .replace(
                "https://127.0.0.1:6443",
                &format!("https://127.0.0.1:{api_port}"),
            );
        k
    }

    async fn client(&self) -> kube::Client {
        let kc = kube::config::Kubeconfig::from_yaml(&self.kubeconfig).unwrap();
        let cfg =
            kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
                .await
                .unwrap();
        kube::Client::try_from(cfg).unwrap()
    }
}

/// Test cluster access: environments bound by the test.
#[derive(Debug)]
struct TestAccess {
    kubeconfig: String,
    cluster: Uuid,
    bound: Mutex<HashMap<EnvironmentId, String>>,
}

impl TestAccess {
    fn target(&self) -> ClusterTarget {
        ClusterTarget::k3s(self.cluster)
    }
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
                cluster: self.target(),
                namespace: ns.clone(),
            }))
    }

    async fn client(&self, _cluster: Uuid) -> Result<kube::Client, CoreError> {
        let kc =
            kube::config::Kubeconfig::from_yaml(&self.kubeconfig).map_err(CoreError::internal)?;
        let cfg =
            kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
                .await
                .map_err(CoreError::internal)?;
        kube::Client::try_from(cfg).map_err(CoreError::internal)
    }

    async fn clusters(&self) -> Result<Vec<ClusterTarget>, CoreError> {
        Ok(vec![self.target()])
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

async fn wait_deployment(api: &Http, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(420);
    loop {
        let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        let state = d["deployment"]["state"].as_str().unwrap().to_owned();
        if ["succeeded", "failed", "cancelled"].contains(&state.as_str()) {
            return d["deployment"].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deployment {id} stuck in {state}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn logs(api: &Http, id: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/deployments/{id}/logs?limit=5000"))
            .await,
        200,
    );
    l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["line"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

async fn deploy(api: &Http, rid: &str) -> Value {
    let d = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let id = d["id"].as_str().unwrap().to_owned();
    let out = wait_deployment(api, &id).await;
    eprintln!(
        "deployment #{} {}: {}",
        out["number"], out["state"], out["error_message"]
    );
    out
}

async fn deploy_ok(api: &Http, rid: &str) -> Value {
    let d = deploy(api, rid).await;
    if d["state"] != "succeeded" {
        panic!(
            "deploy failed: {d}\n{}",
            logs(api, d["id"].as_str().unwrap()).await
        );
    }
    d
}

async fn patch_spec(api: &Http, rid: &str, f: impl FnOnce(&mut Value)) {
    let r = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    let mut spec = r["spec"].clone();
    f(&mut spec);
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
}

/// (chain PEM, key PEM, root PEM).
fn certificate(names: &[&str]) -> (String, String, String) {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.distinguished_name
        .push(DnType::CommonName, "K8s Test Root");
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = rp.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(rp, &root_key);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut lp =
        CertificateParams::new(names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    lp.not_before = now - time::Duration::days(1);
    lp.not_after = now + time::Duration::days(60);
    let leaf = lp.signed_by(&key, &root_issuer).unwrap();
    (leaf.pem(), key.serialize_pem(), root.pem())
}

/// GET https://HOST/ through the cluster's Traefik, trusting `root`.
async fn get_site(port: u16, root: &str) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(root.as_bytes()).unwrap())
        .resolve(HOST, format!("127.0.0.1:{port}").parse().unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let r = client
        .get(format!("https://{HOST}:{port}/"))
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?;
    let status = r.status();
    let body = r.text().await.map_err(|e| e.to_string())?;
    if status.is_success() {
        Ok(body.trim().to_owned())
    } else {
        Err(format!("HTTP {status}: {body}"))
    }
}

async fn site_is(port: u16, root: &str, want: &str) {
    let mut last = String::new();
    for _ in 0..60 {
        match get_site(port, root).await {
            Ok(b) if b == want => return,
            Ok(b) => last = b,
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("site never answered {want:?}; last: {last}");
}

/// Pods (phase, container states), recent events and claims of a
/// namespace, for failure messages.
async fn cluster_diagnostics(client: &kube::Client, ns: &str) {
    let pods: Api<Pod> = Api::namespaced(client.clone(), ns);
    for p in pods
        .list(&ListParams::default())
        .await
        .map(|l| l.items)
        .unwrap_or_default()
    {
        let st = p.status.unwrap_or_default();
        eprintln!(
            "pod {}: {:?} {}",
            p.metadata.name.unwrap_or_default(),
            st.phase,
            serde_json::to_string(&st.container_statuses).unwrap_or_default()
        );
    }
    let events: Api<k8s_openapi::api::core::v1::Event> = Api::namespaced(client.clone(), ns);
    for e in events
        .list(&ListParams::default())
        .await
        .map(|l| l.items)
        .unwrap_or_default()
        .iter()
        .rev()
        .take(40)
    {
        eprintln!(
            "event {} {}: {} {}",
            e.involved_object.name.clone().unwrap_or_default(),
            e.type_.clone().unwrap_or_default(),
            e.reason.clone().unwrap_or_default(),
            e.message.clone().unwrap_or_default()
        );
    }
    let pvcs: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    for c in pvcs
        .list(&ListParams::default())
        .await
        .map(|l| l.items)
        .unwrap_or_default()
    {
        eprintln!(
            "claim {}: {:?}",
            c.metadata.name.unwrap_or_default(),
            c.status.and_then(|s| s.phase)
        );
    }
}

async fn pod_names(client: &kube::Client, ns: &str, workload: &str) -> Vec<String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut v: Vec<String> = api
        .list(&ListParams::default().labels(&format!("kubeify.dev/workload={workload}")))
        .await
        .unwrap()
        .items
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter_map(|p| p.metadata.name)
        .collect();
    v.sort();
    v
}

/// Runs a command in a pod; returns (stdout, exit ok).
async fn exec(client: &kube::Client, ns: &str, pod: &str, cmd: &[&str]) -> (String, bool) {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut p = api
        .exec(
            pod,
            cmd.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            &AttachParams::default().container("app").stderr(false),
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

async fn create_app(api: &Http, env: &str, slug: &str, spec: Value) -> String {
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": slug, "slug": slug, "kind": "app", "spec": spec}),
        )
        .await,
        201,
    );
    r["id"].as_str().unwrap().to_owned()
}

fn web_spec() -> Value {
    json!({
        "source": {"type": "image", "image": BUSYBOX},
        "command": ["sh", "-c", "echo ok-$GREETING > /tmp/index.html; echo started-$GREETING; echo token-$NET_TOKEN; exec httpd -f -v -p 8080 -h /tmp"],
        "ports": [{"container_port": 8080}],
        "health_check": {"probe": {"type": "http", "port": 8080, "path": "/"},
                         "interval_seconds": 2, "timeout_seconds": 2, "retries": 2},
        "replicas": 1,
        "stop_grace_seconds": 2
    })
}

/// What each test starts with: a k3s cluster, a kubeify-server with an
/// enrolled in-process agent (image pinning) and a project with two
/// environments, each bound to its own namespace.
struct World {
    // Dropped in this order: the server's tasks stop before the cluster
    // goes away.
    s: kubeify_server::RunningServer,
    k3s: K3s,
    _db: TestDatabase,
    kube: kube::Client,
    api: Http,
    owner: kubeify_db::tenancy::User,
    org: Uuid,
    server_id: String,
    prod: String,
    staging: String,
    ns_prod: String,
    ns_staging: String,
    stop: CancellationToken,
    agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>>,
    _agent_dir: tempfile::TempDir,
}

impl World {
    /// `None` when Docker is unavailable (the test is skipped).
    async fn start() -> Option<Self> {
        if docker(&["version"]).is_err() {
            eprintln!("docker unavailable; skipping");
            return None;
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let k3s = K3s::start().await;
        let kube = k3s.client().await;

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
                ("KUBEIFY_DEPLOY_ROLLOUT_TIMEOUT", "180s"),
            ],
        )
        .await;
        let api = Http::new(&s, Some(&owner));

        // A server for image pinning.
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

        // Two environments, each bound to its own namespace.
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
        let ns_prod = format!("shop-production-{suffix}");
        let ns_staging = format!("shop-staging-{suffix}");
        let access = Arc::new(TestAccess {
            kubeconfig: k3s.kubeconfig.clone(),
            cluster: Uuid::now_v7(),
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
        });
        s.state().k8s.install_access(access);
        Some(Self {
            s,
            k3s,
            _db: db,
            kube,
            api,
            owner,
            org,
            server_id,
            prod,
            staging,
            ns_prod,
            ns_staging,
            stop,
            agent,
            _agent_dir: dir,
        })
    }

    async fn finish(self) {
        self.stop.cancel();
        let _ = self.agent.await;
    }
}

/// In debug builds a test body's poll frame alone holds a stack slot for
/// every future it awaits (~150 of them; debug code does not reuse stack
/// slots), more than the 2 MiB of a test or runtime worker thread — that
/// was the stack overflow, wherever the body ran. It runs on a thread of
/// its own with a large stack; the server's tasks still run on ordinary
/// runtime workers.
fn run_on_large_stack<F, Fut>(name: &str, body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let body = std::thread::Builder::new()
        .name(name.into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap()
                .block_on(body());
        })
        .unwrap();
    if let Err(e) = body.join() {
        std::panic::resume_unwind(e);
    }
}

/// One app (`web`) through the rollout features in sequence, each step
/// starting from the state the previous one left; alongside, a
/// crash-looping first release.
#[test]
fn kubernetes_workloads_rollouts() {
    run_on_large_stack("k8s-workloads-rollouts", rollouts);
}

/// What does not depend on that sequence: cron, drift, logs and the
/// terminal on an app of its own, a database and NetworkPolicy isolation.
#[test]
fn kubernetes_workloads_cron_storage_and_isolation() {
    run_on_large_stack("k8s-workloads-isolation", cron_storage_and_isolation);
}

async fn rollouts() {
    let Some(w) = World::start().await else {
        return;
    };
    // The crash-looping release fails only after the kubelet's back-off
    // (minutes of waiting): it runs alongside the sequence, which never
    // touches it.
    tokio::join!(
        rollout_sequence(&w),
        crash_looping_first_release(&w),
        crash_looping_update(&w)
    );
    w.finish().await;
}

async fn rollout_sequence(w: &World) {
    let (k3s, kube, api) = (&w.k3s, w.kube.clone(), w.api.clone());
    let (org, server_id, prod) = (w.org, w.server_id.clone(), w.prod.clone());
    let ns_prod = w.ns_prod.clone();

    // ------------------------------------------------ rolling + domain + TLS
    expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/variables"),
            json!({"name": "GREETING", "value": "one"}),
        )
        .await,
        201,
    );
    let rid = create_app(&api, &prod, "web", web_spec()).await;
    let r = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    assert!(
        r["server_id"].is_null(),
        "no Docker placement in a Kubernetes environment: {r}"
    );
    let (chain, key, root) = certificate(&[HOST]);
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates/upload"),
            json!({"name": "Web", "chain_pem": chain, "key_pem": key}),
        )
        .await,
        201,
    );
    let dom = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/domains"),
            json!({"hostname": HOST, "target_port": 8080}),
        )
        .await,
        201,
    );
    let dom_id: Uuid = dom["id"]
        .as_str()
        .or(dom["domain"]["id"].as_str())
        .unwrap()
        .parse()
        .unwrap();
    let d1 = deploy_ok(&api, &rid).await;
    assert_eq!(
        d1["server_id"].as_str().unwrap(),
        server_id,
        "pinned on the agent's server"
    );
    site_is(k3s.https_port, &root, "ok-one").await;
    // The namespace and its isolation.
    let ns: Api<Namespace> = Api::all(kube.clone());
    let n = ns.get(&ns_prod).await.unwrap();
    let nl = n.metadata.labels.unwrap();
    assert_eq!(nl["pod-security.kubernetes.io/enforce"], "baseline");
    let route_name = kubeify_server::k8s::labels::domain("web", dom_id);
    let routes = Api::<DynamicObject>::namespaced_with(
        kube.clone(),
        &ns_prod,
        &Kind::IngressRoute.api_resource(),
    );
    let route = routes.get(&route_name).await.unwrap();
    let tls_secret = route.data["spec"]["tls"]["secretName"]
        .as_str()
        .unwrap()
        .to_owned();
    let secrets: Api<Secret> = Api::namespaced(kube.clone(), &ns_prod);
    assert_eq!(
        secrets.get(&tls_secret).await.unwrap().type_.as_deref(),
        Some("kubernetes.io/tls")
    );
    let status = expect(
        &api.get(&format!("/api/v1/resources/{rid}/kubernetes"))
            .await,
        200,
    );
    assert_eq!(status["mode"], "kubernetes");
    assert_eq!(status["namespace"], ns_prod);
    assert_eq!(status["strategy"], "rolling");
    let pods = expect(
        &api.get(&format!("/api/v1/resources/{rid}/kubernetes/pods"))
            .await,
        200,
    );
    assert_eq!(pods["summary"], "Running, 1 of 1 ready", "{pods}");
    let manifests = expect(
        &api.get(&format!("/api/v1/resources/{rid}/kubernetes/manifests"))
            .await,
        200,
    );
    let targets: Vec<&str> = manifests["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["target"].as_str().unwrap())
        .collect();
    for t in [
        "Namespace",
        "Deployment/web",
        "Service/web",
        "NetworkPolicy/kubeify-default-deny",
    ] {
        assert!(
            targets.iter().any(|x| x.starts_with(t)),
            "{t} missing in {targets:?}"
        );
    }
    assert!(
        !manifests.to_string().contains("BEGIN PRIVATE KEY"),
        "secret values are redacted"
    );

    // ------------------------------------------- env change → pods restart
    let before = pod_names(&kube, &ns_prod, "web").await;
    let vars = expect(
        &api.get(&format!("/api/v1/environments/{prod}/variables"))
            .await,
        200,
    );
    let var_id = vars["items"][0]["id"].as_str().unwrap().to_owned();
    expect(
        &api.patch(
            &format!("/api/v1/variables/{var_id}"),
            json!({"value": "two"}),
        )
        .await,
        200,
    );
    deploy_ok(&api, &rid).await;
    site_is(k3s.https_port, &root, "ok-two").await;
    let after = pod_names(&kube, &ns_prod, "web").await;
    assert!(
        before.iter().all(|p| !after.contains(p)),
        "pods restarted: {before:?} → {after:?}"
    );
    let (env_out, _) = exec(&kube, &ns_prod, &after[0], &["printenv", "GREETING"]).await;
    assert_eq!(env_out.trim(), "two");

    // --------------------------------------------------- scale + PDB + HPA
    let sc = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/scale"),
            json!({"replicas": 2}),
        )
        .await,
        202,
    );
    let sc = wait_deployment(&api, sc["deployment"]["id"].as_str().unwrap()).await;
    assert_eq!(sc["state"], "succeeded", "{sc}");
    let deps: Api<Deployment> = Api::namespaced(kube.clone(), &ns_prod);
    assert_eq!(
        deps.get("web").await.unwrap().spec.unwrap().replicas,
        Some(2)
    );
    let pdbs: Api<PodDisruptionBudget> = Api::namespaced(kube.clone(), &ns_prod);
    assert!(
        pdbs.get_opt("web").await.unwrap().is_some(),
        "PDB for 2 replicas"
    );
    patch_spec(&api, &rid, |s| {
        s["limits"] = json!({"cpu_millicores": 200, "memory_mb": 64});
        s["kubernetes"] =
            json!({"autoscaling": {"min_replicas": 2, "max_replicas": 4, "cpu_percent": 80}});
    })
    .await;
    deploy_ok(&api, &rid).await;
    let hpas: Api<HorizontalPodAutoscaler> = Api::namespaced(kube.clone(), &ns_prod);
    let hpa = hpas.get("web").await.unwrap().spec.unwrap();
    assert_eq!((hpa.min_replicas, hpa.max_replicas), (Some(2), 4));
    patch_spec(&api, &rid, |s| {
        s["kubernetes"] = json!({});
        s["replicas"] = json!(2);
    })
    .await;
    deploy_ok(&api, &rid).await;
    assert!(hpas.get_opt("web").await.unwrap().is_none(), "HPA pruned");

    // ------------------------------------------------------------ blue-green
    patch_spec(&api, &rid, |s| {
        s["kubernetes"] = json!({"rollout": {"type": "blue_green"}})
    })
    .await;
    deploy_ok(&api, &rid).await;
    let svcs: Api<Service> = Api::namespaced(kube.clone(), &ns_prod);
    let sel = |s: Service| s.spec.unwrap().selector.unwrap()["kubeify.dev/workload"].clone();
    assert_eq!(sel(svcs.get("web").await.unwrap()), "web-blue");
    assert!(
        deps.get_opt("web").await.unwrap().is_none(),
        "the rolling workload was replaced"
    );
    expect(
        &api.patch(
            &format!("/api/v1/variables/{var_id}"),
            json!({"value": "three"}),
        )
        .await,
        200,
    );
    deploy_ok(&api, &rid).await;
    assert_eq!(sel(svcs.get("web").await.unwrap()), "web-green");
    assert_eq!(
        deps.get("web-blue").await.unwrap().spec.unwrap().replicas,
        Some(0),
        "standby kept at zero"
    );
    site_is(k3s.https_port, &root, "ok-three").await;
    let st = expect(
        &api.get(&format!("/api/v1/resources/{rid}/kubernetes"))
            .await,
        200,
    );
    assert_eq!(
        (st["strategy"].as_str(), st["active_color"].as_str()),
        (Some("blue_green"), Some("green"))
    );
    // A failed post-deploy hook switches back instantly: the serving color
    // kept its pods (Phase 6 review), so nothing restarts.
    let green_pods = pod_names(&kube, &ns_prod, "web-green").await;
    patch_spec(&api, &rid, |s| {
        s["post_deploy"] =
            json!({"command": ["sh", "-c", "echo smoke-failed; exit 4"], "timeout_seconds": 60});
    })
    .await;
    let post = deploy(&api, &rid).await;
    assert_eq!(post["state"], "failed", "{post}");
    assert_eq!(post["error_code"], "post_deploy_failed", "{post}");
    assert_eq!(post["kept_previous"], true, "{post}");
    assert_eq!(sel(svcs.get("web").await.unwrap()), "web-green");
    assert_eq!(
        pod_names(&kube, &ns_prod, "web-green").await,
        green_pods,
        "the previous color's pods kept serving (no restart)"
    );
    site_is(k3s.https_port, &root, "ok-three").await;
    patch_spec(&api, &rid, |s| s["post_deploy"] = Value::Null).await;

    // ----------------------------------- canary: failed probes roll back
    patch_spec(&api, &rid, |s| {
        s["kubernetes"] = json!({"rollout": {"type": "canary", "steps": [{"weight_percent": 50, "pause_seconds": 10}],
                                              "max_error_rate_percent": 50}});
    })
    .await;
    // Leaving blue-green first (a switch to the plain workload).
    deploy_ok(&api, &rid).await;
    assert_eq!(sel(svcs.get("web").await.unwrap()), "web");
    assert!(deps.get_opt("web-green").await.unwrap().is_none());
    patch_spec(&api, &rid, |s| {
        s["command"] = json!(["sh", "-c", "echo broken; sleep 3600"])
    })
    .await;
    let bad = deploy(&api, &rid).await;
    assert_eq!(bad["state"], "failed", "{bad}");
    assert_eq!(bad["kept_previous"], true);
    let bad_logs = logs(&api, bad["id"].as_str().unwrap()).await;
    assert!(
        bad_logs.contains("Sending all traffic back to the stable version"),
        "{bad_logs}"
    );
    assert!(
        deps.get_opt("web-canary").await.unwrap().is_none(),
        "canary removed"
    );
    site_is(k3s.https_port, &root, "ok-three").await;
    // A healthy canary goes through its step and is promoted.
    patch_spec(&api, &rid, |s| s["command"] = web_spec()["command"].clone()).await;
    expect(
        &api.patch(
            &format!("/api/v1/variables/{var_id}"),
            json!({"value": "four"}),
        )
        .await,
        200,
    );
    // Traffic through Traefik during the canary step, so the error-rate gate
    // has requests to judge.
    let traffic_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let traffic = {
        let stop = traffic_stop.clone();
        let (port, root) = (k3s.https_port, root.clone());
        tokio::spawn(async move {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = get_site(port, &root).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    // The aborted canary's pods (`sh` ignores SIGTERM, so they wait out
    // their grace period) usually still terminate here under the same name
    // and labels; the new canary must not be judged by them.
    let leftover: Vec<String> = Api::<Pod>::namespaced(kube.clone(), &ns_prod)
        .list(&ListParams::default().labels("kubeify.dev/workload=web-canary"))
        .await
        .unwrap()
        .items
        .iter()
        .map(|p| {
            let c = p
                .status
                .iter()
                .flat_map(|s| s.container_statuses.iter().flatten())
                .next();
            format!(
                "terminating={} restarts={} waiting={:?}",
                p.metadata.deletion_timestamp.is_some(),
                c.map_or(0, |c| c.restart_count),
                c.and_then(|c| c.state.as_ref()?.waiting.as_ref()?.reason.clone())
            )
        })
        .collect();
    eprintln!("aborted canary pods still present: {leftover:?}");
    let good = deploy_ok(&api, &rid).await;
    traffic_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = traffic.await;
    let good_logs = logs(&api, good["id"].as_str().unwrap()).await;
    assert!(
        good_logs.contains("Sending 50% of traffic to the trial version"),
        "{good_logs}"
    );
    eprintln!(
        "canary error-rate source: {}",
        good_logs
            .lines()
            .filter(|l| l.contains("Errors on") || l.contains("metrics"))
            .collect::<Vec<_>>()
            .join(" | ")
    );
    site_is(k3s.https_port, &root, "ok-four").await;
    assert!(deps.get_opt("web-canary").await.unwrap().is_none());

    // ------------------------------------------------- pre-deploy hook fails
    patch_spec(&api, &rid, |s| {
        s["kubernetes"] = json!({});
        s["pre_deploy"] =
            json!({"command": ["sh", "-c", "echo migrating; exit 3"], "timeout_seconds": 60});
    })
    .await;
    let hooked = deploy(&api, &rid).await;
    assert_eq!(hooked["state"], "failed");
    assert_eq!(hooked["error_code"], "pre_deploy_failed", "{hooked}");
    let hook_logs = logs(&api, hooked["id"].as_str().unwrap()).await;
    assert!(
        hook_logs.contains("migrating"),
        "hook output in the deployment log: {hook_logs}"
    );
    site_is(k3s.https_port, &root, "ok-four").await;
    patch_spec(&api, &rid, |s| s["pre_deploy"] = Value::Null).await;

    // ------------------------------------------------------ override patches
    let priv_patch = json!({"patches": [{"target": "Deployment/web", "type": "json",
        "patch": [{"op": "add", "path": "/spec/template/spec/containers/0/securityContext/privileged", "value": true}]}]});
    let refused = expect(
        &api.put(
            &format!("/api/v1/resources/{rid}/kubernetes/overrides"),
            priv_patch,
        )
        .await,
        422,
    );
    assert!(
        refused.to_string().contains("field_not_patchable"),
        "{refused}"
    );
    // The allow-list refuses re-pointing a route at another name and
    // swapping the image (Phase 6 review: domain hijack, allowed sources).
    let route_target = format!("IngressRoute/{route_name}");
    for p in [
        json!({"patches": [{"target": route_target, "type": "json",
            "patch": [{"op": "replace", "path": "/spec/routes/0/match", "value": "Host(`victim.example.org`)"}]}]}),
        json!({"patches": [{"target": "Deployment/web", "type": "json",
            "patch": [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "mirror.gcr.io/library/alpine:3.22"}]}]}),
        json!({"patches": [{"target": "Service/web", "type": "merge",
            "patch": {"spec": {"externalIPs": ["10.0.0.1"]}}}]}),
    ] {
        let r = expect(
            &api.post(
                &format!("/api/v1/resources/{rid}/kubernetes/overrides/validate"),
                p.clone(),
            )
            .await,
            422,
        );
        assert!(r.to_string().contains("field_not_patchable"), "{p}: {r}");
    }
    let host_path = json!({"patches": [{"target": "Deployment/web", "type": "json",
        "patch": [{"op": "add", "path": "/spec/template/spec/volumes/-", "value": {"name": "root", "hostPath": {"path": "/"}}}]}]});
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/kubernetes/overrides/validate"),
            host_path,
        )
        .await,
        422,
    );
    let ok_patch = json!({"patches": [{"target": "Deployment/web", "type": "merge",
        "patch": {"metadata": {"annotations": {"team": "web"}}}}]});
    let v = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/kubernetes/overrides/validate"),
            ok_patch.clone(),
        )
        .await,
        200,
    );
    assert_eq!(v["server_validated"], true);
    expect(
        &api.put(
            &format!("/api/v1/resources/{rid}/kubernetes/overrides"),
            ok_patch,
        )
        .await,
        200,
    );
    deploy_ok(&api, &rid).await;
    let anns = deps.get("web").await.unwrap().metadata.annotations.unwrap();
    assert_eq!(anns["team"], "web");
}

/// An update that crash-loops fails and is rolled back, although the
/// previous version stays ready all along (Kubernetes counts its pods as the
/// Deployment's ready ones).
async fn crash_looping_update(w: &World) {
    let deps: Api<Deployment> = Api::namespaced(w.kube.clone(), &w.ns_prod);
    let steady = create_app(
        &w.api,
        &w.prod,
        "steady",
        json!({"source": {"type": "image", "image": BUSYBOX}, "command": ["sleep", "3600"],
               "replicas": 1, "stop_grace_seconds": 1}),
    )
    .await;
    deploy_ok(&w.api, &steady).await;
    let before = pod_names(&w.kube, &w.ns_prod, "steady").await;
    patch_spec(&w.api, &steady, |s| {
        s["command"] = json!(["sh", "-c", "echo crashing; exit 1"]);
    })
    .await;
    let bad = deploy(&w.api, &steady).await;
    assert_eq!(bad["state"], "failed", "{bad}");
    assert_eq!(bad["error_code"], "rollout_failed", "{bad}");
    wait_for("steady rolled back", Duration::from_secs(60), || async {
        let d = deps.get("steady").await.unwrap();
        let c = &d.spec.unwrap().template.spec.unwrap().containers[0];
        c.command.as_deref() == Some(&["sleep".to_owned(), "3600".to_owned()])
            || c.args.as_deref() == Some(&["sleep".to_owned(), "3600".to_owned()])
    })
    .await;
    wait_for(
        "only its first pod left",
        Duration::from_secs(60),
        || async { pod_names(&w.kube, &w.ns_prod, "steady").await == before },
    )
    .await;
}

async fn crash_looping_first_release(w: &World) {
    let (kube, api, prod) = (w.kube.clone(), w.api.clone(), w.prod.clone());
    let deps: Api<Deployment> = Api::namespaced(kube.clone(), &w.ns_prod);
    let secrets: Api<Secret> = Api::namespaced(kube.clone(), &w.ns_prod);

    // ------------------------ a crash-looping first release (DS 6 N5)
    // Nothing to roll back to: its objects are removed, and deleting the
    // resource leaves nothing of it behind.
    let crashy = create_app(
        &api,
        &prod,
        "crashy",
        json!({"source": {"type": "image", "image": BUSYBOX},
               "command": ["sh", "-c", "echo crashing; exit 1"],
               "replicas": 1, "stop_grace_seconds": 1}),
    )
    .await;
    let bad = deploy(&api, &crashy).await;
    assert_eq!(bad["state"], "failed", "{bad}");
    let bad_logs = logs(&api, bad["id"].as_str().unwrap()).await;
    assert!(
        bad_logs.contains("The first deploy failed. Kubeify removed what it created"),
        "{bad_logs}"
    );
    assert!(deps.get_opt("crashy").await.unwrap().is_none());
    let owned = ListParams::default().labels(&format!(
        "{}={crashy}",
        kubeify_server::k8s::labels::RESOURCE
    ));
    let del = api
        .delete(
            &format!("/api/v1/resources/{crashy}"),
            Some(json!({"confirm": "crashy"})),
        )
        .await;
    assert!(del.0.is_success(), "{del:?}");
    wait_for("crashy's objects removed", Duration::from_secs(60), || {
        let (deps, secrets, owned) = (deps.clone(), secrets.clone(), owned.clone());
        async move {
            deps.list(&owned).await.unwrap().items.is_empty()
                && secrets.list(&owned).await.unwrap().items.is_empty()
        }
    })
    .await;
}

/// Upgrade from 1.4.5 (CronJob names changed, n-known-issues): the cron's
/// CronJob still exists under its old name with a run in progress. The
/// pass must not delete it (that deletes its running Job, killing the
/// run) and, as the cron forbids concurrent runs, holds the new CronJob
/// suspended; once the run is over the next pass resumes the new one and
/// deletes the old one.
async fn cron_rename_keeps_a_running_job(
    kube: &kube::Client,
    s: &kubeify_server::RunningServer,
    ns: &str,
    res: &kubeify_db::deploy::Resource,
    cron_id: &str,
) {
    use k8s_openapi::api::batch::v1::{CronJob, Job};
    use kubeify_server::k8s::labels as l;
    use kubeify_server::k8s::lock::ResourceLock;
    let cron_id: Uuid = cron_id.parse().unwrap();
    let crons: Api<CronJob> = Api::namespaced(kube.clone(), ns);
    let jobs: Api<Job> = Api::namespaced(kube.clone(), ns);
    let (name, legacy) = (
        l::cron_job("web", cron_id),
        l::legacy_cron_job("web", cron_id),
    );
    // The old CronJob (suspended: only the run below), and its run. It
    // gets the resource's label last, so a background pass cannot prune it
    // before its run is recorded.
    let mut old = crons.get(&name).await.unwrap();
    let mut labels = old.metadata.labels.clone().unwrap();
    let resource_label = labels.remove(l::RESOURCE).unwrap();
    old.metadata = kube::api::ObjectMeta {
        name: Some(legacy.clone()),
        labels: Some(labels),
        ..kube::api::ObjectMeta::default()
    };
    old.status = None;
    let spec = old.spec.as_mut().unwrap();
    spec.suspend = Some(true);
    let mut job_spec = spec.job_template.spec.clone().unwrap();
    let c = &mut job_spec.template.spec.as_mut().unwrap().containers[0];
    c.command = Some(vec!["sh".into(), "-c".into(), "sleep 25".into()]);
    c.args = None;
    let old = crons
        .create(&kube::api::PostParams::default(), &old)
        .await
        .unwrap();
    let run_name = format!("{legacy}-run");
    let run = Job {
        metadata: kube::api::ObjectMeta {
            name: Some(run_name.clone()),
            labels: old
                .spec
                .as_ref()
                .unwrap()
                .job_template
                .metadata
                .as_ref()
                .and_then(|m| m.labels.clone()),
            owner_references: Some(vec![
                k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
                    api_version: "batch/v1".into(),
                    kind: "CronJob".into(),
                    name: legacy.clone(),
                    uid: old.metadata.uid.clone().unwrap(),
                    controller: Some(true),
                    block_owner_deletion: Some(true),
                },
            ]),
            ..kube::api::ObjectMeta::default()
        },
        spec: Some(job_spec),
        status: None,
    };
    let run = jobs
        .create(&kube::api::PostParams::default(), &run)
        .await
        .unwrap();
    // What the CronJob controller records for a run it started.
    crons
        .patch_status(
            &legacy,
            &kube::api::PatchParams::default(),
            &kube::api::Patch::Merge(json!({"status": {"active": [{
                "apiVersion": "batch/v1", "kind": "Job", "namespace": ns,
                "name": run_name, "uid": run.metadata.uid}]}})),
        )
        .await
        .unwrap();
    crons
        .patch(
            &legacy,
            &kube::api::PatchParams::default(),
            &kube::api::Patch::Merge(
                json!({"metadata": {"labels": {l::RESOURCE: resource_label}}}),
            ),
        )
        .await
        .unwrap();
    // Under the resource's lock, like the server's own passes: one of those
    // running beside it could apply what it read before the run ended.
    let pass = || async {
        let lock = ResourceLock::acquire(&s.state().pool, res.id.as_uuid())
            .await
            .unwrap();
        let p = Box::pin(kubeify_server::k8s::reconcile::reconcile_resource(
            s.state(),
            res,
        ))
        .await;
        lock.release().await;
        p.unwrap()
    };
    let suspended = |c: &CronJob| c.spec.as_ref().and_then(|s| s.suspend) == Some(true);

    // During the run: the old CronJob and its Job stay, the new one waits.
    let p = pass().await;
    assert!(!p.pruned.iter().any(|k| k.contains(&legacy)), "{p:?}");
    assert!(crons.get_opt(&legacy).await.unwrap().is_some());
    let j = jobs.get(&run_name).await.unwrap();
    assert!(
        j.metadata.deletion_timestamp.is_none(),
        "the run was not deleted"
    );
    assert!(
        suspended(&crons.get(&name).await.unwrap()),
        "the new CronJob waits"
    );

    // After the run (the controller drops it from `active`): resumed, and
    // the old CronJob is gone.
    wait_for(
        "the old CronJob's run over and pruned",
        Duration::from_secs(120),
        || async {
            // The server's own pass may be the one that prunes it.
            pass().await;
            crons.get_opt(&legacy).await.unwrap().is_none()
        },
    )
    .await;
    let j = jobs.get_opt(&run_name).await.unwrap();
    assert!(
        j.is_none_or(|j| j.status.and_then(|s| s.succeeded) == Some(1)),
        "the run finished"
    );
    assert!(
        !suspended(&crons.get(&name).await.unwrap()),
        "the new CronJob resumed"
    );
}

async fn cron_storage_and_isolation() {
    let Some(w) = World::start().await else {
        return;
    };
    let (s, owner, kube, api) = (&w.s, &w.owner, w.kube.clone(), w.api.clone());
    let (prod, staging) = (w.prod.clone(), w.staging.clone());
    let (ns_prod, ns_staging) = (w.ns_prod.clone(), w.ns_staging.clone());
    let deps: Api<Deployment> = Api::namespaced(kube.clone(), &ns_prod);
    let svcs: Api<Service> = Api::namespaced(kube.clone(), &ns_prod);

    // An app of this test's own (no domain: everything below reaches it
    // inside the cluster).
    expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/variables"),
            json!({"name": "GREETING", "value": "net"}),
        )
        .await,
        201,
    );
    // Printed by the app: pod logs, read live or collected, show it masked.
    expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/variables"),
            json!({"name": "NET_TOKEN", "value": "k8s-secret-0xFEEDFACE", "secret": true}),
        )
        .await,
        201,
    );
    let rid = create_app(&api, &prod, "web", web_spec()).await;
    deploy_ok(&api, &rid).await;

    // --------------------------------------------------------------- cron
    // Created first; its first run (at the next minute) is checked after
    // the database and NetworkPolicy sections, which do not change `web`.
    let job = expect(
        &api.post(&format!("/api/v1/resources/{rid}/cron-jobs"), json!({"name": "Tick", "schedule": "* * * * *", "command": ["sh", "-c", "echo cron-ran"], "timeout_seconds": 60})).await,
        201,
    );
    let job_id = job["id"].as_str().unwrap().to_owned();
    let res = kubeify_db::deploy::get_resource(
        &s.state().pool,
        kubeify_core::ResourceId::from_uuid(rid.parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    Box::pin(kubeify_server::k8s::reconcile::reconcile_resource(
        s.state(),
        &res,
    ))
    .await
    .unwrap();
    let cron_created = tokio::time::Instant::now();

    // ------------------------------------------ database as StatefulSet
    let dbr = expect(
        &api.post(
            &format!("/api/v1/environments/{prod}/databases"),
            json!({"name": "Cache", "engine": "redis"}),
        )
        .await,
        201,
    );
    let db_id = dbr["id"]
        .as_str()
        .or(dbr["resource"]["id"].as_str())
        .unwrap()
        .to_owned();
    // The create queues the first deployment: wait for it to end and show
    // why when it did not succeed (pods, events, claims, deploy log).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let first = loop {
        let l = expect(
            &api.get(&format!("/api/v1/resources/{db_id}/deployments"))
                .await,
            200,
        );
        if let Some(id) = l["items"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|d| d["id"].as_str())
        {
            break id.to_owned();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the database's deployment was not queued"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let dbd = wait_deployment(&api, &first).await;
    if dbd["state"] != "succeeded" {
        cluster_diagnostics(&kube, &ns_prod).await;
        panic!(
            "the database deployment failed: {dbd}\n{}",
            logs(&api, &first).await
        );
    }
    let r = expect(
        &api.get(&format!("/api/v1/resources/{db_id}/kubernetes"))
            .await,
        200,
    );
    assert!(r["release_id"].is_string(), "{r}");
    let sts: Api<StatefulSet> = Api::namespaced(kube.clone(), &ns_prod);
    let set = sts.get("cache").await.unwrap();
    let claims: Vec<String> = set
        .spec
        .unwrap()
        .template
        .spec
        .unwrap()
        .volumes
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.persistent_volume_claim.map(|c| c.claim_name))
        .collect();
    assert!(!claims.is_empty(), "the database mounts a claim");
    let pvcs: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), &ns_prod);
    wait_for("the claim bound", Duration::from_secs(120), || {
        let pvcs = pvcs.clone();
        let c = claims[0].clone();
        async move {
            pvcs.get(&c)
                .await
                .ok()
                .and_then(|p| p.status)
                .and_then(|s| s.phase)
                .as_deref()
                == Some("Bound")
        }
    })
    .await;

    // --------------------------------- NetworkPolicy isolation (namespaces)
    let probe_spec = json!({"source": {"type": "image", "image": BUSYBOX}, "command": ["sleep", "3600"], "replicas": 1, "stop_grace_seconds": 1});
    let near = create_app(&api, &prod, "near", probe_spec.clone()).await;
    let far = create_app(&api, &staging, "far", probe_spec).await;
    deploy_ok(&api, &near).await;
    deploy_ok(&api, &far).await;
    let target_url = format!("http://web.{ns_prod}.svc.cluster.local:8080/");
    let near_pod = pod_names(&kube, &ns_prod, "near").await[0].clone();
    let far_pod = pod_names(&kube, &ns_staging, "far").await[0].clone();
    let (body, ok) = exec(
        &kube,
        &ns_prod,
        &near_pod,
        &["wget", "-T", "5", "-qO-", &target_url],
    )
    .await;
    assert!(
        ok && body.trim() == "ok-net",
        "same namespace reaches web: {body}"
    );
    let (body, ok) = exec(
        &kube,
        &ns_staging,
        &far_pod,
        &["wget", "-T", "5", "-qO-", &target_url],
    )
    .await;
    assert!(
        !ok,
        "another project's namespace must not reach web, got {body:?}"
    );

    // ------------------------------------------------------ cron (a run)
    // Within 150 s, counted from where the single test started waiting.
    let cron_left = Duration::from_secs(150).saturating_sub(cron_created.elapsed());
    wait_for("a CronJob run", cron_left, || async {
        let runs = expect(
            &api.get(&format!(
                "/api/v1/resources/{rid}/kubernetes/cron-jobs/{job_id}/runs"
            ))
            .await,
            200,
        );
        runs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["state"] == "succeeded")
    })
    .await;

    // ------------------------------- cron renamed in 1.4.6, run in progress
    cron_rename_keeps_a_running_job(&kube, s, &ns_prod, &res, &job_id).await;

    // -------------------------------------------------------------- drift
    // Under the resource's lock, which the server's own pass (every minute)
    // skips: that pass would re-create the Service first.
    let lock = kubeify_server::k8s::lock::ResourceLock::acquire(&s.state().pool, res.id.as_uuid())
        .await
        .unwrap();
    svcs.delete("web", &DeleteParams::default()).await.unwrap();
    let pass = Box::pin(kubeify_server::k8s::reconcile::reconcile_resource(
        s.state(),
        &res,
    ))
    .await
    .unwrap();
    lock.release().await;
    assert!(pass.drift, "drift detected: {pass:?}");
    assert!(
        svcs.get_opt("web").await.unwrap().is_some(),
        "Service re-created"
    );
    let st = expect(
        &api.get(&format!("/api/v1/resources/{rid}/kubernetes"))
            .await,
        200,
    );
    assert!(st["drift_corrections"].as_i64().unwrap() >= 1);

    // ---------------------------------------------------- logs + terminal
    let pod = pod_names(&kube, &ns_prod, "web").await[0].clone();
    let pl = expect(
        &api.get(&format!(
            "/api/v1/resources/{rid}/kubernetes/pods/{pod}/logs?tail=5000"
        ))
        .await,
        200,
    );
    assert!(pl["lines"].to_string().contains("started-net"), "{pl}");
    assert!(pl["lines"].to_string().contains("token-[redacted]"), "{pl}");
    assert!(!pl.to_string().contains("0xFEEDFACE"), "{pl}");
    wait_for("pod logs in the store", Duration::from_secs(60), || async {
        let l = expect(
            &api.get(&format!("/api/v1/resources/{rid}/logs?q=token-"))
                .await,
            200,
        );
        let items = l["items"].as_array().unwrap();
        assert!(!l.to_string().contains("0xFEEDFACE"), "{l}");
        items.iter().any(|i| {
            i["line"]
                .as_str()
                .is_some_and(|l| l.contains("token-[redacted]"))
        })
    })
    .await;
    let ws_url = format!(
        "ws://{}/api/v1/resources/{rid}/terminal?cols=100&rows=30",
        s.local_addr()
    );
    let mut req =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(ws_url)
            .unwrap();
    req.headers_mut()
        .insert("x-kubeify-test-user", owner.id.to_string().parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        json!({"type": "input", "data": "echo kubeify-$((40+2))\n"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let mut seen = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !seen.contains("kubeify-42") {
        assert!(
            tokio::time::Instant::now() < deadline,
            "terminal output: {seen}"
        );
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(b)))) => {
                seen.push_str(&String::from_utf8_lossy(&b))
            }
            Ok(Some(Ok(_))) | Err(_) => {}
            Ok(None) | Ok(Some(Err(_))) => panic!("terminal closed: {seen}"),
        }
    }
    let _ = ws
        .send(tokio_tungstenite::tungstenite::Message::Text(
            json!({"type": "close"}).to_string().into(),
        ))
        .await;

    // ------------------------------------------------------------ teardown
    let del = api
        .delete(
            &format!("/api/v1/resources/{near}"),
            Some(json!({"confirm": "near"})),
        )
        .await;
    assert!(del.0.is_success(), "{del:?}");
    wait_for("near's objects removed", Duration::from_secs(60), || {
        let deps = deps.clone();
        async move { deps.get_opt("near").await.unwrap().is_none() }
    })
    .await;

    w.finish().await;
}
