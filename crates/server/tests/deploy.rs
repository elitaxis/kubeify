//! Docker deployments end to end: a real kubeify-server (Postgres, agent
//! listeners), the real agent library over mTLS, and the local Docker
//! Engine.
//!
//! Everything this test creates carries a unique slug and the test's
//! environment ID; it removes exactly those objects (and the per-host
//! `kubeify-edge` / `kubeify-probe` helpers it started) when done. Images
//! come from `mirror.gcr.io`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// The probe-loop numbers are reported on stderr (run with --nocapture).
#![allow(clippy::print_stderr)]

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::{Api, expect};

const NGINX_OLD: &str = "mirror.gcr.io/library/nginx:1.28-alpine";
const NGINX_NEW: &str = "mirror.gcr.io/library/nginx:1.29-alpine";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn containers(label: &str) -> Vec<String> {
    docker(&[
        "ps",
        "-a",
        "--filter",
        &format!("label={label}"),
        "--format",
        "{{.Names}}",
    ])
    .lines()
    .map(str::to_owned)
    .filter(|l| !l.is_empty())
    .collect()
}

/// Removes everything this test created (by its environment label), and
/// the per-host helpers it started.
fn cleanup(env_id: &str, helpers: bool) {
    for c in containers(&format!("kubeify.environment={env_id}")) {
        docker(&["rm", "-f", &c]);
    }
    if helpers {
        for c in ["kubeify-edge", "kubeify-probe"] {
            docker(&["rm", "-f", c]);
        }
    }
    let vols = docker(&[
        "volume",
        "ls",
        "-q",
        "--filter",
        &format!("label=kubeify.environment={env_id}"),
    ]);
    for v in vols.lines().filter(|l| !l.is_empty()) {
        docker(&["volume", "rm", "-f", v]);
    }
    let net = format!("kubeify-env-{}", env_id.replace('-', ""));
    docker(&["network", "rm", &net]);
}

struct Cleanup(String, bool);
impl Drop for Cleanup {
    fn drop(&mut self) {
        cleanup(&self.0, self.1);
    }
}

async fn wait_deployment(api: &Api, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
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
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn logs(api: &Api, id: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/deployments/{id}/logs?limit=5000"))
            .await,
        200,
    );
    l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["line"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// GETs `/` through the published port; returns the `Server` header.
async fn probe(client: &reqwest::Client, port: u16) -> Result<String, String> {
    let r = client
        .get(format!("http://127.0.0.1:{port}/"))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    Ok(r.headers()
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned())
}

/// A probe loop: a fresh connection every 20 ms, counting failures.
struct ProbeLoop {
    stop: Arc<AtomicBool>,
    ok: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    servers: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    errors: Arc<std::sync::Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl ProbeLoop {
    fn start(port: u16) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let ok = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let servers = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let errors = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (s, o, f, sv, er) = (
            stop.clone(),
            ok.clone(),
            failed.clone(),
            servers.clone(),
            errors.clone(),
        );
        let task = tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .pool_max_idle_per_host(0)
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            while !s.load(Ordering::SeqCst) {
                match probe(&client, port).await {
                    Ok(server) => {
                        o.fetch_add(1, Ordering::SeqCst);
                        sv.lock().unwrap().insert(server);
                    }
                    Err(e) => {
                        f.fetch_add(1, Ordering::SeqCst);
                        er.lock().unwrap().push(e);
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        Self {
            stop,
            ok,
            failed,
            servers,
            errors,
            task,
        }
    }

    async fn finish(self) -> (u64, u64, Vec<String>, Vec<String>) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.task.await;
        (
            self.ok.load(Ordering::SeqCst),
            self.failed.load(Ordering::SeqCst),
            self.servers.lock().unwrap().iter().cloned().collect(),
            self.errors.lock().unwrap().clone(),
        )
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn docker_deployments_end_to_end() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // Declared before the server: drops after it, stops it, then sweeps.
    let janitor = common::docker::Janitor::org(org);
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
            ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
            ("KUBEIFY_DEPLOY_STATUS_INTERVAL", "2s"),
            ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1s"),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));

    // A server: enroll the in-process agent and wait for Docker facts.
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
    let cfg = AgentConfig::load(&p).unwrap();
    assert!(!cfg.docker_socket.is_empty());
    // A private port window so the test never collides with the host:
    // every port of it must be free right now. Below 49152: Docker Desktop
    // forwards published ports to the Windows host, where Hyper-V reserves
    // blocks of the dynamic range that a bind here cannot see.
    let base = (0..200)
        .map(|_| 30000 + (free_port() % 19) * 1000)
        .find(|b| (*b..*b + 1000).all(|p| std::net::TcpListener::bind(("0.0.0.0", p)).is_ok()))
        .expect("a free 1000-port window in 30000-48999");
    // Another program's listener in it, there before the agent reports its
    // first host facts.
    let held = base + 900;
    let squatter = std::net::TcpListener::bind(("0.0.0.0", held)).unwrap();
    let stop = CancellationToken::new();
    let agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>> = tokio::spawn(
        control::run(p.clone(), Arc::new(NoMesh), None, timing(), stop.clone()),
    );
    wait_for(
        "server online with Docker",
        Duration::from_secs(60),
        || async {
            let v = expect(&api.get(&format!("/api/v1/servers/{server_id}")).await, 200);
            v["status"] == "online" && v["facts"]["docker"]["state"] == "running"
        },
    )
    .await;

    expect(
        &api.put(
            &format!("/api/v1/servers/{server_id}/port-range"),
            json!({"start": base, "end": base + 999}),
        )
        .await,
        200,
    );

    // Project + environment.
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _guard = Cleanup(env_id.clone(), true);
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();
    let slug = format!("web{suffix}");

    // Environment + resource variables, references, a secret.
    expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/variables"),
            json!({"name": "GREETING", "value": "hello ${{ KUBEIFY_RESOURCE }}"}),
        )
        .await,
        201,
    );
    // Policy: privileged workloads are blocked at deploy time.
    let bad = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Priv", "slug": format!("priv{suffix}"), "kind": "app",
                   "spec": {"source": {"type": "image", "image": NGINX_OLD}, "privileged": true}}),
        )
        .await,
        201,
    );
    let r = expect(
        &api.post(
            &format!("/api/v1/resources/{}/deploy", bad["id"].as_str().unwrap()),
            json!({}),
        )
        .await,
        403,
    );
    assert_eq!(r["code"], "policy_violation");
    assert!(
        r["detail"].as_str().unwrap().contains("block_privileged"),
        "{r}"
    );

    let created = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({
                "name": "Web", "slug": slug, "kind": "app",
                "placement": {"server_id": server_id},
                "spec": {
                    "source": {"type": "image", "image": NGINX_OLD},
                    "ports": [{"container_port": 80, "publish": {}}],
                    "health_check": {"probe": {"type": "http", "port": 80, "path": "/"},
                                     "interval_seconds": 1, "timeout_seconds": 2, "retries": 3},
                    "secret_env": "file",
                    "files": [{"path": "/etc/app/token.txt", "secret": true},
                              {"path": "/etc/app/plain.txt"}],
                    "volumes": [{"name": "data", "path": "/data"}],
                    "drain_seconds": 1,
                    "stop_grace_seconds": 5
                },
                "files": [{"path": "/etc/app/token.txt", "content": "file-secret-0xC0FFEE"},
                          {"path": "/etc/app/plain.txt", "content": "plain"}]
            }),
        )
        .await,
        201,
    );
    let rid = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["server_id"], server_id.as_str());
    let host_port = u16::try_from(created["ports"][0]["host_port"].as_i64().unwrap()).unwrap();
    assert!((base..base + 1000).contains(&host_port), "{created}");
    let file = |p: &str| {
        created["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == p)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        file("/etc/app/token.txt")["content"],
        Value::Null,
        "secret file masked"
    );
    assert_eq!(file("/etc/app/plain.txt")["content"], "plain");

    // Ports: what owns each one.
    let ports = expect(
        &api.get(&format!("/api/v1/servers/{server_id}/ports")).await,
        200,
    );
    assert_eq!(ports["items"][0]["resource_slug"], slug.as_str());
    // A second resource asking for the same host port is refused.
    let clash = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Clash", "slug": format!("clash{suffix}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": NGINX_OLD},
                            "ports": [{"container_port": 80, "publish": {"host_port": host_port}}]}}),
        )
        .await,
        409,
    );
    assert!(
        clash["detail"].as_str().unwrap().contains("already in use"),
        "{clash}"
    );

    let secret = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "API_TOKEN", "value": "env-secret-0xBADC0DE", "secret": true}),
        )
        .await,
        201,
    );
    let secret_id = secret["items"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(secret["items"][0]["value"], Value::Null);
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "AUTH_HEADER", "value": "Bearer ${{ API_TOKEN }}"}),
        )
        .await,
        201,
    );
    // Reference cycles are refused where they are introduced.
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "A", "value": "${{ B }}"}),
        )
        .await,
        201,
    );
    let cyc = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "B", "value": "x${{ A }}"}),
        )
        .await,
        422,
    );
    assert_eq!(cyc["errors"][0]["code"], "reference_cycle", "{cyc}");
    let resolved = expect(
        &api.get(&format!("/api/v1/resources/{rid}/variables/resolved"))
            .await,
        200,
    );
    let rv = |n: &str| {
        resolved["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == n)
            .cloned()
            .unwrap()
    };
    assert_eq!(rv("GREETING")["value"], format!("hello {slug}"));
    assert_eq!(rv("AUTH_HEADER")["secret"], true, "secret taint");
    assert_eq!(rv("AUTH_HEADER")["value"], Value::Null);

    // Permissions: a viewer sees masked values and cannot reveal.
    let viewer = common::user(&db, "viewer@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": BuiltinRole::Viewer.id().to_string()}),
    )
    .await;
    let vapi = Api::new(&s, Some(&viewer));
    let vl = expect(
        &vapi
            .get(&format!("/api/v1/resources/{rid}/variables"))
            .await,
        200,
    );
    assert!(vl.to_string().find("env-secret-0xBADC0DE").is_none());
    expect(
        &vapi
            .post(&format!("/api/v1/variables/{secret_id}/reveal"), json!({}))
            .await,
        403,
    );
    expect(
        &vapi
            .get(&format!(
                "/api/v1/resources/{rid}/variables/export?reveal=true"
            ))
            .await,
        403,
    );
    expect(
        &vapi
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        403,
    );
    let export = expect(
        &api.get(&format!("/api/v1/resources/{rid}/variables/export"))
            .await,
        200,
    );
    assert!(
        !export["dotenv"].as_str().unwrap().contains("env-secret"),
        "{export}"
    );
    let shown = expect(
        &api.post(&format!("/api/v1/variables/{secret_id}/reveal"), json!({}))
            .await,
        200,
    );
    assert_eq!(shown["value"], "env-secret-0xBADC0DE");
    let audit = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?action=secret.read"))
            .await,
        200,
    );
    assert!(audit.to_string().contains("variable:API_TOKEN"), "{audit}");
    expect(
        &api.delete(
            &format!("/api/v1/variables/{}", resolved_id(&api, &rid, "A").await),
            None,
        )
        .await,
        204,
    );

    // Deploy #1.
    let d1 = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/deploy"),
            json!({"idempotency_key": "first"}),
        )
        .await,
        202,
    );
    let d1_id = d1["id"].as_str().unwrap().to_owned();
    let again = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/deploy"),
            json!({"idempotency_key": "first"}),
        )
        .await,
        202,
    );
    assert_eq!(again["id"], d1["id"], "idempotency key");
    let d1 = wait_deployment(&api, &d1_id).await;
    assert_eq!(
        d1["state"],
        "succeeded",
        "{d1} {}",
        logs(&api, &d1_id).await
    );
    assert!(d1["image_digest"].as_str().unwrap().contains("@sha256:"));
    assert_eq!(
        d1["stages"][1]["state"], "skipped",
        "build skipped for images"
    );
    let log1 = logs(&api, &d1_id).await;
    assert!(
        !log1.contains("env-secret") && !log1.contains("file-secret"),
        "{log1}"
    );
    // Fresh connections only: a keep-alive connection opened while the
    // resource was stopped would stay with the edge's HTTP fallback (404).
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    wait_for("published port serves", Duration::from_secs(30), || async {
        probe(&client, host_port).await.is_ok()
    })
    .await;
    assert!(probe(&client, host_port).await.unwrap().contains("1.28"));

    // A host port another program holds. The allocator skips listeners the
    // agent reported ...
    wait_for(
        "the listener in the host facts",
        Duration::from_secs(30),
        || async {
            let v = expect(&api.get(&format!("/api/v1/servers/{server_id}")).await, 200);
            v["facts"]["listening_ports"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|p| p["port"] == held && p["protocol"] == "tcp")
            })
        },
    )
    .await;
    let refused = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Squat", "slug": format!("squat{suffix}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": NGINX_OLD},
                            "ports": [{"container_port": 80, "publish": {"host_port": held}}]}}),
        )
        .await,
        409,
    );
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("another program"),
        "{refused}"
    );
    drop(squatter);
    // ... and a deploy that meets one anyway (taken after the port was
    // allocated) fails alone: the edge keeps every other port serving.
    let late = base + 901;
    let created = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Late", "slug": format!("late{suffix}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": NGINX_OLD},
                            "ports": [{"container_port": 80, "publish": {"host_port": late}}]}}),
        )
        .await,
        201,
    );
    let late_id = created["id"].as_str().unwrap().to_owned();
    let squatter = std::net::TcpListener::bind(("0.0.0.0", late)).unwrap();
    let dl = expect(
        &api.post(&format!("/api/v1/resources/{late_id}/deploy"), json!({}))
            .await,
        202,
    );
    let dl = wait_deployment(&api, dl["id"].as_str().unwrap()).await;
    assert_eq!(dl["state"], "failed", "{dl}");
    assert_eq!(dl["error_code"], "host_port_in_use", "{dl}");
    assert!(
        probe(&client, host_port).await.unwrap().contains("1.28"),
        "the other published port keeps serving"
    );
    assert_eq!(
        docker(&["inspect", "-f", "{{.State.Running}}", "kubeify-edge"]),
        "true"
    );
    assert!(
        containers(&format!("kubeify.resource={late_id}")).is_empty(),
        "the failed deploy's replicas are gone"
    );
    // Once the port is free the same resource deploys.
    drop(squatter);
    let dl = expect(
        &api.post(&format!("/api/v1/resources/{late_id}/deploy"), json!({}))
            .await,
        202,
    );
    let dl = wait_deployment(&api, dl["id"].as_str().unwrap()).await;
    assert_eq!(dl["state"], "succeeded", "{dl}");
    wait_for("the late port serves", Duration::from_secs(30), || async {
        probe(&client, late).await.is_ok()
    })
    .await;
    assert!(probe(&client, host_port).await.unwrap().contains("1.28"));
    expect(
        &api.delete(
            &format!("/api/v1/resources/{late_id}"),
            Some(json!({"confirm": format!("late{suffix}")})),
        )
        .await,
        200,
    );
    // Its teardown recreates the edge without the port: let that finish
    // before the probe loops below.
    wait_for(
        "the edge without the late port",
        Duration::from_secs(60),
        || async {
            let ports = docker(&[
                "inspect",
                "-f",
                "{{index .Config.Labels \"kubeify.edge.ports\"}}",
                "kubeify-edge",
            ]);
            !ports.contains(&format!("{late}/tcp")) && probe(&client, host_port).await.is_ok()
        },
    )
    .await;

    // Secrets never reach `docker inspect`; files are mounted read-only.
    let replicas = containers(&format!("kubeify.resource={rid}"));
    assert_eq!(replicas.len(), 1, "{replicas:?}");
    let inspect = docker(&["inspect", &replicas[0]]);
    assert!(
        !inspect.contains("env-secret-0xBADC0DE"),
        "secret env in inspect"
    );
    assert!(
        !inspect.contains("file-secret-0xC0FFEE"),
        "secret file in inspect"
    );
    assert!(inspect.contains("API_TOKEN_FILE=/run/secrets/API_TOKEN"));
    assert!(inspect.contains(&format!("GREETING=hello {slug}")));
    assert_eq!(
        docker(&["exec", &replicas[0], "cat", "/run/secrets/API_TOKEN"]),
        "env-secret-0xBADC0DE"
    );
    assert_eq!(
        docker(&["exec", &replicas[0], "cat", "/etc/app/token.txt"]),
        "file-secret-0xC0FFEE"
    );
    let ro = Command::new("docker")
        .args([
            "exec",
            &replicas[0],
            "sh",
            "-c",
            "echo x > /etc/app/token.txt",
        ])
        .status()
        .unwrap();
    assert!(!ro.success(), "file mounts are read-only");
    // Internal discovery: the slug resolves on the environment network.
    let net = format!("kubeify-env-{}", env_id.replace('-', ""));
    let dns = docker(&[
        "run",
        "--rm",
        "--network",
        &net,
        "mirror.gcr.io/library/busybox:1.37",
        "wget",
        "-q",
        "-O",
        "-",
        &format!("http://{slug}/"),
    ]);
    assert!(dns.contains("Welcome to nginx"), "{dns}");

    // Status reporting.
    wait_for("status reported", Duration::from_secs(30), || async {
        let c = expect(
            &api.get(&format!("/api/v1/resources/{rid}/containers"))
                .await,
            200,
        );
        c["status"]["state"] == "running" && c["status"]["healthy"] == 1
    })
    .await;

    // Scale to 2, then a health-gated rolling update under a probe loop.
    let probes = ProbeLoop::start(host_port);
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
    assert_eq!(containers(&format!("kubeify.resource={rid}")).len(), 2);
    let mut spec = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200)["spec"].clone();
    spec["source"]["image"] = json!(NGINX_NEW);
    // The hook prints secret values: they reach neither the deployment
    // log nor the stored agent command output.
    spec["pre_deploy"] = json!({"command": ["sh", "-c",
        "echo migrating $GREETING; echo \"hook-sees $(cat /run/secrets/API_TOKEN)\"; cat /etc/app/token.txt"]});
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    let preview = expect(
        &api.get(&format!("/api/v1/resources/{rid}/deploy/preview"))
            .await,
        200,
    );
    assert_eq!(preview["changed"], true);
    assert!(preview["diff"]["spec"]["source"].is_object(), "{preview}");
    let d2 = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let d2_id = d2["id"].as_str().unwrap().to_owned();
    let d2 = wait_deployment(&api, &d2_id).await;
    assert_eq!(
        d2["state"],
        "succeeded",
        "{d2} {}",
        logs(&api, &d2_id).await
    );
    let d2_log = logs(&api, &d2_id).await;
    assert!(
        d2_log.contains(&format!("migrating hello {slug}")),
        "{d2_log}"
    );
    assert!(d2_log.contains("hook-sees [redacted]"), "{d2_log}");
    assert!(
        !d2_log.contains("env-secret-0xBADC0DE") && !d2_log.contains("file-secret-0xC0FFEE"),
        "{d2_log}"
    );
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_command_logs
         WHERE position('env-secret-0xBADC0DE' in convert_from(data, 'UTF8')) > 0
            OR position('file-secret-0xC0FFEE' in convert_from(data, 'UTF8')) > 0",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0, "secret values in stored agent command output");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (ok, failed, servers, errors) = probes.finish().await;
    eprintln!("rolling update probe loop: {ok} ok, {failed} failed, servers {servers:?}");
    assert_eq!(failed, 0, "failed requests during the switch: {errors:?}");
    assert!(ok > 20);
    assert!(
        servers.iter().any(|s| s.contains("1.28")) && servers.iter().any(|s| s.contains("1.29")),
        "{servers:?}"
    );
    assert_eq!(containers(&format!("kubeify.resource={rid}")).len(), 2);
    let diff = expect(
        &api.get(&format!("/api/v1/deployments/{d2_id}/diff")).await,
        200,
    );
    assert!(diff["diff"]["spec"]["source"].is_object(), "{diff}");

    // A failing health check: the previous release keeps serving.
    let probes = ProbeLoop::start(host_port);
    spec["source"]["image"] = json!(NGINX_OLD);
    spec["pre_deploy"] = Value::Null;
    spec["health_check"]["probe"]["path"] = json!("/does-not-exist");
    spec["health_check"]["retries"] = json!(2);
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    let d3 = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let d3_id = d3["id"].as_str().unwrap().to_owned();
    let d3 = wait_deployment(&api, &d3_id).await;
    assert_eq!(d3["state"], "failed", "{d3}");
    assert_eq!(d3["error_code"], "health_check_failed", "{d3}");
    assert_eq!(d3["kept_previous"], true);
    let (ok, failed, servers, errors) = probes.finish().await;
    eprintln!("failed-deploy probe loop: {ok} ok, {failed} failed, servers {servers:?}");
    assert_eq!(failed, 0, "{errors:?}");
    assert!(servers.iter().all(|s| s.contains("1.29")), "{servers:?}");
    let res = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    assert_eq!(res["current_deployment_id"], d2_id.as_str());
    // List rows carry the release summary: the serving release and the
    // latest (failed) deployment.
    let rows = expect(
        &api.get(&format!("/api/v1/environments/{env_id}/resources"))
            .await,
        200,
    );
    let row = rows["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == rid.as_str())
        .unwrap();
    assert_eq!(
        row["release"]["current"]["deployment_id"],
        d2_id.as_str(),
        "{row}"
    );
    assert!(
        row["release"]["current"]["deployed_at"].is_string(),
        "{row}"
    );
    assert_eq!(
        row["release"]["latest"]["deployment_id"],
        d3_id.as_str(),
        "{row}"
    );
    assert_eq!(row["release"]["latest"]["state"], "failed", "{row}");
    // Outcomes are audited (by Kubeify) and in the project activity.
    let pid = project["project"]["id"].as_str().unwrap();
    let act = expect(
        &api.get(&format!("/api/v1/projects/{pid}/activity?limit=100"))
            .await,
        200,
    );
    let items = act["items"].as_array().unwrap();
    let failed = items
        .iter()
        .find(|i| {
            i["action"] == "deployment.failed" && i["metadata"]["deployment_id"] == d3_id.as_str()
        })
        .unwrap_or_else(|| panic!("{act}"));
    assert_eq!(failed["actor"]["type"], "system");
    assert_eq!(failed["metadata"]["error_code"], "health_check_failed");
    assert!(
        items.iter().any(|i| i["action"] == "deployment.succeeded"
            && i["metadata"]["deployment_id"] == d2_id.as_str()),
        "{act}"
    );
    assert_eq!(
        containers(&format!("kubeify.resource={rid}")).len(),
        2,
        "new replicas removed"
    );
    spec["health_check"]["probe"]["path"] = json!("/");
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );

    // Roll back to deployment #1 (1.28) under the probe loop.
    let probes = ProbeLoop::start(host_port);
    let rb = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": d1_id}),
        )
        .await,
        202,
    );
    let rb = wait_deployment(&api, rb["id"].as_str().unwrap()).await;
    assert_eq!(rb["state"], "succeeded", "{rb}");
    assert_eq!(rb["image_digest"], d1["image_digest"]);
    let (ok, failed, _, errors) = probes.finish().await;
    eprintln!("rollback probe loop: {ok} ok, {failed} failed");
    assert_eq!(failed, 0, "{errors:?}");
    assert!(probe(&client, host_port).await.unwrap().contains("1.28"));
    // Rolling back to a failed deployment is refused.
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": d3_id}),
        )
        .await,
        409,
    );

    // Stop / start.
    let st = expect(
        &api.post(&format!("/api/v1/resources/{rid}/stop"), json!({}))
            .await,
        202,
    );
    assert_eq!(
        wait_deployment(&api, st["id"].as_str().unwrap()).await["state"],
        "succeeded"
    );
    assert!(containers(&format!("kubeify.resource={rid}")).is_empty());
    assert!(probe(&client, host_port).await.is_err());
    let st = expect(
        &api.post(&format!("/api/v1/resources/{rid}/start"), json!({}))
            .await,
        202,
    );
    assert_eq!(
        wait_deployment(&api, st["id"].as_str().unwrap()).await["state"],
        "succeeded"
    );
    assert_eq!(containers(&format!("kubeify.resource={rid}")).len(), 2);
    let mut served = false;
    for _ in 0..100 {
        if probe(&client, host_port).await.is_ok() {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        served,
        "not serving after start; edge: {} / {}; containers {:?}; probe {:?}",
        docker(&[
            "exec",
            "kubeify-edge",
            "wget",
            "-q",
            "-O",
            "-",
            "http://127.0.0.1:9180/api/rawdata"
        ]),
        docker(&[
            "inspect",
            "--format",
            "{{json .NetworkSettings.Ports}} {{.State.Status}}",
            "kubeify-edge"
        ]),
        containers(&format!("kubeify.resource={rid}")),
        probe(&client, host_port).await,
    );

    // History.
    let hist = expect(
        &api.get(&format!("/api/v1/resources/{rid}/deployments"))
            .await,
        200,
    );
    let triggers: Vec<&str> = hist["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["trigger"].as_str().unwrap())
        .collect();
    assert_eq!(
        triggers,
        [
            "start", "stop", "rollback", "deploy", "deploy", "scale", "deploy"
        ]
    );

    // Delete: containers go, the volume stays for a restore.
    expect(
        &api.delete(
            &format!("/api/v1/resources/{rid}"),
            Some(json!({"confirm": slug})),
        )
        .await,
        200,
    );
    wait_for("containers removed", Duration::from_secs(60), || async {
        containers(&format!("kubeify.resource={rid}")).is_empty()
    })
    .await;
    let vols = docker(&[
        "volume",
        "ls",
        "-q",
        "--filter",
        &format!("label=kubeify.resource={rid}"),
    ]);
    assert!(!vols.is_empty(), "volume kept for the recovery window");

    stop.cancel();
    let _ = agent.await;
    s.shutdown().await;
}

async fn resolved_id(api: &Api, rid: &str, name: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/resources/{rid}/variables")).await,
        200,
    );
    l["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Variables without Docker: shared groups (org and project level),
/// attachments, references across resources, `.env` import/export,
/// history, validation, and the resource API's field validation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn variables_groups_import_export_history() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let enroll = free_port();
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            (
                "KUBEIFY_AGENT_ENROLL_LISTEN",
                &format!("127.0.0.1:{enroll}"),
            ),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", &format!("127.0.0.1:{enroll}")),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    // A server row to place resources on (its agent never runs here).
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let enrolled = kubeify_agent::enroll::enroll(&paths(dir.path()), &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id = enrolled.server_id;
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop"}),
        )
        .await,
        201,
    );
    let project_id = project["project"]["id"].as_str().unwrap().to_owned();
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mk = |slug: &str| {
        json!({"name": slug, "slug": slug, "kind": "app", "placement": {"server_id": server_id},
               "spec": {"source": {"type": "image", "image": NGINX_OLD},
                        "ports": [{"container_port": 8080}]}})
    };
    let api_res = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            mk("backend"),
        )
        .await,
        201,
    );
    let web_res = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            mk("web"),
        )
        .await,
        201,
    );
    let (api_id, web_id) = (
        api_res["id"].as_str().unwrap(),
        web_res["id"].as_str().unwrap(),
    );

    // Field validation at the boundary.
    let bad = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "x", "slug": "shared", "kind": "app",
                   "spec": {"source": {"type": "image", "image": "Not An Image"}, "replicas": 99,
                            "ports": [{"container_port": 80, "publish": {"host_port": 22}}]}}),
        )
        .await,
        422,
    );
    let fields: Vec<&str> = bad["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    for f in [
        "slug",
        "spec/source/image",
        "spec/replicas",
        "spec/ports/0/publish/host_port",
    ] {
        assert!(fields.contains(&f), "{f} missing in {bad}");
    }
    let unsupported = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "db", "kind": "database"}),
        )
        .await,
        422,
    );
    assert_eq!(unsupported["errors"][0]["code"], "kind_not_supported");

    // Org group + project group (shadowing the org one with the same slug).
    let org_db = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/variable-groups"),
            json!({"name": "db"}),
        )
        .await,
        201,
    );
    let proj_db = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/variable-groups"),
            json!({"name": "db", "project_id": project_id}),
        )
        .await,
        201,
    );
    let proj_db_id = proj_db["id"].as_str().unwrap();
    expect(
        &api.post(
            &format!("/api/v1/variable-groups/{proj_db_id}/variables"),
            json!({"name": "PASSWORD", "value": "pw-123456", "secret": true}),
        )
        .await,
        201,
    );
    expect(
        &api.post(
            &format!("/api/v1/variable-groups/{proj_db_id}/variables"),
            json!({"name": "URL", "value": "postgres://app:${{ PASSWORD }}@db/app"}),
        )
        .await,
        201,
    );
    // The shadowed org group cannot be attached; the project group can.
    let shadowed = expect(
        &api.put(
            &format!("/api/v1/resources/{api_id}/variable-groups"),
            json!({"group_ids": [org_db["id"]]}),
        )
        .await,
        422,
    );
    assert_eq!(shadowed["errors"][0]["code"], "group_shadowed");
    expect(
        &api.put(
            &format!("/api/v1/resources/{api_id}/variable-groups"),
            json!({"group_ids": [proj_db_id]}),
        )
        .await,
        200,
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{api_id}/variables"),
            json!({"name": "PORT", "value": "8080"}),
        )
        .await,
        201,
    );
    // web references api's PORT and the shared group.
    let w = expect(
        &api.post(&format!("/api/v1/resources/{web_id}/variables"),
                  json!({"name": "API", "value": "http://${{ backend.KUBEIFY_HOSTNAME }}:${{ backend.PORT }}"}))
            .await,
        201,
    );
    assert!(w["warnings"].as_array().unwrap().is_empty(), "{w}");
    let w = expect(
        &api.post(
            &format!("/api/v1/resources/{web_id}/variables"),
            json!({"name": "LATER", "value": "${{ backend.NOT_YET }}"}),
        )
        .await,
        201,
    );
    assert!(
        w["warnings"][0].as_str().unwrap().contains("NOT_YET"),
        "{w}"
    );
    // A shared reference resolves only through a group attached to the
    // resource: unattached, it is a warning at write time.
    let w = expect(
        &api.post(
            &format!("/api/v1/resources/{web_id}/variables"),
            json!({"name": "DB", "value": "${{ shared.db.URL }}"}),
        )
        .await,
        201,
    );
    assert!(
        w["warnings"][0]
            .as_str()
            .unwrap()
            .contains("needs the shared group 'db' attached"),
        "{w}"
    );
    expect(
        &api.put(
            &format!("/api/v1/resources/{web_id}/variable-groups"),
            json!({"group_ids": [proj_db_id]}),
        )
        .await,
        200,
    );
    let r = expect(
        &api.get(&format!("/api/v1/resources/{web_id}/variables/resolved"))
            .await,
        200,
    );
    let get = |n: &str| {
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == n)
            .cloned()
            .unwrap()
    };
    assert_eq!(get("API")["value"], "http://backend:8080");
    assert_eq!(get("DB")["secret"], true);
    assert_eq!(get("DB")["value"], Value::Null);
    assert_eq!(r["errors"][0]["code"], "reference_unknown");
    // A cross-resource cycle is refused.
    let cyc = expect(
        &api.post(
            &format!("/api/v1/resources/{api_id}/variables"),
            json!({"name": "BACK", "value": "${{ web.LOOP }}"}),
        )
        .await,
        201,
    );
    assert!(!cyc["warnings"].as_array().unwrap().is_empty());
    let cyc = expect(
        &api.post(
            &format!("/api/v1/resources/{web_id}/variables"),
            json!({"name": "LOOP", "value": "${{ backend.BACK }}"}),
        )
        .await,
        422,
    );
    assert_eq!(cyc["errors"][0]["code"], "reference_cycle", "{cyc}");

    // `.env` import / export.
    let imp = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/variables/import"),
            json!({"dotenv": "# shared\nLOG_LEVEL=info\nexport NAME=\"two words\"\nTOKEN=t0k3n-secret\n", "secret": false}),
        )
        .await,
        200,
    );
    assert_eq!(imp["items"].as_array().unwrap().len(), 3);
    let tok = imp["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "TOKEN")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &api.patch(&format!("/api/v1/variables/{tok}"), json!({"secret": true}))
            .await,
        200,
    );
    let skip = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/variables/import"),
            json!({"dotenv": "LOG_LEVEL=debug\n"}),
        )
        .await,
        200,
    );
    assert!(
        skip["items"].as_array().unwrap().is_empty(),
        "existing names skipped"
    );
    expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/variables/import"),
            json!({"dotenv": "LOG_LEVEL=debug\n", "overwrite": true}),
        )
        .await,
        200,
    );
    let bad = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/variables/import"),
            json!({"dotenv": "NOPE"}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"][0]["code"], "dotenv_invalid");
    let exp = expect(
        &api.get(&format!("/api/v1/environments/{env_id}/variables/export"))
            .await,
        200,
    );
    let doc = exp["dotenv"].as_str().unwrap();
    assert!(
        doc.contains("LOG_LEVEL=debug") && doc.contains("NAME=\"two words\""),
        "{doc}"
    );
    assert!(doc.contains("TOKEN=\n") && !doc.contains("t0k3n"), "{doc}");
    let exp = expect(
        &api.get(&format!(
            "/api/v1/environments/{env_id}/variables/export?reveal=true"
        ))
        .await,
        200,
    );
    assert!(
        exp["dotenv"]
            .as_str()
            .unwrap()
            .contains("TOKEN=t0k3n-secret")
    );

    // History: who/when/what, values redacted once secret.
    let h = expect(
        &api.get(&format!("/api/v1/environments/{env_id}/variables/history"))
            .await,
        200,
    );
    let items = h["items"].as_array().unwrap();
    let tok_changes: Vec<&Value> = items.iter().filter(|c| c["name"] == "TOKEN").collect();
    assert_eq!(tok_changes[0]["action"], "update");
    assert_eq!(tok_changes[0]["secret"], true);
    assert!(tok_changes[0]["new_value"].is_null() && tok_changes[0]["old_value"].is_null());
    assert!(items.iter().any(|c| c["name"] == "LOG_LEVEL"
        && c["new_value"] == "debug"
        && c["old_value"] == "info"));
    assert!(h.to_string().find("t0k3n").is_none(), "{h}");
    assert_eq!(items[0]["actor_label"], "owner@example.com");

    // Deploying without a connected agent fails cleanly (agent unavailable)
    // or stays queued — but the API answers with a queued deployment.
    let d = expect(
        &api.post(&format!("/api/v1/resources/{web_id}/deploy"), json!({}))
            .await,
        422,
    );
    assert_eq!(
        d["errors"][0]["code"], "reference_unknown",
        "unresolved references block deploys: {d}"
    );

    s.shutdown().await;
}
