//! Rolling updates on every path that replaces a running container
//! (decisions n67, n68): a real kubeify-server, the real agent library and
//! the local Docker Engine. A one-replica app is redeployed, restarted,
//! reconfigured, scaled, updated by an image update and rolled back while a
//! probe loop sends a request every 20 ms through its published port: no
//! request may fail, i.e. there is never a moment without a healthy
//! replica. A compose service publishing a port and setting
//! `container_name` rolls the same way.
//!
//! Everything this test creates carries a unique slug and the test's
//! environment ID; it removes exactly those objects (plus the per-host
//! helpers and its registry) when done. Images come from `mirror.gcr.io`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

const NGINX_OLD: &str = "mirror.gcr.io/library/nginx:1.28-alpine";
const NGINX_NEW: &str = "mirror.gcr.io/library/nginx:1.29-alpine";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.36";
const REGISTRY: &str = "mirror.gcr.io/library/registry:2";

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

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    )
}

fn names(filter: &str) -> Vec<String> {
    docker(&["ps", "-a", "--filter", filter, "--format", "{{.Names}}"])
        .1
        .lines()
        .map(str::to_owned)
        .filter(|l| !l.is_empty())
        .collect()
}

/// Removes everything this test created (by its environment label), the
/// per-host helpers it started and its registry.
struct Cleanup {
    env: String,
    registry: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in names(&format!("label=kubeify.environment={}", self.env)) {
            docker(&["rm", "-f", &c]);
        }
        for c in ["kubeify-edge", "kubeify-probe", self.registry.as_str()] {
            docker(&["rm", "-f", c]);
        }
        let vols = docker(&[
            "volume",
            "ls",
            "-q",
            "--filter",
            &format!("label=kubeify.environment={}", self.env),
        ])
        .1;
        for v in vols.lines().filter(|l| !l.is_empty()) {
            docker(&["volume", "rm", "-f", v]);
        }
        docker(&[
            "network",
            "rm",
            &format!("kubeify-env-{}", self.env.replace('-', "")),
        ]);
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

/// The deployment a trigger answered with (`{"deployment": …}` or the
/// deployment itself).
fn deployment_id(v: &Value) -> String {
    v["deployment"]["id"]
        .as_str()
        .or_else(|| v["id"].as_str())
        .unwrap_or_else(|| panic!("no deployment in {v}"))
        .to_owned()
}

/// Waits for a deployment under a running probe loop and checks that no
/// request failed. Returns the deployment and the `Server` headers seen.
async fn under_probes(api: &Api, what: &str, probes: ProbeLoop, id: &str) -> (Value, Vec<String>) {
    let d = wait_deployment(api, id).await;
    assert_eq!(
        d["state"],
        "succeeded",
        "{what}: {d}\n{}",
        logs(api, id).await
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (ok, failed, servers, errors) = probes.finish().await;
    eprintln!("{what}: {ok} ok, {failed} failed, servers {servers:?}");
    assert_eq!(
        failed,
        0,
        "{what}: requests failed (a moment without a healthy replica): {errors:?}\n{}",
        logs(api, id).await
    );
    assert!(ok > 5, "{what}: too few probes ({ok})");
    (d, servers)
}

/// Runs a trigger under a probe loop.
async fn op(api: &Api, what: &str, port: u16, path: &str, body: Value) -> (Value, Vec<String>) {
    let probes = ProbeLoop::start(port);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = expect(&api.post(path, body).await, 202);
    under_probes(api, what, probes, &deployment_id(&started)).await
}

fn rollout_of(d: &Value) -> Value {
    d["stages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["stage"] == "roll_out")
        .unwrap()["rollout"]
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn every_replacement_keeps_a_healthy_replica() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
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
    assert!(!AgentConfig::load(&p).unwrap().docker_socket.is_empty());
    let window = common::ports::free_port_window(1000);
    let base = window.base;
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
            json!({"start": base, "end": base + 899}),
        )
        .await,
        200,
    );
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Rolling", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();

    // A registry of our own: image updates need a tag that moves.
    let reg_port = base + 950;
    let reg_name = format!("kubeify-rolling-reg-{suffix}");
    let _guard = Cleanup {
        env: env_id.clone(),
        registry: reg_name.clone(),
    };
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &reg_name,
        "-p",
        &format!("127.0.0.1:{reg_port}:5000"),
        REGISTRY,
    ]);
    assert!(ok, "{out}");
    // `localhost` (not an IP literal: those are refused as registry hosts).
    let tagged = format!("localhost:{reg_port}/team/web:stable");
    let push = |from: &str| {
        let (ok, out) = docker(&["pull", "-q", from]);
        assert!(ok, "{out}");
        let (ok, out) = docker(&["tag", from, &tagged]);
        assert!(ok, "{out}");
        let mut last = String::new();
        for _ in 0..30 {
            let (ok, out) = docker(&["push", "-q", &tagged]);
            if ok {
                docker(&["rmi", &tagged]);
                return;
            }
            last = out;
            std::thread::sleep(Duration::from_millis(500));
        }
        panic!("cannot push {tagged}: {last}");
    };
    push(NGINX_OLD);

    // A one-replica app without a health check: the rollout waits for its
    // published port before switching.
    let slug = format!("roll{suffix}");
    let created = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({
                "name": "Roll", "slug": slug, "kind": "app",
                "placement": {"server_id": server_id},
                "spec": {
                    "source": {"type": "image", "image": tagged},
                    "ports": [{"container_port": 80, "publish": {}}],
                    "drain_seconds": 1,
                    "stop_grace_seconds": 5
                }
            }),
        )
        .await,
        201,
    );
    let rid = created["id"].as_str().unwrap().to_owned();
    let port = u16::try_from(created["ports"][0]["host_port"].as_i64().unwrap()).unwrap();
    let first = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let first_id = deployment_id(&first);
    let d1 = wait_deployment(&api, &first_id).await;
    assert_eq!(
        d1["state"],
        "succeeded",
        "{d1}\n{}",
        logs(&api, &first_id).await
    );
    let ro = rollout_of(&d1);
    assert_eq!(ro["strategy"], "rolling", "{ro}");
    assert_eq!(ro["phase"], "healthy", "{ro}");
    assert_eq!(ro["new_total"], 1, "{ro}");
    assert_eq!(ro["new_healthy"], 1, "{ro}");
    wait_for("the app answers", Duration::from_secs(30), || async {
        probe(&reqwest::Client::new(), port).await.is_ok()
    })
    .await;

    // Redeploy, restart (one replica: never stopped before its successor
    // is healthy), a variable change, scaling up and down.
    let (rd, _) = op(
        &api,
        "redeploy",
        port,
        &format!("/api/v1/resources/{rid}/redeploy"),
        json!({}),
    )
    .await;
    let ro = rollout_of(&rd);
    assert_eq!(ro["phase"], "healthy", "{ro}");
    assert_eq!(ro["old_total"], 1, "{ro}");
    assert_eq!(ro["old_serving"], 0, "{ro}");
    assert_eq!(ro["new_healthy"], 1, "{ro}");
    op(
        &api,
        "restart",
        port,
        &format!("/api/v1/resources/{rid}/restart"),
        json!({}),
    )
    .await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "FEATURE", "value": "on"}),
        )
        .await,
        201,
    );
    op(
        &api,
        "variable change",
        port,
        &format!("/api/v1/resources/{rid}/deploy"),
        json!({}),
    )
    .await;
    op(
        &api,
        "scale to 2",
        port,
        &format!("/api/v1/resources/{rid}/scale"),
        json!({"replicas": 2}),
    )
    .await;
    op(
        &api,
        "scale to 1",
        port,
        &format!("/api/v1/resources/{rid}/scale"),
        json!({"replicas": 1}),
    )
    .await;
    assert_eq!(names(&format!("label=kubeify.resource={rid}")).len(), 1);

    // Image updates: off by default; turned on, a new digest of the tag is
    // rolled out through the deploy pipeline as an "image update".
    let iu = expect(
        &api.get(&format!("/api/v1/resources/{rid}/image-updates"))
            .await,
        200,
    );
    assert_eq!(iu["enabled"], false, "{iu}");
    assert_eq!(iu["eligible"], true, "{iu}");
    assert_eq!(iu["interval_minutes"], 60, "{iu}");
    let current = iu["images"][0]["current_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let iu = expect(
        &api.put(
            &format!("/api/v1/resources/{rid}/image-updates"),
            json!({"enabled": true, "interval_minutes": 2}),
        )
        .await,
        422,
    );
    assert_eq!(iu["errors"][0]["field"], "interval_minutes", "{iu}");
    let iu = expect(
        &api.put(
            &format!("/api/v1/resources/{rid}/image-updates"),
            json!({"enabled": true, "interval_minutes": 60}),
        )
        .await,
        200,
    );
    assert_eq!(iu["enabled"], true, "{iu}");
    assert!(iu["next_check_at"].is_string(), "{iu}");
    let checked = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/image-updates/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(checked["last_result"], "up_to_date", "{checked}");
    assert_eq!(
        checked["images"][0]["latest_digest"],
        current.as_str(),
        "{checked}"
    );
    push(NGINX_NEW);
    let probes = ProbeLoop::start(port);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let checked = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/image-updates/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(checked["last_result"], "update_found", "{checked}");
    let latest = checked["images"][0]["latest_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(latest, current);
    let upd_id = checked["last_deployment_id"].as_str().unwrap().to_owned();
    let (upd, servers) = under_probes(&api, "image update", probes, &upd_id).await;
    assert_eq!(upd["trigger"], "deploy", "{upd}");
    assert_eq!(upd["origin"]["kind"], "image_update", "{upd}");
    assert_eq!(upd["origin"]["digest"], latest.as_str(), "{upd}");
    assert_eq!(upd["requested_label"], "system:image-updates", "{upd}");
    assert!(
        upd["image_digest"].as_str().unwrap().ends_with(&latest),
        "{upd}"
    );
    assert!(servers.iter().any(|s| s.contains("1.29")), "{servers:?}");
    // The same digest is not deployed again.
    let again = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/image-updates/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(again["last_result"], "up_to_date", "{again}");
    assert_eq!(again["last_deployment_id"], upd_id.as_str());
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'resource.image_update' AND target_id = $1",
    )
    .bind(&rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);
    // It pulled exactly the digest the check found (pinned in its
    // snapshot); the audit names the digest that was deployed.
    let (pinned, audited): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT (SELECT config->'image_update'->'pins'->0->>'digest'
                 FROM deployments WHERE id = $1::uuid),
                (SELECT metadata->'images'->0->>'to' FROM audit_log
                 WHERE action = 'resource.image_update' AND target_id = $2)",
    )
    .bind(&upd_id)
    .bind(&rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(pinned.as_deref(), Some(latest.as_str()));
    assert_eq!(audited.as_deref(), Some(latest.as_str()));
    // Off again: the stack below moves the same tag, and this watch's
    // scheduled check (due 30 s after it was turned on) would rightly roll
    // that move out here too, racing the rollback further down.
    expect(
        &api.put(
            &format!("/api/v1/resources/{rid}/image-updates"),
            json!({"enabled": false, "interval_minutes": 60}),
        )
        .await,
        200,
    );

    // A compose stack watching `web`'s tag, with a second service pinned by
    // digest (A). Its saved, undeployed settings now pin the second service
    // to another digest (B) and `web` to another tag (Sol R2 #4): when the
    // deployed tag moves, the update ships only that move. It is the
    // running release with `web` re-pinned; B (which does not exist: a
    // pull of it would fail the deploy) and the other tag never ship.
    let (ok, out) = docker(&["pull", "-q", BUSYBOX]);
    assert!(ok, "{out}");
    let (ok, side_a) = docker(&["inspect", "--format", "{{index .RepoDigests 0}}", BUSYBOX]);
    assert!(ok && side_a.contains("@sha256:"), "{side_a}");
    let side_b = format!("mirror.gcr.io/library/busybox@sha256:{}", "0".repeat(64));
    let stack = |web: &str, side: &str| {
        format!(
            "services:\n  web:\n    image: {web}\n  side:\n    image: {side}\n    command: [\"sleep\", \"3600\"]\n"
        )
    };
    let watched = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({
                "name": "Watched", "slug": format!("watched{suffix}"), "kind": "app",
                "placement": {"server_id": server_id},
                "spec": {"source": {"type": "compose", "inline": stack(&tagged, &side_a)}}
            }),
        )
        .await,
        201,
    );
    let wid = watched["id"].as_str().unwrap().to_owned();
    let wd = expect(
        &api.post(&format!("/api/v1/resources/{wid}/deploy"), json!({}))
            .await,
        202,
    );
    let wd_id = deployment_id(&wd);
    let wd = wait_deployment(&api, &wd_id).await;
    assert_eq!(
        wd["state"],
        "succeeded",
        "{wd}\n{}",
        logs(&api, &wd_id).await
    );
    let services_of = |id: String| {
        let pool = db.pool.clone();
        async move {
            let (config,): (Value,) =
                sqlx::query_as("SELECT config FROM deployments WHERE id = $1::uuid")
                    .bind(&id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let image = |n: &str| {
                config["compose"]["services"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["name"] == n)
                    .and_then(|s| s["image"].as_str())
                    .unwrap()
                    .to_owned()
            };
            (image("web"), image("side"), config)
        }
    };
    let (web_before, side_before, _) = services_of(wd_id.clone()).await;
    expect(
        &api.put(
            &format!("/api/v1/resources/{wid}/image-updates"),
            json!({"enabled": true, "interval_minutes": 60}),
        )
        .await,
        200,
    );
    let mut spec = watched["spec"].clone();
    spec["source"]["inline"] = json!(stack(
        &format!("localhost:{reg_port}/team/web:canary"),
        &side_b
    ));
    expect(
        &api.patch(&format!("/api/v1/resources/{wid}"), json!({"spec": spec}))
            .await,
        200,
    );
    push(NGINX_OLD);
    let checked = expect(
        &api.post(
            &format!("/api/v1/resources/{wid}/image-updates/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(checked["last_result"], "update_found", "{checked}");
    let moved = checked["images"][0]["latest_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let upd_id = checked["last_deployment_id"].as_str().unwrap().to_owned();
    let upd = wait_deployment(&api, &upd_id).await;
    assert_eq!(
        upd["state"],
        "succeeded",
        "{upd}\n{}",
        logs(&api, &upd_id).await
    );
    let (web_after, side_after, config) = services_of(upd_id.clone()).await;
    assert!(
        web_after.ends_with(&format!("@{moved}")),
        "{web_after} (was {web_before})"
    );
    assert!(web_after.contains("/team/web:stable@"), "{web_after}");
    assert_eq!(side_after, side_before, "the staged digest B shipped");
    assert!(!config.to_string().contains(&side_b), "{config}");
    assert!(!config.to_string().contains(":canary"), "{config}");
    // Made from the release it replaced; nothing was built or resolved
    // again.
    assert_eq!(config["image_update"]["base"], wd_id.as_str(), "{config}");
    assert_eq!(upd["source_deployment_id"], wd_id.as_str(), "{upd}");
    // The saved settings keep the undeployed change for the next deploy.
    let now = expect(&api.get(&format!("/api/v1/resources/{wid}")).await, 200);
    assert!(
        now["spec"]["source"]["inline"]
            .as_str()
            .unwrap()
            .contains(&side_b),
        "{now}"
    );
    assert_eq!(now["current_deployment_id"], upd_id.as_str());

    // Roll back to the first release.
    op(
        &api,
        "rollback",
        port,
        &format!("/api/v1/resources/{rid}/rollback"),
        json!({"deployment_id": first_id}),
    )
    .await;

    // A compose service publishing a port and setting `container_name`:
    // the name is a host name on the stack's network (the containers keep
    // per-rollout names, so old and new replicas coexist).
    let stack_port = base + 500;
    let stack = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({
                "name": "Stack", "slug": format!("stack{suffix}"), "kind": "app",
                "placement": {"server_id": server_id},
                "spec": {"source": {"type": "compose", "inline": format!(
                    "services:\n  web:\n    image: {NGINX_OLD}\n    container_name: frontend\n    ports: [\"{stack_port}:80\"]\n  client:\n    image: {BUSYBOX}\n    command: [\"sleep\", \"3600\"]\n"
                )}}
            }),
        )
        .await,
        201,
    );
    let sid = stack["id"].as_str().unwrap().to_owned();
    let sd = expect(
        &api.post(&format!("/api/v1/resources/{sid}/deploy"), json!({}))
            .await,
        202,
    );
    let sd_id = deployment_id(&sd);
    let sd = wait_deployment(&api, &sd_id).await;
    assert_eq!(
        sd["state"],
        "succeeded",
        "{sd}\n{}",
        logs(&api, &sd_id).await
    );
    let client = names(&format!("label=kubeify.resource={sid}"))
        .into_iter()
        .find(|n| n.contains("client"))
        .unwrap();
    wait_for(
        "frontend resolves on the stack network",
        Duration::from_secs(30),
        || {
            let client = client.clone();
            async move {
                docker(&["exec", &client, "wget", "-qO-", "http://frontend/"])
                    .1
                    .contains("nginx")
            }
        },
    )
    .await;
    wait_for("the stack answers", Duration::from_secs(30), || async {
        probe(&reqwest::Client::new(), stack_port).await.is_ok()
    })
    .await;
    let (srd, _) = op(
        &api,
        "compose redeploy",
        stack_port,
        &format!("/api/v1/resources/{sid}/redeploy"),
        json!({}),
    )
    .await;
    let ro = rollout_of(&srd);
    assert_eq!(ro["service_count"], 2, "{ro}");
    assert_eq!(ro["strategy"], "rolling", "{ro}");

    stop.cancel();
    let _ = agent.await;
    drop(window);
}
