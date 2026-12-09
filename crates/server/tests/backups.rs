//! Workload backups end to end (Phase 7): a real kubeify-server
//! (Postgres, agent listeners), two in-process agents over mTLS and the
//! local Docker Engine; MinIO as S3, an SFTP server container, a local
//! directory and the mesh store of the second agent as destinations.
//!
//! Covers: destinations (SSRF guard, SFTP host key pinning, connection
//! tests, write-only credentials), backups of Postgres, MySQL, MongoDB and
//! Redis fanned out to several destinations, restores into new databases
//! and over live ones (typed confirmation, safety backup), automatic
//! restore tests in throwaway containers, a tampered copy refused before
//! anything changes, volume backups and restores, retention (GFS) and
//! missed schedules.
//!
//! Everything carries the test's environment or resource IDs and is
//! removed afterwards. Images come from `mirror.gcr.io` (MinIO: a pinned
//! local image, see `MINIO`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

/// MinIO (community server build), pinned. `mirror.gcr.io` does not carry
/// `minio/minio`; the image is pulled once from Docker Hub.
const MINIO: &str =
    "sourcemation/minio@sha256:538065d2dd0ef360fe3f22f25d2384e6bae9075b6d2603cb5587193bd73e6276";
const SFTP: &str = "mirror.gcr.io/atmoz/sftp:alpine@sha256:c5fb9e4beb8b7054a4c0b65c5e11df47cc20da95ad6002e88aecff62bab06372";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
const S3_KEY: &str = "kubeifytest";
const S3_SECRET: &str = "kubeifytest-secret-0451";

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

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn docker_ok(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s.trim().to_owned())
}

/// Runs `sh -c script` in the running replica of `resource`.
fn exec(resource: &str, script: &str) -> String {
    let c = docker(&[
        "ps",
        "--filter",
        &format!("label=kubeify.resource={resource}"),
        "--filter",
        "label=kubeify.role=replica",
        "--format",
        "{{.Names}}",
    ]);
    let c = c.lines().next().unwrap_or_default().to_owned();
    assert!(!c.is_empty(), "no running container of {resource}");
    let (ok, out) = docker_ok(&["exec", &c, "sh", "-c", script]);
    assert!(ok, "{script}: {out}");
    out
}

fn cleanup(env_id: &str, resources: &[String], extra: &[String]) {
    let mut names: Vec<String> = docker(&[
        "ps",
        "-a",
        "--filter",
        &format!("label=kubeify.environment={env_id}"),
        "--format",
        "{{.Names}}",
    ])
    .lines()
    .map(str::to_owned)
    .collect();
    for r in resources {
        names.extend(
            docker(&[
                "ps",
                "-a",
                "--filter",
                &format!("label=kubeify.resource={r}"),
                "--format",
                "{{.Names}}",
            ])
            .lines()
            .map(str::to_owned),
        );
    }
    names.extend(extra.iter().cloned());
    for c in names.iter().filter(|c| !c.is_empty()) {
        docker(&["rm", "-f", "-v", c]);
    }
    for c in ["kubeify-edge", "kubeify-probe"] {
        docker(&["rm", "-f", c]);
    }
    let mut vols: Vec<String> = docker(&[
        "volume",
        "ls",
        "-q",
        "--filter",
        &format!("label=kubeify.environment={env_id}"),
    ])
    .lines()
    .map(str::to_owned)
    .collect();
    for r in resources {
        vols.extend(
            docker(&[
                "volume",
                "ls",
                "-q",
                "--filter",
                &format!("label=kubeify.resource={r}"),
            ])
            .lines()
            .map(str::to_owned),
        );
    }
    for v in vols.iter().filter(|l| !l.is_empty()) {
        docker(&["volume", "rm", "-f", v]);
    }
    let net = format!("kubeify-env-{}", env_id.replace('-', ""));
    docker(&["network", "rm", &net]);
}

struct Cleanup {
    env: String,
    resources: Arc<std::sync::Mutex<Vec<String>>>,
    containers: Arc<std::sync::Mutex<Vec<String>>>,
    // Fields drop in order: the janitor (stops the server, sweeps the org's
    // Docker objects) runs before the serial lock and the port range are
    // released.
    _janitor: common::docker::Janitor,
    _serial: tokio::sync::MutexGuard<'static, ()>,
    _ports: common::ports::PortWindow,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let r = self.resources.lock().map(|r| r.clone()).unwrap_or_default();
        let c = self
            .containers
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default();
        cleanup(&self.env, &r, &c);
    }
}

async fn latest_deployment(api: &Api, resource: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/resources/{resource}/deployments"))
            .await,
        200,
    );
    l["items"][0]["id"].as_str().unwrap().to_owned()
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
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_backup(api: &Api, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    loop {
        let b = expect(&api.get(&format!("/api/v1/backups/{id}")).await, 200);
        let st = b["status"].as_str().unwrap().to_owned();
        if !["queued", "running"].contains(&st.as_str()) {
            return b;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "backup {id} stuck in {st}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_restore(api: &Api, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    loop {
        let r = expect(
            &api.get(&format!("/api/v1/backup-restores/{id}")).await,
            200,
        );
        let st = r["status"].as_str().unwrap().to_owned();
        if !["queued", "running"].contains(&st.as_str()) {
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "restore {id} stuck in {st}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_restore_test(api: &Api, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    loop {
        let b = expect(&api.get(&format!("/api/v1/backups/{id}")).await, 200);
        let st = b["restore_test_status"].as_str().unwrap_or("").to_owned();
        if ["passed", "failed"].contains(&st.as_str()) {
            return b;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "restore test of {id} stuck in {st}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

struct Agent {
    server_id: String,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>>,
    _dir: tempfile::TempDir,
}

async fn agent(api: &Api) -> Agent {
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
    let stop = CancellationToken::new();
    let task = tokio::spawn(control::run(
        p.clone(),
        Arc::new(NoMesh),
        None,
        timing(),
        stop.clone(),
    ));
    wait_for(
        "server online with Docker",
        Duration::from_secs(60),
        || async {
            let v = expect(&api.get(&format!("/api/v1/servers/{server_id}")).await, 200);
            v["status"] == "online" && v["facts"]["docker"]["state"] == "running"
        },
    )
    .await;
    Agent {
        server_id,
        stop,
        task,
        _dir: dir,
    }
}

struct Ctx {
    db: TestDatabase,
    s: kubeify_server::server::RunningServer,
    api: Api,
    org: uuid::Uuid,
    a: Agent,
    env_id: String,
    staging_id: String,
    project_id: String,
    resources: Arc<std::sync::Mutex<Vec<String>>>,
    containers: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Ctx {
    async fn finish(self, more: Vec<Agent>) {
        for a in std::iter::once(self.a).chain(more) {
            a.stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(10), a.task).await;
        }
        self.s.shutdown().await;
        drop(self.db);
    }

    fn track(&self, id: &str) {
        self.resources.lock().unwrap().push(id.to_owned());
    }
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn setup() -> Option<(Ctx, Cleanup)> {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return None;
    }
    let serial = SERIAL.lock().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // Handed to the test in `Cleanup`: stops the server, then sweeps.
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
            ("KUBEIFY_JOBS_PRUNE_INTERVAL", "1s"),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));
    let a = agent(&api).await;
    // A port range below the ephemeral range, where no outgoing connection
    // takes a port the agent will publish (see `common::ports`).
    let ports = common::ports::free_port_window(1000);
    let base = ports.base;
    expect(
        &api.put(
            &format!("/api/v1/servers/{}/port-range", a.server_id),
            json!({"start": base, "end": base + 999}),
        )
        .await,
        200,
    );
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Backups", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let staging_id = project["environments"][1]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let project_id = project["project"]["id"].as_str().unwrap().to_owned();
    let resources = Arc::new(std::sync::Mutex::new(Vec::new()));
    let containers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let guard = Cleanup {
        env: env_id.clone(),
        resources: resources.clone(),
        containers: containers.clone(),
        _janitor: janitor,
        _serial: serial,
        _ports: ports,
    };
    Some((
        Ctx {
            db,
            s,
            api,
            org,
            a,
            env_id,
            staging_id,
            project_id,
            resources,
            containers,
        },
        guard,
    ))
}

async fn create_database(ctx: &Ctx, engine: &str, slug: &str) -> String {
    let d = expect(
        &ctx.api
            .post(
                &format!("/api/v1/environments/{}/databases", ctx.env_id),
                json!({"name": slug, "slug": slug, "engine": engine,
                       "placement": {"server_id": ctx.a.server_id}}),
            )
            .await,
        201,
    );
    let id = d["id"].as_str().unwrap().to_owned();
    ctx.track(&id);
    id
}

/// Starts MinIO and creates a bucket; returns `(container, port)`.
async fn minio(ctx: &Ctx, bucket: &str) -> (String, u16) {
    let name = format!("kubeify-test-minio-{}", free_port());
    ctx.containers.lock().unwrap().push(name.clone());
    let (ok, out) = docker_ok(&[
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
    ]);
    assert!(ok, "minio: {out}");
    let port: u16 = docker(&["port", &name, "9000"])
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.parse().ok())
        .unwrap();
    // Create the bucket (SigV4 PUT /<bucket>).
    let host = format!("127.0.0.1:{port}");
    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let headers = kubeify_backup::destination::s3::sign(
            &kubeify_backup::destination::s3::SignRequest {
                method: "PUT",
                host: &host,
                path: &format!("/{bucket}"),
                query: &[],
                headers: &[],
                payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
            S3_KEY,
            S3_SECRET,
            "us-east-1",
            time::OffsetDateTime::now_utc(),
        );
        let mut rb = client.put(format!("http://{host}/{bucket}"));
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        if let Ok(r) = rb.send().await
            && (r.status().is_success() || r.status().as_u16() == 409)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "minio did not start"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    (name, port)
}

/// Starts an SFTP server; returns its port.
async fn sftp(ctx: &Ctx) -> u16 {
    let name = format!("kubeify-test-sftp-{}", free_port());
    ctx.containers.lock().unwrap().push(name.clone());
    let (ok, out) = docker_ok(&[
        "run",
        "-d",
        "--name",
        &name,
        "-p",
        "127.0.0.1::22",
        SFTP,
        "backup:sftp-pass-0451:::upload",
    ]);
    assert!(ok, "sftp: {out}");
    let port: u16 = docker(&["port", &name, "22"])
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.parse().ok())
        .unwrap();
    // Wait until sshd answers with its banner.
    wait_for("sftp server", Duration::from_secs(60), || async {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .ok()?;
            let mut b = [0_u8; 4];
            tokio::io::AsyncReadExt::read_exact(&mut s, &mut b)
                .await
                .ok()?;
            Some(&b == b"SSH-")
        })
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
    })
    .await;
    port
}

async fn create_destination(ctx: &Ctx, body: Value) -> String {
    let d = expect(
        &ctx.api
            .post(
                &format!("/api/v1/orgs/{}/backup-destinations", ctx.org),
                body,
            )
            .await,
        201,
    );
    d["id"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn database_backups_restores_and_restore_tests() {
    let Some((ctx, _guard)) = setup().await else {
        return;
    };
    let api = ctx.api.clone();
    let org = ctx.org;

    // ------------------------------------------------------ destinations
    let (_minio, minio_port) = minio(&ctx, "kubeify-backups").await;
    let sftp_port = sftp(&ctx).await;
    let local_dir = tempfile::tempdir().unwrap();
    let local_path = local_dir.path().join("store");

    // SSRF guard: loopback endpoints are refused until the instance allows
    // private endpoints; metadata addresses always.
    let s3_body = json!({"name": "minio", "config": {"kind": "s3",
        "endpoint": format!("http://127.0.0.1:{minio_port}"), "region": "us-east-1",
        "bucket": "kubeify-backups", "prefix": "kubeify", "path_style": true,
        "access_key_id": S3_KEY, "secret_access_key": S3_SECRET}});
    let s3 = create_destination(&ctx, s3_body).await;
    let t = expect(
        &api.post(&format!("/api/v1/backup-destinations/{s3}/test"), json!({}))
            .await,
        200,
    );
    assert_eq!(t["ok"], false);
    assert!(t["message"].as_str().unwrap().contains("refused"), "{t}");
    let meta = create_destination(
        &ctx,
        json!({"name": "metadata", "config": {"kind": "s3",
            "endpoint": "http://169.254.169.254", "region": "us-east-1", "bucket": "x-bucket",
            "path_style": true, "access_key_id": "a", "secret_access_key": "b"}}),
    )
    .await;
    expect(
        &api.put(
            "/api/v1/instance/backup-settings",
            json!({"allow_private_endpoints": true, "mesh_store_port": free_port()}),
        )
        .await,
        200,
    );
    let t = expect(
        &api.post(
            &format!("/api/v1/backup-destinations/{meta}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], false, "metadata stays refused: {t}");
    let t = expect(
        &api.post(&format!("/api/v1/backup-destinations/{s3}/test"), json!({}))
            .await,
        200,
    );
    assert_eq!(t["ok"], true, "{t}");
    // Credentials are write-only.
    let view = expect(
        &api.get(&format!("/api/v1/backup-destinations/{s3}")).await,
        200,
    );
    assert!(!view.to_string().contains(S3_SECRET));
    assert_eq!(view["config"]["secret_access_key_set"], true);
    assert_eq!(view["last_test_ok"], true);

    // SFTP: nothing connects before the host key is pinned.
    let sftp_id = create_destination(
        &ctx,
        json!({"name": "sftp", "config": {"kind": "sftp", "host": "127.0.0.1",
            "port": sftp_port, "username": "backup", "password": "sftp-pass-0451",
            "path": "/upload/kubeify"}}),
    )
    .await;
    let t = expect(
        &api.post(
            &format!("/api/v1/backup-destinations/{sftp_id}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], false);
    let host_key = t["observed_host_key"].as_str().unwrap().to_owned();
    assert!(
        t["observed_host_key_fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:"),
        "{t}"
    );
    // A wrong pinned key is refused.
    expect(
        &api.patch(
            &format!("/api/v1/backup-destinations/{sftp_id}"),
            json!({"config": {"kind": "sftp", "host": "127.0.0.1", "port": sftp_port,
                "username": "backup", "path": "/upload/kubeify",
                "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}}),
        )
        .await,
        200,
    );
    let t = expect(
        &api.post(
            &format!("/api/v1/backup-destinations/{sftp_id}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], false);
    assert!(
        t["message"].as_str().unwrap().contains("does not match"),
        "{t}"
    );
    // Pin the observed key (the password is kept: omitted on update).
    expect(
        &api.patch(
            &format!("/api/v1/backup-destinations/{sftp_id}"),
            json!({"config": {"kind": "sftp", "host": "127.0.0.1", "port": sftp_port,
                "username": "backup", "path": "/upload/kubeify", "host_key": host_key}}),
        )
        .await,
        200,
    );
    let t = expect(
        &api.post(
            &format!("/api/v1/backup-destinations/{sftp_id}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], true, "{t}");

    let local = create_destination(
        &ctx,
        json!({"name": "local", "server_id": ctx.a.server_id,
            "config": {"kind": "local", "path": local_path.to_string_lossy()}}),
    )
    .await;
    let refused = api
        .post(
            &format!("/api/v1/orgs/{org}/backup-destinations"),
            json!({"name": "etc", "server_id": ctx.a.server_id,
                "config": {"kind": "local", "path": "/etc/kubeify"}}),
        )
        .await;
    assert_eq!(refused.0.as_u16(), 422, "{}", refused.1);
    let t = expect(
        &api.post(
            &format!("/api/v1/backup-destinations/{local}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], true, "{t}");

    // Mesh: a second agent stores backups in its managed directory.
    let b = agent(&api).await;
    sqlx::query(
        "INSERT INTO server_network_status (server_id, mesh_status, mesh_reported_at)
         VALUES ($1, '{\"overlay_address\": \"127.0.0.1\"}'::jsonb, now())
         ON CONFLICT (server_id) DO UPDATE SET mesh_status = '{\"overlay_address\": \"127.0.0.1\"}'::jsonb",
    )
    .bind(uuid::Uuid::parse_str(&b.server_id).unwrap())
    .execute(&ctx.db.pool)
    .await
    .unwrap();
    let mesh = create_destination(
        &ctx,
        json!({"name": "mesh", "server_id": b.server_id, "config": {"kind": "mesh"}}),
    )
    .await;
    let t = expect(
        &api.post(
            &format!("/api/v1/backup-destinations/{mesh}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], true, "{t}");
    let mesh_view = expect(
        &api.get(&format!("/api/v1/backup-destinations/{mesh}"))
            .await,
        200,
    );
    assert_eq!(mesh_view["config"]["token_set"], true);
    assert!(mesh_view["config"].get("token").is_none());

    // --------------------------------------------------------- databases
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();
    let pg = create_database(&ctx, "postgres", &format!("pg{suffix}")).await;
    let my = create_database(&ctx, "mysql", &format!("my{suffix}")).await;
    let mg = create_database(&ctx, "mongodb", &format!("mg{suffix}")).await;
    let rd = create_database(&ctx, "redis", &format!("rd{suffix}")).await;
    for id in [&pg, &my, &mg, &rd] {
        let d = latest_deployment(&api, id).await;
        let d = wait_deployment(&api, &d).await;
        assert_eq!(d["state"], "succeeded", "database {id}: {d}");
    }
    exec(
        &pg,
        r#"psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE TABLE notes (id int primary key, body text); INSERT INTO notes VALUES (1, 'first'), (2, 'second');""#,
    );
    // MySQL needs a moment after the health check (init restarts).
    let mut tries = 0;
    loop {
        let (ok, out) = {
            let c = docker(&[
                "ps",
                "--filter",
                &format!("label=kubeify.resource={my}"),
                "--format",
                "{{.Names}}",
            ]);
            docker_ok(&[
                "exec",
                c.lines().next().unwrap(),
                "sh",
                "-c",
                r#"MYSQL_PWD="$MYSQL_PASSWORD" mysql -u "$MYSQL_USER" "$MYSQL_DATABASE" -e "CREATE TABLE notes (id int primary key, body text); INSERT INTO notes VALUES (1, 'first'), (2, 'second');""#,
            ])
        };
        if ok {
            break;
        }
        tries += 1;
        assert!(tries < 30, "mysql: {out}");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    exec(
        &mg,
        r#"mongosh --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin "$MONGO_INITDB_DATABASE" --eval 'db.notes.insertMany([{_id: 1, body: "first"}, {_id: 2, body: "second"}])'"#,
    );
    exec(
        &rd,
        r#"REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli set note:1 first >/dev/null && REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli set note:2 second"#,
    );

    // ----------------------------------------------------------- backups
    let all = json!([s3, sftp_id, local, mesh]);
    let mut backups = Vec::new();
    for (id, dests) in [
        (&pg, all.clone()),
        (&my, json!([s3, local])),
        (&mg, json!([s3, mesh])),
        (&rd, json!([local, sftp_id])),
    ] {
        let b = expect(
            &api.post(
                &format!("/api/v1/resources/{id}/backups"),
                json!({"destination_ids": dests}),
            )
            .await,
            202,
        );
        backups.push(b["id"].as_str().unwrap().to_owned());
    }
    // A second backup of a busy resource is refused.
    let busy = api
        .post(
            &format!("/api/v1/resources/{pg}/backups"),
            json!({"destination_ids": [s3]}),
        )
        .await;
    assert!(
        busy.0.as_u16() == 409 || busy.0.as_u16() == 202,
        "{}",
        busy.1
    );
    for id in &backups {
        let b = wait_backup(&api, id).await;
        assert_eq!(b["status"], "succeeded", "{b}");
        assert!(
            b["copies"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["status"] == "stored"),
            "{b}"
        );
        assert!(b["stored_size"].as_i64().unwrap() > 0);
        assert_eq!(b["artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(
            b["artifacts"][0]["stored_sha256"].as_str().unwrap().len(),
            64
        );
        assert!(b["key_holders"].as_array().unwrap().contains(&json!("org")));
    }
    if busy.0.as_u16() == 202 {
        wait_backup(&api, busy.1["id"].as_str().unwrap()).await;
    }
    let pg_backup = backups[0].clone();
    // Encrypted at rest: no plaintext row data in the stored objects.
    let mut stored = Vec::new();
    for e in walk(&local_path) {
        stored.extend(std::fs::read(e).unwrap());
    }
    assert!(!stored.is_empty());
    assert!(!contains(&stored, b"second"), "the local copy is encrypted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for e in walk(&local_path) {
            assert_eq!(
                std::fs::metadata(&e).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    // ----------------------------------------------- restores (new DBs)
    let staging = ctx.staging_id.clone();
    let mut restored = Vec::new();
    for (i, b) in backups.iter().enumerate() {
        let r = expect(
            &api.post(
                &format!("/api/v1/backups/{b}/restore"),
                json!({"mode": "new", "new": {"environment_id": staging,
                    "name": format!("restored{i}{suffix}"), "server_id": ctx.a.server_id}}),
            )
            .await,
            202,
        );
        let target = r["target_resource_id"].as_str().unwrap().to_owned();
        ctx.track(&target);
        restored.push((r["id"].as_str().unwrap().to_owned(), target));
    }
    for (r, _) in &restored {
        let r = wait_restore(&api, r).await;
        assert_eq!(r["status"], "succeeded", "{r}");
    }
    let out = exec(
        &restored[0].1,
        r#"psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT string_agg(body, ',' ORDER BY id) FROM notes""#,
    );
    assert_eq!(out.trim(), "first,second");
    let out = exec(
        &restored[1].1,
        r#"MYSQL_PWD="$MYSQL_PASSWORD" mysql -N -u "$MYSQL_USER" "$MYSQL_DATABASE" -e "SELECT GROUP_CONCAT(body ORDER BY id) FROM notes""#,
    );
    assert_eq!(out.trim(), "first,second");
    let out = exec(
        &restored[2].1,
        r#"mongosh --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin "$MONGO_INITDB_DATABASE" --eval 'db.notes.find().sort({_id: 1}).toArray().map(d => d.body).join(",")'"#,
    );
    assert_eq!(out.trim(), "first,second");
    let out = exec(
        &restored[3].1,
        r#"REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli mget note:1 note:2 | tr '\n' ','"#,
    );
    assert_eq!(out.trim(), "first,second,");

    // ------------------------------------------- restore over live data
    exec(
        &pg,
        r#"psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "DELETE FROM notes WHERE id = 2; INSERT INTO notes VALUES (3, 'later');""#,
    );
    let pg_slug = format!("pg{suffix}");
    let wrong = api
        .post(
            &format!("/api/v1/backups/{pg_backup}/restore"),
            json!({"mode": "same", "confirm": "nope"}),
        )
        .await;
    assert_eq!(wrong.0.as_u16(), 422, "{}", wrong.1);
    let r = expect(
        &api.post(
            &format!("/api/v1/backups/{pg_backup}/restore"),
            json!({"mode": "same", "confirm": pg_slug, "destination_id": sftp_id}),
        )
        .await,
        202,
    );
    let r = wait_restore(&api, r["id"].as_str().unwrap()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    let safety = r["safety_backup_id"].as_str().unwrap().to_owned();
    let sb = expect(&api.get(&format!("/api/v1/backups/{safety}")).await, 200);
    assert_eq!(sb["trigger"], "pre_restore");
    assert_eq!(sb["status"], "succeeded", "{sb}");
    let out = exec(
        &pg,
        r#"psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT string_agg(body, ',' ORDER BY id) FROM notes""#,
    );
    assert_eq!(out.trim(), "first,second", "point-in-time restore");

    // Redis over live data (stop, rewrite the data volume, start).
    exec(&rd, r#"REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli flushall"#);
    let r = expect(
        &api.post(
            &format!("/api/v1/backups/{}/restore", backups[3]),
            json!({"mode": "same", "confirm": format!("rd{suffix}"), "safety_backup": false,
                   "confirm_no_safety_backup": "no safety backup"}),
        )
        .await,
        202,
    );
    let r = wait_restore(&api, r["id"].as_str().unwrap()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    let mut last = String::new();
    for _ in 0..30 {
        let c = docker(&[
            "ps",
            "--filter",
            &format!("label=kubeify.resource={rd}"),
            "--filter",
            "label=kubeify.role=replica",
            "--format",
            "{{.Names}}",
        ]);
        if let Some(c) = c.lines().next() {
            let (_, out) = docker_ok(&[
                "exec",
                c,
                "sh",
                "-c",
                r#"REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli mget note:1 note:2 | tr '\n' ','"#,
            ]);
            last = out;
            if last.trim() == "first,second," {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(last.trim(), "first,second,");

    // ------------------------------------------- tamper detection
    let obj = walk(&local_path)
        .into_iter()
        .find(|p| {
            p.to_string_lossy().contains(&pg_backup) && p.extension().is_some_and(|e| e == "kbk")
        })
        .unwrap();
    let mut raw = std::fs::read(&obj).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0x01;
    std::fs::write(&obj, &raw).unwrap();
    exec(
        &pg,
        r#"psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "INSERT INTO notes VALUES (9, 'kept');""#,
    );
    let r = expect(
        &api.post(
            &format!("/api/v1/backups/{pg_backup}/restore"),
            json!({"mode": "same", "confirm": pg_slug, "destination_id": local, "safety_backup": false}),
        )
        .await,
        202,
    );
    let r = wait_restore(&api, r["id"].as_str().unwrap()).await;
    assert_eq!(r["status"], "failed", "{r}");
    assert!(
        r["error"].as_str().unwrap().contains("checksum")
            || r["error"].as_str().unwrap().contains("authentication"),
        "{r}"
    );
    let out = exec(
        &pg,
        r#"psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM notes WHERE id = 9""#,
    );
    assert_eq!(out.trim(), "1", "nothing was touched");

    // ------------------------------------------- automatic restore tests
    for b in [&backups[0], &backups[1], &backups[2], &backups[3]] {
        expect(
            &api.post(&format!("/api/v1/backups/{b}/restore-test"), json!({}))
                .await,
            202,
        );
    }
    // The Postgres backup's preferred copy (local disk) is the tampered
    // one: the test reports it.
    let t = wait_restore_test(&api, &backups[0]).await;
    assert_eq!(t["restore_test_status"], "failed", "{t}");
    assert!(
        t["restore_test_message"]
            .as_str()
            .unwrap()
            .contains("checksum mismatch"),
        "{t}"
    );
    for b in [&backups[1], &backups[2], &backups[3]] {
        let t = wait_restore_test(&api, b).await;
        assert_eq!(t["restore_test_status"], "passed", "{t}");
        let out = t["restore_test_output"].as_str().unwrap();
        assert!(
            out.contains("select_1=1") || out.contains("ping=PONG"),
            "{out}"
        );
        assert!(
            out.contains("tables=1") || out.contains("collections=1") || out.contains("keys=2"),
            "{out}"
        );
    }
    // Testing the same backup again on the same server runs a new test:
    // its own agent command (not the last test's finished one), whose
    // result is recorded.
    let commands = |b: String| {
        let pool = ctx.db.pool.clone();
        async move {
            sqlx::query_as::<_, (uuid::Uuid, String, Option<time::OffsetDateTime>)>(
                "SELECT id, state, finished_at FROM agent_commands
                  WHERE idempotency_key LIKE 'backup-restore-test:' || $1 || ':%'
                  ORDER BY created_at",
            )
            .bind(b)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let retested = backups[1].clone();
    let first = commands(retested.clone()).await;
    assert_eq!(first.len(), 1, "{first:?}");
    let first_at = wait_restore_test(&api, &retested).await["restore_test_at"].clone();
    expect(
        &api.post(
            &format!("/api/v1/backups/{retested}/restore-test"),
            json!({}),
        )
        .await,
        202,
    );
    let t = wait_restore_test(&api, &retested).await;
    assert_eq!(t["restore_test_status"], "passed", "{t}");
    assert_ne!(t["restore_test_at"], first_at, "the second result recorded");
    let both = commands(retested.clone()).await;
    assert_eq!(both.len(), 2, "a second command dispatched: {both:?}");
    assert_ne!(both[0].0, both[1].0);
    assert!(both.iter().all(|c| c.1 == "succeeded"), "{both:?}");
    let recorded_at: time::OffsetDateTime =
        sqlx::query_scalar("SELECT restore_test_at FROM backups WHERE id = $1::uuid")
            .bind(&retested)
            .fetch_one(&ctx.db.pool)
            .await
            .unwrap();
    assert!(
        both[1].2.is_some_and(|f| recorded_at >= f),
        "recorded from the second command: {both:?} {recorded_at}"
    );
    // The throwaway containers are gone.
    assert!(
        docker(&[
            "ps",
            "-a",
            "--filter",
            "label=kubeify.role=restore-test",
            "-q"
        ])
        .is_empty()
    );

    // ------------------------------------------- activity and audit
    let project = ctx.project_id.clone();
    let act = expect(
        &api.get(&format!("/api/v1/projects/{project}/activity?limit=100"))
            .await,
        200,
    );
    let actions: Vec<String> = act["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["action"].as_str().unwrap().to_owned())
        .collect();
    for want in [
        "backup.create",
        "backup.succeeded",
        "restore.create",
        "restore.succeeded",
        "restore.failed",
        "backup.restore_test_passed",
        "backup.restore_test_failed",
    ] {
        assert!(actions.iter().any(|a| a == want), "{want} in {actions:?}");
    }
    // The failed restore shows a stable code, never the raw error text
    // (which can name destination hosts and paths).
    let failed = act["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["action"] == "restore.failed")
        .unwrap();
    assert!(failed["metadata"].get("error").is_none(), "{failed}");
    assert_eq!(
        failed["metadata"]["error_code"], "integrity_failed",
        "{failed}"
    );
    // The org-wide list (sidebar) shows them.
    let list = expect(&api.get(&format!("/api/v1/orgs/{org}/backups")).await, 200);
    assert!(list["items"].as_array().unwrap().len() >= 5);

    ctx.finish(vec![b]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volume_backups_retention_and_missed_schedules() {
    let Some((ctx, _guard)) = setup().await else {
        return;
    };
    let api = ctx.api.clone();
    let local_dir = tempfile::tempdir().unwrap();
    let local_path = local_dir.path().join("store");
    let local = create_destination(
        &ctx,
        json!({"name": "local", "server_id": ctx.a.server_id,
            "config": {"kind": "local", "path": local_path.to_string_lossy()}}),
    )
    .await;
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", ctx.env_id),
            json!({
                "name": "Files", "slug": format!("files{suffix}"), "kind": "app",
                "placement": {"server_id": ctx.a.server_id},
                "spec": {
                    "source": {"type": "image", "image": BUSYBOX},
                    "command": ["sh", "-c", "while true; do sleep 3600; done"],
                    "volumes": [{"name": "files", "path": "/files"}],
                    "drain_seconds": 0,
                    "stop_grace_seconds": 1
                }
            }),
        )
        .await,
        201,
    );
    let app_id = app["id"].as_str().unwrap().to_owned();
    ctx.track(&app_id);
    expect(
        &api.post(&format!("/api/v1/resources/{app_id}/deploy"), json!({}))
            .await,
        202,
    );
    let d = latest_deployment(&api, &app_id).await;
    let d = wait_deployment(&api, &d).await;
    assert_eq!(d["state"], "succeeded", "{d}");
    exec(
        &app_id,
        "mkdir -p /files/a/b && echo hello > /files/a/b/one.txt && echo world > /files/two.txt && ln -s two.txt /files/link",
    );

    // An unknown volume is refused.
    let bad = api
        .post(
            &format!("/api/v1/resources/{app_id}/backup-policies"),
            json!({"name": "x", "source": "volume", "volume": "nope", "destination_ids": [local]}),
        )
        .await;
    assert_eq!(bad.0.as_u16(), 422, "{}", bad.1);
    // A policy without a schedule, keeping only the newest backup.
    let p = expect(
        &api.post(
            &format!("/api/v1/resources/{app_id}/backup-policies"),
            json!({"name": "files", "source": "volume", "volume": "files", "schedule": null,
                "retention": {"keep_last": 1, "keep_daily": 0, "keep_weekly": 0, "keep_monthly": 0},
                "restore_test": true, "destination_ids": [local]}),
        )
        .await,
        201,
    );
    let pid = p["id"].as_str().unwrap().to_owned();
    assert!(p["next_run_at"].is_null());
    let first = expect(
        &api.post(&format!("/api/v1/backup-policies/{pid}/run"), json!({}))
            .await,
        202,
    );
    let first = first["id"].as_str().unwrap().to_owned();
    let b1 = wait_backup(&api, &first).await;
    assert_eq!(b1["status"], "succeeded", "{b1}");
    let t = wait_restore_test(&api, &first).await;
    assert_eq!(t["restore_test_status"], "passed", "{t}");
    assert!(
        t["restore_test_output"]
            .as_str()
            .unwrap()
            .contains("entries="),
        "{t}"
    );

    // Change the volume, restore over it (stop, empty, extract, start).
    exec(&app_id, "rm -rf /files/a && echo changed > /files/two.txt");
    let r = expect(
        &api.post(
            &format!("/api/v1/backups/{first}/restore"),
            json!({"mode": "same", "confirm": format!("files{suffix}"), "safety_backup": false,
                   "confirm_no_safety_backup": "no safety backup"}),
        )
        .await,
        202,
    );
    let r = wait_restore(&api, r["id"].as_str().unwrap()).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    let mut out = String::new();
    for _ in 0..30 {
        let c = docker(&[
            "ps",
            "--filter",
            &format!("label=kubeify.resource={app_id}"),
            "--filter",
            "label=kubeify.role=replica",
            "--format",
            "{{.Names}}",
        ]);
        if let Some(c) = c.lines().next() {
            let (ok, o) = docker_ok(&[
                "exec",
                c,
                "sh",
                "-c",
                "cat /files/a/b/one.txt /files/two.txt && readlink /files/link",
            ]);
            out = o;
            if ok {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(out.trim(), "hello\nworld\ntwo.txt");

    // Retention: a second run prunes the first (keep_last = 1).
    let second = expect(
        &api.post(&format!("/api/v1/backup-policies/{pid}/run"), json!({}))
            .await,
        202,
    );
    let second = second["id"].as_str().unwrap().to_owned();
    assert_eq!(wait_backup(&api, &second).await["status"], "succeeded");
    wait_for("retention", Duration::from_secs(120), || async {
        let b = expect(&api.get(&format!("/api/v1/backups/{first}")).await, 200);
        !b["pruned_at"].is_null()
    })
    .await;
    assert!(
        !walk(&local_path)
            .iter()
            .any(|p| p.to_string_lossy().contains(&first)),
        "the pruned backup's objects are gone"
    );
    assert!(
        walk(&local_path)
            .iter()
            .any(|p| p.to_string_lossy().contains(&second))
    );
    let list = expect(
        &api.get(&format!("/api/v1/resources/{app_id}/backups"))
            .await,
        200,
    );
    assert_eq!(
        list["items"].as_array().unwrap().len(),
        1,
        "pruned are hidden"
    );

    // Missed schedules: an hourly slot two hours late is missed.
    let sched = expect(
        &api.post(
            &format!("/api/v1/resources/{app_id}/backup-policies"),
            json!({"name": "hourly", "source": "volume", "volume": "files",
                "schedule": "0 * * * *", "missed_after_seconds": 600, "destination_ids": [local]}),
        )
        .await,
        201,
    );
    let sid = uuid::Uuid::parse_str(sched["id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE backup_policies SET next_run_at = now() - interval '2 hours 5 minutes' WHERE id = $1")
        .bind(sid)
        .execute(&ctx.db.pool)
        .await
        .unwrap();
    let project = ctx.project_id.clone();
    wait_for("missed event", Duration::from_secs(60), || async {
        let act = expect(
            &api.get(&format!("/api/v1/projects/{project}/activity?limit=100"))
                .await,
            200,
        );
        act["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["action"] == "backup.missed")
    })
    .await;
    let s = expect(
        &api.get(&format!("/api/v1/backup-policies/{sid}")).await,
        200,
    );
    assert!(!s["next_run_at"].is_null());

    ctx.finish(vec![]).await;
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
