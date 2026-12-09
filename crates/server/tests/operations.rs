//! Operations end to end: a real kubeify-server (Postgres, agent
//! listeners), the real agent library over mTLS, and the local Docker
//! Engine. Covers live and historical logs (with secret scrubbing), a
//! container terminal over WebSocket (command, output, resize, audit),
//! the volume file browser (read/write, traversal and symlink escapes
//! refused), one-click Postgres and Redis reached by name from another
//! resource, public exposure on/off, container actions, and scheduled jobs
//! (run now, on schedule, concurrency policy).
//!
//! Everything carries the test's environment ID (or a unique slug) and is
//! removed by that label afterwards. Images come from `mirror.gcr.io`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

const PG_CLIENT: &str = "mirror.gcr.io/library/postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";
const SECRET: &str = "s3cr3t-token-XYZ-0451";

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
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn cleanup(env_id: &str, resources: &[String]) {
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
    for c in names.iter().filter(|c| !c.is_empty()) {
        docker(&["rm", "-f", c]);
    }
    for c in ["kubeify-edge", "kubeify-probe"] {
        docker(&["rm", "-f", c]);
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

/// Fields drop in order: the janitor (stops the server, sweeps the org's
/// Docker objects) runs before the serial lock and the port range are
/// released.
struct Cleanup(
    String,
    Arc<std::sync::Mutex<Vec<String>>>,
    #[allow(dead_code)] common::docker::Janitor,
    #[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>,
    #[allow(dead_code)] common::ports::PortWindow,
);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let r = self.1.lock().map(|r| r.clone()).unwrap_or_default();
        cleanup(&self.0, &r);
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
            if state != "succeeded" {
                let logs = api
                    .get(&format!("/api/v1/deployments/{id}/logs?limit=500"))
                    .await;
                eprintln!("deployment {id} logs: {}", logs.1);
            }
            return d["deployment"].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deployment {id} stuck in {state}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn ws(
    api: &Api,
    user: &str,
    path: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let url = api.url(path).replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-kubeify-test-user", user.parse().unwrap());
    let (s, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    s
}

async fn put_bytes(api: &Api, path: &str, body: Vec<u8>, user: &str) -> (u16, String) {
    let r = reqwest::Client::new()
        .put(api.url(path))
        .header("x-kubeify-test-user", user)
        .body(body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

async fn wait_run(api: &Api, run: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(240);
    loop {
        let r = expect(&api.get(&format!("/api/v1/cron-runs/{run}")).await, 200);
        let st = r["state"].as_str().unwrap().to_owned();
        if !["queued", "running"].contains(&st.as_str()) {
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "run {run} stuck in {st}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn run_logs(api: &Api, run: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/cron-runs/{run}/logs")).await,
        200,
    );
    l["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["line"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// A control plane with one enrolled in-process agent, a project and an
/// environment.
struct Ctx {
    _db: TestDatabase,
    s: kubeify_server::server::RunningServer,
    api: Api,
    user: String,
    org: uuid::Uuid,
    server_id: String,
    env_id: String,
    base: u16,
    created: Arc<std::sync::Mutex<Vec<String>>>,
    stop: CancellationToken,
    agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>>,
    _dir: tempfile::TempDir,
}

impl Ctx {
    async fn finish(self) {
        self.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(10), self.agent).await;
        self.s.shutdown().await;
    }
}

/// The tests share the per-host `kubeify-edge` / `kubeify-probe` helpers
/// (removed by each test's cleanup): they run one at a time.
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
            // Open terminals re-check their caller every second.
            ("KUBEIFY_SERVER_STREAM_RECHECK_INTERVAL", "1s"),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));
    let user = owner.id.to_string();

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
    // A port range below the ephemeral range, where no outgoing connection
    // takes a port the agent will publish (see `common::ports`).
    let ports = common::ports::free_port_window(1000);
    let base = ports.base;
    expect(
        &api.put(
            &format!("/api/v1/servers/{server_id}/port-range"),
            json!({"start": base, "end": base + 999}),
        )
        .await,
        200,
    );
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Ops", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = Arc::new(std::sync::Mutex::new(Vec::new()));
    let guard = Cleanup(env_id.clone(), created.clone(), janitor, serial, ports);
    Some((
        Ctx {
            _db: db,
            s,
            api,
            user,
            org,
            server_id,
            env_id,
            base,
            created,
            stop,
            agent,
            _dir: dir,
        },
        guard,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn operations_end_to_end() {
    let Some((ctx, _guard)) = setup().await else {
        return;
    };
    let (api, user, org, server_id, env_id, base) = (
        ctx.api.clone(),
        ctx.user.clone(),
        ctx.org,
        ctx.server_id.clone(),
        ctx.env_id.clone(),
        ctx.base,
    );
    let created_resources = ctx.created.clone();
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();
    let (db_slug, cache_slug, app_slug) = (
        format!("db{suffix}"),
        format!("cache{suffix}"),
        format!("client{suffix}"),
    );

    // ---------------------------------------------------- databases
    let catalogue = expect(&api.get("/api/v1/databases/catalogue").await, 200);
    assert_eq!(catalogue["engines"].as_array().unwrap().len(), 6);
    let pg = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/databases"),
            json!({"name": "Main DB", "slug": db_slug, "engine": "postgres",
                   "placement": {"server_id": server_id}}),
        )
        .await,
        201,
    );
    let pg_id = pg["id"].as_str().unwrap().to_owned();
    created_resources.lock().unwrap().push(pg_id.clone());
    assert_eq!(pg["public"], false, "private by default");
    assert_eq!(pg["connection"]["password"], "****");
    assert!(pg["connection"]["url"].as_str().unwrap().contains(":****@"));
    assert_eq!(
        pg["connection"]["reference"],
        format!("${{{{ {db_slug}.DATABASE_URL }}}}")
    );
    let redis = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/databases"),
            json!({"name": "Cache", "slug": cache_slug, "engine": "redis",
                   "placement": {"server_id": server_id}}),
        )
        .await,
        201,
    );
    let redis_id = redis["id"].as_str().unwrap().to_owned();
    created_resources.lock().unwrap().push(redis_id.clone());
    // The generic create still refuses the kind (databases have their own
    // endpoint).
    let refused = api
        .post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "X", "kind": "database"}),
        )
        .await;
    assert_eq!(refused.0.as_u16(), 422, "{}", refused.1);

    // --------------------------------------------------------- the app
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({
                "name": "Client", "slug": app_slug, "kind": "app",
                "placement": {"server_id": server_id},
                "spec": {
                    "source": {"type": "image", "image": PG_CLIENT},
                    "command": ["sh", "-c", "echo started; i=0; while true; i=$((i+1)); do echo \"tick $i token=$API_TOKEN\"; echo \"[ERROR] boom $i\" >&2; sleep 1; done"],
                    "volumes": [{"name": "data", "path": "/data"}],
                    "drain_seconds": 0,
                    "stop_grace_seconds": 2
                }
            }),
        )
        .await,
        201,
    );
    let app_id = app["id"].as_str().unwrap().to_owned();
    created_resources.lock().unwrap().push(app_id.clone());
    for (name, value, secret) in [
        ("API_TOKEN", SECRET.to_owned(), true),
        (
            "DATABASE_URL",
            format!("${{{{ {db_slug}.DATABASE_URL }}}}"),
            false,
        ),
        (
            "REDIS_PW",
            format!("${{{{ {cache_slug}.DATABASE_PASSWORD }}}}"),
            false,
        ),
    ] {
        expect(
            &api.post(
                &format!("/api/v1/resources/{app_id}/variables"),
                json!({"name": name, "value": value, "secret": secret}),
            )
            .await,
            201,
        );
    }
    for id in [&pg_id, &redis_id] {
        let d = latest_deployment(&api, id).await;
        let d = wait_deployment(&api, &d).await;
        assert_eq!(d["state"], "succeeded", "database {id}: {d}");
    }
    let d = expect(
        &api.post(&format!("/api/v1/resources/{app_id}/deploy"), json!({}))
            .await,
        202,
    );
    let d = wait_deployment(&api, d["id"].as_str().unwrap()).await;
    assert_eq!(d["state"], "succeeded", "{d}");

    // -------------------------------------------------- live logs
    let mut live = ws(
        &api,
        &user,
        &format!("/api/v1/resources/{app_id}/logs/live?tail=5&stream=stdout"),
    )
    .await;
    let mut seen = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !(seen.contains("tick") && seen.contains("token=[redacted]")) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no live lines: {seen}"
        );
        if let Ok(Some(Ok(Message::Text(t)))) =
            tokio::time::timeout(Duration::from_secs(5), live.next()).await
        {
            seen.push_str(&t);
        }
    }
    assert!(
        !seen.contains(SECRET),
        "secret leaked into live logs: {seen}"
    );
    assert!(!seen.contains("boom"), "stream filter: {seen}");
    drop(live);

    // ------------------------------------------- historical search
    wait_for("enough stored lines", Duration::from_secs(60), || async {
        let p = expect(
            &api.get(&format!("/api/v1/resources/{app_id}/logs?q=tick&limit=8"))
                .await,
            200,
        );
        p["items"].as_array().unwrap().len() == 8
    })
    .await;
    let page = expect(
        &api.get(&format!("/api/v1/resources/{app_id}/logs?q=TICK&limit=5"))
            .await,
        200,
    );
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 5, "{page}");
    assert!(page["next_before"].is_string());
    assert!(
        items
            .iter()
            .all(|i| i["line"].as_str().unwrap().contains("token=[redacted]"))
    );
    let leak = expect(
        &api.get(&format!("/api/v1/resources/{app_id}/logs?q={SECRET}"))
            .await,
        200,
    );
    assert!(leak["items"].as_array().unwrap().is_empty(), "{leak}");
    let errors = expect(
        &api.get(&format!(
            "/api/v1/resources/{app_id}/logs?stream=stderr&level=error&q=boom%20%5B0-9%5D%2B&regex=true&limit=3"
        ))
        .await,
        200,
    );
    let e = errors["items"].as_array().unwrap();
    assert_eq!(e.len(), 3, "{errors}");
    assert!(
        e.iter()
            .all(|i| i["stream"] == "stderr" && i["level"] == "error")
    );
    // Older page via the cursor.
    let older = expect(
        &api.get(&format!(
            "/api/v1/resources/{app_id}/logs?q=tick&limit=5&before={}",
            page["next_before"].as_str().unwrap()
        ))
        .await,
        200,
    );
    let newer: Vec<i64> = items.iter().map(|i| i["seq"].as_i64().unwrap()).collect();
    let older_items = older["items"].as_array().unwrap();
    assert!(!older_items.is_empty());
    assert!(
        older_items
            .iter()
            .all(|i| !newer.contains(&i["seq"].as_i64().unwrap()))
    );
    let bad = api
        .get(&format!(
            "/api/v1/resources/{app_id}/logs?q=(a)%5C1&regex=true"
        ))
        .await;
    assert_eq!(bad.0.as_u16(), 422, "{}", bad.1);
    let usage = expect(
        &api.get(&format!("/api/v1/resources/{app_id}/log-settings"))
            .await,
        200,
    );
    assert!(usage["bytes"].as_i64().unwrap() > 0, "{usage}");

    // ------------------------------------------------------ terminal
    let mut term = ws(
        &api,
        &user,
        &format!("/api/v1/resources/{app_id}/terminal?cols=100&rows=30"),
    )
    .await;
    let opened = match tokio::time::timeout(Duration::from_secs(30), term.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<Value>(&t).unwrap(),
        other => panic!("no opened message: {other:?}"),
    };
    assert_eq!(opened["type"], "opened", "{opened}");
    let session_id = opened["session_id"].as_str().unwrap().to_owned();
    let mut out = String::new();
    async fn read_until(
        term: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        out: &mut String,
        want: &str,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !out.contains(want) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "terminal never printed {want:?}: {out}"
            );
            match tokio::time::timeout(Duration::from_secs(5), term.next()).await {
                Ok(Some(Ok(Message::Binary(b)))) => out.push_str(&String::from_utf8_lossy(&b)),
                Ok(Some(Ok(Message::Text(t)))) => out.push_str(&t),
                Ok(Some(Ok(_))) | Err(_) => {}
                Ok(None) | Ok(Some(Err(_))) => panic!("terminal closed early: {out}"),
            }
        }
    }
    term.send(Message::Binary(
        b"stty size; echo kube$((40+2)); ln -s /etc/passwd /data/escape\n"
            .to_vec()
            .into(),
    ))
    .await
    .unwrap();
    read_until(&mut term, &mut out, "kube42").await;
    read_until(&mut term, &mut out, "30 100").await;
    term.send(Message::Text(
        json!({"type": "resize", "cols": 120, "rows": 40})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    term.send(Message::Binary(b"stty size\n".to_vec().into()))
        .await
        .unwrap();
    read_until(&mut term, &mut out, "40 120").await;
    term.send(Message::Binary(b"exit 7\n".to_vec().into()))
        .await
        .unwrap();
    read_until(&mut term, &mut out, "\"closed\"").await;
    assert!(out.contains("\"exit_code\":7"), "{out}");
    drop(term);
    wait_for(
        "terminal session closed",
        Duration::from_secs(20),
        || async {
            let l = expect(
                &api.get(&format!(
                    "/api/v1/orgs/{org}/terminal-sessions?resource_id={app_id}"
                ))
                .await,
                200,
            );
            l["items"][0]["state"] == "closed"
        },
    )
    .await;
    let sessions = expect(
        &api.get(&format!("/api/v1/orgs/{org}/terminal-sessions"))
            .await,
        200,
    );
    let sess = &sessions["items"][0];
    assert_eq!(sess["id"], session_id.as_str());
    assert!(sess["bytes_in"].as_i64().unwrap() > 10, "{sess}");
    assert!(sess["bytes_out"].as_i64().unwrap() > 10, "{sess}");
    assert_eq!(sess["exit_code"], 7);
    assert_eq!(sess["recorded"], false, "recording is off by default");
    let audit = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?action=terminal.*"))
            .await,
        200,
    );
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(
        actions.contains(&"terminal.open") && actions.contains(&"terminal.close"),
        "{audit}"
    );

    // A terminal closes once its user loses `terminal:open` (membership
    // removed), within a re-check interval.
    let member = common::user(&ctx._db, "terminal-member@example.com").await;
    let joined = common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": member.id,
               "role_id": kubeify_core::authz::BuiltinRole::Maintainer.id().to_string()}),
    )
    .await;
    let mut term = ws(
        &api,
        &member.id.to_string(),
        &format!("/api/v1/resources/{app_id}/terminal?cols=80&rows=24"),
    )
    .await;
    let mut out = String::new();
    read_until(&mut term, &mut out, "\"opened\"").await;
    term.send(Message::Binary(b"echo still-$((20+1))\n".to_vec().into()))
        .await
        .unwrap();
    read_until(&mut term, &mut out, "still-21").await;
    expect(
        &api.delete(
            &format!("/api/v1/memberships/{}", joined["id"].as_str().unwrap()),
            None,
        )
        .await,
        204,
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let close = loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "terminal stayed open: {out}"
        );
        match tokio::time::timeout(Duration::from_secs(5), term.next()).await {
            Ok(Some(Ok(Message::Close(f)))) => break f,
            Ok(Some(Ok(Message::Text(t)))) => out.push_str(&t),
            Ok(Some(Ok(_))) | Err(_) => {}
            Ok(None) | Ok(Some(Err(_))) => panic!("terminal ended without a close frame: {out}"),
        }
    };
    let close = close.expect("a close frame");
    assert_eq!(u16::from(close.code), 1008, "{close:?}");
    assert!(close.reason.contains("revoked"), "{close:?}");
    assert!(out.contains("access revoked"), "closed message: {out}");
    wait_for(
        "revoked terminal recorded",
        Duration::from_secs(20),
        || async {
            let reason: Option<String> = sqlx::query_scalar(
            "SELECT close_reason FROM terminal_sessions WHERE user_id = $1 AND state = 'closed'",
        )
        .bind(member.id.as_uuid())
        .fetch_optional(&ctx._db.pool)
        .await
        .unwrap()
        .flatten();
            reason.is_some_and(|r| r.contains("revoked"))
        },
    )
    .await;

    // ------------------------------------------------- file browser
    let vols = expect(
        &api.get(&format!("/api/v1/resources/{app_id}/volumes"))
            .await,
        200,
    );
    assert_eq!(vols["items"][0]["name"], "data");
    assert_eq!(vols["writable"], true);
    let write = put_bytes(
        &api,
        &format!("/api/v1/resources/{app_id}/volumes/data/files/content?path=notes/hello.txt"),
        b"hello from the file browser".to_vec(),
        &user,
    )
    .await;
    assert_eq!(write.0, 200, "{}", write.1);
    let root = expect(
        &api.get(&format!(
            "/api/v1/resources/{app_id}/volumes/data/files?path=/"
        ))
        .await,
        200,
    );
    let names: Vec<&str> = root["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"notes") && names.contains(&"escape"),
        "{root}"
    );
    let escape = root["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "escape")
        .unwrap();
    assert_eq!(escape["kind"], "symlink");
    assert_eq!(escape["target"], "/etc/passwd");
    let body = api
        .raw(
            reqwest::Method::GET,
            &format!("/api/v1/resources/{app_id}/volumes/data/files/content?path=notes/hello.txt"),
            None,
        )
        .await;
    assert_eq!(body.status(), 200);
    assert_eq!(body.text().await.unwrap(), "hello from the file browser");
    for bad in ["../../etc/passwd", "notes/../../x", "notes/%00x"] {
        let r = api
            .get(&format!(
                "/api/v1/resources/{app_id}/volumes/data/files/content?path={bad}"
            ))
            .await;
        assert_eq!(r.0.as_u16(), 422, "{bad}: {}", r.1);
    }
    // A symlink pointing out of the volume is never followed.
    let r = api
        .get(&format!(
            "/api/v1/resources/{app_id}/volumes/data/files/content?path=escape"
        ))
        .await;
    assert_eq!(r.0.as_u16(), 422, "{}", r.1);
    assert_eq!(r.1["errors"][0]["code"], "not_a_file", "{}", r.1);
    let del = api
        .delete(
            &format!("/api/v1/resources/{app_id}/volumes/data/files?path=escape"),
            None,
        )
        .await;
    assert_eq!(del.0.as_u16(), 200, "{}", del.1);
    let helpers = docker(&[
        "ps",
        "-a",
        "--filter",
        "label=kubeify.role=files",
        "--filter",
        &format!("label=kubeify.resource={app_id}"),
        "-q",
    ]);
    assert!(
        helpers.is_empty(),
        "helpers are removed after each operation"
    );

    // --------------------------------------------- scheduled jobs
    let job = expect(
        &api.post(
            &format!("/api/v1/resources/{app_id}/cron-jobs"),
            json!({
                "name": "Check deps",
                "schedule": "* * * * *",
                "timezone": "Europe/Berlin",
                "command": ["sh", "-c", format!("psql \"$DATABASE_URL\" -tAc \"select 40+2, (select 'super=' || rolsuper from pg_roles where rolname = current_user), 'owner=' || pg_get_userbyid(datdba) from pg_database where datname = current_database()\" && printf 'AUTH %s\\r\\nPING\\r\\n' \"$REDIS_PW\" | nc -w 3 {cache_slug} 6379; echo token=$API_TOKEN")],
                "timeout_seconds": 60
            }),
        )
        .await,
        201,
    );
    let job_id = job["id"].as_str().unwrap().to_owned();
    assert!(job["next_run_at"].is_string());
    let bad_tz = api
        .post(
            &format!("/api/v1/resources/{app_id}/cron-jobs"),
            json!({"name": "Bad", "schedule": "* * * * *", "timezone": "Mars/Base", "command": ["true"]}),
        )
        .await;
    assert_eq!(bad_tz.0.as_u16(), 422);
    let bad_cron = api
        .post(
            &format!("/api/v1/resources/{app_id}/cron-jobs"),
            json!({"name": "Bad", "schedule": "61 * * * *", "command": ["true"]}),
        )
        .await;
    assert_eq!(bad_cron.0.as_u16(), 422);
    let run = expect(
        &api.post(&format!("/api/v1/cron-jobs/{job_id}/run"), json!({}))
            .await,
        202,
    );
    let run_id = run["id"].as_str().unwrap().to_owned();
    let done = wait_run(&api, &run_id).await;
    let logs = run_logs(&api, &run_id).await;
    assert_eq!(done["state"], "succeeded", "{done}\n{logs}");
    assert_eq!(done["exit_code"], 0);
    assert!(done["duration_ms"].as_i64().unwrap() > 0);
    // Postgres and Redis answered the app's job by name; the app's
    // DATABASE_URL is the app user, not the superuser, and owns its
    // database.
    assert!(logs.contains("42|super=false|owner=app"), "{logs}");
    assert!(logs.contains("+PONG"), "{logs}");
    assert!(
        logs.contains("token=[redacted]") && !logs.contains(SECRET),
        "{logs}"
    );
    // On schedule (within the next minute plus a scheduler tick).
    wait_for("a scheduled run", Duration::from_secs(150), || async {
        let runs = expect(
            &api.get(&format!("/api/v1/cron-jobs/{job_id}/runs")).await,
            200,
        );
        runs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["trigger"] == "schedule" && r["state"] == "succeeded")
    })
    .await;
    expect(
        &api.patch(
            &format!("/api/v1/cron-jobs/{job_id}"),
            json!({"enabled": false}),
        )
        .await,
        200,
    );
    // Concurrency: forbid skips a run while one is running.
    let slow = expect(
        &api.post(
            &format!("/api/v1/resources/{app_id}/cron-jobs"),
            json!({"name": "Slow", "schedule": "0 0 1 1 *", "command": ["sleep", "20"],
                   "concurrency": "forbid", "timeout_seconds": 60}),
        )
        .await,
        201,
    );
    let slow_id = slow["id"].as_str().unwrap();
    let first = expect(
        &api.post(&format!("/api/v1/cron-jobs/{slow_id}/run"), json!({}))
            .await,
        202,
    );
    wait_for(
        "first slow run running",
        Duration::from_secs(60),
        || async {
            expect(
                &api.get(&format!(
                    "/api/v1/cron-runs/{}",
                    first["id"].as_str().unwrap()
                ))
                .await,
                200,
            )["state"]
                == "running"
        },
    )
    .await;
    let second = expect(
        &api.post(&format!("/api/v1/cron-jobs/{slow_id}/run"), json!({}))
            .await,
        202,
    );
    let second = wait_run(&api, second["id"].as_str().unwrap()).await;
    assert_eq!(second["state"], "skipped", "{second}");
    let cancelled = expect(
        &api.post(
            &format!("/api/v1/cron-runs/{}/cancel", first["id"].as_str().unwrap()),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(cancelled["state"], "cancelled");

    // --------------------------------------------- container actions
    let all = expect(
        &api.get(&format!("/api/v1/servers/{server_id}/containers"))
            .await,
        200,
    );
    let mine: Vec<&Value> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["resource_id"] == app_id.as_str() && c["role"] == "replica")
        .collect();
    assert_eq!(mine.len(), 1, "{all}");
    let replica = mine[0]["name"].as_str().unwrap().to_owned();
    assert!(
        all["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["role"] == "edge" || c["role"] == "probe")
    );
    // Org-level server readers who manage no pool see only replicas of
    // resources they can see: never Kubeify's own helpers.
    let role = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": "Server Reader", "permissions": ["org:read", "server:read"]}),
        )
        .await,
        201,
    );
    let reader = common::user(&ctx._db, "server-reader@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": reader.id, "role_id": role["id"]}),
    )
    .await;
    let seen = expect(
        &Api::new(&ctx.s, Some(&reader))
            .get(&format!("/api/v1/servers/{server_id}/containers"))
            .await,
        200,
    );
    assert_eq!(seen["items"], json!([]), "{seen}");
    let r = expect(
        &api.post(
            &format!("/api/v1/resources/{app_id}/containers/{replica}/actions"),
            json!({"action": "restart"}),
        )
        .await,
        200,
    );
    assert_eq!(r["action"], "restart");
    let refused = api
        .post(
            &format!("/api/v1/resources/{app_id}/containers/{replica}/actions"),
            json!({"action": "remove"}),
        )
        .await;
    assert_eq!(refused.0.as_u16(), 422, "remove needs the name typed");
    // Another resource's container is refused by the agent.
    let pg_container = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["resource_id"] == pg_id.as_str())
        .unwrap()["name"]
        .as_str()
        .unwrap()
        .to_owned();
    let cross = api
        .post(
            &format!("/api/v1/resources/{app_id}/containers/{pg_container}/actions"),
            json!({"action": "stop"}),
        )
        .await;
    assert_eq!(cross.0.as_u16(), 403, "{}", cross.1);

    // ------------------------------------------ public exposure
    let missing = api
        .put(
            &format!("/api/v1/databases/{pg_id}/exposure"),
            json!({"public": true}),
        )
        .await;
    assert_eq!(missing.0.as_u16(), 422, "needs typed confirmation");
    let exposed = expect(
        &api.put(
            &format!("/api/v1/databases/{pg_id}/exposure"),
            json!({"public": true, "confirm": db_slug}),
        )
        .await,
        200,
    );
    assert!(exposed["warning"].as_str().unwrap().contains("internet"));
    let d = wait_deployment(&api, exposed["deployment_id"].as_str().unwrap()).await;
    assert_eq!(d["state"], "succeeded", "{d}");
    let view = expect(&api.get(&format!("/api/v1/databases/{pg_id}")).await, 200);
    let port = u16::try_from(view["connection"]["public_port"].as_i64().unwrap()).unwrap();
    assert!((base..base + 1000).contains(&port));
    wait_for(
        "public port accepts connections",
        Duration::from_secs(60),
        || async {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        },
    )
    .await;
    // Removing the only serving replica takes it out of the edge: no route
    // to a container that is gone (the next deploy brings it back).
    let listed = expect(
        &api.get(&format!("/api/v1/servers/{server_id}/containers"))
            .await,
        200,
    );
    let pg_replica = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["resource_id"] == pg_id.as_str() && c["role"] == "replica")
        .unwrap()["name"]
        .as_str()
        .unwrap()
        .to_owned();
    let routes_file = ctx
        ._dir
        .path()
        .join("var/edge/routes")
        .join(format!("{pg_id}.json"));
    let backends = |f: &Path| -> Vec<String> {
        let v: Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
        serde_json::from_value(v["backends"].clone()).unwrap()
    };
    assert_eq!(backends(&routes_file), vec![pg_replica.clone()]);
    expect(
        &api.post(
            &format!("/api/v1/resources/{pg_id}/containers/{pg_replica}/actions"),
            json!({"action": "remove", "confirm": pg_replica}),
        )
        .await,
        200,
    );
    assert!(backends(&routes_file).is_empty(), "edge emptied");
    let revealed = expect(
        &api.post(
            &format!("/api/v1/databases/{pg_id}/connection/reveal"),
            json!({}),
        )
        .await,
        200,
    );
    assert!(
        !revealed["connection"]["password"]
            .as_str()
            .unwrap()
            .contains('*')
    );
    assert!(
        revealed["connection"]["public_url"]
            .as_str()
            .unwrap()
            .contains(&port.to_string())
    );
    let hidden = expect(
        &api.put(
            &format!("/api/v1/databases/{pg_id}/exposure"),
            json!({"public": false}),
        )
        .await,
        200,
    );
    let d = wait_deployment(&api, hidden["deployment_id"].as_str().unwrap()).await;
    assert_eq!(d["state"], "succeeded", "{d}");
    let ports = expect(
        &api.get(&format!("/api/v1/servers/{server_id}/ports")).await,
        200,
    );
    assert!(
        ports["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["host_port"] != i64::from(port)),
        "port released: {ports}"
    );
    wait_for("public port closed", Duration::from_secs(30), || async {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    })
    .await;
    // The data survived the stop-then-start redeploys.
    let rerun = expect(
        &api.post(&format!("/api/v1/cron-jobs/{job_id}/run"), json!({}))
            .await,
        202,
    );
    let rerun = wait_run(&api, rerun["id"].as_str().unwrap()).await;
    assert_eq!(rerun["state"], "succeeded", "{rerun}");

    ctx.finish().await;
}

/// MySQL, MariaDB, MongoDB and Valkey: each deploys, and a job of a client
/// app (the engine's own image, for its client tool) connects to it by
/// name with the generated credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn other_database_engines_accept_connections_by_name() {
    let Some((ctx, _guard)) = setup().await else {
        return;
    };
    let api = ctx.api.clone();
    let env_id = ctx.env_id.clone();
    let server_id = ctx.server_id.clone();
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();
    let catalogue = expect(&api.get("/api/v1/databases/catalogue").await, 200);
    let image_of = |engine: &str| -> String {
        catalogue["engines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["engine"] == engine)
            .unwrap()["versions"][0]["image"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // (engine, check command, expected output)
    let cases = [
        (
            "mysql",
            "mysql -h \"$H\" -u \"$U\" -p\"$P\" \"$N\" -Nse 'select 40+2'",
            "42",
        ),
        (
            "mariadb",
            "mariadb -h \"$H\" -u \"$U\" -p\"$P\" \"$N\" -Nse 'select 40+2'",
            "42",
        ),
        (
            "mongodb",
            // The app user: dbOwner on its own database, nothing else.
            "mongosh \"$URL\" --quiet --eval 'const r = db.runCommand({connectionStatus: 1}).authInfo.authenticatedUserRoles.map(x => x.role + \"@\" + x.db).join(\",\"); print((db.runCommand({ping: 1}).ok + 41) + \" roles=\" + r)'",
            "42 roles=dbOwner@",
        ),
        (
            "valkey",
            "valkey-cli -h \"$H\" -a \"$P\" --no-auth-warning ping",
            "PONG",
        ),
    ];
    let mut dbs = Vec::new();
    for (engine, _, _) in &cases {
        let slug = format!("{}{suffix}", &engine[..2]);
        let d = expect(
            &api.post(
                &format!("/api/v1/environments/{env_id}/databases"),
                json!({"name": engine, "slug": slug, "engine": engine,
                       "placement": {"server_id": server_id}}),
            )
            .await,
            201,
        );
        let id = d["id"].as_str().unwrap().to_owned();
        ctx.created.lock().unwrap().push(id.clone());
        dbs.push((slug, id));
    }
    for (_, id) in &dbs {
        let d = latest_deployment(&api, id).await;
        let d = wait_deployment(&api, &d).await;
        assert_eq!(d["state"], "succeeded", "database {id}: {d}");
    }
    for ((engine, check, want), (slug, _)) in cases.iter().zip(&dbs) {
        let app = expect(
            &api.post(
                &format!("/api/v1/environments/{env_id}/resources"),
                json!({
                    "name": format!("{engine} client"), "slug": format!("{slug}c"), "kind": "app",
                    "placement": {"server_id": server_id},
                    "spec": {
                        "source": {"type": "image", "image": image_of(engine)},
                        "entrypoint": ["sh", "-c"],
                        "command": ["while true; do sleep 3600; done"],
                        "stop_grace_seconds": 1, "drain_seconds": 0
                    }
                }),
            )
            .await,
            201,
        );
        let app_id = app["id"].as_str().unwrap().to_owned();
        ctx.created.lock().unwrap().push(app_id.clone());
        let mut vars = vec![
            ("H", format!("${{{{ {slug}.DATABASE_HOST }}}}")),
            ("P", format!("${{{{ {slug}.DATABASE_PASSWORD }}}}")),
            ("URL", format!("${{{{ {slug}.DATABASE_URL }}}}")),
        ];
        if *engine != "valkey" {
            vars.push(("U", format!("${{{{ {slug}.DATABASE_USER }}}}")));
            vars.push(("N", format!("${{{{ {slug}.DATABASE_NAME }}}}")));
        }
        for (name, value) in vars {
            expect(
                &api.post(
                    &format!("/api/v1/resources/{app_id}/variables"),
                    json!({"name": name, "value": value}),
                )
                .await,
                201,
            );
        }
        let d = expect(
            &api.post(&format!("/api/v1/resources/{app_id}/deploy"), json!({}))
                .await,
            202,
        );
        let d = wait_deployment(&api, d["id"].as_str().unwrap()).await;
        assert_eq!(d["state"], "succeeded", "{engine} client: {d}");
        let job = expect(
            &api.post(
                &format!("/api/v1/resources/{app_id}/cron-jobs"),
                json!({"name": "check", "schedule": "@yearly", "command": ["sh", "-c", check],
                       "timeout_seconds": 120}),
            )
            .await,
            201,
        );
        // The server may still be finishing its first start: retry a few
        // times.
        let mut last = String::new();
        let mut ok = false;
        for _ in 0..6 {
            let run = expect(
                &api.post(
                    &format!("/api/v1/cron-jobs/{}/run", job["id"].as_str().unwrap()),
                    json!({}),
                )
                .await,
                202,
            );
            let run_id = run["id"].as_str().unwrap().to_owned();
            let done = wait_run(&api, &run_id).await;
            last = format!("{done}\n{}", run_logs(&api, &run_id).await);
            if done["state"] == "succeeded" && last.contains(want) {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        assert!(ok, "{engine}: {last}");
        eprintln!("{engine}: connected by name");
    }
    ctx.finish().await;
}

/// Host shells: instance admin with `host_shell:open`, a browser session,
/// re-authentication for the ticket, single-use tickets, the per-instance
/// switch, audit and (when enabled) an encrypted recording.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn host_shell_needs_reauth_and_is_recorded() {
    use argon2::PasswordHasher as _;
    let Some((ctx, _guard)) = setup().await else {
        return;
    };
    let api = ctx.api.clone();
    let server_id = ctx.server_id.clone();
    const PW: &str = "correct horse battery staple";
    let salt = argon2::password_hash::SaltString::encode_b64(b"kubeify-test-salt").unwrap();
    let hash = argon2::Argon2::default()
        .hash_password(PW.as_bytes(), &salt)
        .unwrap()
        .to_string();
    kubeify_db::auth::set_password_hash(
        &ctx._db.pool,
        kubeify_core::UserId::from_uuid(ctx.user.parse().unwrap()),
        &hash,
    )
    .await
    .unwrap();
    let b = common::auth::Browser::new(ctx.s.local_addr());
    b.post(
        "/api/v1/auth/login",
        json!({"email": "owner@example.com", "password": PW}),
    )
    .await
    .expect(200);
    let tickets = format!("/api/v1/servers/{server_id}/host-shell/tickets");
    // API callers without a browser session cannot get tickets.
    let no_session = api.post(&tickets, json!({})).await;
    assert_eq!(no_session.0.as_u16(), 403, "{}", no_session.1);
    assert_eq!(no_session.1["reason"], "session_required");
    // A wrong password fails the re-authentication.
    let wrong = b.post(&tickets, json!({"current_password": "nope"})).await;
    assert_eq!(wrong.status.as_u16(), 403, "{}", wrong.body);
    // The per-instance switch.
    let mut settings = b.get("/api/v1/instance/operations").await.expect(200);
    assert_eq!(settings["host_shell_enabled"], true);
    settings["host_shell_enabled"] = json!(false);
    b.put("/api/v1/instance/operations", settings.clone())
        .await
        .expect(200);
    let off = b.post(&tickets, json!({"current_password": PW})).await;
    assert_eq!(off.status.as_u16(), 403, "{}", off.body);
    settings["host_shell_enabled"] = json!(true);
    settings["terminal_recording"] = json!(true);
    b.put("/api/v1/instance/operations", settings)
        .await
        .expect(200);

    let t = b
        .post(&tickets, json!({"current_password": PW}))
        .await
        .expect(201);
    let ticket = t["ticket"].as_str().unwrap().to_owned();
    let session_id = t["session_id"].as_str().unwrap().to_owned();
    let cookie = format!(
        "{}={}",
        common::auth::SESSION_COOKIE,
        b.cookie(common::auth::SESSION_COOKIE).unwrap()
    );
    let open = |ticket: String| {
        let url = format!(
            "ws://{}/api/v1/servers/{server_id}/host-shell?ticket={ticket}&cols=90&rows=20",
            ctx.s.local_addr()
        );
        let cookie = cookie.clone();
        async move {
            let mut req = url.into_client_request().unwrap();
            req.headers_mut().insert("cookie", cookie.parse().unwrap());
            req.headers_mut()
                .insert("origin", "https://kubeify.test".parse().unwrap());
            tokio_tungstenite::connect_async(req).await
        }
    };
    let (mut sh, _) = open(ticket.clone()).await.unwrap();
    let mut out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    sh.send(Message::Binary(
        b"stty size; echo host-$((1+1)); exit 0\n".to_vec().into(),
    ))
    .await
    .unwrap();
    while !out.contains("\"closed\"") {
        assert!(tokio::time::Instant::now() < deadline, "{out}");
        match tokio::time::timeout(Duration::from_secs(5), sh.next()).await {
            Ok(Some(Ok(Message::Binary(d)))) => out.push_str(&String::from_utf8_lossy(&d)),
            Ok(Some(Ok(Message::Text(t)))) => out.push_str(&t),
            Ok(Some(Ok(_))) | Err(_) => {}
            Ok(None) | Ok(Some(Err(_))) => break,
        }
    }
    assert!(out.contains("host-2"), "{out}");
    assert!(out.contains("20 90"), "{out}");
    assert!(out.contains("\"exit_code\":0"), "{out}");
    drop(sh);
    // Tickets are single-use.
    let again = open(ticket).await;
    assert!(again.is_err(), "a used ticket must not open a shell");

    wait_for(
        "host shell session closed",
        Duration::from_secs(20),
        || async {
            let l = b
                .get("/api/v1/instance/terminal-sessions")
                .await
                .expect(200);
            l["items"][0]["state"] == "closed"
        },
    )
    .await;
    let l = b
        .get("/api/v1/instance/terminal-sessions")
        .await
        .expect(200);
    assert_eq!(l["items"][0]["id"], session_id.as_str());
    assert_eq!(l["items"][0]["kind"], "host_shell");
    assert_eq!(l["items"][0]["recorded"], true);
    let rec = b
        .get(&format!("/api/v1/terminal-sessions/{session_id}/recording"))
        .await;
    assert_eq!(rec.status.as_u16(), 200);
    let text = rec.body.as_str().unwrap().to_owned();
    let header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(header["version"], 2);
    assert!(text.contains("host-2"), "{text}");
    // Stored encrypted: the plaintext never reaches the table.
    let raw: Vec<Vec<u8>> = sqlx::query_scalar("SELECT ciphertext FROM terminal_recordings")
        .fetch_all(&ctx._db.pool)
        .await
        .unwrap();
    assert!(!raw.is_empty());
    assert!(
        raw.iter()
            .all(|c| !String::from_utf8_lossy(c).contains("host-2"))
    );
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'terminal.%' OR action LIKE 'host_shell.%'",
    )
    .fetch_all(&ctx._db.pool)
    .await
    .unwrap();
    for a in [
        "host_shell.ticket",
        "terminal.open",
        "terminal.close",
        "terminal.recording_read",
    ] {
        assert!(audit.iter().any(|x| x == a), "{a} missing: {audit:?}");
    }

    // An open host shell closes when its browser session ends (signed
    // out), within a re-check interval.
    let t = b
        .post(&tickets, json!({"current_password": PW}))
        .await
        .expect(201);
    let shell_session = t["session_id"].as_str().unwrap().to_owned();
    let (mut sh, _) = open(t["ticket"].as_str().unwrap().to_owned())
        .await
        .unwrap();
    let mut out = String::new();
    sh.send(Message::Binary(b"echo open-$((3+4))\n".to_vec().into()))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !out.contains("open-7") {
        assert!(tokio::time::Instant::now() < deadline, "{out}");
        match tokio::time::timeout(Duration::from_secs(5), sh.next()).await {
            Ok(Some(Ok(Message::Binary(d)))) => out.push_str(&String::from_utf8_lossy(&d)),
            Ok(Some(Ok(Message::Text(t)))) => out.push_str(&t),
            Ok(Some(Ok(_))) | Err(_) => {}
            Ok(None) | Ok(Some(Err(_))) => panic!("host shell ended early: {out}"),
        }
    }
    b.post("/api/v1/auth/logout", json!({})).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let close = loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "host shell stayed open: {out}"
        );
        match tokio::time::timeout(Duration::from_secs(5), sh.next()).await {
            Ok(Some(Ok(Message::Close(f)))) => break f,
            Ok(Some(Ok(Message::Text(t)))) => out.push_str(&t),
            Ok(Some(Ok(_))) | Err(_) => {}
            Ok(None) | Ok(Some(Err(_))) => panic!("host shell ended without a close frame: {out}"),
        }
    };
    let close = close.expect("a close frame");
    assert_eq!(u16::from(close.code), 1008, "{close:?}");
    assert!(close.reason.contains("signed out"), "{close:?}");
    wait_for(
        "signed-out host shell recorded",
        Duration::from_secs(20),
        || async {
            let reason: Option<String> = sqlx::query_scalar(
            "SELECT close_reason FROM terminal_sessions WHERE id = $1::uuid AND state = 'closed'",
        )
        .bind(&shell_session)
        .fetch_optional(&ctx._db.pool)
        .await
        .unwrap()
        .flatten();
            reason.is_some_and(|r| r.contains("signed out"))
        },
    )
    .await;
    ctx.finish().await;
}

/// A TLS client that trusts only `ca_pem` (Kubeify's CA), over `tcp`.
async fn tls_to(
    tcp: tokio::net::TcpStream,
    name: &str,
    ca_pem: &str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots
            .add(c.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())
}

/// Security review (secfix-a #1, #2): under `block_root_user` one-click
/// databases still deploy — the deploy job applies the same per-kind
/// exemption as the entry check — and public databases serve TLS with a
/// certificate from Kubeify's CA: a public Valkey only on a TLS listener
/// (plain connections to its public port get nothing), a public Postgres
/// answers `SSLRequest` and completes a verified handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn public_databases_serve_tls_under_a_strict_policy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some((ctx, _guard)) = setup().await else {
        return;
    };
    let api = ctx.api.clone();
    let env_id = ctx.env_id.clone();
    let server_id = ctx.server_id.clone();
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();
    let policy = format!("/api/v1/orgs/{}/runtime-policy", ctx.org);
    let mut strict = expect(&api.get(&policy).await, 200);
    strict["block_root_user"] = json!(true);
    expect(&api.put(&policy, strict).await, 200);
    let mut dbs = Vec::new();
    for engine in ["valkey", "postgres"] {
        let slug = format!("{}{suffix}", &engine[..2]);
        let d = expect(
            &api.post(
                &format!("/api/v1/environments/{env_id}/databases"),
                json!({"name": engine, "slug": slug, "engine": engine,
                       "placement": {"server_id": server_id}}),
            )
            .await,
            201,
        );
        assert!(d["deploy_refused"].is_null(), "{d}");
        let id = d["id"].as_str().unwrap().to_owned();
        ctx.created.lock().unwrap().push(id.clone());
        let dep = latest_deployment(&api, &id).await;
        let dep = wait_deployment(&api, &dep).await;
        assert_eq!(
            dep["state"], "succeeded",
            "{engine} under block_root_user: {dep}"
        );
        let exposed = expect(
            &api.put(
                &format!("/api/v1/databases/{id}/exposure"),
                json!({"public": true, "confirm": slug}),
            )
            .await,
            200,
        );
        let dep = wait_deployment(&api, exposed["deployment_id"].as_str().unwrap()).await;
        assert_eq!(dep["state"], "succeeded", "{engine} public: {dep}");
        let view = expect(
            &api.post(
                &format!("/api/v1/databases/{id}/connection/reveal"),
                json!({}),
            )
            .await,
            200,
        );
        dbs.push((engine, slug, view));
    }
    for (engine, slug, view) in &dbs {
        let c = &view["connection"];
        let port = u16::try_from(c["public_port"].as_i64().unwrap()).unwrap();
        let ca = c["tls"]["ca_certificate"].as_str().unwrap().to_owned();
        let password = c["password"].as_str().unwrap().to_owned();
        wait_for(
            "public port accepts connections",
            Duration::from_secs(60),
            || async {
                tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
            },
        )
        .await;
        if *engine == "valkey" {
            assert_eq!(c["tls"]["required"], true);
            // TLS, verified against Kubeify's CA (the slug is a SAN).
            let mut last = String::new();
            let mut ok = false;
            for _ in 0..20 {
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                match tls_to(tcp, slug, &ca).await {
                    Ok(mut s) => {
                        s.write_all(format!("AUTH {password}\r\nPING\r\n").as_bytes())
                            .await
                            .unwrap();
                        let mut buf = vec![0u8; 64];
                        let mut got = String::new();
                        while !got.contains("+PONG") {
                            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                                .await
                                .map_or(0, |r| r.unwrap_or(0));
                            if n == 0 {
                                break;
                            }
                            got.push_str(&String::from_utf8_lossy(&buf[..n]));
                        }
                        if got.contains("+OK") && got.contains("+PONG") {
                            ok = true;
                            break;
                        }
                        last = got;
                    }
                    Err(e) => last = e,
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            assert!(ok, "valkey over TLS: {last}");
            // Plain to the public port: no answer from the server.
            let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let _ = tcp
                .write_all(format!("AUTH {password}\r\nPING\r\n").as_bytes())
                .await;
            let mut buf = vec![0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
                .await
                .map_or(0, |r| r.unwrap_or(0));
            let got = String::from_utf8_lossy(&buf[..n]);
            assert!(!got.contains("PONG") && !got.contains("+OK"), "{got}");
        } else {
            assert_eq!(c["tls"]["required"], false);
            assert!(
                c["public_url"]
                    .as_str()
                    .unwrap()
                    .ends_with("sslmode=verify-full")
            );
            let mut last = String::new();
            let mut ok = false;
            for _ in 0..20 {
                let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                // SSLRequest: length 8, code 80877103.
                tcp.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
                    .await
                    .unwrap();
                let mut b = [0u8; 1];
                let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut b))
                    .await
                    .map_or(0, |r| r.unwrap_or(0));
                if n == 1 && b[0] == b'S' {
                    match tls_to(tcp, slug, &ca).await {
                        Ok(_) => {
                            ok = true;
                            break;
                        }
                        Err(e) => last = e,
                    }
                } else {
                    last = format!("answer {:?}", &b[..n]);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            assert!(ok, "postgres over TLS: {last}");
        }
    }
    // Renewal without a deploy (secfix-d #1): a renewal issues a new
    // certificate, the agent replaces the mounted files in place and the
    // engine reloads them. No deployment, no restart.
    for (engine, slug, view) in &dbs {
        let id = view["id"].as_str().unwrap().to_owned();
        let c = &view["connection"];
        let port = u16::try_from(c["public_port"].as_i64().unwrap()).unwrap();
        let ca = c["tls"]["ca_certificate"].as_str().unwrap().to_owned();
        let before = served_leaf(engine, port, slug, &ca).await.unwrap();
        let count = |v: &Value| v["items"].as_array().map_or(0, Vec::len);
        let deployments = count(&expect(
            &api.get(&format!("/api/v1/resources/{id}/deployments"))
                .await,
            200,
        ));
        let started = container_started_at(&id);
        let r = api
            .post(&format!("/api/v1/databases/{id}/tls/renew"), json!({}))
            .await;
        expect(&r, 202);
        let engine: &str = engine;
        wait_for(
            "the renewed certificate is served",
            Duration::from_secs(180),
            || {
                let (slug, ca, before) = (slug.clone(), ca.clone(), before.clone());
                async move {
                    served_leaf(engine, port, &slug, &ca)
                        .await
                        .is_ok_and(|l| l != before)
                }
            },
        )
        .await;
        let v = expect(&api.get(&format!("/api/v1/databases/{id}")).await, 200);
        let tls = &v["connection"]["tls"];
        assert_eq!(tls["last_delivery"], "reload", "{engine}: {tls}");
        assert_eq!(tls["issuer"], "kubeify", "{engine}: {tls}");
        assert!(tls["last_error"].is_null(), "{engine}: {tls}");
        assert_eq!(
            count(&expect(
                &api.get(&format!("/api/v1/resources/{id}/deployments"))
                    .await,
                200,
            )),
            deployments,
            "{engine}: no deployment"
        );
        assert_eq!(container_started_at(&id), started, "{engine}: no restart");
        // Renewing again right away is refused.
        let again = api
            .post(&format!("/api/v1/databases/{id}/tls/renew"), json!({}))
            .await;
        assert_eq!(again.0, 409, "{}", again.1);
    }
    ctx.finish().await;
}

/// When the database container of `resource` started (Docker).
fn container_started_at(resource: &str) -> String {
    let out = std::process::Command::new("docker")
        .args([
            "ps",
            "-q",
            "--filter",
            &format!("label=kubeify.resource={resource}"),
        ])
        .output()
        .unwrap();
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(!id.is_empty() && !id.contains('\n'), "one container: {id}");
    let out = std::process::Command::new("docker")
        .args(["inspect", "-f", "{{.State.StartedAt}}", &id])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The leaf certificate (DER) a public database presents, verified against
/// `ca` for `name` (Postgres after its `SSLRequest`).
async fn served_leaf(engine: &str, port: u16, name: &str, ca: &str) -> Result<Vec<u8>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    if engine == "postgres" {
        tcp.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
            .await
            .map_err(|e| e.to_string())?;
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut b))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        if b[0] != b'S' {
            return Err(format!("answer {b:?}"));
        }
    }
    let s = tls_to(tcp, name, ca).await?;
    s.get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| "no certificate".to_owned())
}
