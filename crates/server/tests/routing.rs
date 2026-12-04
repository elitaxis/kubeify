//! Routing end to end (Phase 5): a real kubeify-server (Postgres, agent
//! listeners), the real agent library over mTLS, the local Docker Engine
//! and the pinned Traefik edge router.
//!
//! Two apps on several domains, reached through the edge's `web`/
//! `websecure` entrypoints by Host header (published on free high ports,
//! never 80/443 on this machine): path routing with prefix stripping, the
//! HTTP→HTTPS and www→apex redirects, basic auth, IP allowlists, rate
//! limits, TLS on `websecure`, a rolling deploy through a domain with a
//! probe loop (zero failed requests), adding domains without restarting
//! Traefik (same container, zero failed requests), raw TCP passthrough on
//! the same edge, and API validation, conflicts and permissions.
//!
//! Everything carries the test's environment ID and is removed afterwards
//! (with the `kubeify-edge`/`kubeify-probe` helpers). Images come from
//! `mirror.gcr.io`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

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
const WHOAMI: &str = "mirror.gcr.io/traefik/whoami:v1.11.0";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A port in 30000–48999 that is free right now (Docker Desktop forwards
/// published ports to Windows, where parts of the dynamic range are
/// reserved).
fn high_port() -> u16 {
    (0..500)
        .map(|_| 30000 + free_port() % 19000)
        .find(|p| std::net::TcpListener::bind(("0.0.0.0", *p)).is_ok())
        .unwrap()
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

fn cleanup(env_id: &str) {
    let list = docker(&[
        "ps",
        "-aq",
        "--filter",
        &format!("label=kubeify.environment={env_id}"),
    ]);
    for c in list.lines().filter(|l| !l.is_empty()) {
        docker(&["rm", "-f", "-v", c]);
    }
    for c in ["kubeify-edge", "kubeify-edge-next", "kubeify-probe"] {
        docker(&["rm", "-f", "-v", c]);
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
    docker(&[
        "network",
        "rm",
        &format!("kubeify-env-{}", env_id.replace('-', "")),
    ]);
}

struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        cleanup(&self.0);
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

async fn deploy(api: &Api, rid: &str) {
    let d = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let done = wait_deployment(api, d["id"].as_str().unwrap()).await;
    assert_eq!(done["state"], "succeeded", "{done}");
}

/// A client that never reuses connections and does not follow redirects.
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

async fn get(
    c: &reqwest::Client,
    port: u16,
    host: &str,
    path: &str,
    auth: Option<(&str, &str)>,
) -> (u16, String, Option<String>) {
    let mut req = c
        .get(format!("http://127.0.0.1:{port}{path}"))
        .header("host", host);
    if let Some((u, p)) = auth {
        req = req.basic_auth(u, Some(p));
    }
    match req.send().await {
        Ok(r) => {
            let status = r.status().as_u16();
            let location = r
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let server = r
                .headers()
                .get("server")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let body = r.text().await.unwrap_or_default();
            (status, format!("{server}\n{body}"), location)
        }
        Err(e) => (0, e.to_string(), None),
    }
}

/// A probe loop through the edge by Host header: a fresh connection every
/// 20 ms, counting failures (anything but 200).
struct ProbeLoop {
    stop: Arc<AtomicBool>,
    ok: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    seen: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    errors: Arc<std::sync::Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl ProbeLoop {
    fn start(port: u16, host: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let ok = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let seen = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let errors = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (s, o, f, sv, er, host) = (
            stop.clone(),
            ok.clone(),
            failed.clone(),
            seen.clone(),
            errors.clone(),
            host.to_owned(),
        );
        let task = tokio::spawn(async move {
            let c = client();
            while !s.load(Ordering::SeqCst) {
                let (status, body, _) = get(&c, port, &host, "/", None).await;
                if status == 200 {
                    o.fetch_add(1, Ordering::SeqCst);
                    sv.lock()
                        .unwrap()
                        .insert(body.lines().next().unwrap_or_default().to_owned());
                } else {
                    f.fetch_add(1, Ordering::SeqCst);
                    er.lock().unwrap().push(format!("{status} {body}"));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        Self {
            stop,
            ok,
            failed,
            seen,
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
            self.seen.lock().unwrap().iter().cloned().collect(),
            self.errors.lock().unwrap().clone(),
        )
    }
}

fn edge_identity() -> String {
    docker(&[
        "inspect",
        "-f",
        "{{.Id}} {{.State.StartedAt}}",
        "kubeify-edge",
    ])
}

/// Waits until the server's edge confirmed the latest routing revision.
async fn wait_routing(api: &Api, server: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let v = expect(
            &api.get(&format!("/api/v1/servers/{server}/routing")).await,
            200,
        );
        if v["revision"].as_i64().unwrap_or(0) > 0 && v["in_sync"] == true {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "routing not in sync: {v}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn domains_route_through_the_edge() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // Declared before the server: drops after it, stops it, then sweeps.
    let janitor = common::docker::Janitor::org(org);
    let (enroll, ctl) = (free_port(), free_port());
    let (web, websecure) = (high_port(), high_port());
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
            ("KUBEIFY_DEPLOY_STATUS_INTERVAL", "2s"),
            // Certificates are the certificate side's tests: never reach a
            // real CA from here.
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                "https://127.0.0.1:9/directory",
            ),
            ("KUBEIFY_DEPLOY_EDGE_WEB_PORT", &web.to_string()),
            ("KUBEIFY_DEPLOY_EDGE_WEBSECURE_PORT", &websecure.to_string()),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));
    expect(
        &api.put(
            "/api/v1/instance/acme",
            json!({"directory_url": "https://127.0.0.1:9/directory", "auto_issue": false}),
        )
        .await,
        200,
    );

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
    let raw_base = (0..200)
        .map(|_| 30000 + (free_port() % 19) * 1000)
        .find(|b| (*b..*b + 100).all(|p| std::net::TcpListener::bind(("0.0.0.0", p)).is_ok()))
        .unwrap();
    expect(
        &api.put(
            &format!("/api/v1/servers/{server_id}/port-range"),
            json!({"start": raw_base, "end": raw_base + 99}),
        )
        .await,
        200,
    );

    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Routing", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _guard = Cleanup(env_id.clone());
    let sfx: String = format!("{:x}", free_port()).chars().take(4).collect();
    let health = json!({"probe": {"type": "tcp", "port": 80},
                        "interval_seconds": 1, "timeout_seconds": 2, "retries": 3});
    let who = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Who", "slug": format!("who{sfx}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": WHOAMI},
                            "replicas": 2,
                            "ports": [{"container_port": 80}],
                            "health_check": health, "drain_seconds": 1}}),
        )
        .await,
        201,
    );
    let who_id = who["id"].as_str().unwrap().to_owned();
    let web_app = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Site", "slug": format!("site{sfx}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": NGINX_OLD},
                            "ports": [{"container_port": 80}],
                            "health_check": health, "drain_seconds": 1,
                            "stop_grace_seconds": 5}}),
        )
        .await,
        201,
    );
    let site_id = web_app["id"].as_str().unwrap().to_owned();

    // ---- API: validation, conflicts, permissions (before anything runs).
    let bad = expect(
        &api.post(
            &format!("/api/v1/resources/{who_id}/domains"),
            json!({"hostname": "join.kubeify.internal", "path_prefix": "/a`)",
                   "target_port": 81, "ip_allowlist": ["nope"],
                   "request_headers": {"Host": "x"},
                   "basic_auth": [{"username": "a:b", "password": "x"}]}),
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
        "hostname",
        "path_prefix",
        "target_port",
        "ip_allowlist/0",
        "request_headers/Host",
        "basic_auth/0/username",
    ] {
        assert!(fields.contains(&f), "{f} in {bad}");
    }
    let viewer = common::user(&db, "viewer@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": BuiltinRole::Viewer.id().to_string()}),
    )
    .await;
    let vapi = Api::new(&s, Some(&viewer));
    expect(
        &vapi
            .post(
                &format!("/api/v1/resources/{who_id}/domains"),
                json!({"hostname": "v.routing-test.net"}),
            )
            .await,
        403,
    );

    // ---- Domains.
    let add = |rid: String, body: Value| {
        let api = &api;
        async move {
            expect(
                &api.post(&format!("/api/v1/resources/{rid}/domains"), body)
                    .await,
                201,
            )
        }
    };
    let a = add(
        who_id.clone(),
        json!({"hostname": "Who.Routing-Test.net", "https_redirect": false,
               "request_headers": {"X-Kubeify-Test": "routing"},
               "response_headers": {"X-Served-By": "kubeify"}}),
    )
    .await;
    assert_eq!(a["hostname"], "who.routing-test.net");
    assert_eq!(a["target_port"], 80);
    // Same name and path again: conflict.
    expect(
        &api.post(
            &format!("/api/v1/resources/{site_id}/domains"),
            json!({"hostname": "who.routing-test.net"}),
        )
        .await,
        409,
    );
    add(
        site_id.clone(),
        json!({"hostname": "who.routing-test.net", "path_prefix": "/site",
               "strip_prefix": true, "https_redirect": false}),
    )
    .await;
    add(
        site_id.clone(),
        json!({"hostname": "routing-test.org", "www_redirect": "www_to_apex",
               "https_redirect": false}),
    )
    .await;
    add(
        site_id.clone(),
        json!({"hostname": "secure.routing-test.net"}),
    )
    .await;
    let auth = add(
        who_id.clone(),
        json!({"hostname": "auth.routing-test.net", "https_redirect": false,
               "basic_auth": [{"username": "ops", "password": "correct horse"}]}),
    )
    .await;
    assert_eq!(auth["basic_auth_users"], json!(["ops"]));
    assert!(!auth.to_string().contains("$2"), "no hashes in views");
    add(
        who_id.clone(),
        json!({"hostname": "deny.routing-test.net", "https_redirect": false,
               "ip_allowlist": ["203.0.113.0/24"]}),
    )
    .await;
    add(
        who_id.clone(),
        json!({"hostname": "limit.routing-test.net", "https_redirect": false,
               "rate_limit": {"average": 1, "burst": 1}}),
    )
    .await;
    // Another org cannot take a name this org uses.
    let list = expect(
        &api.get(&format!("/api/v1/resources/{who_id}/domains"))
            .await,
        200,
    );
    assert_eq!(list["domains"].as_array().unwrap().len(), 4, "{list}");
    assert_eq!(list["ports"], json!([80]));

    deploy(&api, &who_id).await;
    deploy(&api, &site_id).await;
    wait_routing(&api, &server_id).await;
    let c = client();
    wait_for("who routed", Duration::from_secs(30), || async {
        get(&c, web, "who.routing-test.net", "/", None).await.0 == 200
    })
    .await;

    // Host routing, headers.
    let (st, body, _) = get(&c, web, "who.routing-test.net", "/", None).await;
    assert_eq!(st, 200);
    assert!(body.contains("X-Kubeify-Test: routing"), "{body}");
    assert!(body.contains("Hostname: who"), "{body}");
    let r = c
        .get(format!("http://127.0.0.1:{web}/"))
        .header("host", "who.routing-test.net")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["x-served-by"], "kubeify");
    // Path routing with prefix stripping goes to the other app.
    let (st, body, _) = get(&c, web, "who.routing-test.net", "/site/", None).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.starts_with("nginx/1.28"), "{body}");
    // Unknown host: Traefik's 404.
    assert_eq!(
        get(&c, web, "nobody.routing-test.net", "/", None).await.0,
        404
    );
    // HTTP → HTTPS.
    let (st, _, loc) = get(&c, web, "secure.routing-test.net", "/x?y=1", None).await;
    assert!(st == 301 || st == 308, "{st}");
    assert_eq!(
        loc.as_deref(),
        Some("https://secure.routing-test.net/x?y=1")
    );
    // www → apex (permanent), apex serves.
    let (st, _, loc) = get(&c, web, "www.routing-test.org", "/p", None).await;
    assert!(st == 301 || st == 308, "{st}");
    assert_eq!(loc.as_deref(), Some("http://routing-test.org/p"));
    assert_eq!(get(&c, web, "routing-test.org", "/", None).await.0, 200);
    // Basic auth.
    assert_eq!(
        get(&c, web, "auth.routing-test.net", "/", None).await.0,
        401
    );
    assert_eq!(
        get(
            &c,
            web,
            "auth.routing-test.net",
            "/",
            Some(("ops", "wrong pass"))
        )
        .await
        .0,
        401
    );
    let (st, body, _) = get(
        &c,
        web,
        "auth.routing-test.net",
        "/",
        Some(("ops", "correct horse")),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        !body.contains("Authorization: Basic"),
        "header removed: {body}"
    );
    // IP allowlist (we come from the Docker gateway, not 203.0.113.0/24).
    assert_eq!(
        get(&c, web, "deny.routing-test.net", "/", None).await.0,
        403
    );
    // Rate limit.
    let mut statuses = Vec::new();
    for _ in 0..10 {
        statuses.push(get(&c, web, "limit.routing-test.net", "/", None).await.0);
    }
    assert!(statuses.contains(&429), "{statuses:?}");
    assert!(statuses.contains(&200), "{statuses:?}");
    // TLS on websecure (Traefik's default certificate until the
    // certificate side delivers one), by SNI.
    let tls = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "secure.routing-test.net",
            std::net::SocketAddr::from(([127, 0, 0, 1], websecure)),
        )
        .build()
        .unwrap();
    let r = tls
        .get(format!("https://secure.routing-test.net:{websecure}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.headers()["server"].to_str().unwrap().starts_with("nginx"),
        "{:?}",
        r.headers()
    );

    // ---- Adding domains never restarts Traefik (no dropped requests).
    let before = edge_identity();
    let probe = ProbeLoop::start(web, "who.routing-test.net");
    tokio::time::sleep(Duration::from_millis(500)).await;
    for i in 0..3 {
        add(
            who_id.clone(),
            json!({"hostname": format!("extra{i}.routing-test.net"), "https_redirect": false}),
        )
        .await;
        wait_routing(&api, &server_id).await;
    }
    wait_for("extra2 routed", Duration::from_secs(30), || async {
        get(&c, web, "extra2.routing-test.net", "/", None).await.0 == 200
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (ok, failed, _, errors) = probe.finish().await;
    eprintln!("adding 3 domains: {ok} ok, {failed} failed");
    assert_eq!(failed, 0, "{errors:?}");
    assert!(ok > 20);
    assert_eq!(edge_identity(), before, "the edge was not restarted");

    // ---- A domain on a resource placed here but never deployed (its
    // environment network does not exist yet) must not hold back the rest
    // of the server's routing, other tenants' domains included (council
    // P5 R1 H1): the route waits (503) and says why.
    let idle_project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Idle", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let idle_env = idle_project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let idle = expect(
        &api.post(
            &format!("/api/v1/environments/{idle_env}/resources"),
            json!({"name": "Idle", "slug": format!("idle{sfx}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": WHOAMI},
                            "ports": [{"container_port": 80}]}}),
        )
        .await,
        201,
    );
    add(
        idle["id"].as_str().unwrap().to_owned(),
        json!({"hostname": "idle.routing-test.net", "https_redirect": false}),
    )
    .await;
    add(
        who_id.clone(),
        json!({"hostname": "after-idle.routing-test.net", "https_redirect": false}),
    )
    .await;
    let idle_net = format!("kubeify-env-{}", idle_env.replace('-', ""));
    wait_for(
        "the waiting route reported, the rest applied",
        Duration::from_secs(60),
        || async {
            let v = expect(
                &api.get(&format!("/api/v1/servers/{server_id}/routing"))
                    .await,
                200,
            );
            v["in_sync"] == true
                && v["last_error"].is_null()
                && v["warnings"].to_string().contains(&idle_net)
        },
    )
    .await;
    wait_for("after-idle routed", Duration::from_secs(30), || async {
        get(&c, web, "after-idle.routing-test.net", "/", None)
            .await
            .0
            == 200
    })
    .await;
    assert_eq!(get(&c, web, "who.routing-test.net", "/", None).await.0, 200);
    let (status, body, _) = get(&c, web, "idle.routing-test.net", "/", None).await;
    assert_eq!(status, 503, "{body}");

    // ---- A control-plane routing section that cannot be applied (no
    // installer Traefik on this host) is an error the server retries, not
    // "applied" (council P5 R1 H2). Only where no installer Traefik runs.
    let installer = docker(&[
        "ps",
        "-aq",
        "--filter",
        "label=dev.kubeify.component=traefik",
        "--filter",
        "label=dev.kubeify.managed=true",
    ]);
    if installer.is_empty() {
        sqlx::query("UPDATE servers SET is_control_plane = TRUE WHERE id = $1::uuid")
            .bind(&server_id)
            .execute(&db.pool)
            .await
            .unwrap();
        expect(
            &api.put(
                "/api/v1/instance/routing",
                json!({"panel_domain": "cp-panel.routing-test.net"}),
            )
            .await,
            200,
        );
        wait_for(
            "control-plane failure recorded",
            Duration::from_secs(60),
            || async {
                let v = expect(
                    &api.get(&format!("/api/v1/servers/{server_id}/routing"))
                        .await,
                    200,
                );
                v["in_sync"] == false
                    && v["last_error"]
                        .as_str()
                        .is_some_and(|e| e.contains("installer's Traefik was not found"))
            },
        )
        .await;
        expect(
            &api.put("/api/v1/instance/routing", json!({"panel_domain": ""}))
                .await,
            200,
        );
        sqlx::query("UPDATE servers SET is_control_plane = FALSE WHERE id = $1::uuid")
            .bind(&server_id)
            .execute(&db.pool)
            .await
            .unwrap();
        // Kick a sync (a routing change) and get back in sync.
        add(
            who_id.clone(),
            json!({"hostname": "after-cp.routing-test.net", "https_redirect": false}),
        )
        .await;
        wait_routing(&api, &server_id).await;
    } else {
        eprintln!("an installer Traefik runs on this Docker host; skipping the control-plane part");
    }

    // ---- Rolling deploy through a domain: zero failed requests.
    expect(
        &api.patch(
            &format!("/api/v1/resources/{site_id}"),
            json!({"spec": {"source": {"type": "image", "image": NGINX_NEW},
                            "ports": [{"container_port": 80}],
                            "health_check": health, "drain_seconds": 1,
                            "stop_grace_seconds": 5}}),
        )
        .await,
        200,
    );
    let probe = ProbeLoop::start(web, "routing-test.org");
    tokio::time::sleep(Duration::from_millis(300)).await;
    deploy(&api, &site_id).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (ok, failed, seen, errors) = probe.finish().await;
    eprintln!("rolling deploy through a domain: {ok} ok, {failed} failed, servers {seen:?}");
    assert_eq!(failed, 0, "{errors:?}");
    assert!(seen.iter().any(|s| s.starts_with("nginx/1.28")), "{seen:?}");
    assert!(seen.iter().any(|s| s.starts_with("nginx/1.29")), "{seen:?}");
    assert_eq!(edge_identity(), before, "deploys do not restart the edge");

    // ---- Raw TCP passthrough on the same edge (a new static entrypoint:
    // the edge is replaced once; the blip is measured and reported).
    let probe = ProbeLoop::start(web, "who.routing-test.net");
    tokio::time::sleep(Duration::from_millis(300)).await;
    expect(
        &api.patch(
            &format!("/api/v1/resources/{site_id}"),
            json!({"spec": {"source": {"type": "image", "image": NGINX_NEW},
                            "ports": [{"container_port": 80, "publish": {}}],
                            "health_check": health, "drain_seconds": 1,
                            "stop_grace_seconds": 5}}),
        )
        .await,
        200,
    );
    deploy(&api, &site_id).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (ok, failed, _, _) = probe.finish().await;
    eprintln!("publishing a raw port (edge replaced): {ok} ok, {failed} failed");
    let r = expect(&api.get(&format!("/api/v1/resources/{site_id}")).await, 200);
    let raw = u16::try_from(r["ports"][0]["host_port"].as_i64().unwrap()).unwrap();
    let (st, body, _) = get(&c, raw, "anything", "/", None).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.starts_with("nginx/1.29"), "{body}");
    // Domains still work after the replacement.
    assert_eq!(get(&c, web, "who.routing-test.net", "/", None).await.0, 200);
    assert_eq!(get(&c, web, "routing-test.org", "/", None).await.0, 200);
    let label = docker(&[
        "inspect",
        "-f",
        "{{index .Config.Labels \"kubeify.edge.ports\"}}",
        "kubeify-edge",
    ]);
    assert!(label.contains(&format!("{raw}/tcp")), "{label}");
    assert!(label.contains(&format!("web={web}")), "{label}");

    // ---- Editing and deleting.
    let id = a["id"].as_str().unwrap();
    let updated = expect(
        &api.put(
            &format!("/api/v1/domains/{id}"),
            json!({"hostname": "who.routing-test.net", "https_redirect": false,
                   "basic_auth": [{"username": "ops", "password": "another secret"}]}),
        )
        .await,
        200,
    );
    assert_eq!(updated["basic_auth_users"], json!(["ops"]));
    wait_routing(&api, &server_id).await;
    wait_for("basic auth applied", Duration::from_secs(30), || async {
        get(&c, web, "who.routing-test.net", "/", None).await.0 == 401
    })
    .await;
    // Keeping the password: omit it.
    expect(
        &api.put(
            &format!("/api/v1/domains/{id}"),
            json!({"hostname": "who.routing-test.net", "https_redirect": false,
                   "basic_auth": [{"username": "ops"}]}),
        )
        .await,
        200,
    );
    wait_routing(&api, &server_id).await;
    assert_eq!(
        get(
            &c,
            web,
            "who.routing-test.net",
            "/",
            Some(("ops", "another secret"))
        )
        .await
        .0,
        200
    );
    expect(
        &api.delete(&format!("/api/v1/domains/{id}"), None).await,
        204,
    );
    wait_routing(&api, &server_id).await;
    wait_for("domain removed", Duration::from_secs(30), || async {
        get(&c, web, "who.routing-test.net", "/", None).await.0 == 404
    })
    .await;
    // The path route on the same host is gone with it? No: it is its own
    // domain and keeps serving.
    assert_eq!(
        get(&c, web, "who.routing-test.net", "/site/", None).await.0,
        200
    );

    // ---- Generated names: sslip.io-style fallback with a public address
    // override (no DNS needed here: requests carry the Host header).
    expect(
        &api.put(
            &format!("/api/v1/servers/{server_id}/routing"),
            json!({"public_address": "203.0.114.10"}),
        )
        .await,
        200,
    );
    let settings = expect(
        &api.put("/api/v1/instance/routing", json!({"sslip_enabled": true}))
            .await,
        200,
    );
    assert_eq!(settings["sslip_enabled"], true);
    expect(
        &api.put(
            &format!("/api/v1/environments/{env_id}/routing"),
            json!({"auto_domains": true}),
        )
        .await,
        200,
    );
    let generated = format!("site{sfx}-production-routing.203-0-114-10.sslip.io");
    wait_for("generated domain", Duration::from_secs(60), || async {
        let l = expect(
            &api.get(&format!("/api/v1/resources/{site_id}/domains"))
                .await,
            200,
        );
        l["domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["hostname"] == generated.as_str() && d["kind"] == "generated")
    })
    .await;
    wait_for(
        "generated domain routed",
        Duration::from_secs(60),
        || async { get(&c, web, &generated, "/", None).await.0 == 200 },
    )
    .await;
    // Bootstrap port can only be disabled with a working panel domain.
    let r = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"bootstrap_disabled": true, "confirm": "x"}),
        )
        .await,
        422,
    );
    assert_eq!(r["errors"][0]["code"], "panel_domain_required", "{r}");
    // The panel domain cannot be an app's domain, and vice versa.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "who.routing-test.net"}),
        )
        .await,
        409,
    );
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "panel.routing-test.net"}),
        )
        .await,
        200,
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{who_id}/domains"),
            json!({"hostname": "panel.routing-test.net"}),
        )
        .await,
        409,
    );
    let r = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"bootstrap_disabled": true, "confirm": "panel.routing-test.net"}),
        )
        .await,
        412,
    );
    assert!(r["detail"].as_str().unwrap().contains("not ready"), "{r}");
    expect(&vapi.get("/api/v1/instance/routing").await, 403);

    // Audit trail.
    let audit = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?action=domain.create"))
            .await,
        200,
    );
    assert!(
        audit.to_string().contains("routing-test"),
        "domain.create audited: {audit}"
    );

    stop.cancel();
    let _ = agent.await;
}
