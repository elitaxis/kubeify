//! The shared build cache end to end (decision n87): a real kubeify-server,
//! two real agents, each on its own throwaway Docker Engine (privileged
//! `docker:dind`), so each build server has its own BuildKit daemon and
//! store. The managed registry and an SSH Git server run in the first
//! Engine; the second Engine's builds reach them over the Docker bridge.
//!
//! Covered: a build on server A exports its cache to the registry; a build
//! of the same commit on server B (empty BuildKit store) is served from it
//! (cached steps > 0); a new branch on B (store wiped again) starts from the
//! default branch's cache; the cache list and build insights show it; and a
//! registry that cannot store or serve the cache (its cache repository
//! broken) still builds, with a `[cache] warning` and nothing recorded as
//! written.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

const DIND: &str = "mirror.gcr.io/library/docker:29-dind";
const ALPINE: &str = "mirror.gcr.io/library/alpine:3.22";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37";

fn timing() -> Timing {
    Timing {
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(500),
        connect_timeout: Duration::from_secs(5),
        renew_check: Duration::from_secs(3600),
        suspended_backoff: Duration::from_millis(200),
    }
}

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(cmd).args(args).output().expect(cmd);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text.trim().to_owned())
}

struct Dind {
    name: String,
    host: String,
    ip: String,
    certs: std::path::PathBuf,
}

impl Dind {
    fn docker(&self, args: &[&str]) -> (bool, String) {
        let mut a = vec!["-H", &self.host];
        a.extend_from_slice(args);
        run("docker", &a)
    }

    fn ok(&self, args: &[&str]) -> String {
        let (ok, out) = self.docker(args);
        assert!(ok, "docker {args:?}: {out}");
        out
    }
}

impl Drop for Dind {
    fn drop(&mut self) {
        let _ = run("docker", &["rm", "-f", "-v", &self.name]);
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

/// A throwaway Engine; `None` when privileged containers are unavailable.
async fn dind(tmp: &Path, tag: &str) -> Option<Dind> {
    let certs = tmp.join(format!("certs-{tag}"));
    std::fs::create_dir_all(&certs).unwrap();
    let port = free_port();
    let name = format!("kubeify-test-bcache-{tag}-{port}");
    let (ok, out) = run(
        "docker",
        &[
            "run",
            "-d",
            "--privileged",
            "--name",
            &name,
            "-e",
            "DOCKER_TLS_CERTDIR=",
            "-p",
            &format!("127.0.0.1:{port}:2375"),
            "-v",
            &format!("{}:/etc/docker/certs.d", certs.display()),
            DIND,
            "--host=tcp://0.0.0.0:2375",
            "--host=unix:///var/run/docker.sock",
        ],
    );
    if !ok {
        eprintln!("cannot start a privileged Docker-in-Docker container ({out}); skipping");
        let _ = run("docker", &["rm", "-f", &name]);
        return None;
    }
    let ip = run(
        "docker",
        &[
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            &name,
        ],
    )
    .1;
    let d = Dind {
        name,
        host: format!("tcp://127.0.0.1:{port}"),
        ip,
        certs,
    };
    wait_for("a throwaway Engine", Duration::from_secs(60), || async {
        d.docker(&["version"]).0
    })
    .await;
    Some(d)
}

/// `main`: a Dockerfile with a slow step; `feature`: the same plus one step.
fn make_repo(dir: &Path) {
    let work = dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let git = |args: &[&str]| {
        let (ok, out) = run("git", &[&["-C", work.to_str().unwrap()], args].concat());
        assert!(ok, "git {args:?}: {out}");
        out
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@kubeify.invalid"]);
    git(&["config", "user.name", "test"]);
    std::fs::write(
        work.join("Dockerfile"),
        format!(
            "FROM {BUSYBOX}\n\
             RUN sleep 3 && echo one > /one\n\
             RUN echo two > /two\n\
             CMD [\"sleep\", \"3600\"]\n"
        ),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "app"]);
    git(&["checkout", "-q", "-b", "feature"]);
    std::fs::write(
        work.join("Dockerfile"),
        format!(
            "FROM {BUSYBOX}\n\
             RUN sleep 3 && echo one > /one\n\
             RUN echo two > /two\n\
             RUN echo feature > /feature\n\
             CMD [\"sleep\", \"3600\"]\n"
        ),
    )
    .unwrap();
    git(&["commit", "-q", "-am", "feature"]);
    git(&["checkout", "-q", "main"]);
    let (ok, out) = run(
        "git",
        &[
            "clone",
            "-q",
            "--bare",
            work.to_str().unwrap(),
            dir.join("app.git").to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
}

async fn agent(
    api: &Api,
    dir: &Path,
    d: &Dind,
    stop: &CancellationToken,
) -> (
    String,
    tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>>,
) {
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let p = Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    };
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let mut cfg = AgentConfig::load(&p).unwrap();
    cfg.docker_socket = d.host.clone();
    cfg.docker_certs_dir = Some(d.certs.to_string_lossy().into_owned());
    cfg.save(&p).unwrap();
    let handle = tokio::spawn(control::run(
        p,
        Arc::new(NoMesh),
        None,
        timing(),
        stop.clone(),
    ));
    let id = enrolled.server_id.clone();
    wait_for(
        "server online with Docker",
        Duration::from_secs(90),
        || async {
            let v = expect(&api.get(&format!("/api/v1/servers/{id}")).await, 200);
            v["status"] == "online" && v["facts"]["docker"]["state"] == "running"
        },
    )
    .await;
    (id, handle)
}

async fn deploy(api: &Api, rid: &str) -> (Value, String, Value) {
    let d = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let id = d["id"].as_str().unwrap().to_owned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    let d = loop {
        let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        let state = d["deployment"]["state"].as_str().unwrap().to_owned();
        if ["succeeded", "failed", "cancelled"].contains(&state.as_str()) {
            break d;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deployment {id} stuck in {state}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let l = expect(
        &api.get(&format!("/api/v1/deployments/{id}/logs?limit=10000"))
            .await,
        200,
    );
    let log = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["line"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let insights = api
        .get(&format!("/api/v1/deployments/{id}/build-insights"))
        .await
        .1;
    (d, log, insights)
}

/// Sets the build server (and optionally the branch) of the resource.
async fn retarget(api: &Api, rid: &str, server: &str, git_ref: Option<&str>) {
    let mut r = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    let mut spec = r["spec"].take();
    spec["build"]["server_id"] = json!(server);
    if let Some(g) = git_ref {
        spec["source"]["repository"]["ref"] = json!(g);
    }
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
}

/// Drops an Engine's BuildKit daemons and their stores, so the next build
/// there can only be served from an imported cache.
fn wipe_buildkit(d: &Dind, org: &str) {
    let simple = org.replace('-', "");
    let _ = d.docker(&["rm", "-f", &format!("kubeify-buildkitd-{simple}")]);
    let _ = d.docker(&[
        "volume",
        "rm",
        "-f",
        &format!("kubeify-buildkit-state-{simple}"),
    ]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn shared_build_cache_across_build_servers() {
    if Command::new("docker").arg("version").output().is_err()
        || Command::new("git").arg("--version").output().is_err()
    {
        eprintln!("docker or git CLI unavailable; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    make_repo(tmp.path());
    let Some(a) = dind(tmp.path(), "a").await else {
        return;
    };
    let Some(b) = dind(tmp.path(), "b").await else {
        return;
    };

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
            ("KUBEIFY_DEPLOY_REGISTRY_BIND", &a.ip),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));
    let stop = CancellationToken::new();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (server_a, agent_a) = agent(&api, dir_a.path(), &a, &stop).await;
    let (server_b, agent_b) = agent(&api, dir_b.path(), &b, &stop).await;
    expect(
        &api.put(
            "/api/v1/instance/registry",
            json!({"enabled": true, "server_id": server_a}),
        )
        .await,
        200,
    );
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Cache", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let url = format!("ssh://git@{}:2222/srv/app.git", a.ip);
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Cached", "kind": "app", "placement": {"server_id": server_a},
                   "spec": {"source": {"type": "dockerfile",
                                       "repository": {"type": "git", "url": url, "ref": "main"}},
                            "build": {"server_id": server_a, "timeout_seconds": 900}}}),
        )
        .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    let key = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/git/deploy-key"),
            json!({}),
        )
        .await,
        201,
    )["public_key"]
        .as_str()
        .unwrap()
        .to_owned();
    a.ok(&["pull", "-q", ALPINE]);
    a.ok(&[
        "create",
        "--name",
        "gitsrv",
        "-p",
        "2222:2222",
        "-e",
        &format!("AUTHORIZED_KEY={key}"),
        ALPINE,
        "sh",
        "-c",
        "apk add --no-cache openssh-server git >/dev/null && ssh-keygen -A >/dev/null \
         && adduser -D -s /bin/sh git && sed -i 's/^git:!/git:*/' /etc/shadow \
         && mkdir -p /home/git/.ssh && echo \"$AUTHORIZED_KEY\" > /home/git/.ssh/authorized_keys \
         && chmod 700 /home/git/.ssh && chmod 600 /home/git/.ssh/authorized_keys \
         && chown -R git:git /home/git /srv/app.git \
         && exec /usr/sbin/sshd -D -e -p 2222 -o PasswordAuthentication=no",
    ]);
    a.ok(&[
        "cp",
        tmp.path().join("app.git").to_str().unwrap(),
        "gitsrv:/srv/app.git",
    ]);
    a.ok(&["start", "gitsrv"]);
    wait_for("the Git server", Duration::from_secs(120), || async {
        a.docker(&["logs", "gitsrv"]).1.contains("Server listening")
    })
    .await;

    // #1 on A: nothing to import yet; the cache goes to the registry.
    let (d1, log1, i1) = deploy(&api, &rid).await;
    assert_eq!(d1["deployment"]["state"], "succeeded", "{d1}\n{log1}");
    assert_eq!(i1["cache_backend"], "registry", "{i1}");
    assert_eq!(i1["cached_steps"], 0, "{i1}\n{log1}");
    assert!(i1["total_steps"].as_i64().unwrap() >= 3, "{i1}");
    assert!(log1.contains("exporting cache to registry"), "{log1}");
    assert!(!log1.contains("[cache] Warning"), "{log1}");
    let cache = expect(
        &api.get(&format!("/api/v1/resources/{rid}/build-cache"))
            .await,
        200,
    );
    let items = cache["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{cache}");
    assert_eq!(items[0]["backend"], "registry");
    assert_eq!(items[0]["branch"], "main");
    // Where the default branch's shared cache lives (`<repo>/cache:<key>`).
    let main_ref = items[0]["reference"].as_str().unwrap().to_owned();
    // The agent measures the cache manifest from its host; a test host that
    // cannot reach the Engine's addresses (Docker Desktop) reads 0.
    let reachable = std::net::TcpStream::connect_timeout(
        &format!("{}:8447", a.ip).parse().unwrap(),
        Duration::from_secs(2),
    )
    .is_ok();
    if reachable {
        assert!(items[0]["size_bytes"].as_i64().unwrap() > 0, "{cache}");
    }

    // #2 on B, same commit, an empty BuildKit store: served from the
    // registry cache A wrote.
    retarget(&api, &rid, &server_b, None).await;
    wipe_buildkit(&b, &org.to_string());
    let (d2, log2, i2) = deploy(&api, &rid).await;
    assert_eq!(d2["deployment"]["state"], "succeeded", "{d2}\n{log2}");
    assert_eq!(d2["deployment"]["build_server_id"], server_b.as_str());
    assert!(log2.contains("importing cache manifest from"), "{log2}");
    assert!(
        i2["cached_steps"].as_i64().unwrap() >= 2,
        "expected cache hits on B: {i2}\n{log2}"
    );
    assert!(i2["time_saved_ms"].as_i64().unwrap() >= 3000, "{i2}");
    let cached: Vec<&Value> = i2["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["cached"] == true)
        .collect();
    assert!(
        cached
            .iter()
            .any(|s| s["name"].as_str().unwrap().contains("sleep 3")),
        "{i2}"
    );

    // A new branch on B (store wiped again): its own cache does not exist,
    // so it starts from the default branch's (n87): it imports exactly the
    // default branch's cache and its slow step is served from it. Not every
    // step need be: the default branch's cache was last written by build
    // #2, itself served wholly from an imported cache on an empty store,
    // and BuildKit re-exports only what it resolved there, which may lack
    // the records of later steps (seen on CI's Docker: `RUN echo two` ran
    // again while `RUN sleep 3` came from the cache).
    retarget(&api, &rid, &server_b, Some("feature")).await;
    wipe_buildkit(&b, &org.to_string());
    let (d3, log3, i3) = deploy(&api, &rid).await;
    assert_eq!(d3["deployment"]["state"], "succeeded", "{d3}\n{log3}");
    assert!(
        log3.lines()
            .any(|l| l.contains("importing cache manifest from")
                && l.contains(&format!("/{main_ref}"))),
        "expected the default branch's cache ({main_ref}): {log3}"
    );
    let slow_cached = i3["steps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["cached"] == true && s["name"].as_str().unwrap().contains("sleep 3"));
    assert!(
        slow_cached,
        "expected the default branch's cache: {i3}\n{log3}"
    );
    assert!(i3["time_saved_ms"].as_i64().unwrap() >= 3000, "{i3}");
    let ran: Vec<&str> = i3["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["cached"] == false && s["internal"] == false)
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(ran.iter().any(|n| n.contains("echo feature")), "{i3}");
    let cache = expect(
        &api.get(&format!("/api/v1/resources/{rid}/build-cache"))
            .await,
        200,
    );
    let branches: Vec<&str> = cache["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["branch"].as_str().unwrap())
        .collect();
    assert!(
        branches.contains(&"main") && branches.contains(&"feature"),
        "{cache}"
    );

    // History and analytics see all three.
    let h = expect(&api.get(&format!("/api/v1/orgs/{org}/builds")).await, 200);
    assert_eq!(h["items"].as_array().unwrap().len(), 3, "{h}");
    let an = expect(
        &api.get(&format!("/api/v1/orgs/{org}/builds/analytics"))
            .await,
        200,
    );
    assert_eq!(an["summary"]["succeeded"], 3, "{an}");
    assert!(
        an["summary"]["time_saved_seconds"].as_f64().unwrap() > 0.0,
        "{an}"
    );

    // The registry cannot store or serve the cache any more (its cache
    // repository is broken): the build still succeeds, says so, and the
    // entry is not recorded as written.
    let repo_dir = format!(
        "/var/lib/registry/docker/registry/v2/repositories/{}/{}/cache",
        org.simple(),
        rid.replace('-', "")
    );
    a.ok(&[
        "exec",
        "kubeify-registry",
        "sh",
        "-c",
        &format!("rm -rf {repo_dir} && echo broken > {repo_dir}"),
    ]);
    let before = expect(
        &api.get(&format!("/api/v1/resources/{rid}/build-cache"))
            .await,
        200,
    );
    retarget(&api, &rid, &server_b, Some("main")).await;
    wipe_buildkit(&b, &org.to_string());
    let (d4, log4, i4) = deploy(&api, &rid).await;
    assert_eq!(d4["deployment"]["state"], "succeeded", "{d4}\n{log4}");
    assert!(log4.contains("[cache] Warning"), "{log4}");
    assert_eq!(i4["cached_steps"], 0, "{i4}");
    let after = expect(
        &api.get(&format!("/api/v1/resources/{rid}/build-cache"))
            .await,
        200,
    );
    let main_of = |v: &Value| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["branch"] == "main")
            .cloned()
            .unwrap()
    };
    // Counted as a build of main, but its size (last export) unchanged.
    assert_eq!(
        main_of(&after)["builds"],
        main_of(&before)["builds"].as_i64().unwrap() + 1
    );
    assert_eq!(
        main_of(&after)["size_bytes"],
        main_of(&before)["size_bytes"]
    );

    stop.cancel();
    let _ = agent_a.await;
    let _ = agent_b.await;
    drop(s);
    drop(b);
    drop(a);
}
