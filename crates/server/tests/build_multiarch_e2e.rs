//! A two-platform build through the fan-out, end to end (decision n86): a
//! real kubeify-server, two real agents over mTLS, each with its own
//! throwaway Docker Engine (privileged `docker:dind`), an SSH Git server
//! and the managed registry in the first Engine.
//!
//! `linux/amd64` and `linux/386` both run natively on an amd64 host: the
//! second agent reports the `i686` architecture (test builds only,
//! `<state dir>/test-arch`), so it is the native `linux/386` server and the
//! build fans out into two builds on two servers, then one image index.
//! The agents run on the test host, which reaches the first Engine's
//! registry only through a published port (`<state dir>/test-connect.json`,
//! test builds only).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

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

/// A throwaway Engine with its certs.d (`publish`: extra `-p` mappings).
async fn dind(tag: &str, certs: &Path, publish: &[String]) -> Option<Dind> {
    let port = free_port();
    let name = format!("kubeify-test-multiarch-{tag}-{port}");
    let mut args = vec![
        "run".to_owned(),
        "-d".into(),
        "--privileged".into(),
        "--name".into(),
        name.clone(),
        "-e".into(),
        "DOCKER_TLS_CERTDIR=".into(),
        "-p".into(),
        format!("127.0.0.1:{port}:2375"),
        "-v".into(),
        format!("{}:/etc/docker/certs.d", certs.display()),
    ];
    for p in publish {
        args.extend(["-p".into(), p.clone()]);
    }
    args.extend([
        DIND.into(),
        "--host=tcp://0.0.0.0:2375".into(),
        "--host=unix:///var/run/docker.sock".into(),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, out) = run("docker", &refs);
    if !ok {
        eprintln!("cannot start a privileged Docker-in-Docker container ({out}); skipping");
        let _ = run("docker", &["rm", "-f", &name]);
        return None;
    }
    let host = format!("tcp://127.0.0.1:{port}");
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
    let d = Dind { name, host, ip };
    wait_for("a throwaway Engine", Duration::from_secs(90), || async {
        d.docker(&["version"]).0
    })
    .await;
    Some(d)
}

/// A bare repository whose image records the platform it was built for.
fn make_repo(dir: &Path) {
    let work = dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let git = |args: &[&str]| {
        let (ok, out) = run("git", &[&["-C", work.to_str().unwrap()], args].concat());
        assert!(ok, "git {args:?}: {out}");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@kubeify.invalid"]);
    git(&["config", "user.name", "test"]);
    std::fs::write(
        work.join("Dockerfile"),
        format!(
            "FROM {BUSYBOX}\n\
             ARG TARGETPLATFORM\n\
             RUN mkdir -p /www && echo \"built for $TARGETPLATFORM\" > /www/index.html\n\
             EXPOSE 8080\n\
             CMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n"
        ),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "app"]);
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

/// Enrolls and starts an agent on `engine`; `arch` overrides the
/// architecture it reports.
async fn agent(
    api: &Api,
    engine: &Dind,
    certs: &Path,
    dir: &Path,
    arch: Option<&str>,
    connect: &Value,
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
    std::fs::create_dir_all(&p.state_dir).unwrap();
    if let Some(a) = arch {
        std::fs::write(p.state_dir.join("test-arch"), a).unwrap();
    }
    std::fs::write(p.state_dir.join("test-connect.json"), connect.to_string()).unwrap();
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let mut cfg = AgentConfig::load(&p).unwrap();
    cfg.docker_socket = engine.host.clone();
    cfg.docker_certs_dir = Some(certs.to_string_lossy().into_owned());
    cfg.save(&p).unwrap();
    let handle = tokio::spawn(control::run(
        p,
        Arc::new(NoMesh),
        None,
        timing(),
        stop.clone(),
    ));
    (enrolled.server_id, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_platforms_build_natively_on_two_servers_into_one_index() {
    if Command::new("docker").arg("version").output().is_err()
        || Command::new("git").arg("--version").output().is_err()
    {
        eprintln!("docker or git CLI unavailable; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    make_repo(tmp.path());
    let (certs1, certs2) = (tmp.path().join("certs1"), tmp.path().join("certs2"));
    std::fs::create_dir_all(&certs1).unwrap();
    std::fs::create_dir_all(&certs2).unwrap();
    // The registry (in the first Engine, on its own address) is published
    // for the agents on this host.
    let reg_port = free_port();
    let Some(e1) = dind("a", &certs1, &[format!("127.0.0.1:{reg_port}:8447")]).await else {
        return;
    };
    let Some(e2) = dind("b", &certs2, &[]).await else {
        return;
    };
    let connect = json!({ format!("{}:8447", e1.ip): format!("127.0.0.1:{reg_port}") });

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
            ("KUBEIFY_DEPLOY_REGISTRY_BIND", &e1.ip),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));
    let stop = CancellationToken::new();
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (amd, _a1) = agent(&api, &e1, &certs1, d1.path(), None, &connect, &stop).await;
    let (x86, _a2) = agent(&api, &e2, &certs2, d2.path(), Some("i686"), &connect, &stop).await;
    for id in [&amd, &x86] {
        wait_for(
            "servers online with Docker",
            Duration::from_secs(90),
            || async {
                let v = expect(&api.get(&format!("/api/v1/servers/{id}")).await, 200);
                v["status"] == "online"
                    && v["facts"]["docker"]["state"] == "running"
                    && v["build"]["platform"].is_string()
            },
        )
        .await;
    }
    let v = expect(&api.get(&format!("/api/v1/servers/{x86}")).await, 200);
    assert_eq!(v["build"]["platform"], "linux/386", "{v}");
    // The i686 server is a dedicated build server; the registry runs on
    // the other.
    expect(
        &api.patch(
            &format!("/api/v1/servers/{x86}"),
            json!({"purpose": "builds", "name": "builder-386"}),
        )
        .await,
        200,
    );
    expect(
        &api.patch(
            &format!("/api/v1/servers/{amd}"),
            json!({"name": "app-amd64"}),
        )
        .await,
        200,
    );
    expect(
        &api.put(
            "/api/v1/instance/registry",
            json!({"enabled": true, "server_id": amd}),
        )
        .await,
        200,
    );

    // The Git server in the first Engine.
    e1.ok(&["pull", "-q", ALPINE]);
    e1.ok(&[
        "create",
        "--name",
        "gitsrv",
        "-p",
        "2222:2222",
        ALPINE,
        "sh",
        "-c",
        "apk add --no-cache openssh-server git >/dev/null && ssh-keygen -A >/dev/null \
         && adduser -D -s /bin/sh git && sed -i 's/^git:!/git:*/' /etc/shadow \
         && mkdir -p /home/git/.ssh && touch /home/git/.ssh/authorized_keys \
         && chmod 700 /home/git/.ssh && chmod 600 /home/git/.ssh/authorized_keys \
         && chown -R git:git /home/git /srv/app.git \
         && exec /usr/sbin/sshd -D -e -p 2222 -o PasswordAuthentication=no",
    ]);
    e1.ok(&[
        "cp",
        tmp.path().join("app.git").to_str().unwrap(),
        "gitsrv:/srv/app.git",
    ]);
    e1.ok(&["start", "gitsrv"]);
    wait_for("the Git server", Duration::from_secs(120), || async {
        e1.docker(&["logs", "gitsrv"])
            .1
            .contains("Server listening")
    })
    .await;

    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Multiarch", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let url = format!("ssh://git@{}:2222/srv/app.git", e1.ip);
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Multi", "kind": "app", "placement": {"server_id": amd},
                   "spec": {"source": {"type": "dockerfile",
                                       "repository": {"type": "git", "url": url, "ref": "main"}},
                            "ports": [{"container_port": 8080}],
                            "health_check": {"probe": {"type": "http", "port": 8080}, "interval_seconds": 1},
                            "build": {"platforms": ["linux/amd64", "linux/386"], "timeout_seconds": 900}}}),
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
    e1.ok(&[
        "exec",
        "gitsrv",
        "sh",
        "-c",
        &format!("echo '{key}' >> /home/git/.ssh/authorized_keys"),
    ]);

    // The plan: amd64 on the app's server, 386 on the i686 build server.
    let plan = expect(
        &api.get(&format!("/api/v1/resources/{rid}/build-plan"))
            .await,
        200,
    );
    assert_eq!(plan["groups"].as_array().unwrap().len(), 2, "{plan}");
    assert_eq!(plan["groups"][0]["server_name"], "app-amd64", "{plan}");
    assert_eq!(plan["groups"][1]["server_name"], "builder-386", "{plan}");

    let dep = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let id = dep["id"].as_str().unwrap().to_owned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    let d = loop {
        let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        let st = d["deployment"]["state"].as_str().unwrap().to_owned();
        if ["succeeded", "failed", "cancelled"].contains(&st.as_str()) {
            break d;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deployment timed out: {d}"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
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
    let dep = &d["deployment"];
    assert_eq!(dep["state"], "succeeded", "{d}\n{log}");
    // Two builds, one per server, logged with their platform; then the index.
    assert!(
        log.contains("building linux/amd64 on server app-amd64"),
        "{log}"
    );
    assert!(
        log.contains("building linux/386 on server builder-386"),
        "{log}"
    );
    assert!(log.contains("[linux/386] "), "{log}");
    assert!(log.contains("[linux/amd64] "), "{log}");
    let index_line = log
        .lines()
        .find(|l| l.contains("[index] "))
        .unwrap_or_else(|| panic!("no index line: {log}"));
    assert!(
        index_line.contains("linux/amd64") && index_line.contains("linux/386"),
        "{index_line}"
    );
    let digest = dep["image_digest"].as_str().unwrap().to_owned();
    assert!(index_line.contains(&digest), "{index_line} vs {digest}");
    assert_eq!(dep["built_images"], json!([digest]), "{dep}");

    // The build records: the index, plus its per-platform images (kept
    // with it by registry GC).
    let built: Value = sqlx::query_scalar("SELECT built_images FROM deployments WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&id).unwrap())
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let rows = built.as_array().unwrap();
    assert_eq!(rows.len(), 3, "{built}");
    let index_digest = digest.split('@').nth(1).unwrap();
    let children: Vec<&Value> = rows
        .iter()
        .filter(|r| r["child_of"] == index_digest)
        .collect();
    assert_eq!(children.len(), 2, "{built}");
    let tag = uuid::Uuid::parse_str(&id).unwrap().simple().to_string();
    let mut tags: Vec<&str> = children
        .iter()
        .map(|r| r["tag"].as_str().unwrap())
        .collect();
    tags.sort_unstable();
    assert_eq!(
        tags,
        [format!("{tag}-linux-386"), format!("{tag}-linux-amd64")]
    );
    let gc = expect(&api.get("/api/v1/instance/registry/gc").await, 200);
    assert!(
        !gc.to_string().contains(&tag),
        "GC would delete the live release's images: {gc}"
    );

    // The app runs the amd64 image from the index.
    let replica = e1.ok(&[
        "ps",
        "--filter",
        &format!("label=kubeify.resource={rid}"),
        "--filter",
        "label=kubeify.role=replica",
        "--format",
        "{{.Names}}",
    ]);
    let replica = replica.lines().next().unwrap().to_owned();
    let page = e1.ok(&["exec", &replica, "wget", "-qO-", "http://127.0.0.1:8080/"]);
    assert_eq!(page, "built for linux/amd64");
    stop.cancel();
}
