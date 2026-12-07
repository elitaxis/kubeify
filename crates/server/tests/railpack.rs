//! Railpack end to end: a real kubeify-server, the real agent library and
//! a throwaway Docker Engine (privileged `docker:dind`) holding the SSH Git
//! server, the BuildKit daemon, the managed registry and the app, as in
//! `builds.rs`. The agent downloads the pinned Railpack CLI and mise from
//! GitHub (checked against their SHA-256); BuildKit pulls the pinned
//! frontend and base images from ghcr.io and mise installs Node, so the
//! test needs internet access.
//!
//! Covered: source detection (a Dockerfile branch, a Node branch without a
//! Dockerfile, an empty branch, a `railpack.json` linked to `/dev/zero`, no
//! access, commands `auto` ignores for a Dockerfile, the first-use host key
//! audited), a resource created with `builder: auto` and no port getting
//! the default one, a Railpack build of the Node app through BuildKit with
//! build variables (a secret whose value also appears in the plan, a name
//! the planner never sees), the app answering on the `PORT` Kubeify set,
//! and the default port following the Dockerfile's `EXPOSE` (with its
//! domain) on a new app's first build, while a live app's port stays fixed
//! (a build listening elsewhere only warns; a rollback changes nothing).
//! Detection runs in tmpfs and leftover detection containers are swept on
//! start.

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

use common::{Api, expect};

const DIND: &str = "mirror.gcr.io/library/docker:29-dind";
const ALPINE: &str = "mirror.gcr.io/library/alpine:3.22";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37";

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

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(cmd).args(args).output().expect(cmd);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text.trim().to_owned())
}

/// The docker CLI against the throwaway Engine.
struct Dind {
    name: String,
    host: String,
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

async fn wait_deployment(api: &Api, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1500);
    loop {
        let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        let state = d["deployment"]["state"].as_str().unwrap().to_owned();
        if ["succeeded", "failed", "cancelled"].contains(&state.as_str()) {
            return d;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deployment {id} stuck in {state}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn logs(api: &Api, id: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/deployments/{id}/logs?limit=10000"))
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

fn stage<'a>(d: &'a Value, name: &str) -> &'a Value {
    d["stages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["stage"] == name)
        .unwrap()
}

/// A bare repository with three branches: `main` (a Dockerfile app),
/// `node` (a Node app, no Dockerfile) and `empty` (a README only).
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
            "FROM {BUSYBOX}\nRUN mkdir -p /www && echo dockerfile > /www/index.html\nEXPOSE 9090\nCMD [\"httpd\", \"-f\", \"-p\", \"9090\", \"-h\", \"/www\"]\n"
        ),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "dockerfile app"]);
    git(&["checkout", "-q", "--orphan", "node"]);
    git(&["rm", "-q", "-rf", "."]);
    std::fs::write(
        work.join("package.json"),
        r#"{"name": "hello", "version": "1.0.0", "private": true,
  "scripts": {"start": "node server.js"}, "engines": {"node": "22"}}
"#,
    )
    .unwrap();
    std::fs::write(
        work.join("package-lock.json"),
        r#"{"name": "hello", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {"": {"name": "hello", "version": "1.0.0", "engines": {"node": "22"}}}}
"#,
    )
    .unwrap();
    std::fs::write(
        work.join("server.js"),
        "require('http').createServer((q, s) => s.end('hello from railpack on ' + process.env.PORT)).listen(Number(process.env.PORT || 3000));\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "node app"]);
    git(&["checkout", "-q", "--orphan", "empty"]);
    git(&["rm", "-q", "-rf", "."]);
    std::fs::write(work.join("README.md"), "nothing to build here\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "empty"]);
    // A Node app whose railpack.json leads to an endless input.
    git(&["checkout", "-q", "--orphan", "evil"]);
    git(&["rm", "-q", "-rf", "."]);
    std::fs::write(
        work.join("package.json"),
        r#"{"name": "evil", "version": "1.0.0", "scripts": {"start": "node x.js"}}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink("/dev/zero", work.join("railpack.json")).unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "evil"]);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn railpack_detect_build_and_port() {
    if Command::new("docker").arg("version").output().is_err()
        || Command::new("git").arg("--version").output().is_err()
    {
        eprintln!("docker or git CLI unavailable; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let certs = tmp.path().join("certs.d");
    std::fs::create_dir_all(&certs).unwrap();
    make_repo(tmp.path());

    // The throwaway Engine.
    let dport = free_port();
    let name = format!("kubeify-test-railpack-{dport}");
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
            &format!("127.0.0.1:{dport}:2375"),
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
        return;
    }
    let dind = Dind {
        name: name.clone(),
        host: format!("tcp://127.0.0.1:{dport}"),
    };
    wait_for("the throwaway Engine", Duration::from_secs(60), || async {
        dind.docker(&["version"]).0
    })
    .await;
    let dind_ip = run(
        "docker",
        &[
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            &name,
        ],
    )
    .1;
    assert!(dind_ip.parse::<std::net::Ipv4Addr>().is_ok(), "{dind_ip}");

    // Control plane + agent (its Engine is the throwaway one).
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
            ("KUBEIFY_DEPLOY_REGISTRY_BIND", &dind_ip),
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
    let p = Paths {
        config_dir: dir.path().join("etc"),
        state_dir: dir.path().join("var"),
    };
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id = enrolled.server_id.clone();
    let mut cfg = AgentConfig::load(&p).unwrap();
    cfg.docker_socket = dind.host.clone();
    cfg.docker_certs_dir = Some(certs.to_string_lossy().into_owned());
    cfg.save(&p).unwrap();
    // A detection container an earlier agent left behind: swept on start.
    dind.ok(&["pull", "-q", BUSYBOX]);
    dind.ok(&[
        "create",
        "--name",
        "kubeify-build-dleftover",
        "--label",
        "kubeify.managed=true",
        "--label",
        "kubeify.role=build",
        "--label",
        "kubeify.scratch=detect",
        BUSYBOX,
        "sleep",
        "3600",
    ]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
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
    wait_for(
        "the leftover detection container swept",
        Duration::from_secs(30),
        || async {
            !dind
                .docker(&["ps", "-a", "--format", "{{.Names}}"])
                .1
                .contains("dleftover")
        },
    )
    .await;
    expect(
        &api.put(
            "/api/v1/instance/registry",
            json!({"enabled": true, "server_id": server_id}),
        )
        .await,
        200,
    );
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Railpack", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The only server builds (detection and builds run on builders).
    expect(
        &api.put(
            &format!("/api/v1/environments/{env_id}/build-settings"),
            json!({"builds_on_app_servers": true}),
        )
        .await,
        200,
    );

    // Detection refuses what it cannot fetch.
    let bad = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/source/detect"),
            json!({"source": {"type": "image", "image": BUSYBOX}}),
        )
        .await,
        422,
    );
    assert!(bad.to_string().contains("source_not_detectable"), "{bad}");

    // A resource with builder auto and no port gets the default port.
    let url = format!("ssh://git@{dind_ip}:2222/srv/app.git");
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Hello Node", "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "dockerfile", "builder": "auto",
                                       "repository": {"type": "git", "url": url, "ref": "node"}},
                            "build": {"allow_app_server": true, "timeout_seconds": 1500}}}),
        )
        .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    assert_eq!(
        app["spec"]["ports"],
        json!([{"container_port": 8080, "protocol": "tcp", "publish": null, "defaulted": true}]),
        "{app}"
    );
    assert_eq!(app["spec"]["source"]["builder"], "auto", "{app}");
    let public = expect(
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

    // The Git server (inside the throwaway Engine), trusting that key.
    dind.ok(&["pull", "-q", ALPINE]);
    dind.ok(&[
        "create",
        "--name",
        "gitsrv",
        "-p",
        "2222:2222",
        "-e",
        &format!("AUTHORIZED_KEY={public}"),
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
    dind.ok(&[
        "cp",
        tmp.path().join("app.git").to_str().unwrap(),
        "gitsrv:/srv/app.git",
    ]);
    dind.ok(&["start", "gitsrv"]);
    wait_for("the Git server", Duration::from_secs(120), || async {
        dind.docker(&["logs", "gitsrv"])
            .1
            .contains("Server listening")
    })
    .await;

    let detect = |git_ref: &str, with_key: bool| {
        let mut body = json!({"source": {"type": "dockerfile", "builder": "auto",
            "repository": {"type": "git", "url": url, "ref": git_ref}}});
        if with_key {
            body["resource_id"] = json!(rid);
        }
        if git_ref == "main+commands" {
            body["source"]["repository"]["ref"] = json!("main");
            body["source"]["start_command"] = json!("node server.js");
        }
        let api = &api;
        let path = format!("/api/v1/environments/{env_id}/source/detect");
        async move { expect(&api.post(&path, body).await, 200) }
    };

    // A Dockerfile repository: the Dockerfile and its EXPOSEd port.
    let d = detect("main", true).await;
    assert_eq!(d["builder"], "dockerfile", "{d}");
    assert_eq!(d["dockerfile_path"], "Dockerfile", "{d}");
    assert_eq!(d["port"], 9090, "{d}");
    assert_eq!(d["problems"], json!([]), "{d}");
    assert!(d["commit"].as_str().unwrap().len() == 40, "{d}");
    assert_eq!(d["railpack"], Value::Null, "{d}");
    assert_eq!(d["warnings"], json!([]), "{d}");
    // No secret ever comes back.
    assert!(!d.to_string().contains("PRIVATE KEY"), "{d}");
    // Its stored deploy key was used, and the Git host's key recorded on
    // first use: both audited.
    let audited = |action: &'static str| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE action = $1")
                .bind(action)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert!(audited("source.detect_with_credentials").await >= 1);
    assert_eq!(audited("git_host_key.record").await, 1);
    // auto with a start command but a Dockerfile: built with the
    // Dockerfile, and the command is ignored (said so).
    let w = detect("main+commands", true).await;
    assert_eq!(w["builder"], "dockerfile", "{w}");
    assert_eq!(w["problems"], json!([]), "{w}");
    assert_eq!(w["warnings"][0]["code"], "commands_ignored", "{w}");
    // A railpack.json leading out of the checkout is refused.
    let evil = detect("evil", true).await;
    assert_eq!(evil["builder"], Value::Null, "{evil}");
    assert_eq!(
        evil["problems"][0]["code"], "railpack_config_invalid",
        "{evil}"
    );
    assert!(
        evil["problems"][0]["message"]
            .as_str()
            .unwrap()
            .contains("outside the repository"),
        "{evil}"
    );

    // A Node repository without a Dockerfile: Railpack.
    let n = detect("node", true).await;
    assert_eq!(n["builder"], "railpack", "{n}");
    assert_eq!(n["dockerfile_path"], Value::Null, "{n}");
    assert_eq!(n["railpack"]["providers"], json!(["node"]), "{n}");
    assert_eq!(n["railpack"]["package_manager"], "npm", "{n}");
    assert!(
        n["railpack"]["language_version"]
            .as_str()
            .is_some_and(|v| v.starts_with("22.")),
        "{n}"
    );
    assert!(
        n["railpack"]["start_command"]
            .as_str()
            .is_some_and(|c| c.contains("start") || c.contains("server.js")),
        "{n}"
    );
    assert_eq!(n["port"], 8080, "{n}");
    assert_eq!(n["problems"], json!([]), "{n}");

    // An empty repository: nothing to build, in plain language.
    let e = detect("empty", true).await;
    assert_eq!(e["builder"], Value::Null, "{e}");
    assert_eq!(e["problems"][0]["code"], "nothing_to_build", "{e}");
    assert!(
        e["problems"][0]["hint"]
            .as_str()
            .unwrap()
            .contains("package.json"),
        "{e}"
    );

    // Without the resource's deploy key the host refuses access.
    let denied = detect("main", false).await;
    assert_eq!(denied["builder"], Value::Null, "{denied}");
    assert_eq!(denied["problems"][0]["code"], "git_auth_failed", "{denied}");
    assert!(
        denied["problems"][0]["hint"]
            .as_str()
            .unwrap()
            .contains("deploy key"),
        "{denied}"
    );

    // Build variables: a secret whose value also appears in Railpack's plan
    // (NODE_ENV=production) must not rewrite it, and a name that would
    // change how the planner runs reaches it only as a placeholder.
    for v in [
        json!({"name": "DEPLOY_STAGE", "value": "production", "secret": true, "build": true, "runtime": false}),
        json!({"name": "GOFLAGS", "value": "-mod=mod", "secret": false, "build": true, "runtime": false}),
    ] {
        expect(
            &api.post(&format!("/api/v1/resources/{rid}/variables"), v)
                .await,
            201,
        );
    }

    // Build the Node app with Railpack (no Dockerfile, no port typed).
    let dep = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let dep_id = dep["id"].as_str().unwrap().to_owned();
    let dep = wait_deployment(&api, &dep_id).await;
    let log = logs(&api, &dep_id).await;
    assert_eq!(dep["deployment"]["state"], "succeeded", "{dep}\n{log}");
    let d1 = &dep["deployment"];
    for s in ["build", "push"] {
        assert_eq!(stage(d1, s)["state"], "succeeded", "{d1}");
    }
    assert!(log.contains("building with Railpack"), "{log}");
    assert!(log.contains("[railpack] detected node"), "{log}");
    assert!(log.contains("checked against its pinned SHA-256"), "{log}");
    assert!(log.contains("the app listens on PORT=8080"), "{log}");
    assert!(
        !log.contains("railpack-builder:mise"),
        "the plan's base image was not pinned: {log}"
    );
    assert_eq!(d1["builder"], "railpack", "{d1}");
    let railpack_release = dep_id.clone();
    assert_eq!(d1["source_type"], "dockerfile", "{d1}");
    let digest = d1["image_digest"].as_str().unwrap().to_owned();
    assert!(digest.contains("@sha256:"), "{digest}");

    // The app answers on the port Kubeify told it.
    let replica = dind.ok(&[
        "ps",
        "--filter",
        &format!("label=kubeify.resource={rid}"),
        "--filter",
        "label=kubeify.role=replica",
        "--format",
        "{{.Names}}",
    ]);
    let replica = replica.lines().next().unwrap().to_owned();
    let env = dind.ok(&["exec", &replica, "printenv", "PORT"]);
    assert_eq!(env, "8080");
    let mut page = String::new();
    for _ in 0..40 {
        let (ok, out) = dind.docker(&[
            "exec",
            &replica,
            "sh",
            "-c",
            "node -e \"fetch('http://127.0.0.1:8080/').then(r => r.text()).then(t => console.log(t))\"",
        ]);
        if ok && out.contains("hello from railpack") {
            page = out;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(page, "hello from railpack on 8080");
    // The plan kept Railpack's NODE_ENV although a secret has that value.
    assert_eq!(
        dind.ok(&["exec", &replica, "printenv", "NODE_ENV"]),
        "production"
    );

    // Live on its default port, the port is fixed: a build of the
    // Dockerfile branch (EXPOSE 9090) only warns, and nothing moves.
    let domain = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/domains"),
            json!({"hostname": "hello.railpack-test.net"}),
        )
        .await,
        201,
    );
    assert_eq!(domain["target_port"], 8080, "{domain}");
    let port_and_target = |id: String| {
        let api = &api;
        async move {
            let r = expect(&api.get(&format!("/api/v1/resources/{id}")).await, 200);
            let d = expect(
                &api.get(&format!("/api/v1/resources/{id}/domains")).await,
                200,
            );
            (
                r["spec"]["ports"].clone(),
                d["domains"][0]["target_port"].clone(),
            )
        }
    };
    let on = |port: u16| {
        (
            json!([{"container_port": port, "protocol": "tcp", "publish": null, "defaulted": true}]),
            json!(port),
        )
    };
    let current = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    let mut spec = current["spec"].clone();
    spec["source"]["repository"]["ref"] = json!("main");
    spec["ports"][0]
        .as_object_mut()
        .unwrap()
        .remove("defaulted");
    let moved = expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    assert_eq!(moved["spec"]["ports"][0]["defaulted"], true, "{moved}");
    let dep = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let dep_id = dep["id"].as_str().unwrap().to_owned();
    let dep = wait_deployment(&api, &dep_id).await;
    let log = logs(&api, &dep_id).await;
    assert_eq!(dep["deployment"]["state"], "succeeded", "{dep}\n{log}");
    assert_eq!(dep["deployment"]["builder"], "dockerfile", "{dep}");
    assert!(
        log.contains(
            "this build listens on 9090 (the Dockerfile's EXPOSE) but the app's port is 8080"
        ),
        "{log}"
    );
    assert!(!log.contains("container port 9090"), "{log}");
    assert_eq!(
        dep["config"]["spec"]["ports"][0]["container_port"], 8080,
        "{dep}"
    );
    assert_eq!(port_and_target(rid.clone()).await, on(8080));

    // A rollback to the Railpack release shows that release's builder and
    // never changes ports.
    let rb = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": railpack_release}),
        )
        .await,
        202,
    );
    let rb = wait_deployment(&api, rb["id"].as_str().unwrap()).await;
    assert_eq!(rb["deployment"]["state"], "succeeded", "{rb}");
    assert_eq!(rb["deployment"]["builder"], "railpack", "{rb}");
    assert_eq!(port_and_target(rid.clone()).await, on(8080));

    // A new app whose first build is the Dockerfile branch takes its
    // EXPOSEd port (and so does its domain), before anything is live.
    let second = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Hello Dockerfile", "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "dockerfile", "builder": "auto",
                                       "repository": {"type": "git", "url": url, "ref": "main"}},
                            "build": {"allow_app_server": true, "timeout_seconds": 900}}}),
        )
        .await,
        201,
    );
    let sid = second["id"].as_str().unwrap().to_owned();
    assert_eq!(second["spec"]["ports"], on(8080).0, "{second}");
    expect(
        &api.post(
            &format!("/api/v1/resources/{sid}/domains"),
            json!({"hostname": "second.railpack-test.net"}),
        )
        .await,
        201,
    );
    // (Its own deploy key: a public repository would need none.)
    let public2 = expect(
        &api.post(
            &format!("/api/v1/resources/{sid}/git/deploy-key"),
            json!({}),
        )
        .await,
        201,
    )["public_key"]
        .as_str()
        .unwrap()
        .to_owned();
    dind.ok(&[
        "exec",
        "gitsrv",
        "sh",
        "-c",
        &format!("echo '{public2}' >> /home/git/.ssh/authorized_keys"),
    ]);
    let dep = expect(
        &api.post(&format!("/api/v1/resources/{sid}/deploy"), json!({}))
            .await,
        202,
    );
    let dep_id = dep["id"].as_str().unwrap().to_owned();
    let dep = wait_deployment(&api, &dep_id).await;
    let log = logs(&api, &dep_id).await;
    assert_eq!(dep["deployment"]["state"], "succeeded", "{dep}\n{log}");
    assert!(log.contains("container port 9090 (was 8080)"), "{log}");
    assert_eq!(
        dep["config"]["spec"]["ports"][0]["container_port"], 9090,
        "{dep}"
    );
    assert_eq!(port_and_target(sid.clone()).await, on(9090));

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
}
