//! Builds end to end: a real kubeify-server (Postgres, agent listeners),
//! the real agent library over mTLS, and a throwaway Docker Engine
//! (privileged `docker:dind`) that holds everything the test creates: an
//! SSH Git server (alpine + openssh + a bare repository built locally),
//! the BuildKit daemon, the managed registry (bound to the Engine's own
//! address only), and the workloads. Removing that one container cleans
//! up everything; the agent writes the registry's CA into a temporary
//! `certs.d` mounted into it. Images come from `mirror.gcr.io`; no
//! external Git hosting is involved.
//!
//! Covered: deploy keys, SSH host keys (trust on first use, a changed key
//! refused, forgetting), a Dockerfile build with a build argument, a build
//! secret (never in logs or image history), a target stage, a cache hit on
//! rebuild, push to the managed registry, deploy by digest, rollback
//! without a rebuild, a compose stack from the repository (one built and
//! one pulled service talking by name), unsafe compose files refused, and
//! build cancellation.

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
const SECRET: &str = "npm-0xS3CR3T-b4c0n";
/// `kubeify` / `kubeify-test-pw` (bcrypt) for the private registry.
const HTPASSWD: &str = "kubeify:$2y$05$exN.u8C8nVMQVsq5CRBEIe1yDf77djOCNfOrWg./fapCdJ3K0vgki";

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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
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

/// A local bare repository: `main` (the app and a compose file) and
/// `slow` (a build that sleeps, for cancellation).
fn make_repo(dir: &Path) -> String {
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
            "FROM {BUSYBOX} AS base\n\
             ARG GREETING=default\n\
             RUN --mount=type=secret,id=NPM_TOKEN,required=true echo \"token: $(cat /run/secrets/NPM_TOKEN)\"\n\
             RUN mkdir -p /www && echo \"$GREETING from kubeify\" > /www/index.html\n\
             FROM base AS prod\n\
             EXPOSE 8080\n\
             CMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n\
             FROM base AS broken\n\
             RUN false\n"
        ),
    )
    .unwrap();
    std::fs::write(
        work.join("compose.yaml"),
        format!(
            "services:\n\
             \x20 web:\n\
             \x20   build:\n\
             \x20     context: .\n\
             \x20     target: prod\n\
             \x20     args:\n\
             \x20       GREETING: compose\n\
             \x20 client:\n\
             \x20   image: {BUSYBOX}\n\
             \x20   command: [\"sh\", \"-c\", \"while true; do sleep 3600; done\"]\n\
             \x20   depends_on: [web]\n\
             \x20   healthcheck:\n\
             \x20     test: [\"CMD-SHELL\", \"wget -qO- http://web:8080/ | grep -q compose\"]\n\
             \x20     interval: 2s\n\
             \x20     retries: 20\n"
        ),
    )
    .unwrap();
    // Symbolic links out of the checkout (refused as build contexts) and
    // Dockerfiles that use a BuildKit cache mount (never shared across
    // orgs).
    std::os::unix::fs::symlink("/cache", work.join("ctx")).unwrap();
    std::os::unix::fs::symlink("/run/kubeify", work.join("creds")).unwrap();
    std::os::unix::fs::symlink(
        "/run/kubeify/docker/config.json",
        work.join("Dockerfile.creds"),
    )
    .unwrap();
    std::fs::write(
        work.join("Dockerfile.leak"),
        format!("FROM {BUSYBOX}\nCOPY . /leak\nRUN find /leak | head -50\n"),
    )
    .unwrap();
    std::fs::write(
        work.join("Dockerfile.cachew"),
        format!(
            "FROM {BUSYBOX}\n\
             RUN --mount=type=cache,target=/c,id=shared sh -c 'echo org-a-cache-0xC4C4E > /c/marker && echo wrote-marker'\n\
             CMD [\"sleep\", \"3600\"]\n"
        ),
    )
    .unwrap();
    std::fs::write(
        work.join("Dockerfile.cacher"),
        format!(
            "FROM {BUSYBOX}\n\
             ARG NONCE=0\n\
             RUN --mount=type=cache,target=/c,id=shared sh -c 'echo \"nonce $NONCE cache sees: $(cat /c/marker 2>/dev/null || echo nothing)\"'\n\
             CMD [\"sleep\", \"3600\"]\n"
        ),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "app"]);
    let main_sha = git(&["rev-parse", "HEAD"]);
    git(&["checkout", "-q", "-b", "slow"]);
    std::fs::write(
        work.join("Dockerfile"),
        format!("FROM {BUSYBOX}\nRUN echo sleeping && sleep 600\n"),
    )
    .unwrap();
    git(&["commit", "-q", "-am", "slow"]);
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
    main_sha
}

/// Creates a Dockerfile app from the test repository, lets the Git server
/// accept its deploy key and deploys it; returns the finished deployment
/// and its log.
#[allow(clippy::too_many_arguments)]
async fn deploy_dockerfile_app(
    api: &Api,
    dind: &Dind,
    env_id: &str,
    server_id: &str,
    url: &str,
    name: &str,
    dockerfile: &str,
    context: &str,
    build_args: Value,
) -> (Value, String) {
    deploy_dockerfile_app_with(
        api,
        dind,
        env_id,
        server_id,
        url,
        (name, dockerfile, context),
        build_args,
        json!({"allow_app_server": true, "timeout_seconds": 900}),
    )
    .await
}

/// [`deploy_dockerfile_app`] with the resource's build settings.
#[allow(clippy::too_many_arguments)]
async fn deploy_dockerfile_app_with(
    api: &Api,
    dind: &Dind,
    env_id: &str,
    server_id: &str,
    url: &str,
    (name, dockerfile, context): (&str, &str, &str),
    build_args: Value,
    build: Value,
) -> (Value, String) {
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": name, "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "dockerfile",
                                       "repository": {"type": "git", "url": url, "ref": "main"},
                                       "dockerfile": dockerfile, "context": context,
                                       "build_args": build_args},
                            "build": build}}),
        )
        .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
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
    dind.ok(&[
        "exec",
        "gitsrv",
        "sh",
        "-c",
        &format!("echo '{key}' >> /home/git/.ssh/authorized_keys"),
    ]);
    let d = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let id = d["id"].as_str().unwrap().to_owned();
    let d = wait_deployment(api, &id).await;
    let log = logs(api, &id).await;
    (d, log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn builds_end_to_end() {
    if Command::new("docker").arg("version").output().is_err()
        || Command::new("git").arg("--version").output().is_err()
    {
        eprintln!("docker or git CLI unavailable; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let certs = tmp.path().join("certs.d");
    std::fs::create_dir_all(&certs).unwrap();
    let main_sha = make_repo(tmp.path());

    // The throwaway Engine.
    let dport = free_port();
    let name = format!("kubeify-test-builds-{dport}");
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
            // A private registry (inside the Engine) by name, plain HTTP
            // (`--insecure-registry` below).
            "--add-host",
            "privreg.test:127.0.0.1",
            DIND,
            "--host=tcp://0.0.0.0:2375",
            "--host=unix:///var/run/docker.sock",
            "--insecure-registry=privreg.test:5000",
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
            ("KUBEIFY_JOBS_PRUNE_INTERVAL", "1s"),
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
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id = enrolled.server_id.clone();
    let mut cfg = AgentConfig::load(&p).unwrap();
    cfg.docker_socket = dind.host.clone();
    cfg.docker_certs_dir = Some(certs.to_string_lossy().into_owned());
    cfg.save(&p).unwrap();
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
    // The registry runs on the control-plane host by default; here the
    // only server stands in for it.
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
            json!({"name": "Builds", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Unsafe compose files are refused (dry run and at deploy).
    let v = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/compose/validate"),
            json!({"compose": format!(
                "services:\n  a:\n    image: {BUSYBOX}\n    privileged: true\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n    pid: host\n  b:\n    image: {BUSYBOX}\n    network_mode: host\n"
            )}),
        )
        .await,
        200,
    );
    assert_eq!(v["valid"], false, "{v}");
    let codes = v["errors"].to_string();
    for c in [
        "policy_violation:block_privileged",
        "policy_violation:block_docker_socket_mounts",
        "compose_key_unsafe",
        "policy_violation:block_host_network",
    ] {
        assert!(codes.contains(c), "{c} missing in {codes}");
    }
    let ok = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/compose/validate"),
            json!({"compose": format!("services:\n  a:\n    image: {BUSYBOX}\n  b:\n    image: {BUSYBOX}\n    depends_on: [a]\n")}),
        )
        .await,
        200,
    );
    assert_eq!(ok["valid"], true, "{ok}");
    assert_eq!(ok["services"][0]["name"], "a");
    let unsafe_stack = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Unsafe", "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "compose", "inline": format!("services:\n  a:\n    image: {BUSYBOX}\n    privileged: true\n")}}}),
        )
        .await,
        201,
    );
    let refused = expect(
        &api.post(
            &format!(
                "/api/v1/resources/{}/deploy",
                unsafe_stack["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await,
        422,
    );
    assert!(
        refused.to_string().contains("block_privileged"),
        "{refused}"
    );

    // A Dockerfile app from the Git repository.
    let url = format!("ssh://git@{dind_ip}:2222/srv/app.git");
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Hello", "kind": "app", "placement": {"server_id": server_id},
            "spec": {
                "source": {"type": "dockerfile",
                           "repository": {"type": "git", "url": url, "ref": "main"},
                           "build_args": {"GREETING": "hi"}, "target": "prod"},
                "ports": [{"container_port": 8080}],
                "health_check": {"probe": {"type": "http", "port": 8080}, "interval_seconds": 1},
                "build": {"allow_app_server": true, "timeout_seconds": 900}
            }}),
        )
        .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "NPM_TOKEN", "value": SECRET, "secret": true, "build": true, "runtime": false}),
        )
        .await,
        201,
    );
    let status = expect(&api.get(&format!("/api/v1/resources/{rid}/git")).await, 200);
    assert_eq!(status["repository"]["transport"], "ssh", "{status}");
    assert_eq!(status["host_key_state"], "not_recorded");
    assert!(status["hint"].as_str().unwrap().contains("deploy key"));
    let key = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/git/deploy-key"),
            json!({}),
        )
        .await,
        201,
    );
    let public = key["public_key"].as_str().unwrap().to_owned();
    assert!(public.starts_with("ssh-ed25519 "), "{key}");
    // The private key is never returned.
    let status = expect(&api.get(&format!("/api/v1/resources/{rid}/git")).await, 200);
    assert!(!status.to_string().contains("PRIVATE KEY"));
    assert_eq!(status["credentials"]["public_key"], public.as_str());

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

    // Connection check: first use records the host keys.
    let check = expect(
        &api.post(&format!("/api/v1/resources/{rid}/git/check"), json!({}))
            .await,
        200,
    );
    assert_eq!(check["ok"], true, "{check}");
    assert_eq!(check["commit"], main_sha.as_str());
    assert_eq!(check["host_keys_recorded"], true);
    let status = expect(&api.get(&format!("/api/v1/resources/{rid}/git")).await, 200);
    assert_eq!(status["host_key_state"], "recorded", "{status}");

    // The preview shows the commit a deploy would build.
    let preview = expect(
        &api.get(&format!("/api/v1/resources/{rid}/deploy/preview"))
            .await,
        200,
    );
    assert_eq!(
        preview["diff"]["commit"]["after"],
        main_sha.as_str(),
        "{preview}"
    );

    // Deploy #1: fetch, build (arg, secret, target), push, roll out by digest.
    let d1 = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let d1_id = d1["id"].as_str().unwrap().to_owned();
    let d1 = wait_deployment(&api, &d1_id).await;
    let log1 = logs(&api, &d1_id).await;
    assert_eq!(d1["deployment"]["state"], "succeeded", "{d1}\n{log1}");
    let dep1 = &d1["deployment"];
    assert_eq!(stage(dep1, "build")["state"], "succeeded");
    assert_eq!(stage(dep1, "push")["state"], "succeeded");
    assert_eq!(dep1["commit"], main_sha.as_str());
    let digest1 = dep1["image_digest"].as_str().unwrap().to_owned();
    assert!(
        digest1.starts_with(&format!("{dind_ip}:8447/")),
        "{digest1}"
    );
    assert!(digest1.contains("@sha256:"), "{digest1}");
    assert_eq!(dep1["built_images"][0], digest1.as_str());
    // The secret was available to the build, never in the logs...
    assert!(log1.contains("token: [redacted]"), "{log1}");
    assert!(
        !log1.contains(SECRET),
        "the build secret leaked into the logs"
    );
    // ...nor in the image.
    let history = dind.ok(&["history", "--no-trunc", &digest1]);
    assert!(!history.contains(SECRET), "{history}");
    let inspect = dind.ok(&["image", "inspect", &digest1]);
    assert!(!inspect.contains(SECRET));
    // The app runs the target stage with the build argument.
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
    let page = dind.ok(&["exec", &replica, "wget", "-qO-", "http://127.0.0.1:8080/"]);
    assert_eq!(page, "hi from kubeify");
    // The registry is published on the Engine's address only.
    let bindings = dind.ok(&[
        "inspect",
        "-f",
        "{{json .HostConfig.PortBindings}}",
        "kubeify-registry",
    ]);
    assert!(
        bindings.contains(&format!("\"HostIp\":\"{dind_ip}\"")),
        "{bindings}"
    );
    assert!(bindings.contains("\"HostPort\":\"8447\""), "{bindings}");
    let reg = expect(&api.get("/api/v1/instance/registry").await, 200);
    assert_eq!(reg["address"], format!("{dind_ip}:8447"), "{reg}");

    // Deploy #2: same commit, served from the build cache.
    let d2 = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let d2_id = d2["id"].as_str().unwrap().to_owned();
    let d2 = wait_deployment(&api, &d2_id).await;
    let log2 = logs(&api, &d2_id).await;
    assert_eq!(d2["deployment"]["state"], "succeeded", "{d2}\n{log2}");
    assert!(log2.contains("CACHED"), "{log2}");
    let push = stage(&d2["deployment"], "push")["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        push.contains("steps reused from earlier builds: "),
        "{push}"
    );
    assert!(
        !push.contains("steps reused from earlier builds: 0 of"),
        "{push}"
    );

    // Rollback to #1: no build, the stored digest.
    let rb = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": d1_id}),
        )
        .await,
        202,
    );
    let rb = wait_deployment(&api, rb["id"].as_str().unwrap()).await;
    let rb = &rb["deployment"];
    assert_eq!(rb["state"], "succeeded", "{rb}");
    assert_eq!(rb["image_digest"], digest1.as_str());
    assert_eq!(stage(rb, "build")["state"], "skipped");
    assert_eq!(stage(rb, "push")["state"], "skipped");
    assert_eq!(rb["built_images"], json!([]));

    // A compose stack from the repository: a built and a pulled service
    // that reaches it by name.
    let stack = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Stack", "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "compose",
                                       "repository": {"type": "git", "url": url, "ref": "main"},
                                       "services": {"web": {"domains": ["stack.example.com"]}}},
                            "build": {"allow_app_server": true}}}),
        )
        .await,
        201,
    );
    let sid = stack["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/resources/{sid}/git/deploy-key"),
            json!({}),
        )
        .await,
        201,
    );
    // The stack has its own deploy key; let the Git server accept it too.
    let skey = expect(&api.get(&format!("/api/v1/resources/{sid}/git")).await, 200)["credentials"]
        ["public_key"]
        .as_str()
        .unwrap()
        .to_owned();
    dind.ok(&[
        "exec",
        "gitsrv",
        "sh",
        "-c",
        &format!("echo '{skey}' >> /home/git/.ssh/authorized_keys"),
    ]);
    expect(
        &api.post(
            &format!("/api/v1/resources/{sid}/variables"),
            json!({"name": "NPM_TOKEN", "value": SECRET, "secret": true, "build": true, "runtime": false}),
        )
        .await,
        201,
    );
    let ds = expect(
        &api.post(&format!("/api/v1/resources/{sid}/deploy"), json!({}))
            .await,
        202,
    );
    let ds_id = ds["id"].as_str().unwrap().to_owned();
    let ds = wait_deployment(&api, &ds_id).await;
    let logs_s = logs(&api, &ds_id).await;
    assert_eq!(ds["deployment"]["state"], "succeeded", "{ds}\n{logs_s}");
    assert!(logs_s.contains("Read compose.yaml at "), "{logs_s}");
    let services: Vec<String> = ds["config"]["compose"]["services"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(services, vec!["web".to_owned(), "client".to_owned()]);
    let stack_containers = dind.ok(&[
        "ps",
        "--filter",
        &format!("label=kubeify.resource={sid}"),
        "--format",
        "{{.Label \"kubeify.component\"}} {{.Status}}",
    ]);
    assert!(stack_containers.contains("web Up"), "{stack_containers}");
    assert!(stack_containers.contains("client Up"), "{stack_containers}");
    assert!(!logs_s.contains(SECRET));

    // A compose service from a private registry that requires auth: the
    // resource's credentials pin and roll it out.
    dind.ok(&[
        "run",
        "-d",
        "--name",
        "privreg",
        "-p",
        "127.0.0.1:5000:5000",
        "-e",
        "REGISTRY_AUTH=htpasswd",
        "-e",
        "REGISTRY_AUTH_HTPASSWD_REALM=test",
        "-e",
        "REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd",
        "--entrypoint",
        "sh",
        kubeify_server::config::DEFAULT_REGISTRY_IMAGE,
        "-c",
        &format!(
            "mkdir -p /auth && echo '{HTPASSWD}' > /auth/htpasswd && exec registry serve /etc/distribution/config.yml"
        ),
    ]);
    let private = "privreg.test:5000/team/busybox:1";
    let in_engine = |script: &str| run("docker", &["exec", &name, "sh", "-c", script]);
    wait_for("the private registry", Duration::from_secs(60), || async {
        in_engine(
            "echo kubeify-test-pw | docker login privreg.test:5000 -u kubeify --password-stdin",
        )
        .0
    })
    .await;
    let (ok, out) = in_engine(&format!(
        "docker pull -q {BUSYBOX} && docker tag {BUSYBOX} {private} && docker push -q {private} \
         && docker rmi {private} && docker logout privreg.test:5000"
    ));
    assert!(ok, "{out}");
    let priv_stack = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Private", "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "compose", "inline": format!(
                       "services:\n  app:\n    image: {private}\n    command: [\"sleep\", \"3600\"]\n")},
                            "build": {"allow_app_server": true}}}),
        )
        .await,
        201,
    );
    let pid = priv_stack["id"].as_str().unwrap().to_owned();
    // Without credentials the pull is refused…
    let dp = expect(
        &api.post(&format!("/api/v1/resources/{pid}/deploy"), json!({}))
            .await,
        202,
    );
    let dp_id = dp["id"].as_str().unwrap().to_owned();
    let dp = wait_deployment(&api, &dp_id).await;
    assert_eq!(dp["deployment"]["state"], "failed", "{dp}");
    let denied = logs(&api, &dp_id).await.to_lowercase();
    assert!(
        denied.contains("unauthorized")
            || denied.contains("no basic auth")
            || denied.contains("authentication required"),
        "refused for lack of credentials: {denied}"
    );
    // … with them, pinning and the rollout work.
    expect(
        &api.put(
            &format!("/api/v1/resources/{pid}/registry-credentials"),
            json!({"server": "privreg.test:5000", "username": "kubeify",
                   "password": "kubeify-test-pw"}),
        )
        .await,
        200,
    );
    let dp = expect(
        &api.post(&format!("/api/v1/resources/{pid}/deploy"), json!({}))
            .await,
        202,
    );
    let dp_id = dp["id"].as_str().unwrap().to_owned();
    let dp = wait_deployment(&api, &dp_id).await;
    let dp_logs = logs(&api, &dp_id).await;
    assert_eq!(dp["deployment"]["state"], "succeeded", "{dp}\n{dp_logs}");
    assert!(!dp_logs.contains("kubeify-test-pw"), "{dp_logs}");
    let running = dind.ok(&[
        "ps",
        "--filter",
        &format!("label=kubeify.resource={pid}"),
        "--format",
        "{{.Label \"kubeify.component\"}} {{.Status}}",
    ]);
    assert!(running.contains("app Up"), "{running}");

    // A build context or Dockerfile that resolves outside the checkout
    // (symbolic links the repository commits) is refused: `/cache` held
    // other resources' caches and `/run/kubeify` the registry token and
    // build secrets. The local cache backend mounts `/cache` (the managed
    // registry's default shares the cache in the registry instead, n87).
    let mut local_cached = Vec::new();
    for (name, dockerfile, context) in [
        ("Leak cache", "Dockerfile.leak", "ctx"),
        ("Leak creds", "Dockerfile.leak", "creds"),
        ("Leak dockerfile", "Dockerfile.creds", "."),
    ] {
        let (d, log) = deploy_dockerfile_app_with(
            &api,
            &dind,
            &env_id,
            &server_id,
            &url,
            (name, dockerfile, context),
            json!({}),
            json!({"allow_app_server": true, "timeout_seconds": 900, "cache_backend": "local"}),
        )
        .await;
        eprintln!("[{name}] {}\n{log}", d["deployment"]);
        assert_eq!(d["deployment"]["state"], "failed", "{name}: {d}\n{log}");
        assert_eq!(
            d["deployment"]["error_code"], "build_context_outside",
            "{name}: {d}\n{log}"
        );
        assert!(!log.contains("/leak/"), "{name}: {log}");
        local_cached.push(d["deployment"]["resource_id"].as_str().unwrap().to_owned());
    }

    // BuildKit cache mounts are shared inside an org, never across orgs:
    // each org builds on its own daemon.
    let (d, log) = deploy_dockerfile_app(
        &api,
        &dind,
        &env_id,
        &server_id,
        &url,
        "Cache writer",
        "Dockerfile.cachew",
        ".",
        json!({}),
    )
    .await;
    assert_eq!(d["deployment"]["state"], "succeeded", "{d}\n{log}");
    assert!(log.contains("wrote-marker"), "{log}");
    let (d, log) = deploy_dockerfile_app(
        &api,
        &dind,
        &env_id,
        &server_id,
        &url,
        "Cache reader",
        "Dockerfile.cacher",
        ".",
        json!({"NONCE": "a"}),
    )
    .await;
    assert_eq!(d["deployment"]["state"], "succeeded", "{d}\n{log}");
    assert!(
        log.contains("nonce a cache sees: org-a-cache-0xC4C4E"),
        "same org shares its cache mounts: {log}"
    );
    let org_b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Other org"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let project_b = expect(
        &api.post(
            &format!("/api/v1/orgs/{org_b}/projects"),
            json!({"name": "B", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_b = project_b["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (d, log) = deploy_dockerfile_app(
        &api,
        &dind,
        &env_b,
        &server_id,
        &url,
        "Other reader",
        "Dockerfile.cacher",
        ".",
        json!({"NONCE": "b"}),
    )
    .await;
    assert_eq!(d["deployment"]["state"], "succeeded", "{d}\n{log}");
    assert!(
        log.contains("nonce b cache sees: nothing"),
        "another org must not see org A's cache mount: {log}"
    );
    assert!(!log.contains("0xC4C4E"), "{log}");
    let daemons = dind.ok(&[
        "ps",
        "--filter",
        "label=kubeify.role=buildkit",
        "--format",
        "{{.Names}}",
    ]);
    for o in [org.to_string(), org_b.clone()] {
        let simple = o.replace('-', "");
        assert!(
            daemons.contains(&format!("kubeify-buildkitd-{simple}")),
            "{daemons}"
        );
    }
    // Each resource's local build cache is its own volume (the leak checks
    // built with the local backend); the app shares its cache in the
    // managed registry (n87), the default there.
    let vols = dind.ok(&["volume", "ls", "--format", "{{.Name}}"]);
    for r in &local_cached {
        assert!(
            vols.contains(&format!("kubeify-build-cache-{}", r.replace('-', ""))),
            "{vols}"
        );
    }
    assert!(!vols.lines().any(|v| v == "kubeify-build-cache"), "{vols}");
    let cache = expect(
        &api.get(&format!("/api/v1/resources/{rid}/build-cache"))
            .await,
        200,
    );
    assert_eq!(cache["backend"], "registry", "{cache}");

    // A changed SSH host key is refused until the recorded keys are
    // forgotten.
    dind.ok(&[
        "exec",
        "gitsrv",
        "sh",
        "-c",
        "rm -f /etc/ssh/ssh_host_* && ssh-keygen -A >/dev/null && kill -HUP 1",
    ]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let changed = expect(
        &api.post(&format!("/api/v1/resources/{rid}/git/check"), json!({}))
            .await,
        200,
    );
    assert_eq!(changed["ok"], false, "{changed}");
    assert_eq!(changed["code"], "git_host_key_changed", "{changed}");
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/git-host-keys/forget"),
            json!({"host": dind_ip, "port": 2222, "confirm": dind_ip}),
        )
        .await,
        200,
    );
    let again = expect(
        &api.post(&format!("/api/v1/resources/{rid}/git/check"), json!({}))
            .await,
        200,
    );
    assert_eq!(again["ok"], true, "{again}");
    assert_eq!(again["host_keys_recorded"], true);

    // Cancelling a build stops it.
    let mut spec = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200)["spec"].clone();
    spec["source"]["repository"]["ref"] = json!("slow");
    spec["source"]["target"] = Value::Null;
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    let dc = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let dc_id = dc["id"].as_str().unwrap().to_owned();
    wait_for(
        "the slow build to run",
        Duration::from_secs(300),
        || async { logs(&api, &dc_id).await.contains("sleeping") },
    )
    .await;
    expect(
        &api.post(&format!("/api/v1/deployments/{dc_id}/cancel"), json!({}))
            .await,
        202,
    );
    let dc = wait_deployment(&api, &dc_id).await;
    assert_eq!(dc["deployment"]["state"], "cancelled", "{dc}");
    wait_for(
        "the build container to go",
        Duration::from_secs(60),
        || async {
            !dind
                .docker(&[
                    "ps",
                    "-a",
                    "--filter",
                    "label=kubeify.role=build",
                    "--format",
                    "{{.Names}}",
                ])
                .1
                .contains("kubeify-build-")
        },
    )
    .await;
    // The previous release keeps serving.
    let current = dind.ok(&[
        "ps",
        "--filter",
        &format!("label=kubeify.resource={rid}"),
        "--filter",
        "label=kubeify.role=replica",
        "--format",
        "{{.Names}}",
    ]);
    let current = current.lines().next().unwrap().to_owned();
    let page = dind.ok(&["exec", &current, "wget", "-qO-", "http://127.0.0.1:8080/"]);
    assert_eq!(page, "hi from kubeify");

    // Registry garbage collection keeps every image a kept release runs.
    let plan = expect(&api.get("/api/v1/instance/registry/gc").await, 200);
    assert!(
        !plan["delete"].to_string().contains(&d1_id.replace('-', "")),
        "#1 is the current release: {plan}"
    );

    stop.cancel();
    let _ = agent.await;
    drop(dind);
}
