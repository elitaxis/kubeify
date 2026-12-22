//! `kubeify build` end to end (n88): a real kubeify-server, the real agent
//! library over mTLS, a throwaway Docker Engine (privileged `docker:dind`)
//! holding BuildKit, the managed registry and the workload, and the CLI
//! library (`kubeify_cli::commands::build::execute`) with an API token.
//!
//! Covered: a local directory with `.dockerignore`, a build argument and a
//! build secret, uploaded, fetched by the build server over its control
//! channel, unpacked under the extraction policy and built; a build-only
//! run (nothing deployed, digest reported), then `--deploy` (the app
//! serves the built page), the secret in neither logs nor image, the
//! context deleted afterwards, and a rollback to the CLI-built release.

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
use kubeify_cli::cli::{BuildArgs, RemoteArgs};
use kubeify_cli::commands::build::execute;
use kubeify_cli::remote::ExitCode;
use kubeify_cli::remote::config::Env;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

const DIND: &str = "mirror.gcr.io/library/docker:29-dind";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37";
const SECRET: &str = "cli-0xS3CR3T-p4ncake";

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

async fn last_deployment(api: &Api, rid: &str) -> Value {
    let list = expect(
        &api.get(&format!("/api/v1/resources/{rid}/deployments"))
            .await,
        200,
    );
    let items = list["items"].as_array().cloned().unwrap_or_default();
    items
        .into_iter()
        .max_by_key(|d| d["number"].as_i64().unwrap_or(0))
        .unwrap()
}

fn write(dir: &Path, path: &str, content: &str) {
    let p = dir.join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn cli_build_and_deploy_end_to_end() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let certs = tmp.path().join("certs.d");
    std::fs::create_dir_all(&certs).unwrap();

    let dport = free_port();
    let name = format!("kubeify-test-cli-build-{dport}");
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
    let join = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let p = Paths {
        config_dir: dir.path().join("etc"),
        state_dir: dir.path().join("var"),
    };
    let enrolled = kubeify_agent::enroll::enroll(&p, &join, None, &NoMesh, false)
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
    let caps: Vec<String> = sqlx::query_scalar("SELECT agent_capabilities FROM servers")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        caps.iter().any(|c| c == "build_context_upload"),
        "the agent announces the capability: {caps:?}"
    );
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
            json!({"name": "Cli", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // A Git resource whose repository is never fetched: the CLI uploads.
    let app = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "Web", "kind": "app", "placement": {"server_id": server_id},
            "spec": {
                "source": {"type": "git", "url": "https://git.invalid/acme/web.git", "ref": "main"},
                "ports": [{"container_port": 8080}],
                "health_check": {"probe": {"type": "http", "port": 8080}, "interval_seconds": 1},
                "build": {"allow_app_server": true, "timeout_seconds": 900}
            }}),
        )
        .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();

    // The token: deploy:create on this resource only.
    // The shape of a real token (`kbt_` + 43 URL-safe characters).
    let mut secret = format!(
        "kbt_{}{}",
        uuid::Uuid::now_v7().simple(),
        uuid::Uuid::now_v7().simple()
    );
    secret.truncate(4 + 43);
    kubeify_db::auth::insert_api_token(
        &db.pool,
        &kubeify_db::auth::NewApiToken {
            user_id: owner.id,
            name: "ci",
            prefix: &secret[..12],
            token_hash: &Sha256::digest(secret.as_bytes()),
            permissions: &[
                "deploy:create".to_owned(),
                "resource:read".to_owned(),
                "log:read".to_owned(),
            ],
            instance_permissions: &[],
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
            resource_id: Some(kubeify_core::ResourceId::from_uuid(
                uuid::Uuid::parse_str(&rid).unwrap(),
            )),
        },
    )
    .await
    .unwrap();

    // The local directory.
    let src = tempfile::tempdir().unwrap();
    // The secret is checked by its SHA-256: the Dockerfile itself (and so
    // the image history) must not contain it.
    let secret_sha = hex::encode(Sha256::digest(SECRET.as_bytes()));
    write(
        src.path(),
        "Dockerfile",
        &format!(
            "FROM {BUSYBOX}\nARG GREETING=unset\nCOPY . /src\n\
             RUN test ! -e /src/ignored.txt && test ! -e /src/node_modules\n\
             RUN --mount=type=secret,id=TOKEN test \"$(sha256sum /run/secrets/TOKEN | cut -c1-64)\" = \"{secret_sha}\" && echo \"token: $(cat /run/secrets/TOKEN)\"\n\
             RUN mkdir -p /www && echo \"$GREETING from the cli\" > /www/index.html\n\
             EXPOSE 8080\nCMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n"
        ),
    );
    write(src.path(), ".dockerignore", "ignored.txt\nnode_modules\n");
    write(src.path(), "ignored.txt", "must not be sent");
    write(src.path(), "node_modules/x/index.js", "nope");
    write(src.path(), "app/main.txt", "the app");
    std::os::unix::fs::symlink("app/main.txt", src.path().join("main-link")).unwrap();
    let secret_file = tmp.path().join("token.txt");
    std::fs::write(&secret_file, SECRET).unwrap();

    let env = Env {
        url: Some(api.url("")),
        token: Some(secret.clone()),
        config: Some(tmp.path().join("cli.json").display().to_string()),
        ..Env::default()
    };
    let args = |deploy: bool| BuildArgs {
        path: src.path().to_path_buf(),
        resource: Some(rid.clone()),
        deploy,
        build_args: vec!["GREETING=hello".into()],
        secret: vec![format!("id=TOKEN,src={}", secret_file.display())],
        remote: RemoteArgs::default(),
        ..BuildArgs::default()
    };

    // Build only: succeeds, nothing deployed.
    let (a, e) = (args(false), env.clone());
    let code = tokio::task::spawn_blocking(move || execute(&a, &e))
        .await
        .unwrap()
        .unwrap();
    let d1 = last_deployment(&api, &rid).await;
    let id1 = d1["id"].as_str().unwrap().to_owned();
    let log1 = logs(&api, &id1).await;
    assert_eq!(code, ExitCode::Success, "{d1}\n{log1}");
    assert_eq!(d1["trigger"], "build");
    assert!(
        log1.contains("uploaded build files with `kubeify build`"),
        "{log1}"
    );
    assert!(log1.contains("[context] unpacked"), "{log1}");
    assert!(log1.contains("token: [redacted]"), "{log1}");
    assert!(!log1.contains(SECRET), "the secret leaked into the log");
    let digest1 = d1["image_digest"].as_str().unwrap().to_owned();
    assert!(digest1.contains("@sha256:"), "{digest1}");
    let r = expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    assert!(
        r["current_deployment_id"].is_null(),
        "build only deployed: {r}"
    );
    let none = dind.ok(&[
        "ps",
        "-q",
        "--filter",
        &format!("label=kubeify.resource={rid}"),
        "--filter",
        "label=kubeify.role=replica",
    ]);
    assert!(none.is_empty(), "build only started a replica");

    // --deploy: the app serves the built page.
    let (a, e) = (args(true), env.clone());
    let code = tokio::task::spawn_blocking(move || execute(&a, &e))
        .await
        .unwrap()
        .unwrap();
    let d2 = last_deployment(&api, &rid).await;
    let id2 = d2["id"].as_str().unwrap().to_owned();
    let log2 = logs(&api, &id2).await;
    assert_eq!(code, ExitCode::Success, "{d2}\n{log2}");
    assert_eq!(d2["trigger"], "deploy");
    // The second build reused the first one's layers.
    assert!(log2.contains("CACHED"), "{log2}");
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
    assert_eq!(page, "hello from the cli");
    let digest2 = d2["image_digest"].as_str().unwrap().to_owned();
    let history = dind.ok(&["history", "--no-trunc", &digest2]);
    assert!(!history.contains(SECRET), "{history}");
    let detail = expect(&api.get(&format!("/api/v1/deployments/{id2}")).await, 200);
    assert!(!detail.to_string().contains(SECRET));
    // Contexts are gone once their builds ended.
    wait_for("contexts deleted", Duration::from_secs(30), || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM build_contexts")
            .fetch_one(&db.pool)
            .await
            .unwrap()
            == 0
    })
    .await;

    // A CLI-built release rolls back like any other (redeploy it by
    // rolling back to it after another deploy).
    let (a, e) = (args(true), env.clone());
    let code = tokio::task::spawn_blocking(move || execute(&a, &e))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, ExitCode::Success);
    let rb = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": id2}),
        )
        .await,
        202,
    );
    let rb_id = rb["id"].as_str().unwrap().to_owned();
    wait_for("the rollback", Duration::from_secs(300), || async {
        let v = expect(&api.get(&format!("/api/v1/deployments/{rb_id}")).await, 200);
        let s = v["deployment"]["state"].as_str().unwrap_or("").to_owned();
        assert_ne!(s, "failed", "{v}");
        s == "succeeded"
    })
    .await;
    let rolled = expect(&api.get(&format!("/api/v1/deployments/{rb_id}")).await, 200);
    assert_eq!(rolled["deployment"]["image_digest"], digest2.as_str());
    assert_eq!(stage_state(&rolled["deployment"], "build"), "skipped");

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(20), agent).await;
    drop(s);
}

fn stage_state(d: &Value, name: &str) -> String {
    d["stages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["stage"] == name)
        .map(|s| s["state"].as_str().unwrap_or("").to_owned())
        .unwrap_or_default()
}
