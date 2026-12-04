//! GitHub end to end with real builds: a real kubeify-server, the real
//! agent over mTLS, and a throwaway Docker Engine (privileged
//! `docker:dind`) holding everything the test creates — an **HTTPS Git
//! server** that only accepts the installation token the GitHub mock
//! issues (`x-access-token:<token>`, like github.com), the BuildKit daemon
//! (a copy of the pinned BuildKit image that trusts the test CA, served
//! from a registry inside the Engine), the managed registry and the
//! workloads. The GitHub REST API is the in-process mock; github.com is
//! never contacted.
//!
//! Covered: push → auto deploy (clone over HTTPS with a repository-scoped
//! installation token, build, roll out) → `success` commit status; pull
//! request → preview environment deployed from `refs/pull/<n>/head` →
//! PR comment "Ready"; close → the preview's containers are removed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

mod common;
mod github_mock;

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
use github_mock::{Hook, TEST_PEM, WEBHOOK_SECRET, start_mock, wait_for};

const DIND: &str = "mirror.gcr.io/library/docker:29-dind";
const ALPINE: &str = "mirror.gcr.io/library/alpine:3.22";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37";
const REGISTRY: &str = "mirror.gcr.io/library/registry:2";

/// A minimal Git smart-HTTP server over TLS (CGI to `git http-backend`)
/// that requires `x-access-token:<TOKEN>` Basic auth, like GitHub.
const GIT_SERVER: &str = r#"
import base64, http.server, os, ssl, subprocess
TOKEN = os.environ["TOKEN"]
WANT = "Basic " + base64.b64encode(("x-access-token:" + TOKEN).encode()).decode()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def any(self):
        if self.headers.get("Authorization", "") != WANT:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="git"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        path, _, query = self.path.partition("?")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        env = {"GIT_PROJECT_ROOT": "/srv/git", "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path,
               "QUERY_STRING": query, "REQUEST_METHOD": self.command,
               "CONTENT_TYPE": self.headers.get("Content-Type", ""),
               "CONTENT_LENGTH": str(len(body)), "REMOTE_USER": "x-access-token",
               "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
               "PATH": "/usr/bin:/bin:/usr/libexec/git-core",
               "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
               "GIT_CONFIG_VALUE_0": "*"}
        if self.headers.get("Content-Encoding"):
            env["HTTP_CONTENT_ENCODING"] = self.headers.get("Content-Encoding")
        out = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True).stdout
        sep = b"\r\n\r\n" if b"\r\n\r\n" in out else b"\n\n"
        head, _, rest = out.partition(sep)
        status, hdrs = 200, []
        for line in head.replace(b"\r\n", b"\n").split(b"\n"):
            k, _, v = line.decode().partition(":")
            if k.lower() == "status":
                status = int(v.strip().split()[0])
            elif k:
                hdrs.append((k, v.strip()))
        self.send_response(status)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(rest)))
        self.end_headers()
        self.wfile.write(rest)
    do_GET = any
    do_POST = any
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/srv/tls/cert.pem", "/srv/tls/key.pem")
s = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), H)
s.socket = ctx.wrap_socket(s.socket, server_side=True)
print("git server listening", flush=True)
s.serve_forever()
"#;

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

    /// `docker pull` with retries (Docker Desktop's credential helper
    /// flakes under load).
    fn pull(&self, image: &str) {
        let mut last = String::new();
        for _ in 0..4 {
            let (ok, out) = self.docker(&["pull", "-q", image]);
            if ok {
                return;
            }
            last = out;
            std::thread::sleep(Duration::from_secs(3));
        }
        panic!("docker pull {image}: {last}");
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

/// A test CA and a server certificate for `ip`.
fn certificates(dir: &Path, ip: &str) {
    let d = dir.to_str().unwrap();
    let sh = format!(
        "set -e; cd {d}; \
         openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=kubeify-test-ca 2>/dev/null; \
         openssl req -newkey rsa:2048 -nodes -keyout key.pem -out srv.csr -subj /CN={ip} 2>/dev/null; \
         printf 'subjectAltName=IP:{ip}\\nbasicConstraints=CA:FALSE\\n' > ext.cnf; \
         openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out cert.pem -days 1 -extfile ext.cnf 2>/dev/null"
    );
    let (ok, out) = run("sh", &["-c", &sh]);
    assert!(ok, "{out}");
}

/// A bare repository `acme/api.git`: `main` (a web server image) and a pull
/// request head published as `refs/pull/1/head`. Returns (main, pr) SHAs.
fn make_repo(dir: &Path) -> (String, String) {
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
    let dockerfile = |greeting: &str| {
        format!(
            "FROM {BUSYBOX}\nRUN mkdir -p /www && echo '{greeting}' > /www/index.html\nEXPOSE 8080\nCMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n"
        )
    };
    std::fs::write(work.join("Dockerfile"), dockerfile("hello from main")).unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "app"]);
    let main_sha = git(&["rev-parse", "HEAD"]);
    git(&["checkout", "-q", "-b", "feature"]);
    std::fs::write(
        work.join("Dockerfile"),
        dockerfile("hello from the pull request"),
    )
    .unwrap();
    git(&["commit", "-q", "-am", "change greeting"]);
    let pr_sha = git(&["rev-parse", "HEAD"]);
    git(&["checkout", "-q", "main"]);
    let bare = dir.join("api.git");
    let (ok, out) = run(
        "git",
        &[
            "clone",
            "-q",
            "--bare",
            work.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    let (ok, out) = run(
        "git",
        &[
            "-C",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/pull/1/head",
            &pr_sha,
        ],
    );
    assert!(ok, "{out}");
    (main_sha, pr_sha)
}

async fn poll<T, F, Fut>(what: &str, timeout: Duration, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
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

async fn latest_deployment(api: &Api, resource: &str) -> Option<String> {
    let l = expect(
        &api.get(&format!("/api/v1/resources/{resource}/deployments"))
            .await,
        200,
    );
    l["items"][0]["id"].as_str().map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn github_push_and_preview_end_to_end() {
    for tool in ["docker", "git", "openssl"] {
        if Command::new(tool).arg("version").output().is_err()
            && Command::new(tool).arg("--version").output().is_err()
        {
            eprintln!("{tool} unavailable; skipping");
            return;
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let certs = tmp.path().join("certs.d");
    std::fs::create_dir_all(&certs).unwrap();
    let (main_sha, pr_sha) = make_repo(tmp.path());

    // The throwaway Engine.
    let dport = free_port();
    let name = format!("kubeify-test-github-{dport}");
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
    let tls = tmp.path().join("tls");
    std::fs::create_dir_all(&tls).unwrap();
    certificates(&tls, &dind_ip);

    // The BuildKit image, trusting the test CA, from a registry inside the
    // Engine (pinned by digest like the real one).
    let buildkit = kubeify_server::config::DEFAULT_BUILDKIT_IMAGE;
    dind.pull(buildkit);
    dind.pull(REGISTRY);
    dind.ok(&[
        "run",
        "-d",
        "--name",
        "imgreg",
        "-p",
        "127.0.0.1:5000:5000",
        REGISTRY,
    ]);
    dind.ok(&[
        "create",
        "--name",
        "bkca",
        "--entrypoint",
        "sh",
        buildkit,
        "-c",
        "cat /tmp/ca.pem >> /etc/ssl/certs/ca-certificates.crt",
    ]);
    dind.ok(&[
        "cp",
        tls.join("ca.pem").to_str().unwrap(),
        "bkca:/tmp/ca.pem",
    ]);
    dind.ok(&["start", "-a", "bkca"]);
    dind.ok(&[
        "commit",
        "--change",
        "ENTRYPOINT [\"buildkitd\"]",
        "--change",
        "CMD []",
        "bkca",
        "localhost:5000/buildkit-ca:test",
    ]);
    dind.ok(&["rm", "bkca"]);
    wait_for("image registry", Duration::from_secs(60), || async {
        dind.docker(&["push", "-q", "localhost:5000/buildkit-ca:test"])
            .0
    })
    .await;
    let pinned = dind.ok(&[
        "image",
        "inspect",
        "-f",
        "{{index .RepoDigests 0}}",
        "localhost:5000/buildkit-ca:test",
    ]);
    assert!(pinned.contains("@sha256:"), "{pinned}");

    // The HTTPS Git server.
    let mock_token = "ghs_mocktoken0123456789";
    dind.pull(ALPINE);
    dind.ok(&[
        "create",
        "--name",
        "gitsrv",
        "-p",
        "8443:8443",
        "-e",
        &format!("TOKEN={mock_token}"),
        ALPINE,
        "sh",
        "-c",
        "apk add --no-cache git git-daemon python3 >/dev/null && exec python3 /srv/server.py",
    ]);
    let script = tmp.path().join("server.py");
    std::fs::write(&script, GIT_SERVER).unwrap();
    dind.ok(&["cp", script.to_str().unwrap(), "gitsrv:/srv/server.py"]);
    dind.ok(&["cp", tls.to_str().unwrap(), "gitsrv:/srv/tls"]);
    // The repository.
    let git_root = tmp.path().join("gitroot");
    std::fs::create_dir_all(git_root.join("acme")).unwrap();
    let (ok, out) = run(
        "cp",
        &[
            "-r",
            tmp.path().join("api.git").to_str().unwrap(),
            git_root.join("acme/api.git").to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    dind.ok(&["cp", git_root.to_str().unwrap(), "gitsrv:/srv/git"]);
    dind.ok(&["start", "gitsrv"]);
    wait_for("the Git server", Duration::from_secs(180), || async {
        dind.docker(&["logs", "gitsrv"])
            .1
            .contains("git server listening")
    })
    .await;
    let web = format!("https://{dind_ip}:8443");

    // GitHub mock, control plane and agent.
    let (mock_url, mock) = start_mock(&web, &web).await;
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
            ("KUBEIFY_DEPLOY_REGISTRY_BIND", &dind_ip),
            ("KUBEIFY_DEPLOY_BUILDKIT_IMAGE", &pinned),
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
    expect(
        &api.put(
            "/api/v1/instance/registry",
            json!({"enabled": true, "server_id": server_id}),
        )
        .await,
        200,
    );

    // The app (import) and its installation.
    let a = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": TEST_PEM, "webhook_secret": WEBHOOK_SECRET,
                   "web_url": web, "api_url": mock_url}),
        )
        .await,
        201,
    );
    let app = a["id"].as_str().unwrap().to_owned();
    let insts = expect(
        &api.post(
            &format!("/api/v1/github/apps/{app}/installations/sync"),
            json!({}),
        )
        .await,
        200,
    );
    let installation = insts["items"][0]["id"].as_str().unwrap().to_owned();
    let hook = Hook {
        url: api.url(&format!("/api/v1/github/webhooks/{app}")),
        http: reqwest::Client::new(),
    };

    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let project_id = project["project"]["id"].as_str().unwrap().to_owned();
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &api.put(
            &format!("/api/v1/environments/{env_id}/build-settings"),
            json!({"builds_on_app_servers": true}),
        )
        .await,
        200,
    );
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/resources"),
            json!({"name": "web", "kind": "app", "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "dockerfile",
                                       "repository": {"type": "github", "installation_id": installation,
                                                      "repository": "acme/api", "ref": "main"}},
                            "ports": [{"container_port": 8080, "publish": {}}],
                            "build": {"allow_app_server": true, "timeout_seconds": 900}}}),
        )
        .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    assert_eq!(
        r["spec"]["source"]["repository"]["url"],
        format!("{web}/acme/api.git")
    );

    // Push → deploy at the pushed commit, cloned with a scoped token.
    let (code, _, _) = hook
        .send(
            "push",
            &json!({"ref": "refs/heads/main", "after": main_sha, "deleted": false,
                    "installation": {"id": 77}, "repository": {"id": 501, "full_name": "acme/api"},
                    "head_commit": {"message": "ship"}, "sender": {"login": "octocat"}}),
        )
        .await;
    assert_eq!(code, 202);
    let dep = poll("push deployment", Duration::from_secs(60), || {
        latest_deployment(&api, &rid)
    })
    .await;
    // A second push while the first deploy is still running waits for it
    // (no conflict) and then deploys its own commit.
    let (code, _, _) = hook
        .send(
            "push",
            &json!({"ref": "refs/heads/main", "after": pr_sha, "deleted": false,
                    "installation": {"id": 77}, "repository": {"id": 501, "full_name": "acme/api"},
                    "head_commit": {"message": "next"}, "sender": {"login": "octocat"}}),
        )
        .await;
    assert_eq!(code, 202);
    let d = wait_deployment(&api, &dep).await;
    let log = logs(&api, &dep).await;
    assert_eq!(d["deployment"]["state"], "succeeded", "{d}\n{log}");
    assert_eq!(d["deployment"]["commit"], main_sha.as_str());
    assert!(
        !log.contains(mock_token),
        "the token leaked into the build log"
    );
    {
        let seen = mock.seen.lock().unwrap();
        assert!(
            seen.token_requests
                .iter()
                .any(|b| b["repository_ids"] == json!([501])
                    && b["permissions"]["contents"] == "read"),
            "{:?}",
            seen.token_requests
        );
    }
    let second = poll(
        "the waiting push's deployment",
        Duration::from_secs(120),
        || async {
            let id = latest_deployment(&api, &rid).await?;
            (id != dep).then_some(id)
        },
    )
    .await;
    let d2 = wait_deployment(&api, &second).await;
    assert_eq!(d2["deployment"]["state"], "succeeded", "{d2}");
    assert_eq!(d2["deployment"]["commit"], pr_sha.as_str());
    let m = mock.clone();
    let sha = main_sha.clone();
    wait_for("success status", Duration::from_secs(30), || async {
        m.seen
            .lock()
            .unwrap()
            .statuses
            .iter()
            .any(|(_, s, b)| *s == sha && b["state"] == "success")
    })
    .await;

    // Pull request → preview environment from refs/pull/1/head.
    expect(
        &api.put(
            &format!("/api/v1/environments/{env_id}/github/preview-settings"),
            json!({"enabled": true}),
        )
        .await,
        200,
    );
    let pr = |action: &str| {
        json!({"action": action, "number": 1, "installation": {"id": 77},
               "repository": {"id": 501, "full_name": "acme/api"},
               "pull_request": {"number": 1, "title": "Greeting", "merged": false,
                   "head": {"sha": pr_sha, "ref": "feature", "repo": {"id": 501}},
                   "base": {"ref": "main", "repo": {"id": 501}}},
               "sender": {"login": "octocat"}})
    };
    assert_eq!(hook.send("pull_request", &pr("opened")).await.0, 202);
    let preview_env = poll("preview environment", Duration::from_secs(60), || async {
        let l = expect(
            &api.get(&format!("/api/v1/projects/{project_id}/environments"))
                .await,
            200,
        );
        l["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| {
                e["slug"]
                    == kubeify_server::github::preview::preview_slug(1, "production", 501).as_str()
            })
            .and_then(|e| e["id"].as_str().map(str::to_owned))
    })
    .await;
    let pres = expect(
        &api.get(&format!("/api/v1/environments/{preview_env}/resources"))
            .await,
        200,
    );
    let prid = pres["items"][0]["id"].as_str().unwrap().to_owned();
    let pdep = poll("preview deployment", Duration::from_secs(60), || {
        latest_deployment(&api, &prid)
    })
    .await;
    let pd = wait_deployment(&api, &pdep).await;
    assert_eq!(
        pd["deployment"]["state"],
        "succeeded",
        "{pd}\n{}",
        logs(&api, &pdep).await
    );
    assert_eq!(pd["deployment"]["commit"], pr_sha.as_str());
    let m = mock.clone();
    wait_for("Ready comment", Duration::from_secs(60), || async {
        let s = m.seen.lock().unwrap();
        s.comments
            .iter()
            .any(|(_, n, b)| *n == 1 && b.contains("**Ready**"))
            || s.comment_edits.iter().any(|(_, b)| b.contains("**Ready**"))
    })
    .await;
    {
        let s = mock.seen.lock().unwrap();
        let body = s
            .comment_edits
            .iter()
            .rev()
            .map(|(_, b)| b.clone())
            .chain(s.comments.iter().map(|(_, _, b)| b.clone()))
            .find(|b| b.contains("**Ready**"))
            .unwrap();
        assert!(body.contains("http://"), "{body}");
    }

    // Close → the preview's containers go away.
    assert_eq!(hook.send("pull_request", &pr("closed")).await.0, 202);
    wait_for(
        "preview containers removed",
        Duration::from_secs(120),
        || async {
            let out = dind
                .docker(&[
                    "ps",
                    "-aq",
                    "--filter",
                    &format!("label=kubeify.resource={prid}"),
                ])
                .1;
            out.trim().is_empty()
        },
    )
    .await;

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
}
