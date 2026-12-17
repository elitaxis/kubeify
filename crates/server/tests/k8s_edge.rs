//! Kubernetes edge end to end (Phase 6, finishing work), against throwaway
//! k3s clusters in Docker (nothing touches the host):
//!
//! 1. `managed_registry_pulls_on_cluster_nodes`: a Dockerfile app is built
//!    by the in-process agent on a throwaway Engine (Docker-in-Docker),
//!    pushed to the managed registry there and deployed to a k3s cluster
//!    whose node holds the cluster's node credential in `registries.yaml`:
//!    containerd exchanges it at `/registry/token` and the pod pulls the
//!    image. A second cluster's node (its own credential, nothing bound)
//!    cannot pull it: the token it gets carries no access and the registry
//!    refuses the pull. A deleted cluster's credential stops working.
//! 2. `cluster_http01_certificates_delivered_as_secrets`: a name routed only
//!    in a cluster gets a certificate from Pebble via HTTP-01 through the
//!    cluster's Traefik (serving only Kubeify's ingress class) and the
//!    agent's relay; the certificate arrives as a TLS Secret, HTTPS through
//!    the cluster validates against Pebble's root, a renewal is delivered
//!    again and removing the domain removes the Secret.
//!
//! Containers are named `kubeify-p6e-*` and removed at the end; images come
//! from `mirror.gcr.io` / ghcr.io (pinned).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use k8s_openapi::api::core::v1::{Event, Pod, Secret};
use kube::api::{Api, ListParams, PostParams};
use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::cluster::ClusterId;
use kubeify_core::cluster::k3s::{RegistryConfig, RegistryLogin};
use kubeify_core::{EnvironmentId, Error as CoreError, ResourceId};
use kubeify_db::testing::TestDatabase;
use kubeify_server::k8s::labels as l;
use kubeify_server::k8s::{ClusterAccess, ClusterTarget, EnvironmentTarget};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use common::ports::free_port;
use common::{Api as Http, expect};

const K3S_IMAGE: &str = "mirror.gcr.io/rancher/k3s:v1.36.6-k3s1@sha256:88d3fac10eb4a429d3c5275f4868fe4b13620f6bbca5bdb5dca0627ac76ae2a0";
const BUSYBOX: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
const DIND: &str = "mirror.gcr.io/library/docker:29-dind";
const ALPINE: &str = "mirror.gcr.io/library/alpine:3.22";
const PEBBLE: &str = "ghcr.io/letsencrypt/pebble@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b";
const CHALLTESTSRV: &str = "ghcr.io/letsencrypt/pebble-challtestsrv@sha256:c6ea5f6193517b3c7a02431b928234caf9db29a7a8abca4c0b337403468b650d";
const ZONE: &str = "kp6e.example.com";

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_owned(),
    )
}

fn must(args: &[&str]) -> String {
    let (ok, out) = docker(args);
    assert!(ok, "docker {args:?}: {out}");
    out
}

fn published(container: &str, port: &str) -> u16 {
    let out = must(&["port", container, port]);
    out.lines()
        .find_map(|l| l.rsplit(':').next()?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no published port for {container} {port}: {out}"))
}

fn ip_on(container: &str, net: &str) -> String {
    must(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}"),
        container,
    ])
}

/// Removes containers and networks at the end.
struct Cleanup(Mutex<Vec<String>>, Vec<String>);
impl Cleanup {
    fn add(&self, c: &str) {
        self.0.lock().unwrap().push(c.to_owned());
    }
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in self.0.lock().unwrap().iter() {
            let _ = docker(&["rm", "-f", "-v", c]);
        }
        for n in &self.1 {
            common::docker::remove_network(n);
        }
    }
}

/// A certificate for `host` from a throwaway root: (chain, key, root).
fn instance_certificate(host: &str) -> (String, String, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.distinguished_name
        .push(DnType::CommonName, "Instance Test Root");
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = rp.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(rp, &root_key);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut lp = CertificateParams::new(vec![host.to_owned()]).unwrap();
    let now = time::OffsetDateTime::now_utc();
    lp.not_before = now - time::Duration::days(1);
    lp.not_after = now + time::Duration::days(60);
    let leaf = lp.signed_by(&key, &issuer).unwrap();
    (leaf.pem(), key.serialize_pem(), root.pem())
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

/// An address of this host that containers on `net` reach `port` at
/// (Docker Desktop's `host.docker.internal`, else one of the host's own
/// addresses). Serves `/healthz` there while probing.
async fn container_reachable_host(net: &str, port: u16) -> String {
    let l = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .unwrap();
    let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
    let stop = CancellationToken::new();
    let s = stop.clone();
    let task = tokio::spawn(async move {
        axum::serve(l, app)
            .with_graceful_shutdown(s.cancelled_owned())
            .await
            .unwrap();
    });
    let out = Command::new("hostname")
        .arg("-I")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut candidates = vec!["host.docker.internal".to_owned()];
    candidates.extend(
        out.split_whitespace()
            .filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
            .map(str::to_owned),
    );
    let mut found = None;
    // Docker Desktop's forwarding is sometimes slow to pick up a new
    // listener: a few rounds.
    'rounds: for _ in 0..4 {
        for c in &candidates {
            let (ok, _) = docker(&[
                "run",
                "--rm",
                "--network",
                net,
                kubeify_server::config::DEFAULT_PROBE_IMAGE,
                "wget",
                "-q",
                "-T",
                "3",
                "-O",
                "/dev/null",
                &format!("http://{c}:{port}/healthz"),
            ]);
            if ok {
                found = Some(c.clone());
                break 'rounds;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    stop.cancel();
    task.await.unwrap();
    found.unwrap_or_else(|| panic!("no address of this host is reachable from {net}"))
}

/// `name` as an IPv4 address as containers on `net` resolve it
/// (EndpointSlices take addresses, not names).
fn resolve_in(net: &str, name: &str) -> String {
    if name.parse::<std::net::IpAddr>().is_ok() {
        return name.to_owned();
    }
    let out = must(&[
        "run",
        "--rm",
        "--network",
        net,
        kubeify_server::config::DEFAULT_PROBE_IMAGE,
        "nslookup",
        name,
    ]);
    out.lines()
        .skip_while(|l| !l.contains(name))
        .filter_map(|l| l.trim().strip_prefix("Address:"))
        .map(str::trim)
        .find(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
        .unwrap_or_else(|| panic!("cannot resolve {name} on {net}: {out}"))
        .to_owned()
}

/// The two tests run one after the other (each starts clusters, an Engine
/// or a CA; together they overload Docker Desktop's host forwarding).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// A single-node k3s on a test network.
struct K3s {
    kubeconfig: String,
}

impl K3s {
    /// Starts k3s with `files` (host path → container path) mounted
    /// read-only, and `extra` server arguments.
    fn start(name: &str, net: &str, files: &[(&Path, &str)], extra: &[&str]) {
        let mut args: Vec<String> = [
            "run",
            "-d",
            "--privileged",
            "--name",
            name,
            "--network",
            net,
            "--label",
            "dev.kubeify.test=p6-edge",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var/run",
            "-p",
            "127.0.0.1::6443",
            "-p",
            "127.0.0.1::443",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for (host, inside) in files {
            args.push("-v".into());
            args.push(format!("{}:{inside}:ro", host.display()));
        }
        args.push(K3S_IMAGE.into());
        args.push("server".into());
        args.push("--tls-san=127.0.0.1".into());
        args.push(format!("--node-name={name}"));
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        must(&refs);
    }

    async fn ready(name: &str, traefik: bool) -> Self {
        let api_port = published(name, "6443/tcp");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        loop {
            let node = docker(&["exec", name, "kubectl", "get", "nodes", "--no-headers"])
                .1
                .contains(" Ready");
            let tr = !traefik
                || docker(&[
                    "exec",
                    name,
                    "kubectl",
                    "-n",
                    "kube-system",
                    "get",
                    "deploy",
                    "traefik",
                    "-o",
                    "jsonpath={.status.availableReplicas}",
                ])
                .1 == "1";
            // Pods in `default` need its ServiceAccount, which the
            // controller-manager creates after startup.
            let sa = docker(&[
                "exec",
                name,
                "kubectl",
                "-n",
                "default",
                "get",
                "serviceaccount",
                "default",
            ])
            .0;
            if node && tr && sa {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "k3s {name} did not come up: {}",
                docker(&["logs", "--tail", "40", name]).1
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let kubeconfig = must(&["exec", name, "cat", "/etc/rancher/k3s/k3s.yaml"]).replace(
            "https://127.0.0.1:6443",
            &format!("https://127.0.0.1:{api_port}"),
        );
        Self { kubeconfig }
    }

    async fn client(&self) -> kube::Client {
        let kc = kube::config::Kubeconfig::from_yaml(&self.kubeconfig).unwrap();
        let cfg =
            kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
                .await
                .unwrap();
        kube::Client::try_from(cfg).unwrap()
    }
}

/// Test cluster access: environments bound by the test.
#[derive(Debug)]
struct TestAccess {
    kubeconfig: String,
    target: ClusterTarget,
    bound: Mutex<HashMap<EnvironmentId, String>>,
}

#[async_trait]
impl ClusterAccess for TestAccess {
    async fn environment_target(
        &self,
        env: EnvironmentId,
    ) -> Result<Option<EnvironmentTarget>, CoreError> {
        Ok(self
            .bound
            .lock()
            .unwrap()
            .get(&env)
            .map(|ns| EnvironmentTarget {
                cluster: self.target.clone(),
                namespace: ns.clone(),
            }))
    }

    async fn client(&self, _cluster: Uuid) -> Result<kube::Client, CoreError> {
        let kc =
            kube::config::Kubeconfig::from_yaml(&self.kubeconfig).map_err(CoreError::internal)?;
        let cfg =
            kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
                .await
                .map_err(CoreError::internal)?;
        kube::Client::try_from(cfg).map_err(CoreError::internal)
    }

    async fn clusters(&self) -> Result<Vec<ClusterTarget>, CoreError> {
        Ok(vec![self.target.clone()])
    }
}

/// A `clusters` row (provisioned k3s; no credentials, so the clusters
/// leader leaves it alone) and, optionally, an environment bound to it.
async fn cluster_row(db: &TestDatabase, name: &str, env: Option<(Uuid, &str)>) -> ClusterId {
    let id = ClusterId::from_uuid(Uuid::now_v7());
    sqlx::query(
        "INSERT INTO clusters (id, name, kind, status, api_url, load_balancer)
         VALUES ($1, $2, 'k3s', 'ready', 'https://127.0.0.1:6443', 'servicelb')",
    )
    .bind(id.as_uuid())
    .bind(name)
    .execute(&db.pool)
    .await
    .unwrap();
    if let Some((env, ns)) = env {
        sqlx::query(
            "UPDATE environments SET cluster_id = $1, cluster_namespace = $2 WHERE id = $3",
        )
        .bind(id.as_uuid())
        .bind(ns)
        .bind(env)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    id
}

async fn wait_deployment(api: &Http, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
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

async fn logs(api: &Http, id: &str) -> String {
    let l = expect(
        &api.get(&format!("/api/v1/deployments/{id}/logs?limit=5000"))
            .await,
        200,
    );
    l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["line"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

async fn deploy_ok(api: &Http, rid: &str) -> Value {
    let d = expect(
        &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let id = d["id"].as_str().unwrap().to_owned();
    let d = wait_deployment(api, &id).await;
    assert_eq!(
        d["state"],
        "succeeded",
        "deploy failed: {d}\n{}",
        logs(api, &id).await
    );
    d
}

/// A bare Git repository with a Dockerfile app.
fn make_repo(dir: &Path) {
    let work = dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args([&["-C", work.to_str().unwrap()], args].concat())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@kubeify.invalid"]);
    git(&["config", "user.name", "test"]);
    std::fs::write(
        work.join("Dockerfile"),
        format!(
            "FROM {BUSYBOX}\n\
             RUN mkdir -p /www && echo built-by-kubeify > /www/index.html\n\
             EXPOSE 8080\n\
             CMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n"
        ),
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "app"]);
    let out = Command::new("git")
        .args([
            "clone",
            "-q",
            "--bare",
            work.to_str().unwrap(),
            dir.join("app.git").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
}

/// `application/x-www-form-urlencoded`.
fn form(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The JWT payload of a registry token.
fn jwt_claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap()
}

async fn token_audits(db: &TestDatabase) -> Vec<(Option<String>, Value)> {
    sqlx::query_as(
        "SELECT target_id, metadata FROM audit_log WHERE action = 'registry.token.issue'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_registry_pulls_on_cluster_nodes() {
    let _serial = SERIAL.lock().await;
    if Command::new("docker").arg("version").output().is_err()
        || Command::new("git").arg("--version").output().is_err()
    {
        eprintln!("docker or git CLI unavailable; skipping");
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sfx = Uuid::now_v7().simple().to_string()[24..].to_owned();
    let net = format!("kubeify-p6e-net-{sfx}");
    must(&["network", "create", &net]);
    let cleanup = Cleanup(Mutex::new(Vec::new()), vec![net.clone()]);
    let tmp = tempfile::tempdir().unwrap();
    make_repo(tmp.path());
    let certs = tmp.path().join("certs.d");
    std::fs::create_dir_all(&certs).unwrap();

    // The throwaway Engine (builds, the managed registry) on the test
    // network, so the k3s nodes reach the registry at its address.
    let dind = format!("kubeify-p6e-dind-{sfx}");
    cleanup.add(&dind);
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--privileged",
        "--name",
        &dind,
        "--network",
        &net,
        "-e",
        "DOCKER_TLS_CERTDIR=",
        "-p",
        "127.0.0.1::2375",
        "-v",
        &format!("{}:/etc/docker/certs.d", certs.display()),
        DIND,
        "--host=tcp://0.0.0.0:2375",
        "--host=unix:///var/run/docker.sock",
    ]);
    if !ok {
        eprintln!("cannot start a privileged Docker-in-Docker container ({out}); skipping");
        return;
    }
    let dind_host = format!("tcp://127.0.0.1:{}", published(&dind, "2375/tcp"));
    let dind_ip = ip_on(&dind, &net);
    let in_dind = |args: &[&str]| {
        let mut a = vec!["-H", dind_host.as_str()];
        a.extend_from_slice(args);
        docker(&a)
    };
    wait_for("the throwaway Engine", Duration::from_secs(60), || async {
        in_dind(&["version"]).0
    })
    .await;

    // The control plane: listens on every address so the k3s nodes reach
    // its token endpoint (the realm), as they would through the mesh.
    let http_port = free_port();
    let host_addr = container_reachable_host(&net, http_port).await;
    let realm = format!("http://{host_addr}:{http_port}/registry/token");
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let (enroll, ctl) = (free_port(), free_port());
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            ("KUBEIFY_SERVER_LISTEN", &format!("0.0.0.0:{http_port}")),
            ("KUBEIFY_SERVER_ALLOW_PUBLIC_BIND", "true"),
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
            ("KUBEIFY_DEPLOY_ROLLOUT_TIMEOUT", "240s"),
            ("KUBEIFY_DEPLOY_REGISTRY_BIND", &dind_ip),
            ("KUBEIFY_DEPLOY_REGISTRY_TOKEN_REALM", &realm),
        ],
    )
    .await;
    let api = Http::new(&s, Some(&owner));
    let state = s.state();

    // The build server (its Engine is the throwaway one) also runs the
    // managed registry.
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
    cfg.docker_socket = dind_host.clone();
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
    let address = kubeify_server::deploy::registry::ensure(state)
        .await
        .unwrap();
    assert_eq!(address, format!("{dind_ip}:8447"));
    let reg_cfg = in_dind(&[
        "exec",
        "kubeify-registry",
        "cat",
        "/etc/distribution/config.yml",
    ])
    .1;
    assert!(
        reg_cfg.contains(&realm),
        "the realm is the token endpoint: {reg_cfg}"
    );

    // The Git server inside the Engine.
    let (ok, out) = in_dind(&["pull", "-q", ALPINE]);
    assert!(ok, "{out}");
    let (ok, out) = in_dind(&[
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
    assert!(ok, "{out}");
    let (ok, out) = in_dind(&[
        "cp",
        tmp.path().join("app.git").to_str().unwrap(),
        "gitsrv:/srv/app.git",
    ]);
    assert!(ok, "{out}");
    assert!(in_dind(&["start", "gitsrv"]).0);
    wait_for("the Git server", Duration::from_secs(120), || async {
        in_dind(&["logs", "gitsrv"]).1.contains("Server listening")
    })
    .await;

    // Two provisioned clusters: A runs the environment, B has nothing
    // bound. Each node gets its cluster's registries.yaml (credential + CA)
    // as `K3sInstall` writes it.
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Pulls", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env: Uuid = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let ns = format!("pulls-production-{}", &sfx[..6]);
    let cluster_a = cluster_row(&db, &format!("p6e-a-{sfx}"), Some((env, &ns))).await;
    let cluster_b = cluster_row(&db, &format!("p6e-b-{sfx}"), None).await;
    let mut nodes = Vec::new();
    for (label, cluster) in [("a", cluster_a), ("b", cluster_b)] {
        let nr = kubeify_server::clusters::registry::node_registry(state, cluster)
            .await
            .unwrap();
        assert_eq!(nr.cas.len(), 1);
        assert_eq!(nr.auths[0].host, address);
        let cdir = tmp.path().join(format!("k3s-{label}"));
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::write(cdir.join("ca.pem"), &nr.cas[0].ca_pem).unwrap();
        let mut rc = RegistryConfig::default();
        rc.mirrors
            .insert("docker.io".into(), vec!["https://mirror.gcr.io".into()]);
        rc.ca_files.insert(
            address.clone(),
            "/etc/rancher/k3s/kubeify-registry.pem".into(),
        );
        rc.auths.insert(
            address.clone(),
            RegistryLogin {
                username: nr.auths[0].username.clone(),
                password: nr.auths[0].password.clone(),
            },
        );
        std::fs::write(cdir.join("registries.yaml"), rc.render()).unwrap();
        nodes.push((cdir, nr.auths[0].clone()));
    }
    assert_ne!(nodes[0].1.username, nodes[1].1.username);
    let names: Vec<String> = ["a", "b"]
        .iter()
        .map(|l| format!("kubeify-p6e-k3s{l}-{sfx}"))
        .collect();
    for ((cdir, _), name) in nodes.iter().zip(&names) {
        cleanup.add(name);
        K3s::start(
            name,
            &net,
            &[
                (
                    &cdir.join("registries.yaml"),
                    "/etc/rancher/k3s/registries.yaml",
                ),
                (
                    &cdir.join("ca.pem"),
                    "/etc/rancher/k3s/kubeify-registry.pem",
                ),
            ],
            &["--disable=traefik,servicelb,metrics-server,local-storage"],
        );
    }
    let k3s_a = K3s::ready(&names[0], false).await;
    let k3s_b = K3s::ready(&names[1], false).await;
    state.k8s.install_access(Arc::new(TestAccess {
        kubeconfig: k3s_a.kubeconfig.clone(),
        target: ClusterTarget {
            provisioned: true,
            ..ClusterTarget::k3s(cluster_a.as_uuid())
        },
        bound: Mutex::new([(EnvironmentId::from_uuid(env), ns.clone())].into()),
    }));

    // A Dockerfile app, built on the agent's server, pushed to the managed
    // registry and deployed to cluster A: its node pulls with the node
    // credential.
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "hello", "slug": "hello", "kind": "app",
                   "spec": {"source": {"type": "dockerfile",
                                       "repository": {"type": "git",
                                                      "url": format!("ssh://git@{dind_ip}:2222/srv/app.git"),
                                                      "ref": "main"}},
                            "ports": [{"container_port": 8080}],
                            "health_check": {"probe": {"type": "http", "port": 8080, "path": "/"},
                                             "interval_seconds": 2, "timeout_seconds": 2, "retries": 3},
                            "build": {"server_id": server_id, "allow_app_server": true,
                                      "timeout_seconds": 900}}}),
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
    assert!(
        in_dind(&[
            "exec",
            "gitsrv",
            "sh",
            "-c",
            &format!("echo '{key}' >> /home/git/.ssh/authorized_keys"),
        ])
        .0
    );
    let d = deploy_ok(&api, &rid).await;
    let image = d["image_digest"].as_str().unwrap().to_owned();
    assert!(
        image.starts_with(&format!("{address}/{}/", org.simple())),
        "{image}"
    );
    let kube_a = k3s_a.client().await;
    let pods: Api<Pod> = Api::namespaced(kube_a.clone(), &ns);
    let running = pods
        .list(&ListParams::default().labels("kubeify.dev/workload=hello"))
        .await
        .unwrap()
        .items;
    assert!(!running.is_empty());
    let spec = running[0].spec.clone().unwrap();
    assert_eq!(spec.containers[0].image.as_deref(), Some(image.as_str()));
    assert!(
        spec.image_pull_secrets.as_ref().is_none_or(Vec::is_empty),
        "no pull Secret: the node credential pulls"
    );
    // `<address>/<org>/<resource>[:tag]@sha256:…` → `<org>/<resource>`.
    let named = image.split('@').next().unwrap().split_once('/').unwrap().1;
    let repo = match named.rsplit_once(':') {
        Some((r, tag)) if !tag.contains('/') => r.to_owned(),
        _ => named.to_owned(),
    };
    let issued = token_audits(&db).await;
    assert!(
        issued.iter().any(
            |(t, m)| t.as_deref() == Some(cluster_a.to_string().as_str())
                && m["granted"].as_array().unwrap().contains(&json!(repo))
        ),
        "{issued:?}"
    );

    // Cluster B's node cannot pull it: its credential's token carries no
    // access to A's repository and the registry refuses the pull.
    let kube_b = k3s_b.client().await;
    let pods_b: Api<Pod> = Api::namespaced(kube_b.clone(), "default");
    pods_b
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "steal"},
                "spec": {"containers": [{"name": "c", "image": image}]}
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let events: Api<Event> = Api::namespaced(kube_b.clone(), "default");
    let last = Arc::new(Mutex::new(String::new()));
    wait_for(
        "cluster B's pull to be refused",
        Duration::from_secs(120),
        || {
            let (pods_b, events, last) = (pods_b.clone(), events.clone(), last.clone());
            async move {
                let p = pods_b.get("steal").await.unwrap();
                let waiting = p
                    .status
                    .and_then(|s| s.container_statuses)
                    .and_then(|c| c.first().and_then(|c| c.state.clone()))
                    .and_then(|s| s.waiting)
                    .and_then(|w| w.reason)
                    .unwrap_or_default();
                let msgs: Vec<String> = events
                    .list(&ListParams::default().fields("involvedObject.name=steal"))
                    .await
                    .unwrap()
                    .items
                    .into_iter()
                    .filter_map(|e| e.message)
                    .collect();
                *last.lock().unwrap() = format!("{waiting}: {msgs:?}");
                matches!(waiting.as_str(), "ErrImagePull" | "ImagePullBackOff")
                    && msgs.iter().any(|m| {
                        let m = m.to_ascii_lowercase();
                        m.contains("unauthorized")
                            || m.contains("insufficient_scope")
                            || m.contains("denied")
                            || m.contains("403")
                            || m.contains("401")
                    })
            }
        },
    )
    .await;
    eprintln!("cluster B: {}", last.lock().unwrap());
    let refused = token_audits(&db).await;
    assert!(
        refused.iter().any(
            |(t, m)| t.as_deref() == Some(cluster_b.to_string().as_str())
                && m["granted"].as_array().unwrap().is_empty()
                && m["refused"].to_string().contains(&repo)
        ),
        "{refused:?}"
    );

    // The token endpoint directly: B's credential gets an empty token for
    // A's repository; A's gets a pull-only token; a wrong password and an
    // unknown user get 401; push is never granted.
    let http = reqwest::Client::new();
    let ask = |user: &str, pass: &str, scope: &str| {
        let http = http.clone();
        let url = format!(
            "http://127.0.0.1:{http_port}/registry/token?service=kubeify-registry&scope={scope}"
        );
        let (user, pass) = (user.to_owned(), pass.to_owned());
        async move {
            let r = http
                .get(url)
                .basic_auth(user, Some(pass))
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let scope = format!("repository:{repo}:pull,push");
    let (a_auth, b_auth) = (&nodes[0].1, &nodes[1].1);
    let (st, v) = ask(&b_auth.username, &b_auth.password, &scope).await;
    assert_eq!(st, 200);
    assert_eq!(
        jwt_claims(v["token"].as_str().unwrap())["access"],
        json!([])
    );
    let (st, v) = ask(&a_auth.username, &a_auth.password, &scope).await;
    assert_eq!(st, 200);
    let c = jwt_claims(v["token"].as_str().unwrap());
    assert_eq!(
        c["access"],
        json!([{"type": "repository", "name": repo, "actions": ["pull"]}])
    );
    assert_eq!(c["sub"], format!("cluster:{cluster_a}"));
    assert!(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap() <= 300);
    assert_eq!(ask(&a_auth.username, "wrong", &scope).await.0, 401);
    assert_eq!(ask("kc-nobody", "x", &scope).await.0, 401);
    // The OAuth form (containerd's first attempt) works the same.
    let r = http
        .post(format!("http://127.0.0.1:{http_port}/registry/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("grant_type", "password"),
            ("username", a_auth.username.as_str()),
            ("password", a_auth.password.as_str()),
            ("service", "kubeify-registry"),
            ("scope", &format!("repository:{repo}:pull")),
            ("client_id", "containerd-client"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(
        jwt_claims(v["access_token"].as_str().unwrap())["access"][0]["actions"],
        json!(["pull"])
    );

    // A rotation keeps the previous credential working until the nodes
    // have the new one; deleting the cluster revokes every credential.
    kubeify_server::clusters::registry::rotate(state, cluster_b)
        .await
        .unwrap();
    assert_eq!(ask(&b_auth.username, &b_auth.password, &scope).await.0, 200);
    kubeify_db::clusters::mark_deleted(&db.pool, cluster_b)
        .await
        .unwrap();
    assert_eq!(ask(&b_auth.username, &b_auth.password, &scope).await.0, 401);
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cluster_registry_credentials WHERE cluster_id = $1",
    )
    .bind(cluster_b.as_uuid())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);

    stop.cancel();
    let _ = agent.await;
    drop(cleanup);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_http01_certificates_delivered_as_secrets() {
    let _serial = SERIAL.lock().await;
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let sfx = Uuid::now_v7().simple().to_string()[24..].to_owned();
    let net = format!("kubeify-p6e-anet-{sfx}");
    must(&["network", "create", &net]);
    let cleanup = Cleanup(Mutex::new(Vec::new()), vec![net.clone()]);
    let tmp = tempfile::tempdir().unwrap();
    let (chall, pebble, k3s_name) = (
        format!("kubeify-p6e-chall-{sfx}"),
        format!("kubeify-p6e-pebble-{sfx}"),
        format!("kubeify-p6e-k3sacme-{sfx}"),
    );
    for c in [&chall, &pebble, &k3s_name] {
        cleanup.add(c);
    }

    // k3s with its bundled Traefik standing in for Kubeify's: it serves
    // only Kubeify's ingress class (as Kubeify's Traefik does), so the
    // rendered routes and the HTTP-01 route must carry it.
    let helm = tmp.path().join("traefik-config.yaml");
    std::fs::write(
        &helm,
        "apiVersion: helm.cattle.io/v1\nkind: HelmChartConfig\nmetadata:\n  name: traefik\n  namespace: kube-system\nspec:\n  valuesContent: |-\n    providers:\n      kubernetesCRD:\n        ingressClass: kubeify\n",
    )
    .unwrap();
    let reg = tmp.path().join("registries.yaml");
    std::fs::write(
        &reg,
        "mirrors:\n  docker.io:\n    endpoint:\n      - \"https://mirror.gcr.io\"\n",
    )
    .unwrap();
    K3s::start(
        &k3s_name,
        &net,
        &[
            (&reg, "/etc/rancher/k3s/registries.yaml"),
            (
                &helm,
                "/var/lib/rancher/k3s/server/manifests/traefik-config.yaml",
            ),
        ],
        &["--disable=metrics-server"],
    );

    // challtestsrv (Pebble's DNS) and Pebble validating HTTP-01 on port 80.
    must(&[
        "run",
        "-d",
        "--name",
        &chall,
        "--network",
        &net,
        "-p",
        "127.0.0.1::8055/tcp",
        CHALLTESTSRV,
        "-defaultIPv4",
        "",
        "-defaultIPv6",
        "",
        "-http01",
        "",
        "-https01",
        "",
        "-tlsalpn01",
        "",
        "-doh",
        "",
        "-dns01",
        ":8053",
        "-management",
        ":8055",
    ]);
    let chall_mgmt = format!("http://127.0.0.1:{}", published(&chall, "8055/tcp"));
    must(&[
        "create",
        "--name",
        &pebble,
        "--network",
        &net,
        "-e",
        "PEBBLE_VA_NOSLEEP=1",
        "-e",
        "PEBBLE_WFE_NONCEREJECT=0",
        "-p",
        "127.0.0.1::14000/tcp",
        "-p",
        "127.0.0.1::15000/tcp",
        PEBBLE,
        "-config",
        "/test/config/pebble-config.json",
        "-dnsserver",
        &format!("{chall}:8053"),
    ]);
    let pcfg = tmp.path().join("pebble-config.json");
    must(&[
        "cp",
        &format!("{pebble}:/test/config/pebble-config.json"),
        &pcfg.display().to_string(),
    ]);
    let mut pc: Value = serde_json::from_slice(&std::fs::read(&pcfg).unwrap()).unwrap();
    pc["pebble"]["httpPort"] = json!(80);
    std::fs::write(&pcfg, serde_json::to_vec_pretty(&pc).unwrap()).unwrap();
    must(&[
        "cp",
        &pcfg.display().to_string(),
        &format!("{pebble}:/test/config/pebble-config.json"),
    ]);
    must(&["start", &pebble]);
    let acme_port = published(&pebble, "14000/tcp");
    let mgmt_port = published(&pebble, "15000/tcp");
    let minica = tmp.path().join("pebble.minica.pem");
    must(&[
        "cp",
        &format!("{pebble}:/test/certs/pebble.minica.pem"),
        &minica.display().to_string(),
    ]);
    let minica_pem = std::fs::read(&minica).unwrap();
    let pebble_http = reqwest::Client::builder()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(&minica_pem).unwrap())
        .build()
        .unwrap();
    wait_for("Pebble", Duration::from_secs(30), || async {
        pebble_http
            .get(format!("https://127.0.0.1:{acme_port}/dir"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    })
    .await;

    // The node's HTTP-01 relay (the agent's, in process), reachable from
    // the cluster's Traefik; it forwards to the control plane.
    let relay_port = free_port();
    let host_addr = resolve_in(&net, &container_reachable_host(&net, relay_port).await);
    let http_port = free_port();
    let relay = tokio::net::TcpListener::bind(("0.0.0.0", relay_port))
        .await
        .unwrap();
    let relay_stop = CancellationToken::new();
    tokio::spawn(kubeify_agent::acme_relay::serve_on(
        relay,
        vec![format!("127.0.0.1:{http_port}").parse().unwrap()],
        relay_stop.clone(),
    ));

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let (enroll, ctl) = (free_port(), free_port());
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            ("KUBEIFY_SERVER_LISTEN", &format!("127.0.0.1:{http_port}")),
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
            ("KUBEIFY_DEPLOY_ROLLOUT_TIMEOUT", "180s"),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1s"),
            // Every step below (route registered, Secret delivered,
            // TLSStore, re-delivery, pruning) waits for the next `k8s`
            // leader pass: six 60 s passes were most of this test's time.
            // Still long enough for Traefik to load the HTTP-01 route
            // before the pass that registers the names.
            ("KUBEIFY_CLUSTERS_RECONCILE_INTERVAL", "10s"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                &format!("https://127.0.0.1:{acme_port}/dir"),
            ),
            ("KUBEIFY_CERTS_ACME_CA_FILE", &minica.display().to_string()),
            (
                "KUBEIFY_CLUSTERS_ACME_UPSTREAMS",
                &format!("{host_addr}:{relay_port}"),
            ),
        ],
    )
    .await;
    let api = Http::new(&s, Some(&owner));
    let state = s.state();

    // A server for image pinning.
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
    let agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>> = tokio::spawn(
        control::run(p.clone(), Arc::new(NoMesh), None, timing(), stop.clone()),
    );
    wait_for("server online", Duration::from_secs(60), || async {
        let v = expect(&api.get(&format!("/api/v1/servers/{server_id}")).await, 200);
        v["status"] == "online" && v["facts"]["docker"]["state"] == "running"
    })
    .await;

    let k3s = K3s::ready(&k3s_name, true).await;
    let kube = k3s.client().await;
    let k3s_ip = ip_on(&k3s_name, &net);
    let tls_port = published(&k3s_name, "443/tcp");
    let host = format!("app.{ZONE}");
    reqwest::Client::new()
        .post(format!("{chall_mgmt}/add-a"))
        .json(&json!({"host": format!("{host}."), "addresses": [k3s_ip]}))
        .send()
        .await
        .unwrap();

    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Certs", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env: Uuid = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let ns = format!("certs-production-{}", &sfx[..6]);
    let cluster = cluster_row(&db, &format!("p6e-acme-{sfx}"), Some((env, &ns))).await;
    state.k8s.install_access(Arc::new(TestAccess {
        kubeconfig: k3s.kubeconfig.clone(),
        target: ClusterTarget {
            provisioned: true,
            ingress_class: Some("kubeify".into()),
            ..ClusterTarget::k3s(cluster.as_uuid())
        },
        bound: Mutex::new([(EnvironmentId::from_uuid(env), ns.clone())].into()),
    }));

    // An app with a domain routed only in the cluster.
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "web", "slug": "web", "kind": "app",
                   "spec": {"source": {"type": "image", "image": BUSYBOX},
                            "command": ["sh", "-c", "echo hello-tls > /tmp/index.html; exec httpd -f -p 8080 -h /tmp"],
                            "ports": [{"container_port": 8080}],
                            "health_check": {"probe": {"type": "http", "port": 8080, "path": "/"},
                                             "interval_seconds": 2, "timeout_seconds": 2, "retries": 2},
                            "stop_grace_seconds": 2}}),
        )
        .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    let dom = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/domains"),
            json!({"hostname": host, "target_port": 8080}),
        )
        .await,
        201,
    );
    let dom_id = dom["id"]
        .as_str()
        .or(dom["domain"]["id"].as_str())
        .unwrap()
        .to_owned();
    // A second domain made right after the first (same certificate: same
    // host, another path). Until 1.4.6 object names carried the first 8
    // hex digits of a domain's ID — for a UUIDv7 the top of its millisecond
    // timestamp — so both domains rendered one IngressRoute name and every
    // apply of the resource failed.
    let dom2 = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/domains"),
            json!({"hostname": host, "path_prefix": "/two", "target_port": 8080}),
        )
        .await,
        201,
    );
    let dom2_id: Uuid = dom2["id"]
        .as_str()
        .or(dom2["domain"]["id"].as_str())
        .unwrap()
        .parse()
        .unwrap();
    let dom1_id: Uuid = dom_id.parse().unwrap();
    if l::legacy_short_id(dom1_id) != l::legacy_short_id(dom2_id) {
        // Made across a ~65.5 s window boundary (rare): the names would
        // not have collided anyway; the checks below still hold.
        eprintln!("the two domain IDs straddle an ID window");
    }
    deploy_ok(&api, &rid).await;
    let ingress_routes: Api<kube::api::DynamicObject> = Api::namespaced_with(
        kube.clone(),
        &ns,
        &kube::core::ApiResource::from_gvk_with_plural(
            &kube::core::GroupVersionKind::gvk("traefik.io", "v1alpha1", "IngressRoute"),
            "ingressroutes",
        ),
    );
    let route_names = || {
        let ingress_routes = ingress_routes.clone();
        async move {
            ingress_routes
                .list(&ListParams::default().labels("app.kubernetes.io/managed-by=kubeify"))
                .await
                .unwrap()
                .items
                .into_iter()
                .filter_map(|o| o.metadata.name)
                .collect::<Vec<_>>()
        }
    };
    let (base1, base2) = (l::domain("web", dom1_id), l::domain("web", dom2_id));
    assert_ne!(base1, base2);
    let names = route_names().await;
    for want in [&base1, &base2] {
        assert!(names.contains(want), "{want} not in {names:?}");
    }
    let rid_typed = ResourceId::from_uuid(rid.parse().unwrap());

    // The HTTP-01 path through the cluster's Traefik reaches the
    // responder (its plain "not found" for an unknown token, not
    // Traefik's own 404 page).
    let probe = format!(
        "(printf 'GET /.well-known/acme-challenge/probe HTTP/1.0\\r\\nHost: {host}\\r\\n\\r\\n'; sleep 3) | nc -w 5 {k3s_ip} 80"
    );
    let last = Arc::new(Mutex::new(String::new()));
    wait_for(
        "the HTTP-01 route through the cluster",
        Duration::from_secs(180),
        || {
            let (probe, net, last) = (probe.clone(), net.clone(), last.clone());
            async move {
                let (_, out) = docker(&[
                    "run",
                    "--rm",
                    "--network",
                    &net,
                    kubeify_server::config::DEFAULT_PROBE_IMAGE,
                    "sh",
                    "-c",
                    &probe,
                ]);
                let ok = out.contains(" 404 ") && out.trim_end().ends_with("not found");
                *last.lock().unwrap() = out;
                ok
            }
        },
    )
    .await;

    // The reconciler registers the name; HTTP-01 through the cluster's
    // Traefik (the HTTP-01 route outranks the app's redirect) and the relay.
    let status = || {
        let api = api.clone();
        let url = format!("/api/v1/orgs/{org}/certificates/status?hostnames={host}");
        async move { expect(&api.get(&url).await, 200)["items"][0].clone() }
    };
    wait_for(
        "HTTP-01 issuance through the cluster",
        Duration::from_secs(240),
        || async {
            let i = status().await;
            assert_ne!(i["state"], "failed", "issuance failed: {i}");
            i["state"] == "valid"
        },
    )
    .await;
    let routed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tls_cluster_routed_hosts WHERE hostname = $1")
            .bind(&host)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(routed, 1);
    let cert_id = status().await["certificate"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let detail = expect(
        &api.get(&format!("/api/v1/certificates/{cert_id}")).await,
        200,
    );
    assert!(detail["issuer"].as_str().unwrap().contains("Pebble"));
    let fp1 = detail["fingerprint_sha256"].as_str().unwrap().to_owned();
    let routes: Api<kube::api::DynamicObject> = Api::namespaced_with(
        kube.clone(),
        "kube-system",
        &kube::core::ApiResource::from_gvk_with_plural(
            &kube::core::GroupVersionKind::gvk("traefik.io", "v1alpha1", "IngressRoute"),
            "ingressroutes",
        ),
    );
    let acme = routes.get("kubeify-acme-http01").await.unwrap();
    assert_eq!(
        acme.metadata.annotations.unwrap()["kubernetes.io/ingress.class"],
        "kubeify"
    );

    // Delivered as a TLS Secret in the environment's namespace; HTTPS
    // through the cluster validates against Pebble's root.
    let secrets: Api<Secret> = Api::namespaced(kube.clone(), &ns);
    let tls_secrets = || {
        let secrets = secrets.clone();
        async move {
            secrets
                .list(&ListParams::default().labels("app.kubernetes.io/managed-by=kubeify"))
                .await
                .unwrap()
                .items
                .into_iter()
                .filter(|s| s.type_.as_deref() == Some("kubernetes.io/tls"))
                .collect::<Vec<_>>()
        }
    };
    wait_for("the TLS Secret", Duration::from_secs(150), || async {
        !tls_secrets().await.is_empty()
    })
    .await;
    let root = pebble_http
        .get(format!("https://127.0.0.1:{mgmt_port}/roots/0"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let https = reqwest::Client::builder()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(root.as_bytes()).unwrap())
        .resolve(
            &host,
            std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://{host}:{tls_port}/");
    let last = Arc::new(Mutex::new(String::new()));
    wait_for("HTTPS through the cluster", Duration::from_secs(90), || {
        let (https, url, last) = (https.clone(), url.clone(), last.clone());
        async move {
            let got = match https.get(url).send().await {
                Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
                Ok(r) => format!("HTTP {}", r.status()),
                Err(e) => format!("{e:?}"),
            };
            let ok = got.trim() == "hello-tls";
            *last.lock().unwrap() = got;
            ok
        }
    })
    .await;

    // An instance-owned certificate (e.g. a preview wildcard) never enters
    // the tenant namespace: it is served from the ingress namespace through
    // Traefik's default TLSStore, by SNI (Phase 6 review).
    let host2 = format!("inst.{ZONE}");
    let (inst_chain, inst_key, inst_root) = instance_certificate(&host2);
    let inst = expect(
        &api.post(
            "/api/v1/instance/certificates/upload",
            json!({"name": "Instance", "chain_pem": inst_chain, "key_pem": inst_key}),
        )
        .await,
        201,
    );
    let inst_id: Uuid = inst["id"]
        .as_str()
        .or(inst["certificate"]["id"].as_str())
        .unwrap()
        .parse()
        .unwrap();
    // Upgrade from 1.4.5: the cluster still holds the domain's route and
    // TLS Secret under their old names (Kubeify's labels). The next pass
    // prunes them, and HTTPS keeps working on the new ones.
    let tls_name = l::tls_secret("web", cert_id.parse().unwrap());
    let legacy_tls = l::legacy_tls_secret("web", cert_id.parse().unwrap());
    let legacy_route = l::legacy_domain("web", dom1_id);
    let mut old_secret = secrets.get(&tls_name).await.unwrap();
    old_secret.metadata = kube::api::ObjectMeta {
        name: Some(legacy_tls.clone()),
        labels: old_secret.metadata.labels.clone(),
        ..kube::api::ObjectMeta::default()
    };
    secrets
        .create(&kube::api::PostParams::default(), &old_secret)
        .await
        .unwrap();
    let mut old_route = ingress_routes.get(&base1).await.unwrap();
    old_route.metadata = kube::api::ObjectMeta {
        name: Some(legacy_route.clone()),
        labels: old_route.metadata.labels.clone(),
        annotations: old_route.metadata.annotations.clone(),
        ..kube::api::ObjectMeta::default()
    };
    old_route.data["spec"]["tls"] = json!({"secretName": legacy_tls});
    ingress_routes
        .create(&kube::api::PostParams::default(), &old_route)
        .await
        .unwrap();
    wait_for(
        "the old-named route and Secret pruned",
        Duration::from_secs(90),
        || async {
            ingress_routes
                .get_opt(&legacy_route)
                .await
                .unwrap()
                .is_none()
                && secrets.get_opt(&legacy_tls).await.unwrap().is_none()
        },
    )
    .await;
    assert!(secrets.get_opt(&tls_name).await.unwrap().is_some());
    let names = route_names().await;
    for want in [&base1, &base2] {
        assert!(names.contains(want), "{want} not in {names:?}");
    }
    let got = https.get(&url).send().await.unwrap().text().await.unwrap();
    assert_eq!(got.trim(), "hello-tls");
    // Passes over the resource apply cleanly (no name clash).
    let w = kubeify_db::k8s::get(&db.pool, rid_typed)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(w.last_error, None);

    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/domains"),
            json!({"hostname": host2, "target_port": 8080}),
        )
        .await,
        201,
    );
    let inst_secret = format!("kubeify-instance-tls-{}", inst_id.simple());
    let stores: Api<kube::api::DynamicObject> = Api::namespaced_with(
        kube.clone(),
        "kube-system",
        &kube::core::ApiResource::from_gvk_with_plural(
            &kube::core::GroupVersionKind::gvk("traefik.io", "v1alpha1", "TLSStore"),
            "tlsstores",
        ),
    );
    wait_for(
        "the instance certificate in the TLSStore",
        Duration::from_secs(150),
        || async {
            stores.get_opt("default").await.unwrap().is_some_and(|s| {
                s.data["spec"]["certificates"]
                    .to_string()
                    .contains(&inst_secret)
            })
        },
    )
    .await;
    let sys_secrets: Api<Secret> = Api::namespaced(kube.clone(), "kube-system");
    assert!(sys_secrets.get_opt(&inst_secret).await.unwrap().is_some());
    let inst_https = reqwest::Client::builder()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(inst_root.as_bytes()).unwrap())
        .resolve(
            &host2,
            std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url2 = format!("https://{host2}:{tls_port}/");
    let last2 = Arc::new(Mutex::new(String::new()));
    wait_for(
        "HTTPS with the instance certificate",
        Duration::from_secs(90),
        || {
            let (c, url, last) = (inst_https.clone(), url2.clone(), last2.clone());
            async move {
                let got = match c.get(url).send().await {
                    Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
                    Ok(r) => format!("HTTP {}", r.status()),
                    Err(e) => format!("{e:?}"),
                };
                let ok = got.trim() == "hello-tls";
                *last.lock().unwrap() = got;
                ok
            }
        },
    )
    .await;
    // No Secret of the tenant namespace holds the instance key.
    let all_tenant = secrets.list(&ListParams::default()).await.unwrap().items;
    assert!(
        !all_tenant.iter().any(|s| s
            .data
            .as_ref()
            .and_then(|d| d.get("tls.key"))
            .is_some_and(|k| k.0 == inst_key.as_bytes())),
        "the instance key reached the tenant namespace"
    );

    // Renewal: re-delivered (the Secret's certificate changes).
    sqlx::query(
        "UPDATE certificates SET updated_at = now() - interval '5 minutes' WHERE id = $1::uuid",
    )
    .bind(&cert_id)
    .execute(&db.pool)
    .await
    .unwrap();
    expect(
        &api.post(&format!("/api/v1/certificates/{cert_id}/renew"), json!({}))
            .await,
        202,
    );
    wait_for("renewal", Duration::from_secs(120), || async {
        let c = expect(
            &api.get(&format!("/api/v1/certificates/{cert_id}")).await,
            200,
        );
        c["fingerprint_sha256"].as_str() != Some(fp1.as_str()) && c["state"] == "valid"
    })
    .await;
    let fp2 = expect(
        &api.get(&format!("/api/v1/certificates/{cert_id}")).await,
        200,
    )["fingerprint_sha256"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    let secret_fp = |s: &Secret| -> String {
        use sha2::Digest as _;
        let pem = s.data.as_ref().unwrap()["tls.crt"].0.clone();
        let text = String::from_utf8(pem).unwrap();
        let b64: String = text
            .split("-----END CERTIFICATE-----")
            .next()
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        hex::encode(sha2::Sha256::digest(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
        ))
    };
    wait_for(
        "re-delivery of the renewed certificate",
        Duration::from_secs(150),
        || async {
            tls_secrets()
                .await
                .iter()
                .any(|s| secret_fp(s).replace(':', "") == fp2.replace(':', ""))
        },
    )
    .await;

    // Removing the domains removes the Secret and the routed name.
    for id in [dom_id.clone(), dom2_id.to_string()] {
        expect(
            &api.delete(&format!("/api/v1/domains/{id}"), None).await,
            204,
        );
    }
    wait_for("the Secret pruned", Duration::from_secs(150), || async {
        tls_secrets().await.is_empty()
    })
    .await;
    wait_for("the name unrouted", Duration::from_secs(90), || async {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tls_cluster_routed_hosts WHERE hostname = $1")
                .bind(&host)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        n == 0
    })
    .await;

    relay_stop.cancel();
    stop.cancel();
    let _ = agent.await;
    drop(cleanup);
}
