//! TLS certificates end to end against a local ACME CA: Pebble (the
//! Let's Encrypt test CA) with `pebble-challtestsrv` as its DNS, a real
//! kubeify-server, the real agent library over mTLS, and a Traefik
//! (the pinned edge image) standing in for a server's `kubeify-edge`.
//!
//! ```text
//!  Pebble ──HTTP-01──▶ Traefik :5002 /.well-known/acme-challenge/ ──▶ kubeify-server (responder)
//!  Pebble ──DNS-01───▶ challtestsrv ◀── mock Cloudflare API ◀── DNS provider (cloudflare)
//!  kubeify-server ──ApplyCertificates (sealed)──▶ agent ──files──▶ Traefik ──▶ TLS handshake
//!                                                          verified against Pebble's root
//! ```
//!
//! Never talks to a public CA. Everything it creates carries a random
//! suffix and is removed at the end. Images: Pebble and challtestsrv from
//! ghcr.io (pinned by digest), Traefik from mirror.gcr.io (pinned).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::{OrgId, ServerId};
use kubeify_db::testing::TestDatabase;
use kubeify_server::certs::{EdgeTarget, RoutedHost, set_routed_hosts};
use serde_json::{Value, json};
use sha2::Digest as _;
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

const PEBBLE: &str = "ghcr.io/letsencrypt/pebble@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b";
const CHALLTESTSRV: &str = "ghcr.io/letsencrypt/pebble-challtestsrv@sha256:c6ea5f6193517b3c7a02431b928234caf9db29a7a8abca4c0b337403468b650d";
const ZONE: &str = "kp5c.example";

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

struct Cleanup(Vec<String>, String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.0 {
            let _ = docker(&["rm", "-f", "-v", c]);
        }
        if !self.1.is_empty() {
            common::docker::remove_network(&self.1);
        }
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

/// A mock of the Cloudflare API that writes TXT records into
/// challtestsrv (Pebble's DNS).
#[derive(Clone, Default)]
struct MockCf {
    chall: String,
    records: Arc<Mutex<BTreeMap<String, (String, String)>>>,
    calls: Arc<Mutex<Vec<String>>>,
}

fn authorized(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer cf-test-token")
}

async fn cf_zones(
    State(m): State<MockCf>,
    h: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&h) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "errors": [{"message": "bad token"}]})),
        );
    }
    m.calls
        .lock()
        .unwrap()
        .push(format!("zones {:?}", q.get("name")));
    let result = match q.get("name").map(String::as_str) {
        Some(ZONE) | None => json!([{"id": "zone1", "name": ZONE}]),
        _ => json!([]),
    };
    (
        StatusCode::OK,
        Json(json!({"success": true, "result": result})),
    )
}

async fn cf_create(
    State(m): State<MockCf>,
    h: HeaderMap,
    Json(b): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&h) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "errors": [{"message": "bad token"}]})),
        );
    }
    let name = b["name"].as_str().unwrap().to_owned();
    let value = b["content"].as_str().unwrap().trim_matches('"').to_owned();
    let id = format!("rec-{}", m.records.lock().unwrap().len() + 1);
    reqwest::Client::new()
        .post(format!("{}/set-txt", m.chall))
        .json(&json!({"host": format!("{name}."), "value": value}))
        .send()
        .await
        .unwrap();
    m.records
        .lock()
        .unwrap()
        .insert(id.clone(), (name.clone(), value));
    m.calls.lock().unwrap().push(format!("create {name}"));
    (
        StatusCode::OK,
        Json(json!({"success": true, "result": {"id": id}})),
    )
}

async fn cf_delete(
    State(m): State<MockCf>,
    h: HeaderMap,
    AxPath((_zone, id)): AxPath<(String, String)>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&h) {
        return (StatusCode::FORBIDDEN, Json(json!({"success": false})));
    }
    let rec = m.records.lock().unwrap().remove(&id);
    if let Some((name, _)) = rec {
        reqwest::Client::new()
            .post(format!("{}/clear-txt", m.chall))
            .json(&json!({"host": format!("{name}.")}))
            .send()
            .await
            .unwrap();
        m.calls.lock().unwrap().push(format!("delete {name}"));
    }
    (
        StatusCode::OK,
        Json(json!({"success": true, "result": {"id": id}})),
    )
}

/// TLS handshake to `127.0.0.1:port` with SNI `host`, verified against
/// `root_pem`; returns the leaf's SHA-256 (hex).
async fn leaf_fingerprint(port: u16, host: &str, root_pem: &str) -> Result<String, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(root_pem.as_bytes()) {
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
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first().cloned())
        .ok_or("no peer certificate")?;
    Ok(hex::encode(sha2::Sha256::digest(leaf.as_ref())))
}

/// An address of this host that containers on `net` reach `port` at.
fn container_reachable_host(net: &str, port: u16) -> String {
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
            return c.clone();
        }
    }
    panic!("no address of this host is reachable from containers (tried {candidates:?})");
}

fn paths(dir: &Path) -> Paths {
    Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acme_http01_dns01_distribution_and_https_end_to_end() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let sfx = uuid::Uuid::now_v7().simple().to_string()[24..].to_owned();
    let net = format!("kp5c-net-{sfx}");
    let (traefik, chall, pebble) = (
        format!("kp5c-traefik-{sfx}"),
        format!("kp5c-chall-{sfx}"),
        format!("kp5c-pebble-{sfx}"),
    );
    must(&["network", "create", &net]);
    let _cleanup = Cleanup(
        vec![traefik.clone(), chall.clone(), pebble.clone()],
        net.clone(),
    );

    // The kubeify-server: listens on every address so the containers reach
    // it (test only).
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // The test plays routing (revisions and names) and the agent's edge
    // (confirming them): hold the routing leader role so the server's own
    // reconciler never rebuilds this server's routing (it would replace the
    // names and push a document to the agent, which manages a real
    // `kubeify-edge`).
    let routing_held = CancellationToken::new();
    let (mut routing_leader, routing_election) =
        kubeify_db::LeaderElection::new(&db.pool, kubeify_server::routing::ROLE, "test")
            .spawn(routing_held.clone());
    routing_leader.acquired().await.unwrap();
    // Declared before the server: drops after it, stops it, then sweeps.
    let janitor = common::docker::Janitor::org(org);
    let (enroll, ctl) = (free_port(), free_port());
    let http_port = free_port();
    let tmp = tempfile::tempdir().unwrap();

    // challtestsrv: DNS for Pebble (and our propagation checks).
    must(&[
        "run",
        "-d",
        "--name",
        &chall,
        "--network",
        &net,
        "-p",
        "127.0.0.1::8055/tcp",
        "-p",
        "127.0.0.1::8053/udp",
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
    let chall_dns = published(&chall, "8053/udp");

    // Pebble, resolving through challtestsrv.
    must(&[
        "run",
        "-d",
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

    // Mock Cloudflare.
    let mock = MockCf {
        chall: chall_mgmt.clone(),
        ..Default::default()
    };
    let cf = Router::new()
        .route("/zones", get(cf_zones))
        .route("/zones/{zone}/dns_records", post(cf_create))
        .route("/zones/{zone}/dns_records/{id}", delete(cf_delete))
        .with_state(mock.clone());
    let cf_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(cf_listener, cf).await.unwrap() });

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
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1s"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                &format!("https://127.0.0.1:{acme_port}/dir"),
            ),
            ("KUBEIFY_CERTS_ACME_CA_FILE", &minica.display().to_string()),
            (
                "KUBEIFY_CERTS_DNS_RESOLVERS",
                &format!("127.0.0.1:{chall_dns}"),
            ),
            ("KUBEIFY_CERTS_PROPAGATION_TIMEOUT", "30s"),
            ("KUBEIFY_CLOUDFLARE_API_URL", &format!("http://{cf_addr}")),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let api = Api::new(&s, Some(&owner));
    let org_id = OrgId::from_uuid(org);

    // How containers reach this host: Docker Desktop's host.docker.internal
    // when it forwards to us, else one of the host's own addresses.
    let host_addr = container_reachable_host(&net, http_port);
    // Traefik as the server's edge: HTTP-01 route to the control plane on
    // Pebble's HTTP port, HTTPS for the test names.
    let dynamic = tmp.path().join("edge");
    std::fs::create_dir_all(dynamic.join("dynamic")).unwrap();
    std::fs::write(
        dynamic.join("dynamic/routes.yml"),
        format!(
            "http:\n  routers:\n    kubeify-acme-http01:\n      entryPoints: [web]\n      rule: \"PathPrefix(`/.well-known/acme-challenge/`)\"\n      priority: 10000\n      service: kubeify\n    app:\n      entryPoints: [websecure]\n      rule: \"HostRegexp(`^.+\\\\.kp5c\\\\.example$`)\"\n      service: kubeify\n      tls: {{}}\n  services:\n    kubeify:\n      loadBalancer:\n        servers:\n          - url: \"http://{host_addr}:{http_port}\"\n"
        ),
    )
    .unwrap();
    must(&[
        "create",
        "--name",
        &traefik,
        "--network",
        &net,
        "-p",
        "127.0.0.1::8443/tcp",
        "-p",
        "127.0.0.1::5002/tcp",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
        "--entrypoints.web.address=:5002",
        "--entrypoints.websecure.address=:8443",
        "--entrypoints.traefik.address=127.0.0.1:9180",
        // The API on the container's loopback, as on `kubeify-edge` (the
        // agent confirms routing through it).
        "--api=true",
        "--api.insecure=true",
        "--ping=true",
        "--ping.entrypoint=traefik",
        "--providers.file.directory=/etc/kubeify-edge/dynamic",
        "--providers.file.watch=true",
        "--log.level=ERROR",
    ]);
    must(&[
        "cp",
        &format!("{}/.", dynamic.display()),
        &format!("{traefik}:/etc/kubeify-edge/"),
    ]);
    must(&["start", &traefik]);
    let tls_port = published(&traefik, "8443/tcp");
    let web_port = published(&traefik, "5002/tcp");
    let traefik_ip = must(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}"),
        &traefik,
    ]);
    for host in ["app", "wild", "other"] {
        reqwest::Client::new()
            .post(format!("{chall_mgmt}/add-a"))
            .json(&json!({"host": format!("{host}.{ZONE}."), "addresses": [traefik_ip]}))
            .send()
            .await
            .unwrap();
    }

    // The in-process agent (writes the edge's certificate state).
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let p = paths(tmp.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server: ServerId = enrolled.server_id.parse().unwrap();
    let stop = CancellationToken::new();
    let agent = tokio::spawn(control::run(
        p.clone(),
        Arc::new(NoMesh),
        None,
        Timing {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(500),
            connect_timeout: Duration::from_secs(5),
            renew_check: Duration::from_secs(3600),
            suspended_backoff: Duration::from_millis(200),
        },
        stop.clone(),
    ));
    wait_for("agent online", Duration::from_secs(60), || async {
        expect(&api.get(&format!("/api/v1/servers/{server}")).await, 200)["status"] == "online"
    })
    .await;
    let cfg = kubeify_agent::config::AgentConfig::load(&p).unwrap();
    let rt = kubeify_agent::docker::Runtime::new(cfg.docker_socket.clone(), p.state_dir.clone());
    let dock = rt.client().unwrap();
    let host_dir = kubeify_agent::tls_store::edge_host_dir(&rt.edge_dir());

    // ---- HTTP-01: routing reports a name; the reconciler orders it once
    // the server confirmed that routing. As `routing::record_document`
    // does: a new revision and the names in one transaction.
    let route = |names: Vec<&str>| {
        let pool = db.pool.clone();
        let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
        async move {
            let mut tx = pool.begin().await.unwrap();
            let row = kubeify_db::routing::lock_server_routing(&mut tx, server)
                .await
                .unwrap();
            let revision = row.revision + 1;
            kubeify_db::routing::set_revision(
                &mut tx,
                server,
                revision,
                &format!("test-{revision}"),
            )
            .await
            .unwrap();
            let hosts: Vec<RoutedHost> = names
                .into_iter()
                .map(|h| RoutedHost {
                    hostname: h,
                    org_id: Some(org_id),
                    domain_id: None,
                })
                .collect();
            set_routed_hosts(&mut tx, server, EdgeTarget::Edge, &hosts)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            revision
        }
    };
    // The agent's part (`edge::apply_routing`), for this stand-in edge:
    // confirm a revision only once Traefik serves the HTTP-01 route (its
    // API lists the router, and a challenge request through the entry
    // point reaches Kubeify, not Traefik's own 404), then
    // report it the way routing records an agent's answer.
    let confirm = |revision: i64| {
        let (pool, traefik) = (db.pool.clone(), traefik.clone());
        async move {
            wait_for(
                "the edge serving the HTTP-01 route",
                Duration::from_secs(60),
                || async {
                    let (listed, _) = docker(&[
                        "exec",
                        &traefik,
                        "wget",
                        "-q",
                        "-T",
                        "2",
                        "-O",
                        "/dev/null",
                        "http://127.0.0.1:9180/api/http/routers/kubeify-acme-http01@file",
                    ]);
                    if !listed {
                        return false;
                    }
                    // An unknown token: Kubeify answers 404 as a problem
                    // document with its request ID; Traefik without the
                    // router answers its own plain-text 404 (what the CA
                    // got when it was asked too early).
                    let Ok(r) = reqwest::get(format!(
                        "http://127.0.0.1:{web_port}/.well-known/acme-challenge/kubeify-probe"
                    ))
                    .await
                    else {
                        return false;
                    };
                    let from_kubeify = r.headers().contains_key("x-request-id")
                        && r.headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|ct| ct.starts_with("application/problem+json"));
                    r.status() == StatusCode::NOT_FOUND && from_kubeify
                },
            )
            .await;
            kubeify_server::routing::record_applied(&pool, server, revision, false, &[], &[])
                .await
                .unwrap();
        }
    };
    let status = |names: &str| {
        let api = api.clone();
        let url = format!("/api/v1/orgs/{org}/certificates/status?hostnames={names}");
        async move { expect(&api.get(&url).await, 200) }
    };
    // The agent's first session announces the routing capability, which
    // re-syncs every server's routing (decision n60). That re-sync builds
    // this server's document from its (empty) domains and would replace the
    // stand-in names below, so let routing settle first.
    let settle_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut last = -1_i64;
    loop {
        let rev: i64 = sqlx::query_scalar(
            "SELECT COALESCE((SELECT revision FROM server_routing WHERE server_id = $1), 0)",
        )
        .bind(server)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        if rev > 0 && rev == last {
            break;
        }
        assert!(
            tokio::time::Instant::now() < settle_deadline,
            "timed out waiting for routing to settle"
        );
        last = rev;
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let rev = route(vec!["app.kp5c.example"]).await;
    // Not confirmed yet: the certificate is created but no order goes to
    // the CA (it would fail validation and back off for 10 minutes).
    wait_for(
        "the order waiting for routing",
        Duration::from_secs(30),
        || async {
            let v = status("app.kp5c.example").await;
            let i = &v["items"][0];
            assert_ne!(i["state"], "failed", "ordered before routing: {i}");
            assert_ne!(i["state"], "issuing", "ordered before routing: {i}");
            i["state"] == "pending"
                && i["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("Waiting for server"))
        },
    )
    .await;
    let (attempts, order_url): (i32, Option<String>) = sqlx::query_as(
        "SELECT failures, acme_order_url FROM certificates WHERE 'app.kp5c.example' = ANY(domains)",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((attempts, order_url), (0, None), "no order placed yet");
    confirm(rev).await;
    wait_for(
        "HTTP-01 issuance and delivery",
        Duration::from_secs(120),
        || async {
            let v = status("app.kp5c.example").await;
            let i = &v["items"][0];
            if i["state"] == "failed" {
                panic!("issuance failed: {i}");
            }
            i["state"] == "valid" && i["deliveries"][0]["applied"] == true
        },
    )
    .await;
    let v = status("app.kp5c.example").await;
    let app_cert = v["items"][0]["certificate"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let detail = expect(
        &api.get(&format!("/api/v1/certificates/{app_cert}")).await,
        200,
    );
    assert!(
        detail["issuer"].as_str().unwrap().contains("Pebble"),
        "{detail}"
    );
    assert_eq!(detail["sans"], json!(["app.kp5c.example"]));
    let fp1 = detail["fingerprint_sha256"].as_str().unwrap().to_owned();
    // Files on the host: private.
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&host_dir), 0o700);
        let key = std::fs::read_dir(&host_dir)
            .unwrap()
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "key"))
            .unwrap();
        assert_eq!(mode(&key.path()), 0o400);
    }
    // Into the edge, then a real handshake verified against Pebble's root.
    let root = pebble_http
        .get(format!("https://127.0.0.1:{mgmt_port}/roots/0"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        kubeify_agent::tls_store::install_into_container(&dock, &traefik, &host_dir)
            .await
            .unwrap()
    );
    wait_for(
        "Traefik serving the issued certificate",
        Duration::from_secs(20),
        || async {
            leaf_fingerprint(tls_port, "app.kp5c.example", &root)
                .await
                .unwrap_or_default()
                == fp1
        },
    )
    .await;
    // And HTTPS end to end (the route goes back to the control plane).
    let https = reqwest::Client::builder()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(root.as_bytes()).unwrap())
        .resolve(
            "app.kp5c.example",
            std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)),
        )
        .build()
        .unwrap();
    let r = https
        .get(format!("https://app.kp5c.example:{tls_port}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // ---- DNS-01 wildcard through a Cloudflare provider.
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/dns-providers"),
            json!({"name": "CF", "kind": "cloudflare", "zones": [ZONE],
                   "credentials": {"api_token": "cf-test-token"}}),
        )
        .await,
        201,
    );
    let w = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates"),
            json!({"domains": [format!("*.{ZONE}")]}),
        )
        .await,
        201,
    );
    let wid = w["certificate"]["id"].as_str().unwrap().to_owned();
    assert_eq!(w["certificate"]["challenge"], "dns-01");
    wait_for(
        "DNS-01 wildcard issuance",
        Duration::from_secs(120),
        || async {
            let c = expect(&api.get(&format!("/api/v1/certificates/{wid}")).await, 200);
            if c["state"] == "failed" {
                panic!("wildcard failed: {c}");
            }
            c["state"] == "valid"
        },
    )
    .await;
    let calls = mock.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("create _acme-challenge.kp5c.example")),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("delete _acme-challenge.kp5c.example")),
        "TXT cleaned up: {calls:?}"
    );
    assert!(mock.records.lock().unwrap().is_empty());
    // A new routed name the wildcard covers: no new order, delivered.
    let rev = route(vec!["app.kp5c.example", "wild.kp5c.example"]).await;
    confirm(rev).await;
    wait_for("wildcard delivery", Duration::from_secs(60), || async {
        let v = status("wild.kp5c.example").await;
        v["items"][0]["certificate"]["id"] == wid.as_str()
            && v["items"][0]["deliveries"][0]["applied"] == true
    })
    .await;
    let autos: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM certificates WHERE auto AND 'wild.kp5c.example' = ANY(domains)",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(autos, 0, "the wildcard covers it: nothing ordered");
    assert!(
        kubeify_agent::tls_store::install_into_container(&dock, &traefik, &host_dir)
            .await
            .unwrap()
    );
    let wfp =
        expect(&api.get(&format!("/api/v1/certificates/{wid}")).await, 200)["fingerprint_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
    wait_for(
        "Traefik serving the wildcard",
        Duration::from_secs(20),
        || async {
            leaf_fingerprint(tls_port, "wild.kp5c.example", &root)
                .await
                .unwrap_or_default()
                == wfp
        },
    )
    .await;
    // The exact certificate still serves its own name.
    assert_eq!(
        leaf_fingerprint(tls_port, "app.kp5c.example", &root)
            .await
            .unwrap(),
        fp1
    );

    // ---- Renewal: renew now (rate limited right after issuance).
    let e = expect(
        &api.post(&format!("/api/v1/certificates/{app_cert}/renew"), json!({}))
            .await,
        429,
    );
    assert_eq!(e["code"], "rate_limited");
    sqlx::query(
        "UPDATE certificates SET updated_at = now() - interval '5 minutes' WHERE id = $1::uuid",
    )
    .bind(&app_cert)
    .execute(&db.pool)
    .await
    .unwrap();
    let rev_before: i64 = sqlx::query_scalar(
        "SELECT desired_revision FROM cert_distributions WHERE server_id = $1 AND target = 'edge'",
    )
    .bind(server.as_uuid())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    expect(
        &api.post(&format!("/api/v1/certificates/{app_cert}/renew"), json!({}))
            .await,
        202,
    );
    wait_for("renewal", Duration::from_secs(120), || async {
        let c = expect(
            &api.get(&format!("/api/v1/certificates/{app_cert}")).await,
            200,
        );
        c["fingerprint_sha256"].as_str() != Some(fp1.as_str()) && c["state"] == "valid"
    })
    .await;
    let fp2 = expect(
        &api.get(&format!("/api/v1/certificates/{app_cert}")).await,
        200,
    )["fingerprint_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_for("redistribution", Duration::from_secs(60), || async {
        let (d, a): (i64, i64) = sqlx::query_as("SELECT desired_revision, applied_revision FROM cert_distributions WHERE server_id = $1 AND target = 'edge'")
            .bind(server.as_uuid())
            .fetch_one(&db.pool)
            .await
            .unwrap();
        d > rev_before && a == d
    })
    .await;
    assert!(
        kubeify_agent::tls_store::install_into_container(&dock, &traefik, &host_dir)
            .await
            .unwrap()
    );
    wait_for(
        "Traefik serving the renewed certificate",
        Duration::from_secs(20),
        || async {
            leaf_fingerprint(tls_port, "app.kp5c.example", &root)
                .await
                .unwrap_or_default()
                == fp2
        },
    )
    .await;
    // Old files are gone from the host state: one pair per certificate.
    let keys = std::fs::read_dir(&host_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "key"))
        .count();
    assert_eq!(keys, 2);
    let renewals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'certificate.renew'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(renewals, 1);

    // ---- Unrouting keeps the name's certificate for the "This site doesn't
    // exist" page (n92), delivered or not again.
    let rev = route(vec![]).await;
    confirm(rev).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let kept: bool = sqlx::query_scalar("SELECT $2::uuid = ANY (certificate_ids) FROM cert_distributions WHERE server_id = $1 AND target = 'edge'")
        .bind(server.as_uuid())
        .bind(&app_cert)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(kept, "the certificate stays while the name is remembered");
    assert_eq!(
        leaf_fingerprint(tls_port, "app.kp5c.example", &root)
            .await
            .unwrap(),
        fp2
    );
    // Once the names are forgotten, the certificates leave that Traefik's set.
    sqlx::query("UPDATE tls_unlinked_hosts SET last_seen_at = now() - interval '31 days'")
        .execute(&db.pool)
        .await
        .unwrap();
    wait_for("empty set delivered", Duration::from_secs(60), || async {
        let (n, d, a): (i64, i64, i64) = sqlx::query_as("SELECT cardinality(certificate_ids)::bigint, desired_revision, applied_revision FROM cert_distributions WHERE server_id = $1 AND target = 'edge'")
            .bind(server.as_uuid())
            .fetch_one(&db.pool)
            .await
            .unwrap();
        n == 0 && a == d
    })
    .await;
    let left = std::fs::read_dir(&host_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "key"))
        .count();
    assert_eq!(left, 0, "keys removed from the host");
    // An empty set installs too (no certificate directory in the edge yet
    // is fine), and the edge stops serving the issued certificate.
    assert!(
        kubeify_agent::tls_store::install_into_container(&dock, &traefik, &host_dir)
            .await
            .unwrap()
    );
    wait_for(
        "the old certificate gone from Traefik",
        Duration::from_secs(20),
        || async {
            leaf_fingerprint(tls_port, "app.kp5c.example", &root)
                .await
                .unwrap_or_default()
                != fp2
        },
    )
    .await;

    // ---- A public database's domain (secfix-d #2, n58): the domain is
    // a TLS name of the server (no HTTP route), the CA issues its
    // certificate over HTTP-01 like any routed name, and the database
    // installs it in place of Kubeify's (the public connection string
    // then names the domain and verifies against the system's roots).
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Data", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env_id = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = expect(
        &api.post(
            &format!("/api/v1/environments/{env_id}/databases"),
            json!({"name": "pg", "slug": "pg", "engine": "postgres",
                   "placement": {"server_id": server}, "deploy": false}),
        )
        .await,
        201,
    );
    let db_id = created["id"].as_str().unwrap().to_owned();
    // A domain needs public access first.
    let refused = api
        .post(
            &format!("/api/v1/resources/{db_id}/domains"),
            json!({"hostname": "db.kp5c-test.net"}),
        )
        .await;
    assert_eq!(refused.0, 409, "{}", refused.1);
    assert_eq!(refused.1["reason"], "database_private", "{}", refused.1);
    // Public as a deploy would leave it (spec with TLS, a host port), without
    // running a database container.
    let public_spec = kubeify_core::ops::database::spec(
        kubeify_core::ops::database::lookup(kubeify_core::ops::database::Engine::Postgres, None)
            .unwrap(),
        kubeify_core::deploy::spec::Limits::default(),
        Some(None),
    );
    let db_uuid: uuid::Uuid = db_id.parse().unwrap();
    sqlx::query("UPDATE resources SET spec = $2 WHERE id = $1")
        .bind(db_uuid)
        .bind(serde_json::to_value(&public_spec).unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE database_settings SET public = true WHERE resource_id = $1")
        .bind(db_uuid)
        .execute(&db.pool)
        .await
        .unwrap();
    let host_port = i32::from(free_port());
    sqlx::query("INSERT INTO port_allocations (server_id, protocol, host_port, resource_id, container_port) VALUES ($1, 'tcp', $2, $3, 5432)")
        .bind(server.as_uuid())
        .bind(host_port)
        .bind(db_uuid)
        .execute(&db.pool)
        .await
        .unwrap();
    // The name resolves to the server before it is linked, as it must in
    // production: linking kicks routing for the server, and once the
    // agent confirms that revision the reconciler orders the certificate
    // at once, whatever this test does next.
    let added = reqwest::Client::new()
        .post(format!("{chall_mgmt}/add-a"))
        .json(&json!({"host": "db.kp5c-test.net.", "addresses": [traefik_ip]}))
        .send()
        .await
        .unwrap();
    assert!(added.status().is_success(), "{}", added.status());
    // Only the name: HTTP routing options are refused.
    let http = api
        .post(
            &format!("/api/v1/resources/{db_id}/domains"),
            json!({"hostname": "db.kp5c-test.net", "path_prefix": "/x"}),
        )
        .await;
    assert_eq!(http.0, 422, "{}", http.1);
    expect(
        &api.post(
            &format!("/api/v1/resources/{db_id}/domains"),
            json!({"hostname": "db.kp5c-test.net"}),
        )
        .await,
        201,
    );
    let second = api
        .post(
            &format!("/api/v1/resources/{db_id}/domains"),
            json!({"hostname": "db2.kp5c-test.net"}),
        )
        .await;
    assert_eq!(second.0, 409, "{}", second.1);
    assert_eq!(second.1["reason"], "database_domain_exists", "{}", second.1);
    // Routing lists it as a TLS name of the server, never as an HTTP route.
    let tls_names = kubeify_db::routing::database_domains_on_server(&db.pool, server)
        .await
        .unwrap();
    assert_eq!(tls_names.len(), 1);
    assert_eq!(tls_names[0].3, "db.kp5c-test.net");
    assert!(
        kubeify_db::routing::routed_on_server(&db.pool, server)
            .await
            .unwrap()
            .iter()
            .all(|d| d.hostname != "db.kp5c-test.net"),
        "no HTTP route for a database"
    );
    // Before issuance: Kubeify's certificate serves, naming the domain too.
    wait_for(
        "the internal certificate stored with the domain pending",
        Duration::from_secs(60),
        || async {
            let v = expect(&api.get(&format!("/api/v1/databases/{db_id}")).await, 200);
            let t = &v["connection"]["tls"];
            t["issuer"] == "kubeify"
                && t["public_pending"].is_string()
                && t["expires_at"].is_string()
        },
    )
    .await;
    // The test plays routing (as `routing::document` would list it).
    let rev = route(vec!["db.kp5c-test.net"]).await;
    confirm(rev).await;
    wait_for(
        "HTTP-01 issuance for the database's domain",
        Duration::from_secs(120),
        || async {
            let v = status("db.kp5c-test.net").await;
            let i = &v["items"][0];
            assert_ne!(i["state"], "failed", "issuance failed: {i}");
            i["state"] == "valid"
        },
    )
    .await;
    let v = status("db.kp5c-test.net").await;
    let db_cert = v["items"][0]["certificate"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let detail = expect(
        &api.get(&format!("/api/v1/certificates/{db_cert}")).await,
        200,
    );
    assert!(
        detail["issuer"].as_str().unwrap().contains("Pebble"),
        "{detail}"
    );
    wait_for(
        "the database installing the public certificate",
        Duration::from_secs(90),
        || async {
            let v = expect(&api.get(&format!("/api/v1/databases/{db_id}")).await, 200);
            v["connection"]["tls"]["issuer"] == "public"
        },
    )
    .await;
    let view = expect(
        &api.post(
            &format!("/api/v1/databases/{db_id}/connection/reveal"),
            json!({}),
        )
        .await,
        200,
    );
    let c = &view["connection"];
    assert_eq!(c["public_host"], "db.kp5c-test.net", "{c}");
    assert_eq!(c["tls"]["roots"], "system", "{c}");
    assert_eq!(c["tls"]["domain"], "db.kp5c-test.net", "{c}");
    assert!(c["tls"]["public_pending"].is_null(), "{c}");
    let url = c["public_url"].as_str().unwrap();
    assert!(
        url.contains(&format!("@db.kp5c-test.net:{host_port}/"))
            && url.ends_with("?sslmode=verify-full&sslrootcert=system"),
        "{url}"
    );
    // The stored chain is the issued one; its key is sealed.
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT content FROM resource_files WHERE resource_id = $1 AND path = '/etc/kubeify-tls/server.crt'",
    )
    .bind(db_uuid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let issued: String = sqlx::query_scalar("SELECT chain_pem FROM certificates WHERE id = $1")
        .bind(db_cert.parse::<uuid::Uuid>().unwrap())
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(stored).unwrap(), issued);
    let (secret, key): (bool, Vec<u8>) = sqlx::query_as(
        "SELECT secret, content FROM resource_files WHERE resource_id = $1 AND path = '/etc/kubeify-tls/server.key'",
    )
    .bind(db_uuid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(secret && !key.starts_with(b"-----BEGIN"), "sealed key");
    let renewals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'database.tls_renew' AND metadata->>'issuer' = 'public'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(renewals >= 1, "the installation is audited");
    // Removing the domain: back to Kubeify's certificate.
    let domains = expect(
        &api.get(&format!("/api/v1/resources/{db_id}/domains")).await,
        200,
    );
    let domain_id = domains["domains"][0]["id"].as_str().unwrap().to_owned();
    let deleted = api
        .delete(&format!("/api/v1/domains/{domain_id}"), None)
        .await;
    assert_eq!(deleted.0, 204, "{}", deleted.1);
    wait_for(
        "back to Kubeify's certificate",
        Duration::from_secs(60),
        || async {
            let v = expect(&api.get(&format!("/api/v1/databases/{db_id}")).await, 200);
            v["connection"]["tls"]["issuer"] == "kubeify"
                && v["connection"]["tls"]["roots"] == "kubeify"
        },
    )
    .await;

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
    s.shutdown().await;
    routing_held.cancel();
    routing_election.await.unwrap();
}

const BIND: &str = "mirror.gcr.io/internetsystemsconsortium/bind9@sha256:978201d91548ec63c3b1c1befd5e6a3c9fa127f79f9058fd82d8e3493fe90ce1";

/// RFC 2136 against a real BIND: TSIG-signed add and remove, the
/// propagation check, a wrong key refused, and the provider's Test action
/// through the API.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc2136_updates_against_bind() {
    use base64::Engine as _;
    use kubeify_server::certs::dns::{self, DnsProvider as _, Kind, ProviderSpec, rfc2136};
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let sfx = uuid::Uuid::now_v7().simple().to_string()[24..].to_owned();
    let name = format!("kp5c-bind-{sfx}");
    let _cleanup = Cleanup(vec![name.clone()], String::new());
    let mut secret = [0_u8; 32];
    getrandom::fill(&mut secret).unwrap();
    let secret = base64::engine::general_purpose::STANDARD.encode(secret);
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("named.conf"),
        format!(
            "options {{ directory \"/var/cache/bind\"; listen-on {{ any; }}; listen-on-v6 {{ none; }}; allow-query {{ any; }}; recursion no; dnssec-validation no; }};\n\
             key \"kubeify-acme.\" {{ algorithm hmac-sha256; secret \"{secret}\"; }};\n\
             zone \"kp5c.test\" {{ type primary; file \"/var/lib/bind/kp5c.test.zone\"; update-policy {{ grant kubeify-acme. subdomain kp5c.test. TXT; }}; }};\n"
        ),
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("kp5c.test.zone"),
        "$TTL 60\n@ IN SOA ns.invalid. admin.kp5c.test. 1 60 60 3600 60\n@ IN NS ns.invalid.\n",
    )
    .unwrap();
    let port = free_port();
    must(&[
        "create",
        "--name",
        &name,
        "-p",
        &format!("127.0.0.1:{port}:53/tcp"),
        "-p",
        &format!("127.0.0.1:{port}:53/udp"),
        BIND,
        "-g",
        "-c",
        "/etc/bind/named.conf",
    ]);
    must(&[
        "cp",
        &tmp.path().join("named.conf").display().to_string(),
        &format!("{name}:/etc/bind/named.conf"),
    ]);
    must(&[
        "cp",
        &tmp.path().join("kp5c.test.zone").display().to_string(),
        &format!("{name}:/var/lib/bind/kp5c.test.zone"),
    ]);
    must(&["start", &name]);
    let server: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_for("BIND", Duration::from_secs(30), || async {
        dns::wire::txt(server, "kp5c.test.", false).await.is_ok()
    })
    .await;

    let spec = |secret: &str| ProviderSpec {
        kind: Kind::Rfc2136,
        config: json!({"server": server.to_string(), "tsig_key_name": "kubeify-acme."}),
        credentials: json!({"tsig_secret": secret}),
    };
    let provider = rfc2136::Rfc2136::new(
        rfc2136::Settings::from_spec(&spec(&secret)).unwrap(),
        &["kp5c.test".to_owned()],
    );
    let rec = provider
        .present("_acme-challenge.www.kp5c.test", "token-value-1")
        .await
        .unwrap();
    assert_eq!(rec.zone, "kp5c.test");
    let second = provider
        .present("_acme-challenge.www.kp5c.test", "token-value-2")
        .await
        .unwrap();
    dns::propagation::wait_for_txt(
        "_acme-challenge.www.kp5c.test",
        "token-value-1",
        &[server],
        Duration::from_secs(20),
    )
    .await
    .unwrap();
    let values = dns::wire::txt(server, "_acme-challenge.www.kp5c.test.", false)
        .await
        .unwrap();
    assert!(
        values.contains(&"token-value-1".to_owned())
            && values.contains(&"token-value-2".to_owned()),
        "{values:?}"
    );
    provider.cleanup(&rec).await.unwrap();
    let values = dns::wire::txt(server, "_acme-challenge.www.kp5c.test.", false)
        .await
        .unwrap();
    assert_eq!(
        values,
        vec!["token-value-2".to_owned()],
        "only that value removed"
    );
    provider.cleanup(&second).await.unwrap();
    // A wrong key is refused.
    let wrong = base64::engine::general_purpose::STANDARD.encode([7_u8; 32]);
    let bad = rfc2136::Rfc2136::new(
        rfc2136::Settings::from_spec(&spec(&wrong)).unwrap(),
        &["kp5c.test".to_owned()],
    );
    let e = bad
        .present("_acme-challenge.x.kp5c.test", "v")
        .await
        .unwrap_err();
    assert!(
        matches!(e, dns::DnsError::Auth(_) | dns::DnsError::Provider(_)),
        "{e:?}"
    );
    // Zone from the server's SOA when none is configured.
    let open = rfc2136::Rfc2136::new(rfc2136::Settings::from_spec(&spec(&secret)).unwrap(), &[]);
    let r = open
        .present("_acme-challenge.api.kp5c.test", "v3")
        .await
        .unwrap();
    assert_eq!(r.zone, "kp5c.test");
    open.cleanup(&r).await.unwrap();

    // The API's Test action (instance provider: a local server is allowed).
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            "/api/v1/instance/dns-providers",
            json!({"name": "BIND", "kind": "rfc2136", "zones": ["kp5c.test"],
                   "config": {"server": server.to_string(), "tsig_key_name": "kubeify-acme."},
                   "credentials": {"tsig_secret": secret}}),
        )
        .await,
        201,
    );
    let t = expect(
        &api.post(
            &format!("/api/v1/dns-providers/{}/test", p["id"].as_str().unwrap()),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], true, "{t}");
    let v = expect(
        &api.get(&format!(
            "/api/v1/dns-providers/{}",
            p["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    assert_eq!(v["last_test_ok"], true);
    s.shutdown().await;
}
