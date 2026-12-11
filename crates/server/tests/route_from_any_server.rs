//! Route from any server (decision n60) against the pinned edge Traefik:
//! two edges on a "mesh" Docker network, A owning `app.example.com` and
//! `deny.example.com` (a whoami behind it), B owning nothing and the only
//! one on the "public" network the client uses:
//!
//! - HTTPS: B passes TLS through by SNI to A's `meshsecure` with PROXY v2;
//!   A terminates it and the app sees the client's own address.
//! - HTTP: B forwards to A's `meshweb`; A trusts `X-Forwarded-For` from the
//!   mesh only, and B drops what the client sends, so it cannot spoof it.
//! - Named middlewares (n61) run on A: a headers middleware is applied, an
//!   IP allowlist sees the real client on both paths.
//! - Loops: B's mesh entrypoints never forward (404 for A's name there).
//! - Owner down: B fails fast (502/504 on HTTP, closed TLS), no hang.
//!
//! The documents, static arguments and planner are the product's own
//! (`kubeify_core::routing`, `kubeify_agent::docker::edge::traefik_args`).
//! Needs Docker; skipped without the CLI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::process::Command;
use std::time::{Duration, Instant};

use kubeify_agent::docker::edge::{Layout, MeshLayout, traefik_args};
use kubeify_core::routing::forward::{self, OwnedRoute};
use kubeify_core::routing::model::{Forwarding, MeshIngress, Peer};
use kubeify_core::routing::traefik as render;
use kubeify_core::routing::{HttpRoute, MiddlewareConfig, ServerRouting, Upstream, WwwRedirect};

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker").args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

/// Removes containers, then networks, whatever happens.
struct Cleanup {
    containers: Vec<String>,
    networks: Vec<String>,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = docker(&["rm", "-f", c]);
        }
        for n in &self.networks {
            let _ = docker(&["network", "rm", n]);
        }
    }
}

fn ip_on(container: &str, network: &str) -> IpAddr {
    let (ok, out) = docker(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{network}\").IPAddress}}}}"),
        container,
    ]);
    assert!(ok, "{out}");
    out.trim()
        .parse()
        .unwrap_or_else(|_| panic!("ip of {container}: {out}"))
}

fn route(id: &str, host: &str) -> HttpRoute {
    HttpRoute {
        id: id.into(),
        key: "app".into(),
        network: String::new(),
        hostname: host.into(),
        path_prefix: "/".into(),
        strip_prefix: false,
        target_port: 80,
        https_redirect: false,
        www_redirect: WwwRedirect::None,
        request_headers: BTreeMap::new(),
        response_headers: BTreeMap::new(),
        basic_auth: Vec::new(),
        ip_allowlist: Vec::new(),
        rate_limit: None,
        middlewares: Vec::new(),
        upstream: Upstream::default(),
        customer_hosts: Vec::new(),
    }
}

/// Creates an edge with the agent's static arguments at `ip` on the mesh,
/// loads `files`, joins `more` networks and starts it.
fn edge(
    name: &str,
    layout: &Layout,
    files: &[(&str, String)],
    mesh: &str,
    ip: IpAddr,
    more: &[&str],
    dir: &std::path::Path,
) {
    let ip = ip.to_string();
    let mut args: Vec<String> = vec![
        "create".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        mesh.into(),
        "--ip".into(),
        ip,
        kubeify_server::config::DEFAULT_EDGE_IMAGE.into(),
    ];
    args.extend(traefik_args(layout));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, out) = docker(&refs);
    assert!(ok, "{out}");
    for n in more {
        let (ok, out) = docker(&["network", "connect", n, name]);
        assert!(ok, "{out}");
    }
    let d = dir.join(name).join("dynamic");
    std::fs::create_dir_all(&d).unwrap();
    for (f, body) in files {
        std::fs::write(d.join(f), body).unwrap();
    }
    let (ok, out) = docker(&[
        "cp",
        &format!("{}/.", dir.join(name).display()),
        &format!("{name}:/etc/kubeify-edge/"),
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&["start", name]);
    assert!(ok, "{out}");
}

fn api(container: &str, path: &str) -> Option<serde_json::Value> {
    let (ok, out) = docker(&[
        "exec",
        container,
        "wget",
        "-q",
        "-O",
        "-",
        &format!("http://127.0.0.1:9180{path}"),
    ]);
    ok.then(|| serde_json::from_str(&out).ok()).flatten()
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..150 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("timed out: {what}");
}

/// busybox `wget` in `container`: `(ok, output)`; the output includes the
/// error line with the HTTP status on failure.
fn fetch(container: &str, url: &str, headers: &[&str]) -> (bool, String) {
    let mut args = vec![
        "exec",
        container,
        "wget",
        "-T",
        "8",
        "-q",
        "-O",
        "-",
        "--no-check-certificate",
    ];
    for h in headers {
        args.push("--header");
        args.push(h);
    }
    args.push(url);
    docker(&args)
}

fn header<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    body.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}: ")))
        .map(str::trim)
}

/// A mesh network with a subnet of its own (`10.254.x.0/24`).
fn mesh_network(name: &str) -> String {
    let seed = uuid::Uuid::now_v7().as_u128();
    for i in 0..20_u128 {
        let x = ((seed >> 8) + i * 37) % 250 + 2;
        let subnet = format!("10.254.{x}.0/24");
        if docker(&["network", "create", "--subnet", &subnet, name]).0 {
            return subnet;
        }
    }
    panic!("no free 10.254.x.0/24 subnet for the test mesh");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_to_any_edge_reaches_the_owner() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let tag = &uuid::Uuid::now_v7().simple().to_string()[20..];
    let (public, mesh, apps) = (
        format!("kxr-pub-{tag}"),
        format!("kxr-mesh-{tag}"),
        format!("kxr-app-{tag}"),
    );
    let (edge_a, edge_b, app, client) = (
        format!("kxr-edge-a-{tag}"),
        format!("kxr-edge-b-{tag}"),
        format!("kxr-whoami-{tag}"),
        format!("kxr-client-{tag}"),
    );
    let mut cleanup = Cleanup {
        containers: vec![client.clone(), edge_a.clone(), edge_b.clone(), app.clone()],
        networks: Vec::new(),
    };
    let subnet = mesh_network(&mesh);
    cleanup.networks.push(mesh.clone());
    for n in [&public, &apps] {
        let (ok, out) = docker(&["network", "create", n]);
        assert!(ok, "{out}");
        cleanup.networks.push(n.clone());
    }
    let base = subnet.trim_end_matches(".0/24");
    let a_mesh: IpAddr = format!("{base}.10").parse().unwrap();
    let b_mesh: IpAddr = format!("{base}.11").parse().unwrap();
    // The peers' exact addresses, never the mesh's whole range (on
    // Tailscale that is every device of the tailnet).
    let trusted = vec![format!("{a_mesh}/32"), format!("{b_mesh}/32")];

    // Another device on the mesh that is not a Kubeify server (a tailnet
    // laptop): it reaches the mesh entrypoints but is not trusted.
    let device = format!("kxr-device-{tag}");
    cleanup.containers.push(device.clone());
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &device,
        "--network",
        &mesh,
        "--ip",
        &format!("{base}.12"),
        "--entrypoint",
        "sleep",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
        "600",
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &app,
        "--network",
        &apps,
        "mirror.gcr.io/traefik/whoami:v1.11.0",
    ]);
    assert!(ok, "{out}");
    // The client: on the public network only.
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &client,
        "--network",
        &public,
        "--entrypoint",
        "sleep",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
        "600",
    ]);
    assert!(ok, "{out}");
    let client_ip = ip_on(&client, &public);

    // Owner A: the app with a headers middleware and an allowlist (named)
    // that admits only the client; a second name whose allowlist admits
    // only an address the client may claim in a header.
    let mut app_route = route("dapp", "app.example.com");
    app_route.middlewares = vec!["mwhdr".into(), "mwallow".into()];
    let mut deny_route = route("ddeny", "deny.example.com");
    deny_route.middlewares = vec!["mwspoof".into()];
    let doc_a = ServerRouting {
        routes: vec![app_route, deny_route],
        middlewares: BTreeMap::from([
            (
                "mwhdr".to_owned(),
                MiddlewareConfig::Headers {
                    request: BTreeMap::from([("X-Kubeify-Mw".into(), "applied".into())]),
                    response: BTreeMap::new(),
                },
            ),
            (
                "mwallow".to_owned(),
                MiddlewareConfig::IpAllowList {
                    source_range: vec![format!("{client_ip}/32")],
                },
            ),
            (
                "mwspoof".to_owned(),
                MiddlewareConfig::IpAllowList {
                    source_range: vec!["198.51.100.7/32".into()],
                },
            ),
        ]),
        mesh: Some(MeshIngress {
            address: a_mesh,
            trusted: trusted.clone(),
        }),
        ..ServerRouting::default()
    };
    doc_a.validate().unwrap();
    let services = serde_json::json!({"http": {"services": render::http_services(
        "app", &[(80, Upstream::default())], std::slice::from_ref(&app))}});

    // B forwards A's names: the planner decides.
    let owned: Vec<OwnedRoute> = ["app.example.com", "deny.example.com"]
        .iter()
        .map(|h| OwnedRoute {
            owner: "srv-a".into(),
            hostname: (*h).to_owned(),
            path_prefix: "/".into(),
            https_redirect: false,
            www_redirect: WwwRedirect::None,
            restricted: true,
            customer_hosts: Vec::new(),
        })
        .collect();
    let reachable = BTreeSet::from(["srv-a".to_owned(), "srv-b".to_owned()]);
    let plan = forward::plan("srv-b", &owned, &reachable);
    assert_eq!(plan.tls.len(), 2);
    let doc_b = ServerRouting {
        mesh: Some(MeshIngress {
            address: b_mesh,
            trusted: trusted.clone(),
        }),
        forwarding: Forwarding {
            peers: vec![Peer {
                key: "srv-a".into(),
                address: a_mesh,
            }],
            tls: plan.tls,
            http: plan.http,
            relay: plan.relay,
            panel: None,
        },
        ..ServerRouting::default()
    };
    doc_b.validate().unwrap();

    let layout = |ip: IpAddr| Layout {
        http: true,
        web: 80,
        websecure: Some(443),
        mesh: Some(MeshLayout {
            address: ip,
            trusted: trusted.clone(),
        }),
        ..Layout::default()
    };
    let tmp = tempfile::tempdir().unwrap();
    edge(
        &edge_a,
        &layout(a_mesh),
        &[
            (
                "kubeify-routing.yml",
                render::to_file(&render::edge_routing(&doc_a, None)),
            ),
            ("app.yml", render::to_file(&services)),
        ],
        &mesh,
        a_mesh,
        &[&apps],
        tmp.path(),
    );
    // B's own containers' ranges: restricted names are never forwarded for
    // them (the client is outside them).
    let b_internal = vec!["127.0.0.0/8".to_owned()];
    edge(
        &edge_b,
        &layout(b_mesh),
        &[(
            "kubeify-routing.yml",
            render::to_file(&render::edge_routing_guarded(&doc_b, None, &b_internal)),
        )],
        &mesh,
        b_mesh,
        &[&public],
        tmp.path(),
    );
    let b_pub = ip_on(&edge_b, &public);
    wait_for("A's mesh routers", || {
        api(&edge_a, "/api/http/routers/d-dapp-mesh@file").is_some()
    })
    .await;
    wait_for("B's TCP forward", || {
        api(&edge_b, "/api/tcp/routers?per_page=100")
            .is_some_and(|v| v.to_string().contains("app.example.com"))
    })
    .await;
    // The client resolves both names to B (only B is on its network).
    let (ok, out) = docker(&[
        "exec",
        &client,
        "sh",
        "-c",
        &format!(
            "printf '%s app.example.com\\n%s deny.example.com\\n' {b_pub} {b_pub} >> /etc/hosts"
        ),
    ]);
    assert!(ok, "{out}");

    // 1. HTTPS through B: passthrough to A, the app sees the client.
    let mut body = String::new();
    for _ in 0..25 {
        let (ok, b) = fetch(&client, "https://app.example.com/", &[]);
        body = b;
        if ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert_eq!(header(&body, "X-Kubeify-Mw"), Some("applied"), "{body}");
    assert_eq!(
        header(&body, "X-Forwarded-For"),
        Some(client_ip.to_string().as_str()),
        "the app sees the client over TLS passthrough + PROXY v2: {body}"
    );
    assert_eq!(header(&body, "X-Forwarded-Proto"), Some("https"), "{body}");
    // B never terminated it: no HTTP router of B names the host.
    let b_http = api(&edge_b, "/api/http/routers?per_page=100").unwrap();
    assert!(
        !b_http
            .to_string()
            .contains("websecure\",\"rule\":\"Host(`app"),
        "{b_http}"
    );

    // 2. Plain HTTP through B: forwarded to A's meshweb; the client's own
    //    address is the first X-Forwarded-For entry, the allowlist (mesh
    //    variant) admits it, the headers middleware ran.
    let (ok, body) = fetch(&client, "http://app.example.com/", &[]);
    assert!(ok, "{body}");
    assert_eq!(header(&body, "X-Kubeify-Mw"), Some("applied"), "{body}");
    let xff = header(&body, "X-Forwarded-For").unwrap_or_default();
    assert_eq!(
        xff.split(',').next().map(str::trim),
        Some(client_ip.to_string().as_str()),
        "{body}"
    );

    // 3. Spoofing: a client-supplied X-Forwarded-For is dropped at B's
    //    public entrypoint, so an allowlist admitting only the claimed
    //    address refuses the client (HTTP and HTTPS).
    for url in ["http://deny.example.com/", "https://deny.example.com/"] {
        let (ok, body) = fetch(&client, url, &["X-Forwarded-For: 198.51.100.7"]);
        assert!(!ok && body.contains("403"), "{url}: {body}");
    }

    // 3b. Only peers are trusted on the mesh entrypoints: a peer's
    //     X-Forwarded-For is believed, another mesh device's is not, so it
    //     cannot claim an allowlisted address.
    let (ok, body) = fetch(
        &edge_b,
        &format!("http://{a_mesh}:8450/"),
        &["Host: deny.example.com", "X-Forwarded-For: 198.51.100.7"],
    );
    assert!(ok, "a peer's forwarded client address is trusted: {body}");
    let (ok, body) = fetch(
        &device,
        &format!("http://{a_mesh}:8450/"),
        &["Host: deny.example.com", "X-Forwarded-For: 198.51.100.7"],
    );
    assert!(
        !ok && body.contains("403"),
        "a mesh device that is not a peer is not trusted: {body}"
    );

    // 4. No loops: B's mesh entrypoints carry only B's own routes (none):
    //    A's name sent there from the mesh is not forwarded back.
    let (ok, out) = fetch(
        &edge_a,
        &format!("http://{b_mesh}:8450/"),
        &["Host: app.example.com"],
    );
    assert!(
        !ok && out.contains("404"),
        "B's meshweb never forwards: {out}"
    );

    // 5. The owner goes away: B fails fast — 504 when nothing answers
    //    within the 3 s dial timeout (a stopped host), 502 when the
    //    connection is refused; TLS is closed.
    let (ok, out) = docker(&["stop", "-t", "1", &edge_a]);
    assert!(ok, "{out}");
    let started = Instant::now();
    let (ok, body) = fetch(&client, "http://app.example.com/", &[]);
    assert!(
        !ok && (body.contains("502") || body.contains("504")),
        "{body}"
    );
    let (ok, _) = fetch(&client, "https://app.example.com/", &[]);
    assert!(!ok);
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "an unreachable owner fails within the dial timeouts ({:?})",
        started.elapsed()
    );
}
