//! The "no site here" page (decision n65) against the pinned edge Traefik:
//! one edge with the agent's static arguments and the product's own
//! documents (`kubeify_core::routing::traefik`), the agent's responder
//! (`kubeify_agent::not_found::serve`) running in this test process:
//!
//! - an unknown host name answers 404 with the page (host named, escaped,
//!   `Cache-Control: no-store`) over HTTP and over HTTPS (Traefik's default
//!   certificate for the unknown SNI);
//! - the catch-all never shadows anything: a known route (HTTP and HTTPS),
//!   a wildcard route, a path route (its host's other paths get the page),
//!   the ACME challenge path on any host, and a port 80 forward to another
//!   server (n60);
//! - a request by address keeps Traefik's own 404.
//!
//! In production the responder listens on the edge's own loopback (the
//! agent binds it inside the container's network namespace); here the
//! catch-all names an address of this host the containers reach. Needs
//! Docker; skipped without the CLI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::time::Duration;

use kubeify_agent::docker::edge::{Layout, MeshLayout, ROUTING_FILE, traefik_args};
use kubeify_core::routing::model::{AcmeTarget, Forwarding, HttpForward, MeshIngress, Peer};
use kubeify_core::routing::traefik as render;
use kubeify_core::routing::{HttpRoute, ServerRouting, Upstream, WwwRedirect};
use tokio_util::sync::CancellationToken;

const WHOAMI: &str = "mirror.gcr.io/traefik/whoami:v1.11.0";

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker").args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

fn must(args: &[&str]) -> String {
    let (ok, out) = docker(args);
    assert!(ok, "docker {args:?}: {out}");
    out
}

/// Removes containers, then the network, whatever happens.
struct Cleanup {
    containers: Vec<String>,
    network: String,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = docker(&["rm", "-f", c]);
        }
        let _ = docker(&["network", "rm", &self.network]);
    }
}

fn ip_on(container: &str, network: &str) -> IpAddr {
    let out = must(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{network}\").IPAddress}}}}"),
        container,
    ]);
    out.trim()
        .parse()
        .unwrap_or_else(|_| panic!("ip of {container}: {out}"))
}

fn host_port(container: &str, port: u16) -> u16 {
    let out = must(&["port", container, &format!("{port}/tcp")]);
    out.lines()
        .find_map(|l| l.strip_prefix("127.0.0.1:"))
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("published port of {container}:{port}: {out}"))
}

/// An address of this host the containers on `net` reach port `port` at
/// (Docker Desktop: `host.docker.internal` or the WSL address; Linux: the
/// host's own addresses).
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
        // The responder answers 404 to everything: busybox `wget` reports
        // it as an error naming the status.
        let (_, out) = docker(&[
            "run",
            "--rm",
            "--network",
            net,
            "--entrypoint",
            "wget",
            kubeify_server::config::DEFAULT_EDGE_IMAGE,
            "-T",
            "3",
            "-O",
            "/dev/null",
            &format!("http://{c}:{port}/"),
        ]);
        if out.contains("404 Not Found") {
            return c.clone();
        }
    }
    panic!("no address of this host is reachable from containers (tried {candidates:?})");
}

fn route(id: &str, host: &str, path: &str) -> HttpRoute {
    HttpRoute {
        id: id.into(),
        key: "app".into(),
        network: String::new(),
        hostname: host.into(),
        path_prefix: path.into(),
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

/// `(status, headers, body)` of `GET <scheme>://<host><path>` sent to the
/// edge's published port, with `host` as SNI and `Host`.
async fn get(
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
) -> (u16, reqwest::header::HeaderMap, String) {
    let mut b = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10));
    let authority = if host.parse::<IpAddr>().is_ok() {
        format!("{host}:{port}")
    } else {
        b = b.resolve(host, SocketAddr::from(([127, 0, 0, 1], port)));
        format!("{host}:{port}")
    };
    let r = b
        .build()
        .unwrap()
        .get(format!("{scheme}://{authority}{path}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("{scheme}://{authority}{path}: {e}"));
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    (status, headers, r.text().await.unwrap())
}

fn assert_page(status: u16, headers: &reqwest::header::HeaderMap, body: &str, host: &str) {
    assert_eq!(status, 404, "{body}");
    assert_eq!(headers["cache-control"], "no-store", "{headers:?}");
    assert_eq!(
        headers["content-type"], "text/html; charset=utf-8",
        "{headers:?}"
    );
    assert!(body.contains("<h1>This site doesn't exist</h1>"), "{body}");
    assert!(
        body.contains(&format!(
            "No site is set up at <span class=\"host\">{host}</span>."
        )),
        "{body}"
    );
    assert!(!body.to_ascii_lowercase().contains("kubeify"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_host_names_get_the_page_and_nothing_else_changes() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let tag = &uuid::Uuid::now_v7().simple().to_string()[20..];
    let net = format!("knf-net-{tag}");
    let (edge, app, acme, peer) = (
        format!("knf-edge-{tag}"),
        format!("knf-app-{tag}"),
        format!("knf-acme-{tag}"),
        format!("knf-peer-{tag}"),
    );
    let _cleanup = Cleanup {
        containers: vec![edge.clone(), app.clone(), acme.clone(), peer.clone()],
        network: net.clone(),
    };
    must(&["network", "create", &net]);

    // The responder, as the agent runs it.
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let responder_port = listener.local_addr().unwrap().port();
    let stop = CancellationToken::new();
    let state = tempfile::tempdir().unwrap();
    let certs = kubeify_agent::tls_store::edge_host_dir(state.path());
    std::fs::create_dir_all(&certs).unwrap();
    std::fs::write(
        certs.join("state.json"),
        r#"{"revision":1,"installed":1,"names":[],"trusted":[{"names":["secure.example.com"],"not_after":99999999999}]}"#,
    )
    .unwrap();
    tokio::spawn(kubeify_agent::not_found::serve(
        listener,
        kubeify_agent::not_found::Pages::new(state.path().to_owned()),
        stop.clone(),
    ));
    let _stop = stop.drop_guard();
    let reach = container_reachable_host(&net, responder_port);

    // The app, a stand-in for the control plane's challenge responder and
    // another server's `meshweb` (whoami answers any path with 200 and
    // echoes the request).
    for (name, args) in [
        (&app, vec![]),
        (&acme, vec![]),
        (&peer, vec!["--port", "8450"]),
    ] {
        let mut a = vec![
            "run",
            "-d",
            "--name",
            name,
            "--hostname",
            name,
            "--network",
            &net,
            WHOAMI,
        ];
        a.extend(args);
        must(&a);
    }
    let acme_ip = ip_on(&acme, &net);
    let peer_ip = ip_on(&peer, &net);

    let spec = ServerRouting {
        routes: vec![
            route("dapp", "app.example.com", "/"),
            route("dwild", "*.apps.example.com", "/"),
            // n60's known case: a path route only; the rest of the name
            // has no route here.
            route("dapi", "split.example.com", "/api"),
        ],
        acme: AcmeTarget::Mesh {
            urls: vec![format!("http://{acme_ip}:80")],
        },
        mesh: Some(MeshIngress {
            address: "10.254.0.1".parse().unwrap(),
            trusted: vec!["10.254.0.2/32".into()],
        }),
        forwarding: Forwarding {
            peers: vec![Peer {
                key: "srv-b".into(),
                address: peer_ip,
            }],
            http: vec![HttpForward {
                hostname: "elsewhere.example.com".into(),
                path_prefix: "/".into(),
                peer: "srv-b".into(),
                https_redirect: false,
                restricted: false,
                customer_hosts: Vec::new(),
            }],
            ..Forwarding::default()
        },
        ..ServerRouting::default()
    };
    spec.validate().unwrap();
    let layout = Layout {
        http: true,
        web: 80,
        websecure: Some(443),
        mesh: Some(MeshLayout {
            address: "10.254.0.1".parse().unwrap(),
            trusted: vec!["10.254.0.2/32".into()],
        }),
        ..Layout::default()
    };
    let services = serde_json::json!({"http": {"services": render::http_services(
        "app", &[(80, Upstream::default())], std::slice::from_ref(&app))}});
    let files = [
        (
            ROUTING_FILE.to_owned(),
            render::to_file(&render::edge_routing(&spec, None)),
        ),
        ("app.yml".to_owned(), render::to_file(&services)),
        (
            render::NOT_FOUND_FILE.to_owned(),
            render::to_file(&render::not_found_routing(
                &format!("{reach}:{responder_port}"),
                true,
                false,
            )),
        ),
    ];

    let mut args: Vec<String> = [
        "create",
        "--name",
        &edge,
        "--network",
        &net,
        "-p",
        "127.0.0.1::80",
        "-p",
        "127.0.0.1::443",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    args.extend(traefik_args(&layout));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    must(&refs);
    let tmp = tempfile::tempdir().unwrap();
    let dynamic = tmp.path().join("dynamic");
    std::fs::create_dir_all(&dynamic).unwrap();
    for (name, body) in &files {
        std::fs::write(dynamic.join(name), body).unwrap();
    }
    must(&[
        "cp",
        &format!("{}/.", tmp.path().display()),
        &format!("{edge}:/etc/kubeify-edge/"),
    ]);
    must(&["start", &edge]);
    let web = host_port(&edge, 80);
    let websecure = host_port(&edge, 443);

    // Every router of the three files is served (none in error).
    let mut ready = false;
    for _ in 0..100 {
        let (ok, out) = docker(&[
            "exec",
            &edge,
            "wget",
            "-q",
            "-O",
            "-",
            "http://127.0.0.1:9180/api/http/routers?per_page=1000",
        ]);
        if ok && out.contains("kubeify-not-found-tls@file") && out.contains("d-dapp-web@file") {
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            let bad: Vec<&serde_json::Value> = v
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["status"] != "enabled")
                .collect();
            assert!(bad.is_empty(), "routers in error: {bad:?}");
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ready, "the edge never served the routers");

    // 1. Unknown names: the page, over HTTP and HTTPS.
    let (st, h, body) = get("http", "nothing.example.com", web, "/some/path?q=1").await;
    assert_page(st, &h, &body, "nothing.example.com");
    let (st, h, body) = get("https", "nothing.example.com", websecure, "/").await;
    assert_page(st, &h, &body, "nothing.example.com");
    // A name one label too deep for the wildcard is unknown too.
    let (st, h, body) = get("http", "a.b.apps.example.com", web, "/").await;
    assert_page(st, &h, &body, "a.b.apps.example.com");

    // Once the edge has a trusted certificate for a name (n92), plain HTTP
    // moves to HTTPS, where the page is; there it never redirects.
    let (st, h, _) = get("http", "secure.example.com", web, "/some/path?q=1").await;
    assert_eq!(st, 302);
    assert_eq!(h["location"], "https://secure.example.com/some/path?q=1");
    assert_eq!(h["cache-control"], "no-store");
    let (st, h, body) = get("https", "secure.example.com", websecure, "/").await;
    assert_page(st, &h, &body, "secure.example.com");

    // 2. Known routes are untouched.
    for (scheme, port) in [("http", web), ("https", websecure)] {
        let (st, _, body) = get(scheme, "app.example.com", port, "/").await;
        assert_eq!(st, 200, "{scheme}: {body}");
        assert!(body.contains("Host: app.example.com"), "{body}");
        let (st, _, body) = get(scheme, "x.apps.example.com", port, "/").await;
        assert_eq!(st, 200, "{scheme} wildcard: {body}");
    }
    // A path route: its path is served, the rest of the name gets the page.
    let (st, _, body) = get("https", "split.example.com", websecure, "/api/v1").await;
    assert_eq!(st, 200, "{body}");
    let (st, h, body) = get("https", "split.example.com", websecure, "/").await;
    assert_page(st, &h, &body, "split.example.com");

    // 3. The ACME challenge path wins on any host, known or not.
    for host in ["nothing.example.com", "app.example.com"] {
        let (st, _, body) = get("http", host, web, "/.well-known/acme-challenge/tok-123").await;
        assert_eq!(st, 200, "{host}: {body}");
        assert!(
            body.contains("GET /.well-known/acme-challenge/tok-123"),
            "{host}: {body}"
        );
        assert!(body.contains(&format!("Hostname: {acme}")), "{body}");
    }

    // 4. Another server's name is still forwarded (n60), not 404'd.
    let (st, _, body) = get("http", "elsewhere.example.com", web, "/").await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains(&format!("Hostname: {peer}")), "{body}");

    // 5. By address: Traefik's own 404, as before.
    let (st, _, body) = get("http", "127.0.0.1", web, "/").await;
    assert_eq!(st, 404);
    assert_eq!(body.trim(), "404 page not found");
}
