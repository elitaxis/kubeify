//! Behind Cloudflare (decision n77) against the pinned edge Traefik: edge
//! A owns the names (a whoami behind them), edge B owns nothing and
//! forwards over a "mesh" network (n60). On the "public" network a
//! container at a fixed address plays Cloudflare (the document's ranges
//! are its `/32`; real ranges are global addresses, which a test network
//! cannot have), another one is a direct client.
//!
//! - From "Cloudflare", allowlists and rate limits see the visitor: the
//!   right-most `X-Forwarded-For` entry that is not Cloudflare's, so a
//!   visitor's own (left) entries cannot pick it. Direct, through B's
//!   port 80 forward (A's `meshweb`) and through B's TLS passthrough (A's
//!   `meshsecure`, PROXY v2).
//! - A direct client cannot claim an address: its `X-Forwarded-For` is
//!   dropped and its `CF-Connecting-IP` removed before the app.
//! - Requests from "Cloudflare" lose the `X-Forwarded-*` headers a visitor
//!   could pass through it (`X-Forwarded-Host` …) and keep
//!   `CF-Connecting-IP`.
//!
//! The static arguments, documents and planner are the product's own.
//! Needs Docker; skipped without the CLI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use kubeify_agent::docker::edge::{Layout, MeshLayout, traefik_args};
use kubeify_core::routing::forward::{self, OwnedRoute};
use kubeify_core::routing::model::{Forwarding, MeshIngress, Peer};
use kubeify_core::routing::origin::CloudflareOrigin;
use kubeify_core::routing::traefik as render;
use kubeify_core::routing::{HttpRoute, RateLimit, ServerRouting, Upstream, WwwRedirect};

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

/// A network with a `/24` of its own (`10.<second>.x.0/24`).
fn network(name: &str, second: u8) -> String {
    let seed = uuid::Uuid::now_v7().as_u128();
    for i in 0..20_u128 {
        let x = ((seed >> 8) + i * 37) % 250 + 2;
        let subnet = format!("10.{second}.{x}.0/24");
        if docker(&["network", "create", "--subnet", &subnet, name]).0 {
            return subnet.trim_end_matches(".0/24").to_owned();
        }
    }
    panic!("no free 10.{second}.x.0/24 subnet");
}

/// A sleeping container (the Traefik image has busybox `wget`).
fn idle(name: &str, network: &str, ip: &str) {
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        name,
        "--network",
        network,
        "--ip",
        ip,
        "--entrypoint",
        "sleep",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
        "600",
    ]);
    assert!(ok, "{out}");
}

/// Creates an edge with the agent's static arguments, loads `files`, joins
/// `more` networks (`(network, ip)`) and starts it.
fn edge(
    name: &str,
    layout: &Layout,
    files: &[(&str, String)],
    first: (&str, &str),
    more: &[(&str, &str)],
    dir: &std::path::Path,
) {
    let mut args: Vec<String> = vec![
        "create".into(),
        "--name".into(),
        name.into(),
        "--network".into(),
        first.0.into(),
        "--ip".into(),
        first.1.into(),
        kubeify_server::config::DEFAULT_EDGE_IMAGE.into(),
    ];
    args.extend(traefik_args(layout));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, out) = docker(&refs);
    assert!(ok, "{out}");
    for (n, ip) in more {
        let (ok, out) = docker(&["network", "connect", "--ip", ip, n, name]);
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

/// busybox `wget` in `container` to `ip` with `Host: host` (HTTP), or by
/// name through `/etc/hosts` (HTTPS): `(ok, output)`.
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

fn status_ok(r: &(bool, String)) -> bool {
    r.0
}

fn refused(r: &(bool, String), code: &str) -> bool {
    !r.0 && r.1.contains(code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn behind_cloudflare_the_visitor_is_seen_and_cannot_be_forged() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let tag = &uuid::Uuid::now_v7().simple().to_string()[20..];
    let (public, mesh, apps) = (
        format!("kcf-pub-{tag}"),
        format!("kcf-mesh-{tag}"),
        format!("kcf-app-{tag}"),
    );
    let (edge_a, edge_b, app, cf, direct) = (
        format!("kcf-edge-a-{tag}"),
        format!("kcf-edge-b-{tag}"),
        format!("kcf-whoami-{tag}"),
        format!("kcf-cloudflare-{tag}"),
        format!("kcf-client-{tag}"),
    );
    let mut cleanup = Cleanup {
        containers: vec![
            cf.clone(),
            direct.clone(),
            edge_a.clone(),
            edge_b.clone(),
            app.clone(),
        ],
        networks: Vec::new(),
    };
    let pub_base = network(&public, 253);
    cleanup.networks.push(public.clone());
    let mesh_base = network(&mesh, 254);
    cleanup.networks.push(mesh.clone());
    let (ok, out) = docker(&["network", "create", &apps]);
    assert!(ok, "{out}");
    cleanup.networks.push(apps.clone());

    let cf_ip = format!("{pub_base}.50");
    let direct_ip = format!("{pub_base}.60");
    let a_pub = format!("{pub_base}.10");
    let b_pub = format!("{pub_base}.11");
    let a_mesh: IpAddr = format!("{mesh_base}.10").parse().unwrap();
    let b_mesh: IpAddr = format!("{mesh_base}.11").parse().unwrap();
    let trusted = vec![format!("{a_mesh}/32"), format!("{b_mesh}/32")];
    // "Cloudflare": one address (real documents carry Cloudflare's global
    // ranges, which `CloudflareOrigin::validate` insists on).
    let cloudflare = CloudflareOrigin {
        ranges: vec![format!("{cf_ip}/32")],
        firewall_only: false,
        ..CloudflareOrigin::default()
    };
    idle(&cf, &public, &cf_ip);
    idle(&direct, &public, &direct_ip);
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

    // The visitor Cloudflare names; another address a visitor may claim.
    let visitor = "198.51.100.7";
    let mut allow = route("dallow", "allow.example.com");
    allow.ip_allowlist = vec![format!("{visitor}/32")];
    let echo = route("decho", "echo.example.com");
    let mut limited = route("drl", "rl.example.com");
    limited.rate_limit = Some(RateLimit {
        average: 1,
        burst: 1,
    });
    let doc_a = ServerRouting {
        routes: vec![allow, echo, limited],
        mesh: Some(MeshIngress {
            address: a_mesh,
            trusted: trusted.clone(),
        }),
        cloudflare: Some(cloudflare.clone()),
        ..ServerRouting::default()
    };
    let services = serde_json::json!({"http": {"services": render::http_services(
        "app", &[(80, Upstream::default())], std::slice::from_ref(&app))}});
    let owned: Vec<OwnedRoute> = ["allow.example.com", "echo.example.com", "rl.example.com"]
        .iter()
        .map(|h| OwnedRoute {
            owner: "srv-a".into(),
            hostname: (*h).to_owned(),
            path_prefix: "/".into(),
            https_redirect: false,
            www_redirect: WwwRedirect::None,
            restricted: *h == "allow.example.com",
            customer_hosts: Vec::new(),
        })
        .collect();
    let reachable = BTreeSet::from(["srv-a".to_owned(), "srv-b".to_owned()]);
    let plan = forward::plan("srv-b", &owned, &reachable);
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
        cloudflare: Some(cloudflare.clone()),
        ..ServerRouting::default()
    };
    let layout = |ip: IpAddr| Layout {
        http: true,
        web: 80,
        websecure: Some(443),
        mesh: Some(MeshLayout {
            address: ip,
            trusted: trusted.clone(),
        }),
        cloudflare: cloudflare.ranges.clone(),
        ..Layout::default()
    };
    let internal = vec!["127.0.0.0/8".to_owned()];
    let tmp = tempfile::tempdir().unwrap();
    edge(
        &edge_a,
        &layout(a_mesh),
        &[
            (
                "kubeify-routing.yml",
                render::to_file(&render::edge_routing_guarded(&doc_a, None, &internal)),
            ),
            ("app.yml", render::to_file(&services)),
        ],
        (&public, &a_pub),
        &[(&mesh, &a_mesh.to_string())],
        tmp.path(),
    );
    let (ok, out) = docker(&["network", "connect", &apps, &edge_a]);
    assert!(ok, "{out}");
    edge(
        &edge_b,
        &layout(b_mesh),
        &[(
            "kubeify-routing.yml",
            render::to_file(&render::edge_routing_guarded(&doc_b, None, &internal)),
        )],
        (&public, &b_pub),
        &[(&mesh, &b_mesh.to_string())],
        tmp.path(),
    );
    wait_for("A's Cloudflare routers", || {
        api(&edge_a, "/api/http/routers/d-dallow-tls-cf@file").is_some()
            && api(&edge_a, "/api/http/routers/d-decho-web-cf@file").is_some()
    })
    .await;
    wait_for("B's forwards", || {
        api(&edge_b, "/api/tcp/routers?per_page=100")
            .is_some_and(|v| v.to_string().contains("allow.example.com"))
            && api(&edge_b, "/api/http/routers?per_page=100")
                .is_some_and(|v| v.to_string().contains("allow.example.com"))
    })
    .await;
    for c in [&cf, &direct] {
        let (ok, out) = docker(&[
            "exec",
            c,
            "sh",
            "-c",
            &format!(
                "printf '%s allow.example.com\\n%s echo.example.com\\n%s rl.example.com\\n' {b_pub} {b_pub} {b_pub} >> /etc/hosts"
            ),
        ]);
        assert!(ok, "{out}");
    }
    let http = |edge_ip: &str, host: &str| (format!("http://{edge_ip}/"), format!("Host: {host}"));
    // Retries while Traefik settles (first requests may race the routers).
    let mut first = (false, String::new());
    for _ in 0..25 {
        let (u, h) = http(&a_pub, "echo.example.com");
        first = fetch(&cf, &u, &[&h]);
        if first.0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert!(first.0, "{}", first.1);

    // 1. Allowlist, straight to the owner (A's `web`): the visitor
    //    Cloudflare names passes; a visitor claiming it in its own (left)
    //    entry does not; a direct client's header is dropped.
    let xff_ok = format!("X-Forwarded-For: {visitor}");
    let xff_claim = format!("X-Forwarded-For: {visitor}, 203.0.113.50");
    let (u, h) = http(&a_pub, "allow.example.com");
    assert!(status_ok(&fetch(&cf, &u, &[&h, &xff_ok])));
    assert!(refused(&fetch(&cf, &u, &[&h, &xff_claim]), "403"));
    assert!(refused(&fetch(&direct, &u, &[&h, &xff_ok]), "403"));
    // Over TLS to A (websecure, the -cf router), by name via /etc/hosts.
    let (ok, out) = docker(&[
        "exec",
        &cf,
        "sh",
        "-c",
        &format!(
            "sed 's/^{b_pub} /{a_pub} /' /etc/hosts > /tmp/hosts && cat /tmp/hosts > /etc/hosts"
        ),
    ]);
    assert!(ok, "{out}");
    assert!(status_ok(&fetch(
        &cf,
        "https://allow.example.com/",
        &[&xff_ok]
    )));
    assert!(refused(
        &fetch(&cf, "https://allow.example.com/", &[&xff_claim]),
        "403"
    ));
    let (ok, out) = docker(&[
        "exec",
        &cf,
        "sh",
        "-c",
        &format!(
            "sed 's/^{a_pub} /{b_pub} /' /etc/hosts > /tmp/hosts && cat /tmp/hosts > /etc/hosts"
        ),
    ]);
    assert!(ok, "{out}");

    // 2. Through B (route from any server): port 80 is forwarded to A's
    //    meshweb, which skips the peer and Cloudflare in X-Forwarded-For;
    //    HTTPS is passed through to A's meshsecure (PROXY v2), where the
    //    Cloudflare router reads the visitor.
    let (u, h) = http(&b_pub, "allow.example.com");
    assert!(status_ok(&fetch(&cf, &u, &[&h, &xff_ok])), "via B, HTTP");
    assert!(refused(&fetch(&cf, &u, &[&h, &xff_claim]), "403"));
    assert!(refused(&fetch(&direct, &u, &[&h, &xff_ok]), "403"));
    assert!(status_ok(&fetch(
        &cf,
        "https://allow.example.com/",
        &[&xff_ok]
    )));
    assert!(refused(
        &fetch(&cf, "https://allow.example.com/", &[&xff_claim]),
        "403"
    ));
    assert!(refused(
        &fetch(&direct, "https://allow.example.com/", &[&xff_ok]),
        "403"
    ));

    // 3. Headers the app sees. From Cloudflare: the visitor in
    //    X-Forwarded-For, CF-Connecting-IP kept, forged forwarded headers
    //    gone (directly and through B).
    let forged = [
        "X-Forwarded-Host: evil.example.net",
        "X-Forwarded-Uri: /admin",
        "X-Forwarded-Prefix: /x",
    ];
    for edge_ip in [&a_pub, &b_pub] {
        let (u, h) = http(edge_ip, "echo.example.com");
        let cf_conn = format!("Cf-Connecting-Ip: {visitor}");
        let mut hs = vec![h.as_str(), xff_ok.as_str(), cf_conn.as_str()];
        hs.extend(forged);
        let (ok, body) = fetch(&cf, &u, &hs);
        assert!(ok, "{body}");
        let xff = header(&body, "X-Forwarded-For").unwrap_or_default();
        assert!(
            xff.starts_with(&format!("{visitor}, {cf_ip}")),
            "via {edge_ip}: {body}"
        );
        assert_eq!(header(&body, "Cf-Connecting-Ip"), Some(visitor), "{body}");
        assert_ne!(
            header(&body, "X-Forwarded-Host"),
            Some("evil.example.net"),
            "{body}"
        );
        assert!(header(&body, "X-Forwarded-Uri").is_none(), "{body}");
        assert!(header(&body, "X-Forwarded-Prefix").is_none(), "{body}");
        // A direct client: its own address only, no CDN headers.
        let (ok, body) = fetch(&direct, &u, &[&h, &xff_ok, &cf_conn, forged[0]]);
        assert!(ok, "{body}");
        let xff = header(&body, "X-Forwarded-For").unwrap_or_default();
        assert!(xff.starts_with(&direct_ip), "via {edge_ip}: {body}");
        assert!(!xff.contains(visitor), "{body}");
        assert!(header(&body, "Cf-Connecting-Ip").is_none(), "{body}");
        assert_ne!(
            header(&body, "X-Forwarded-Host"),
            Some("evil.example.net"),
            "{body}"
        );
    }

    // 4. Rate limits count per visitor, not per Cloudflare address.
    let (u, h) = http(&a_pub, "rl.example.com");
    let v1 = "X-Forwarded-For: 198.51.100.21";
    let v2 = "X-Forwarded-For: 198.51.100.22";
    let mut limited = false;
    for _ in 0..4 {
        if refused(&fetch(&cf, &u, &[&h, v1]), "429") {
            limited = true;
            break;
        }
    }
    assert!(limited, "one visitor is limited");
    assert!(
        status_ok(&fetch(&cf, &u, &[&h, v2])),
        "another visitor behind the same Cloudflare address is not"
    );
    assert!(status_ok(&fetch(&direct, &u, &[&h, v1])));
}
