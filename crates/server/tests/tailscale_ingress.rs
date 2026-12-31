//! Tailscale-only domains (decision n94) with a real `tailscaled`: a
//! Headscale, a "server" (Docker in Docker with `tailscaled` on the same
//! host, as in production) and a client device on the tailnet. The server's
//! edge is put there by the agent's own code
//! (`kubeify_agent::docker::edge::apply_routing`) and `tailscale serve` by
//! its reconciler (`mesh::serve::Serve`):
//!
//! - the device reaches the private name on 443 and 80, over IPv4 and IPv6,
//!   and the app sees the device's tailnet address;
//! - the public names still work through the tailnet address, whose ports
//!   now lead to the edge;
//! - the same name on the server's public ports, from a container next to
//!   the edge, and with a forged PROXY header, gets the page of unknown
//!   names;
//! - a new environment network neither recreates the edge nor breaks it;
//! - without private names the handlers are gone and the tailnet address
//!   reaches the public ports as before.
//!
//! And, with the edge alone: a name that becomes private stays off the public
//! ports when the edge cannot be changed, and the Tailscale entrypoints come
//! up by themselves once another program frees their ports.
//!
//! Needs Docker with privileged containers and `/dev/net/tun`; skipped
//! without the CLI. `KEEP=1` leaves the containers for a look.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::print_stdout, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kubeify_agent::docker::edge::{self, ResourceRoutes};
use kubeify_agent::docker::ops::Quiet;
use kubeify_agent::mesh::serve::Serve;
use kubeify_agent::mesh::tailscale::TailscaleCli;
use kubeify_core::routing::model::{TAIL_WEB_PORT, TAIL_WEBSECURE_PORT, TAILNET_RANGES};
use kubeify_core::routing::traefik as render;
use kubeify_core::routing::{HttpRoute, ServerRouting, TailscaleIngress, Upstream, WwwRedirect};
use kubeify_proto::agent::v1 as pb;

const DIND: &str = "mirror.gcr.io/library/docker:29-dind";
const TAILSCALE: &str = "mirror.gcr.io/tailscale/tailscale:stable";
const HEADSCALE: &str = "mirror.gcr.io/headscale/headscale:0.27";
const WHOAMI: &str = "mirror.gcr.io/traefik/whoami:v1.11.0";
/// The server's public ports (80 and 443 cannot be test-bound here without
/// root; what the test proves does not depend on the numbers).
const WEB: u16 = 18080;
const WEBSECURE: u16 = 18443;

const CONFIG: &str = "server_url: http://headscale:8080
listen_addr: 0.0.0.0:8080
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: test
    region_name: test
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp_server_private.key
    automatically_add_embedded_derp_region: true
  urls: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: true
  base_domain: tail.test
  override_local_dns: false
  nameservers:
    global: []
policy:
  mode: database
";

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

/// Runs a command in a container until `ok` likes its output.
fn until(what: &str, container: &str, cmd: &str, ok: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, out) = docker(&["exec", container, "sh", "-c", cmd]);
        if ok(&out) {
            return out;
        }
        assert!(Instant::now() < deadline, "{what}: {out}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The inner Docker may answer inside its container before its published
/// port does.
async fn answers_from_here(ping: impl AsyncFn() -> Result<String, String>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while let Err(e) = ping().await {
        assert!(Instant::now() < deadline, "the server's Docker: {e}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Removes the containers, then the network, whatever happens.
struct Cleanup {
    containers: Vec<String>,
    network: String,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        if std::env::var_os("KEEP").is_some() {
            eprintln!("kept: {:?} on {}", self.containers, self.network);
            return;
        }
        let mut args = vec!["rm", "-f", "-v"];
        args.extend(self.containers.iter().map(String::as_str));
        let _ = docker(&args);
        let _ = docker(&["network", "rm", &self.network]);
    }
}

fn route(id: &str, host: &str, https_redirect: bool) -> HttpRoute {
    HttpRoute {
        id: id.into(),
        key: "app".into(),
        network: "kubeify-env-a".into(),
        hostname: host.into(),
        path_prefix: "/".into(),
        strip_prefix: false,
        target_port: 80,
        https_redirect,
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

/// GETs `url` from `container` (busybox `wget`), with every test name
/// resolving to `ip` there. Returns headers and body, or the error.
fn get(container: &str, ip: &str, url: &str) -> String {
    let hosts = format!(
        "printf '%s wiki.example.test plain.example.test app.example.test unknown.example.test\\n' '{ip}' > /tmp/h; cat /tmp/h > /etc/hosts; "
    );
    docker(&[
        "exec",
        container,
        "sh",
        "-c",
        &format!("{hosts}wget -q -S -T 8 --no-check-certificate -O - '{url}' 2>&1"),
    ])
    .1
}

/// The app answered, and saw `client`.
#[track_caller]
fn assert_app(out: &str, client: &str) {
    assert!(out.contains("Name: app"), "not the app: {out}");
    assert!(
        out.contains(&format!("X-Forwarded-For: {client}")),
        "the app did not see {client}: {out}"
    );
}

/// Nothing of the app: the page of unknown names answered.
#[track_caller]
fn assert_unknown(out: &str) {
    assert!(
        out.contains("Name: unknown-page") && !out.contains("Name: app"),
        "expected the page of unknown names: {out}"
    );
}

/// The Tailscale entrypoints' ports are looked for on this host: one test at
/// a time.
static PORTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn a_tailnet_device_reaches_private_names_and_nobody_else_does() {
    if !docker(&["version", "--format", "{{.Server.Version}}"]).0 {
        eprintln!("skipped: docker unavailable");
        return;
    }
    let _ports = PORTS.lock().await;
    let id = uuid::Uuid::now_v7().simple().to_string();
    let name = |n: &str| format!("kubeify-tsdom-{}-{n}", &id[20..]);
    let (net, head, srv, dev, out) = (
        name("net"),
        name("headscale"),
        name("server"),
        name("device"),
        name("outside"),
    );
    let _cleanup = Cleanup {
        containers: vec![head.clone(), srv.clone(), dev.clone(), out.clone()],
        network: net.clone(),
    };
    must(&["network", "create", &net]);
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("headscale");
    std::fs::create_dir(&etc).unwrap();
    std::fs::write(etc.join("config.yaml"), CONFIG).unwrap();

    // Headscale, the server, a device and someone who is not on the
    // tailnet, all on one ordinary network.
    must(&[
        "create",
        "--name",
        &head,
        "--network",
        &net,
        "--network-alias",
        "headscale",
        "--tmpfs",
        "/var/run/headscale",
        "--tmpfs",
        "/var/lib/headscale",
        HEADSCALE,
        "serve",
    ]);
    must(&["cp", &etc.display().to_string(), &format!("{head}:/etc/")]);
    must(&["start", &head]);
    must(&[
        "run",
        "-d",
        "--privileged",
        "--name",
        &srv,
        "--network",
        &net,
        "-e",
        "DOCKER_TLS_CERTDIR=",
        "-p",
        "127.0.0.1::2375",
        DIND,
        "--tls=false",
    ]);
    must(&[
        "run",
        "-d",
        "--privileged",
        "--name",
        &dev,
        "--network",
        &net,
        "--entrypoint",
        "tailscaled",
        TAILSCALE,
        "--state=mem:",
    ]);
    must(&[
        "run",
        "-d",
        "--name",
        &out,
        "--network",
        &net,
        "--entrypoint",
        "sleep",
        TAILSCALE,
        "600",
    ]);
    // Tailscale on the server itself, next to its Docker.
    for bin in ["tailscale", "tailscaled"] {
        let local = tmp.path().join(bin).display().to_string();
        must(&["cp", &format!("{dev}:/usr/local/bin/{bin}"), &local]);
        must(&["cp", &local, &format!("{srv}:/usr/local/bin/{bin}")]);
    }
    must(&[
        "exec",
        "-d",
        &srv,
        "sh",
        "-c",
        "mkdir -p /var/run/tailscale; tailscaled --state=mem: > /tmp/tailscaled.log 2>&1",
    ]);
    let key = {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !docker(&["exec", &head, "headscale", "users", "create", "t"]).0 {
            assert!(
                Instant::now() < deadline,
                "headscale: {}",
                docker(&["logs", &head]).1
            );
            std::thread::sleep(Duration::from_millis(300));
        }
        let k = must(&[
            "exec",
            &head,
            "headscale",
            "preauthkeys",
            "create",
            "--user",
            "1",
            "--reusable",
        ]);
        // Next to the key it logs.
        k.lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.contains(' '))
            .unwrap()
            .to_owned()
    };
    for c in [&srv, &dev] {
        until(
            "tailscale up",
            c,
            &format!(
                "tailscale up --login-server=http://headscale:8080 --auth-key={key} --accept-dns=false --timeout=20s && echo joined"
            ),
            |o| o.contains("joined"),
        );
    }
    let ip = |c: &str, v: &str| must(&["exec", c, "tailscale", "ip", v]).trim().to_owned();
    let (srv4, srv6) = (ip(&srv, "-4"), ip(&srv, "-6"));
    let (dev4, dev6) = (ip(&dev, "-4"), ip(&dev, "-6"));
    until(
        "the device reaches the server",
        &dev,
        &format!("tailscale ping --c 3 --timeout 3s {srv4}"),
        |o| o.contains("pong"),
    );

    // The server's containers: the app, a tenant next to it and a stand-in
    // for the agent's page of unknown names.
    until("the server's Docker", &srv, "docker info", |o| {
        o.contains("Server Version")
    });
    let inner = |cmd: &str| must(&["exec", &srv, "sh", "-c", cmd]);
    inner("docker network create kubeify-env-a && docker network create kubeify-env-b");
    inner(&format!(
        "docker run -d --name app --network kubeify-env-a {WHOAMI} --name app && \
         docker run -d --name unknown-page --network kubeify-env-a {WHOAMI} --name unknown-page && \
         docker run -d --name tenant --network kubeify-env-a --entrypoint sleep {} 600",
        kubeify_server::config::DEFAULT_EDGE_IMAGE
    ));

    // The agent's own code puts the edge there.
    let port = must(&["port", &srv, "2375/tcp"]);
    let port = port.lines().next().unwrap().trim().to_owned();
    let remote =
        kubeify_agent::docker::Runtime::new(format!("tcp://{port}"), tmp.path().join("state"))
            .client()
            .map_err(|e| e.message)
            .unwrap();
    answers_from_here(async || remote.ping().await.map_err(|e| e.to_string())).await;
    let edge_dir = tmp.path().join("edge");
    let settings = pb::EdgeSettings {
        image: kubeify_server::config::DEFAULT_EDGE_IMAGE.to_owned(),
        web_port: u32::from(WEB),
        websecure_port: u32::from(WEBSECURE),
        ..pb::EdgeSettings::default()
    };
    edge::apply(
        &remote,
        &edge_dir,
        &settings,
        ResourceRoutes {
            resource_id: "app".into(),
            network: "kubeify-env-a".into(),
            ports: Vec::new(),
            backends: vec!["app".into()],
        },
        &Quiet,
    )
    .await
    .map_err(|e| e.message)
    .unwrap();
    let mut doc = ServerRouting {
        routes: vec![route("pub", "app.example.test", false)],
        tailscale: Some(TailscaleIngress {
            routes: vec![
                route("priv", "wiki.example.test", true),
                route("priv2", "plain.example.test", false),
            ],
            clients: TAILNET_RANGES.iter().map(|r| (*r).to_owned()).collect(),
        }),
        ..ServerRouting::default()
    };
    let mut revision = 0;
    let mut apply = async |doc: &ServerRouting| {
        revision += 1;
        let status = edge::apply_routing(
            &remote,
            &edge_dir,
            &pb::EdgeApplyRouting {
                revision,
                spec: serde_json::to_vec(doc).unwrap(),
                edge: Some(settings.clone()),
            },
            &Quiet,
        )
        .await
        .map_err(|e| e.message)
        .unwrap();
        assert!(status.warnings.is_empty(), "{:?}", status.warnings);
        // In production the agent's responder: here its routes lead to a
        // stand-in (the agent binds the real one inside the edge's network
        // namespace, `unknown_host_page.rs`).
        let page = render::to_file(&render::not_found_routing(
            "unknown-page:80",
            false,
            doc.tailscale.is_some(),
        ));
        let file = tmp.path().join(render::NOT_FOUND_FILE);
        std::fs::write(&file, page).unwrap();
        must(&[
            "cp",
            &file.display().to_string(),
            &format!("{srv}:/root/page.yml"),
        ]);
        must(&[
            "exec",
            &srv,
            "sh",
            "-c",
            // Renamed into place from inside, as the agent does: Traefik
            // misses files that `docker cp` puts into a watched directory.
            &format!(
                "docker cp /root/page.yml kubeify-edge:{staging}/page.yml && docker exec kubeify-edge mv {staging}/page.yml {}/{}",
                edge::DYNAMIC_DIR,
                render::NOT_FOUND_FILE,
                staging = edge::STAGING_DIR,
            ),
        ]);
        status
    };
    let status = apply(&doc).await;
    // Never among the ports the firewall opens.
    assert_eq!(
        status.published,
        [format!("{WEB}/tcp"), format!("{WEBSECURE}/tcp")]
    );
    let published = inner("docker port kubeify-edge");
    for p in [TAIL_WEB_PORT, TAIL_WEBSECURE_PORT] {
        assert!(
            published.contains(&format!("{p}/tcp -> 127.0.0.1:{p}")),
            "{published}"
        );
        assert!(!published.contains(&format!("0.0.0.0:{p}")), "{published}");
    }

    // ... and `tailscale serve`.
    let serve = Serve::new(
        Arc::new(TailscaleCli::via(&["docker", "exec", &srv, "tailscale"])),
        &tmp.path().join("state"),
    );
    let st = serve.reconcile(&edge::tail_state(&edge_dir)).await;
    assert_eq!(st.state, "ready", "{st:?}");
    assert!(st.addresses.contains(&srv4), "{st:?}");
    let shown = inner("tailscale serve status --json");
    for want in ["127.0.0.1:8452", "127.0.0.1:8453", "\"ProxyProtocol\": 2"] {
        assert!(shown.contains(want), "{shown}");
    }
    let edge_id = inner("docker inspect -f '{{.Id}}' kubeify-edge");
    until(
        "the routers",
        &srv,
        "docker exec kubeify-edge wget -q -O - http://127.0.0.1:9180/api/http/routers",
        |o| o.contains("kubeify-not-found-tls@file"),
    );

    let everything = |srv4: &str, srv6: &str| {
        // 443 and 80 over both address families: the app sees the device.
        assert_app(&get(&dev, srv4, "https://wiki.example.test/"), &dev4);
        assert_app(&get(&dev, srv6, "https://wiki.example.test/"), &dev6);
        assert_app(&get(&dev, srv4, "http://plain.example.test/"), &dev4);
        // The HTTPS redirect of a private name (busybox follows it).
        assert_app(&get(&dev, srv4, "http://wiki.example.test/"), &dev4);
        // Public names still work through the tailnet address.
        assert_app(&get(&dev, srv4, "https://app.example.test/"), &dev4);
        assert_app(&get(&dev, srv4, "http://app.example.test/"), &dev4);
        // Unknown names get the page there too.
        assert_unknown(&get(&dev, srv4, "https://unknown.example.test/"));
    };
    everything(&srv4, &srv6);

    // The public ports: the public name answers, the private ones do not,
    // also for the device when it uses them.
    let public_ip = must(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}"),
        &srv,
    ])
    .trim()
    .to_owned();
    for from in [&out, &dev] {
        assert!(
            get(
                from,
                &public_ip,
                &format!("https://app.example.test:{WEBSECURE}/")
            )
            .contains("Name: app")
        );
        for url in [
            format!("https://wiki.example.test:{WEBSECURE}/"),
            format!("https://plain.example.test:{WEBSECURE}/"),
            format!("http://plain.example.test:{WEB}/"),
            format!("http://wiki.example.test:{WEB}/"),
        ] {
            assert_unknown(&get(from, &public_ip, &url));
        }
    }
    // The loopback entrypoints are not on the network.
    for p in [TAIL_WEB_PORT, TAIL_WEBSECURE_PORT] {
        let o = get(&out, &public_ip, &format!("http://plain.example.test:{p}/"));
        assert!(!o.contains("Name:"), "{o}");
    }

    // A container next to the edge reaches its Tailscale entrypoints
    // directly: nothing private, also when it claims a tailnet address.
    let tenant = |cmd: &str| {
        must(&[
            "exec",
            &srv,
            "docker",
            "exec",
            "tenant",
            "sh",
            "-c",
            &format!("{cmd} 2>&1 || true"),
        ])
    };
    let edge_ip = inner(
        "docker inspect -f '{{(index .NetworkSettings.Networks \"kubeify-env-a\").IPAddress}}' kubeify-edge",
    )
    .trim()
    .to_owned();
    assert_unknown(&tenant(&format!(
        "echo '{edge_ip} wiki.example.test plain.example.test' >> /etc/hosts; wget -q -T 5 --no-check-certificate -O - https://wiki.example.test:{TAIL_WEBSECURE_PORT}/"
    )));
    assert_unknown(&tenant(&format!(
        "wget -q -T 5 -O - http://plain.example.test:{TAIL_WEB_PORT}/"
    )));
    let forged = tenant(&format!(
        "printf 'PROXY TCP4 {dev4} {srv4} 4321 80\\r\\nGET / HTTP/1.1\\r\\nHost: plain.example.test\\r\\nX-Forwarded-For: {dev4}\\r\\nConnection: close\\r\\n\\r\\n' | nc -w 5 {edge_ip} {TAIL_WEB_PORT}"
    ));
    assert!(!forged.contains("Name: app"), "{forged}");

    // Another environment's network: the edge joins it and is not
    // recreated, and everything still holds.
    if let Some(t) = doc.tailscale.as_mut() {
        let mut other = route("priv3", "plain.example.test", false);
        other.path_prefix = "/b".into();
        other.network = "kubeify-env-b".into();
        t.routes.push(other);
    }
    apply(&doc).await;
    assert_eq!(edge_id, inner("docker inspect -f '{{.Id}}' kubeify-edge"));
    assert!(inner("docker inspect kubeify-edge").contains("kubeify-env-b"));
    until(
        "the routers",
        &srv,
        "docker exec kubeify-edge wget -q -O - http://127.0.0.1:9180/api/http/routers",
        |o| o.contains("t-priv3-web@file") && o.contains("kubeify-not-found-tls@file"),
    );
    everything(&srv4, &srv6);

    // The last private name goes: so do the entrypoints and the handlers.
    doc.tailscale = None;
    apply(&doc).await;
    let st = serve.reconcile(&edge::tail_state(&edge_dir)).await;
    assert_eq!(st.state, "ready", "{st:?}");
    let shown = inner("tailscale serve status --json");
    assert!(
        !shown.contains("8453") && !shown.contains("8452"),
        "{shown}"
    );
    assert!(!inner("docker port kubeify-edge").contains("8453"));
    assert!(
        get(
            &dev,
            &srv4,
            &format!("https://app.example.test:{WEBSECURE}/")
        )
        .contains("Name: app")
    );
}

/// A change that takes a name off the internet and fails must not bring the
/// name back with the document the edge returns to: neither when the new
/// edge does not start after the old one is gone, nor when the edge can be
/// neither replaced nor restored. Then: ports another program held.
#[tokio::test]
async fn a_failed_change_never_makes_a_private_name_public_again() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let _ports = PORTS.lock().await;
    let run = uuid::Uuid::now_v7().simple().to_string()[20..].to_owned();
    let (net, srv) = (format!("ktsf-{run}"), format!("ktsf-{run}-srv"));
    let _cleanup = Cleanup {
        containers: vec![srv.clone()],
        network: net.clone(),
    };
    must(&["network", "create", &net]);
    must(&[
        "run",
        "-d",
        "--privileged",
        "--name",
        &srv,
        "--network",
        &net,
        "-e",
        "DOCKER_TLS_CERTDIR=",
        "-p",
        "127.0.0.1::2375",
        DIND,
        "--tls=false",
    ]);
    until("the server's Docker", &srv, "docker info", |o| {
        o.contains("Server Version")
    });
    let inner = |cmd: &str| must(&["exec", &srv, "sh", "-c", cmd]);
    inner(&format!(
        "docker network create kubeify-env-a && docker run -d --name app --network kubeify-env-a {WHOAMI} --name app"
    ));
    let tmp = tempfile::tempdir().unwrap();
    let port = must(&["port", &srv, "2375/tcp"]);
    let port = port.lines().next().unwrap().trim().to_owned();
    let remote =
        kubeify_agent::docker::Runtime::new(format!("tcp://{port}"), tmp.path().join("state"))
            .client()
            .map_err(|e| e.message)
            .unwrap();
    answers_from_here(async || remote.ping().await.map_err(|e| e.to_string())).await;
    let edge_dir = tmp.path().join("edge");
    let good = pb::EdgeSettings {
        image: kubeify_server::config::DEFAULT_EDGE_IMAGE.to_owned(),
        web_port: u32::from(WEB),
        websecure_port: u32::from(WEBSECURE),
        ..pb::EdgeSettings::default()
    };
    edge::apply(
        &remote,
        &edge_dir,
        &good,
        ResourceRoutes {
            resource_id: "app".into(),
            network: "kubeify-env-a".into(),
            ports: Vec::new(),
            backends: vec!["app".into()],
        },
        &Quiet,
    )
    .await
    .map_err(|e| e.message)
    .unwrap();

    let public = ServerRouting {
        routes: vec![
            route("a", "app.example.test", false),
            route("w", "wiki.example.test", false),
        ],
        ..ServerRouting::default()
    };
    let private = ServerRouting {
        routes: vec![route("a", "app.example.test", false)],
        tailscale: Some(TailscaleIngress {
            routes: vec![route("w", "wiki.example.test", false)],
            clients: TAILNET_RANGES.iter().map(|r| (*r).to_owned()).collect(),
        }),
        ..ServerRouting::default()
    };
    let apply = async |revision: u64, doc: &ServerRouting, image: &str| {
        edge::apply_routing(
            &remote,
            &edge_dir,
            &pb::EdgeApplyRouting {
                revision,
                spec: serde_json::to_vec(doc).unwrap(),
                edge: Some(pb::EdgeSettings {
                    image: image.to_owned(),
                    ..good.clone()
                }),
            },
            &Quiet,
        )
        .await
        .map_err(|e| e.message)
    };
    let urls = |name: &str| {
        [
            format!("https://{name}:{WEBSECURE}/"),
            format!("http://{name}:{WEB}/"),
        ]
    };
    let answers = |name: &str| {
        for url in urls(name) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !get(&srv, "127.0.0.1", &url).contains("Name: app") {
                assert!(Instant::now() < deadline, "{url} does not answer");
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    };
    let silent = |name: &str| {
        for url in urls(name) {
            for _ in 0..3 {
                let out = get(&srv, "127.0.0.1", &url);
                assert!(!out.contains("Name: app"), "{url} is public: {out}");
            }
        }
    };
    let edge_of = |format: &str| {
        inner(&format!(
            "docker inspect -f '{{{{{format}}}}}' kubeify-edge"
        ))
    };

    apply(1, &public, &good.image).await.unwrap();
    answers("wiki.example.test");

    // The new edge does not start (not a Traefik), after the old one was
    // stopped for it.
    let e = apply(2, &private, "mirror.gcr.io/library/busybox:1.37")
        .await
        .unwrap_err();
    assert!(e.contains("Starting the web router"), "{e}");
    assert_eq!(edge_of(".Config.Image").trim(), good.image);
    answers("app.example.test");
    silent("wiki.example.test");

    // Public again, then the edge cannot be replaced (no such image) nor
    // brought back the way it was (its settings are lost): the running one
    // still loses the name.
    apply(3, &public, &good.image).await.unwrap();
    answers("wiki.example.test");
    let id = edge_of(".Id");
    std::fs::remove_file(edge_dir.join("edge-settings.pb")).unwrap();
    apply(4, &private, "127.0.0.1:1/no-such-edge:1")
        .await
        .unwrap_err();
    assert_eq!(edge_of(".Id"), id, "the same edge still runs");
    answers("app.example.test");
    silent("wiki.example.test");

    // Another program holds one of the Tailscale entrypoints' ports: the
    // public names work, the private one answers nowhere. Once the port is
    // free the edge gets its entrypoints without anyone changing anything.
    let held = std::net::TcpListener::bind(("127.0.0.1", TAIL_WEBSECURE_PORT)).unwrap();
    let status = apply(5, &private, &good.image).await.unwrap();
    assert!(status.warnings[0].contains("8453"), "{:?}", status.warnings);
    let state = edge::tail_state(&edge_dir);
    assert!(state.wanted && !state.ready, "{state:?}");
    let check = async || {
        edge::tail_check(&remote, &edge_dir, &Quiet)
            .await
            .map_err(|e| e.message)
            .unwrap()
    };
    assert!(check().await.is_none(), "still busy");
    answers("app.example.test");
    silent("wiki.example.test");
    drop(held);
    let status = check().await.expect("the entrypoints come up");
    assert!(status.warnings.is_empty(), "{:?}", status.warnings);
    assert_eq!(status.applied_revision, 5);
    let state = edge::tail_state(&edge_dir);
    assert!(state.ready && state.problem.is_none(), "{state:?}");
    assert!(inner("docker port kubeify-edge").contains("8453"));
    assert!(check().await.is_none(), "nothing left to do");
    answers("app.example.test");
    silent("wiki.example.test");
}
