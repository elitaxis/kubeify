//! Go-template injection into Traefik's file provider (Phase 5 review,
//! critical): against the pinned edge Traefik image, a routing document
//! carrying the review's payload is refused by the agent, and even a file
//! that contains template actions (defense in depth) loads literally —
//! no injected router or middleware, no environment leak, and other
//! tenants' routes keep working.
//!
//! Also: the per-address webhook limit behind the installer's Traefik keys
//! on the real client address (a client cannot pick its bucket with
//! `X-Forwarded-For`).
//!
//! Needs Docker; skipped without the CLI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use kubeify_core::routing::model::AcmeTarget;
use kubeify_core::routing::traefik as render;
use kubeify_core::routing::{HttpRoute, ServerRouting, WwwRedirect};
use serde_json::Value;

/// Breaks out of the header's JSON string by printing `"` and `}` through
/// `printf`, then defines a middleware that leaks the proxy's `PATH`.
fn payload() -> String {
    let frag = r#"x"}}},"evil":{"headers":{"customResponseHeaders":{"X-Env":""#;
    format!(
        "{{{{printf `{}` {}}}}}{{{{env `PATH`}}}}",
        "%c".repeat(frag.len()),
        frag.bytes()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    )
}

fn route(id: &str, host: &str, headers: BTreeMap<String, String>) -> HttpRoute {
    HttpRoute {
        id: id.into(),
        key: format!("key-{id}"),
        network: String::new(),
        hostname: host.into(),
        path_prefix: "/".into(),
        strip_prefix: false,
        target_port: 80,
        https_redirect: false,
        www_redirect: WwwRedirect::None,
        request_headers: BTreeMap::new(),
        response_headers: headers,
        basic_auth: Vec::new(),
        ip_allowlist: Vec::new(),
        rate_limit: None,
        middlewares: Vec::new(),
        upstream: Default::default(),
        customer_hosts: Vec::new(),
    }
}

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker").args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.0]);
    }
}

fn api(container: &str, path: &str) -> Option<Value> {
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

/// Writes `files` into the edge's dynamic directory.
fn put(container: &str, dir: &std::path::Path, files: &[(&str, String)]) {
    for (name, body) in files {
        std::fs::write(dir.join(name), body).unwrap();
        let (ok, out) = docker(&[
            "cp",
            &dir.join(name).display().to_string(),
            &format!("{container}:/etc/kubeify-edge/dynamic/{name}"),
        ]);
        assert!(ok, "{out}");
    }
}

fn file_names(container: &str, kind: &str) -> Vec<String> {
    api(container, &format!("/api/http/{kind}?per_page=1000"))
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter(|o| o["provider"] == "file")
        .filter_map(|o| o["name"].as_str().map(str::to_owned))
        .collect()
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("timed out: {what}");
}

#[tokio::test]
async fn template_payloads_never_reach_or_run_in_traefik() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let p = payload();
    assert!(p.len() <= 1024 && p.bytes().all(|b| (0x20..0x7f).contains(&b)));

    // 1. Validation and the agent refuse it.
    let errs = kubeify_core::routing::DomainConfig {
        hostname: "b.example.com".into(),
        response_headers: BTreeMap::from([("X-Leak".into(), p.clone())]),
        ..Default::default()
    }
    .normalize(&[80], false);
    assert_eq!(errs[0].code, "header_value_invalid");
    let other = route("a", "a.example.com", BTreeMap::new());
    let evil = route(
        "b",
        "b.example.com",
        BTreeMap::from([("X-Leak".into(), p.clone())]),
    );
    let doc = ServerRouting {
        revision: 2,
        routes: vec![other.clone(), evil.clone()],
        acme: AcmeTarget::None,
        control_plane: None,
        ..ServerRouting::default()
    };
    let refused =
        kubeify_agent::docker::edge::parse_routing(&serde_json::to_vec(&doc).unwrap()).unwrap_err();
    assert_eq!(refused.code, "invalid_command");

    // 2. The real Traefik: even a file rendered from that document (had it
    //    slipped through) loads literally once escaped.
    let name = format!(
        "kp5t-edge-{}",
        &uuid::Uuid::now_v7().simple().to_string()[24..]
    );
    let (ok, out) = docker(&[
        "create",
        "--name",
        &name,
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
        "--entrypoints.web.address=:8080",
        "--entrypoints.traefik.address=127.0.0.1:9180",
        "--api=true",
        "--api.insecure=true",
        "--ping=true",
        "--ping.entrypoint=traefik",
        "--providers.file.directory=/etc/kubeify-edge/dynamic",
        "--providers.file.watch=true",
        "--log.level=ERROR",
    ]);
    assert!(ok, "{out}");
    let _cleanup = Cleanup(name.clone());
    let tmp = tempfile::tempdir().unwrap();
    // Another tenant's file is in place first.
    let other_file = render::to_file(&render::edge_routing(
        &ServerRouting {
            routes: vec![other],
            ..ServerRouting::default()
        },
        None,
    ));
    let dir = tmp.path().join("dynamic");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("other.yml"), &other_file).unwrap();
    let (ok, out) = docker(&[
        "cp",
        &format!("{}/.", tmp.path().display()),
        &format!("{name}:/etc/kubeify-edge/"),
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&["start", &name]);
    assert!(ok, "{out}");
    wait_for("other tenant's router", || {
        file_names(&name, "routers").contains(&"d-a-web@file".to_owned())
    })
    .await;

    let evil_doc = ServerRouting {
        routes: vec![evil],
        ..ServerRouting::default()
    };
    let escaped = render::to_file(&render::edge_routing(&evil_doc, None));
    assert!(escaped.contains("{{\"{{\"}}"));
    put(&name, &dir, &[("evil.yml", escaped)]);
    wait_for("the escaped file loaded", || {
        file_names(&name, "middlewares").contains(&"d-b-hdr@file".to_owned())
    })
    .await;
    let mws = file_names(&name, "middlewares");
    assert!(!mws.iter().any(|m| m.starts_with("evil")), "{mws:?}");
    let hdr = api(&name, "/api/http/middlewares/d-b-hdr@file").unwrap();
    // The header value is exactly the user's string: no action ran.
    assert_eq!(
        hdr["headers"]["customResponseHeaders"]["X-Leak"],
        Value::String(p.clone())
    );
    assert!(!hdr.to_string().contains("/usr/local/sbin"));
    let routers = file_names(&name, "routers");
    for r in ["d-a-web@file", "d-a-tls@file", "d-b-web@file"] {
        assert!(routers.contains(&r.to_owned()), "{r}: {routers:?}");
    }

    // 3. Control: the same document unescaped is what the review saw —
    //    the payload runs (injected middleware with the proxy's PATH).
    //    This proves the test exercises a real template engine.
    let raw = render::edge_routing(&evil_doc, None).to_string();
    put(&name, &dir, &[("evil.yml", raw)]);
    wait_for("the unescaped payload ran", || {
        file_names(&name, "middlewares").contains(&"evil@file".to_owned())
    })
    .await;
    let leaked = api(&name, "/api/http/middlewares/evil@file").unwrap();
    assert!(
        leaked["headers"]["customResponseHeaders"]["X-Env"]
            .as_str()
            .unwrap()
            .contains("/bin"),
        "{leaked}"
    );
    // A file that fails to render blocks the whole provider: while it is
    // there no other tenant's change applies (and after a restart nothing
    // loads at all) — the agent's refusal is what protects the others.
    put(&name, &dir, &[("evil.yml", "{{ broken".to_owned())]);
    let third = render::to_file(&render::edge_routing(
        &ServerRouting {
            routes: vec![route("c", "c.example.com", BTreeMap::new())],
            ..ServerRouting::default()
        },
        None,
    ));
    put(&name, &dir, &[("third.yml", third)]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!file_names(&name, "routers").contains(&"d-c-web@file".to_owned()));
    // Once the bad file is gone, everything applies again.
    put(&name, &dir, &[("evil.yml", "{}".to_owned())]);
    wait_for("other tenants' routers back", || {
        let r = file_names(&name, "routers");
        r.contains(&"d-a-web@file".to_owned()) && r.contains(&"d-c-web@file".to_owned())
    })
    .await;
}

/// The installer's Traefik (no `forwardedHeaders` trust on its entrypoints)
/// replaces a client's `X-Forwarded-For` with what it saw; the server,
/// trusting only the internal network, then keys the webhook limit on the
/// real client address.
#[tokio::test]
async fn webhook_limits_key_on_the_real_client_address() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let sfx = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let (net, traefik, who) = (
        format!("kp5x-net-{sfx}"),
        format!("kp5x-traefik-{sfx}"),
        format!("kp5x-who-{sfx}"),
    );
    let (ok, out) = docker(&["network", "create", &net]);
    assert!(ok, "{out}");
    struct Net(String);
    impl Drop for Net {
        fn drop(&mut self) {
            // Force-disconnect anything still attached, then remove.
            let (ok, attached) = docker(&[
                "network",
                "inspect",
                "-f",
                "{{range $id, $c := .Containers}}{{$id}} {{end}}",
                &self.0,
            ]);
            for c in attached.split_whitespace().filter(|_| ok) {
                let _ = docker(&["network", "disconnect", "-f", &self.0, c]);
            }
            let _ = docker(&["network", "rm", &self.0]);
        }
    }
    // Locals drop in reverse order: the network guard comes first so it
    // drops last, after the containers attached to it are gone.
    let _net = Net(net.clone());
    let _who = Cleanup(who.clone());
    let _traefik = Cleanup(traefik.clone());
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &who,
        "--network",
        &net,
        "mirror.gcr.io/traefik/whoami:v1.11.0",
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&[
        "create",
        "--name",
        &traefik,
        "--network",
        &net,
        "-p",
        "127.0.0.1::8440/tcp",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
        "--entrypoints.websecure.address=:8440",
        "--providers.file.directory=/etc/kubeify-edge/dynamic",
        "--log.level=ERROR",
    ]);
    assert!(ok, "{out}");
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("dynamic")).unwrap();
    std::fs::write(
        tmp.path().join("dynamic/hooks.yml"),
        format!(
            "http:\n  routers:\n    hooks:\n      entryPoints: [websecure]\n      rule: \"PathPrefix(`/`)\"\n      service: who\n  services:\n    who:\n      loadBalancer:\n        servers:\n          - url: \"http://{who}:80\"\n"
        ),
    )
    .unwrap();
    let (ok, out) = docker(&[
        "cp",
        &format!("{}/.", tmp.path().display()),
        &format!("{traefik}:/etc/kubeify-edge/"),
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&["start", &traefik]);
    assert!(ok, "{out}");
    let (_, port) = docker(&["port", &traefik, "8440/tcp"]);
    let port = port.trim().rsplit(':').next().unwrap().to_owned();
    let (_, tip) = docker(&[
        "inspect",
        "-f",
        &format!("{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}"),
        &traefik,
    ]);
    let traefik_ip: std::net::IpAddr = tip.trim().parse().unwrap();
    let http = reqwest::Client::new();
    let mut echoed = String::new();
    for _ in 0..50 {
        if let Ok(r) = http
            .post(format!("http://127.0.0.1:{port}/api/v1/github/webhooks/x"))
            .header("X-Forwarded-For", "6.6.6.6")
            .send()
            .await
            && r.status().is_success()
        {
            echoed = r.text().await.unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let xff = echoed
        .lines()
        .find_map(|l| l.strip_prefix("X-Forwarded-For: "))
        .unwrap_or_else(|| panic!("no X-Forwarded-For in {echoed}"))
        .to_owned();
    let mut headers = http::HeaderMap::new();
    headers.insert("x-forwarded-for", xff.parse().unwrap());
    // The installer trusts its internal network: here, Traefik's address.
    let trusted: Vec<ipnet::IpNet> = vec![ipnet::IpNet::from(traefik_ip)];
    let client = kubeify_server::http::rate_limit::client_ip(traefik_ip, &headers, &trusted);
    assert_ne!(client.to_string(), "6.6.6.6", "XFF was {xff}");
    let seen: std::net::IpAddr = xff.rsplit(',').next().unwrap().trim().parse().unwrap();
    assert_eq!(client, seen, "the address Traefik saw");
}
