//! The edge reads Traefik's full API listing however large it is
//! (production 2026-12-13: Cloudflare source-split routers made
//! `/api/http/routers` 50 KB; `docker exec` output was capped at 16 KiB,
//! the truncated JSON never parsed, and every routing change timed out
//! and was rolled back).
//!
//! A Traefik with the edge's static configuration serves a routing file
//! whose router listing is well over 64 KiB; the agent's API read returns
//! it whole and it matches what the file defines.
//!
//! Needs Docker; skipped (with a message) when it is unavailable, unless
//! `KUBEIFY_REQUIRE_DOCKER=1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::process::Command;
use std::time::{Duration, Instant};

use kubeify_agent::docker::edge::{
    DYNAMIC_DIR, Layout, api_get_in, expected_objects, listing_matches, tar, traefik_args,
};
use kubeify_core::deploy::system_images::DEFAULT_EDGE_IMAGE;
use serde_json::{Map, json};

/// Cloudflare-like source ranges: each router's rule lists them all.
const RANGES: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout).trim(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// Removes the test's container when dropped, also on panic.
struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.0]);
    }
}

/// A routing file with `n` HTTP routers on one service.
fn routing_file(n: usize) -> Vec<u8> {
    let sources = RANGES
        .iter()
        .map(|r| format!("ClientIP(`{r}`)"))
        .collect::<Vec<_>>()
        .join(" || ");
    let mut routers = Map::new();
    for i in 0..n {
        routers.insert(
            format!("r{i:04}-cloudflare"),
            json!({
                "entryPoints": ["web"],
                "rule": format!("Host(`app-{i}.example.com`) && ({sources})"),
                "service": "svc",
            }),
        );
    }
    serde_json::to_vec(&json!({
        "http": {
            "routers": routers,
            "services": {
                "svc": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:1"}]}},
            },
        },
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_a_router_listing_larger_than_one_exec_chunk() {
    if !docker(&["version"]).0 {
        assert!(
            std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
            "Docker is required"
        );
        eprintln!("docker unavailable; skipping");
        return;
    }
    let id = uuid::Uuid::now_v7().simple().to_string();
    let name = format!("kubeify-edgeapitest-{}", &id[id.len() - 10..]);
    let _cleanup = Cleanup(name.clone());
    let (ok, out) = docker(&["image", "inspect", DEFAULT_EDGE_IMAGE]);
    if !ok {
        let (ok, pulled) = docker(&["pull", DEFAULT_EDGE_IMAGE]);
        assert!(ok, "pull {DEFAULT_EDGE_IMAGE}: {out} {pulled}");
    }
    let layout = Layout {
        http: true,
        ..Layout::default()
    };
    let mut create = vec![
        "create",
        "--name",
        &name,
        "--label",
        "kubeify.test=edge-api-listing",
        DEFAULT_EDGE_IMAGE,
    ];
    let args = traefik_args(&layout);
    create.extend(args.iter().map(String::as_str));
    let (ok, out) = docker(&create);
    assert!(ok, "docker create: {out}");

    let files = vec![("kubeify-routing.yml".to_owned(), routing_file(300))];
    let client = bollard::Docker::connect_with_local_defaults().unwrap();
    let entries: Vec<(String, Vec<u8>, u32)> = files
        .iter()
        .map(|(n, b)| (format!("{DYNAMIC_DIR}/{n}"), b.clone(), 0o644))
        .collect();
    client
        .upload_to_container(
            &name,
            Some(bollard::query_parameters::UploadToContainerOptions {
                path: "/".to_owned(),
                ..Default::default()
            }),
            bollard::body_full(tar(&entries).into()),
        )
        .await
        .unwrap();
    let (ok, out) = docker(&["start", &name]);
    assert!(ok, "docker start: {out}");

    let expected = expected_objects(&files);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let routers = api_get_in(&client, &name, "/api/http/routers?per_page=100000").await;
        let services = api_get_in(&client, &name, "/api/http/services?per_page=100000").await;
        if let (Some(routers), Some(services)) = (&routers, &services)
            && listing_matches(&expected, "http", "routers", routers)
            && listing_matches(&expected, "http", "services", services)
        {
            let size = serde_json::to_vec(routers).unwrap().len();
            assert!(size > 64 * 1024, "listing only {size} bytes");
            eprintln!("router listing: {size} bytes");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the router listing never matched (last read parsed: {}); logs: {}",
            routers.is_some(),
            docker(&["logs", "--tail", "20", &name]).1
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
