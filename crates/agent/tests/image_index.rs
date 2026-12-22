//! `PushImageIndex` (decision n86) against a real registry: CNCF
//! distribution (`mirror.gcr.io/library/registry:2`) with TLS from a test CA
//! and htpasswd authentication, in a throwaway container.
//!
//! Covered: an index over two per-platform images (platform read from each
//! config), an index source that is itself an index (flattened), a
//! platform built twice refused, wrong credentials, a missing source, and
//! the SSRF guard for an external registry on loopback. Skipped without
//! Docker (`KUBEIFY_REQUIRE_DOCKER=1` makes that a failure).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::process::Command;
use std::time::Duration;

use kubeify_agent::docker::Report;
use kubeify_agent::docker::image_index::{self, Client, OCI_INDEX, OCI_MANIFEST};
use kubeify_proto::agent::v1 as pb;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const REGISTRY: &str = "mirror.gcr.io/library/registry:2";
/// `kubeify` / `kubeify-test-pw` (bcrypt).
const HTPASSWD: &str = "kubeify:$2y$05$exN.u8C8nVMQVsq5CRBEIe1yDf77djOCNfOrWg./fapCdJ3K0vgki";

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn skip(why: &str) {
    assert!(
        std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
        "required: {why}"
    );
    eprintln!("{why}; skipping");
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.0]);
    }
}

struct Quiet;

impl Report for Quiet {
    fn progress(&self, _: Option<u32>, _: String) {}
    fn log(&self, _: pb::log_chunk::Stream, _: &str) {}
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A CA (PEM) and a server certificate + key for 127.0.0.1 signed by it.
fn tls() -> (String, String, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, &ca_key);
    let key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]))];
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    (ca_cert.pem(), cert.pem(), key.serialize_pem())
}

/// Starts the registry; `None` when Docker cannot.
async fn start_registry() -> Option<(Container, String, Vec<u8>)> {
    if !docker(&["version"]).0 {
        skip("docker unavailable");
        return None;
    }
    let (ca, cert, key) = tls();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cert.pem"), &cert).unwrap();
    std::fs::write(dir.path().join("key.pem"), &key).unwrap();
    std::fs::write(dir.path().join("htpasswd"), format!("{HTPASSWD}\n")).unwrap();
    let port = free_port();
    let name = format!("kubeify-test-image-index-{port}");
    let (ok, out) = docker(&[
        "create",
        "--name",
        &name,
        "-p",
        &format!("127.0.0.1:{port}:5000"),
        "-e",
        "REGISTRY_HTTP_TLS_CERTIFICATE=/certs/cert.pem",
        "-e",
        "REGISTRY_HTTP_TLS_KEY=/certs/key.pem",
        "-e",
        "REGISTRY_AUTH=htpasswd",
        "-e",
        "REGISTRY_AUTH_HTPASSWD_REALM=kubeify-test",
        "-e",
        "REGISTRY_AUTH_HTPASSWD_PATH=/certs/htpasswd",
        REGISTRY,
    ]);
    if !ok {
        skip(&format!("cannot create the registry container: {out}"));
        return None;
    }
    let c = Container(name.clone());
    let (ok, out) = docker(&[
        "cp",
        &format!("{}/.", dir.path().display()),
        &format!("{name}:/certs"),
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&["start", &name]);
    assert!(ok, "{out}");
    let address = format!("127.0.0.1:{port}");
    // Wait until it answers TLS (401 without credentials).
    let probe = Client::new(
        &registry(&address, &ca, "kubeify", "kubeify-test-pw"),
        &[],
        &[],
    )
    .unwrap();
    for _ in 0..100 {
        if probe
            .manifest("probe/x", "latest")
            .await
            .is_err_and(|e| e.code != "registry_unreachable")
        {
            return Some((c, address, ca.into_bytes()));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the registry did not start: {}", docker(&["logs", &name]).1);
}

fn registry(address: &str, ca: &str, user: &str, password: &str) -> pb::BuildRegistry {
    pb::BuildRegistry {
        address: address.to_owned(),
        username: user.to_owned(),
        password: password.to_owned(),
        token: String::new(),
        ca_pem: ca.as_bytes().to_vec(),
    }
}

/// Pushes a one-layer image for `arch` (`variant`) under `tag`; returns its
/// manifest digest.
async fn push_image(
    client: &Client,
    repo: &str,
    tag: &str,
    arch: &str,
    variant: Option<&str>,
) -> String {
    let layer = client
        .upload_blob(repo, format!("layer of {arch}{variant:?}").into_bytes())
        .await
        .unwrap();
    let mut config =
        json!({"architecture": arch, "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}});
    if let Some(v) = variant {
        config["variant"] = json!(v);
    }
    let config = config.to_string().into_bytes();
    let config_len = config.len();
    let config_digest = client.upload_blob(repo, config).await.unwrap();
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": config_len},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer,
                    "size": format!("layer of {arch}{variant:?}").len()}],
    });
    client
        .put_manifest(repo, tag, OCI_MANIFEST, manifest.to_string().into_bytes())
        .await
        .unwrap()
}

fn platforms(index: &Value) -> Vec<String> {
    let mut out: Vec<String> = index["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let p = &m["platform"];
            match p["variant"].as_str() {
                Some(v) => format!(
                    "{}/{}/{v}",
                    p["os"].as_str().unwrap(),
                    p["architecture"].as_str().unwrap()
                ),
                None => format!(
                    "{}/{}",
                    p["os"].as_str().unwrap(),
                    p["architecture"].as_str().unwrap()
                ),
            }
        })
        .collect();
    out.sort();
    out
}

fn command(reg: pb::BuildRegistry, push_ref: String, sources: Vec<String>) -> pb::PushImageIndex {
    pb::PushImageIndex {
        registry: Some(reg),
        images: vec![pb::ImageIndexSpec {
            component: String::new(),
            push_ref,
            sources,
        }],
        internal_networks: Vec::new(),
        allowed_hosts: Vec::new(),
        org_id: uuid::Uuid::nil().to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pushes_an_index_over_per_platform_images() {
    let Some((_c, address, ca)) = start_registry().await else {
        return;
    };
    let ca = String::from_utf8(ca).unwrap();
    let reg = registry(&address, &ca, "kubeify", "kubeify-test-pw");
    let client = Client::new(&reg, &[], &[]).unwrap();
    let repo = "org/app";
    let amd = push_image(&client, repo, "d1-linux-amd64", "amd64", None).await;
    let arm = push_image(&client, repo, "d1-linux-arm64", "arm64", None).await;
    let cancel = CancellationToken::new();

    // Two per-platform images → one index under the deployment's tag.
    let out = image_index::push(
        &command(
            reg.clone(),
            format!("{address}/{repo}:d1"),
            vec![
                format!("{address}/{repo}@{amd}"),
                format!("{address}/{repo}@{arm}"),
            ],
        ),
        &Quiet,
        &cancel,
    )
    .await
    .unwrap();
    assert_eq!(out.images.len(), 1);
    let idx = &out.images[0];
    assert!(idx.digest.starts_with("sha256:"), "{idx:?}");
    assert_eq!(idx.pinned, format!("{address}/{repo}@{}", idx.digest));
    let (media, body) = client.manifest(repo, "d1").await.unwrap();
    assert_eq!(media, OCI_INDEX);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(platforms(&doc), ["linux/amd64", "linux/arm64"]);
    // The children are referenced by digest and still tagged.
    let digests: Vec<&str> = doc["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["digest"].as_str().unwrap())
        .collect();
    assert!(digests.contains(&amd.as_str()) && digests.contains(&arm.as_str()));
    let (_, by_digest) = client.manifest(repo, &idx.digest).await.unwrap();
    assert_eq!(by_digest, body);

    // A source that is an index itself contributes its platforms.
    let v7 = push_image(&client, repo, "d2-linux-arm-v7", "arm", Some("v7")).await;
    let out = image_index::push(
        &command(
            reg.clone(),
            format!("{address}/{repo}:d2"),
            vec![idx.pinned.clone(), format!("{address}/{repo}@{v7}")],
        ),
        &Quiet,
        &cancel,
    )
    .await
    .unwrap();
    let (_, body) = client.manifest(repo, &out.images[0].digest).await.unwrap();
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        platforms(&doc),
        ["linux/amd64", "linux/arm/v7", "linux/arm64"]
    );

    // A platform built twice is refused (amd64 alone and in the index).
    let e = image_index::push(
        &command(
            reg.clone(),
            format!("{address}/{repo}:d3"),
            vec![format!("{address}/{repo}@{amd}"), idx.pinned.clone()],
        ),
        &Quiet,
        &cancel,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, "image_index_conflict", "{}", e.message);
    assert!(e.message.contains("linux/amd64"), "{}", e.message);

    // A source the registry does not have.
    let missing = format!("sha256:{}", "0".repeat(64));
    let e = image_index::push(
        &command(
            reg.clone(),
            format!("{address}/{repo}:d4"),
            vec![format!("{address}/{repo}@{missing}")],
        ),
        &Quiet,
        &cancel,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, "push_failed", "{}", e.message);
    assert!(e.message.contains("has no"), "{}", e.message);

    // A source from another repository is refused before any request.
    let e = image_index::push(
        &command(
            reg.clone(),
            format!("{address}/{repo}:d5"),
            vec![format!("{address}/org/other@{amd}")],
        ),
        &Quiet,
        &cancel,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, "invalid_command", "{}", e.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_credentials_fail_clearly_and_never_leak() {
    let Some((_c, address, ca)) = start_registry().await else {
        return;
    };
    let ca = String::from_utf8(ca).unwrap();
    let good = registry(&address, &ca, "kubeify", "kubeify-test-pw");
    let client = Client::new(&good, &[], &[]).unwrap();
    let amd = push_image(&client, "org/app", "x-linux-amd64", "amd64", None).await;
    let bad = registry(&address, &ca, "kubeify", "not-the-password-0xBAD");
    let e = image_index::push(
        &command(
            bad,
            format!("{address}/org/app:x"),
            vec![format!("{address}/org/app@{amd}")],
        ),
        &Quiet,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, "push_failed", "{}", e.message);
    assert!(
        e.message
            .contains("rejected the sign-in details for this build"),
        "{}",
        e.message
    );
    assert!(!e.message.contains("0xBAD"), "{}", e.message);
    // Nothing was written under the tag.
    assert!(client.manifest("org/app", "x").await.is_err());
}

#[tokio::test]
async fn an_external_registry_on_loopback_is_refused() {
    // No CA bundle: an external registry, guarded like a build's.
    let reg = pb::BuildRegistry {
        address: "127.0.0.1:5999".into(),
        username: "u".into(),
        password: "p".into(),
        token: String::new(),
        ca_pem: Vec::new(),
    };
    let d = format!("sha256:{}", "a".repeat(64));
    let e = image_index::push(
        &command(
            reg,
            "127.0.0.1:5999/o/r:t".into(),
            vec![format!("127.0.0.1:5999/o/r@{d}")],
        ),
        &Quiet,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, "host_not_allowed", "{}", e.message);
}
