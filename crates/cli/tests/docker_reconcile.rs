//! Runs the real reconciler against the local Docker daemon.
//!
//! Uses a throwaway instance prefix (`kubeify-it-<random>`), a temp state
//! directory and a random loopback port; never the real install paths. Real
//! Postgres and Traefik images run with the installer's own specs and host
//! files; `traefik/whoami` stands in for kubeify-server and for the
//! separate dashboard container of releases up to 1.1 (routed with
//! `stack::legacy_upstreams`, as during an upgrade from one). Images come from `mirror.gcr.io`
//! through the same registry-rewrite path as `kubeify install --registry`.
//!
//! Skips when Docker is unreachable unless `KUBEIFY_REQUIRE_DOCKER=1` (CI).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

// Ports below the ephemeral range, reserved across parallel test processes.
#[path = "../../server/tests/common/ports.rs"]
mod ports;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures::FutureExt;
use kubeify_cli::commands::install::{probe_dashboard, write_host_files};
use kubeify_cli::docker::{ContainerSpec, DockerApi, Engine, LABEL_INSTANCE};
use kubeify_cli::host::{FileWriter, Ownership};
use kubeify_cli::manifest::ImageRef;
use kubeify_cli::reconcile::{self, ApplyOptions, ContainerAction};
use kubeify_cli::stack::{self, Layout, Names, Stack, StackConfig};

const MIRROR: &str = "mirror.gcr.io";
// Same digests as deploy/release/dependencies.json.
const POSTGRES: &str = "docker.io/library/postgres";
const POSTGRES_DIGEST: &str =
    "sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d";
const TRAEFIK: &str = "docker.io/library/traefik";
const TRAEFIK_DIGEST: &str =
    "sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17";
const WHOAMI: &str = "docker.io/traefik/whoami";
const WHOAMI_DIGEST: &str =
    "sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab";

fn pinned(repo: &str, digest: &str) -> String {
    ImageRef {
        repository: repo.into(),
        tag: String::new(),
        digest: digest.into(),
    }
    .with_registry(MIRROR)
    .pinned()
}

/// A whoami container answering on `port` as `alias` on the internal network.
fn standin(cfg: &StackConfig, alias: &str, port: u16, name_tag: &str) -> ContainerSpec {
    ContainerSpec {
        name: Names::new(&cfg.prefix).container(alias),
        component: alias.into(),
        image: pinned(WHOAMI, WHOAMI_DIGEST),
        cmd: Some(vec![
            "--port".into(),
            port.to_string(),
            "--name".into(),
            name_tag.into(),
        ]),
        env: vec![],
        user: Some(format!("{0}:{0}", stack::NONROOT_UID)),
        networks: vec![(
            Names::new(&cfg.prefix).internal_network(),
            vec![alias.into()],
        )],
        mounts: vec![],
        ports: vec![],
        health: None,
        read_only: true,
        tmpfs: BTreeMap::new(),
        cap_add: Some(vec![]),
        labels: stack::base_labels(&cfg.prefix, &cfg.version),
        ready_timeout_s: 60,
    }
}

fn test_stack(cfg: &StackConfig, web_tag: &str) -> Stack {
    let names = Names::new(&cfg.prefix);
    Stack {
        instance: cfg.prefix.clone(),
        networks: stack::networks(cfg),
        volumes: vec![kubeify_cli::docker::VolumeSpec {
            name: names.postgres_volume(),
            labels: BTreeMap::from([
                (LABEL_INSTANCE.into(), cfg.prefix.clone()),
                (kubeify_cli::docker::LABEL_MANAGED.into(), "true".into()),
            ]),
        }],
        containers: vec![
            stack::postgres_container(cfg, &pinned(POSTGRES, POSTGRES_DIGEST)),
            standin(cfg, "server", 8080, "server-standin"),
            standin(cfg, "web", 3000, web_tag),
            stack::traefik_container(cfg, &pinned(TRAEFIK, TRAEFIK_DIGEST)),
        ],
    }
}

fn get(url: &str, cert_pem: &[u8]) -> Result<String, String> {
    let cert = ureq::tls::Certificate::from_pem(cert_pem).map_err(|e| e.to_string())?;
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    agent
        .get(url)
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())
}

async fn get_retry(url: String, cert: Vec<u8>) -> String {
    let mut last = String::new();
    for _ in 0..30 {
        let (u, c) = (url.clone(), cert.clone());
        match tokio::task::spawn_blocking(move || get(&u, &c))
            .await
            .unwrap()
        {
            Ok(body) => return body,
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("GET {url} never succeeded: {last}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_real_stack_against_docker() {
    let engine = match Engine::connect() {
        Ok(e) if e.version().await.is_ok() => e,
        _ if std::env::var("KUBEIFY_REQUIRE_DOCKER").is_ok_and(|v| v == "1") => {
            panic!("Docker is required (KUBEIFY_REQUIRE_DOCKER=1) but unreachable")
        }
        _ => {
            eprintln!("skipping: Docker is not reachable");
            return;
        }
    };
    let prefix = format!("kubeify-it-{}", kubeify_cli::host::random_hex(4).unwrap());
    // A random /24 beside (never equal to) a real install's default subnet.
    let octet = u8::from_str_radix(&kubeify_cli::host::random_hex(1).unwrap(), 16).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(&dir.path().join("etc"));
    let cfg = StackConfig {
        prefix: prefix.clone(),
        layout: layout.clone(),
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: ports::free_port(),
        public_url: String::new(),
        version: "0.0.0-test".into(),
        internal_subnet: format!("10.214.{octet}.0/24"),
        edge_subnet: format!("10.215.{octet}.0/24"),
        database: kubeify_cli::stack::DatabaseMode::Bundled,
        join_port: 0,
        join_address: "127.0.0.1:443".into(),
        mesh: kubeify_cli::stack::StackMesh::default(),
        jobs_classes: Vec::new(),
        jobs_class_kinds: Vec::new(),
        vault_transit: None,
        database_allow_insecure_tls: false,
    };

    let body = AssertUnwindSafe(scenario(&engine, &cfg, &layout))
        .catch_unwind()
        .await;

    // Always clean up, including volumes.
    let names = Names::new(&prefix);
    let nets = stack::network_names(&prefix);
    let vols = vec![names.postgres_volume()];
    let removed = reconcile::remove_instance(&engine, &prefix, &nets, Some(&vols)).await;
    let left = engine
        .list_containers(&[(LABEL_INSTANCE, &prefix)])
        .await
        .unwrap();

    if let Err(panic) = body {
        std::panic::resume_unwind(panic);
    }
    let removed = removed.unwrap();
    assert_eq!(removed.containers.len(), 4, "{removed:?}");
    assert_eq!(removed.networks.len(), 2);
    assert_eq!(removed.volumes.len(), 1);
    assert!(left.is_empty());
    assert!(
        engine
            .volume(&names.postgres_volume())
            .await
            .unwrap()
            .is_none()
    );
}

async fn scenario(engine: &Engine, cfg: &StackConfig, layout: &Layout) {
    let writer = FileWriter {
        ownership: Ownership::Relaxed,
    };
    let sans = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    let cert = write_host_files(
        &writer,
        layout,
        &sans,
        None,
        time::OffsetDateTime::now_utc(),
        &kubeify_cli::commands::install::DatabaseSetting::Bundled,
        kubeify_cli::traefik::AgentRouting::Public,
        &stack::legacy_upstreams(),
        None,
    )
    .unwrap();
    let opts = ApplyOptions {
        poll: Duration::from_millis(500),
        stable_polls: 3,
        timeout_scale: 1.0,
    };
    let say = |m: &str| eprintln!("  {m}");

    // Fresh install.
    let desired = test_stack(cfg, "web-v1");
    let plan = reconcile::plan(engine, &desired).await.unwrap();
    assert_eq!(plan.create_networks.len(), 2);
    assert!(
        plan.containers
            .iter()
            .all(|(_, a)| *a == ContainerAction::Create),
        "{plan}"
    );
    reconcile::apply(engine, &desired, &plan, opts, &say)
        .await
        .unwrap();
    // The internal network has the configured subnet (the server's only
    // trusted proxy range).
    let internal = engine
        .network(&Names::new(&cfg.prefix).internal_network())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        internal.subnet.as_deref(),
        Some(cfg.internal_subnet.as_str())
    );
    assert!(internal.internal);
    // A different required subnet is refused, not silently ignored.
    let mut other = cfg.clone();
    other.internal_subnet = "10.215.0.0/24".into();
    let err = reconcile::plan(engine, &test_stack(&other, "web-v1"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("subnet"), "{err}");

    // Traefik terminates TLS with the generated certificate and routes /api to
    // the server and everything else to the web app.
    let pem = std::fs::read(layout.traefik_dir().join("certs/bootstrap.crt")).unwrap();
    let der = ureq::tls::Certificate::from_pem(&pem).unwrap();
    assert_eq!(
        kubeify_cli::tls::fingerprint(der.der()),
        cert.sha256_fingerprint
    );
    let base = format!("https://127.0.0.1:{}", cfg.port);
    let api = get_retry(format!("{base}/api/v1/health"), pem.clone()).await;
    assert!(api.contains("Name: server-standin"), "{api}");
    let web = get_retry(format!("{base}/projects"), pem.clone()).await;
    assert!(web.contains("Name: web-v1"), "{web}");
    // The installer's own end-to-end check passes too.
    let (b, p) = (format!("https://localhost:{}", cfg.port), pem.clone());
    tokio::task::spawn_blocking(move || probe_dashboard(&b, &p, 10, Duration::from_millis(500)))
        .await
        .unwrap()
        .unwrap();

    // The server's least-privilege role: objects an older release's
    // superuser created are handed over, and the role has no superuser
    // rights. Running it again changes nothing.
    let pg = Names::new(&cfg.prefix).container("postgres");
    let sh = |sql: &str| {
        [
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "kubeify",
            "-d",
            "kubeify",
            "-c",
            sql,
        ]
        .map(String::from)
        .to_vec()
    };
    let out = engine
        .exec(&pg, &sh("CREATE TABLE legacy_owned (id serial)"))
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0, "{out:?}");
    stack::ensure_server_role(engine, &cfg.prefix)
        .await
        .unwrap();
    stack::ensure_server_role(engine, &cfg.prefix)
        .await
        .unwrap();
    let pw = std::fs::read_to_string(
        layout
            .server_secrets()
            .join(stack::SERVER_ROLE_PASSWORD_FILE),
    )
    .unwrap();
    let out = engine
        .exec(
            &pg,
            &[
                "psql".to_owned(),
                "-X".into(),
                "-tA".into(),
                format!("postgresql://{}:{pw}@127.0.0.1/kubeify", stack::SERVER_ROLE),
                "-c".into(),
                "SELECT r.rolsuper::text || ',' || r.rolcreaterole::text || ',' || \
                 pg_get_userbyid(d.datdba) || ',' || t.tableowner \
                 FROM pg_roles r, pg_database d, pg_tables t \
                 WHERE r.rolname = current_user AND d.datname = current_database() \
                 AND t.tablename = 'legacy_owned'"
                    .into(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0, "{out:?}");
    assert_eq!(
        out.stdout.trim(),
        "false,false,kubeify_server,kubeify_server",
        "{out:?}"
    );

    // Idempotent: nothing to do on a second run.
    let again = reconcile::plan(engine, &desired).await.unwrap();
    assert!(again.is_noop(), "{again}");

    // A changed spec recreates only that container; the database keeps running.
    let changed = test_stack(cfg, "web-v2");
    let plan = reconcile::plan(engine, &changed).await.unwrap();
    let touched: Vec<_> = plan
        .containers
        .iter()
        .filter(|(_, a)| *a != ContainerAction::Keep)
        .collect();
    assert_eq!(touched.len(), 1, "{plan}");
    assert!(touched[0].0.ends_with("-web"));
    reconcile::apply(engine, &changed, &plan, opts, &say)
        .await
        .unwrap();
    let web = get_retry(format!("{base}/"), pem).await;
    assert!(web.contains("Name: web-v2"), "{web}");
}
