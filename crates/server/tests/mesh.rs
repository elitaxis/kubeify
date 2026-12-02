//! The WireGuard mesh end to end: a real kubeify-server (Postgres, CA,
//! enrollment/control/relay listeners) and in-process agents whose kernel
//! WireGuard is replaced by `FakeWg`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Timing};
use kubeify_agent::mesh::tailscale::{FakeTailscale, TailscaleDriver};
use kubeify_agent::mesh::wg::{FakeWg, WgBackend as _};
use kubeify_agent::mesh::wireguard::{RelayConnector, WireguardDriver};
use kubeify_agent::mesh::{MeshAgent, MeshManager};
use kubeify_core::ServerId;
use kubeify_core::mesh::{INTERFACE, PublicKey};
use kubeify_db::mesh as mesh_db;
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use kubeify_server::agents::AgentHub;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use common::{Api, expect};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Ports {
    enroll: u16,
    control: u16,
    relay: u16,
}

async fn server(db: &TestDatabase, ports: &Ports) -> RunningServer {
    let enroll = format!("127.0.0.1:{}", ports.enroll);
    let control = format!("127.0.0.1:{}", ports.control);
    let relay = format!("127.0.0.1:{}", ports.relay);
    common::start_with_key(
        db,
        &common::master_key(),
        &[
            ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", control.as_str()),
            ("KUBEIFY_AGENT_RELAY_LISTEN", relay.as_str()),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", control.as_str()),
            ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
            ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
            ("KUBEIFY_AGENT_MESH_PROVIDER", "wireguard"),
            ("KUBEIFY_AGENT_MESH_CIDR", "10.213.128.0/17"),
            ("KUBEIFY_AGENT_MESH_AVOID_CIDRS", "10.213.37.0/24"),
            // The test nodes' documentation addresses stand in for public
            // ones; 203.0.113.128/25 and other ranges are not allowed.
            ("KUBEIFY_AGENT_MESH_ENDPOINT_NETWORKS", "203.0.113.0/25"),
        ],
    )
    .await
}

fn hub(s: &RunningServer) -> &AgentHub {
    s.state().agents.as_ref().expect("agents enabled")
}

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
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The relay connector the real agent uses, dialing the test listener.
fn connector(p: &Paths, relay_port: u16) -> RelayConnector {
    let p = p.clone();
    Arc::new(move |info| {
        let p = p.clone();
        Box::pin(async move {
            let id = kubeify_agent::identity::Identity::load(&p).map_err(|e| e.to_string())?;
            let tls = kubeify_agent::tls::control_config(&id).map_err(|e| e.to_string())?;
            kubeify_agent::tls::connect(
                &format!("127.0.0.1:{relay_port}"),
                &info.server_name,
                tls,
                Duration::from_secs(5),
            )
            .await
            .map_err(|e| e.to_string())
        })
    })
}

struct Node {
    _dir: tempfile::TempDir,
    paths: Paths,
    fake: Arc<FakeWg>,
    mesh: Arc<MeshManager>,
    id: ServerId,
    stop: CancellationToken,
}

async fn join(api: &Api, s: &RunningServer, ports: &Ports, name: &str, host: &str) -> Node {
    let created = expect(
        &api.post("/api/v1/join-tokens", json!({"server_name": name}))
            .await,
        201,
    );
    let token = created["secret"].as_str().unwrap().to_owned();
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let fake = Arc::new(FakeWg::with_host_addresses(vec![host.parse().unwrap()]));
    let wgd = Arc::new(WireguardDriver::new(
        &p,
        fake.clone(),
        Some(connector(&p, ports.relay)),
        None,
        51820,
    ));
    let ts = Arc::new(TailscaleDriver::new(&p, Arc::new(FakeTailscale::default())));
    let mesh = Arc::new(MeshManager::new(&p, wgd, ts, None));
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, mesh.as_ref(), false)
        .await
        .unwrap();
    let id: ServerId = enrolled.server_id.parse().unwrap();
    let stop = CancellationToken::new();
    let m: Arc<dyn MeshAgent> = mesh.clone();
    tokio::spawn(control::run(p.clone(), m, None, timing(), stop.clone()));
    let h = hub(s).clone();
    wait_for("agent online", Duration::from_secs(15), || {
        let h = h.clone();
        async move { h.is_connected_here(id) }
    })
    .await;
    Node {
        _dir: dir,
        paths: p,
        fake,
        mesh,
        id,
        stop,
    }
}

async fn peer_keys(n: &Node) -> Vec<(PublicKey, Vec<String>)> {
    n.fake
        .dump(INTERFACE)
        .await
        .unwrap()
        .peers
        .into_iter()
        .map(|p| (p.public_key, p.allowed_ips))
        .collect()
}

async fn has_peer_with(n: &Node, allowed: &str) -> bool {
    peer_keys(n)
        .await
        .iter()
        .any(|(_, a)| a.iter().any(|x| x == allowed))
}

async fn own_key(n: &Node) -> Option<PublicKey> {
    n.fake.dump(INTERFACE).await.unwrap().public_key
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wireguard_mesh_allocation_push_removal_rotation_and_relay() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports {
        enroll: free_port(),
        control: free_port(),
        relay: free_port(),
    };
    let s = server(&db, &ports).await;
    let api = Api::new(&s, Some(&owner));
    assert_eq!(hub(&s).mesh().provider(), "wireguard");
    assert!(hub(&s).relay_addr().is_some());

    // Settings: provider fixed, CIDR editable until the first node.
    let st = expect(&api.get("/api/v1/mesh").await, 200);
    assert_eq!(st["provider"], "wireguard");
    assert_eq!(st["overlay_cidr"], "10.213.128.0/17");
    assert_eq!(st["cidr_locked"], false);
    expect(
        &api.patch("/api/v1/mesh", json!({"provider": "tailscale"}))
            .await,
        409,
    );
    expect(
        &api.patch("/api/v1/mesh", json!({"overlay_cidr": "10.213.37.0/24"}))
            .await,
        422,
    );
    expect(
        &api.patch("/api/v1/mesh", json!({"rotation_interval_secs": 5}))
            .await,
        422,
    );
    expect(
        &api.patch("/api/v1/mesh", json!({"tailscale_auth_key": "x"}))
            .await,
        422,
    );
    expect(
        &api.patch("/api/v1/mesh", json!({"overlay_cidr": "172.20.0.0/20"}))
            .await,
        422,
    );
    let st = expect(
        &api.patch(
            "/api/v1/mesh",
            json!({"overlay_cidr": "10.214.0.0/20", "rotation_interval_secs": 86400}),
        )
        .await,
        200,
    );
    assert_eq!(st["overlay_cidr"], "10.214.0.0/20");
    let outsider = common::user(&db, "outsider@example.com").await;
    expect(
        &Api::new(&s, Some(&outsider)).get("/api/v1/mesh").await,
        403,
    );
    expect(
        &Api::new(&s, Some(&outsider))
            .patch("/api/v1/mesh", json!({"rotation_interval_secs": 0}))
            .await,
        403,
    );
    // Back to the default before nodes join (the allocator follows the
    // stored CIDR).
    expect(
        &api.patch("/api/v1/mesh", json!({"overlay_cidr": "10.213.128.0/17"}))
            .await,
        200,
    );

    // Two nodes: addresses allocated in the enrollment transaction,
    // lowest first, each node learns the other through pushes.
    let a = join(&api, &s, &ports, "node-a", "203.0.113.10").await;
    let b = join(&api, &s, &ports, "node-b", "203.0.113.11").await;
    let addrs = mesh_db::addresses(&db.pool).await.unwrap();
    let mut active: Vec<String> = addrs
        .iter()
        .filter(|(_, act)| *act)
        .map(|(x, _)| x.clone())
        .collect();
    active.sort();
    // One address per node; the CP (none here) would also have one.
    assert_eq!(active, vec!["10.213.128.1", "10.213.128.2"]);
    assert_eq!(
        a.fake.addresses(INTERFACE).await.unwrap(),
        vec!["10.213.128.1/17"]
    );
    wait_for("a learns b", Duration::from_secs(15), || {
        has_peer_with(&a, "10.213.128.2/32")
    })
    .await;
    assert!(has_peer_with(&b, "10.213.128.1/32").await);
    let st = expect(&api.get("/api/v1/mesh").await, 200);
    assert_eq!(st["cidr_locked"], true);
    expect(
        &api.patch("/api/v1/mesh", json!({"overlay_cidr": "10.215.0.0/20"}))
            .await,
        409,
    );

    // Status reported by the agent and served by the API.
    let a_id = a.id.to_string();
    wait_for("mesh status reported", Duration::from_secs(20), || {
        let api = &api;
        let a_id = a_id.clone();
        async move {
            let v = expect(&api.get(&format!("/api/v1/servers/{a_id}/mesh")).await, 200);
            v["reported_at"].is_string() && v["in_sync"] == true
        }
    })
    .await;
    let v: Value = expect(&api.get(&format!("/api/v1/servers/{a_id}/mesh")).await, 200);
    assert_eq!(v["provider"], "wireguard");
    assert_eq!(v["overlay_ip"], "10.213.128.1");
    assert_eq!(v["endpoints"], json!(["203.0.113.10:51820"]));
    assert_eq!(v["peers"][0]["name"], "node-b");
    let fw = expect(
        &api.get(&format!("/api/v1/servers/{a_id}/firewall")).await,
        200,
    );
    assert!(fw["report"].is_null() || fw["report"]["managed"] == false);

    // Relay: a datagram "WireGuard on a" sends to its proxy for b arrives
    // at "WireGuard on b" through the control plane.
    let wg_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let wg_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ra = a.mesh.wireguard().relay().clone();
    let rb = b.mesh.wireguard().relay().clone();
    ra.set_wg_port(wg_a.local_addr().unwrap().port());
    rb.set_wg_port(wg_b.local_addr().unwrap().port());
    wait_for("relay connected", Duration::from_secs(15), || {
        let (ra, rb) = (ra.clone(), rb.clone());
        async move { ra.is_connected() && rb.is_connected() }
    })
    .await;
    let to_b = ra.proxy_for(&b.id.to_string()).await.unwrap();
    wg_a.send_to(b"wireguard-datagram", to_b).await.unwrap();
    let mut buf = [0_u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), wg_b.recv_from(&mut buf))
        .await
        .expect("relayed datagram")
        .unwrap();
    assert_eq!(&buf[..n], b"wireguard-datagram");
    // b answers through its proxy for a (created on demand).
    wg_b.send_to(b"reply", from).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), wg_a.recv_from(&mut buf))
        .await
        .expect("relayed reply")
        .unwrap();
    assert_eq!(&buf[..n], b"reply");
    assert!(hub(&s).mesh_relay().counters().0 >= 2);

    // Key rotation of b, driven step by step (the leader does the same
    // every 15 s): a accepts both keys, then routes to the new one.
    let old_b = own_key(&b).await.unwrap();
    expect(
        &api.post(&format!("/api/v1/servers/{}/mesh/rotate", b.id), json!({}))
            .await,
        202,
    );
    let h = hub(&s).clone();
    kubeify_server::agents::mesh::rotation::tick(&h).await; // prepare
    let prepared: Value = expect(
        &api.get(&format!("/api/v1/servers/{}/mesh", b.id)).await,
        200,
    );
    assert_eq!(prepared["rotation_stage"], "prepared");
    wait_for(
        "a holds both keys of b",
        Duration::from_secs(15),
        || async { peer_keys(&a).await.len() == 2 },
    )
    .await;
    let new_b = peer_keys(&a)
        .await
        .into_iter()
        .find(|(k, _)| *k != old_b)
        .unwrap()
        .0;
    // The node still uses its old key while peers only accept the new one
    // for handshakes.
    assert_eq!(own_key(&b).await, Some(old_b));
    let b_id = b.id;
    wait_for("commit", Duration::from_secs(30), || {
        let h = h.clone();
        async move {
            kubeify_server::agents::mesh::rotation::tick(&h).await;
            stage(&h, b_id).await.as_deref() == Some("committed")
        }
    })
    .await;
    wait_for("b switched keys", Duration::from_secs(15), || async {
        own_key(&b).await == Some(new_b)
    })
    .await;
    wait_for(
        "a routes to the new key",
        Duration::from_secs(15),
        || async {
            peer_keys(&a)
                .await
                .iter()
                .any(|(k, ips)| *k == new_b && ips == &vec!["10.213.128.2/32".to_owned()])
        },
    )
    .await;
    wait_for("rotation finished", Duration::from_secs(30), || {
        let h = h.clone();
        async move {
            kubeify_server::agents::mesh::rotation::tick(&h).await;
            stage(&h, b_id).await.is_none()
        }
    })
    .await;
    wait_for(
        "old key gone everywhere",
        Duration::from_secs(15),
        || async { peer_keys(&a).await == vec![(new_b, vec!["10.213.128.2/32".to_owned()])] },
    )
    .await;
    let done: Value = expect(
        &api.get(&format!("/api/v1/servers/{}/mesh", b.id)).await,
        200,
    );
    assert!(done["rotation_stage"].is_null());
    assert!(done["last_rotated_at"].is_string());
    assert_eq!(done["public_key"], new_b.to_base64());

    // Removal: the address is retired, a forgets b, b tears its mesh down.
    let name = "node-b";
    expect(
        &api.delete(
            &format!("/api/v1/servers/{}", b.id),
            Some(json!({"confirm": name})),
        )
        .await,
        204,
    );
    let addrs = mesh_db::addresses(&db.pool).await.unwrap();
    assert!(addrs.contains(&("10.213.128.2".to_owned(), false)));
    wait_for("a forgets b", Duration::from_secs(15), || async {
        peer_keys(&a).await.is_empty()
    })
    .await;
    wait_for(
        "b tore down its interface",
        Duration::from_secs(15),
        || async { !b.fake.link_exists(INTERFACE).await.unwrap() },
    )
    .await;
    assert!(MeshManager::persisted(&b.paths).is_none());

    // A third node gets a fresh address; the retired one is not reused yet.
    let c = join(&api, &s, &ports, "node-c", "203.0.113.12").await;
    assert_eq!(
        c.fake.addresses(INTERFACE).await.unwrap(),
        vec!["10.213.128.3/17"]
    );
    wait_for("a learns c", Duration::from_secs(15), || {
        has_peer_with(&a, "10.213.128.3/32")
    })
    .await;

    // The agent restores its interface from the persisted assignment.
    a.fake.delete_link(INTERFACE).await.unwrap();
    assert!(a.mesh.restore().await.unwrap());
    assert!(has_peer_with(&a, "10.213.128.3/32").await);

    // Endpoints that are neither public, observed nor in
    // agent.mesh.endpoint_networks are dropped and flagged.
    let d = join(&api, &s, &ports, "node-d", "198.51.100.7").await;
    let v: Value = expect(
        &api.get(&format!("/api/v1/servers/{}/mesh", d.id)).await,
        200,
    );
    assert_eq!(v["endpoints"], json!([]), "{v}");
    let events = expect(
        &api.get(&format!("/api/v1/servers/{}/events", d.id)).await,
        200,
    );
    assert!(
        events
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "mesh_endpoint_rejected"
                && e["message"]
                    .as_str()
                    .unwrap()
                    .contains("198.51.100.7:51820")),
        "{events}"
    );

    // A node advertising a key another node holds is refused at enrollment
    // (it would take over that node's overlay route).
    let a_key = own_key(&a).await.unwrap();
    let created = expect(
        &api.post("/api/v1/join-tokens", json!({"server_name": "node-evil"}))
            .await,
        201,
    );
    let token = created["secret"].as_str().unwrap().to_owned();
    let evil_dir = tempfile::tempdir().unwrap();
    let ep = paths(evil_dir.path());
    std::fs::create_dir_all(ep.config_dir.join("identity")).unwrap();
    std::fs::copy(
        a.paths.config_dir.join("identity/mesh-keys.json"),
        ep.config_dir.join("identity/mesh-keys.json"),
    )
    .unwrap();
    let evil_fake = Arc::new(FakeWg::with_host_addresses(vec![
        "203.0.113.66".parse().unwrap(),
    ]));
    let evil_wg = Arc::new(WireguardDriver::new(&ep, evil_fake, None, None, 51820));
    let evil_ts = Arc::new(TailscaleDriver::new(
        &ep,
        Arc::new(FakeTailscale::default()),
    ));
    let evil_mesh = MeshManager::new(&ep, evil_wg, evil_ts, None);
    let err = kubeify_agent::enroll::enroll(&ep, &token, None, &evil_mesh, false)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("already used by another server"),
        "{err}"
    );
    // The token was not used up by the refused attempt.
    let tokens = expect(&api.get("/api/v1/join-tokens").await, 200);
    assert!(
        tokens
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["server_name"] == "node-evil" && t["state"] == "active"),
        "{tokens}"
    );
    // A rotation preparing a taken key is refused the same way, and the
    // database refuses duplicates from any writer.
    let h = hub(&s).clone();
    let wg = h.mesh().wireguard().unwrap();
    let mut conn = db.pool.acquire().await.unwrap();
    let e = wg
        .ensure_unique_key(&mut conn, c.id, a_key)
        .await
        .unwrap_err();
    assert!(
        matches!(e, kubeify_server::agents::mesh::MeshError::DuplicateKey { owner } if owner == a.id),
        "{e}"
    );
    let mut stolen = mesh_db::lock_member(&mut conn, c.id)
        .await
        .unwrap()
        .unwrap();
    stolen["next_public_key"] = json!(a_key.to_base64());
    assert!(
        mesh_db::set_member(&mut *conn, c.id, &stolen)
            .await
            .is_err()
    );
    drop(conn);

    for n in [&a, &b, &c, &d] {
        n.stop.cancel();
    }
    s.shutdown().await;
}

/// Tailscale: reported addresses must be tailnet addresses, unique, and
/// fixed once reported (until a re-key); the auth key goes to a node once
/// per enrollment / re-key window, audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tailscale_addresses_and_auth_key_delivery() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports {
        enroll: free_port(),
        control: free_port(),
        relay: free_port(),
    };
    let key_dir = tempfile::tempdir().unwrap();
    let key_file = key_dir.path().join("ts.key");
    std::fs::write(&key_file, "tskey-auth-test-0123456789").unwrap();
    let enroll = format!("127.0.0.1:{}", ports.enroll);
    let control = format!("127.0.0.1:{}", ports.control);
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", control.as_str()),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", control.as_str()),
            ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
            ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
            ("KUBEIFY_AGENT_MESH_PROVIDER", "tailscale"),
            (
                "KUBEIFY_AGENT_MESH_TAILSCALE_AUTH_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    assert_eq!(hub(&s).mesh().provider(), "tailscale");

    struct TsNode {
        _dir: tempfile::TempDir,
        id: ServerId,
        fake: Arc<FakeTailscale>,
        stop: CancellationToken,
    }
    let join_ts = |name: &'static str, assign: &'static str| {
        let api = &api;
        let s = &s;
        async move {
            let created = expect(
                &api.post("/api/v1/join-tokens", json!({"server_name": name}))
                    .await,
                201,
            );
            let token = created["secret"].as_str().unwrap().to_owned();
            let dir = tempfile::tempdir().unwrap();
            let p = paths(dir.path());
            let fake = Arc::new(FakeTailscale {
                assign: assign.to_owned(),
                ..FakeTailscale::default()
            });
            let wgd = Arc::new(WireguardDriver::new(
                &p,
                Arc::new(FakeWg::with_host_addresses(vec![])),
                None,
                None,
                51820,
            ));
            let ts = Arc::new(TailscaleDriver::new(&p, fake.clone()));
            let mesh = Arc::new(MeshManager::new(&p, wgd, ts, None));
            let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, mesh.as_ref(), false)
                .await
                .unwrap();
            let id: ServerId = enrolled.server_id.parse().unwrap();
            let stop = CancellationToken::new();
            let m: Arc<dyn MeshAgent> = mesh;
            tokio::spawn(control::run(p, m, None, timing(), stop.clone()));
            let h = hub(s).clone();
            wait_for("agent online", Duration::from_secs(15), || {
                let h = h.clone();
                async move { h.is_connected_here(id) }
            })
            .await;
            TsNode {
                _dir: dir,
                id,
                fake,
                stop,
            }
        }
    };
    let stored = |id: ServerId| {
        let pool = db.pool.clone();
        async move {
            let members = mesh_db::members(&pool, "tailscale").await.unwrap();
            members
                .into_iter()
                .find(|m| m.server_id == id)
                .map(|m| m.mesh)
                .unwrap()
        }
    };
    let kinds = |id: ServerId| {
        let api = &api;
        async move {
            let events = expect(&api.get(&format!("/api/v1/servers/{id}/events")).await, 200);
            events
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["kind"].as_str().unwrap().to_owned())
                .collect::<Vec<String>>()
        }
    };

    // The first node joins the tailnet with the key (sent once, audited)
    // and its address is recorded.
    let n1 = join_ts("ts-1", "100.64.0.7").await;
    assert_eq!(n1.fake.calls.lock().unwrap().len(), 1, "tailscale up once");
    wait_for("address recorded", Duration::from_secs(20), || async {
        stored(n1.id).await["address"] == "100.64.0.7"
    })
    .await;
    assert!(
        kinds(n1.id)
            .await
            .contains(&"mesh_auth_key_sent".to_owned())
    );
    // Later assignments (Welcome, pushes) never carry the key again.
    let a = hub(&s).mesh_assignment(n1.id).await.unwrap();
    assert!(
        !a.proto
            .provider_data
            .contains_key(kubeify_core::mesh::keys::TS_AUTH_KEY)
    );

    // A second node reporting the same address is refused.
    let n2 = join_ts("ts-2", "100.64.0.7").await;
    wait_for("duplicate refused", Duration::from_secs(15), || async {
        kinds(n2.id)
            .await
            .contains(&"mesh_address_rejected".to_owned())
    })
    .await;
    assert!(stored(n2.id).await["address"].is_null());
    // It got its key once, at enrollment; an assignment built now has none.
    let a = hub(&s).mesh_assignment(n2.id).await.unwrap();
    assert!(
        !a.proto
            .provider_data
            .contains_key(kubeify_core::mesh::keys::TS_AUTH_KEY)
    );

    // An address outside the tailnet ranges is refused.
    let n3 = join_ts("ts-3", "10.9.9.9").await;
    wait_for("outside refused", Duration::from_secs(15), || async {
        kinds(n3.id)
            .await
            .contains(&"mesh_address_rejected".to_owned())
    })
    .await;
    assert!(stored(n3.id).await["address"].is_null());

    // A recorded address cannot silently change…
    *n1.fake.address.lock().unwrap() = Some("100.64.0.99".to_owned());
    wait_for("change refused", Duration::from_secs(20), || async {
        stored(n1.id).await["rejected_address"] == "100.64.0.99"
    })
    .await;
    assert_eq!(stored(n1.id).await["address"], "100.64.0.7");
    // …except after an explicit re-key by an administrator.
    expect(
        &api.post(&format!("/api/v1/servers/{}/mesh/rotate", n1.id), json!({}))
            .await,
        202,
    );
    wait_for("new address recorded", Duration::from_secs(20), || async {
        stored(n1.id).await["address"] == "100.64.0.99"
    })
    .await;

    let audit = expect(&api.get("/api/v1/instance/audit?limit=200").await, 200);
    let sent = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "server.mesh_auth_key_send")
        .count();
    // One per enrollment, plus possibly one in the re-key window.
    assert!((3..=4).contains(&sent), "{sent} deliveries");
    for n in [&n1, &n2, &n3] {
        n.stop.cancel();
    }
    s.shutdown().await;
}

/// The rotation stage of a node (`servers.mesh.rotation`).
async fn stage(h: &AgentHub, id: ServerId) -> Option<String> {
    let members = mesh_db::members(h.pool(), "wireguard").await.unwrap();
    members.iter().find(|m| m.server_id == id).and_then(|m| {
        m.mesh
            .get("rotation")
            .and_then(|r| r.as_str())
            .map(str::to_owned)
    })
}

async fn renew_with(control_ep: &str, p: &Paths) {
    let id = kubeify_agent::identity::Identity::load(p).unwrap();
    let channel = kubeify_agent::tls::connect(
        control_ep,
        kubeify_core::node::CONTROL_SERVER_NAME,
        kubeify_agent::tls::control_config(&id).unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let mut client =
        kubeify_proto::agent::v1::agent_control_client::AgentControlClient::new(channel);
    control::renew(&mut client, p, &id).await.unwrap();
}

fn stored_endpoints(n: &Node) -> Vec<String> {
    kubeify_agent::config::AgentConfig::load(&n.paths)
        .unwrap()
        .control_endpoints
}

/// The control endpoints reach agents with every mesh push (not only on
/// reconnect), including after the control-plane host's mesh address
/// changed; a control-plane host cannot be removed; a superseded
/// certificate opens no relay stream; the configured WireGuard port is the
/// one every node uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_endpoints_follow_the_control_plane_and_relay_needs_the_current_certificate() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports {
        enroll: free_port(),
        control: free_port(),
        relay: free_port(),
    };
    let enroll = format!("127.0.0.1:{}", ports.enroll);
    let control = format!("127.0.0.1:{}", ports.control);
    let relay = format!("127.0.0.1:{}", ports.relay);
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", control.as_str()),
            ("KUBEIFY_AGENT_RELAY_LISTEN", relay.as_str()),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", control.as_str()),
            ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
            ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
            ("KUBEIFY_AGENT_MESH_PROVIDER", "wireguard"),
            ("KUBEIFY_AGENT_MESH_LISTEN_PORT", "51999"),
            ("KUBEIFY_AGENT_MESH_ENDPOINT_NETWORKS", "203.0.113.0/25"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let a = join(&api, &s, &ports, "cp-1", "203.0.113.20").await;
    let b = join(&api, &s, &ports, "worker-1", "203.0.113.21").await;

    // The configured (non-default) port is what every node is told, even
    // though the agents offered 51820.
    wait_for(
        "b dials a on the configured port",
        Duration::from_secs(15),
        || async {
            b.fake
                .dump(INTERFACE)
                .await
                .unwrap()
                .peers
                .iter()
                .any(|p| p.endpoint.as_deref() == Some("203.0.113.20:51999"))
        },
    )
    .await;
    assert_eq!(a.fake.dump(INTERFACE).await.unwrap().listen_port, 51999);
    assert_eq!(
        kubeify_agent::config::AgentConfig::load(&b.paths)
            .unwrap()
            .mesh_listen_port,
        Some(51999)
    );

    // a becomes the control-plane host: its mesh address is the preferred
    // control endpoint, and the pushed assignment carries it.
    sqlx::query("UPDATE servers SET is_control_plane = true WHERE id = $1")
        .bind(a.id.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    {
        let mut conn = db.pool.acquire().await.unwrap();
        mesh_db::bump_revision(&mut conn).await.unwrap();
    }
    wait_for(
        "b stores the control-plane endpoint",
        Duration::from_secs(20),
        || async { stored_endpoints(&b).first().map(String::as_str) == Some("10.213.128.1:8445") },
    )
    .await;
    assert!(stored_endpoints(&b).contains(&control));

    // It cannot be removed: every agent reaches the control plane there.
    let (status, body) = api
        .delete(
            &format!("/api/v1/servers/{}", a.id),
            Some(json!({"confirm": "cp-1"})),
        )
        .await;
    assert_eq!(status.as_u16(), 409, "{body:?}");
    assert_eq!(body["reason"], "control_plane_server", "{body:?}");

    // The control-plane host's mesh address changes (e.g. it was
    // re-enrolled): the agents follow with the next push.
    {
        let mut conn = db.pool.acquire().await.unwrap();
        let mut m = mesh_db::lock_member(&mut conn, a.id)
            .await
            .unwrap()
            .unwrap();
        m["overlay_ip"] = json!("10.213.128.200");
        mesh_db::set_member(&mut *conn, a.id, &m).await.unwrap();
        mesh_db::bump_revision(&mut conn).await.unwrap();
    }
    wait_for(
        "b follows the new control endpoint",
        Duration::from_secs(20),
        || async {
            stored_endpoints(&b).first().map(String::as_str) == Some("10.213.128.200:8445")
        },
    )
    .await;
    let st = expect(&api.get("/api/v1/mesh").await, 200);
    assert_eq!(st["control_endpoint_public"], false, "{st}");

    // A copy of b's identity, superseded by two renewals (the second one
    // proves b holds the first): no relay stream for it.
    let old_dir = tempfile::tempdir().unwrap();
    let old = paths(old_dir.path());
    std::fs::create_dir_all(&old.config_dir).unwrap();
    std::fs::copy(
        b.paths.config_dir.join("agent.toml"),
        old.config_dir.join("agent.toml"),
    )
    .unwrap();
    std::fs::create_dir_all(old.config_dir.join("identity")).unwrap();
    for f in ["node.key", "node.crt", "ca.pem"] {
        std::fs::copy(
            b.paths.config_dir.join("identity").join(f),
            old.config_dir.join("identity").join(f),
        )
        .unwrap();
    }
    renew_with(&control, &b.paths).await;
    renew_with(&control, &b.paths).await;
    let id = kubeify_agent::identity::Identity::load(&old).unwrap();
    let channel = kubeify_agent::tls::connect(
        &relay,
        kubeify_core::mesh::RELAY_SERVER_NAME,
        kubeify_agent::tls::control_config(&id).unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let (_tx, rx) = tokio::sync::mpsc::channel::<kubeify_proto::agent::v1::RelayPacket>(1);
    let err = kubeify_proto::agent::v1::mesh_relay_client::MeshRelayClient::new(channel)
        .tunnel(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert!(err.message().contains("superseded"), "{err:?}");

    for n in [&a, &b] {
        n.stop.cancel();
    }
    s.shutdown().await;
}
