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

    for n in [&a, &b, &c] {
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
