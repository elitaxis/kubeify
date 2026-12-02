//! Agents end to end: a real kubeify-server (Postgres, internal CA, both
//! gRPC listeners) and the real agent library over real mTLS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::ServerId;
use kubeify_db::servers::{self as db, CommandState};
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use kubeify_server::agents::AgentHub;
use kubeify_server::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use serde_json::{Value, json};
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
}

impl Ports {
    fn new() -> Self {
        Self {
            enroll: free_port(),
            control: free_port(),
        }
    }
}

async fn server(db: &TestDatabase, key: &str, ports: &Ports, endpoints: &str) -> RunningServer {
    let enroll = format!("127.0.0.1:{}", ports.enroll);
    let control = format!("127.0.0.1:{}", ports.control);
    common::start_with_key(
        db,
        key,
        &[
            ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", control.as_str()),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", endpoints),
            ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
            ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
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

async fn server_json(api: &Api, id: &str) -> Value {
    expect(&api.get(&format!("/api/v1/servers/{id}")).await, 200)
}

async fn create_token(api: &Api, body: Value) -> String {
    let created = expect(&api.post("/api/v1/join-tokens", body).await, 201);
    let cmd = created["command"].as_str().unwrap();
    assert!(cmd.starts_with("curl -fsSL '"), "{cmd}");
    assert!(cmd.contains("join --token 'kbj1_"), "{cmd}");
    assert_eq!(created["state"], "active");
    created["secret"].as_str().unwrap().to_owned()
}

fn spawn_agent(
    p: &Paths,
) -> (
    CancellationToken,
    tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>>,
) {
    let stop = CancellationToken::new();
    let task = tokio::spawn(control::run(
        p.clone(),
        Arc::new(NoMesh),
        None,
        timing(),
        stop.clone(),
    ));
    (stop, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enroll_session_commands_renewal_and_revocation() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &control_ep).await;
    let api = Api::new(&s, Some(&owner));

    // Authorization: nobody without instance:servers creates tokens; a
    // plain member can read the pool, an outsider cannot.
    let outsider = common::user(&db, "outsider@example.com").await;
    let out_api = Api::new(&s, Some(&outsider));
    expect(&out_api.post("/api/v1/join-tokens", json!({})).await, 403);
    expect(&out_api.get("/api/v1/servers").await, 403);
    expect(&Api::new(&s, None).get("/api/v1/servers").await, 401);

    // Token validation.
    expect(
        &api.post("/api/v1/join-tokens", json!({"ttl_seconds": 5}))
            .await,
        422,
    );
    expect(
        &api.post("/api/v1/join-tokens", json!({"labels": {"Bad Key": "x"}}))
            .await,
        422,
    );
    expect(
        &api.post(
            "/api/v1/join-tokens",
            json!({"join_address": "https://x/y"}),
        )
        .await,
        422,
    );

    let token = create_token(
        &api,
        json!({"server_name": "web-1", "labels": {"role": "builder"}}),
    )
    .await;
    // The token pins this installation's CA.
    let parsed = kubeify_core::join_token::JoinToken::parse(&token).unwrap();
    assert_eq!(parsed.ca_fingerprint(), &hub(&s).ca().root_fingerprint());

    // A revoked token is refused.
    let revoked = create_token(&api, json!({})).await;
    let list = expect(&api.get("/api/v1/join-tokens").await, 200);
    let revoked_id = list
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["state"] == "active" && t["server_name"].is_null())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &api.delete(&format!("/api/v1/join-tokens/{revoked_id}"), None)
            .await,
        204,
    );
    expect(
        &api.delete(&format!("/api/v1/join-tokens/{revoked_id}"), None)
            .await,
        409,
    );
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let err = kubeify_agent::enroll::enroll(&p, &revoked, None, &NoMesh, false)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("invalid, expired, revoked or already used"),
        "{err}"
    );

    // Enroll for real.
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    assert_eq!(enrolled.server_name, "web-1");
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    // Single use: replaying the token fails.
    let other = tempfile::tempdir().unwrap();
    let err = kubeify_agent::enroll::enroll(&paths(other.path()), &token, None, &NoMesh, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already used"), "{err}");
    // A token for another CA is refused by the pinned TLS handshake before
    // anything is sent.
    let mut fake_fp = *parsed.ca_fingerprint();
    fake_fp[0] ^= 0xff;
    let fake = kubeify_core::join_token::JoinToken::new(
        fake_fp,
        kubeify_core::SecretBytes::new(vec![1; 32]),
        parsed.join_address(),
    )
    .unwrap();
    let err = kubeify_agent::enroll::enroll(
        &paths(other.path()),
        fake.encode().expose(),
        None,
        &NoMesh,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("does not match the fingerprint"),
        "{err}"
    );

    let sv = server_json(&api, &enrolled.server_id).await;
    assert_eq!(sv["status"], "pending");
    assert_eq!(sv["labels"]["role"], "builder");
    assert!(sv["cert_not_after"].is_string());

    // Connect.
    let (stop, task) = spawn_agent(&p);
    wait_for(
        "online with facts and metrics",
        Duration::from_secs(30),
        || async {
            let v = server_json(&api, &enrolled.server_id).await;
            v["status"] == "online" && v["facts"].is_object() && v["metrics"].is_object()
        },
    )
    .await;
    let sv = server_json(&api, &enrolled.server_id).await;
    assert!(sv["facts"]["cpu_cores"].as_u64().unwrap() >= 1);
    assert!(sv["facts"]["memory_total_bytes"].as_u64().unwrap() > 0);
    assert_eq!(sv["connected_to"], hub(&s).instance_id().to_string());
    let status = kubeify_agent::status::Status::load(&p).unwrap();
    assert_eq!(status.state, kubeify_agent::status::State::Connected);

    // Ping through the API (routed by the command framework).
    let ping = expect(
        &api.post(
            &format!("/api/v1/servers/{}/ping", enrolled.server_id),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(ping["relayed_by"], hub(&s).instance_id().to_string());

    // Typed commands with output.
    let h = hub(&s);
    let opts = DispatchOptions::default();
    let facts = h
        .run(server_id, &AgentCommand::HostFacts, &opts)
        .await
        .unwrap();
    assert_eq!(facts.state, CommandState::Succeeded);
    assert!(matches!(facts.output, Some(CommandOutput::HostFacts(_))));
    let m = h
        .run(
            server_id,
            &AgentCommand::Metrics {
                include_docker_disk: false,
            },
            &opts,
        )
        .await
        .unwrap();
    assert!(matches!(m.output, Some(CommandOutput::Metrics(_))));

    // Progress and streamed output.
    let done = h
        .run(
            server_id,
            &AgentCommand::Sleep(Duration::from_secs(2)),
            &opts,
        )
        .await
        .unwrap();
    assert_eq!(done.state, CommandState::Succeeded);
    assert_eq!(done.progress_percent, Some(100));
    let logs = h.logs(done.id, 0).await.unwrap();
    assert!(logs.len() >= 2, "{logs:?}");
    assert!(String::from_utf8_lossy(&logs[0].data).contains("sleeping"));

    // Cancellation.
    let rec = h
        .dispatch(
            server_id,
            &AgentCommand::Sleep(Duration::from_secs(60)),
            &opts,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        h.cancel(rec.id, "test").await.unwrap(),
        CommandState::Running
    );
    let out = h.wait(rec.id, Duration::from_secs(10)).await.unwrap();
    assert_eq!(out.state, CommandState::Cancelled);

    // Timeout (enforced by the agent).
    let t = h
        .run(
            server_id,
            &AgentCommand::Sleep(Duration::from_secs(60)),
            &DispatchOptions {
                timeout: Some(Duration::from_secs(2)),
                ..DispatchOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(t.state, CommandState::TimedOut);

    // Idempotency keys deduplicate.
    let keyed = DispatchOptions {
        idempotency_key: Some("ping-1".into()),
        ..DispatchOptions::default()
    };
    let a = h
        .dispatch(server_id, &AgentCommand::Ping, &keyed)
        .await
        .unwrap();
    let b = h
        .dispatch(server_id, &AgentCommand::Ping, &keyed)
        .await
        .unwrap();
    assert_eq!(a.id, b.id);

    // Labels and name.
    let upd = expect(
        &api.patch(
            &format!("/api/v1/servers/{}", enrolled.server_id),
            json!({"name": "web-one", "labels": {"zone": "a"}}),
        )
        .await,
        200,
    );
    assert_eq!(upd["name"], "web-one");
    assert_eq!(upd["labels"], json!({"zone": "a"}));

    // Renewal over the existing mTLS identity (new key, new serial).
    let before = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
    {
        let id = kubeify_agent::identity::Identity::load(&p).unwrap();
        let channel = kubeify_agent::tls::connect(
            &control_ep,
            kubeify_core::node::CONTROL_SERVER_NAME,
            kubeify_agent::tls::control_config(&id).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut client =
            kubeify_proto::agent::v1::agent_control_client::AgentControlClient::new(channel);
        let renewed = control::renew(&mut client, &p, &id).await.unwrap();
        assert_ne!(renewed.key_der, id.key_der, "a new key on every renewal");
    }
    let after = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
    assert_ne!(before.cert_serial, after.cert_serial);
    let events = expect(
        &api.get(&format!("/api/v1/servers/{}/events", enrolled.server_id))
            .await,
        200,
    );
    let kinds: Vec<&str> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    for k in ["enrolled", "online", "cert_renewed"] {
        assert!(kinds.contains(&k), "{k} missing in {kinds:?}");
    }

    // Reconnect: stop the agent, the server goes offline, start it again.
    stop.cancel();
    assert_eq!(task.await.unwrap().unwrap(), Exit::Stopped);
    wait_for("offline", Duration::from_secs(15), || async {
        server_json(&api, &enrolled.server_id).await["status"] == "offline"
    })
    .await;
    expect(
        &api.post(
            &format!("/api/v1/servers/{}/ping", enrolled.server_id),
            json!({}),
        )
        .await,
        503,
    );
    let (stop, task) = spawn_agent(&p);
    wait_for("online again", Duration::from_secs(15), || async {
        server_json(&api, &enrolled.server_id).await["status"] == "online"
    })
    .await;

    // Metrics history.
    let hist = expect(
        &api.get(&format!("/api/v1/servers/{}/metrics", enrolled.server_id))
            .await,
        200,
    );
    assert!(!hist.as_array().unwrap().is_empty());

    // Removal: confirm by name, the agent is decommissioned and its
    // certificate is rejected at the handshake from now on.
    let identity_copy = tempfile::tempdir().unwrap();
    let copy = paths(identity_copy.path());
    copy_dir(&p.config_dir, &copy.config_dir);
    expect(
        &api.delete(
            &format!("/api/v1/servers/{}", enrolled.server_id),
            Some(json!({"confirm": "wrong"})),
        )
        .await,
        422,
    );
    expect(
        &api.delete(
            &format!("/api/v1/servers/{}", enrolled.server_id),
            Some(json!({"confirm": "web-one"})),
        )
        .await,
        204,
    );
    let exit = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("agent stops")
        .unwrap()
        .unwrap();
    assert!(matches!(exit, Exit::Decommissioned(_)), "{exit:?}");
    assert!(!kubeify_agent::identity::Identity::exists(&p));
    drop(stop);
    // The old identity no longer gets a session.
    let (stop2, task2) = spawn_agent(&copy);
    let exit = tokio::time::timeout(Duration::from_secs(15), task2)
        .await
        .expect("revoked agent stops")
        .unwrap()
        .unwrap();
    assert!(matches!(exit, Exit::Decommissioned(_)), "{exit:?}");
    drop(stop2);
    expect(
        &api.get(&format!("/api/v1/servers/{}", enrolled.server_id))
            .await,
        200,
    );
    let list = expect(&api.get("/api/v1/servers").await, 200);
    assert!(
        list.as_array().unwrap().is_empty(),
        "removed servers are hidden"
    );
    let list = expect(&api.get("/api/v1/servers?include_removed=true").await, 200);
    assert_eq!(list[0]["status"], "removed");

    // Every step was audited.
    let audit = expect(&api.get("/api/v1/instance/audit?limit=200").await, 200);
    let actions: Vec<String> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    for a in [
        "server.join_token_create",
        "server.join_token_revoke",
        "server.enroll",
        "server.enroll_denied",
        "server.update",
        "server.certificate_renew",
        "server.remove",
    ] {
        assert!(
            actions.iter().any(|x| x == a),
            "{a} not audited: {actions:?}"
        );
    }
    s.shutdown().await;
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_route_commands_and_survive_failover() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let key = common::master_key();
    let (pa, pb) = (Ports::new(), Ports::new());
    // Agents prefer A, then B.
    let endpoints = format!("127.0.0.1:{},127.0.0.1:{}", pa.control, pb.control);
    let a = server(&db, &key, &pa, &endpoints).await;
    let b = server(&db, &key, &pb, &endpoints).await;
    // Both instances share one CA.
    assert_eq!(
        hub(&a).ca().root_fingerprint(),
        hub(&b).ca().root_fingerprint()
    );

    let api_b = Api::new(&b, Some(&owner));
    let token = create_token(&api_b, json!({"server_name": "node-1"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    // Enroll through A's join endpoint although B issued the token.
    let enrolled = kubeify_agent::enroll::enroll(
        &p,
        &token,
        Some(&format!("127.0.0.1:{}", pa.enroll)),
        &NoMesh,
        false,
    )
    .await
    .unwrap();
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    let (stop, task) = spawn_agent(&p);
    wait_for("connected to A", Duration::from_secs(30), || async {
        hub(&a).is_connected_here(server_id)
    })
    .await;

    // A command dispatched on B is relayed by A.
    let out = hub(&b)
        .run(server_id, &AgentCommand::Ping, &DispatchOptions::default())
        .await
        .unwrap();
    assert_eq!(out.state, CommandState::Succeeded);
    let rec = db::get_command(&db.pool, out.id).await.unwrap().unwrap();
    assert_eq!(rec.holder_instance, Some(hub(&a).instance_id()));
    let ping = expect(
        &api_b
            .post(
                &format!("/api/v1/servers/{}/ping", enrolled.server_id),
                json!({}),
            )
            .await,
        200,
    );
    assert_eq!(ping["relayed_by"], hub(&a).instance_id().to_string());

    // A long command started through A survives A going away: the agent
    // reconnects to B, reports it in flight, and B re-attaches it.
    let long = hub(&b)
        .dispatch(
            server_id,
            &AgentCommand::Sleep(Duration::from_secs(5)),
            &DispatchOptions::default(),
        )
        .await
        .unwrap();
    wait_for("running on the agent", Duration::from_secs(10), || async {
        db::get_command(&db.pool, long.id)
            .await
            .unwrap()
            .unwrap()
            .state
            == CommandState::Running
    })
    .await;
    a.shutdown().await;
    wait_for("connected to B", Duration::from_secs(30), || async {
        hub(&b).is_connected_here(server_id)
    })
    .await;
    let out = hub(&b)
        .wait(long.id, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(out.state, CommandState::Succeeded, "{out:?}");
    let rec = db::get_command(&db.pool, long.id).await.unwrap().unwrap();
    assert_eq!(rec.holder_instance, Some(hub(&b).instance_id()));
    let sv = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
    assert_eq!(sv.session_instance, Some(hub(&b).instance_id()));

    // Commands for an offline server fail once nobody can deliver them.
    stop.cancel();
    task.await.unwrap().unwrap();
    wait_for("offline", Duration::from_secs(15), || async {
        db::get_server(&db.pool, server_id)
            .await
            .unwrap()
            .unwrap()
            .status
            == db::ServerStatus::Offline
    })
    .await;
    let undeliverable = hub(&b)
        .dispatch(
            server_id,
            &AgentCommand::Ping,
            &DispatchOptions {
                deliver_within: Duration::from_secs(1),
                ..DispatchOptions::default()
            },
        )
        .await
        .unwrap();
    // The agents leader (B now) expires it.
    let out = hub(&b)
        .wait(undeliverable.id, Duration::from_secs(40))
        .await
        .unwrap();
    assert_eq!(out.state, CommandState::Failed);
    assert_eq!(out.error_code.as_deref(), Some("agent_unavailable"));
    b.shutdown().await;
}

#[tokio::test]
async fn agent_endpoints_are_disabled_without_a_master_key() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_AGENT_ENABLED", "false")]).await;
    assert!(s.state().agents.is_none());
    let api = Api::new(&s, Some(&owner));
    expect(&api.post("/api/v1/join-tokens", json!({})).await, 503);
    expect(&api.get("/api/v1/servers").await, 200);
    s.shutdown().await;
}
