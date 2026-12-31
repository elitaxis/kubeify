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

use common::ports::free_port;
use common::{Api, expect};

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
    server_with(db, key, ports, endpoints, &[]).await
}

async fn server_with(
    db: &TestDatabase,
    key: &str,
    ports: &Ports,
    endpoints: &str,
    extra: &[(&str, &str)],
) -> RunningServer {
    let enroll = format!("127.0.0.1:{}", ports.enroll);
    let control = format!("127.0.0.1:{}", ports.control);
    let mut env = vec![
        ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
        ("KUBEIFY_AGENT_CONTROL_LISTEN", control.as_str()),
        ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll.as_str()),
        ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", endpoints),
        ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
        ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
    ];
    env.extend_from_slice(extra);
    // Boxed: the server's start-up future is large, and the bigger test
    // bodies overflow the test thread's stack in debug builds otherwise.
    Box::pin(common::start_with_key(db, key, &env)).await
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

async fn server_json(api: &Api, id: &str) -> Value {
    expect(&api.get(&format!("/api/v1/servers/{id}")).await, 200)
}

async fn create_token(api: &Api, body: Value) -> String {
    let created = expect(&api.post("/api/v1/join-tokens", body).await, 201);
    let cmd = created["command"].as_str().unwrap();
    assert!(cmd.starts_with("curl -fsSL '"), "{cmd}");
    // The token travels in the environment, never as an argument.
    assert!(cmd.contains("KUBEIFY_JOIN_TOKEN='kbj1_"), "{cmd}");
    assert!(!cmd.contains("--token"), "{cmd}");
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

/// GLM final F1: the join command answers "will other orgs' work run on
/// this server?" (default yes once the instance has a second org), and a
/// shared server's agent.toml turns the host shell and privileged
/// workloads off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_servers_join_hardened() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &control_ep).await;
    let api = Api::new(&s, Some(&owner));
    let command = |body: Value| {
        let api = api.clone();
        async move {
            let c = expect(&api.post("/api/v1/join-tokens", body).await, 201);
            (
                c["command"].as_str().unwrap().to_owned(),
                c["shared"].clone(),
                c["secret"].as_str().unwrap().to_owned(),
            )
        }
    };
    // One org: not shared unless asked.
    let (c, shared, _) = command(json!({})).await;
    assert!(c.ends_with(" --shared=false"), "{c}");
    assert_eq!(shared, false);
    let (c, _, _) = command(json!({"shared": true})).await;
    assert!(c.ends_with(" --shared"), "{c}");
    // A second org: shared by default.
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let (c, shared, token) = command(json!({})).await;
    assert!(c.ends_with(" --shared"), "{c}");
    assert_eq!(shared, true);
    let (c, _, _) = command(json!({"shared": false})).await;
    assert!(c.ends_with(" --shared=false"), "{c}");

    // `kubeify-agent enroll --shared` writes both switches off.
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    kubeify_agent::enroll::enroll_with(&p, &token, None, &NoMesh, false, Some(true))
        .await
        .unwrap();
    let cfg = kubeify_agent::config::AgentConfig::load(&p).unwrap();
    assert!(
        !cfg.allow_host_shell && !cfg.allow_privileged_workloads,
        "{cfg:?}"
    );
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
        json!({"server_name": "web-1", "labels": {"zone": "ams"}, "purpose": "builds"}),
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
    assert_eq!(sv["labels"]["zone"], "ams");
    // The token's purpose reaches the server (n54).
    assert_eq!(sv["purpose"], "builds");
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
    // A copy of the identity as it is now (soon two generations old).
    let old_dir = tempfile::tempdir().unwrap();
    let old = paths(old_dir.path());
    copy_dir(&p.config_dir, &old.config_dir);
    async fn renew_with(
        control_ep: &str,
        p: &Paths,
    ) -> Result<kubeify_agent::identity::Identity, kubeify_agent::AgentError> {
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
        control::renew(&mut client, p, &id).await
    }
    {
        let id = kubeify_agent::identity::Identity::load(&p).unwrap();
        let renewed = renew_with(&control_ep, &p).await.unwrap();
        assert_ne!(renewed.key_der, id.key_der, "a new key on every renewal");
        // Renewing again with the current certificate works.
        renew_with(&control_ep, &p).await.unwrap();
        // The certificate two renewals back can no longer renew (it was
        // superseded); the attempt is a security event and audited.
        let err = renew_with(&control_ep, &old).await.unwrap_err();
        assert!(err.to_string().contains("superseded"), "{err}");
        assert!(
            !matches!(err, kubeify_agent::AgentError::Decommissioned(_)),
            "a refused renewal must not decommission the agent: {err}"
        );
        // Renewals are rate limited per server (burst 3 per hour).
        let err = renew_with(&control_ep, &p).await.unwrap_err();
        assert!(err.to_string().contains("too many"), "{err}");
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
    for k in ["enrolled", "online", "cert_renewed", "cert_renew_refused"] {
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

    // Pings are rate limited per caller.
    let mut limited = false;
    for _ in 0..20 {
        let (status, body) = api
            .post(
                &format!("/api/v1/servers/{}/ping", enrolled.server_id),
                json!({}),
            )
            .await;
        if status.as_u16() == 429 {
            limited = true;
            break;
        }
        assert_eq!(status.as_u16(), 200, "{body:?}");
    }
    assert!(limited, "ping was never rate limited");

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
    // Recorded once on the server's timeline.
    let server_uuid: uuid::Uuid = enrolled.server_id.parse().unwrap();
    let mut decommissioned = 0_i64;
    for _ in 0..50 {
        decommissioned = sqlx::query_scalar(
            "SELECT count(*) FROM server_events WHERE server_id = $1 AND kind = 'decommissioned'",
        )
        .bind(server_uuid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        if decommissioned > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(decommissioned, 1);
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
        "server.certificate_renew_denied",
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

/// A `certificate_revoked` alert during the TLS handshake is not
/// authenticated: an on-path attacker could send one. The agent keeps its
/// identity, shows `suspended`, and reports what it saw once it reaches
/// the real control plane again (finding: forged alert → decommission).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_revocation_alert_does_not_decommission() {
    use kubeify_agent::config::AgentConfig;
    use kubeify_agent::status::{State, Status};
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &control_ep).await;
    let api = Api::new(&s, Some(&owner));
    let token = create_token(&api, json!({"server_name": "forged"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();

    // Every connection is answered with a plaintext fatal
    // certificate_revoked alert before any handshake.
    let forger = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forged_ep = forger.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = forger.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0_u8; 2048];
                let _ = c.read(&mut buf).await;
                let _ = c
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2c])
                    .await;
            });
        }
    });
    let mut cfg = AgentConfig::load(&p).unwrap();
    cfg.control_endpoints = vec![forged_ep.clone()];
    cfg.join_address.clone_from(&forged_ep);
    cfg.save(&p).unwrap();

    let (stop, task) = spawn_agent(&p);
    wait_for("suspended", Duration::from_secs(20), || async {
        Status::load(&p).is_ok_and(|s| s.state == State::Suspended)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        kubeify_agent::identity::Identity::exists(&p),
        "the identity is kept"
    );
    assert!(!task.is_finished(), "the agent keeps running");
    let st = Status::load(&p).unwrap();
    assert!(
        st.last_error
            .as_deref()
            .is_some_and(|e| e.contains("certificate_revoked")),
        "{st:?}"
    );
    let checks = kubeify_agent::selfcheck::run(&p).await;
    assert!(
        checks.iter().any(|c| c.name == "Kubeify agent" && !c.ok),
        "{checks:?}"
    );

    // The path is clean again: the agent connects and reports the alert.
    let mut cfg = AgentConfig::load(&p).unwrap();
    cfg.control_endpoints = vec![control_ep.clone()];
    cfg.join_address.clone_from(&control_ep);
    cfg.save(&p).unwrap();
    wait_for("connected", Duration::from_secs(30), || async {
        Status::load(&p).is_ok_and(|s| s.state == State::Connected)
    })
    .await;
    wait_for("warning recorded", Duration::from_secs(10), || async {
        let events = expect(
            &api.get(&format!("/api/v1/servers/{}/events", enrolled.server_id))
                .await,
            200,
        );
        events.as_array().unwrap().iter().any(|e| {
            e["kind"] == "agent_warning"
                && e["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("certificate_revoked"))
        })
    })
    .await;
    stop.cancel();
    assert_eq!(task.await.unwrap().unwrap(), Exit::Stopped);
    assert!(kubeify_agent::identity::Identity::exists(&p));
    s.shutdown().await;
}

/// Commands are only claimed through the server's current stream; a
/// command whose stream ended is requeued (never acknowledged) or failed
/// as `agent_disconnected` unless re-attached; late results still land
/// (finding: commands claimed onto a dead stream stay running).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn command_claims_follow_the_current_stream() {
    use kubeify_server::agents::commands::CommandError;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let key = common::master_key();
    let (pa, pb) = (Ports::new(), Ports::new());
    let endpoints = format!("127.0.0.1:{}", pa.control);
    let a = server(&db, &key, &pa, &endpoints).await;
    let b = server(&db, &key, &pb, &endpoints).await;
    let api = Api::new(&a, Some(&owner));
    let token = create_token(&api, json!({"server_name": "stale"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    let (stop, task) = spawn_agent(&p);
    wait_for("connected to A", Duration::from_secs(30), || async {
        hub(&a).is_connected_here(server_id)
    })
    .await;
    let row = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
    let stale = row.session_id.unwrap();
    let ia = hub(&a).instance_id();
    let ib = hub(&b).instance_id();
    stop.cancel();
    task.await.unwrap().unwrap();
    wait_for("offline", Duration::from_secs(15), || async {
        db::get_server(&db.pool, server_id)
            .await
            .unwrap()
            .unwrap()
            .session_id
            .is_none()
    })
    .await;

    // No timeout is refused for ordinary commands.
    let err = hub(&b)
        .dispatch(
            server_id,
            &AgentCommand::Ping,
            &DispatchOptions {
                timeout: None,
                ..DispatchOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CommandError::NoTimeout("ping")), "{err}");

    // The agent now streams to B (simulated: B holds the session).
    let set_session = |sid: uuid::Uuid| {
        let pool = db.pool.clone();
        async move {
            sqlx::query(
                "UPDATE servers SET status = 'online', session_instance = $2, session_id = $3, \
                 last_seen_at = now() WHERE id = $1",
            )
            .bind(server_id.as_uuid())
            .bind(ib.as_uuid())
            .bind(sid)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let current = uuid::Uuid::now_v7();
    set_session(current).await;
    let rec = hub(&b)
        .dispatch(server_id, &AgentCommand::Ping, &DispatchOptions::default())
        .await
        .unwrap();
    // A still holding the old stream cannot claim it.
    assert!(
        db::claim_command(&db.pool, rec.id, ia, stale)
            .await
            .unwrap()
            .is_none()
    );
    let claimed = db::claim_command(&db.pool, rec.id, ib, current)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.state, CommandState::Running);
    // Only the claiming stream may requeue it; never acknowledged → pending.
    assert!(!db::unclaim_command(&db.pool, rec.id, stale).await.unwrap());
    assert!(
        db::unclaim_command(&db.pool, rec.id, current)
            .await
            .unwrap()
    );
    let r = db::get_command(&db.pool, rec.id).await.unwrap().unwrap();
    assert_eq!((r.state, r.holder_instance), (CommandState::Pending, None));
    db::claim_command(&db.pool, rec.id, ib, current)
        .await
        .unwrap()
        .unwrap();

    // Acknowledged, then the stream ends: detached, kept within the grace…
    assert!(db::detach_command(&db.pool, rec.id, current).await.unwrap());
    let live = time::OffsetDateTime::now_utc() - time::Duration::seconds(30);
    let expired = db::expire_commands(
        &db.pool,
        time::Duration::seconds(30),
        time::Duration::minutes(5),
        live,
        time::Duration::ZERO,
    )
    .await
    .unwrap();
    assert!(!expired.contains(&rec.id));
    // …re-attached by the agent on its next stream: no longer detached.
    let next = uuid::Uuid::now_v7();
    set_session(next).await;
    let mut conn = db.pool.acquire().await.unwrap();
    let (reattached, failed) =
        db::reattach_commands(&mut conn, server_id, ib, next, &[rec.id.as_uuid()])
            .await
            .unwrap();
    drop(conn);
    assert_eq!(reattached.len(), 1);
    assert!(failed.is_empty());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let expired = db::expire_commands(
        &db.pool,
        time::Duration::seconds(30),
        time::Duration::ZERO,
        live,
        time::Duration::ZERO,
    )
    .await
    .unwrap();
    assert!(!expired.contains(&rec.id), "held by the current stream");

    // The agent moves on without re-attaching it: the leader fails it.
    set_session(uuid::Uuid::now_v7()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let expired = db::expire_commands(
        &db.pool,
        time::Duration::seconds(30),
        time::Duration::ZERO,
        live,
        time::Duration::ZERO,
    )
    .await
    .unwrap();
    assert!(expired.contains(&rec.id));
    let r = db::get_command(&db.pool, rec.id).await.unwrap().unwrap();
    assert_eq!(r.state, CommandState::Failed);
    assert_eq!(r.error_code.as_deref(), Some("agent_disconnected"));

    // Its result arrives later from the agent's outbox: recorded.
    let done = db::finish_orphan(
        &db.pool,
        server_id,
        rec.id,
        &db::CommandOutcome {
            state: CommandState::Succeeded,
            result: None,
            error_code: None,
            error_message: None,
        },
    )
    .await
    .unwrap();
    assert!(done);
    assert_eq!(
        db::get_command(&db.pool, rec.id)
            .await
            .unwrap()
            .unwrap()
            .state,
        CommandState::Succeeded
    );
    a.shutdown().await;
    b.shutdown().await;
}

/// An unknown token is refused before the CSR is looked at (the CA does no
/// work for unauthenticated callers).
#[tokio::test]
async fn enrollment_checks_the_token_before_signing() {
    let db = TestDatabase::migrated().await.unwrap();
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &control_ep).await;
    let fp = hub(&s).ca().root_fingerprint();
    let token = kubeify_core::join_token::JoinToken::new(
        fp,
        kubeify_core::SecretBytes::new(vec![7; 32]),
        &format!("127.0.0.1:{}", ports.enroll),
    )
    .unwrap();
    let channel = kubeify_agent::tls::connect(
        &format!("127.0.0.1:{}", ports.enroll),
        kubeify_core::node::JOIN_SERVER_NAME,
        kubeify_agent::tls::enroll_config(fp).unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let mut client = kubeify_proto::agent::v1::enrollment_client::EnrollmentClient::new(channel);
    let err = client
        .enroll(kubeify_proto::agent::v1::EnrollRequest {
            join_token: token.encode().expose().to_owned(),
            csr_der: vec![0xde, 0xad],
            agent: None,
            mesh: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}");
    s.shutdown().await;
}

async fn control_client(
    endpoint: &str,
    p: &Paths,
) -> kubeify_proto::agent::v1::agent_control_client::AgentControlClient<tonic::transport::Channel> {
    let id = kubeify_agent::identity::Identity::load(p).unwrap();
    let channel = kubeify_agent::tls::connect(
        endpoint,
        kubeify_core::node::CONTROL_SERVER_NAME,
        kubeify_agent::tls::control_config(&id).unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    kubeify_proto::agent::v1::agent_control_client::AgentControlClient::new(channel)
}

/// Opens a raw `Session` with the identity in `p` (Hello only).
async fn open_session(endpoint: &str, p: &Paths) -> Result<(), tonic::Status> {
    use kubeify_proto::agent::v1 as pb;
    let mut client = control_client(endpoint, p).await;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(kubeify_agent::commands::envelope(
        "",
        pb::envelope::Payload::Hello(pb::Hello {
            agent: Some(kubeify_agent::agent_info()),
            protocol_version: 1,
            ..pb::Hello::default()
        }),
    ))
    .await
    .unwrap();
    let mut inbound = client
        .session(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await?
        .into_inner();
    // The first frame is the welcome (or the refusal).
    inbound.message().await?;
    drop(tx);
    Ok(())
}

/// Certificates: only the current one opens streams; a renewal whose
/// response was lost is retried with the certificate the agent still
/// has; a copy of an identity taken before a renewal is refused for
/// everything once the agent confirmed the new certificate. Also: the join
/// endpoint tells an agent whose control endpoints all fail where control
/// is, pending servers expire, and concurrent renames conflict cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_certificates_lost_renewals_and_control_lookup() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &control_ep).await;
    let api = Api::new(&s, Some(&owner));

    let token = create_token(&api, json!({"server_name": "worker"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    assert!(enrolled.mesh_error.is_none());
    let server_id: ServerId = enrolled.server_id.parse().unwrap();

    // The stored control endpoints all fail: after a round the agent asks
    // the join endpoint (LocateControl, node certificate) and connects.
    let mut cfg = kubeify_agent::config::AgentConfig::load(&p).unwrap();
    cfg.control_endpoints = vec!["127.0.0.1:1".into()];
    cfg.save(&p).unwrap();
    let (stop, task) = spawn_agent(&p);
    wait_for(
        "online through the looked-up endpoint",
        Duration::from_secs(30),
        || async { server_json(&api, &enrolled.server_id).await["status"] == "online" },
    )
    .await;
    assert_eq!(
        kubeify_agent::config::AgentConfig::load(&p)
            .unwrap()
            .control_endpoints,
        vec![control_ep.clone()]
    );
    // Without a node certificate the lookup is refused.
    {
        let channel = kubeify_agent::tls::connect(
            &format!("127.0.0.1:{}", ports.enroll),
            kubeify_core::node::JOIN_SERVER_NAME,
            kubeify_agent::tls::enroll_config(hub(&s).ca().root_fingerprint()).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let err = kubeify_proto::agent::v1::enrollment_client::EnrollmentClient::new(channel)
            .locate_control(kubeify_proto::agent::v1::LocateControlRequest {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated, "{err:?}");
    }
    let row = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
    let state = db::cert_state(&db.pool, server_id).await.unwrap().unwrap();
    assert_eq!(
        state.acked_serial, row.cert_serial,
        "the session acknowledged it"
    );

    // A copy of the identity as it is now.
    let old_dir = tempfile::tempdir().unwrap();
    let old = paths(old_dir.path());
    copy_dir(&p.config_dir, &old.config_dir);

    // A renewal whose response never arrives (the agent keeps its
    // certificate; the control plane already has a newer one).
    {
        let mut client = control_client(&control_ep, &p).await;
        let (_key, csr) = kubeify_agent::identity::new_key_and_csr("worker").unwrap();
        client
            .renew_certificate(kubeify_proto::agent::v1::RenewCertificateRequest { csr_der: csr })
            .await
            .unwrap();
    }
    let lost = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
    assert_ne!(lost.cert_serial, row.cert_serial);
    // The old certificate opens no new stream: "renewal pending".
    let err = open_session(&control_ep, &p).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(err.message().starts_with("renewal pending"), "{err:?}");

    // The agent reconnects: it renews with the certificate it has, stores
    // the result and opens the stream with it.
    stop.cancel();
    assert_eq!(task.await.unwrap().unwrap(), Exit::Stopped);
    let (stop, task) = spawn_agent(&p);
    wait_for(
        "reconnected with a renewed certificate",
        Duration::from_secs(30),
        || async {
            let s = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
            let c = db::cert_state(&db.pool, server_id).await.unwrap().unwrap();
            s.status == db::ServerStatus::Online
                && s.cert_serial != lost.cert_serial
                && c.acked_serial == s.cert_serial
        },
    )
    .await;
    let current = kubeify_agent::identity::Identity::load(&p).unwrap();
    assert_ne!(
        current.fingerprint(),
        kubeify_agent::identity::Identity::load(&old)
            .unwrap()
            .fingerprint()
    );

    // The copy taken before the renewal: no session, no renewal.
    let err = open_session(&control_ep, &old).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert!(err.message().contains("superseded"), "{err:?}");
    let mut client = control_client(&control_ep, &old).await;
    let err = control::renew(
        &mut client,
        &old,
        &kubeify_agent::identity::Identity::load(&old).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("superseded"), "{err}");
    let events = expect(
        &api.get(&format!("/api/v1/servers/{}/events", enrolled.server_id))
            .await,
        200,
    );
    assert!(
        events
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "cert_superseded"),
        "{events}"
    );
    // The real agent is unaffected.
    assert!(hub(&s).is_connected_here(server_id));

    // Concurrent renames to the same name: one wins, the other is a 409
    // conflict (never a 500).
    let token2 = create_token(&api, json!({"server_name": "other"})).await;
    let dir2 = tempfile::tempdir().unwrap();
    let other = kubeify_agent::enroll::enroll(&paths(dir2.path()), &token2, None, &NoMesh, false)
        .await
        .unwrap();
    let path_a = format!("/api/v1/servers/{}", enrolled.server_id);
    let path_b = format!("/api/v1/servers/{}", other.server_id);
    for i in 0..10 {
        let name = format!("same-{i}");
        let a = api.patch(&path_a, json!({"name": name}));
        let b = api.patch(&path_b, json!({"name": name}));
        let ((sa, _), (sb, _)) = tokio::join!(a, b);
        let mut codes = [sa.as_u16(), sb.as_u16()];
        codes.sort_unstable();
        assert_eq!(codes, [200, 409], "round {i}");
    }

    // A server that enrolled but never connected expires (default 24 h).
    let other_id: ServerId = other.server_id.parse().unwrap();
    assert_eq!(
        kubeify_server::agents::health::expire_pending(hub(&s)).await,
        0,
        "too young"
    );
    sqlx::query("UPDATE servers SET enrolled_at = now() - interval '2 days' WHERE id = $1")
        .bind(other_id.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        kubeify_server::agents::health::expire_pending(hub(&s)).await,
        1
    );
    let gone = db::get_server(&db.pool, other_id).await.unwrap().unwrap();
    assert!(gone.removed_at.is_some());
    assert!(hub(&s).is_revoked(other_id));
    let events = expect(
        &api.get(&format!("/api/v1/servers/{}/events", other.server_id))
            .await,
        200,
    );
    assert_eq!(events[0]["kind"], "pending_expired", "{events}");
    // The connected server is not touched.
    assert!(
        db::get_server(&db.pool, server_id)
            .await
            .unwrap()
            .unwrap()
            .removed_at
            .is_none()
    );

    stop.cancel();
    assert_eq!(task.await.unwrap().unwrap(), Exit::Stopped);
    s.shutdown().await;
}

/// A certificate whose replacements were never confirmed too many times
/// can no longer renew; the agent treats that refusal like a superseded
/// certificate (suspended, slow retries) instead of reconnecting at full
/// speed forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_pending_renewal_suspends_the_agent() {
    use kubeify_agent::status::{State, Status};
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let key = common::master_key();
    let s = server(&db, &key, &ports, &control_ep).await;
    let api = Api::new(&s, Some(&owner));
    let token = create_token(&api, json!({"server_name": "pending"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    let (stop, task) = spawn_agent(&p);
    wait_for("online", Duration::from_secs(30), || async {
        let s = db::get_server(&db.pool, server_id).await.unwrap().unwrap();
        let c = db::cert_state(&db.pool, server_id).await.unwrap().unwrap();
        s.status == db::ServerStatus::Online && c.acked_serial == s.cert_serial
    })
    .await;
    stop.cancel();
    assert_eq!(task.await.unwrap().unwrap(), Exit::Stopped);

    // Renewals whose responses never arrive, until the acknowledged
    // certificate may not renew any more.
    for _ in 0..3 {
        let mut client = control_client(&control_ep, &p).await;
        let (_key, csr) = kubeify_agent::identity::new_key_and_csr("pending").unwrap();
        client
            .renew_certificate(kubeify_proto::agent::v1::RenewCertificateRequest { csr_der: csr })
            .await
            .unwrap();
    }
    // The in-memory rate limit of this instance would answer first; a
    // fresh instance (as after a restart or on another replica) reaches
    // the database rule.
    s.shutdown().await;
    let s = server(&db, &key, &ports, &control_ep).await;
    let mut client = control_client(&control_ep, &p).await;
    let err = control::renew(
        &mut client,
        &p,
        &kubeify_agent::identity::Identity::load(&p).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, kubeify_agent::AgentError::RenewalRefused(_)),
        "{err:?}"
    );

    let (stop, task) = spawn_agent(&p);
    wait_for("suspended", Duration::from_secs(20), || async {
        Status::load(&p).is_ok_and(|s| s.state == State::Suspended)
    })
    .await;
    let st = Status::load(&p).unwrap();
    assert!(
        st.last_error
            .as_deref()
            .is_some_and(|e| e.contains("can no longer renew")),
        "{st:?}"
    );
    assert!(!task.is_finished(), "the agent keeps running");
    assert!(kubeify_agent::identity::Identity::exists(&p));
    stop.cancel();
    assert_eq!(task.await.unwrap().unwrap(), Exit::Stopped);
    s.shutdown().await;
}

/// An enrolled agent identity driving a raw `Session` (hello, then a
/// heartbeat every second): the test answers the commands itself.
struct RawAgent {
    server_id: ServerId,
    tx: tokio::sync::mpsc::Sender<kubeify_proto::agent::v1::Envelope>,
    inbound: tonic::Streaming<kubeify_proto::agent::v1::Envelope>,
    beat: tokio::task::JoinHandle<()>,
}

async fn raw_agent(
    s: &RunningServer,
    api: &Api,
    endpoint: &str,
    dir: &Path,
    name: &str,
) -> RawAgent {
    use kubeify_proto::agent::v1 as pb;
    use pb::envelope::Payload;
    let token = create_token(api, json!({"server_name": name})).await;
    let p = paths(dir);
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    let mut client = control_client(endpoint, &p).await;
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tx.send(kubeify_agent::commands::envelope(
        "",
        Payload::Hello(pb::Hello {
            agent: Some(kubeify_agent::agent_info()),
            protocol_version: 1,
            ..pb::Hello::default()
        }),
    ))
    .await
    .unwrap();
    let mut inbound = client
        .session(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    inbound.message().await.unwrap().unwrap();
    let beat = {
        let tx = tx.clone();
        tokio::spawn(async move {
            for sequence in 0.. {
                let hb = Payload::Heartbeat(pb::Heartbeat {
                    sequence,
                    running_commands: 1,
                });
                if tx
                    .send(kubeify_agent::commands::envelope("", hb))
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
    };
    wait_for("connected", Duration::from_secs(15), || async {
        hub(s).is_connected_here(server_id)
    })
    .await;
    RawAgent {
        server_id,
        tx,
        inbound,
        beat,
    }
}

/// Waits for command `id` on a raw agent stream (the control plane's own
/// commands, e.g. host facts, are left unanswered). Returns its request ID.
async fn next_command(
    inbound: &mut tonic::Streaming<kubeify_proto::agent::v1::Envelope>,
    id: kubeify_core::AgentCommandId,
) -> String {
    loop {
        let env = tokio::time::timeout(Duration::from_secs(15), inbound.message())
            .await
            .expect("a command is delivered")
            .unwrap()
            .unwrap();
        if matches!(
            env.payload,
            Some(kubeify_proto::agent::v1::envelope::Payload::Command(_))
        ) && env.request_id == id.to_string()
        {
            return env.request_id;
        }
    }
}

/// Council R3 (DS 7–8 N6): once the agent reported that a command started
/// a write that must finish (a restore writing its target), the control
/// plane does not time it out at its deadline — not the relay, not the
/// leader's sweep, not `wait_write` (what a restore waits with before it
/// cleans up and releases the target) — but waits for the agent's answer
/// within `agent.write_hold`. A command that never reported a write still
/// times out at its deadline. The "agent" is a raw session here, so the
/// write can outlast the deadline without waiting hours.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_started_write_is_waited_for_past_the_deadline() {
    use kubeify_proto::agent::v1 as pb;
    use pb::envelope::Payload;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let endpoint = format!("127.0.0.1:{}", ports.control);
    let s = server_with(
        &db,
        &common::master_key(),
        &ports,
        &endpoint,
        &[
            ("KUBEIFY_AGENT_WRITE_HOLD", "60s"),
            ("KUBEIFY_AGENT_WRITE_HOLD_UNCHECKED", "true"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let dir = tempfile::tempdir().unwrap();
    let RawAgent {
        server_id,
        tx,
        mut inbound,
        beat,
    } = raw_agent(&s, &api, &endpoint, dir.path(), "writer").await;
    let send = |request_id: String, payload: Payload| {
        let tx = tx.clone();
        async move {
            tx.send(kubeify_agent::commands::envelope(&request_id, payload))
                .await
                .unwrap();
        }
    };
    let started = |percent: Option<u32>, write_started: bool| {
        Payload::Progress(pb::Progress {
            percent,
            message: String::new(),
            write_started,
        })
    };
    let state = |id| {
        let pool = db.pool.clone();
        async move { db::get_command(&pool, id).await.unwrap().unwrap().state }
    };
    let opts = DispatchOptions {
        timeout: Some(Duration::from_secs(3)),
        ..DispatchOptions::default()
    };
    let dispatch = || async {
        hub(&s)
            .dispatch(
                server_id,
                &AgentCommand::Sleep(Duration::from_secs(1)),
                &opts,
            )
            .await
            .unwrap()
    };

    // 1. The write started: past the deadline (3 s), the relay's own
    //    expiry (+5 s) and the caller's wait (1 s), the command keeps
    //    running and the caller waiting until the agent answers.
    let a = dispatch().await;
    assert_eq!(next_command(&mut inbound, a.id).await, a.id.to_string());
    send(a.id.to_string(), started(None, true)).await;
    wait_for("write recorded", Duration::from_secs(10), || async {
        db::write_started(&db.pool, a.id).await.unwrap().is_some()
    })
    .await;
    let waiter = {
        let hub = hub(&s).clone();
        tokio::spawn(async move { hub.wait_write(a.id, Duration::from_secs(1)).await })
    };
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(state(a.id).await, CommandState::Running);
    assert!(!waiter.is_finished(), "the caller is still waiting");
    send(
        a.id.to_string(),
        Payload::CommandResult(pb::CommandResult {
            status: pb::command_result::Status::Succeeded.into(),
            ..pb::CommandResult::default()
        }),
    )
    .await;
    let outcome = tokio::time::timeout(Duration::from_secs(20), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(outcome.state, CommandState::Succeeded, "{outcome:?}");

    // 2. The leader's backstop leaves a writing command alone within the
    //    hold and times it out once the hold has passed too.
    let b = dispatch().await;
    assert_eq!(next_command(&mut inbound, b.id).await, b.id.to_string());
    send(b.id.to_string(), started(None, true)).await;
    wait_for("write recorded", Duration::from_secs(10), || async {
        db::write_started(&db.pool, b.id).await.unwrap().is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let live = time::OffsetDateTime::now_utc() - time::Duration::seconds(30);
    let expire = |hold: i64| {
        let pool = db.pool.clone();
        async move {
            db::expire_commands(
                &pool,
                time::Duration::ZERO,
                time::Duration::minutes(5),
                live,
                time::Duration::seconds(hold),
            )
            .await
            .unwrap()
        }
    };
    assert!(!expire(60).await.contains(&b.id), "held while writing");
    assert!(expire(1).await.contains(&b.id), "bounded by the hold");
    assert_eq!(state(b.id).await, CommandState::TimedOut);

    // 3. No write reported: today's timeouts apply (the caller's wait,
    //    then the relay's expiry at the deadline).
    let c = dispatch().await;
    assert_eq!(next_command(&mut inbound, c.id).await, c.id.to_string());
    send(c.id.to_string(), started(Some(10), false)).await;
    let err = hub(&s)
        .wait_write(c.id, Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            kubeify_server::agents::commands::CommandError::WaitTimeout(_)
        ),
        "{err}"
    );
    wait_for(
        "timed out at the deadline",
        Duration::from_secs(20),
        || async { state(c.id).await == CommandState::TimedOut },
    )
    .await;
    assert!(
        db::write_started(&db.pool, c.id).await.unwrap().is_none(),
        "plain progress is not a write"
    );

    // 4. Council R4 (DS 7–8 N13): a write report that arrives just after
    //    the relay's first look at the deadline (+5 s) is still seen (it
    //    looks again WRITE_REPORT_GRACE later), and one carried by a
    //    progress report records both.
    let e = dispatch().await;
    assert_eq!(next_command(&mut inbound, e.id).await, e.id.to_string());
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(state(e.id).await, CommandState::Running, "a last look");
    send(e.id.to_string(), started(Some(40), true)).await;
    wait_for("late write recorded", Duration::from_secs(10), || async {
        db::write_started(&db.pool, e.id).await.unwrap().is_some()
    })
    .await;
    wait_for("progress recorded", Duration::from_secs(10), || async {
        db::get_command(&db.pool, e.id)
            .await
            .unwrap()
            .unwrap()
            .progress_percent
            == Some(40)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(state(e.id).await, CommandState::Running, "held");
    send(
        e.id.to_string(),
        Payload::CommandResult(pb::CommandResult {
            status: pb::command_result::Status::Succeeded.into(),
            ..pb::CommandResult::default()
        }),
    )
    .await;
    wait_for("answered", Duration::from_secs(10), || async {
        state(e.id).await == CommandState::Succeeded
    })
    .await;

    beat.abort();
    drop(tx);
    s.shutdown().await;
}

/// Council R3 (DS 7–8 N8): a retention prune of a mesh destination
/// configures the storing agent's backup store first, like a backup run,
/// so a store still listening on an earlier port (8447 before an upgrade)
/// is moved to the port the prune's endpoint points at (8449).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_prunes_configure_the_store_first() {
    use kubeify_proto::agent::v1 as pb;
    use pb::command::Kind;
    use pb::envelope::Payload;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let ports = Ports::new();
    let endpoint = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &endpoint).await;
    let api = Api::new(&s, Some(&owner));
    let dir = tempfile::tempdir().unwrap();
    let RawAgent {
        server_id,
        tx,
        mut inbound,
        beat,
    } = raw_agent(&s, &api, &endpoint, dir.path(), "store").await;
    sqlx::query(
        "INSERT INTO server_network_status (server_id, mesh_status, mesh_reported_at)
         VALUES ($1, '{\"overlay_address\": \"127.0.0.1\"}'::jsonb, now())
         ON CONFLICT (server_id) DO UPDATE SET mesh_status = EXCLUDED.mesh_status",
    )
    .bind(server_id.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    // The agent answers everything; the test keeps the commands' order.
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Kind>::new()));
    let responder = {
        let seen = seen.clone();
        tokio::spawn(async move {
            while let Ok(Some(env)) = inbound.message().await {
                let Some(Payload::Command(c)) = env.payload else {
                    continue;
                };
                let output = match &c.kind {
                    Some(Kind::BackupPrune(p)) => Some(pb::command_result::Output::BackupPrune(
                        pb::BackupPruneResult {
                            deleted: p.dirs.clone(),
                            ..pb::BackupPruneResult::default()
                        },
                    )),
                    _ => None,
                };
                if let Some(k) = c.kind {
                    seen.lock().unwrap().push(k);
                }
                let result = Payload::CommandResult(pb::CommandResult {
                    status: pb::command_result::Status::Succeeded.into(),
                    output,
                    ..pb::CommandResult::default()
                });
                if tx
                    .send(kubeify_agent::commands::envelope(&env.request_id, result))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        })
    };
    let d = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/backup-destinations"),
            json!({"name": "mesh", "server_id": server_id, "config": {"kind": "mesh"}}),
        )
        .await,
        201,
    );
    let id: uuid::Uuid = d["id"].as_str().unwrap().parse().unwrap();
    // The store was configured on the legacy default before the upgrade;
    // the settings read it as 8449 (decision n41 (12)).
    sqlx::query("UPDATE backup_settings SET mesh_store_port = 8447")
        .execute(&db.pool)
        .await
        .unwrap();
    seen.lock().unwrap().clear();
    let dest = kubeify_db::backups::get_destination(&db.pool, id)
        .await
        .unwrap()
        .unwrap();
    let (deleted, errors) =
        kubeify_server::backup::destinations::delete_dirs(s.state(), &dest, &["b1".to_owned()])
            .await
            .unwrap();
    assert_eq!(deleted, vec!["b1".to_owned()], "{errors:?}");
    // Background loops (e.g. the host updates scan) may send their own
    // commands to the agent meanwhile; only the store's commands matter here.
    let seen: Vec<Kind> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|k| matches!(k, Kind::BackupStoreConfigure(_) | Kind::BackupPrune(_)))
        .cloned()
        .collect();
    let port = |k: &Kind| match k {
        Kind::BackupStoreConfigure(c) => Some(c.port),
        _ => None,
    };
    assert!(
        matches!(seen.as_slice(), [first, Kind::BackupPrune(_)] if port(first) == Some(8449)),
        "{seen:?}"
    );
    let Kind::BackupPrune(prune) = &seen[1] else {
        unreachable!()
    };
    let config: Value =
        serde_json::from_str(&prune.destination.as_ref().unwrap().config_json).unwrap();
    assert!(
        config["endpoint"].as_str().unwrap().ends_with(":8449"),
        "{}",
        config["endpoint"]
    );
    responder.abort();
    beat.abort();
    s.shutdown().await;
}

/// Live test (2026-12-12): after `kubeify install --join-port 0` the
/// installer's Traefik released 443 and the agent's edge took it over on
/// its own, but the server kept reporting `front_door: true` until the
/// next routing revision. The agent now reports the edge's new status
/// unsolicited (`edge_status`); the server records it for the revision it
/// applied, never for an older one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsolicited_edge_status_updates_the_front_door() {
    use kubeify_proto::agent::v1 as pb;
    use pb::envelope::Payload;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let endpoint = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &endpoint).await;
    let api = Api::new(&s, Some(&owner));
    let dir = tempfile::tempdir().unwrap();
    let RawAgent {
        server_id,
        tx,
        beat,
        ..
    } = raw_agent(&s, &api, &endpoint, dir.path(), "cp").await;
    sqlx::query(
        "INSERT INTO server_routing (server_id, applied_revision, applied_at, front_door, published)
         VALUES ($1, 5, now(), TRUE, '{80/tcp}')
         ON CONFLICT (server_id) DO UPDATE SET applied_revision = 5, applied_at = now(),
             front_door = TRUE, published = '{80/tcp}'",
    )
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let row = || async {
        sqlx::query_as::<_, (bool, Vec<String>)>(
            "SELECT front_door, published FROM server_routing WHERE server_id = $1",
        )
        .bind(server_id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let report = |revision: u64, front_door: bool, published: &[&str]| {
        kubeify_agent::commands::envelope(
            "",
            Payload::EdgeStatus(pb::EdgeRoutingStatus {
                applied_revision: revision,
                front_door,
                warnings: Vec::new(),
                published: published.iter().map(|p| (*p).to_owned()).collect(),
            }),
        )
    };
    // An older revision's status is ignored.
    tx.send(report(4, false, &["80/tcp", "443/tcp"]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(row().await, (true, vec!["80/tcp".to_owned()]));
    // The applied revision's is recorded.
    tx.send(report(5, false, &["80/tcp", "443/tcp"]))
        .await
        .unwrap();
    wait_for(
        "the front door recorded",
        Duration::from_secs(10),
        || async { !row().await.0 },
    )
    .await;
    assert_eq!(
        row().await.1,
        vec!["80/tcp".to_owned(), "443/tcp".to_owned()]
    );
    let api_view = expect(
        &api.get(&format!("/api/v1/servers/{server_id}/routing"))
            .await,
        200,
    );
    assert_eq!(api_view["front_door"], false, "{api_view}");
    beat.abort();
    s.shutdown().await;
}

/// Decision n94: what an agent says about Tailscale reaches the server's
/// view. It becomes DNS records, so anything but a tailnet address is
/// dropped, and a state this release does not know changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_tailscale_status_reaches_the_server_view() {
    use kubeify_proto::agent::v1 as pb;
    use pb::envelope::Payload;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let endpoint = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &endpoint).await;
    let api = Api::new(&s, Some(&owner));
    let dir = tempfile::tempdir().unwrap();
    let RawAgent {
        server_id,
        tx,
        beat,
        ..
    } = raw_agent(&s, &api, &endpoint, dir.path(), "ts").await;
    let view = || async {
        expect(&api.get(&format!("/api/v1/servers/{server_id}")).await, 200)["tailscale"].clone()
    };
    assert_eq!(view().await["state"], "unknown");
    let report = |state: &str, addresses: &[&str]| {
        kubeify_agent::commands::envelope(
            "",
            Payload::TailscaleStatus(pb::TailscaleStatus {
                state: state.to_owned(),
                version: "1.98.1".to_owned(),
                addresses: addresses.iter().map(|a| (*a).to_owned()).collect(),
                dns_name: "node.tail1234.ts.net".to_owned(),
                message: String::new(),
            }),
        )
    };
    tx.send(report("whatever", &["100.64.0.1"])).await.unwrap();
    tx.send(report(
        "ready",
        &["100.64.0.7", "203.0.113.9", "fd7a:115c:a1e0::7", "nonsense"],
    ))
    .await
    .unwrap();
    wait_for(
        "the Tailscale state recorded",
        Duration::from_secs(10),
        || async { view().await["state"] == "ready" },
    )
    .await;
    let v = view().await;
    assert_eq!(
        v["addresses"],
        serde_json::json!(["100.64.0.7", "fd7a:115c:a1e0::7"]),
        "{v}"
    );
    assert_eq!(v["dns_name"], "node.tail1234.ts.net");
    beat.abort();
    s.shutdown().await;
}

/// Live test (2026-12-12, second run): re-running `kubeify install
/// --join-port 0` restarts the control plane, the agent's front-door watch
/// moves the edge onto 443 and queues its new status, and then the
/// installer restarts the agent: the queued status is lost, the new agent
/// sees nothing changed, and the server keeps `front_door: true`,
/// `published: 80/tcp`. The agent now sends the last status its edge
/// reached on every (re)connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_resends_the_edge_status_on_every_connect() {
    use kubeify_proto::agent::v1 as pb;
    use prost::Message as _;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let endpoint = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &endpoint).await;
    let api = Api::new(&s, Some(&owner));
    let token = create_token(&api, json!({"server_name": "cp"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(
        &p,
        &token,
        Some(&format!("127.0.0.1:{}", ports.enroll)),
        &NoMesh,
        false,
    )
    .await
    .unwrap();
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    // No Docker for this agent: the routing the server pushes on connect
    // fails (recorded as an error) and never records a status of its own,
    // so only the resent one can change the row.
    let toml = std::fs::read_to_string(p.config_file()).unwrap();
    let kept: String = toml
        .lines()
        .filter(|l| !l.trim_start().starts_with("docker_socket"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(
        p.config_file(),
        format!("docker_socket = \"/nonexistent/kubeify-test-docker.sock\"\n{kept}"),
    )
    .unwrap();
    let stale = || async {
        sqlx::query(
            "INSERT INTO server_routing (server_id, applied_revision, applied_at, front_door, published)
             VALUES ($1, 5, now(), TRUE, '{80/tcp}')
             ON CONFLICT (server_id) DO UPDATE SET applied_revision = 5, applied_at = now(),
                 front_door = TRUE, published = '{80/tcp}'",
        )
        .bind(server_id)
        .execute(&db.pool)
        .await
        .unwrap();
    };
    let row = || async {
        sqlx::query_as::<_, (bool, Vec<String>)>(
            "SELECT front_door, published FROM server_routing WHERE server_id = $1",
        )
        .bind(server_id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    stale().await;
    // What the edge reached before the agent was restarted (the report of
    // it was lost with the old process).
    let edge_dir = p.state_dir.join("edge");
    std::fs::create_dir_all(&edge_dir).unwrap();
    std::fs::write(
        edge_dir.join("edge-status.pb"),
        pb::EdgeRoutingStatus {
            applied_revision: 5,
            front_door: false,
            warnings: Vec::new(),
            published: vec!["80/tcp".into(), "443/tcp".into()],
        }
        .encode_to_vec(),
    )
    .unwrap();
    let (stop, task) = spawn_agent(&p);
    wait_for(
        "the edge status after connecting",
        Duration::from_secs(30),
        || async { !row().await.0 },
    )
    .await;
    assert_eq!(
        row().await.1,
        vec!["80/tcp".to_owned(), "443/tcp".to_owned()]
    );
    // Reconnecting (here: the agent restarted) sends it again.
    stop.cancel();
    let _ = task.await;
    stale().await;
    let (stop, task) = spawn_agent(&p);
    wait_for(
        "the edge status after reconnecting",
        Duration::from_secs(30),
        || async { !row().await.0 },
    )
    .await;
    stop.cancel();
    let _ = task.await;
    s.shutdown().await;
}

/// Known issue (2026-12-16): after a deployment freed a host port, the
/// stored host facts kept it "in use" until the agent restarted (facts
/// were collected hourly), so a deploy asking for it was refused. Before a
/// requested port is refused only because of the stored facts, the agent
/// is asked what listens now; and a finished command that can start or
/// stop a listener has the facts collected again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_listening_ports_are_checked_live() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let ports = Ports::new();
    let control_ep = format!("127.0.0.1:{}", ports.control);
    let s = server(&db, &common::master_key(), &ports, &control_ep).await;
    let api = Api::new(&s, Some(&owner));
    let token = create_token(&api, json!({"server_name": "ports-1"})).await;
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id: ServerId = enrolled.server_id.parse().unwrap();
    let (stop, task) = spawn_agent(&p);
    wait_for("online with facts", Duration::from_secs(30), || async {
        let v = server_json(&api, &enrolled.server_id).await;
        v["status"] == "online" && v["facts"].is_object()
    })
    .await;
    let project = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Ports"}),
        )
        .await,
        201,
    );
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let app = |slug: &str, host_port: u16| {
        json!({"name": slug, "slug": slug, "kind": "app",
               "placement": {"server_id": enrolled.server_id},
               "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"},
                        "ports": [{"container_port": 80, "publish": {"host_port": host_port}}]}})
    };
    let pool = &db.pool;
    let stale = |port: u16| async move {
        sqlx::query(
            "UPDATE servers SET facts = jsonb_set(facts, '{listening_ports}', $2) WHERE id = $1",
        )
        .bind(server_id.as_uuid())
        .bind(json!([{"port": port, "protocol": "tcp"}]))
        .execute(pool)
        .await
        .unwrap();
    };
    let free = || {
        std::net::TcpListener::bind("0.0.0.0:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };

    // The stored facts say a port that nothing listens on any more is in
    // use: the agent's live answer wins.
    let freed = free();
    stale(freed).await;
    expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            app("freed", freed),
        )
        .await,
        201,
    );
    // A port something really listens on is still refused.
    let held = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let held_port = held.local_addr().unwrap().port();
    stale(held_port).await;
    let refused = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            app("held", held_port),
        )
        .await,
        409,
    );
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("Another program"),
        "{refused}"
    );

    // A finished command that can free a port (here a stop, which fails
    // without Docker: a failed one may have stopped something too) has the
    // facts collected again, not an hour later.
    let gone = free();
    stale(gone).await;
    let _ = hub(&s)
        .run(
            server_id,
            &AgentCommand::DockerStopResource(Box::new(
                kubeify_proto::agent::v1::DockerStopResource {
                    resource_id: uuid::Uuid::now_v7().to_string(),
                    stop_grace_seconds: 1,
                    edge: None,
                },
            )),
            &DispatchOptions::default(),
        )
        .await
        .unwrap();
    wait_for(
        "the facts collected again",
        Duration::from_secs(20),
        || async {
            let v = server_json(&api, &enrolled.server_id).await;
            v["facts"]["listening_ports"]
                .as_array()
                .is_some_and(|a| !a.iter().any(|p| p["port"] == gone))
        },
    )
    .await;
    // ... and they are the live ones.
    let v = server_json(&api, &enrolled.server_id).await;
    assert!(
        v["facts"]["listening_ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["port"] == held_port && p["protocol"] == "tcp"),
        "{v}"
    );
    drop(held);
    stop.cancel();
    let _ = task.await;
    s.shutdown().await;
}

/// Known issue (2026-12-16): the join command defaulted to the panel's
/// domain even when Cloudflare proxies it, and agents cannot join through
/// Cloudflare's proxy (mTLS to the join endpoint). Then the default is a
/// control-plane host's public address, and the dashboard says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_address_avoids_a_cloudflare_proxied_panel_domain() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let ports = Ports::new();
    let enroll = format!("127.0.0.1:{}", ports.enroll);
    let control = format!("127.0.0.1:{}", ports.control);
    // No agent.join_address: the default comes from the public URL.
    let host = "panel.kubeify-join.test";
    // The evidence below is this test's. This instance is not behind
    // Cloudflare, so each pass of the DNS leader would delete it.
    let _dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let base = format!("https://{host}");
    let env = [
        ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
        ("KUBEIFY_AGENT_CONTROL_LISTEN", control.as_str()),
        ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", control.as_str()),
        ("KUBEIFY_SERVER_PUBLIC_BASE_URL", base.as_str()),
    ];
    let s = Box::pin(common::start_with_key(&db, &common::master_key(), &env)).await;
    let api = Api::new(&s, Some(&owner));
    let created = |body: Value| {
        let api = &api;
        async move { expect(&api.post("/api/v1/join-tokens", body).await, 201) }
    };

    let t = created(json!({})).await;
    assert_eq!(t["join_address"], format!("{host}:443"), "{t}");
    assert_eq!(t["join_address_source"], "panel_domain", "{t}");
    assert!(
        t["command"]
            .as_str()
            .unwrap()
            .contains(&format!("--server '{host}:443'"))
    );

    // Cloudflare proxies the domain (evidence: it resolves only to
    // Cloudflare's addresses), and no control-plane address is known yet:
    // the domain stays, and the reason says what to do.
    kubeify_db::cloudflare_dns::put_evidence(&db.pool, host, true, &["104.16.0.1".to_owned()])
        .await
        .unwrap();
    let t = created(json!({})).await;
    assert_eq!(t["join_address"], format!("{host}:443"), "{t}");
    let reason = t["join_address_reason"].as_str().unwrap();
    assert!(reason.contains("Cloudflare"), "{reason}");
    assert!(
        reason.contains("Set the main Kubeify server’s public address"),
        "{reason}"
    );

    // With the control-plane host's public address known, that is the
    // default.
    let token = t["secret"].as_str().unwrap().to_owned();
    let dir = tempfile::tempdir().unwrap();
    let enrolled =
        kubeify_agent::enroll::enroll(&paths(dir.path()), &token, Some(&enroll), &NoMesh, false)
            .await
            .unwrap();
    let id = uuid::Uuid::parse_str(&enrolled.server_id).unwrap();
    sqlx::query("UPDATE servers SET is_control_plane = true WHERE id = $1")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO server_routing (server_id, public_address) VALUES ($1, '45.33.1.2')")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    let t = created(json!({})).await;
    assert_eq!(t["join_address"], "45.33.1.2:443", "{t}");
    assert_eq!(t["join_address_source"], "public_address", "{t}");
    let reason = t["join_address_reason"].as_str().unwrap();
    assert!(
        reason.contains(host) && reason.contains("goes through Cloudflare"),
        "{reason}"
    );
    assert!(
        t["command"]
            .as_str()
            .unwrap()
            .contains("--server '45.33.1.2:443'")
    );

    // A join address given with the request wins.
    let t = created(json!({"join_address": "join.example.com:8443"})).await;
    assert_eq!(t["join_address"], "join.example.com:8443", "{t}");
    assert_eq!(t["join_address_source"], "requested", "{t}");

    // Not proxied any more: the domain again.
    kubeify_db::cloudflare_dns::put_evidence(&db.pool, host, false, &["45.33.1.2".to_owned()])
        .await
        .unwrap();
    let t = created(json!({})).await;
    assert_eq!(t["join_address"], format!("{host}:443"), "{t}");
    s.shutdown().await;
}
