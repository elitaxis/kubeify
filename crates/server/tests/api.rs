//! Integration tests against a real Postgres (`TestDatabase`: a throwaway
//! container, or a fresh database on `KUBEIFY_TEST_DATABASE_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use futures::StreamExt;
use kubeify_core::{InstanceId, JobId};
use kubeify_db::queue::{JobQueue, JobState};
use kubeify_db::testing::TestDatabase;
use kubeify_server::{RunningServer, Server, config};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

async fn start(db: &TestDatabase, overrides: &[(&str, &str)]) -> RunningServer {
    init_tracing();
    let mut env: BTreeMap<String, String> = [
        ("KUBEIFY_DATABASE_URL", db.url.as_str()),
        ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "10"),
        ("KUBEIFY_DATABASE_CONNECT_TIMEOUT", "20s"),
        ("KUBEIFY_SERVER_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_SERVER_DEV_ENDPOINTS", "true"),
        ("KUBEIFY_SERVER_SHUTDOWN_TIMEOUT", "5s"),
        ("KUBEIFY_LEADER_RETRY_INTERVAL", "100ms"),
        ("KUBEIFY_LEADER_CHECK_INTERVAL", "100ms"),
        ("KUBEIFY_JOBS_SHUTDOWN_GRACE", "200ms"),
        ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "200ms"),
        ("KUBEIFY_JOBS_PRUNE_INTERVAL", "200ms"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (k, v) in overrides {
        env.insert((*k).to_owned(), (*v).to_owned());
    }
    let loaded = config::load_from(None, &env).expect("config");
    let s = Server::start(loaded.config, InstanceId::generate())
        .await
        .expect("server start");
    // The job routes need a caller: an instance admin (the dev routes
    // serve only them; demo jobs belong to nothing else).
    let admin = kubeify_db::tenancy::create_user(
        &db.pool,
        &kubeify_db::tenancy::NewUser {
            email: format!("admin-{}@example.com", uuid::Uuid::now_v7().simple()),
            display_name: "Admin".into(),
            instance_admin: true,
            email_verified: true,
        },
    )
    .await
    .expect("admin user");
    admins()
        .lock()
        .unwrap()
        .insert(s.local_addr().to_string(), admin.id.to_string());
    s
}

fn admins() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
    static A: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, String>>> =
        std::sync::OnceLock::new();
    A.get_or_init(Default::default)
}

fn admin_of(s: &RunningServer) -> String {
    admins().lock().unwrap()[&s.local_addr().to_string()].clone()
}

/// A client acting as the server's instance admin.
fn http(s: &RunningServer) -> reqwest::Client {
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(
        kubeify_server::actor::test_identity::HEADER,
        admin_of(s).parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(h)
        .build()
        .unwrap()
}

/// A WebSocket handshake acting as the server's instance admin.
fn ws_req(
    s: &RunningServer,
    url: &str,
) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        kubeify_server::actor::test_identity::HEADER,
        admin_of(s).parse().unwrap(),
    );
    req
}

fn url(s: &RunningServer, path: &str) -> String {
    format!("http://{}{path}", s.local_addr())
}

async fn json_body(resp: reqwest::Response) -> Value {
    resp.json().await.expect("json body")
}

fn assert_problem(resp: &reqwest::Response, status: StatusCode) {
    assert_eq!(resp.status(), status);
    assert_eq!(
        resp.headers()["content-type"],
        "application/problem+json",
        "status {status}"
    );
}

async fn wait_for_state(s: &RunningServer, id: &str, want: &str) -> Value {
    let client = http(s);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let job = json_body(
            client
                .get(url(s, &format!("/api/v1/jobs/{id}")))
                .send()
                .await
                .unwrap(),
        )
        .await;
        if job["state"] == want {
            return job;
        }
        assert!(Instant::now() < deadline, "job never reached {want}: {job}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn enqueue(s: &RunningServer, body: Value) -> String {
    let resp = http(s)
        .post(url(s, "/api/v1/dev/jobs/demo"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let location = resp.headers()["location"].to_str().unwrap().to_owned();
    let body = json_body(resp).await;
    let id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(location, format!("/api/v1/jobs/{id}"));
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn system_endpoints_request_ids_errors_and_metrics() {
    // Empty database: the server must apply migrations itself.
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[]).await;
    let client = http(&s);

    for path in ["/api/v1/health", "/healthz"] {
        let resp = client.get(url(&s, path)).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        assert_eq!(json_body(resp).await, json!({"status": "ok"}));
    }
    for path in ["/api/v1/ready", "/readyz"] {
        let resp = client.get(url(&s, path)).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(
            json_body(resp).await,
            json!({"status": "ready", "checks": {"database": "ok", "migrations": "ok"}})
        );
    }

    let v = json_body(client.get(url(&s, "/api/v1/version")).send().await.unwrap()).await;
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["api_version"], "v1");
    assert!(v["git_commit"].is_string() && v["build_date"].is_string());

    let spec = client
        .get(url(&s, "/api/v1/openapi.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(spec.status(), StatusCode::OK);
    assert_eq!(spec.text().await.unwrap(), kubeify_server::api::spec_json());

    // Request IDs: generated (UUIDv7), propagated, or replaced if malformed.
    let resp = client.get(url(&s, "/api/v1/health")).send().await.unwrap();
    let generated = resp.headers()["x-request-id"].to_str().unwrap();
    assert_eq!(
        uuid::Uuid::parse_str(generated).unwrap().get_version_num(),
        7
    );
    let resp = client
        .get(url(&s, "/api/v1/health"))
        .header("x-request-id", "trace-abc.123")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["x-request-id"], "trace-abc.123");
    let resp = client
        .get(url(&s, "/api/v1/health"))
        .header("x-request-id", "bad id with spaces")
        .send()
        .await
        .unwrap();
    assert_ne!(resp.headers()["x-request-id"], "bad id with spaces");

    // 404 as problem+json, correlated with the request ID.
    let resp = client
        .get(url(&s, "/api/v1/nope?token=secret"))
        .header("x-request-id", "req-404")
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::NOT_FOUND);
    let p = json_body(resp).await;
    assert_eq!(p["code"], "not_found");
    assert_eq!(p["type"], "https://kubeify.dev/problems/not_found");
    assert_eq!(p["title"], "Not found");
    assert_eq!(p["status"], 404);
    assert_eq!(p["instance"], "/api/v1/nope");
    assert_eq!(p["request_id"], "req-404");
    assert!(!p.to_string().contains("secret"));

    // 405 (axum rejection) is rewritten to problem+json without a code.
    let resp = client.post(url(&s, "/api/v1/health")).send().await.unwrap();
    assert_problem(&resp, StatusCode::METHOD_NOT_ALLOWED);
    assert!(resp.headers().contains_key("allow"));
    let p = json_body(resp).await;
    assert_eq!(p["type"], "about:blank");
    assert!(p.get("code").is_none());
    assert!(p["request_id"].is_string());

    // Metrics.
    let resp = client.get(url(&s, "/metrics")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let text = resp.text().await.unwrap();
    for needle in [
        "kubeify_build_info{",
        r#"kubeify_http_requests_total{method="GET",route="/api/v1/health",status="200"}"#,
        r#"kubeify_http_requests_total{method="GET",route="unmatched",status="404"}"#,
        r#"kubeify_http_request_duration_seconds_bucket{method="GET",route="/api/v1/version",status="200""#,
        r#"kubeify_jobs{state="queued"} 0"#,
        "kubeify_http_requests_in_flight",
    ] {
        assert!(text.contains(needle), "missing {needle} in\n{text}");
    }

    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validation_errors_and_job_lifecycle() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[("KUBEIFY_SERVER_BODY_LIMIT", "1024")]).await;
    let client = http(&s);

    // Field validation: every problem reported at once.
    let resp = client
        .post(url(&s, "/api/v1/dev/jobs/demo"))
        .json(&json!({"steps": 0, "step_ms": 999_999}))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::UNPROCESSABLE_ENTITY);
    let p = json_body(resp).await;
    assert_eq!(p["code"], "invalid_input");
    let fields: Vec<&str> = p["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["steps", "step_ms"]);
    assert_eq!(p["errors"][0]["code"], "out_of_range");

    // Malformed JSON, unknown field, wrong content type.
    for (body, ct, code) in [
        ("{not json", "application/json", "invalid_json"),
        (r#"{"bogus": 1}"#, "application/json", "invalid_body"),
        ("{}", "text/plain", "unsupported_media_type"),
    ] {
        let resp = client
            .post(url(&s, "/api/v1/dev/jobs/demo"))
            .header("content-type", ct)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_problem(&resp, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json_body(resp).await["errors"][0]["code"], code, "{body}");
    }

    // Body limit.
    let big = json!({"idempotency_key": "x".repeat(2000)});
    let resp = client
        .post(url(&s, "/api/v1/dev/jobs/demo"))
        .json(&big)
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::PAYLOAD_TOO_LARGE);

    // Bad and unknown job IDs.
    let resp = client
        .get(url(&s, "/api/v1/jobs/not-a-uuid"))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::UNPROCESSABLE_ENTITY);
    let missing = JobId::generate();
    let resp = client
        .get(url(&s, &format!("/api/v1/jobs/{missing}")))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::NOT_FOUND);
    let resp = client
        .post(url(&s, &format!("/api/v1/jobs/{missing}/cancel")))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::NOT_FOUND);

    // Happy path.
    let id = enqueue(&s, json!({"steps": 3, "step_ms": 20})).await;
    let job = wait_for_state(&s, &id, "succeeded").await;
    assert_eq!(job["kind"], "dev.demo");
    assert_eq!(job["progress_percent"], 100);
    assert_eq!(job["progress_message"], "step 3 of 3");
    assert!(job.get("payload").is_none());

    // Idempotency.
    let a = enqueue(
        &s,
        json!({"steps": 1, "step_ms": 0, "idempotency_key": "k1"}),
    )
    .await;
    let resp = client
        .post(url(&s, "/api/v1/dev/jobs/demo"))
        .json(&json!({"steps": 1, "step_ms": 0, "idempotency_key": "k1"}))
        .send()
        .await
        .unwrap();
    let body = json_body(resp).await;
    assert_eq!(body["id"], a.as_str());
    assert_eq!(body["duplicate"], true);

    // Failing job.
    let id = enqueue(&s, json!({"steps": 1, "step_ms": 0, "fail": true})).await;
    let job = wait_for_state(&s, &id, "failed").await;
    assert_eq!(job["last_error"], "demo job failed as requested");

    // Cancelling a finished job conflicts.
    let done = enqueue(&s, json!({"steps": 1, "step_ms": 0})).await;
    wait_for_state(&s, &done, "succeeded").await;
    let resp = client
        .post(url(&s, &format!("/api/v1/jobs/{done}/cancel")))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::CONFLICT);
    assert_eq!(json_body(resp).await["code"], "conflict");

    // Cancelling a running job.
    let id = enqueue(&s, json!({"steps": 1000, "step_ms": 50})).await;
    wait_for_state(&s, &id, "running").await;
    let resp = client
        .post(url(&s, &format!("/api/v1/jobs/{id}/cancel")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(json_body(resp).await["result"], "requested");
    let job = wait_for_state(&s, &id, "cancelled").await;
    assert!(job["cancel_requested_at"].is_string());

    let text = client
        .get(url(&s, "/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        text.contains(r#"kubeify_job_executions_total{kind="dev.demo",outcome="succeeded"}"#),
        "{text}"
    );
    assert!(
        text.contains(r#"kubeify_job_executions_total{kind="dev.demo",outcome="cancelled"} 1"#)
    );

    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_queued_job_without_workers() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[("KUBEIFY_JOBS_ENABLED", "false")]).await;
    let client = http(&s);
    let id = enqueue(&s, json!({})).await;
    let job = json_body(
        client
            .get(url(&s, &format!("/api/v1/jobs/{id}")))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(job["state"], "queued");
    for _ in 0..2 {
        // Second call is an idempotent no-op.
        let resp = client
            .post(url(&s, &format!("/api/v1/jobs/{id}/cancel")))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["result"], "cancelled");
        assert_eq!(body["job"]["state"], "cancelled");
    }
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_streams_progress_and_terminal_state() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[]).await;

    // Unknown job: 404 before upgrading.
    let missing = JobId::generate();
    let err = tokio_tungstenite::connect_async(ws_req(
        &s,
        &format!("ws://{}/api/v1/jobs/{missing}/events", s.local_addr()),
    ))
    .await
    .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 404);
        }
        other => panic!("expected HTTP 404, got {other:?}"),
    }

    // Plain GET without upgrade headers is a problem response.
    let resp = http(&s)
        .get(url(&s, &format!("/api/v1/jobs/{missing}/events")))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
    assert_eq!(resp.headers()["content-type"], "application/problem+json");

    let id = enqueue(&s, json!({"steps": 5, "step_ms": 150})).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req(
        &s,
        &format!("ws://{}/api/v1/jobs/{id}/events", s.local_addr()),
    ))
    .await
    .unwrap();

    let mut messages = Vec::new();
    let mut close_code = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while let Ok(Some(msg)) = tokio::time::timeout_at(deadline, ws.next()).await {
        match msg.unwrap() {
            Message::Text(t) => messages.push(serde_json::from_str::<Value>(&t).unwrap()),
            Message::Close(frame) => {
                close_code = frame.map(|f| u16::from(f.code));
                break;
            }
            _ => {}
        }
    }
    assert_eq!(messages[0]["type"], "snapshot", "{messages:?}");
    assert_eq!(messages[0]["job"]["id"], id.as_str());
    let progress: Vec<&Value> = messages
        .iter()
        .filter(|m| m["type"] == "progress")
        .collect();
    assert!(!progress.is_empty(), "no progress in {messages:?}");
    assert!(progress.iter().all(|m| m["job_id"] == id.as_str()));
    let last = messages.last().unwrap();
    assert!(
        (last["type"] == "state" && last["state"] == "succeeded")
            || (last["type"] == "snapshot" && last["job"]["state"] == "succeeded"),
        "last message: {last}"
    );
    assert_eq!(close_code, Some(1000));

    // Streaming an already finished job: snapshot, then close.
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req(
        &s,
        &format!("ws://{}/api/v1/jobs/{id}/events", s.local_addr()),
    ))
    .await
    .unwrap();
    let first = ws.next().await.unwrap().unwrap();
    let snap: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
    assert_eq!(snap["job"]["state"], "succeeded");
    assert!(matches!(ws.next().await, Some(Ok(Message::Close(_)))));

    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_endpoints_are_off_by_default_and_rate_limit_applies() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(
        &db,
        &[
            ("KUBEIFY_SERVER_DEV_ENDPOINTS", "false"),
            ("KUBEIFY_SERVER_RATE_LIMIT_PER_SECOND", "1"),
            ("KUBEIFY_SERVER_RATE_LIMIT_BURST", "3"),
        ],
    )
    .await;
    let client = http(&s);

    let id = JobId::generate();
    let resp = client
        .get(url(&s, &format!("/api/v1/jobs/{id}")))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::NOT_FOUND);
    let resp = client
        .post(url(&s, "/api/v1/dev/jobs/demo"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_problem(&resp, StatusCode::NOT_FOUND);

    // Burst of 3 per client, then 429 with Retry-After.
    let mut statuses = Vec::new();
    let mut limited = None;
    for _ in 0..6 {
        let resp = client.get(url(&s, "/api/v1/version")).send().await.unwrap();
        statuses.push(resp.status());
        if resp.status() == StatusCode::TOO_MANY_REQUESTS && limited.is_none() {
            limited = Some(resp);
        }
    }
    let resp = limited.unwrap_or_else(|| panic!("never rate limited: {statuses:?}"));
    assert_problem(&resp, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        resp.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 1
    );
    assert_eq!(json_body(resp).await["code"], "rate_limited");

    // Health checks are never limited.
    for _ in 0..10 {
        let resp = client.get(url(&s, "/api/v1/health")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let text = client
        .get(url(&s, "/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("kubeify_http_rate_limited_total"));

    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_closes_streams_and_releases_jobs() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[]).await;
    let addr = s.local_addr();
    let id = enqueue(&s, json!({"steps": 1000, "step_ms": 100})).await;
    wait_for_state(&s, &id, "running").await;

    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req(
        &s,
        &format!("ws://{addr}/api/v1/jobs/{id}/events"),
    ))
    .await
    .unwrap();
    let first = ws.next().await.unwrap().unwrap();
    assert!(first.is_text());

    let started = Instant::now();
    let ws_task = tokio::spawn(async move {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
                Some(Ok(_)) => {}
                _ => return None,
            }
        }
    });
    s.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(ws_task.await.unwrap(), Some(1001));

    // The running job was released back to the queue for another worker.
    let queue = JobQueue::new(db.pool.clone());
    let job = queue
        .get(id.parse().unwrap())
        .await
        .unwrap()
        .expect("job exists");
    assert_eq!(job.state, JobState::Queued, "{job:?}");

    // Nothing listens anymore.
    assert!(
        reqwest::get(format!("http://{addr}/api/v1/health"))
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_elect_exactly_one_leader() {
    let db = TestDatabase::start().await.unwrap();
    let a = start(&db, &[]).await;
    let b = start(&db, &[]).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    while !(a.is_leader() || b.is_leader()) {
        assert!(Instant::now() < deadline, "no leader elected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Stable and exclusive for a while.
    for _ in 0..20 {
        assert!(a.is_leader() ^ b.is_leader(), "exactly one leader expected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (leader, follower) = if a.is_leader() { (a, b) } else { (b, a) };
    let client = reqwest::Client::new();
    let gauge = |text: &str| {
        text.lines()
            .find(|l| l.starts_with(r#"kubeify_leader{role="maintenance"}"#))
            .map(|l| l.rsplit(' ').next().unwrap_or("").to_owned())
    };
    let lt = client
        .get(url(&leader, "/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let ft = client
        .get(url(&follower, "/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(gauge(&lt).as_deref(), Some("1"), "{lt}");
    assert_eq!(gauge(&ft).as_deref(), Some("0"), "{ft}");
    assert!(lt.contains(r#"kubeify_maintenance_runs_total{task="prune_finished",outcome="ok"}"#));
    assert!(!ft.contains("kubeify_maintenance_runs_total{"));

    // Failover: the follower takes over once the leader is gone.
    leader.shutdown().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !follower.is_leader() {
        assert!(Instant::now() < deadline, "follower never took over");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    follower.shutdown().await;
}

/// Runs the real `kubeify-server healthcheck` binary with only `env`.
fn run_healthcheck(env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_kubeify-server"));
    cmd.env_clear()
        .arg("healthcheck")
        .arg("--timeout")
        .arg("2s");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run kubeify-server healthcheck")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthcheck_subcommand_probes_readyz() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[]).await;
    let port = s.local_addr().port().to_string();
    // A wildcard bind (as in containers) is probed on loopback.
    let listen = format!("0.0.0.0:{port}");
    let url = db.url.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_healthcheck(&[
            ("KUBEIFY_DATABASE_URL", url.as_str()),
            ("KUBEIFY_SERVER_LISTEN", listen.as_str()),
            ("KUBEIFY_SERVER_ALLOW_PUBLIC_BIND", "true"),
        ])
    })
    .await
    .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");

    s.shutdown().await;
    let listen = format!("127.0.0.1:{port}");
    let url = db.url.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_healthcheck(&[
            ("KUBEIFY_DATABASE_URL", url.as_str()),
            ("KUBEIFY_SERVER_LISTEN", listen.as_str()),
        ])
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(!out.stderr.is_empty(), "{out:?}");

    // Invalid configuration is "unhealthy" (1), not a usage error.
    let out = tokio::task::spawn_blocking(|| run_healthcheck(&[]))
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unmatched_paths_are_rate_limited_and_metric_labels_stay_bounded() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(
        &db,
        &[
            ("KUBEIFY_SERVER_RATE_LIMIT_PER_SECOND", "1"),
            ("KUBEIFY_SERVER_RATE_LIMIT_BURST", "3"),
        ],
    )
    .await;
    let client = http(&s);

    // The 404 fallback under /api counts against the client's budget.
    let mut statuses = Vec::new();
    for i in 0..8 {
        let resp = client
            .get(url(&s, &format!("/api/v1/no-such-route-{i}")))
            .send()
            .await
            .unwrap();
        statuses.push(resp.status());
    }
    assert_eq!(statuses[0], StatusCode::NOT_FOUND);
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "unmatched /api paths were never limited: {statuses:?}"
    );

    // Arbitrary methods and paths (not limited outside /api) never become
    // label values.
    for (i, method) in ["FOO", "BAR", "X-SCAN-123"].iter().enumerate() {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let resp = client
            .request(m.clone(), url(&s, "/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        client
            .request(m, url(&s, &format!("/random-{i}")))
            .send()
            .await
            .unwrap();
    }
    let text = client
        .get(url(&s, "/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in ["FOO", "BAR", "X-SCAN", "no-such-route", "random-"] {
        assert!(
            !text.contains(needle),
            "{needle} leaked into metrics:\n{text}"
        );
    }
    assert!(
        text.contains(r#"method="other",route="/healthz",status="405""#),
        "{text}"
    );
    assert!(
        text.contains(r#"method="other",route="unmatched",status="404""#),
        "{text}"
    );
    assert!(
        text.contains(r#"method="GET",route="unmatched",status="429""#),
        "{text}"
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_rejects_cross_origin_handshakes() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(
        &db,
        &[(
            "KUBEIFY_SERVER_PUBLIC_BASE_URL",
            "https://panel.example.com",
        )],
    )
    .await;
    let id = enqueue(&s, json!({"steps": 1, "step_ms": 0})).await;
    let ws_url = format!("ws://{}/api/v1/jobs/{id}/events", s.local_addr());
    let with_origin = |origin: Option<&str>| {
        let mut req = ws_req(&s, &ws_url);
        if let Some(o) = origin {
            req.headers_mut().insert("origin", o.parse().unwrap());
        }
        req
    };

    // Same host and port as the request but plain HTTP: the Host header
    // carries no scheme, so this is not the (HTTPS) dashboard's origin.
    let http_host_origin = format!("http://{}", s.local_addr());
    for bad in [
        "https://evil.example",
        "null",
        "https://panel.example.com:8443",
        "http://panel.example.com",
        http_host_origin.as_str(),
    ] {
        match tokio_tungstenite::connect_async(with_origin(Some(bad))).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status().as_u16(), 403, "{bad}");
            }
            other => panic!("{bad}: expected HTTP 403, got {other:?}"),
        }
    }
    let https_host_origin = format!("https://{}", s.local_addr());
    for good in [
        None,
        Some("https://panel.example.com"),
        Some(https_host_origin.as_str()),
    ] {
        let (mut ws, _) = tokio_tungstenite::connect_async(with_origin(good))
            .await
            .unwrap_or_else(|e| panic!("{good:?}: {e}"));
        let first = ws.next().await.unwrap().unwrap();
        assert!(first.is_text(), "{good:?}");
    }
    s.shutdown().await;

    // Plain-HTTP development setups (`auth.insecure_cookies`) accept the
    // http same-origin.
    let s = start(
        &db,
        &[
            (
                "KUBEIFY_SERVER_PUBLIC_BASE_URL",
                "https://panel.example.com",
            ),
            ("KUBEIFY_AUTH_INSECURE_COOKIES", "true"),
        ],
    )
    .await;
    let id = enqueue(&s, json!({"steps": 1, "step_ms": 0})).await;
    let mut req = ws_req(
        &s,
        &format!("ws://{}/api/v1/jobs/{id}/events", s.local_addr()),
    );
    req.headers_mut().insert(
        "origin",
        format!("http://{}", s.local_addr()).parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    assert!(ws.next().await.unwrap().unwrap().is_text());
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_until_reports_an_http_server_failure() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[]).await;
    s.simulate_http_failure();
    let res = tokio::time::timeout(Duration::from_secs(20), s.run_until(std::future::pending()))
        .await
        .expect("run_until returned");
    assert!(
        matches!(res, Err(kubeify_server::ServerError::HttpStopped(_))),
        "{res:?}"
    );

    // A requested shutdown is clean.
    let s = start(&db, &[]).await;
    let res = s.run_until(async {}).await;
    assert!(res.is_ok(), "{res:?}");
}

/// Phase 10 security review A #4: `GET /jobs/{id}` needs a caller allowed
/// to read what the job belongs to (here a self-backup: instance admins);
/// jobs of nothing Kubeify knows are `404`. The development routes
/// (cancel, event stream, demo job) need an instance admin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_reads_are_authorized_through_their_owner() {
    let db = TestDatabase::start().await.unwrap();
    let s = start(&db, &[]).await;
    let anon = reqwest::Client::new();
    let plain_user = kubeify_db::tenancy::create_user(
        &db.pool,
        &kubeify_db::tenancy::NewUser {
            email: "plain@example.com".into(),
            display_name: "Plain".into(),
            instance_admin: false,
            email_verified: true,
        },
    )
    .await
    .unwrap();
    let plain = {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert(
            kubeify_server::actor::test_identity::HEADER,
            plain_user.id.to_string().parse().unwrap(),
        );
        reqwest::Client::builder()
            .default_headers(h)
            .build()
            .unwrap()
    };
    let admin = http(&s);

    // A self-backup's job (parked in the future so no worker claims it).
    let job = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, run_at) VALUES ($1, 'test.parked', '{}', now() + interval '1 day')",
    )
    .bind(job)
    .execute(&db.pool)
    .await
    .unwrap();
    let path = format!("/api/v1/jobs/{job}");
    // Belongs to nothing yet: 404 even for an instance admin.
    let r = admin.get(url(&s, &path)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    sqlx::query(
        "INSERT INTO self_backups (id, status, trigger, job_id) VALUES ($1, 'queued', 'manual', $2)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(job)
    .execute(&db.pool)
    .await
    .unwrap();
    let r = anon.get(url(&s, &path)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = plain.get(url(&s, &path)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = admin.get(url(&s, &path)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(json_body(r).await["id"], job.to_string());

    // Development routes: never anonymous, never a plain user.
    let cancel = format!("/api/v1/jobs/{job}/cancel");
    let r = anon.post(url(&s, &cancel)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = plain.post(url(&s, &cancel)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    for c in [&anon, &plain] {
        let r = c
            .post(url(&s, "/api/v1/dev/jobs/demo"))
            .json(&json!({"steps": 1, "step_ms": 0}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_client_error(), "{}", r.status());
    }
    // Certificate orders (`cert.issue`, final council): readable by whoever
    // may read the certificate (as `GET /certificates/{id}`) — org members
    // for an org certificate, instance settings for an instance one.
    let org = kubeify_db::tenancy::create_org(&db.pool, "certs-org", "Certs", false)
        .await
        .unwrap();
    for (org_id, member_reads) in [(Some(org.id.as_uuid()), true), (None, false)] {
        let cert = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO certificates (id, org_id, source, name, domains)
             VALUES ($1, $2, 'acme', 'web', ARRAY['web.example.com'])",
        )
        .bind(cert)
        .bind(org_id)
        .execute(&db.pool)
        .await
        .unwrap();
        let order = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO jobs (id, kind, payload, run_at)
             VALUES ($1, 'cert.issue', $2, now() + interval '1 day')",
        )
        .bind(order)
        .bind(json!({"certificate_id": cert, "force": false}))
        .execute(&db.pool)
        .await
        .unwrap();
        let path = format!("/api/v1/jobs/{order}");
        let r = admin.get(url(&s, &path)).send().await.unwrap();
        if member_reads {
            // The instance admin is not a member of that org.
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
        } else {
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(json_body(r).await["kind"], "cert.issue");
        }
        // Not a member (yet): 404.
        let r = plain.get(url(&s, &path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{org_id:?}");
        if member_reads {
            kubeify_db::tenancy::create_membership(
                &db.pool,
                plain_user.id,
                &kubeify_core::authz::Scope::Org { org_id: org.id },
                kubeify_core::authz::BuiltinRole::Viewer.id(),
                None,
            )
            .await
            .unwrap();
            let r = plain.get(url(&s, &path)).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(json_body(r).await["kind"], "cert.issue");
        } else {
            // An instance certificate needs instance settings.
            let r = plain.get(url(&s, &path)).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
        }
    }

    // A resource's teardown (`resource.teardown`, `k8s.teardown`; final
    // council DeepSeek F5): `resource:read` on the (soft-deleted) resource.
    // The plain user is a viewer of `certs-org` by now.
    let (project, env, res) = (
        uuid::Uuid::now_v7(),
        uuid::Uuid::now_v7(),
        uuid::Uuid::now_v7(),
    );
    sqlx::query("INSERT INTO projects (id, org_id, slug, name) VALUES ($1, $2, 'p', 'P')")
        .bind(project)
        .bind(org.id.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO environments (id, org_id, project_id, slug, name) VALUES ($1, $2, $3, 'prod', 'Prod')",
    )
    .bind(env)
    .bind(org.id.as_uuid())
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec,
                                deleted_at, purge_after)
         VALUES ($1, $2, $3, $4, 'app', 'web', 'Web', '{}', now(), now() + interval '7 days')",
    )
    .bind(res)
    .bind(org.id.as_uuid())
    .bind(project)
    .bind(env)
    .execute(&db.pool)
    .await
    .unwrap();
    for kind in ["resource.teardown", "k8s.teardown"] {
        let teardown = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO jobs (id, kind, payload, run_at)
             VALUES ($1, $2, $3, now() + interval '1 day')",
        )
        .bind(teardown)
        .bind(kind)
        .bind(json!({"resource_id": res, "remove_volumes": false}))
        .execute(&db.pool)
        .await
        .unwrap();
        let path = format!("/api/v1/jobs/{teardown}");
        let r = plain.get(url(&s, &path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{kind}");
        assert_eq!(json_body(r).await["kind"], kind);
        // The instance admin is no member of that org.
        let r = admin.get(url(&s, &path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{kind}");
    }

    let demo = enqueue(&s, json!({"steps": 1, "step_ms": 0})).await;
    let r = plain
        .get(url(&s, &format!("/api/v1/jobs/{demo}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let err = tokio_tungstenite::connect_async(format!(
        "ws://{}/api/v1/jobs/{demo}/events",
        s.local_addr()
    ))
    .await
    .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 401);
        }
        other => panic!("expected HTTP 401, got {other:?}"),
    }
    s.shutdown().await;

    // Without dev endpoints the job read is still served (production).
    let s = start(&db, &[("KUBEIFY_SERVER_DEV_ENDPOINTS", "false")]).await;
    let r = http(&s).get(url(&s, &path)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = http(&s).post(url(&s, &cancel)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    s.shutdown().await;
}
