//! The runtime behind the browser core-flows suite
//! (`web/playwright.core-flows.config.ts`, started by its global setup).
//!
//! One process holds what the Rust end-to-end tests hold: a real
//! kubeify-server (configured from the `KUBEIFY_*` environment, Postgres
//! given by the caller), the GitHub mock as a GitHub Enterprise Server on
//! `https://127.0.0.1:<port>` (certificate from the caller, trusted by the
//! server through `SSL_CERT_FILE`), and the real agent library talking to
//! the local Docker Engine. The agent is enrolled with the join token the
//! browser copied from **Add server** (`POST /agent`), exactly like
//! `kubeify-agent enroll`, but without a mesh or firewall manager, so the
//! host is never changed beyond the Docker objects the agent creates.
//!
//! A small control API on `127.0.0.1` (address in the state file) lets the
//! specs act as the outside world: enroll the agent, have the mock deliver
//! a signed `push` webhook, read what the mock saw, and shut down. On
//! shutdown (or when stdin closes: the Playwright runner went away) the
//! agent and server stop and every Docker object of the run's
//! organizations is removed (the tests' `Janitor`), with the per-host
//! `kubeify-edge`/`kubeify-probe` helpers.
//!
//! Inputs: `KUBEIFY_*` (server configuration), `E2E_RUNTIME_STATE` (JSON
//! written once ready), `E2E_GITHUB_TLS_CERT`/`_KEY` (PEM for
//! 127.0.0.1), `E2E_AGENT_DIR` (agent configuration and state).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout
)]

#[allow(dead_code, unreachable_pub)]
#[path = "../tests/common/docker.rs"]
mod docker;
#[path = "../tests/github_mock/mod.rs"]
mod github_mock;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::InstanceId;
use kubeify_server::{Server, config};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use github_mock::{Hook, Mock};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A port in 30000–48999 that is free right now on all interfaces (Docker
/// Desktop forwards published ports to Windows, where parts of the dynamic
/// range are reserved).
fn high_port() -> u16 {
    (0..500)
        .map(|_| 30000 + free_port() % 19000)
        .find(|p| std::net::TcpListener::bind(("0.0.0.0", *p)).is_ok())
        .expect("a free port in 30000-48999")
}

#[derive(Clone)]
struct Ctl {
    mock: Mock,
    agent_dir: PathBuf,
    agent: Arc<Mutex<Option<(String, CancellationToken)>>>,
    stop: CancellationToken,
    http: reqwest::Client,
}

fn fail(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": message.into()})))
}

/// `POST /agent {"token": "kbj1_…"}`: enroll and run the agent.
async fn agent(State(c): State<Ctl>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    if let Some((id, _)) = c.agent.lock().unwrap().as_ref() {
        return fail(StatusCode::CONFLICT, format!("agent {id} already runs"));
    }
    let Some(token) = body["token"].as_str() else {
        return fail(StatusCode::BAD_REQUEST, "token missing");
    };
    let paths = Paths {
        config_dir: c.agent_dir.join("etc"),
        state_dir: c.agent_dir.join("var"),
    };
    let enrolled = match kubeify_agent::enroll::enroll(&paths, token, None, &NoMesh, false).await {
        Ok(e) => e,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, format!("enroll: {e}")),
    };
    let stop = c.stop.child_token();
    let timing = Timing {
        initial_backoff: Duration::from_millis(200),
        max_backoff: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(5),
        renew_check: Duration::from_secs(3600),
        suspended_backoff: Duration::from_millis(500),
    };
    let s = stop.clone();
    tokio::spawn(async move {
        match control::run(paths, Arc::new(NoMesh), None, timing, s).await {
            Ok(exit) => eprintln!("e2e-runtime: agent stopped: {exit:?}"),
            Err(e) => eprintln!("e2e-runtime: agent failed: {e}"),
        }
    });
    *c.agent.lock().unwrap() = Some((enrolled.server_id.clone(), stop));
    (
        StatusCode::OK,
        Json(json!({"server_id": enrolled.server_id, "server_name": enrolled.server_name})),
    )
}

/// `POST /github/push {"ref", "after", "message"}`: the mock delivers a
/// signed `push` event for `acme/api` to the webhook URL from the manifest
/// the browser posted (through the panel's public URL, like GitHub).
async fn push(State(c): State<Ctl>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let Some(url) = c
        .mock
        .manifests
        .lock()
        .unwrap()
        .last()
        .and_then(|m| m["hook_attributes"]["url"].as_str().map(str::to_owned))
    else {
        return fail(StatusCode::CONFLICT, "no app manifest was posted yet");
    };
    let hook = Hook {
        url,
        http: c.http.clone(),
    };
    let payload = json!({
        "ref": body["ref"].as_str().unwrap_or("refs/heads/main"),
        "after": body["after"],
        "deleted": false,
        "installation": {"id": 77},
        "repository": {"id": 501, "full_name": "acme/api"},
        "head_commit": {"message": body["message"].as_str().unwrap_or("ship")},
        "sender": {"login": "octocat"},
    });
    let (status, reply, delivery) = hook.send("push", &payload).await;
    (
        StatusCode::OK,
        Json(json!({"status": status, "reply": reply, "delivery": delivery})),
    )
}

/// `GET /github/seen`: what the mock recorded.
async fn seen(State(c): State<Ctl>) -> Json<Value> {
    let s = c.mock.seen.lock().unwrap();
    Json(json!({
        "manifests": c.mock.manifests.lock().unwrap().clone(),
        "token_requests": s.token_requests,
        "statuses": s.statuses.iter().map(|(repo, sha, b)| json!({"repository": repo, "sha": sha, "body": b})).collect::<Vec<_>>(),
        "bad_auth": s.bad_auth,
    }))
}

/// Removes every Docker object of the run's organizations and the per-host
/// helpers (the `Janitor` sweeps on drop and reports leftovers).
async fn sweep(db_url: &str) {
    let mut orgs: Vec<uuid::Uuid> = Vec::new();
    if let Ok(pool) = sqlx::PgPool::connect(db_url).await {
        orgs = sqlx::query_scalar("SELECT id FROM orgs")
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
        pool.close().await;
    }
    tokio::task::spawn_blocking(move || {
        let janitor = docker::Janitor::default();
        for org in orgs {
            janitor.label(format!("kubeify.org={org}"));
            janitor.label(format!("kubeify.build-org={org}"));
        }
        for c in ["kubeify-edge", "kubeify-probe"] {
            janitor.container(c);
        }
        janitor.network("kubeify-edge");
        drop(janitor);
    })
    .await
    .unwrap();
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    // kube's rustls client needs one process-wide provider (ring and
    // aws-lc-rs are both in the graph).
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("KUBEIFY_LOG_LEVEL")
                .unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let state_file = PathBuf::from(env("E2E_RUNTIME_STATE"));
    let agent_dir = PathBuf::from(env("E2E_AGENT_DIR"));
    let cert = std::fs::read(env("E2E_GITHUB_TLS_CERT")).unwrap();
    let key = std::fs::read(env("E2E_GITHUB_TLS_KEY")).unwrap();
    let (github, mock) = github_mock::start_mock_tls(&cert, &key).await;

    let (enroll, ctl, relay) = (free_port(), free_port(), free_port());
    let (edge_web, edge_websecure) = (high_port(), high_port());
    let mut vars: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| k.starts_with("KUBEIFY_"))
        .collect();
    for (k, v) in [
        ("KUBEIFY_AGENT_ENROLL_LISTEN", format!("127.0.0.1:{enroll}")),
        ("KUBEIFY_AGENT_CONTROL_LISTEN", format!("127.0.0.1:{ctl}")),
        ("KUBEIFY_AGENT_RELAY_LISTEN", format!("127.0.0.1:{relay}")),
        ("KUBEIFY_AGENT_JOIN_ADDRESS", format!("127.0.0.1:{enroll}")),
        (
            "KUBEIFY_AGENT_CONTROL_ENDPOINTS",
            format!("127.0.0.1:{ctl}"),
        ),
        ("KUBEIFY_DEPLOY_EDGE_WEB_PORT", edge_web.to_string()),
        (
            "KUBEIFY_DEPLOY_EDGE_WEBSECURE_PORT",
            edge_websecure.to_string(),
        ),
    ] {
        vars.entry(k.to_owned()).or_insert(v);
    }
    let db_url = vars
        .get("KUBEIFY_DATABASE_URL")
        .cloned()
        .expect("KUBEIFY_DATABASE_URL");
    let loaded = config::load_from(None, &vars).expect("server configuration");
    let server = Server::start(loaded.config, InstanceId::generate())
        .await
        .expect("server start");

    let stop = CancellationToken::new();
    let c = Ctl {
        mock: mock.clone(),
        agent_dir,
        agent: Arc::default(),
        stop: stop.clone(),
        http: reqwest::Client::new(),
    };
    let app = Router::new()
        .route("/agent", post(agent))
        .route("/github/push", post(push))
        .route("/github/seen", get(seen))
        .route(
            "/shutdown",
            post(|State(c): State<Ctl>| async move {
                c.stop.cancel();
                StatusCode::ACCEPTED
            }),
        )
        .with_state(c.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_url = format!("http://{}", listener.local_addr().unwrap());
    let s = stop.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { s.cancelled().await })
            .await;
    });
    // The Playwright runner holds our stdin: EOF means it went away.
    let s = stop.clone();
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = [0_u8; 64];
        while matches!(std::io::stdin().read(&mut buf), Ok(n) if n > 0) {}
        s.cancel();
    });
    let s = stop.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        s.cancel();
    });
    #[cfg(unix)]
    {
        let s = stop.clone();
        tokio::spawn(async move {
            if let Ok(mut term) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                term.recv().await;
                s.cancel();
            }
        });
    }

    let state = json!({
        "api_url": format!("http://{}", server.local_addr()),
        "control_url": control_url,
        "github_web_url": github,
        "edge_web_port": edge_web,
        "edge_websecure_port": edge_websecure,
        "join_address": format!("127.0.0.1:{enroll}"),
        "pid": std::process::id(),
    });
    let tmp = state_file.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    std::fs::rename(&tmp, &state_file).unwrap();
    eprintln!("e2e-runtime: ready {state}");

    stop.cancelled().await;
    eprintln!("e2e-runtime: shutting down");
    let agent = c.agent.lock().unwrap().take();
    if let Some((_, token)) = agent {
        token.cancel();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    server.shutdown().await;
    sweep(&db_url).await;
    eprintln!("e2e-runtime: stopped");
}
