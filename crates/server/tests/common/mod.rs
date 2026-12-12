//! Shared helpers for kubeify-server integration tests.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod auth;
pub mod cloudflare;
pub mod docker;
pub mod ports;
pub mod smtp;

use std::collections::BTreeMap;

use base64::Engine as _;
use kubeify_core::InstanceId;
use kubeify_db::tenancy::{self, NewUser, User};
use kubeify_db::testing::TestDatabase;
use kubeify_server::actor::RequestMeta;
use kubeify_server::{RunningServer, Server, config};
use reqwest::{Method, StatusCode};
use serde_json::Value;

pub const TEST_USER_HEADER: &str = "x-kubeify-test-user";

pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_test_writer()
        .try_init();
}

/// A random master key in config format.
pub fn master_key() -> String {
    let mut k = [0_u8; 32];
    getrandom::fill(&mut k).unwrap();
    base64::engine::general_purpose::STANDARD.encode(k)
}

pub async fn start(db: &TestDatabase, overrides: &[(&str, &str)]) -> RunningServer {
    start_with_key(db, &master_key(), overrides).await
}

/// Starts a server with an explicit master key (several instances sharing
/// one database must share the key).
pub async fn start_with_key(
    db: &TestDatabase,
    key: &str,
    overrides: &[(&str, &str)],
) -> RunningServer {
    init_tracing();
    let mut env: BTreeMap<String, String> = [
        ("KUBEIFY_DATABASE_URL", db.url.as_str()),
        ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "10"),
        ("KUBEIFY_DATABASE_CONNECT_TIMEOUT", "20s"),
        ("KUBEIFY_SERVER_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_SERVER_SHUTDOWN_TIMEOUT", "5s"),
        ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "https://kubeify.test"),
        ("KUBEIFY_SERVER_RATE_LIMIT_ENABLED", "false"),
        ("KUBEIFY_SECRETS_MASTER_KEY", key),
        ("KUBEIFY_AGENT_ENROLL_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_AGENT_CONTROL_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_LEADER_RETRY_INTERVAL", "100ms"),
        ("KUBEIFY_LEADER_CHECK_INTERVAL", "100ms"),
        ("KUBEIFY_JOBS_SHUTDOWN_GRACE", "200ms"),
        ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1h"),
        // No release checks against GitHub from tests (self-update, Phase 8).
        ("KUBEIFY_UPDATES_ENABLED", "false"),
        // No image scans after deploys or on schedule: the agent would pull
        // Trivy and download its ~2 GB database (and leave the
        // `kubeify-vulndb` volume). Scans asked for through the API still run.
        ("KUBEIFY_DEPLOY_AUTO_IMAGE_SCANS", "false"),
        // Never Cloudflare's real API from tests (the `/ips` refresh and
        // connection checks): a closed local port unless a test points it
        // at a mock.
        ("KUBEIFY_CLOUDFLARE_API_URL", "http://127.0.0.1:9"),
        ("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0"),
        // Never a real CA from tests: certificate orders fail fast against a
        // closed local port unless a test points them at Pebble.
        (
            "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
            "https://127.0.0.1:9/directory",
        ),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (k, v) in overrides {
        env.insert((*k).to_owned(), (*v).to_owned());
    }
    let loaded = config::load_from(None, &env).expect("config");
    Server::start(loaded.config, InstanceId::generate())
        .await
        .expect("server start")
}

pub async fn user(db: &TestDatabase, email: &str) -> User {
    tenancy::create_user(
        &db.pool,
        &NewUser {
            email: email.to_owned(),
            display_name: email.split('@').next().unwrap_or("user").to_owned(),
            instance_admin: false,
            email_verified: true,
        },
    )
    .await
    .unwrap()
}

/// Creates the first user and the default org (as first-admin setup would).
pub async fn first_owner(db: &TestDatabase) -> (User, uuid::Uuid) {
    let owner = user(db, "owner@example.com").await;
    let mut tx = db.pool.begin().await.unwrap();
    let org = kubeify_server::tenancy::bootstrap_first_owner(
        &mut tx,
        &owner,
        "Acme Inc",
        &RequestMeta::default(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let owner = tenancy::get_user(&db.pool, owner.id)
        .await
        .unwrap()
        .unwrap();
    (owner, org.id.as_uuid())
}

/// A leader role held by the test; released on drop.
pub struct HeldRole {
    _leader: kubeify_db::LeaderHandle,
    _stop: tokio_util::sync::DropGuard,
}

/// Takes leader `role` (a module's `ROLE`) before the server starts, so the
/// server's own leader loop for it never runs. Hold it in a test whose
/// fixtures that loop would act on: `agents` marks hand-inserted `online`
/// servers (no agent session) offline; `certs` orders certificates for
/// hand-inserted ACME rows and records `certificate.issue_failed`.
pub async fn hold_role(db: &TestDatabase, role: &str) -> HeldRole {
    let stop = tokio_util::sync::CancellationToken::new();
    let (mut leader, _election) =
        kubeify_db::LeaderElection::new(&db.pool, role, "test").spawn(stop.clone());
    leader.acquired().await.unwrap();
    HeldRole {
        _leader: leader,
        _stop: stop.drop_guard(),
    }
}

/// A small API client acting as one user.
#[derive(Clone)]
pub struct Api {
    base: String,
    user: Option<String>,
    http: reqwest::Client,
}

impl Api {
    pub fn new(s: &RunningServer, user: Option<&User>) -> Self {
        Self {
            base: format!("http://{}", s.local_addr()),
            user: user.map(|u| u.id.to_string()),
            http: reqwest::Client::new(),
        }
    }

    /// The same server, acting as another user.
    #[allow(dead_code)]
    pub fn with_user_id(&self, user: &str) -> Self {
        Self {
            base: self.base.clone(),
            user: Some(user.to_owned()),
            http: self.http.clone(),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let resp = self.raw(method, path, body).await;
        let status = resp.status();
        let text = resp.text().await.unwrap();
        let value = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        (status, value)
    }

    pub async fn raw(&self, method: Method, path: &str, body: Option<Value>) -> reqwest::Response {
        let mut req = self
            .http
            .request(method, self.url(path))
            .header("user-agent", "kubeify-tests/1.0")
            .header("x-request-id", "test-req-1");
        if let Some(u) = &self.user {
            req = req.header(TEST_USER_HEADER, u);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        req.send().await.unwrap()
    }

    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.send(Method::GET, path, None).await
    }
    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::POST, path, Some(body)).await
    }
    pub async fn patch(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::PATCH, path, Some(body)).await
    }
    pub async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::PUT, path, Some(body)).await
    }
    pub async fn delete(&self, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.send(Method::DELETE, path, body).await
    }
}

/// Asserts a status, printing the body on failure.
#[track_caller]
pub fn expect(got: &(StatusCode, Value), want: u16) -> Value {
    assert_eq!(got.0.as_u16(), want, "unexpected status; body: {}", got.1);
    got.1.clone()
}

/// Gives a user a role the way the product does: `admin` invites them
/// (`POST {members}` = `/api/v1/orgs/{org}/members`, `body` with
/// `user_id`, `role_id` and an optional scope) and they accept from their
/// account. Returns `{"id": <membership id>}`.
#[allow(dead_code)]
pub async fn add_member(admin: &Api, members: &str, body: Value) -> Value {
    let user = body["user_id"]
        .as_str()
        .map(str::to_owned)
        .expect("add_member needs user_id");
    let invited = expect(&admin.post(members, body).await, 202);
    let id = invited["invite"]["id"].as_str().unwrap().to_owned();
    let accepted = expect(
        &admin
            .with_user_id(&user)
            .post(
                &format!("/api/v1/me/invites/{id}/accept"),
                serde_json::json!({}),
            )
            .await,
        200,
    );
    serde_json::json!({"id": accepted["membership_id"]})
}
