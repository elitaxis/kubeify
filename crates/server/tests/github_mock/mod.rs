//! An in-process mock of the GitHub REST API for integration tests: the
//! manifest conversion, app JWT verification (RS256 against the test key),
//! installation tokens, repository listings, commit statuses and issue
//! comments. Nothing here ever contacts github.com.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::Engine as _;
use kubeify_server::github::app::AppKey;
use kubeify_server::github::events::sign;
use serde_json::{Value, json};
use uuid::Uuid;

/// Test-only RSA key (the app's private key the mock "issues").
pub(crate) const TEST_PEM: &str = include_str!("../../src/github/testdata/app-key-pkcs1.txt");
pub(crate) const WEBHOOK_SECRET: &str = "whsec-test-0123456789abcdef";
// ------------------------------------------------------------ mock GitHub

/// What the mock saw.
#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) token_requests: Vec<Value>,
    pub(crate) statuses: Vec<(String, String, Value)>,
    pub(crate) comments: Vec<(String, i64, String)>,
    pub(crate) comment_edits: Vec<(i64, String)>,
    pub(crate) bad_auth: usize,
}

#[derive(Clone)]
pub(crate) struct Mock {
    pub(crate) seen: Arc<Mutex<Seen>>,
    pub(crate) public_der: Arc<Vec<u8>>,
    pub(crate) repos: Arc<Mutex<Vec<Value>>>,
    pub(crate) token: String,
}

pub(crate) fn verify_jwt(m: &Mock, headers: &HeaderMap) -> bool {
    let Some(jwt) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let Ok(sig) = b64.decode(parts[2]) else {
        return false;
    };
    let key = ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        m.public_der.as_slice(),
    );
    let ok = key
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .is_ok();
    let claims: Value =
        serde_json::from_slice(&b64.decode(parts[1]).unwrap_or_default()).unwrap_or(Value::Null);
    ok && claims["iss"] == "4242"
}

pub(crate) fn token_ok(m: &Mock, headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("token {}", m.token))
}

pub(crate) async fn start_mock(web: &str, clone_base: &str) -> (String, Mock) {
    let key = AppKey::from_pem(TEST_PEM).unwrap();
    let m = Mock {
        seen: Arc::default(),
        public_der: Arc::new(key.public_der()),
        repos: Arc::new(Mutex::new(vec![json!({
            "id": 501, "full_name": "acme/api", "private": true, "default_branch": "main",
            "clone_url": format!("{clone_base}/acme/api.git"),
            "html_url": format!("{web}/acme/api"), "archived": false
        })])),
        token: "ghs_mocktoken0123456789".to_owned(),
    };
    let app = Router::new()
        .route(
            "/app-manifests/{code}/conversions",
            post(|AxPath(code): AxPath<String>| async move {
                if code != "good-code" {
                    return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})));
                }
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": 4242, "slug": "kubeify-acme", "name": "Kubeify (acme)",
                        "client_id": "Iv1.abc", "client_secret": "csecret",
                        "webhook_secret": WEBHOOK_SECRET, "pem": TEST_PEM,
                        "html_url": "https://git.test/apps/kubeify-acme",
                        "owner": {"login": "acme"}
                    })),
                )
            }),
        )
        .route(
            "/app",
            get(|State(m): State<Mock>, h: HeaderMap| async move {
                if !verify_jwt(&m, &h) {
                    m.seen.lock().unwrap().bad_auth += 1;
                    return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad jwt"})));
                }
                (
                    StatusCode::OK,
                    Json(json!({"id": 4242, "slug": "kubeify-acme", "name": "Kubeify (acme)",
                                "client_id": "Iv1.abc", "owner": {"login": "acme"}})),
                )
            }),
        )
        .route(
            "/app/installations",
            get(|State(m): State<Mock>, h: HeaderMap| async move {
                if !verify_jwt(&m, &h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad jwt"})));
                }
                (
                    StatusCode::OK,
                    Json(json!([{"id": 77, "account": {"login": "acme", "type": "Organization"},
                                 "repository_selection": "selected", "suspended_at": null}])),
                )
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(
                |State(m): State<Mock>, h: HeaderMap, body: Option<Json<Value>>| async move {
                    if !verify_jwt(&m, &h) {
                        m.seen.lock().unwrap().bad_auth += 1;
                        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad jwt"})));
                    }
                    m.seen
                        .lock()
                        .unwrap()
                        .token_requests
                        .push(body.map(|b| b.0).unwrap_or(Value::Null));
                    let exp = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
                    (
                        StatusCode::CREATED,
                        Json(json!({"token": m.token,
                            "expires_at": exp.format(&time::format_description::well_known::Rfc3339).unwrap()})),
                    )
                },
            ),
        )
        .route(
            "/installation/repositories",
            get(|State(m): State<Mock>, h: HeaderMap| async move {
                if !token_ok(&m, &h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad token"})));
                }
                let repos = m.repos.lock().unwrap().clone();
                (
                    StatusCode::OK,
                    Json(json!({"total_count": repos.len(), "repositories": repos})),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/statuses/{sha}",
            post(
                |State(m): State<Mock>,
                 h: HeaderMap,
                 AxPath((o, r, sha)): AxPath<(String, String, String)>,
                 Json(b): Json<Value>| async move {
                    if !token_ok(&m, &h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad token"})));
                    }
                    m.seen
                        .lock()
                        .unwrap()
                        .statuses
                        .push((format!("{o}/{r}"), sha, b));
                    (StatusCode::CREATED, Json(json!({"id": 1})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{n}/comments",
            post(
                |State(m): State<Mock>,
                 h: HeaderMap,
                 AxPath((o, r, n)): AxPath<(String, String, i64)>,
                 Json(b): Json<Value>| async move {
                    if !token_ok(&m, &h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad token"})));
                    }
                    let mut s = m.seen.lock().unwrap();
                    s.comments
                        .push((format!("{o}/{r}"), n, b["body"].as_str().unwrap_or("").to_owned()));
                    let id = 9000 + i64::try_from(s.comments.len()).unwrap();
                    (StatusCode::CREATED, Json(json!({"id": id})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{id}",
            patch(
                |State(m): State<Mock>,
                 h: HeaderMap,
                 AxPath((_o, _r, id)): AxPath<(String, String, i64)>,
                 Json(b): Json<Value>| async move {
                    if !token_ok(&m, &h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad token"})));
                    }
                    m.seen
                        .lock()
                        .unwrap()
                        .comment_edits
                        .push((id, b["body"].as_str().unwrap_or("").to_owned()));
                    (StatusCode::OK, Json(json!({"id": id})))
                },
            ),
        )
        .with_state(m.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), m)
}

// ---------------------------------------------------------------- helpers

pub(crate) struct Hook {
    pub(crate) url: String,
    pub(crate) http: reqwest::Client,
}

impl Hook {
    pub(crate) async fn send_raw(
        &self,
        event: &str,
        delivery: &str,
        body: &[u8],
        sig: Option<&str>,
    ) -> (u16, Value) {
        let mut req = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .header("x-github-event", event)
            .header("x-github-delivery", delivery)
            .body(body.to_vec());
        if let Some(s) = sig {
            req = req.header("x-hub-signature-256", s);
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    /// Sends an event as a new delivery. Like GitHub's, every delivery's
    /// body is unique (Kubeify refuses a signed body seen before under
    /// another delivery ID as a replay), so a test marker is added.
    pub(crate) async fn send(&self, event: &str, payload: &Value) -> (u16, Value, String) {
        let delivery = Uuid::new_v4().to_string();
        let mut payload = payload.clone();
        if let Some(o) = payload.as_object_mut() {
            o.insert(
                "kubeify_test_delivery".into(),
                Value::String(delivery.clone()),
            );
        }
        let body = serde_json::to_vec(&payload).unwrap();
        let sig = sign(WEBHOOK_SECRET.as_bytes(), &body);
        let (s, v) = self.send_raw(event, &delivery, &body, Some(&sig)).await;
        (s, v, delivery)
    }
}

pub(crate) async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut f: F)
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
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
