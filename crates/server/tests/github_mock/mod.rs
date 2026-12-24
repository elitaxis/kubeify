//! An in-process mock of the GitHub REST API for integration tests: the
//! manifest conversion, app JWT verification (RS256 against the test key),
//! installation tokens, repository listings, commit statuses and issue
//! comments. Nothing here ever contacts github.com.
//!
//! [`start_mock_tls`] serves the same API like a GitHub Enterprise Server
//! (`<web>/api/v3`) over HTTPS, plus the two browser pages of the app
//! manifest flow (create the app, install it), for the browser suite's
//! runtime (`examples/e2e_runtime.rs`).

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
    pub(crate) runners: Vec<Value>,
    pub(crate) removed_runners: Vec<i64>,
    pub(crate) fail_runner_delete: bool,
    pub(crate) incomplete_job_once: bool,
    pub(crate) token_requests: Vec<Value>,
    pub(crate) statuses: Vec<(String, String, Value)>,
    pub(crate) comments: Vec<(String, i64, String)>,
    pub(crate) comment_edits: Vec<(i64, String)>,
    pub(crate) bad_auth: usize,
    /// The app's webhook URL (`/app/hook/config`).
    pub(crate) hook_url: String,
    /// URLs `PATCH /app/hook/config` was sent.
    pub(crate) hook_patches: Vec<String>,
    /// `PATCH /app/hook/config` answers 500.
    pub(crate) fail_hook_patch: bool,
}

#[derive(Clone)]
pub(crate) struct Mock {
    pub(crate) seen: Arc<Mutex<Seen>>,
    pub(crate) public_der: Arc<Vec<u8>>,
    pub(crate) repos: Arc<Mutex<Vec<Value>>>,
    pub(crate) token: String,
    /// Manifests the browser posted (manifest flow, [`start_mock_tls`]).
    pub(crate) manifests: Arc<Mutex<Vec<Value>>>,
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

fn new_mock(web: &str, clone_base: &str) -> Mock {
    let key = AppKey::from_pem(TEST_PEM).unwrap();
    Mock {
        seen: Arc::default(),
        public_der: Arc::new(key.public_der()),
        repos: Arc::new(Mutex::new(vec![json!({
            "id": 501, "full_name": "acme/api", "private": true, "default_branch": "main",
            "clone_url": format!("{clone_base}/acme/api.git"),
            "html_url": format!("{web}/acme/api"), "archived": false
        })])),
        token: "ghs_mocktoken0123456789".to_owned(),
        manifests: Arc::default(),
    }
}

pub(crate) async fn start_mock(web: &str, clone_base: &str) -> (String, Mock) {
    let m = new_mock(web, clone_base);
    let app = api_router(&m);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), m)
}

/// The REST API routes (at the root, like `api.github.com`).
fn api_router(m: &Mock) -> Router {
    Router::new()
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
            "/app/hook/config",
            get(|State(m): State<Mock>, h: HeaderMap| async move {
                if !verify_jwt(&m, &h) {
                    m.seen.lock().unwrap().bad_auth += 1;
                    return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad jwt"})));
                }
                let url = m.seen.lock().unwrap().hook_url.clone();
                (
                    StatusCode::OK,
                    Json(json!({"url": url, "content_type": "json", "insecure_ssl": "0"})),
                )
            })
            .patch(
                |State(m): State<Mock>, h: HeaderMap, Json(body): Json<Value>| async move {
                    if !verify_jwt(&m, &h) {
                        m.seen.lock().unwrap().bad_auth += 1;
                        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "bad jwt"})));
                    }
                    let mut seen = m.seen.lock().unwrap();
                    if seen.fail_hook_patch {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"message": "Server Error"})),
                        );
                    }
                    let url = body["url"].as_str().unwrap_or_default().to_owned();
                    seen.hook_patches.push(url.clone());
                    seen.hook_url = url.clone();
                    (
                        StatusCode::OK,
                        Json(json!({"url": url, "content_type": "json", "insecure_ssl": "0"})),
                    )
                },
            ),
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
            "/repos/acme/api",
            get(|State(m): State<Mock>, h: HeaderMap| async move {
                if !token_ok(&m, &h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                let repo = m.repos.lock().unwrap()[0].clone();
                (StatusCode::OK, Json(repo))
            }),
        )
        .route(
            "/repos/acme/api/actions/runners/{id}",
            axum::routing::delete(|State(m): State<Mock>, h: HeaderMap, AxPath(id): AxPath<i64>| async move {
                if !token_ok(&m, &h) {
                    return StatusCode::UNAUTHORIZED;
                }
                let mut seen = m.seen.lock().unwrap();
                seen.removed_runners.push(id);
                if seen.fail_runner_delete {
                    seen.fail_runner_delete = false;
                    return StatusCode::SERVICE_UNAVAILABLE;
                }
                StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/repos/acme/api/actions/jobs/{job}",
            get(|State(m): State<Mock>, h: HeaderMap, AxPath(job): AxPath<i64>| async move {
                if !token_ok(&m, &h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                if std::mem::take(&mut m.seen.lock().unwrap().incomplete_job_once) {
                    return (StatusCode::OK, Json(json!({})));
                }
                let status = if job == 900 { "completed" } else { "queued" };
                let label = match job {490 => "kubeify-docker",510 => "kubeify-services", _ => "kubeify" };
                (StatusCode::OK, Json(json!({"id":job, "status":status, "labels":[label]})))
            }),
        )
        .route(
            "/repos/acme/api/actions/runners/generate-jitconfig",
            post(|State(m): State<Mock>, h: HeaderMap, Json(body): Json<Value>| async move {
                if !token_ok(&m, &h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                let mut seen = m.seen.lock().unwrap();
                seen.runners.push(body);
                (StatusCode::CREATED, Json(json!({"runner":{"id":seen.runners.len()},"encoded_jit_config":"Y29uZmln"})))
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
        .with_state(m.clone())
}

// ------------------------------------------------- GitHub Enterprise (TLS)

/// A TLS listener for `axum::serve` (handshakes in `accept`; enough for a
/// test server).
struct TlsListener {
    tcp: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((stream, addr)) = self.tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            };
            if let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(10), self.acceptor.accept(stream)).await
            {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn html(title: &str, body: &str) -> axum::response::Html<String> {
    axum::response::Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\
         <body><main><h1>{title}</h1>{body}</main></body></html>"
    ))
}

fn attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[derive(serde::Deserialize)]
struct StateQuery {
    #[serde(default)]
    state: String,
}

#[derive(serde::Deserialize)]
struct ManifestForm {
    manifest: String,
}

#[derive(serde::Deserialize)]
struct CreateForm {
    state: String,
    redirect_url: String,
}

#[derive(serde::Deserialize)]
struct InstallForm {
    setup_url: String,
}

/// "Create GitHub App": GitHub shows the manifest's name and asks to
/// confirm; the mock does the same, then sends the browser to the
/// manifest's `redirect_url` with a code the conversion endpoint accepts.
async fn manifest_page(
    State(m): State<Mock>,
    owner: Option<AxPath<String>>,
    axum::extract::Query(q): axum::extract::Query<StateQuery>,
    axum::Form(f): axum::Form<ManifestForm>,
) -> (StatusCode, axum::response::Html<String>) {
    let Ok(manifest) = serde_json::from_str::<Value>(&f.manifest) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            html("Invalid manifest", ""),
        );
    };
    let redirect = manifest["redirect_url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let name = manifest["name"].as_str().unwrap_or("GitHub App").to_owned();
    let mut recorded = manifest.clone();
    if let Some(o) = recorded.as_object_mut() {
        o.insert("kubeify_test_owner".into(), json!(owner.map(|o| o.0)));
        o.insert("kubeify_test_state".into(), json!(q.state));
    }
    m.manifests.lock().unwrap().push(recorded);
    // The app GitHub creates delivers to the manifest's webhook URL.
    if let Some(url) = manifest["hook_attributes"]["url"].as_str() {
        m.seen.lock().unwrap().hook_url = url.to_owned();
    }
    (
        StatusCode::OK,
        html(
            &format!("Create GitHub App {}", attr(&name)),
            &format!(
                "<form method=\"post\" action=\"/kubeify-test/apps/create\">\
                 <input type=\"hidden\" name=\"state\" value=\"{}\">\
                 <input type=\"hidden\" name=\"redirect_url\" value=\"{}\">\
                 <button type=\"submit\">Create GitHub App for {}</button></form>",
                attr(&q.state),
                attr(&redirect),
                attr(&name)
            ),
        ),
    )
}

/// "Install": GitHub sends the browser to the app's `setup_url` with the
/// new installation's ID.
async fn install_page(
    State(m): State<Mock>,
    AxPath(slug): AxPath<String>,
) -> axum::response::Html<String> {
    let setup = m
        .manifests
        .lock()
        .unwrap()
        .last()
        .and_then(|v| v["setup_url"].as_str().map(str::to_owned))
        .unwrap_or_default();
    html(
        &format!("Install {}", attr(&slug)),
        &format!(
            "<p>Repository access: acme/api</p>\
             <form method=\"post\" action=\"/kubeify-test/apps/install\">\
             <input type=\"hidden\" name=\"setup_url\" value=\"{}\">\
             <button type=\"submit\">Install on acme</button></form>",
            attr(&setup)
        ),
    )
}

fn redirect_to(url: &str) -> (StatusCode, HeaderMap) {
    let mut h = HeaderMap::new();
    if let Ok(v) = url.parse() {
        h.insert("location", v);
    }
    (StatusCode::FOUND, h)
}

/// Starts the mock as a GitHub Enterprise Server on `127.0.0.1` over HTTPS
/// (`cert_pem`/`key_pem`: a certificate for `127.0.0.1`): the REST API at
/// `/api/v3`, the manifest and installation pages at the root, and
/// repositories cloned from `<web>/acme/api.git`. Returns the web URL.
pub(crate) async fn start_mock_tls(cert_pem: &[u8], key_pem: &[u8]) -> (String, Mock) {
    use rustls_pki_types::pem::PemObject as _;
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = format!("https://{}", tcp.local_addr().unwrap());
    let m = new_mock(&web, &web);
    let pages = Router::new()
        .route("/settings/apps/new", post(manifest_page))
        .route(
            "/organizations/{owner}/settings/apps/new",
            post(manifest_page),
        )
        .route("/apps/{slug}/installations/new", get(install_page))
        .route(
            "/kubeify-test/apps/create",
            post(|axum::Form(f): axum::Form<CreateForm>| async move {
                let sep = if f.redirect_url.contains('?') {
                    '&'
                } else {
                    '?'
                };
                redirect_to(&format!(
                    "{}{sep}code=good-code&state={}",
                    f.redirect_url,
                    url::form_urlencoded::byte_serialize(f.state.as_bytes()).collect::<String>()
                ))
            }),
        )
        .route(
            "/kubeify-test/apps/install",
            post(|axum::Form(f): axum::Form<InstallForm>| async move {
                let sep = if f.setup_url.contains('?') { '&' } else { '?' };
                redirect_to(&format!(
                    "{}{sep}installation_id=77&setup_action=install",
                    f.setup_url
                ))
            }),
        )
        .with_state(m.clone());
    let app = Router::new().nest("/api/v3", api_router(&m)).merge(pages);
    let listener = TlsListener {
        tcp,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
    };
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (web, m)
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

    /// The status for a delivery that declares a body of `len` bytes, read
    /// before any of the body is sent. The server refuses an oversized one
    /// from its headers and closes the connection; a client busy sending
    /// would race that and may see a broken pipe instead of the answer.
    pub(crate) async fn declare_body(&self, delivery: &str, len: usize) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let url = reqwest::Url::parse(&self.url).unwrap();
        let host = format!("{}:{}", url.host_str().unwrap(), url.port().unwrap());
        let mut conn = tokio::net::TcpStream::connect(&host).await.unwrap();
        let head = format!(
            "POST {} HTTP/1.1\r\nhost: {host}\r\ncontent-type: application/json\r\n\
             x-github-event: push\r\nx-github-delivery: {delivery}\r\n\
             content-length: {len}\r\n\r\n",
            url.path()
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        let mut answer = [0_u8; 12];
        conn.read_exact(&mut answer).await.unwrap();
        let line = std::str::from_utf8(&answer).unwrap();
        line.strip_prefix("HTTP/1.1 ").unwrap().parse().unwrap()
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
