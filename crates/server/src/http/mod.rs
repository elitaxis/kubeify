//! HTTP router and middleware stack.
//!
//! Layers, outermost first:
//!
//! 1. **request ID** — accept a well-formed `x-request-id` or generate a
//!    UUIDv7; set it on the request, the response and the error context.
//! 2. **observe** — one tracing span per request (method, matched route,
//!    path, status, latency, request ID; never headers or bodies), one log
//!    line, and Prometheus metrics by method (a fixed set, else `other`),
//!    matched route template (else `unmatched`) and status, so clients
//!    cannot create unbounded label values.
//! 3. **compression** (gzip/br/zstd by `Accept-Encoding`).
//! 4. **problem safety net** — any 4xx/5xx that isn't already
//!    problem+json (axum/tower rejections: 405, 413, ...) is rewritten.
//! 5. **panic catcher** — a panicking handler yields a generic 500.
//! 6. **security headers** — `nosniff`, `Cache-Control: no-store`.
//! 7. **timeout** — `server.request_timeout`, then 504 `timeout`. The
//!    Docker prune routes wait on an agent listing or changing the whole
//!    daemon and get [`DOCKER_PRUNE_REQUEST_TIMEOUT`] instead; source
//!    detection fetches a repository and runs Railpack on a builder and
//!    gets [`DETECT_REQUEST_TIMEOUT`]. An MCP request runs one API call
//!    with that call's own limit, so it gets a little more than the longest.
//! 8. **rate limit** — every request under `/api` (including unmatched
//!    paths answered by the 404 fallback) except health/readiness.
//! 9. **body limit** — `server.body_limit`, then 413 (the GitHub webhook
//!    receiver caps deliveries itself at GitHub's 25 MB).
//!
//! Paths outside `/api` that no route matches are the dashboard's
//! ([`ui`], the web app's static export), when it is installed.

pub mod origin;
pub mod rate_limit;
pub mod ui;

use std::any::Any;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderName, HeaderValue, StatusCode, header};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::Instrument;

use crate::api;
use crate::error::{ApiError, PROBLEM_CONTENT_TYPE, REQUEST_CONTEXT, RequestContext};
use crate::metrics::HttpLabels;
use crate::state::AppState;

/// The request ID header.
pub const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Marks an error response (response extension) whose body is already in the
/// format its protocol prescribes, e.g. OAuth's `{error, error_description}`:
/// [`problem_safety_net`] leaves it alone.
#[derive(Debug, Clone, Copy)]
pub struct RawError;

/// The request ID of the current request (request extension).
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Routes whose successful requests are logged at `debug` (probes, scrapes).
const QUIET_ROUTES: &[&str] = &[
    "/api/v1/health",
    "/api/v1/ready",
    "/healthz",
    "/readyz",
    "/metrics",
];

/// Builds the complete application router.
pub fn router(state: AppState) -> Router {
    let cfg = &state.config.server;
    // Authenticated routes: every successful mutation must be audited.
    let mut auth_routes = api::auth_router();
    if let Some(limiter) = state.auth.limiter.clone() {
        auth_routes = auth_routes.layer(middleware::from_fn_with_state(limiter, rate_limit::layer));
    }
    let authenticated =
        api::authenticated_router().layer(middleware::from_fn(crate::audit::enforce));
    // The same routes, called in-process by MCP tools.
    let mcp = crate::mcp::Mcp::new(&state, authenticated.clone());
    let mut api_routes = api::public_router().merge(auth_routes).merge(authenticated);
    if cfg.dev_endpoints {
        api_routes = api_routes.merge(api::dev_router());
    }
    // Authentication: verifies a session cookie (+ CSRF) or an API token
    // and inserts exactly one `kubeify_core::authz::Identity` (see
    // `crate::auth::session` and `crate::actor`).
    api_routes = api_routes.layer(middleware::from_fn_with_state(
        state.clone(),
        crate::auth::session::layer,
    ));
    // Integration tests only (cargo feature `test-auth`, never in release
    // builds): an `x-kubeify-test-user` header identity.
    #[cfg(feature = "test-auth")]
    {
        api_routes = api_routes.layer(middleware::from_fn(crate::actor::test_identity::layer));
    }
    let limiter = cfg.rate_limit.enabled.then(|| {
        rate_limit::RateLimiter::new(
            NonZeroU32::new(cfg.rate_limit.per_second).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(cfg.rate_limit.burst).unwrap_or(NonZeroU32::MIN),
            cfg.rate_limit.trusted_proxies.clone(),
            state.metrics.clone(),
        )
        .with_cloudflare(state.cloudflare_trust.clone())
    });

    let mut root = Router::new()
        .route("/healthz", get(api::system::health))
        .route("/readyz", get(api::system::ready))
        // ACME HTTP-01 responder (Phase 5): public by design, Traefik routes
        // the path here from port 80 of every server.
        .route(
            "/.well-known/acme-challenge/{token}",
            get(crate::certs::http01::respond),
        )
        // The end-to-end check of customer domains (n79, review round 2):
        // public by design, edges route the path of customer domains here;
        // the answer proves the request reached Kubeify's route.
        .route(
            "/.well-known/kubeify-origin-check/{nonce}",
            get(crate::cloudflare::saas::respond_origin_check),
        )
        // The managed registry's token endpoint for k3s nodes (Phase 6):
        // only the control-plane Traefik's mesh entrypoint routes it here;
        // node credentials, rate limited and audited.
        .route(
            kubeify_core::routing::traefik::REGISTRY_TOKEN_PATH,
            get(crate::clusters::registry::endpoint).post(crate::clusters::registry::endpoint),
        );
    if state.config.telemetry.metrics {
        root = root.route("/metrics", get(api::system::metrics));
    }
    // OAuth for the MCP endpoint: discovery documents, and the endpoints
    // apps call without a session (behind the stricter auth limit).
    let mut oauth_routes = api::oauth_server::client_router();
    if let Some(limiter) = state.auth.limiter.clone() {
        oauth_routes =
            oauth_routes.layer(middleware::from_fn_with_state(limiter, rate_limit::layer));
    }
    root = root
        .merge(api::oauth_server::discovery_router())
        .merge(oauth_routes)
        // The MCP endpoint. Not behind `auth::session::layer`: it takes
        // OAuth access tokens too, and never the session cookie.
        .route(
            crate::mcp::PATH,
            axum::routing::post(move |req: Request| {
                let mcp = mcp.clone();
                async move { mcp.handle(req).await }
            }),
        );

    let stack = ServiceBuilder::new()
        .layer(middleware::from_fn(request_id))
        .layer(middleware::from_fn_with_state(state.clone(), observe))
        .layer(CompressionLayer::new())
        .layer(middleware::from_fn(problem_safety_net))
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(middleware::from_fn_with_state(cfg.request_timeout, timeout))
        // In the router-wide stack (not on the API routes) so the 404
        // fallback is limited too.
        .layer(middleware::from_fn_with_state(
            limiter,
            rate_limit::api_layer,
        ))
        .layer(middleware::from_fn_with_state(cfg.body_limit, body_limit))
        .layer(DefaultBodyLimit::max(cfg.body_limit));

    let dashboard = load_dashboard(cfg.web_root.as_deref());
    Router::new()
        .merge(api::system_router())
        .merge(api_routes)
        .merge(root)
        .fallback(move |req: Request| fallback(dashboard.clone(), req))
        .layer(stack)
        .with_state(state)
}

/// The dashboard's files ([`ui`]), if installed and readable.
fn load_dashboard(root: Option<&std::path::Path>) -> Option<Arc<ui::Ui>> {
    let root = root?;
    match ui::Ui::load(root) {
        Ok(Some(ui)) => {
            tracing::info!(root = %root.display(), files = ui.file_count(), "serving the dashboard");
            Some(Arc::new(ui))
        }
        Ok(None) => {
            tracing::info!(root = %root.display(), "no dashboard build here; serving the API only");
            None
        }
        Err(e) => {
            tracing::error!(root = %root.display(), error = %e, "cannot read the dashboard; serving the API only");
            None
        }
    }
}

/// Unmatched requests: the dashboard's pages and files, else 404.
async fn fallback(dashboard: Option<Arc<ui::Ui>>, req: Request) -> Response {
    match dashboard {
        Some(ui) if !ui::is_api_path(req.uri().path()) => ui.serve(req).await,
        _ => not_found(req).await.into_response(),
    }
}

/// `server.body_limit` (413 beyond it), except on the GitHub webhook
/// receiver, which reads deliveries of up to GitHub's 25 MB itself
/// (streamed, capped; see [`crate::github::webhook`]).
async fn body_limit(State(limit): State<usize>, req: Request, next: Next) -> Response {
    use tower::{Layer as _, ServiceExt as _};
    if crate::github::webhook::is_webhook_path(req.uri().path())
        || crate::api::build_contexts::is_upload_path(req.uri().path())
    {
        return next.run(req).await;
    }
    let inner = next.map_request(|r: Request<tower_http::body::Limited<axum::body::Body>>| {
        r.map(axum::body::Body::new)
    });
    match RequestBodyLimitLayer::new(limit)
        .layer(inner)
        .oneshot(req)
        .await
    {
        Ok(r) => r.map(axum::body::Body::new),
        Err(never) => match never {},
    }
}

async fn not_found(req: Request) -> ApiError {
    ApiError::new(
        kubeify_core::ErrorCode::NotFound,
        format!("No route for {} {}.", req.method(), req.uri().path()),
    )
}

fn valid_request_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Accepts or generates the request ID and scopes the error context.
pub async fn request_id(mut req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| valid_request_id(s))
        .map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_owned);
    let header_value = HeaderValue::from_str(&id).ok();
    if let Some(v) = &header_value {
        req.headers_mut().insert(X_REQUEST_ID, v.clone());
    }
    req.extensions_mut().insert(RequestId(id.clone()));
    let ctx = RequestContext {
        request_id: id,
        path: req.uri().path().to_owned(),
    };
    let mut response = REQUEST_CONTEXT.scope(ctx, next.run(req)).await;
    if let Some(v) = header_value {
        response.headers_mut().insert(X_REQUEST_ID, v);
    }
    response
}

/// Request span, access log and HTTP metrics.
pub async fn observe(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let path_is_api = ui::is_api_path(req.uri().path());
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_default();
    let span = tracing::info_span!(
        "http_request",
        http.method = %method,
        http.route = %route,
        url.path = %req.uri().path(),
        request_id = %request_id,
        http.status_code = tracing::field::Empty,
        latency_ms = tracing::field::Empty,
    );
    let _in_flight = state.metrics.in_flight();
    let start = Instant::now();
    let response = next.run(req).instrument(span.clone()).await;
    let elapsed = start.elapsed();
    let status = response.status();
    // The dashboard's pages and files: one label, logged like probes (a page
    // load fetches dozens of files).
    let dashboard = response.extensions().get::<ui::UiResponse>().is_some() && !path_is_api;
    let route = if dashboard {
        "dashboard".to_owned()
    } else {
        route
    };

    span.record("http.status_code", status.as_u16());
    span.record("latency_ms", elapsed.as_secs_f64() * 1000.0);
    span.in_scope(|| {
        if status.is_server_error() {
            tracing::error!("request completed");
        } else if status.is_client_error() {
            tracing::info!("request completed");
        } else if dashboard || QUIET_ROUTES.contains(&route.as_str()) {
            tracing::debug!("request completed");
        } else {
            tracing::info!("request completed");
        }
    });
    state.metrics.observe_http(
        &HttpLabels {
            method: metric_method(&method).to_owned(),
            route,
            status: status.as_u16(),
        },
        elapsed,
    );
    response
}

/// The method as a metric label: the standard methods, else `other`.
#[must_use]
pub fn metric_method(method: &http::Method) -> &'static str {
    use http::Method;
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        _ => "other",
    }
}

/// Rewrites non-problem error responses as problem+json.
pub async fn problem_safety_net(req: Request, next: Next) -> Response {
    let response = next.run(req).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    // The dashboard's own 404 page (HTML) and missing-file answers, and
    // errors in another protocol's format.
    if response.extensions().get::<ui::UiResponse>().is_some()
        || response.extensions().get::<RawError>().is_some()
    {
        return response;
    }
    let is_problem = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with(PROBLEM_CONTENT_TYPE));
    if is_problem {
        return response;
    }
    let detail = match status {
        StatusCode::METHOD_NOT_ALLOWED => {
            Some("This route does not support the request method.".to_owned())
        }
        StatusCode::PAYLOAD_TOO_LARGE => {
            Some("The request body exceeds the configured size limit.".to_owned())
        }
        _ => None,
    };
    let allow = response.headers().get(header::ALLOW).cloned();
    let mut replaced = ApiError::http(status, detail).into_response();
    if let Some(allow) = allow {
        replaced.headers_mut().insert(header::ALLOW, allow);
    }
    replaced
}

/// Bounds handler time; on expiry returns 504 `timeout`.
pub async fn timeout(State(limit): State<Duration>, req: Request, next: Next) -> Response {
    // A build context upload streams for as long as the client sends
    // (capped by size, `deploy.build_context_max_mb`; n88).
    if *req.method() == http::Method::POST
        && crate::api::build_contexts::is_upload_path(req.uri().path())
    {
        return next.run(req).await;
    }
    let limit = request_limit(req.method(), req.uri().path(), limit);
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(response) => response,
        Err(_) => ApiError::from(kubeify_core::Error::Timeout).into_response(),
    }
}

/// How long a Docker prune plan or execution may take to answer. Both
/// wait synchronously for an agent command that inventories the daemon
/// (`system df`, container sizes), which a daemon with many volumes or
/// images answers in tens of seconds; the plan's command is bounded at
/// 180 s plus 30 s for delivery.
pub const DOCKER_PRUNE_REQUEST_TIMEOUT: Duration = Duration::from_secs(220);

/// How long a source detection may take to answer: it waits for a builder
/// to fetch the repository and run `railpack prepare`
/// (`deploy.git_timeout` plus 3 minutes, capped so the answer still comes
/// within this; see `api::detect::MAX_DETECT_TIME`).
pub const DETECT_REQUEST_TIMEOUT: Duration = Duration::from_secs(360);

/// How long an AI chat message may take to answer: every model call and
/// tool call of the reply (`api::chat::REPLY_DEADLINE`) plus saving it.
pub const CHAT_REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

/// What an MCP request gets on top of the longest API call it can make, so
/// that the call's own timeout is what the client hears about.
const MCP_MARGIN: Duration = Duration::from_secs(10);

/// The timeout of one request: `server.request_timeout`, or longer for
/// Docker prune, AI tool calls, source detection and MCP (never shorter).
pub(crate) fn request_limit(method: &http::Method, path: &str, default: Duration) -> Duration {
    let post = *method == http::Method::POST;
    if post && path == crate::mcp::PATH {
        return default
            .max(CHAT_REQUEST_TIMEOUT)
            .max(DOCKER_PRUNE_REQUEST_TIMEOUT)
            .max(DETECT_REQUEST_TIMEOUT)
            + MCP_MARGIN;
    }
    let prune = post
        && path.starts_with("/api/v1/servers/")
        && (path.ends_with("/docker/prune/plan") || path.ends_with("/docker/prune"))
        && path.matches('/').count() <= 7;
    let detect = post
        && path.starts_with("/api/v1/environments/")
        && path.ends_with("/source/detect")
        && path.matches('/').count() == 6;
    if post
        && path.starts_with("/api/v1/orgs/")
        && path.ends_with("/chats")
        && path.matches('/').count() == 5
    {
        default.max(CHAT_REQUEST_TIMEOUT)
    } else if prune {
        default.max(DOCKER_PRUNE_REQUEST_TIMEOUT)
    } else if detect {
        default.max(DETECT_REQUEST_TIMEOUT)
    } else {
        default
    }
}

/// The generic `500` for a panicking handler.
pub(crate) fn panic_response(payload: Box<dyn Any + Send + 'static>) -> Response {
    let message = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic payload".to_owned());
    tracing::error!(panic = %message, "request handler panicked");
    ApiError::internal(std::io::Error::other("request handler panicked")).into_response()
}

#[cfg(test)]
mod tests {
    use super::{metric_method, valid_request_id};

    #[test]
    fn metric_methods_are_a_fixed_set() {
        assert_eq!(metric_method(&http::Method::GET), "GET");
        assert_eq!(metric_method(&http::Method::DELETE), "DELETE");
        for custom in ["FOO", "PROPFIND", "X-RANDOM-1234"] {
            let m = http::Method::from_bytes(custom.as_bytes()).unwrap();
            assert_eq!(metric_method(&m), "other");
        }
    }

    #[test]
    fn source_detection_waits_longer() {
        use super::{DETECT_REQUEST_TIMEOUT as LONG, request_limit};
        use http::Method;
        use std::time::Duration;
        let d = Duration::from_secs(30);
        let p = "/api/v1/environments/0190c0de-0000-7000-8000-000000000000/source/detect";
        assert_eq!(request_limit(&Method::POST, p, d), LONG);
        let big = Duration::from_secs(900);
        assert_eq!(request_limit(&Method::POST, p, big), big);
        assert_eq!(request_limit(&Method::GET, p, d), d);
        for other in [
            "/api/v1/environments/x/y/source/detect",
            "/api/v1/source/detect",
            "/api/v1/environments/x/source/detect/more",
        ] {
            assert_eq!(request_limit(&Method::POST, other, d), d, "{other}");
        }
        // The agent's share leaves time to answer.
        assert!(crate::api::detect::MAX_DETECT_TIME + Duration::from_secs(30) < LONG);
        assert_eq!(
            crate::api::detect::detect_time(Duration::from_secs(120)),
            Duration::from_secs(300)
        );
        assert_eq!(
            crate::api::detect::detect_time(Duration::from_secs(3600)),
            crate::api::detect::MAX_DETECT_TIME
        );
    }

    #[test]
    fn mcp_outlasts_every_call_it_makes() {
        use super::{DETECT_REQUEST_TIMEOUT, request_limit};
        use http::Method;
        use std::time::Duration;
        for default in [Duration::from_secs(30), Duration::from_secs(900)] {
            let outer = request_limit(&Method::POST, crate::mcp::PATH, default);
            assert!(outer > default.max(DETECT_REQUEST_TIMEOUT));
        }
        let d = Duration::from_secs(30);
        assert_eq!(request_limit(&Method::GET, crate::mcp::PATH, d), d);
    }

    #[test]
    fn docker_prune_routes_wait_longer() {
        use super::{DOCKER_PRUNE_REQUEST_TIMEOUT as LONG, request_limit};
        use http::Method;
        use std::time::Duration;
        let d = Duration::from_secs(30);
        let id = "/api/v1/servers/0190c0de-0000-7000-8000-000000000000";
        assert_eq!(
            request_limit(&Method::POST, &format!("{id}/docker/prune/plan"), d),
            LONG
        );
        assert_eq!(
            request_limit(&Method::POST, &format!("{id}/docker/prune"), d),
            LONG
        );
        // Never shorter than the configured limit.
        let big = Duration::from_secs(600);
        assert_eq!(
            request_limit(&Method::POST, &format!("{id}/docker/prune"), big),
            big
        );
        for (m, p) in [
            (Method::GET, format!("{id}/docker/prune/plan")),
            (Method::POST, format!("{id}/updates/detect")),
            (
                Method::POST,
                "/api/v1/servers/x/y/z/docker/prune".to_owned(),
            ),
            (Method::POST, "/api/v1/docker/prune".to_owned()),
        ] {
            assert_eq!(request_limit(&m, &p, d), d, "{m} {p}");
        }
    }

    #[test]
    fn request_id_validation() {
        assert!(valid_request_id("abc-123_x.y:z"));
        assert!(valid_request_id(&"a".repeat(128)));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id(&"a".repeat(129)));
        assert!(!valid_request_id("has space"));
        assert!(!valid_request_id("inject\r\nx"));
        assert!(!valid_request_id("ünicode"));
    }
}
