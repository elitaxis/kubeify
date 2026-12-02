//! `/api/v1` handlers and the OpenAPI document generated from them.
//!
//! Routes are registered through `utoipa-axum`, so the axum router and the
//! OpenAPI paths come from the same declarations and cannot drift.
//! `kubeify-server openapi` prints the document; it is committed as
//! `openapi/openapi.json` (a test fails when that file is stale) and served
//! at `GET /api/v1/openapi.json`.

pub mod jobs;
pub mod system;

use std::sync::OnceLock;

use axum::Router;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::error::{ErrorCodeSchema, FieldErrorSchema, Problem};
use crate::state::AppState;

/// Base OpenAPI document (info, tags, shared components).
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "Kubeify API",
        description = "REST and WebSocket API of the Kubeify control plane.\n\n\
            Errors are RFC 9457 `application/problem+json` documents with a stable `code` \
            (see the `ErrorCode` schema), optional per-field `errors`, and the request's \
            `request_id` (also returned in the `x-request-id` header).\n\n\
            **Phase 0:** there is no authentication yet. Endpoints tagged `jobs` and `dev` are \
            unauthenticated and are only served when `server.dev_endpoints` is enabled; \
            Phase 1 puts them behind authentication.",
        license(name = "MIT", identifier = "MIT"),
    ),
    tags(
        (name = "system", description = "Health, readiness, version and API metadata."),
        (name = "jobs", description = "Durable background jobs. **Phase 0: unauthenticated, served only when `server.dev_endpoints` is enabled.**"),
        (name = "dev", description = "Development-only helpers. **Unauthenticated, served only when `server.dev_endpoints` is enabled. Never enable in production.**"),
    ),
    components(schemas(Problem, ErrorCodeSchema, FieldErrorSchema, jobs::JobStreamMessage)),
)]
struct ApiDoc;

fn system_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(system::health))
        .routes(routes!(system::ready))
}

fn public_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(system::version))
        .routes(routes!(system::openapi_json))
}

fn dev_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(jobs::get_job))
        .routes(routes!(jobs::cancel_job))
        .routes(routes!(jobs::job_events))
        .routes(routes!(jobs::enqueue_demo))
}

/// Liveness/readiness routes (never rate limited).
pub fn system_router() -> Router<AppState> {
    system_routes().split_for_parts().0
}

/// Always-on API routes.
pub fn public_router() -> Router<AppState> {
    public_routes().split_for_parts().0
}

/// Routes served only with `server.dev_endpoints` (unauthenticated in Phase 0).
pub fn dev_router() -> Router<AppState> {
    dev_routes().split_for_parts().0
}

/// The complete OpenAPI document (including dev-only routes).
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(system_routes())
        .merge(public_routes())
        .merge(dev_routes())
        .into_openapi()
}

/// The OpenAPI document as pretty JSON with a trailing newline (the exact
/// content of `openapi/openapi.json`).
#[must_use]
pub fn spec_json() -> String {
    let mut s = openapi()
        .to_pretty_json()
        .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"));
    s.push('\n');
    s
}

/// Cached [`spec_json`].
pub(crate) fn spec_json_cached() -> &'static str {
    static SPEC: OnceLock<String> = OnceLock::new();
    SPEC.get_or_init(spec_json)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    /// Fails when `openapi/openapi.json` doesn't match the code. Regenerate:
    /// `cargo run -p kubeify-server -- openapi > openapi/openapi.json`
    /// (or run this test with `KUBEIFY_UPDATE_OPENAPI=1`), then
    /// `pnpm -C web gen:api`.
    #[test]
    fn committed_openapi_is_up_to_date() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../openapi/openapi.json");
        let generated = super::spec_json();
        if std::env::var_os("KUBEIFY_UPDATE_OPENAPI").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == generated,
            "openapi/openapi.json is stale. Regenerate with \
             `cargo run -p kubeify-server -- openapi > openapi/openapi.json` \
             (or KUBEIFY_UPDATE_OPENAPI=1 cargo test -p kubeify-server --lib), \
             then `pnpm -C web gen:api`."
        );
    }

    #[test]
    fn spec_has_expected_paths() {
        let spec: serde_json::Value = serde_json::from_str(&super::spec_json()).unwrap();
        for p in [
            "/api/v1/health",
            "/api/v1/ready",
            "/api/v1/version",
            "/api/v1/openapi.json",
            "/api/v1/jobs/{id}",
            "/api/v1/jobs/{id}/cancel",
            "/api/v1/jobs/{id}/events",
            "/api/v1/dev/jobs/demo",
        ] {
            assert!(spec["paths"].get(p).is_some(), "missing {p}");
        }
        let codes = &spec["components"]["schemas"]["ErrorCode"]["enum"];
        assert_eq!(
            codes.as_array().unwrap().len(),
            kubeify_core::ErrorCode::ALL.len()
        );
    }
}
