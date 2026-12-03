//! API errors as RFC 9457 `application/problem+json`.
//!
//! [`ApiError`] is the only error type handlers return. It is built from a
//! [`kubeify_core::Error`] (the usual path), from database errors, or from
//! HTTP-level conditions (unknown route, wrong method, oversized body) that
//! have no domain code.
//!
//! The body always has `type`, `title`, `status`; `detail` is
//! [`kubeify_core::Error::public_message`] (internals are never returned:
//! 5xx causes are logged server-side only); `instance` is the request path,
//! `request_id` the correlation ID, `code` the stable [`ErrorCode`] and
//! `errors` the per-field validation failures.

use std::borrow::Cow;
use std::fmt;

use axum::Json;
use axum::extract::FromRequest;
use axum::extract::FromRequestParts;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use kubeify_core::{Error as CoreError, ErrorCode, FieldError};
use serde::Serialize;
use utoipa::ToSchema;

/// Media type of problem responses.
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";
/// Base of problem `type` URIs.
pub const PROBLEM_TYPE_BASE: &str = "https://kubeify.dev/problems/";

/// Per-request context made available to error rendering (task-local, set
/// by the request-ID middleware).
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// Correlation ID (also in the `x-request-id` response header).
    pub request_id: String,
    /// Request path (no query string: it may carry secrets).
    pub path: String,
}

tokio::task_local! {
    pub(crate) static REQUEST_CONTEXT: RequestContext;
}

fn current_context() -> Option<RequestContext> {
    REQUEST_CONTEXT.try_with(Clone::clone).ok()
}

/// RFC 9457 problem details (wire format).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Problem)]
pub struct Problem {
    /// URI identifying the problem type (`https://kubeify.dev/problems/{code}`,
    /// or `about:blank` for plain HTTP errors).
    #[serde(rename = "type")]
    pub type_: String,
    /// Short, generic summary of the problem type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Explanation specific to this occurrence. Safe to show to users.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The request path this problem occurred on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Stable machine-readable error code. Absent for plain HTTP errors
    /// (e.g. 405, 413) that have no domain code.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<ErrorCodeSchema>)]
    pub code: Option<ErrorCode>,
    /// Field-level validation failures (for `invalid_input`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<FieldErrorSchema>)]
    pub errors: Vec<FieldError>,
    /// Correlation ID of the request (matches the `x-request-id` header).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Problem-specific extension members.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub extensions: Option<serde_json::Map<String, serde_json::Value>>,
}

/// OpenAPI schema of [`ErrorCode`] (enumerates every stable code).
#[derive(Debug)]
pub struct ErrorCodeSchema;

impl utoipa::PartialSchema for ErrorCodeSchema {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::schema::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::Type::String)
            .enum_values(Some(ErrorCode::ALL.iter().map(|c| c.as_str())))
            .description(Some("Stable machine-readable error code."))
            .into()
    }
}

impl ToSchema for ErrorCodeSchema {
    fn name() -> Cow<'static, str> {
        Cow::Borrowed("ErrorCode")
    }
}

/// OpenAPI schema of [`FieldError`].
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = FieldError)]
pub struct FieldErrorSchema {
    /// Path of the offending field (e.g. `steps`, `domains/0`).
    pub field: String,
    /// Stable machine code of the failure.
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
}

/// The API error type (boxed: handlers return it in `Result`s).
pub struct ApiError(Box<Repr>);

struct Repr {
    status: StatusCode,
    code: Option<ErrorCode>,
    title: Cow<'static, str>,
    detail: Option<String>,
    errors: Vec<FieldError>,
    retry_after: Option<u64>,
    extensions: Option<serde_json::Map<String, serde_json::Value>>,
    /// `Set-Cookie` values sent with the error (e.g. clearing a session
    /// that turned out to be revoked).
    set_cookies: Vec<HeaderValue>,
    /// Logged for 5xx; never sent.
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiError")
            .field("status", &self.0.status)
            .field("code", &self.0.code)
            .field("detail", &self.0.detail)
            .finish_non_exhaustive()
    }
}

impl ApiError {
    /// An error for a domain code with a public detail message.
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self(Box::new(Repr {
            status: status_for(code),
            code: Some(code),
            title: Cow::Borrowed(code.title()),
            detail: Some(detail.into()),
            errors: Vec::new(),
            retry_after: None,
            extensions: None,
            set_cookies: Vec::new(),
            source: None,
        }))
    }

    /// A plain HTTP error without a domain code (405, 413, ...).
    pub fn http(status: StatusCode, detail: Option<String>) -> Self {
        if let Some(code) = code_for_status(status) {
            let mut e = Self::new(code, detail.unwrap_or_default());
            if e.0.detail.as_deref() == Some("") {
                e.0.detail = None;
            }
            return e;
        }
        Self(Box::new(Repr {
            status,
            code: None,
            title: Cow::Borrowed(status.canonical_reason().unwrap_or("Error")),
            detail,
            errors: Vec::new(),
            retry_after: None,
            extensions: None,
            set_cookies: Vec::new(),
            source: None,
        }))
    }

    /// An internal error; `source` is logged, a generic message is returned.
    pub fn internal(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        CoreError::internal(source).into()
    }

    /// A single-field validation error.
    pub fn invalid_field(
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        CoreError::InvalidInput(vec![FieldError {
            field: field.into(),
            code: code.into(),
            message: message.into(),
        }])
        .into()
    }

    /// Adds a problem extension member.
    #[must_use]
    pub fn with_extension(mut self, key: &str, value: serde_json::Value) -> Self {
        self.0
            .extensions
            .get_or_insert_with(serde_json::Map::new)
            .insert(key.to_owned(), value);
        self
    }

    /// Sends these `Set-Cookie` values with the error.
    #[must_use]
    pub fn with_cookies(mut self, cookies: impl IntoIterator<Item = HeaderValue>) -> Self {
        self.0.set_cookies.extend(cookies);
        self
    }

    /// The stable `reason` extension (e.g. the deploy controls' `frozen`,
    /// `source_not_allowed`, `policy_violation`, `quota_exceeded`), if set.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.0
            .extensions
            .as_ref()
            .and_then(|e| e.get("reason"))
            .and_then(serde_json::Value::as_str)
    }

    /// HTTP status.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.0.status
    }

    /// Domain code, if any.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        self.0.code
    }

    /// The wire body (with request context if available).
    #[must_use]
    pub fn to_problem(&self) -> Problem {
        let r = &self.0;
        let ctx = current_context();
        Problem {
            type_: r.code.map_or_else(
                || "about:blank".to_owned(),
                |c| format!("{PROBLEM_TYPE_BASE}{}", c.as_str()),
            ),
            title: r.title.clone().into_owned(),
            status: r.status.as_u16(),
            detail: r.detail.clone(),
            instance: ctx.as_ref().map(|c| c.path.clone()),
            code: r.code,
            errors: r.errors.clone(),
            request_id: ctx.map(|c| c.request_id),
            extensions: r.extensions.clone(),
        }
    }
}

fn status_for(code: ErrorCode) -> StatusCode {
    StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// The domain code for a status, when exactly one natural code exists.
fn code_for_status(status: StatusCode) -> Option<ErrorCode> {
    Some(match status.as_u16() {
        401 => ErrorCode::Unauthenticated,
        403 => ErrorCode::PermissionDenied,
        404 => ErrorCode::NotFound,
        409 => ErrorCode::Conflict,
        412 => ErrorCode::PreconditionFailed,
        422 => ErrorCode::InvalidInput,
        429 => ErrorCode::RateLimited,
        500 => ErrorCode::Internal,
        503 => ErrorCode::Unavailable,
        504 => ErrorCode::Timeout,
        _ => return None,
    })
}

impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        let code = err.code();
        let mut api = Self::new(code, err.public_message());
        api.0.errors = err.field_errors().to_vec();
        if let CoreError::RateLimited { retry_after_secs } = &err {
            api.0.retry_after = *retry_after_secs;
        }
        if code == ErrorCode::Internal {
            api.0.source = Some(Box::new(err));
        }
        api
    }
}

impl From<kubeify_db::DbError> for ApiError {
    fn from(err: kubeify_db::DbError) -> Self {
        CoreError::from(err).into()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let r = &self.0;
        if r.status.is_server_error() {
            match &r.source {
                Some(source) => tracing::error!(
                    status = r.status.as_u16(),
                    error = %ErrorChain(source.as_ref()),
                    "request failed"
                ),
                None => tracing::warn!(
                    status = r.status.as_u16(),
                    code = r.code.map(ErrorCode::as_str),
                    "request failed"
                ),
            }
        }
        problem_response(&self)
    }
}

fn problem_response(err: &ApiError) -> Response {
    let mut response = (err.0.status, Json(err.to_problem())).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_CONTENT_TYPE),
    );
    if let Some(secs) = err.0.retry_after
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        headers.insert(header::RETRY_AFTER, v);
    }
    for c in &err.0.set_cookies {
        headers.append(header::SET_COOKIE, c.clone());
    }
    response
}

/// Displays an error with its `source()` chain (for server-side logs only).
pub(crate) struct ErrorChain<'a>(pub(crate) &'a (dyn std::error::Error + 'static));

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut cur = self.0.source();
        while let Some(e) = cur {
            write!(f, ": {e}")?;
            cur = e.source();
        }
        Ok(())
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        let status = rejection.status();
        match rejection {
            JsonRejection::MissingJsonContentType(_) => Self::invalid_field(
                "body",
                "unsupported_media_type",
                "Expected a JSON body with Content-Type: application/json.",
            ),
            JsonRejection::JsonSyntaxError(e) => {
                Self::invalid_field("body", "invalid_json", e.body_text())
            }
            JsonRejection::JsonDataError(e) => {
                Self::invalid_field("body", "invalid_body", e.body_text())
            }
            _ if status == StatusCode::PAYLOAD_TOO_LARGE => Self::http(
                status,
                Some("The request body exceeds the configured size limit.".to_owned()),
            ),
            other => Self::http(status, Some(other.body_text())),
        }
    }
}

impl From<PathRejection> for ApiError {
    fn from(rejection: PathRejection) -> Self {
        match rejection {
            PathRejection::FailedToDeserializePathParams(e) => {
                Self::invalid_field("path", "invalid_path_parameter", e.body_text())
            }
            other => Self::internal(other),
        }
    }
}

impl From<QueryRejection> for ApiError {
    fn from(rejection: QueryRejection) -> Self {
        match rejection {
            QueryRejection::FailedToDeserializeQueryString(e) => {
                Self::invalid_field("query", "invalid_query", e.body_text())
            }
            other => Self::internal(other),
        }
    }
}

/// `Query` extractor whose rejections are problem+json `invalid_input`.
#[derive(Debug, Clone, Copy, Default, FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(ApiError))]
pub struct ApiQuery<T>(pub T);

/// `Json` extractor whose rejections are problem+json `invalid_input`.
#[derive(Debug, Clone, Copy, Default, FromRequest)]
#[from_request(via(axum::Json), rejection(ApiError))]
pub struct ApiJson<T>(pub T);

impl<T: Serialize> IntoResponse for ApiJson<T> {
    fn into_response(self) -> Response {
        Json(self.0).into_response()
    }
}

/// `Path` extractor whose rejections are problem+json `invalid_input`.
#[derive(Debug, Clone, Copy, FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(ApiError))]
pub struct ApiPath<T>(pub T);

#[cfg(test)]
mod tests {
    use super::*;

    async fn to_json(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn sample(code: ErrorCode) -> CoreError {
        match code {
            ErrorCode::InvalidInput => CoreError::InvalidInput(vec![FieldError {
                field: "name".into(),
                code: "too_long".into(),
                message: "too long".into(),
            }]),
            ErrorCode::NotFound => CoreError::NotFound {
                kind: "job",
                id: "x".into(),
            },
            ErrorCode::AlreadyExists => CoreError::AlreadyExists {
                kind: "project",
                key: "web".into(),
            },
            ErrorCode::Conflict => CoreError::Conflict("busy".into()),
            ErrorCode::Unauthenticated => CoreError::Unauthenticated,
            ErrorCode::PermissionDenied => CoreError::PermissionDenied {
                permission: "deploy:create".into(),
            },
            ErrorCode::PolicyViolation => CoreError::PolicyViolation {
                rule: "block_privileged".into(),
                message: "privileged containers are blocked".into(),
            },
            ErrorCode::PreconditionFailed => CoreError::PreconditionFailed("frozen".into()),
            ErrorCode::RateLimited => CoreError::RateLimited {
                retry_after_secs: Some(7),
            },
            ErrorCode::Cancelled => CoreError::Cancelled,
            ErrorCode::Timeout => CoreError::Timeout,
            ErrorCode::Unavailable => CoreError::Unavailable("database".into()),
            ErrorCode::Internal => {
                CoreError::internal(std::io::Error::other("password=hunter2 at 10.0.0.1"))
            }
            other => panic!("add a sample for {other:?}"),
        }
    }

    #[tokio::test]
    async fn every_code_maps_to_status_and_problem_shape() {
        for &code in ErrorCode::ALL {
            let ctx = RequestContext {
                request_id: "req-1".into(),
                path: "/api/v1/x".into(),
            };
            let resp = REQUEST_CONTEXT
                .scope(ctx, async { ApiError::from(sample(code)).into_response() })
                .await;
            assert_eq!(resp.status().as_u16(), code.http_status(), "{code}");
            assert_eq!(
                resp.headers()[header::CONTENT_TYPE],
                PROBLEM_CONTENT_TYPE,
                "{code}"
            );
            if code == ErrorCode::RateLimited {
                assert_eq!(resp.headers()[header::RETRY_AFTER], "7");
            }
            let body = to_json(resp).await;
            assert_eq!(body["type"], format!("{PROBLEM_TYPE_BASE}{code}"));
            assert_eq!(body["title"], code.title());
            assert_eq!(body["status"], code.http_status());
            assert_eq!(body["code"], code.as_str());
            assert_eq!(body["instance"], "/api/v1/x");
            assert_eq!(body["request_id"], "req-1");
            assert!(body["detail"].is_string());
            if code == ErrorCode::InvalidInput {
                assert_eq!(body["errors"][0]["field"], "name");
                assert_eq!(body["errors"][0]["code"], "too_long");
            } else {
                assert!(body.get("errors").is_none(), "{code}");
            }
            if code == ErrorCode::Internal {
                assert!(!body.to_string().contains("hunter2"));
                assert!(!body.to_string().contains("10.0.0.1"));
            }
        }
    }

    #[tokio::test]
    async fn plain_http_errors() {
        let resp = ApiError::http(StatusCode::METHOD_NOT_ALLOWED, None).into_response();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body = to_json(resp).await;
        assert_eq!(body["type"], "about:blank");
        assert_eq!(body["title"], "Method Not Allowed");
        assert!(body.get("code").is_none());
        assert!(body.get("instance").is_none());

        let body = to_json(ApiError::http(StatusCode::NOT_FOUND, None).into_response()).await;
        assert_eq!(body["code"], "not_found");
    }

    #[tokio::test]
    async fn extensions_are_flattened() {
        let err = ApiError::new(ErrorCode::Unavailable, "not ready")
            .with_extension("checks", serde_json::json!({"database": "failing"}));
        let body = to_json(err.into_response()).await;
        assert_eq!(body["checks"]["database"], "failing");
    }
}
