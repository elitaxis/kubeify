//! OAuth for apps connecting to the MCP endpoint (see
//! [`crate::auth::oauth_server`]).
//!
//! Two surfaces:
//! - what apps call themselves, outside `/api/v1` and its OpenAPI document,
//!   in the formats OAuth prescribes: the discovery documents, client
//!   registration, the token and revocation endpoints
//!   ([`discovery_router`], [`client_router`]);
//! - what the consent page calls for the signed-in user, ordinary API
//!   routes that need a browser session: checking, approving and denying an
//!   app's request.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::{HeaderMap, StatusCode, header};
use kubeify_core::{ErrorCode, SecretString};
use kubeify_db::auth::NewApiToken;
use kubeify_db::oauth_server::{self as db, NewGrant};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use super::account;
use super::common::Fields;
use crate::actor::RequestMeta;
use crate::audit::{AuditExempt, Mutation};
use crate::auth::login::{self, PasskeyProof, Reauth};
use crate::auth::oauth_server::{
    self, CodeRequest, IssuedTokens, MCP_PATH, OauthError, OauthRequest, RESOURCE_METADATA_PATH,
};
use crate::auth::session::SessionCaller;
use crate::auth::tokens;
use crate::error::{ApiError, ApiJson, Problem};
use crate::state::AppState;

/// Largest body of the endpoints apps call.
const MAX_BODY: usize = 64 * 1024;

/// The discovery documents.
pub fn discovery_router() -> Router<AppState> {
    Router::new()
        .route(RESOURCE_METADATA_PATH, get(resource_metadata))
        .route(
            &format!("{RESOURCE_METADATA_PATH}{MCP_PATH}"),
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(server_metadata),
        )
}

/// Registration, tokens and revocation. Unauthenticated: the router puts
/// the stricter authentication rate limit on them.
pub fn client_router() -> Router<AppState> {
    Router::new()
        .route("/api/oauth/register", post(register))
        .route("/api/oauth/token", post(token))
        .route("/api/oauth/revoke", post(revoke))
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

// ---------------------------------------------------------------- discovery

fn base(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    oauth_server::base_for(state, headers).ok_or_else(|| {
        ApiError::new(
            ErrorCode::NotFound,
            "Connecting apps with OAuth needs a public Kubeify address (server.public_base_url or a dashboard domain).",
        )
    })
}

async fn resource_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(oauth_server::resource_metadata(&base(
        &state, &headers,
    )?)))
}

async fn server_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(oauth_server::server_metadata(&base(
        &state, &headers,
    )?)))
}

// ----------------------------------------------------------- app endpoints

/// The client metadata Kubeify uses (RFC 7591); the rest is ignored.
#[derive(Deserialize)]
struct ClientMetadata {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
}

/// Dynamic client registration (RFC 7591).
async fn register(body: Result<Bytes, BytesRejection>) -> Result<Response, OauthError> {
    let metadata: ClientMetadata = body
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(OauthError::new(
            "invalid_client_metadata",
            "Send the client metadata as a JSON object of at most 64 KiB.",
        ))?;
    let redirect_uris = metadata.redirect_uris.unwrap_or_default();
    let client = oauth_server::register_client(metadata.client_name.as_deref(), redirect_uris)?;
    let body = json!({
        "client_id": client.id,
        "client_id_issued_at": time::OffsetDateTime::now_utc().unix_timestamp(),
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    Ok((StatusCode::CREATED, no_store(), Json(body)).into_response())
}

/// Never cached: these answers carry credentials.
fn no_store() -> [(header::HeaderName, &'static str); 1] {
    [(header::CACHE_CONTROL, "no-store")]
}

/// Parameters of a form-encoded OAuth request. No `Debug`: they are
/// credentials.
struct Form(HashMap<String, String>);

impl Form {
    /// Reads the body, and only the body: parameters in the URL (which end
    /// up in logs) are not looked at. Repeated parameters are an error and
    /// empty ones count as missing (RFC 6749 §3.2).
    fn parse(headers: &HeaderMap, body: Result<Bytes, BytesRejection>) -> Result<Self, OauthError> {
        let is_form = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| {
                v.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        let body = body.ok().filter(|_| is_form).ok_or(OauthError::new(
            "invalid_request",
            "Send the parameters as application/x-www-form-urlencoded, at most 64 KiB.",
        ))?;
        let mut params = HashMap::new();
        for (name, value) in url::form_urlencoded::parse(&body) {
            if params
                .insert(name.into_owned(), value.into_owned())
                .is_some()
            {
                return Err(OauthError::new(
                    "invalid_request",
                    "A parameter is repeated.",
                ));
            }
        }
        Ok(Self(params))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    fn require(&self, name: &str, missing: &'static str) -> Result<&str, OauthError> {
        self.get(name)
            .ok_or(OauthError::new("invalid_request", missing))
    }
}

/// The token endpoint: redeems authorization codes and refresh tokens.
async fn token(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, OauthError> {
    let form = Form::parse(&headers, body)?;
    let grant_type = form.require("grant_type", "grant_type is missing.")?;
    let client_id = form.require("client_id", "client_id is missing.");
    let issued = match grant_type {
        "authorization_code" => {
            let request = CodeRequest {
                code: form.require("code", "code is missing.")?,
                verifier: form.require("code_verifier", "code_verifier is missing.")?,
                client_id: client_id?,
                redirect_uri: form.get("redirect_uri"),
                resource: form.get("resource"),
            };
            oauth_server::redeem_code(&state, request, &meta).await?
        }
        "refresh_token" => {
            let token = form.require("refresh_token", "refresh_token is missing.")?;
            let resource = form.get("resource");
            oauth_server::refresh(&state, token, client_id?, resource, &meta).await?
        }
        _ => {
            return Err(OauthError::new(
                "unsupported_grant_type",
                "Use authorization_code or refresh_token.",
            ));
        }
    };
    let IssuedTokens {
        access,
        refresh,
        expires_in,
        scope,
    } = issued;
    let body = json!({
        "access_token": access.expose(),
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": refresh.expose(),
        "scope": scope,
    });
    Ok((no_store(), Json(body)).into_response())
}

/// The revocation endpoint (RFC 7009): `200` whether or not the token was
/// known.
async fn revoke(
    State(state): State<AppState>,
    meta: RequestMeta,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<StatusCode, OauthError> {
    let form = Form::parse(&headers, body)?;
    let token = form.require("token", "token is missing.")?;
    oauth_server::revoke(&state, token, form.get("client_id"), &meta).await?;
    Ok(StatusCode::OK)
}

// ------------------------------------------------------------- consent page

/// What the consent page shows about an app's request. Name, permissions
/// and addresses are the app's own claims.
#[derive(Debug, Serialize, ToSchema)]
pub struct OauthRequestView {
    /// What the app calls itself.
    pub client_name: String,
    /// The host that published the app's details (`null`: the app only
    /// registered itself, so nothing vouches for its name).
    pub client_host: Option<String>,
    /// Where the authorization goes: a host, or `scheme:` for an app opened
    /// by its own link type.
    pub redirect_host: String,
    /// The authorization goes to an app on the user's own computer.
    pub redirect_loopback: bool,
    /// Org permissions the app asks for.
    pub requested_permissions: Vec<String>,
    /// Instance permissions the app asks for.
    pub requested_instance_permissions: Vec<String>,
}

/// Where to send the browser.
#[derive(Serialize, ToSchema)]
pub struct OauthRedirect {
    /// Set `window.location` to this URL (it carries the answer for the
    /// app).
    pub redirect_url: String,
}

impl std::fmt::Debug for OauthRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL may carry an authorization code.
        f.debug_struct("OauthRedirect").finish_non_exhaustive()
    }
}

/// Approve an app's authorization request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveOauthRequest {
    /// The app's request.
    pub request: OauthRequest,
    /// Org permission strings the app gets (see `GET /permissions`).
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Instance permission strings the app gets (instance admins only).
    #[serde(default)]
    pub instance_permissions: Vec<String>,
    /// How long the app stays connected, in days (1–365).
    pub expires_in_days: u32,
    /// Re-authentication: the current password (not needed within 10
    /// minutes of signing in).
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub current_password: Option<SecretString>,
    /// Re-authentication: a current TOTP code.
    #[serde(default)]
    pub totp_code: Option<String>,
    /// Re-authentication: a passkey assertion (start with
    /// `POST /me/reauth/passkey`).
    #[serde(default)]
    pub passkey: Option<PasskeyProof>,
}

/// A successful answer that changed nothing worth auditing.
fn unaudited<T: Serialize>(body: T) -> Response {
    let mut response = Json(body).into_response();
    response.extensions_mut().insert(AuditExempt);
    response
}

/// Checks an app's authorization request (OAuth, for the MCP endpoint) and
/// describes it for the consent page. Never redirect on an error: an
/// invalid request may name any address.
#[utoipa::path(
    post, path = "/api/v1/oauth/authorize/check", tag = "account", operation_id = "checkOauthRequest",
    request_body = OauthRequest,
    responses(
        (status = 200, description = "The request is valid.", body = OauthRequestView),
        (status = 422, description = "The request is invalid (`detail` says why).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_request(
    State(state): State<AppState>,
    _: SessionCaller,
    headers: HeaderMap,
    ApiJson(req): ApiJson<OauthRequest>,
) -> Result<Response, ApiError> {
    let request = oauth_server::validate(&state, &headers, &req).await?;
    Ok(unaudited(OauthRequestView {
        redirect_host: oauth_server::redirect_host(&request.redirect_uri),
        redirect_loopback: request.redirect_loopback,
        requested_permissions: request
            .permissions
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        requested_instance_permissions: request
            .instance_permissions
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        client_name: request.client.name,
        client_host: request.client.host,
    }))
}

/// Connects an app: gives it the chosen permissions until the chosen date
/// and returns where to send the browser. The connection is an API token of
/// the caller (listed and revoked under `/me/tokens`) and needs what
/// creating one does: re-authentication (current password or TOTP code, or
/// a sign-in within the last 10 minutes) and only permissions the caller
/// holds. The user is notified by email.
#[utoipa::path(
    post, path = "/api/v1/oauth/authorize", tag = "account", operation_id = "approveOauthRequest",
    request_body = ApproveOauthRequest,
    responses(
        (status = 200, description = "Connected.", body = OauthRedirect),
        (status = 403, description = "Re-authentication failed or required.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid request or input (including `permission_not_held`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn approve_request(
    State(state): State<AppState>,
    SessionCaller { caller, session }: SessionCaller,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ApproveOauthRequest>,
) -> Result<Json<OauthRedirect>, ApiError> {
    let user = account::me(&state, &caller).await?;
    let request = oauth_server::validate(&state, &headers, &req.request).await?;
    login::reauthenticate(
        &state,
        &user,
        &session,
        &Reauth {
            current_password: req.current_password.clone(),
            totp_code: req.totp_code.clone(),
            passkey: req.passkey.clone(),
        },
        &caller.meta,
    )
    .await?;
    let mut fields = Fields::default();
    let (permissions, instance_permissions) = account::check_token_permissions(
        &caller,
        &user,
        &req.permissions,
        &req.instance_permissions,
        &mut fields,
    );
    let expires_at = account::check_token_lifetime(req.expires_in_days, &mut fields);
    fields.finish()?;
    // The grant's API token exists for its row, not its secret: nobody gets
    // it, so it is dropped here and only its hash (of 256 random bits) stays.
    let (_, unusable_hash) = tokens::generate(tokens::API_TOKEN)?;
    let (code, code_hash) = tokens::generate(tokens::OAUTH_CODE)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let (row, entry) = account::store_token(
        &state,
        m.conn(),
        &user,
        &NewApiToken {
            user_id: user.id,
            name: &request.client.name,
            prefix: oauth_server::GRANT_PREFIX,
            token_hash: &unusable_hash,
            permissions: &permissions,
            instance_permissions: &instance_permissions,
            expires_at,
            resource_id: None,
        },
        Some(json!({
            "client_host": request.client.host,
            "redirect_host": oauth_server::redirect_host(&request.redirect_uri),
        })),
    )
    .await?;
    db::insert_grant(
        m.conn(),
        &NewGrant {
            api_token_id: row.id,
            client_id: &request.client.id,
            client_name: &request.client.name,
            redirect_uri: &request.redirect_uri,
            resource: &request.resource,
            code_hash: &code_hash,
            code_challenge: &request.code_challenge,
            code_ttl: oauth_server::CODE_TTL,
        },
    )
    .await?;
    m.commit(entry).await?;
    Ok(Json(OauthRedirect {
        redirect_url: request.respond(("code", code.expose())),
    }))
}

/// Declines an app's request: returns where to send the browser so the app
/// learns of it.
#[utoipa::path(
    post, path = "/api/v1/oauth/authorize/deny", tag = "account", operation_id = "denyOauthRequest",
    request_body = OauthRequest,
    responses(
        (status = 200, description = "Declined.", body = OauthRedirect),
        (status = 422, description = "The request is invalid (`detail` says why).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn deny_request(
    State(state): State<AppState>,
    _: SessionCaller,
    headers: HeaderMap,
    ApiJson(req): ApiJson<OauthRequest>,
) -> Result<Response, ApiError> {
    let request = oauth_server::validate(&state, &headers, &req).await?;
    Ok(unaudited(OauthRedirect {
        redirect_url: request.respond(("error", "access_denied")),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content_type: &str, body: &'static str) -> Result<Form, OauthError> {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
        Form::parse(&headers, Ok(Bytes::from_static(body.as_bytes())))
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    #[test]
    fn forms_are_strict() {
        let f = parse(
            "application/x-www-form-urlencoded; charset=utf-8",
            "code=a%2Bb+c&empty=&client_id=x",
        )
        .ok()
        .unwrap();
        assert_eq!(f.get("code"), Some("a+b c"));
        assert_eq!(f.get("empty"), None);
        assert_eq!(f.get("missing"), None);
        assert!(f.require("missing", "gone").is_err());
        assert!(parse(FORM, "code=a&code=a").is_err());
        assert!(parse(FORM, "code=&code=a").is_err());
        assert!(parse("application/json", "{}").is_err());
        assert!(parse(FORM, "").is_ok());
        assert!(parse(FORM, "%ff%00=%zz&&=").is_ok());
    }

    #[test]
    fn redirects_are_not_printed() {
        let r = OauthRedirect {
            redirect_url: "https://a.example/cb?code=kbo_x".to_owned(),
        };
        assert!(!format!("{r:?}").contains("kbo_"));
    }
}
