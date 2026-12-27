//! Resolving *who is calling* for a request: the [`Caller`] extractor.
//!
//! # Hand-off contract with the authentication layer
//!
//! Authentication (sessions, API tokens, ...) is a middleware that runs
//! before the handlers. When it has verified a credential it inserts exactly
//! one [`Identity`] into the request extensions:
//!
//! ```ignore
//! req.extensions_mut().insert(Identity::User { user_id });
//! // or Identity::ApiToken { token_id, user_id, scopes }
//! ```
//!
//! and otherwise inserts nothing (no credential, invalid or expired
//! credential). Everything after that is done here, in one place:
//!
//! 1. no `Identity` → `401 unauthenticated`;
//! 2. load the user; deleted or disabled → `401`;
//! 3. load the instance-admin flag and every role grant;
//! 4. build the [`Actor`] used by `kubeify_core::authz::authorize`.
//!
//! The auth layer never decides permissions and never needs to know about
//! grants. In integration tests (cargo feature `test-auth`, debug builds
//! only) [`test_identity`] turns an `x-kubeify-test-user` header into an
//! `Identity`; release binaries cannot contain that code.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::{ConnectInfo, FromRequestParts};
use http::header;
use http::request::Parts;
use kubeify_core::authz::{
    self, Actor, Denied, DenyReason, Identity, InstancePermission, Permission, Target,
};
use kubeify_core::{Error as CoreError, UserId};
use kubeify_db::tenancy::{self, UserStatus};

use crate::error::ApiError;
use crate::http::RequestId;
use crate::http::rate_limit::client_ip_behind;
use crate::state::AppState;

/// Request metadata recorded in audit events.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    /// Client IP (through trusted proxies).
    pub ip: Option<IpAddr>,
    /// `User-Agent` (truncated).
    pub user_agent: Option<String>,
    /// Request ID.
    pub request_id: Option<String>,
}

impl RequestMeta {
    fn from_parts(parts: &Parts, state: &AppState) -> Self {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let ip = peer.map(|p| {
            client_ip_behind(
                p,
                &parts.headers,
                &state.config.server.rate_limit.trusted_proxies,
                &state.cloudflare_trust,
            )
        });
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(512).collect());
        let request_id = parts.extensions.get::<RequestId>().map(|r| r.0.clone());
        Self {
            ip: ip.filter(|ip| *ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            user_agent,
            request_id,
        }
    }
}

impl FromRequestParts<AppState> for RequestMeta {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        Ok(Self::from_parts(parts, state))
    }
}

/// Set when a request committed an audit event (checked by
/// [`crate::audit::enforce`] for mutating requests).
#[derive(Debug, Clone, Default)]
pub struct AuditMark(Arc<AtomicBool>);

impl AuditMark {
    /// Marks the request as audited.
    pub fn set(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// Whether it was audited.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// The authenticated caller of a request: the resolved [`Actor`] plus what
/// audit events record about the request.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The actor (grants loaded).
    pub actor: Actor,
    /// The user's email at the time (audit label).
    pub label: String,
    /// Request metadata.
    pub meta: RequestMeta,
    pub(crate) mark: AuditMark,
}

impl Caller {
    /// The acting user.
    #[must_use]
    pub fn user_id(&self) -> Option<UserId> {
        self.actor.user_id()
    }

    /// [`authz::authorize`], as an API error.
    pub fn authorize(&self, permission: Permission, target: &Target) -> Result<(), ApiError> {
        authz::authorize(&self.actor, permission, target)
            .map_err(|d| denied(&self.actor, d, target))
    }

    /// [`authz::authorize_instance`], as an API error.
    pub fn authorize_instance(&self, permission: InstancePermission) -> Result<(), ApiError> {
        authz::authorize_instance(&self.actor, permission).map_err(refusal)
    }

    /// The caller may know `target` exists (holds `read` on it); otherwise
    /// `404`, so IDs of other tenants' objects can't be probed.
    pub fn ensure_visible(
        &self,
        read: Permission,
        target: &Target,
        kind: &'static str,
        id: impl ToString,
    ) -> Result<(), ApiError> {
        if authz::authorize(&self.actor, read, target).is_ok() {
            Ok(())
        } else {
            Err(CoreError::NotFound {
                kind,
                id: id.to_string(),
            }
            .into())
        }
    }

    /// A caller for internal tests/tools.
    #[must_use]
    pub fn new(actor: Actor, label: impl Into<String>, meta: RequestMeta) -> Self {
        Self {
            actor,
            label: label.into(),
            meta,
            mark: AuditMark::default(),
        }
    }
}

/// `403` naming the missing permission. When the user has it and only their
/// token does not, the problem says so (`reason: token_scope`,
/// `permission`): a token with more permissions would do.
pub(crate) fn refusal(d: Denied) -> ApiError {
    let err = ApiError::from(CoreError::from(d));
    if d.reason == DenyReason::TokenScope {
        crate::auth::with_reason(err, "token_scope")
            .with_extension("permission", serde_json::Value::from(d.permission))
    } else {
        err
    }
}

/// A denial: `404` if the caller has no access to the target's org at all
/// (don't reveal it exists), else `403` naming the missing permission.
fn denied(actor: &Actor, d: Denied, target: &Target) -> ApiError {
    if actor.is_member_of(target.org_id()) {
        refusal(d)
    } else {
        CoreError::NotFound {
            kind: "organization",
            id: target.org_id().to_string(),
        }
        .into()
    }
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        if let Some(c) = parts.extensions.get::<Caller>() {
            return Ok(c.clone());
        }
        let identity = *parts
            .extensions
            .get::<Identity>()
            .ok_or(ApiError::from(CoreError::Unauthenticated))?;
        let user = tenancy::get_user(&state.pool, identity.user_id())
            .await?
            .ok_or(ApiError::from(CoreError::Unauthenticated))?;
        if user.status != UserStatus::Active {
            return Err(CoreError::Unauthenticated.into());
        }
        let grants = tenancy::load_grants(&state.pool, user.id).await?;
        let caller = Caller {
            actor: Actor::new(identity, user.instance_admin, grants),
            label: user.email,
            meta: RequestMeta::from_parts(parts, state),
            mark: parts
                .extensions
                .get::<AuditMark>()
                .cloned()
                .unwrap_or_default(),
        };
        parts.extensions.insert(caller.clone());
        Ok(caller)
    }
}

/// Test-only identity injection (`x-kubeify-test-user: <user uuid>`).
#[cfg(feature = "test-auth")]
pub mod test_identity {
    use axum::extract::Request;
    use axum::middleware::Next;
    use axum::response::Response;
    use kubeify_core::UserId;
    use kubeify_core::authz::Identity;

    /// Header carrying the user ID to act as.
    pub const HEADER: &str = "x-kubeify-test-user";

    /// Inserts an [`Identity`] from the test header.
    pub async fn layer(mut req: Request, next: Next) -> Response {
        let user = req
            .headers()
            .get(HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<UserId>().ok());
        if let Some(user_id) = user {
            req.extensions_mut().insert(Identity::User { user_id });
        }
        next.run(req).await
    }
}
