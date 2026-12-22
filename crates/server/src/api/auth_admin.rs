//! Instance administration of sign-in (`instance:auth_providers`):
//! password/passkey/2FA settings and OAuth/OIDC providers. Client secrets
//! are envelope-encrypted and write-only.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::InstancePermission;
use kubeify_core::validate::{DisplayName, Slug};
use kubeify_core::{AuthProviderId, Error as CoreError, SecretString};
use kubeify_db::auth::{self as db, AuthSettings, ProviderRow};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{ConfirmRequest, Fields, check_confirm};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::auth::oauth::{self, ProviderKind, ProviderSettings};
use crate::auth::{self};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

// ---------------------------------------------------------------- settings

/// Sign-in settings.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuthSettingsView {
    /// Email + password sign-in and sign-up.
    pub password_enabled: bool,
    /// Passkeys allowed.
    pub passkeys_enabled: bool,
    /// Passkeys can work on this URL (a domain name is configured).
    pub passkeys_available: bool,
    /// Why passkeys cannot work, if they cannot.
    pub passkeys_unavailable_reason: Option<String>,
    /// WebAuthn relying party ID in use.
    pub webauthn_rp_id: Option<String>,
    /// Every user must use TOTP or a passkey.
    pub require_two_factor: bool,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn settings_view(state: &AppState, s: &AuthSettings) -> AuthSettingsView {
    AuthSettingsView {
        password_enabled: s.password_enabled,
        passkeys_enabled: s.passkeys_enabled,
        passkeys_available: state.auth.webauthn.is_some(),
        passkeys_unavailable_reason: state.auth.passkeys_unavailable.clone(),
        webauthn_rp_id: state.auth.webauthn.as_ref().map(|rp| rp.rp_id.clone()),
        require_two_factor: s.require_two_factor,
        updated_at: s.updated_at,
    }
}

/// Reads the sign-in settings.
#[utoipa::path(
    get, path = "/api/v1/instance/auth", tag = "instance", operation_id = "getAuthSettings",
    responses(
        (status = 200, description = "Settings.", body = AuthSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_auth_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<AuthSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    let s = db::get_settings(&state.pool).await?;
    Ok(Json(settings_view(&state, &s)))
}

/// Change sign-in settings (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateAuthSettingsRequest {
    /// Email + password sign-in.
    #[serde(default)]
    pub password_enabled: Option<bool>,
    /// Passkeys.
    #[serde(default)]
    pub passkeys_enabled: Option<bool>,
    /// Mandatory two-factor authentication.
    #[serde(default)]
    pub require_two_factor: Option<bool>,
}

/// Changes sign-in settings. Turning password sign-in off is refused
/// while you yourself could only sign in with a password.
#[utoipa::path(
    patch, path = "/api/v1/instance/auth", tag = "instance", operation_id = "updateAuthSettings",
    request_body = UpdateAuthSettingsRequest,
    responses(
        (status = 200, description = "Updated.", body = AuthSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Would lock you out (`reason: would_lock_out`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_auth_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UpdateAuthSettingsRequest>,
) -> Result<Json<AuthSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    let user = caller.user_id().ok_or(CoreError::Unauthenticated)?;
    let current = db::get_settings(&state.pool).await?;
    let mut next = current.clone();
    if let Some(v) = req.password_enabled {
        next.password_enabled = v;
    }
    if let Some(v) = req.passkeys_enabled {
        next.passkeys_enabled = v;
    }
    if let Some(v) = req.require_two_factor {
        next.require_two_factor = v;
    }
    let f = db::factors(&state.pool, user).await?;
    let usable_passkeys = next.passkeys_enabled && state.auth.webauthn.is_some() && f.passkeys > 0;
    if !next.password_enabled && !usable_passkeys && f.identities == 0 {
        return Err(auth::with_reason(
            CoreError::Conflict(
                "You’d lose access to your account. Add a passkey or link a sign-in provider first."
                    .to_owned(),
            ),
            "would_lock_out",
        ));
    }
    let before = settings_view(&state, &current);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::update_settings(m.conn(), &next, Some(user)).await?;
    let saved = db::get_settings(&mut *m.conn()).await?;
    let after = settings_view(&state, &saved);
    m.commit(
        AuditEntry::new(
            "instance.auth_settings_update",
            AuditTarget::instance("auth_settings", None, "sign-in settings"),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

// --------------------------------------------------------------- providers

/// A sign-in provider (the client secret is never returned).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProviderView {
    /// ID.
    pub id: Uuid,
    /// Kind; `null` when the stored kind is unknown to this release
    /// (`settings_unreadable` is then true).
    #[schema(required = true)]
    pub kind: Option<ProviderKind>,
    /// URL key.
    pub slug: String,
    /// Button label.
    pub name: String,
    /// Shown on the sign-in page and usable.
    pub enabled: bool,
    /// OAuth client ID.
    pub client_id: String,
    /// Whether a client secret is stored.
    pub client_secret_set: bool,
    /// Kind-specific settings (empty when `settings_unreadable`).
    pub settings: ProviderSettings,
    /// The stored settings (or kind) could not be read (written by another
    /// version, or damaged): the provider cannot be used or edited (`PATCH`
    /// answers 409 `settings_unreadable`), is not offered on the sign-in
    /// page, and its group mapping is never applied. Delete it and
    /// configure it again.
    pub settings_unreadable: bool,
    /// Register this redirect (callback) URI at the provider: on the panel
    /// domain (`https://<panel>/...`) once one is set, else on
    /// `server.public_base_url`. Absent without either.
    pub redirect_uri: Option<String>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn provider_kind(r: &ProviderRow) -> Result<ProviderKind, ApiError> {
    ProviderKind::parse(&r.kind).ok_or_else(|| {
        CoreError::internal(std::io::Error::other(format!(
            "sign-in provider {} has an unknown kind {:?}",
            r.slug, r.kind
        )))
        .into()
    })
}

fn provider_view(state: &AppState, r: &ProviderRow) -> Result<ProviderView, ApiError> {
    provider_kind(r)?;
    let settings = oauth::stored_settings(r)?;
    view_with(state, r, settings, false)
}

/// Whether a stored provider can be read by this release (known kind,
/// readable settings).
fn readable(r: &ProviderRow) -> bool {
    ProviderKind::parse(&r.kind).is_some() && oauth::stored_settings(r).is_ok()
}

/// For reading (list, get): a provider whose settings cannot be read is
/// still shown, flagged `settings_unreadable` (so it can be deleted)
/// instead of failing the whole list. Everything that acts on the
/// settings keeps failing closed ([`oauth::stored_settings`]).
fn provider_listing(state: &AppState, r: &ProviderRow) -> Result<ProviderView, ApiError> {
    match oauth::stored_settings(r) {
        Ok(settings) if ProviderKind::parse(&r.kind).is_some() => {
            view_with(state, r, settings, false)
        }
        _ => {
            tracing::warn!(provider = %r.slug, kind = %r.kind,
                "stored sign-in provider settings (or kind) are unreadable");
            view_with(state, r, ProviderSettings::default(), true)
        }
    }
}

fn view_with(
    state: &AppState,
    r: &ProviderRow,
    settings: ProviderSettings,
    settings_unreadable: bool,
) -> Result<ProviderView, ApiError> {
    Ok(ProviderView {
        id: r.id.as_uuid(),
        kind: ProviderKind::parse(&r.kind),
        slug: r.slug.clone(),
        name: r.name.clone(),
        enabled: r.enabled,
        client_id: r.client_id.clone(),
        client_secret_set: r.client_secret.is_some(),
        settings,
        settings_unreadable,
        redirect_uri: oauth::redirect_uri(state, &r.slug),
        created_at: r.created_at,
        updated_at: r.updated_at,
    })
}

/// Every configured provider.
#[utoipa::path(
    get, path = "/api/v1/instance/auth/providers", tag = "instance", operation_id = "listAuthProviders",
    responses(
        (status = 200, description = "Providers.", body = [ProviderView]),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_providers(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<Vec<ProviderView>>, ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    Ok(Json(
        db::list_providers(&state.pool)
            .await?
            .iter()
            .map(|r| provider_listing(&state, r))
            .collect::<Result<_, _>>()?,
    ))
}

fn not_found(id: Uuid) -> ApiError {
    CoreError::NotFound {
        kind: "sign-in provider",
        id: id.to_string(),
    }
    .into()
}

async fn load(state: &AppState, id: Uuid) -> Result<ProviderRow, ApiError> {
    db::get_provider(&state.pool, AuthProviderId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found(id))
}

/// One provider.
#[utoipa::path(
    get, path = "/api/v1/instance/auth/providers/{provider_id}", tag = "instance", operation_id = "getAuthProvider",
    params(("provider_id" = Uuid, Path, description = "Provider.")),
    responses(
        (status = 200, description = "Provider.", body = ProviderView),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ProviderView>, ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    let row = load(&state, id).await?;
    provider_listing(&state, &row).map(Json)
}

/// Configure a new provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProviderRequest {
    /// Kind.
    pub kind: ProviderKind,
    /// URL key (default: derived from the kind, e.g. `github`).
    #[serde(default)]
    pub slug: Option<String>,
    /// Button label (default: the kind's name).
    #[serde(default)]
    pub name: Option<String>,
    /// Enabled (default true).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// OAuth client ID.
    pub client_id: String,
    /// OAuth client secret (stored encrypted, never returned).
    #[schema(value_type = String, format = Password)]
    pub client_secret: SecretString,
    /// Kind-specific settings.
    #[serde(default)]
    pub settings: ProviderSettings,
}

/// Change a provider (omitted fields unchanged; omit `client_secret` to
/// keep the stored one).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProviderRequest {
    /// URL key (changes the redirect URI).
    #[serde(default)]
    pub slug: Option<String>,
    /// Button label.
    #[serde(default)]
    pub name: Option<String>,
    /// Enabled.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// OAuth client ID.
    #[serde(default)]
    pub client_id: Option<String>,
    /// New client secret.
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub client_secret: Option<SecretString>,
    /// Replaces the settings.
    #[serde(default)]
    pub settings: Option<ProviderSettings>,
}

fn validate(
    fields: &mut Fields,
    kind: ProviderKind,
    slug: &str,
    name: &str,
    client_id: &str,
    settings: &ProviderSettings,
) {
    fields.check("slug", Slug::parse(slug));
    fields.check("name", DisplayName::parse(name));
    let cid = client_id.trim();
    if cid.is_empty() || cid.len() > 512 || cid.chars().any(char::is_control) {
        fields.push("client_id", "invalid", "1-512 characters");
    }
    for (field, msg) in oauth::validate_settings(kind, settings) {
        fields.push(&field, "invalid", msg);
    }
}

async fn seal_secret(
    state: &AppState,
    id: AuthProviderId,
    secret: &SecretString,
) -> Result<Vec<u8>, ApiError> {
    if !state.keyring.is_configured() {
        return Err(CoreError::from(crate::secrets::CryptoError::NotConfigured).into());
    }
    Ok(state
        .keyring
        .encrypt_str(&oauth::secret_context(id), secret)
        .await
        .map_err(CoreError::from)?)
}

fn slug_conflict(e: kubeify_db::DbError, slug: &str) -> ApiError {
    super::common::conflict_on_unique(e, "sign-in provider", slug)
}

/// Adds a sign-in provider (`instance:auth_providers`).
#[utoipa::path(
    post, path = "/api/v1/instance/auth/providers", tag = "instance", operation_id = "createAuthProvider",
    request_body = CreateProviderRequest,
    responses(
        (status = 201, description = "Created.", body = ProviderView),
        (status = 409, description = "Slug in use.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Secrets encryption is not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateProviderRequest>,
) -> Result<(StatusCode, Json<ProviderView>), ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    let slug = req
        .slug
        .clone()
        .unwrap_or_else(|| req.kind.as_str().to_owned())
        .trim()
        .to_owned();
    let name = req
        .name
        .clone()
        .unwrap_or_else(|| req.kind.default_name().to_owned())
        .trim()
        .to_owned();
    let mut fields = Fields::default();
    validate(
        &mut fields,
        req.kind,
        &slug,
        &name,
        &req.client_id,
        &req.settings,
    );
    if req.client_secret.is_empty() || req.client_secret.len() > 2048 {
        fields.push(
            "client_secret",
            "required",
            "Enter the client secret from the sign-in provider.",
        );
    }
    fields.finish()?;
    let id = AuthProviderId::generate();
    let sealed = seal_secret(&state, id, &req.client_secret).await?;
    let row = ProviderRow {
        id,
        kind: req.kind.as_str().to_owned(),
        slug: slug.clone(),
        name,
        enabled: req.enabled.unwrap_or(true),
        client_id: req.client_id.trim().to_owned(),
        client_secret: Some(sealed),
        settings: serde_json::to_value(&req.settings).map_err(CoreError::internal)?,
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::upsert_provider(m.conn(), &row, caller.user_id())
        .await
        .map_err(|e| slug_conflict(e, &slug))?;
    let saved = db::get_provider(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| CoreError::internal(std::io::Error::other("provider vanished")))?;
    let view = provider_view(&state, &saved)?;
    m.commit(
        AuditEntry::new(
            "instance.auth_provider_create",
            AuditTarget::instance("auth_provider", Some(id.to_string()), &slug),
        )
        .diff::<(), _>(None, Some(&view))
        .metadata(serde_json::json!({"rekeyed": true})),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Changes a sign-in provider.
#[utoipa::path(
    patch, path = "/api/v1/instance/auth/providers/{provider_id}", tag = "instance", operation_id = "updateAuthProvider",
    params(("provider_id" = Uuid, Path, description = "Provider.")),
    request_body = UpdateProviderRequest,
    responses(
        (status = 200, description = "Updated.", body = ProviderView),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug in use, or the stored settings are unreadable (`settings_unreadable`: delete and configure it again).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Locked for the whole change: a sign-in applying the group mapping
    // (which share-locks the provider) finishes first, and what it did is
    // reconciled below against the new configuration.
    let current = db::lock_provider(m.conn(), AuthProviderId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found(id))?;
    if !readable(&current) {
        return Err(auth::with_reason(
            CoreError::Conflict(
                "This version of Kubeify can’t read the saved settings. Delete the provider and set it up again."
                    .into(),
            ),
            "settings_unreadable",
        ));
    }
    let before = provider_view(&state, &current)?;
    let kind = provider_kind(&current)?;
    let current_settings = oauth::stored_settings(&current)?;
    let mut next = current.clone();
    if let Some(s) = &req.slug {
        s.trim().clone_into(&mut next.slug);
    }
    if let Some(n) = &req.name {
        n.trim().clone_into(&mut next.name);
    }
    if let Some(e) = req.enabled {
        next.enabled = e;
    }
    if let Some(c) = &req.client_id {
        c.trim().clone_into(&mut next.client_id);
    }
    let settings = req
        .settings
        .clone()
        .unwrap_or_else(|| current_settings.clone());
    let mut fields = Fields::default();
    validate(
        &mut fields,
        kind,
        &next.slug,
        &next.name,
        &next.client_id,
        &settings,
    );
    if req
        .client_secret
        .as_ref()
        .is_some_and(|s| s.is_empty() || s.len() > 2048)
    {
        fields.push("client_secret", "invalid", "1-2048 characters");
    }
    fields.finish()?;
    next.settings = serde_json::to_value(&settings).map_err(CoreError::internal)?;
    let rekeyed = req.client_secret.is_some();
    if let Some(secret) = &req.client_secret {
        next.client_secret = Some(seal_secret(&state, current.id, secret).await?);
    }
    db::upsert_provider(m.conn(), &next, caller.user_id())
        .await
        .map_err(|e| slug_conflict(e, &next.slug))?;
    let saved = db::get_provider(&mut *m.conn(), current.id)
        .await?
        .ok_or_else(|| CoreError::internal(std::io::Error::other("provider vanished")))?;
    let after = provider_view(&state, &saved)?;
    // Disabling the provider or changing its group rules takes effect on
    // the memberships it manages now, not at each member's next sign-in.
    // Any other change (name, client, issuer, ...) leaves them alone.
    let reason = if current.enabled != next.enabled {
        Some(if next.enabled {
            "provider_enabled"
        } else {
            "provider_disabled"
        })
    } else if current_settings.group_roles != settings.group_roles {
        Some("mapping_changed")
    } else {
        None
    };
    let synced = match reason {
        Some(reason) => {
            let mapping = if next.enabled {
                oauth::MappingState::Active(kind, &settings)
            } else {
                oauth::MappingState::Gone
            };
            oauth::reconcile_managed_memberships(m.conn(), current.id, &next.slug, mapping, reason)
                .await?
        }
        None => Vec::new(),
    };
    let mut entries = vec![
        AuditEntry::new(
            "instance.auth_provider_update",
            AuditTarget::instance("auth_provider", Some(current.id.to_string()), &next.slug),
        )
        .diff(Some(&before), Some(&after))
        .metadata(serde_json::json!({"rekeyed": rekeyed, "memberships_synced": synced.len()})),
    ];
    entries.extend(synced);
    m.commit_many(entries).await?;
    Ok(Json(after))
}

/// Deletes a sign-in provider, unlinks every identity linked through it
/// and removes the memberships its group mapping created. Type the
/// provider's slug to confirm.
#[utoipa::path(
    delete, path = "/api/v1/instance/auth/providers/{provider_id}", tag = "instance", operation_id = "deleteAuthProvider",
    params(("provider_id" = Uuid, Path, description = "Provider.")),
    request_body = ConfirmRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "Not found.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation mismatch.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    caller.authorize_instance(InstancePermission::AuthProviders)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let current = db::lock_provider(m.conn(), AuthProviderId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found(id))?;
    check_confirm(&req.confirm, &current.slug)?;
    // In the same transaction: grants that only the mapping justified must
    // not outlive it. Removed here, one audit entry each (the foreign key
    // would remove them silently).
    let removed = oauth::reconcile_managed_memberships(
        m.conn(),
        current.id,
        &current.slug,
        oauth::MappingState::Gone,
        "provider_deleted",
    )
    .await?;
    // What reconciliation kept (an org's last owner) stays, as a manual
    // membership, instead of being cascaded away with the provider.
    let kept = db::unmanage_memberships(m.conn(), current.id).await?;
    db::delete_provider(m.conn(), current.id).await?;
    let mut entries = vec![
        AuditEntry::new(
            "instance.auth_provider_delete",
            AuditTarget::instance("auth_provider", Some(current.id.to_string()), &current.slug),
        )
        .metadata(serde_json::json!({
            "memberships_removed": removed.len(),
            "memberships_kept_as_manual": kept,
        })),
    ];
    entries.extend(removed);
    m.commit_many(entries).await?;
    Ok(StatusCode::NO_CONTENT)
}
