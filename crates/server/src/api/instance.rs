//! Instance administration: settings, mail provider, key rotation.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::InstancePermission;
use kubeify_core::registration::RegistrationMode;
use kubeify_core::validate::{DomainName, DomainPolicy};
use kubeify_core::{Error as CoreError, SecretString};
use kubeify_db::tenancy::{self, InstanceSettings};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::common::Fields;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, Problem};
use crate::mail::{
    MailConfig, Mailbox, ProviderConfig, SmtpSecurity, SmtpSettings, Template, parse_email,
};
use crate::secrets::KeyOwner;
use crate::state::AppState;

/// Registration mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RegistrationMode)]
pub enum RegistrationModeDto {
    /// No public sign-up (default). A valid invite still lets the invited
    /// person create an account for the invited address.
    Disabled,
    /// New accounts only through a valid invite.
    InviteOnly,
    /// Sign-up for the listed email domains (and invites).
    EmailDomain,
    /// Anyone may sign up.
    Open,
}

impl From<RegistrationMode> for RegistrationModeDto {
    fn from(m: RegistrationMode) -> Self {
        match m {
            RegistrationMode::Disabled => Self::Disabled,
            RegistrationMode::InviteOnly => Self::InviteOnly,
            RegistrationMode::EmailDomain => Self::EmailDomain,
            RegistrationMode::Open => Self::Open,
        }
    }
}

impl From<RegistrationModeDto> for RegistrationMode {
    fn from(m: RegistrationModeDto) -> Self {
        match m {
            RegistrationModeDto::Disabled => Self::Disabled,
            RegistrationModeDto::InviteOnly => Self::InviteOnly,
            RegistrationModeDto::EmailDomain => Self::EmailDomain,
            RegistrationModeDto::Open => Self::Open,
        }
    }
}

/// Install-wide settings.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = InstanceSettings)]
pub struct InstanceSettingsView {
    /// Who may sign up.
    pub registration_mode: RegistrationModeDto,
    /// Allowed email domains for `email_domain` mode.
    pub registration_domains: Vec<String>,
    /// Days a deleted project/environment can be restored (1–365).
    pub soft_delete_retention_days: i32,
    /// Days audit entries are kept (0 = forever, else 30–36500).
    pub audit_retention_days: i32,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<&InstanceSettings> for InstanceSettingsView {
    fn from(s: &InstanceSettings) -> Self {
        Self {
            registration_mode: s.registration_mode.into(),
            registration_domains: s.registration_domains.clone(),
            soft_delete_retention_days: s.soft_delete_retention_days,
            audit_retention_days: s.audit_retention_days,
            updated_at: s.updated_at,
        }
    }
}

/// Reads instance settings (`instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/settings", tag = "instance", operation_id = "getInstanceSettings",
    responses(
        (status = 200, description = "Settings.", body = InstanceSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<InstanceSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let s = tenancy::get_instance_settings(&state.pool).await?;
    Ok(Json((&s).into()))
}

/// Change instance settings (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateInstanceSettingsRequest {
    /// Who may sign up.
    #[serde(default)]
    pub registration_mode: Option<RegistrationModeDto>,
    /// Allowed email domains (required, non-empty, for `email_domain`).
    #[serde(default)]
    pub registration_domains: Option<Vec<String>>,
    /// Recovery window in days (1–365).
    #[serde(default)]
    pub soft_delete_retention_days: Option<i32>,
    /// Audit retention in days (0 = forever, else 30–36500).
    #[serde(default)]
    pub audit_retention_days: Option<i32>,
}

/// Changes instance settings (`instance:settings`).
#[utoipa::path(
    patch, path = "/api/v1/instance/settings", tag = "instance", operation_id = "updateInstanceSettings",
    request_body = UpdateInstanceSettingsRequest,
    responses(
        (status = 200, description = "Updated.", body = InstanceSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UpdateInstanceSettingsRequest>,
) -> Result<Json<InstanceSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let current = tenancy::get_instance_settings(&state.pool).await?;
    let mut next = current.clone();
    let mut fields = Fields::default();
    if let Some(m) = req.registration_mode {
        next.registration_mode = m.into();
    }
    if let Some(domains) = &req.registration_domains {
        let mut out = Vec::new();
        for (i, d) in domains.iter().enumerate() {
            if let Some(d) = fields.check(
                &format!("registration_domains/{i}"),
                DomainName::parse(&d.trim().to_ascii_lowercase(), DomainPolicy::HOSTNAME),
            ) && !out.contains(&d.as_str().to_owned())
            {
                out.push(d.as_str().to_owned());
            }
        }
        if out.len() > 100 {
            fields.push("registration_domains", "too_many", "at most 100 domains");
        }
        next.registration_domains = out;
    }
    if next.registration_mode == RegistrationMode::EmailDomain
        && next.registration_domains.is_empty()
    {
        fields.push(
            "registration_domains",
            "required",
            "email_domain registration needs at least one domain",
        );
    }
    if let Some(d) = req.soft_delete_retention_days {
        if !(1..=365).contains(&d) {
            fields.push(
                "soft_delete_retention_days",
                "out_of_range",
                "must be between 1 and 365",
            );
        }
        next.soft_delete_retention_days = d;
    }
    if let Some(d) = req.audit_retention_days {
        if d != 0 && !(30..=36_500).contains(&d) {
            fields.push(
                "audit_retention_days",
                "out_of_range",
                "must be 0 (forever) or between 30 and 36500",
            );
        }
        next.audit_retention_days = d;
    }
    fields.finish()?;
    let before = InstanceSettingsView::from(&current);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    tenancy::update_instance_settings(m.conn(), &next, caller.user_id()).await?;
    let saved = tenancy::get_instance_settings(&mut *m.conn()).await?;
    let after = InstanceSettingsView::from(&saved);
    m.commit(
        AuditEntry::new(
            "instance.settings_update",
            AuditTarget::instance("instance_settings", None, "settings"),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

// -------------------------------------------------------------------- mail

/// Mail provider kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MailProviderKind {
    /// SMTP server.
    Smtp,
    /// Resend HTTP API.
    Resend,
}

/// SMTP settings as returned (the password is never returned).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SmtpSettingsView {
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Transport security.
    pub security: SmtpSecurity,
    /// Username.
    pub username: Option<String>,
    /// Whether a password is stored.
    pub password_set: bool,
}

/// The mail configuration (secrets are never returned).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MailSettingsView {
    /// Whether a provider is configured.
    pub configured: bool,
    /// Provider.
    pub provider: Option<MailProviderKind>,
    /// Sender address.
    pub from_address: Option<String>,
    /// Sender name.
    pub from_name: Option<String>,
    /// SMTP settings (provider `smtp`).
    pub smtp: Option<SmtpSettingsView>,
    /// Whether a Resend API key is stored (provider `resend`).
    pub resend_api_key_set: Option<bool>,
}

impl MailSettingsView {
    fn from_config(cfg: Option<&MailConfig>) -> Self {
        let Some(cfg) = cfg else {
            return Self {
                configured: false,
                provider: None,
                from_address: None,
                from_name: None,
                smtp: None,
                resend_api_key_set: None,
            };
        };
        let (provider, smtp, resend_api_key_set) = match &cfg.provider {
            ProviderConfig::Smtp { settings, password } => (
                MailProviderKind::Smtp,
                Some(SmtpSettingsView {
                    host: settings.host.clone(),
                    port: settings.port,
                    security: settings.security,
                    username: settings.username.clone(),
                    password_set: password.is_some(),
                }),
                None,
            ),
            ProviderConfig::Resend { .. } => (MailProviderKind::Resend, None, Some(true)),
        };
        Self {
            configured: true,
            provider: Some(provider),
            from_address: Some(cfg.from.address.clone()),
            from_name: Some(cfg.from.name.clone()),
            smtp,
            resend_api_key_set,
        }
    }
}

/// Reads the mail configuration (`instance:mail`). Secrets are never
/// returned.
#[utoipa::path(
    get, path = "/api/v1/instance/mail", tag = "instance", operation_id = "getMailSettings",
    responses(
        (status = 200, description = "Mail settings.", body = MailSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Secrets encryption is not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_mail(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<MailSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Mail)?;
    let cfg = state.mail.load().await.map_err(CoreError::from)?;
    Ok(Json(MailSettingsView::from_config(cfg.as_ref())))
}

/// SMTP input.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SmtpInput {
    /// Host name or IP.
    pub host: String,
    /// Port (default: 465 for `tls`, 587 for `starttls`, 25 for `none`).
    #[serde(default)]
    pub port: Option<u16>,
    /// Transport security (`none` only to localhost/private addresses).
    pub security: SmtpSecurity,
    /// Username (omit for no authentication).
    #[serde(default)]
    pub username: Option<String>,
    /// Password. Omit to keep the stored one.
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub password: Option<SecretString>,
}

/// Resend input.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResendInput {
    /// API key. Omit to keep the stored one.
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub api_key: Option<SecretString>,
}

/// Configure the mail provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutMailRequest {
    /// Provider.
    pub provider: MailProviderKind,
    /// Sender address.
    pub from_address: String,
    /// Sender name (default `Kubeify`).
    #[serde(default)]
    pub from_name: Option<String>,
    /// Required for `smtp`.
    #[serde(default)]
    pub smtp: Option<SmtpInput>,
    /// Required for `resend`.
    #[serde(default)]
    pub resend: Option<ResendInput>,
}

/// Configures the mail provider (`instance:mail`). Credentials are stored
/// encrypted; omitting them keeps the stored ones.
#[utoipa::path(
    put, path = "/api/v1/instance/mail", tag = "instance", operation_id = "putMailSettings",
    request_body = PutMailRequest,
    responses(
        (status = 200, description = "Saved.", body = MailSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Secrets encryption is not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn put_mail(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<PutMailRequest>,
) -> Result<Json<MailSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Mail)?;
    if !state.keyring.is_configured() {
        return Err(CoreError::from(crate::secrets::CryptoError::NotConfigured).into());
    }
    let existing = state.mail.load().await.map_err(CoreError::from)?;
    let mut fields = Fields::default();
    let from_address = match parse_email(&req.from_address) {
        Ok(a) => a,
        Err(e) => {
            fields.push("from_address", "invalid_email", e.to_string());
            String::new()
        }
    };
    let from_name = req
        .from_name
        .unwrap_or_else(|| "Kubeify".to_owned())
        .trim()
        .to_owned();
    if from_name.chars().count() > 100 || from_name.chars().any(char::is_control) {
        fields.push(
            "from_name",
            "invalid",
            "at most 100 characters, no control characters",
        );
    }
    let mut rekeyed = false;
    let provider = match req.provider {
        MailProviderKind::Smtp => match req.smtp {
            None => {
                fields.push("smtp", "required", "SMTP settings are required");
                None
            }
            Some(s) => {
                let host = s.host.trim().to_owned();
                let valid_host = !host.is_empty()
                    && host.len() <= 253
                    && host.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')
                    });
                if !valid_host {
                    fields.push(
                        "smtp/host",
                        "invalid_host",
                        "expected a host name or IP address",
                    );
                }
                if s.security == SmtpSecurity::None && !crate::mail::smtp_plaintext_allowed(&host) {
                    fields.push(
                        "smtp/security",
                        "insecure_transport",
                        "unencrypted SMTP is only allowed to localhost or private addresses; use tls or starttls",
                    );
                }
                let port = s.port.unwrap_or(match s.security {
                    SmtpSecurity::Tls => 465,
                    SmtpSecurity::Starttls => 587,
                    SmtpSecurity::None => 25,
                });
                if port == 0 {
                    fields.push("smtp/port", "out_of_range", "must be 1-65535");
                }
                let username = s
                    .username
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty());
                if username
                    .as_ref()
                    .is_some_and(|u| u.len() > 256 || u.chars().any(char::is_control))
                {
                    fields.push(
                        "smtp/username",
                        "invalid",
                        "at most 256 characters, no control characters",
                    );
                }
                let kept = match &existing {
                    Some(MailConfig {
                        provider: ProviderConfig::Smtp { password, .. },
                        ..
                    }) => password.clone(),
                    _ => None,
                };
                let supplied = s.password.filter(|p| !p.is_empty());
                rekeyed = supplied.is_some();
                let password = supplied.or(kept);
                if username.is_some() && password.is_none() {
                    fields.push(
                        "smtp/password",
                        "required",
                        "a password is required with a username",
                    );
                }
                Some(ProviderConfig::Smtp {
                    settings: SmtpSettings {
                        host,
                        port,
                        security: s.security,
                        username: username.clone(),
                    },
                    password: if username.is_some() { password } else { None },
                })
            }
        },
        MailProviderKind::Resend => {
            let kept = match &existing {
                Some(MailConfig {
                    provider: ProviderConfig::Resend { api_key },
                    ..
                }) => Some(api_key.clone()),
                _ => None,
            };
            let supplied = req.resend.and_then(|r| r.api_key).filter(|k| !k.is_empty());
            rekeyed = supplied.is_some();
            match supplied.or(kept) {
                Some(api_key) if api_key.len() <= 512 => Some(ProviderConfig::Resend { api_key }),
                Some(_) => {
                    fields.push("resend/api_key", "too_long", "at most 512 characters");
                    None
                }
                None => {
                    fields.push("resend/api_key", "required", "an API key is required");
                    None
                }
            }
        }
    };
    fields.finish()?;
    let Some(provider) = provider else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let cfg = MailConfig {
        from: Mailbox {
            name: from_name,
            address: from_address,
        },
        provider,
    };
    let before = MailSettingsView::from_config(existing.as_ref());
    let after = MailSettingsView::from_config(Some(&cfg));
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    state
        .mail
        .save(m.conn(), &cfg, caller.user_id())
        .await
        .map_err(CoreError::from)?;
    m.commit(
        AuditEntry::new(
            "instance.mail_update",
            AuditTarget::instance("mail_settings", None, "mail"),
        )
        .diff(Some(&before), Some(&after))
        // Secrets never appear in the diff; record whether a new one was set.
        .metadata(serde_json::json!({"rekeyed": rekeyed})),
    )
    .await?;
    Ok(Json(after))
}

/// Removes the mail provider (`instance:mail`); mail is then disabled.
#[utoipa::path(
    delete, path = "/api/v1/instance/mail", tag = "instance", operation_id = "deleteMailSettings",
    responses(
        (status = 204, description = "Removed."),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Mail was not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_mail(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<StatusCode, ApiError> {
    caller.authorize_instance(InstancePermission::Mail)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !kubeify_db::mail::delete(m.conn()).await? {
        return Err(CoreError::NotFound {
            kind: "mail settings",
            id: "mail".to_owned(),
        }
        .into());
    }
    m.commit(AuditEntry::new(
        "instance.mail_delete",
        AuditTarget::instance("mail_settings", None, "mail"),
    ))
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Send a test message.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestMailRequest {
    /// Recipient.
    pub to: String,
}

/// Result of a test send.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestMailResponse {
    /// Always `sent` (failures are problem responses).
    pub status: String,
}

/// Sends a test email right away with the saved settings (`instance:mail`).
/// Delivery errors are returned (`503 unavailable` with the provider's
/// message).
#[utoipa::path(
    post, path = "/api/v1/instance/mail/test", tag = "instance", operation_id = "sendTestMail",
    request_body = TestMailRequest,
    responses(
        (status = 200, description = "Sent.", body = TestMailResponse),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Mail is not configured.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid recipient.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The provider rejected or could not be reached.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn test_mail(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<TestMailRequest>,
) -> Result<Json<TestMailResponse>, ApiError> {
    caller.authorize_instance(InstancePermission::Mail)?;
    let to = parse_email(&req.to).map_err(CoreError::from)?;
    let instance = state
        .config
        .server
        .public_base_url
        .clone()
        .unwrap_or_else(|| "your Kubeify instance".to_owned());
    let result = state
        .mail
        .send_now(&to, Template::Test { instance }.render())
        .await;
    let outcome = match &result {
        Ok(()) => "sent".to_owned(),
        Err(e) => e.to_string(),
    };
    // Audited whether or not delivery worked.
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new(
                "instance.mail_test",
                AuditTarget::instance("mail_settings", None, "mail"),
            )
            .metadata(serde_json::json!({"to": to, "outcome": outcome})),
        )
        .await?;
    result.map_err(CoreError::from)?;
    Ok(Json(TestMailResponse {
        status: "sent".to_owned(),
    }))
}

// -------------------------------------------------------------------- keys

/// A rotated key.
#[derive(Debug, Serialize, ToSchema)]
pub struct RotatedKey {
    /// `instance` or the org ID.
    pub owner: String,
    /// New active version.
    pub version: i32,
}

/// Result of a rotation.
#[derive(Debug, Serialize, ToSchema)]
pub struct RotateKeysResponse {
    /// New key versions.
    pub rotated: Vec<RotatedKey>,
}

/// Rotates the instance data key and every org data key that exists
/// (`instance:keys`). New secrets use the new keys; existing ciphertexts
/// keep decrypting with the old versions.
#[utoipa::path(
    post, path = "/api/v1/instance/keys/rotate", tag = "instance", operation_id = "rotateDataKeys",
    responses(
        (status = 200, description = "Rotated.", body = RotateKeysResponse),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Secrets encryption is not configured.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn rotate_keys(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<RotateKeysResponse>, ApiError> {
    caller.authorize_instance(InstancePermission::Keys)?;
    let mut owners = vec![KeyOwner::Instance];
    for k in kubeify_db::keys::all_keys(&state.pool).await? {
        if let Some(org) = k.org_id
            && k.active
        {
            owners.push(KeyOwner::Org(org));
        }
    }
    // Every new version and the audit entry commit together (or not at all).
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let mut rotated = Vec::new();
    for owner in owners {
        let k = state
            .keyring
            .rotate_data_key_in(m.conn(), owner)
            .await
            .map_err(CoreError::from)?;
        rotated.push(RotatedKey {
            owner: k
                .org_id
                .map_or_else(|| "instance".to_owned(), |o| o.to_string()),
            version: k.version,
        });
    }
    m.commit(
            AuditEntry::new("instance.keys_rotate", AuditTarget::instance("data_keys", None, "data keys"))
                .metadata(serde_json::json!({
                    "rotated": rotated.iter().map(|r| serde_json::json!({"owner": r.owner, "version": r.version})).collect::<Vec<_>>()
                })),
        )
        .await?;
    Ok(Json(RotateKeysResponse { rotated }))
}
