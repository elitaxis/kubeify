//! `kubeify-server admin reset`: recovering a locked-out account from the
//! host (spec §2: "`kubeify admin reset` on the host recovers access").
//!
//! Whoever can run commands in the server container (root on the host)
//! already controls Kubeify, so this needs no other credential. It runs
//! against the database directly, in one transaction, audited as `system`
//! (`auth.admin_reset`):
//!
//! - issues a single-use password-reset token (1 hour) and prints the link
//!   (`{public URL}/reset-password#token=kbr_...`: the panel domain once
//!   one is set, else `server.public_base_url`);
//! - signs the user out everywhere (unless `--keep-sessions`);
//! - revokes every live API token of the user;
//! - clears the account's sign-in lockout;
//! - re-enables the account if it was disabled;
//! - re-enables password sign-in instance-wide if it was turned off;
//! - optionally removes TOTP and recovery codes (`--disable-2fa`) and
//!   passkeys (`--remove-passkeys`).

use kubeify_core::Error as CoreError;
use kubeify_db::auth::{self as db, UserTokenPurpose};
use kubeify_db::tenancy::{self, UserStatus};
use kubeify_db::{DbError, PgPool};
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;

use super::{paths, throttle, tokens};
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::config::Config;

/// What to reset.
#[derive(Debug, Clone, Default)]
pub struct ResetOptions {
    /// The account's email.
    pub email: String,
    /// Remove TOTP and recovery codes.
    pub disable_two_factor: bool,
    /// Remove every passkey.
    pub remove_passkeys: bool,
    /// Keep existing sessions.
    pub keep_sessions: bool,
}

/// The result (printed by the command; `--json` prints it as is).
#[derive(Debug, Clone, Serialize)]
pub struct ResetOutcome {
    /// User ID.
    pub user_id: String,
    /// Email.
    pub email: String,
    /// The reset link (on the panel domain once one is set, else on
    /// `server.public_base_url`; absent without either).
    pub reset_url: Option<String>,
    /// The single-use reset token (for `POST /api/v1/auth/password/reset`).
    pub reset_token: String,
    /// Token expiry (RFC 3339).
    pub expires_at: String,
    /// Sessions signed out.
    pub sessions_revoked: u64,
    /// API tokens revoked.
    pub tokens_revoked: u64,
    /// TOTP and recovery codes were removed.
    pub two_factor_disabled: bool,
    /// Passkeys removed.
    pub passkeys_removed: u64,
    /// The account was disabled and has been re-enabled.
    pub account_enabled: bool,
    /// Password sign-in was off instance-wide and has been re-enabled.
    pub password_sign_in_enabled: bool,
}

/// An instance admin (for `admin list-admins`).
#[derive(Debug, Clone, Serialize)]
pub struct AdminSummary {
    /// User ID.
    pub user_id: String,
    /// Email.
    pub email: String,
    /// Name.
    pub display_name: String,
}

/// Active instance admins.
pub async fn list_admins(pool: &PgPool) -> Result<Vec<AdminSummary>, DbError> {
    Ok(db::list_instance_admins(pool)
        .await?
        .into_iter()
        .map(|(id, email, display_name)| AdminSummary {
            user_id: id.to_string(),
            email,
            display_name,
        })
        .collect())
}

/// Runs the reset.
pub async fn admin_reset(
    pool: &PgPool,
    config: &Config,
    opts: &ResetOptions,
) -> Result<ResetOutcome, CoreError> {
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    let user = tenancy::find_user_by_email(&mut *tx, &opts.email)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "user",
            id: opts.email.clone(),
        })?;
    let (token, hash) = tokens::generate(tokens::PASSWORD_RESET)?;
    let expires_at = OffsetDateTime::now_utc() + super::RESET_TTL;
    db::issue_user_token(
        &mut tx,
        user.id,
        UserTokenPurpose::PasswordReset,
        &hash,
        None,
        expires_at,
    )
    .await?;
    let two_factor_disabled = if opts.disable_two_factor {
        db::delete_totp(&mut tx, user.id).await?
    } else {
        false
    };
    let passkeys_removed = if opts.remove_passkeys {
        db::delete_all_passkeys(&mut *tx, user.id).await?
    } else {
        0
    };
    let sessions_revoked = if opts.keep_sessions {
        0
    } else {
        db::revoke_user_sessions(&mut *tx, user.id, None, "admin_reset").await?
    };
    let tokens_revoked = db::revoke_user_api_tokens(&mut *tx, user.id).await?;
    db::clear_key(&mut *tx, &throttle::account_key(&user.email)).await?;
    db::clear_key(&mut *tx, &throttle::second_factor_key(user.id)).await?;
    let account_enabled = user.status == UserStatus::Disabled;
    if account_enabled {
        tenancy::set_user_status(&mut *tx, user.id, UserStatus::Active).await?;
    }
    let mut settings = db::get_settings(&mut *tx).await?;
    let password_sign_in_enabled = !settings.password_enabled;
    if password_sign_in_enabled {
        settings.password_enabled = true;
        db::update_settings(&mut *tx, &settings, None).await?;
    }
    audit::record_system(
        &mut tx,
        AuditEntry::new(
            "auth.admin_reset",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({
            "sessions_revoked": sessions_revoked,
            "tokens_revoked": tokens_revoked,
            "two_factor_disabled": two_factor_disabled,
            "passkeys_removed": passkeys_removed,
            "account_enabled": account_enabled,
            "password_sign_in_enabled": password_sign_in_enabled,
            "via": "kubeify-server admin reset",
        })),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    let reset_url = crate::public_url::read(pool, config)
        .await
        .map(|base| format!("{base}{}#token={}", paths::RESET_PASSWORD, token.expose()));
    Ok(ResetOutcome {
        user_id: user.id.to_string(),
        email: user.email,
        reset_url,
        reset_token: token.expose().to_owned(),
        expires_at: expires_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        sessions_revoked,
        tokens_revoked,
        two_factor_disabled,
        passkeys_removed,
        account_enabled,
        password_sign_in_enabled,
    })
}
