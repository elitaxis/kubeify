//! `auth.account_mail`: password reset and verification mails requested
//! by anonymous clients (`POST /auth/password/forgot`,
//! `POST /auth/email/resend`).
//!
//! Whether the address belongs to an account decides how much work a
//! request causes (a token, a rendered and sealed mail, an audit record),
//! and that work would show in the response time. So the request only
//! checks the send limits and queues this job, the same for every address;
//! the job looks the account up and does the rest.

use std::net::IpAddr;

use kubeify_db::auth::{self as db, UserTokenPurpose};
use kubeify_db::queue::{Job, JobContext, JobError, JobHandler};
use kubeify_db::tenancy::{self, UserStatus};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::auth::{self, paths, throttle, tokens};
use crate::error::ApiError;
use crate::mail::Template;
use crate::state::AppState;

/// Which mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountMail {
    /// A password reset link (active accounts).
    PasswordReset,
    /// An email verification link (active, unverified accounts).
    Verification,
}

impl AccountMail {
    /// The send limit it counts against.
    #[must_use]
    pub const fn send_kind(self) -> throttle::SendKind {
        match self {
            Self::PasswordReset => throttle::SendKind::PasswordReset,
            Self::Verification => throttle::SendKind::Verification,
        }
    }
}

/// Sends one account mail if the address belongs to an account that may
/// receive it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountMailJob {
    /// Which mail.
    pub mail: AccountMail,
    /// The address as requested (trimmed).
    pub email: String,
    /// The requesting client (for the audit record).
    pub ip: Option<IpAddr>,
    /// Its `User-Agent`.
    pub user_agent: Option<String>,
    /// The request ID.
    pub request_id: Option<String>,
}

impl Job for AccountMailJob {
    const KIND: &'static str = "auth.account_mail";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Handler for [`AccountMailJob`].
#[derive(Debug, Clone)]
pub struct AccountMailHandler {
    /// Server state.
    pub state: AppState,
}

fn retry(e: &ApiError) -> JobError {
    JobError::retryable(format!("{e:?}"))
}

impl JobHandler for AccountMailHandler {
    type Job = AccountMailJob;

    async fn handle(&self, job: AccountMailJob, _ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let meta = RequestMeta {
            ip: job.ip,
            user_agent: job.user_agent.clone(),
            request_id: job.request_id.clone(),
        };
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let Some(user) = tenancy::find_user_by_email(&mut *tx, &job.email).await? else {
            return Ok(());
        };
        let wanted = user.status == UserStatus::Active
            && (job.mail == AccountMail::PasswordReset || user.email_verified_at.is_none());
        if !wanted {
            return Ok(());
        }
        // The address's own limit (the request counted the client network).
        let Some(slot) = throttle::reserve_send(&mut tx, job.mail.send_kind(), &job.email, None)
            .await
            .map_err(|e| retry(&e))?
        else {
            return Ok(());
        };
        let mailed = match job.mail {
            AccountMail::Verification => crate::api::auth::send_verification(state, &mut tx, &user)
                .await
                .map_err(|e| retry(&e))?,
            AccountMail::PasswordReset => {
                let (token, hash) =
                    tokens::generate(tokens::PASSWORD_RESET).map_err(|e| retry(&e.into()))?;
                db::issue_user_token(
                    &mut tx,
                    user.id,
                    UserTokenPurpose::PasswordReset,
                    &hash,
                    None,
                    OffsetDateTime::now_utc() + auth::RESET_TTL,
                )
                .await?;
                let sent = auth::notify(
                    state,
                    &mut tx,
                    &user.email,
                    &Template::PasswordReset {
                        name: user.display_name.clone(),
                        reset_url: format!(
                            "{}#token={}",
                            auth::link(state, paths::RESET_PASSWORD),
                            token.expose()
                        ),
                        expires_in: auth::human_duration(auth::RESET_TTL),
                    },
                )
                .await
                .map_err(|e| retry(&e))?;
                audit::record(
                    &mut tx,
                    &auth::user_principal(user.id),
                    &user.email,
                    &meta,
                    AuditEntry::new(
                        "auth.password_reset_requested",
                        AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
                    )
                    .metadata(json!({"mailed": sent})),
                )
                .await?;
                sent
            }
        };
        // Counted once the mail is queued, in the same transaction.
        slot.count(&mut tx, mailed).await.map_err(|e| retry(&e))?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        Ok(())
    }
}
