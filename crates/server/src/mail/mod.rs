//! Outgoing mail (spec §3): a pluggable [`MailProvider`] with SMTP and
//! Resend implementations, configured by instance admins (credentials
//! envelope-encrypted with the instance data key), a small template set,
//! and delivery through the durable job queue (`mail.send`, retried with
//! backoff).
//!
//! Queued messages are encrypted in the job payload too (they may contain
//! single-use links), so the `jobs` table never holds them in plaintext.

mod resend;
mod smtp;
pub mod templates;

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use kubeify_core::{JobId, SecretString, UserId};
use kubeify_db::PgPool;
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler, JobQueue};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;
use uuid::Uuid;

pub use resend::{RESEND_API_BASE, ResendProvider};
pub use smtp::{SmtpProvider, plaintext_allowed as smtp_plaintext_allowed};
pub use templates::{RenderedMail, Template};

use crate::secrets::{CryptoError, Keyring, SecretContext};

/// Timeout for one delivery attempt.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(30);

const PROVIDER_SECRET: &str = "mail.provider_secret";
const QUEUED_MESSAGE: &str = "mail.queued_message";

/// A sender or recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mailbox {
    /// Display name (may be empty).
    pub name: String,
    /// Address.
    pub address: String,
}

impl fmt::Display for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.name.is_empty() {
            f.write_str(&self.address)
        } else {
            let name = self.name.replace(['"', '\\', '\r', '\n'], "");
            write!(f, "\"{name}\" <{}>", self.address)
        }
    }
}

/// One message to deliver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingMail {
    /// Sender.
    pub from: Mailbox,
    /// Recipient address.
    pub to: String,
    /// Subject.
    pub subject: String,
    /// Plain-text body.
    pub text: String,
    /// HTML body.
    pub html: String,
    /// Deduplicates retries at providers that support it (Resend).
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Delivery failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MailError {
    /// No provider is configured.
    #[error("mail is not configured")]
    NotConfigured,
    /// Invalid address or message.
    #[error("invalid message: {0}")]
    Invalid(String),
    /// Temporary failure; retry later.
    #[error("temporary delivery failure: {0}")]
    Transient(String),
    /// Permanent failure (rejected recipient, bad credentials, ...).
    #[error("delivery failed: {0}")]
    Permanent(String),
    /// Decrypting the provider secret failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Database error.
    #[error(transparent)]
    Db(#[from] kubeify_db::DbError),
}

impl From<MailError> for kubeify_core::Error {
    fn from(e: MailError) -> Self {
        match e {
            MailError::NotConfigured => Self::PreconditionFailed(
                "mail is not configured; an instance admin must set up a mail provider first"
                    .to_owned(),
            ),
            MailError::Invalid(m) => Self::InvalidInput(vec![kubeify_core::FieldError {
                field: "to".to_owned(),
                code: "invalid_email".to_owned(),
                message: m,
            }]),
            MailError::Transient(m) | MailError::Permanent(m) => {
                Self::Unavailable(format!("the mail provider rejected the message: {m}"))
            }
            MailError::Crypto(c) => c.into(),
            MailError::Db(d) => d.into(),
        }
    }
}

/// Something that delivers mail.
#[async_trait]
pub trait MailProvider: Send + Sync + fmt::Debug {
    /// Delivers one message.
    async fn send(&self, mail: &OutgoingMail) -> Result<(), MailError>;
}

/// SMTP transport security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Implicit TLS from the first byte (usually port 465).
    Tls,
    /// Plaintext, then mandatory STARTTLS (usually port 587).
    Starttls,
    /// No encryption. Only allowed for relays on loopback or private
    /// addresses (e.g. a local MTA).
    None,
}

/// Non-secret SMTP settings (stored as JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SmtpSettings {
    /// Server host name or IP.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Transport security.
    pub security: SmtpSecurity,
    /// Username (no authentication when absent).
    #[serde(default)]
    pub username: Option<String>,
}

/// A provider with its secret.
#[derive(Debug, Clone)]
pub enum ProviderConfig {
    /// SMTP.
    Smtp {
        /// Settings.
        settings: SmtpSettings,
        /// Password, if authenticating.
        password: Option<SecretString>,
    },
    /// Resend.
    Resend {
        /// API key.
        api_key: SecretString,
    },
}

/// The complete decrypted mail configuration.
#[derive(Debug, Clone)]
pub struct MailConfig {
    /// Sender.
    pub from: Mailbox,
    /// Provider.
    pub provider: ProviderConfig,
}

impl MailConfig {
    /// Builds the provider.
    pub fn build(&self, resend_base: &str) -> Result<Box<dyn MailProvider>, MailError> {
        Ok(match &self.provider {
            ProviderConfig::Smtp { settings, password } => {
                Box::new(SmtpProvider::new(settings.clone(), password.clone())?)
            }
            ProviderConfig::Resend { api_key } => {
                Box::new(ResendProvider::new(api_key.clone(), resend_base)?)
            }
        })
    }
}

/// Parses and normalizes an email address (`lettre` RFC 5322 rules,
/// at most 254 characters).
pub fn parse_email(s: &str) -> Result<String, MailError> {
    let s = s.trim();
    if s.len() > 254 || s.chars().any(char::is_control) {
        return Err(MailError::Invalid(format!(
            "'{}' is not a valid email address",
            s.chars().take(64).collect::<String>()
        )));
    }
    lettre::Address::from_str(s)
        .map(|a| a.to_string())
        .map_err(|_| MailError::Invalid(format!("'{s}' is not a valid email address")))
}

/// Reads and writes the mail configuration and sends mail. Cheap to clone.
#[derive(Debug, Clone)]
pub struct MailService {
    pool: PgPool,
    keyring: Keyring,
    queue: JobQueue,
    resend_base: String,
}

impl MailService {
    /// Creates the service.
    #[must_use]
    pub fn new(pool: PgPool, keyring: Keyring) -> Self {
        Self {
            queue: JobQueue::new(pool.clone()),
            pool,
            keyring,
            resend_base: RESEND_API_BASE.to_owned(),
        }
    }

    /// Overrides the Resend API base URL (tests).
    #[must_use]
    pub fn with_resend_base(mut self, base: impl Into<String>) -> Self {
        self.resend_base = base.into();
        self
    }

    /// The decrypted configuration, if any.
    pub async fn load(&self) -> Result<Option<MailConfig>, MailError> {
        let Some(stored) = kubeify_db::mail::get(&self.pool).await? else {
            return Ok(None);
        };
        let from = Mailbox {
            name: stored.from_name,
            address: stored.from_address,
        };
        let ctx = SecretContext::instance(PROVIDER_SECRET);
        let secret = match &stored.secret {
            Some(ct) => Some(self.keyring.decrypt_str(&ctx, ct).await?),
            None => None,
        };
        let provider = match stored.provider.as_str() {
            "smtp" => ProviderConfig::Smtp {
                settings: serde_json::from_value(stored.settings)
                    .map_err(|e| MailError::Invalid(format!("stored SMTP settings: {e}")))?,
                password: secret,
            },
            "resend" => ProviderConfig::Resend {
                api_key: secret.ok_or(MailError::NotConfigured)?,
            },
            other => {
                return Err(MailError::Invalid(format!(
                    "unknown mail provider '{other}'"
                )));
            }
        };
        Ok(Some(MailConfig { from, provider }))
    }

    /// Stores a configuration (secret encrypted) on `conn`.
    pub async fn save(
        &self,
        conn: &mut PgConnection,
        cfg: &MailConfig,
        by: Option<UserId>,
    ) -> Result<(), MailError> {
        let ctx = SecretContext::instance(PROVIDER_SECRET);
        let (provider, settings, secret) = match &cfg.provider {
            ProviderConfig::Smtp { settings, password } => (
                "smtp",
                serde_json::to_value(settings).map_err(|e| MailError::Invalid(e.to_string()))?,
                match password {
                    Some(p) => Some(self.keyring.encrypt_str(&ctx, p).await?),
                    None => None,
                },
            ),
            ProviderConfig::Resend { api_key } => (
                "resend",
                serde_json::json!({}),
                Some(self.keyring.encrypt_str(&ctx, api_key).await?),
            ),
        };
        kubeify_db::mail::put(
            conn,
            provider,
            &cfg.from.address,
            &cfg.from.name,
            &settings,
            secret.as_deref(),
            by,
        )
        .await?;
        Ok(())
    }

    /// Sends one message right away (test sends), bounded by
    /// [`SEND_TIMEOUT`].
    pub async fn send_now(&self, to: &str, rendered: RenderedMail) -> Result<(), MailError> {
        let cfg = self.load().await?.ok_or(MailError::NotConfigured)?;
        let mail = OutgoingMail {
            from: cfg.from.clone(),
            to: parse_email(to)?,
            subject: rendered.subject,
            text: rendered.text,
            html: rendered.html,
            idempotency_key: None,
        };
        let provider = cfg.build(&self.resend_base)?;
        match tokio::time::timeout(SEND_TIMEOUT, provider.send(&mail)).await {
            Ok(r) => r,
            Err(_) => Err(MailError::Transient("timed out".to_owned())),
        }
    }

    /// Queues `template` for `to` inside the caller's transaction (it is
    /// sent only if the transaction commits). Fails with
    /// [`MailError::NotConfigured`] when no provider is set up.
    pub async fn enqueue(
        &self,
        conn: &mut PgConnection,
        to: &str,
        template: &Template,
    ) -> Result<JobId, MailError> {
        if kubeify_db::mail::get(&mut *conn).await?.is_none() {
            return Err(MailError::NotConfigured);
        }
        let to = parse_email(to)?;
        let message_id = Uuid::now_v7();
        let rendered = template.render();
        let queued = QueuedMessage {
            to,
            subject: rendered.subject,
            text: rendered.text,
            html: rendered.html,
        };
        let plaintext =
            serde_json::to_vec(&queued).map_err(|e| MailError::Invalid(e.to_string()))?;
        let ctx = SecretContext::instance(QUEUED_MESSAGE).for_object(message_id);
        let sealed = self.keyring.encrypt(&ctx, &plaintext).await?;
        let job = SendMailJob {
            message_id,
            template: template.name().to_owned(),
            sealed: base64::engine::general_purpose::STANDARD.encode(sealed),
        };
        let enqueued = self
            .queue
            .enqueue_in(conn, &job, EnqueueOptions::new())
            .await?;
        Ok(enqueued.id())
    }

    async fn deliver(&self, job: &SendMailJob) -> Result<(), MailError> {
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(&job.sealed)
            .map_err(|_| MailError::Invalid("corrupt queued message".to_owned()))?;
        let ctx = SecretContext::instance(QUEUED_MESSAGE).for_object(job.message_id);
        let plaintext = self.keyring.decrypt(&ctx, &sealed).await?;
        let queued: QueuedMessage = serde_json::from_slice(plaintext.expose())
            .map_err(|_| MailError::Invalid("corrupt queued message".to_owned()))?;
        let cfg = self.load().await?.ok_or(MailError::NotConfigured)?;
        let mail = OutgoingMail {
            from: cfg.from.clone(),
            to: queued.to,
            subject: queued.subject,
            text: queued.text,
            html: queued.html,
            idempotency_key: Some(job.message_id.to_string()),
        };
        let provider = cfg.build(&self.resend_base)?;
        match tokio::time::timeout(SEND_TIMEOUT, provider.send(&mail)).await {
            Ok(r) => r,
            Err(_) => Err(MailError::Transient("timed out".to_owned())),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct QueuedMessage {
    to: String,
    subject: String,
    text: String,
    html: String,
}

/// Job: deliver one queued (encrypted) message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendMailJob {
    /// Message ID (binds the ciphertext; idempotency key at the provider).
    pub message_id: Uuid,
    /// Template name (for logs).
    pub template: String,
    /// Base64 ciphertext of the message.
    pub sealed: String,
}

impl Job for SendMailJob {
    const KIND: &'static str = "mail.send";
    const MAX_ATTEMPTS: u32 = 8;
}

/// Handler for [`SendMailJob`].
#[derive(Debug, Clone)]
pub struct SendMailHandler {
    /// The service.
    pub service: MailService,
}

impl JobHandler for SendMailHandler {
    type Job = SendMailJob;

    async fn handle(&self, job: SendMailJob, ctx: JobContext) -> Result<(), JobError> {
        ctx.check_cancelled()?;
        match self.service.deliver(&job).await {
            Ok(()) => {
                tracing::info!(template = %job.template, "mail delivered");
                Ok(())
            }
            Err(MailError::Transient(m)) => Err(JobError::retryable(m)),
            Err(MailError::Db(e)) => Err(JobError::retryable(e)),
            Err(e) => Err(JobError::permanent(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_parsing() {
        assert_eq!(parse_email(" a@example.com ").unwrap(), "a@example.com");
        for bad in [
            "",
            "no-at",
            "a@",
            "a@b\r\nBcc: x@y",
            &format!("{}@x.io", "a".repeat(260)),
        ] {
            assert!(parse_email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mailbox_display_strips_quotes() {
        let m = Mailbox {
            name: "Kube\"ify\r\n".into(),
            address: "a@b.c".into(),
        };
        assert_eq!(m.to_string(), "\"Kubeify\" <a@b.c>");
    }
}
