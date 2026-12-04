//! Resend (<https://resend.com>) delivery: a thin `reqwest` client for
//! `POST /emails`.

use async_trait::async_trait;
use kubeify_core::SecretString;
use serde::Serialize;

use super::{MailError, MailProvider, OutgoingMail, SEND_TIMEOUT};

/// Production API base URL.
pub const RESEND_API_BASE: &str = "https://api.resend.com";

/// Delivers through the Resend HTTP API.
pub struct ResendProvider {
    api_key: SecretString,
    base: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for ResendProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResendProvider")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct SendRequest<'a> {
    from: String,
    to: [&'a str; 1],
    subject: &'a str,
    html: &'a str,
    text: &'a str,
}

impl ResendProvider {
    /// Creates a client for `base` (normally [`RESEND_API_BASE`]).
    pub fn new(api_key: SecretString, base: &str) -> Result<Self, MailError> {
        let client = reqwest::Client::builder()
            .timeout(SEND_TIMEOUT)
            .user_agent(concat!("kubeify/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| MailError::Invalid(format!("HTTP client: {e}")))?;
        Ok(Self {
            api_key,
            base: base.trim_end_matches('/').to_owned(),
            client,
        })
    }
}

#[async_trait]
impl MailProvider for ResendProvider {
    async fn send(&self, mail: &OutgoingMail) -> Result<(), MailError> {
        let body = SendRequest {
            from: mail.from.to_string(),
            to: [&mail.to],
            subject: &mail.subject,
            html: &mail.html,
            text: &mail.text,
        };
        let mut req = self
            .client
            .post(format!("{}/emails", self.base))
            .bearer_auth(self.api_key.expose())
            .json(&body);
        if let Some(key) = &mail.idempotency_key {
            req = req.header("Idempotency-Key", key);
        }
        let resp = req.send().await.map_err(|e| {
            MailError::Transient(format!("cannot reach Resend: {}", e.without_url()))
        })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // Resend error bodies are `{"name": "...", "message": "..."}`; keep
        // only the message, bounded.
        let body = crate::outbound::read_prefix(resp, 16 * 1024).await;
        let detail = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_owned))
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect::<String>();
        let msg = format!("Resend returned {status}: {detail}");
        if status.as_u16() == 429 || status.is_server_error() {
            Err(MailError::Transient(msg))
        } else {
            Err(MailError::Permanent(msg))
        }
    }
}
