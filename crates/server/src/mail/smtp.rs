//! SMTP delivery with `lettre` (implicit TLS, mandatory STARTTLS, or
//! plaintext to a local relay).

use std::net::IpAddr;

use async_trait::async_trait;
use kubeify_core::SecretString;
use lettre::message::{Mailbox as LettreMailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::{MailError, MailProvider, OutgoingMail, SEND_TIMEOUT, SmtpSecurity, SmtpSettings};

/// Delivers through an SMTP server.
pub struct SmtpProvider {
    settings: SmtpSettings,
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl std::fmt::Debug for SmtpProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpProvider")
            .field("host", &self.settings.host)
            .field("port", &self.settings.port)
            .field("security", &self.settings.security)
            .finish_non_exhaustive()
    }
}

/// Whether plaintext SMTP is acceptable for `host`: loopback/private IPs
/// and `localhost` only.
#[must_use]
pub fn plaintext_allowed(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => matches!(
            crate::config::classify_bind(ip),
            crate::config::BindScope::Private
        ),
        Err(_) => false,
    }
}

impl SmtpProvider {
    /// Builds the transport (no connection yet).
    pub fn new(settings: SmtpSettings, password: Option<SecretString>) -> Result<Self, MailError> {
        let host = settings.host.trim().to_owned();
        let builder = match settings.security {
            SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&host)
                .map_err(|e| MailError::Invalid(format!("SMTP TLS setup: {e}")))?,
            SmtpSecurity::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
                    .map_err(|e| MailError::Invalid(format!("SMTP STARTTLS setup: {e}")))?
            }
            SmtpSecurity::None => {
                if !plaintext_allowed(&host) {
                    return Err(MailError::Invalid(
                        "unencrypted SMTP is only allowed to localhost or private addresses"
                            .to_owned(),
                    ));
                }
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&host)
            }
        };
        let mut builder = builder.port(settings.port).timeout(Some(SEND_TIMEOUT));
        if let Some(user) = settings.username.as_deref().filter(|u| !u.is_empty()) {
            let pw = password
                .as_ref()
                .map(|p| p.expose().to_owned())
                .unwrap_or_default();
            builder = builder.credentials(Credentials::new(user.to_owned(), pw));
        }
        Ok(Self {
            settings,
            transport: builder.build(),
        })
    }
}

fn mailbox(name: &str, address: &str) -> Result<LettreMailbox, MailError> {
    let address = address
        .parse()
        .map_err(|_| MailError::Invalid(format!("'{address}' is not a valid email address")))?;
    Ok(LettreMailbox::new(
        (!name.is_empty()).then(|| name.to_owned()),
        address,
    ))
}

fn classify(e: &lettre::transport::smtp::Error) -> MailError {
    let msg = e.to_string();
    if e.is_permanent() {
        MailError::Permanent(msg)
    } else {
        // Transient replies, timeouts, connection and TLS errors: retry.
        MailError::Transient(msg)
    }
}

#[async_trait]
impl MailProvider for SmtpProvider {
    async fn send(&self, mail: &OutgoingMail) -> Result<(), MailError> {
        let message = Message::builder()
            .from(mailbox(&mail.from.name, &mail.from.address)?)
            .to(mailbox("", &mail.to)?)
            .subject(mail.subject.clone())
            .multipart(MultiPart::alternative_plain_html(
                mail.text.clone(),
                mail.html.clone(),
            ))
            .map_err(|e| MailError::Invalid(e.to_string()))?;
        self.transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| classify(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_only_to_local_relays() {
        for ok in [
            "localhost",
            "127.0.0.1",
            "10.1.2.3",
            "[::1]",
            "192.168.0.10",
        ] {
            assert!(plaintext_allowed(ok), "{ok}");
        }
        for bad in ["smtp.example.com", "8.8.8.8", "0.0.0.0"] {
            assert!(!plaintext_allowed(bad), "{bad}");
        }
        let s = SmtpSettings {
            host: "smtp.example.com".into(),
            port: 25,
            security: SmtpSecurity::None,
            username: None,
        };
        assert!(SmtpProvider::new(s, None).is_err());
    }

    #[test]
    fn tls_modes_build() {
        for security in [SmtpSecurity::Tls, SmtpSecurity::Starttls] {
            let s = SmtpSettings {
                host: "smtp.example.com".into(),
                port: 465,
                security,
                username: Some("u".into()),
            };
            assert!(SmtpProvider::new(s, Some(SecretString::new("p"))).is_ok());
        }
    }
}
