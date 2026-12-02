//! Transactional email templates: plain text plus simple, accessible HTML
//! (no images, no tracking, no external resources). Every interpolated
//! value is HTML-escaped.

use serde::{Deserialize, Serialize};

/// A rendered message body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedMail {
    /// Subject line.
    pub subject: String,
    /// Plain-text body.
    pub text: String,
    /// HTML body.
    pub html: String,
}

/// The messages Kubeify sends. Other components (auth, notifications)
/// render one of these and pass it to `MailService::enqueue`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Template {
    /// Invitation to join an org/project/environment.
    Invite {
        /// Who invited (display name or email).
        inviter: String,
        /// Org name.
        org_name: String,
        /// What is granted, e.g. `Maintainer on project "web"`.
        role_description: String,
        /// Acceptance link (contains the single-use token).
        accept_url: String,
        /// Human expiry, e.g. `7 days`.
        expires_in: String,
    },
    /// Confirm an email address.
    EmailVerification {
        /// Recipient name.
        name: String,
        /// Verification link.
        verify_url: String,
        /// Human expiry.
        expires_in: String,
    },
    /// Password reset.
    PasswordReset {
        /// Recipient name.
        name: String,
        /// Reset link.
        reset_url: String,
        /// Human expiry.
        expires_in: String,
    },
    /// Security alert: a new sign-in.
    NewSignIn {
        /// Recipient name.
        name: String,
        /// When (RFC 3339 / human).
        when: String,
        /// IP address.
        ip: String,
        /// Browser / client.
        user_agent: String,
        /// Where to review sessions.
        sessions_url: String,
    },
    /// Security alert: two-factor authentication was disabled.
    TwoFactorDisabled {
        /// Recipient name.
        name: String,
        /// When.
        when: String,
        /// Where to review security settings.
        security_url: String,
    },
    /// Security notice: a sign-in factor (authenticator app or passkey) was
    /// added to the account.
    SignInFactorAdded {
        /// Recipient name.
        name: String,
        /// What was added ("an authenticator app", "a passkey named ...").
        factor: String,
        /// When.
        when: String,
        /// Where to review security settings.
        security_url: String,
    },
    /// Security alert: an API token was created.
    ApiTokenCreated {
        /// Recipient name.
        name: String,
        /// Token name.
        token_name: String,
        /// When.
        when: String,
        /// Where to review tokens.
        tokens_url: String,
    },
    /// Security alert: repeated failed sign-ins (brute-force suspicion).
    BruteForceAlert {
        /// Recipient name.
        name: String,
        /// The account that was targeted (or a description).
        account: String,
        /// Client address of the last attempt.
        ip: String,
        /// Failed attempts.
        attempts: String,
        /// When.
        when: String,
        /// Where to review security settings or the audit log.
        security_url: String,
    },
    /// Mail settings test message.
    Test {
        /// Instance URL or name.
        instance: String,
    },
}

/// Escapes text for HTML element content and attribute values.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Builds both bodies from paragraphs and an optional call to action.
struct Body<'a> {
    heading: &'a str,
    paragraphs: Vec<String>,
    action: Option<(&'a str, &'a str)>,
    footer: &'a str,
}

impl Body<'_> {
    fn text(&self) -> String {
        let mut out = String::new();
        out.push_str(self.heading);
        out.push_str("\n\n");
        for p in &self.paragraphs {
            out.push_str(p);
            out.push_str("\n\n");
        }
        if let Some((label, url)) = self.action {
            out.push_str(label);
            out.push_str(":\n");
            out.push_str(url);
            out.push_str("\n\n");
        }
        out.push_str("-- \n");
        out.push_str(self.footer);
        out.push('\n');
        out
    }

    fn html(&self) -> String {
        let mut out = String::from(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width\"></head>\
             <body style=\"margin:0;padding:24px;background:#f6f7f9;color:#1c1f24;\
             font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;\
             font-size:15px;line-height:1.5\">\
             <div style=\"max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e3e6ea;\
             border-radius:8px;padding:28px\">",
        );
        out.push_str(&format!(
            "<h1 style=\"font-size:18px;margin:0 0 16px\">{}</h1>",
            escape_html(self.heading)
        ));
        for p in &self.paragraphs {
            out.push_str(&format!(
                "<p style=\"margin:0 0 14px\">{}</p>",
                escape_html(p)
            ));
        }
        if let Some((label, url)) = self.action {
            let url = escape_html(url);
            out.push_str(&format!(
                "<p style=\"margin:22px 0\"><a href=\"{url}\" style=\"display:inline-block;\
                 background:#2f5bea;color:#ffffff;text-decoration:none;padding:10px 18px;\
                 border-radius:6px\">{}</a></p>\
                 <p style=\"margin:0 0 14px;font-size:13px;color:#5b6270\">If the button does not \
                 work, copy this link into your browser:<br><span style=\"word-break:break-all\">{url}</span></p>",
                escape_html(label)
            ));
        }
        out.push_str(&format!(
            "<p style=\"margin:24px 0 0;font-size:13px;color:#5b6270\">{}</p></div></body></html>",
            escape_html(self.footer)
        ));
        out
    }
}

const IGNORE: &str = "If you did not expect this email, you can ignore it.";
const SECURITY: &str = "This is an automated security notice from Kubeify. If this was not you, review your account now and contact your administrator.";

impl Template {
    /// Stable template name (for logs and job metadata).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Invite { .. } => "invite",
            Self::EmailVerification { .. } => "email_verification",
            Self::PasswordReset { .. } => "password_reset",
            Self::NewSignIn { .. } => "new_sign_in",
            Self::TwoFactorDisabled { .. } => "two_factor_disabled",
            Self::SignInFactorAdded { .. } => "sign_in_factor_added",
            Self::ApiTokenCreated { .. } => "api_token_created",
            Self::BruteForceAlert { .. } => "brute_force_alert",
            Self::Test { .. } => "test",
        }
    }

    /// Renders subject, text and HTML.
    #[must_use]
    pub fn render(&self) -> RenderedMail {
        let (subject, body) = match self {
            Self::Invite {
                inviter,
                org_name,
                role_description,
                accept_url,
                expires_in,
            } => (
                format!("{inviter} invited you to {org_name} on Kubeify"),
                Body {
                    heading: "You have been invited to Kubeify",
                    paragraphs: vec![
                        format!("{inviter} invited you to join {org_name} as {role_description}."),
                        format!("This invitation can be used once and expires in {expires_in}."),
                    ],
                    action: Some(("Accept the invitation", accept_url)),
                    footer: IGNORE,
                },
            ),
            Self::EmailVerification {
                name,
                verify_url,
                expires_in,
            } => (
                "Confirm your email address".to_owned(),
                Body {
                    heading: "Confirm your email address",
                    paragraphs: vec![
                        format!("Hi {name}, please confirm this is your email address."),
                        format!("The link expires in {expires_in}."),
                    ],
                    action: Some(("Confirm email address", verify_url)),
                    footer: IGNORE,
                },
            ),
            Self::PasswordReset {
                name,
                reset_url,
                expires_in,
            } => (
                "Reset your Kubeify password".to_owned(),
                Body {
                    heading: "Reset your password",
                    paragraphs: vec![
                        format!(
                            "Hi {name}, someone asked to reset the password of your Kubeify account."
                        ),
                        format!(
                            "The link can be used once and expires in {expires_in}. Your password does not change until you choose a new one."
                        ),
                    ],
                    action: Some(("Choose a new password", reset_url)),
                    footer: "If you did not ask for this, ignore this email; your password stays the same.",
                },
            ),
            Self::NewSignIn {
                name,
                when,
                ip,
                user_agent,
                sessions_url,
            } => (
                "New sign-in to your Kubeify account".to_owned(),
                Body {
                    heading: "New sign-in",
                    paragraphs: vec![
                        format!("Hi {name}, your account was used to sign in."),
                        format!("When: {when}"),
                        format!("IP address: {ip}"),
                        format!("Device: {user_agent}"),
                    ],
                    action: Some(("Review active sessions", sessions_url)),
                    footer: SECURITY,
                },
            ),
            Self::TwoFactorDisabled {
                name,
                when,
                security_url,
            } => (
                "Two-factor authentication was disabled".to_owned(),
                Body {
                    heading: "Two-factor authentication disabled",
                    paragraphs: vec![
                        format!(
                            "Hi {name}, two-factor authentication was turned off for your account at {when}."
                        ),
                        "Your account is now protected by your password alone.".to_owned(),
                    ],
                    action: Some(("Review security settings", security_url)),
                    footer: SECURITY,
                },
            ),
            Self::SignInFactorAdded {
                name,
                factor,
                when,
                security_url,
            } => (
                "A new sign-in method was added to your account".to_owned(),
                Body {
                    heading: "New passkey or two-factor method added",
                    paragraphs: vec![
                        format!("Hi {name}, {factor} was added to your account at {when}."),
                        "It can now be used to sign in. If this was not you, remove it and change your password right away.".to_owned(),
                    ],
                    action: Some(("Review security settings", security_url)),
                    footer: SECURITY,
                },
            ),
            Self::ApiTokenCreated {
                name,
                token_name,
                when,
                tokens_url,
            } => (
                "A new API token was created".to_owned(),
                Body {
                    heading: "New API token",
                    paragraphs: vec![format!(
                        "Hi {name}, an API token named \u{201c}{token_name}\u{201d} was created for your account at {when}."
                    )],
                    action: Some(("Review API tokens", tokens_url)),
                    footer: SECURITY,
                },
            ),
            Self::BruteForceAlert {
                name,
                account,
                ip,
                attempts,
                when,
                security_url,
            } => (
                "Repeated failed sign-ins on Kubeify".to_owned(),
                Body {
                    heading: "Repeated failed sign-in attempts",
                    paragraphs: vec![
                        format!(
                            "Hi {name}, there were {attempts} failed sign-in attempts for {account}. Further attempts are temporarily blocked."
                        ),
                        format!("Last attempt: {when} from {ip}"),
                        "If this was not you, make sure the password is strong and two-factor authentication is on.".to_owned(),
                    ],
                    action: Some(("Review security", security_url)),
                    footer: SECURITY,
                },
            ),
            Self::Test { instance } => (
                "Kubeify test email".to_owned(),
                Body {
                    heading: "Mail delivery works",
                    paragraphs: vec![format!(
                        "This test message was sent from {instance} to confirm the mail settings."
                    )],
                    action: None,
                    footer: "You received this because an administrator sent a test email.",
                },
            ),
        };
        RenderedMail {
            subject: sanitize_subject(&subject),
            text: body.text(),
            html: body.html(),
        }
    }
}

/// Removes line breaks (header injection) and bounds the length.
fn sanitize_subject(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Template> {
        vec![
            Template::Invite {
                inviter: "Ada <script>".into(),
                org_name: "Acme".into(),
                role_description: "Admin".into(),
                accept_url: "https://k.example/invite?t=a&b=\"c\"".into(),
                expires_in: "7 days".into(),
            },
            Template::EmailVerification {
                name: "Ada".into(),
                verify_url: "https://k/v".into(),
                expires_in: "1 day".into(),
            },
            Template::PasswordReset {
                name: "Ada".into(),
                reset_url: "https://k/r".into(),
                expires_in: "1 hour".into(),
            },
            Template::NewSignIn {
                name: "Ada".into(),
                when: "now".into(),
                ip: "192.0.2.1".into(),
                user_agent: "Firefox".into(),
                sessions_url: "https://k/s".into(),
            },
            Template::TwoFactorDisabled {
                name: "Ada".into(),
                when: "now".into(),
                security_url: "https://k/sec".into(),
            },
            Template::SignInFactorAdded {
                name: "Ada".into(),
                factor: "a passkey named \"Laptop\"".into(),
                when: "now".into(),
                security_url: "https://k/sec".into(),
            },
            Template::ApiTokenCreated {
                name: "Ada".into(),
                token_name: "ci".into(),
                when: "now".into(),
                tokens_url: "https://k/t".into(),
            },
            Template::BruteForceAlert {
                name: "Ada".into(),
                account: "ada@example.com".into(),
                ip: "192.0.2.1".into(),
                attempts: "5".into(),
                when: "now".into(),
                security_url: "https://k/sec".into(),
            },
            Template::Test {
                instance: "kubeify".into(),
            },
        ]
    }

    #[test]
    fn every_template_renders_text_and_html() {
        for t in all() {
            let r = t.render();
            assert!(
                !r.subject.is_empty() && !r.subject.contains('\n'),
                "{}",
                t.name()
            );
            assert!(r.text.ends_with('\n'));
            assert!(r.html.starts_with("<!doctype html>"));
            assert!(!r.html.contains("<script>"), "{}", t.name());
        }
    }

    #[test]
    fn values_are_escaped_and_links_present() {
        let r = all()[0].render();
        assert!(r.html.contains("Ada &lt;script&gt;"));
        assert!(
            r.html
                .contains("https://k.example/invite?t=a&amp;b=&quot;c&quot;")
        );
        assert!(r.text.contains("https://k.example/invite?t=a&b=\"c\""));
    }

    #[test]
    fn subjects_cannot_inject_headers() {
        let t = Template::Invite {
            inviter: "x\r\nBcc: evil@example.com".into(),
            org_name: "o".into(),
            role_description: "r".into(),
            accept_url: "u".into(),
            expires_in: "e".into(),
        };
        assert!(!t.render().subject.contains('\n'));
    }
}
