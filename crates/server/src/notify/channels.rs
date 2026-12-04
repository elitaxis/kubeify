//! Channel kinds, their stored settings and credentials, validation and
//! sending.
//!
//! Credentials (Slack/Discord webhook URLs, the Telegram bot token, the
//! generic webhook's URL and signing secret) are stored only encrypted
//! (org data key, bound to the channel ID) and never returned by the API.
//! What may be shown lives in `config`: the email address, the Telegram
//! chat ID, the receiving host.

use std::fmt;

use kubeify_core::{OrgId, SecretString};
use kubeify_db::notify::{Channel, StoredEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::format::{self, Message};
use super::net::{self, SendError, Target};
use super::sign;
use crate::mail::MailError;
use crate::secrets::{CryptoError, SecretContext};
use crate::state::AppState;

/// Keyring purpose of channel credentials.
pub const SECRET_PURPOSE: &str = "notify.channel";

/// A kind of channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotificationChannelKind)]
pub enum ChannelKind {
    /// Email to one address (a person or a team list) through the
    /// instance's mail provider.
    Email,
    /// A Slack incoming webhook.
    Slack,
    /// A Discord webhook.
    Discord,
    /// A Telegram bot and chat.
    Telegram,
    /// A generic HTTPS webhook with signed payloads.
    Webhook,
}

impl ChannelKind {
    /// Wire/database form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
            Self::Webhook => "webhook",
        }
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "email" => Self::Email,
            "slack" => Self::Slack,
            "discord" => Self::Discord,
            "telegram" => Self::Telegram,
            "webhook" => Self::Webhook,
            _ => return None,
        })
    }
}

impl fmt::Display for ChannelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decrypted credentials of a channel. Zeroized on drop; `Debug` hides
/// them.
#[derive(Default, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Credentials {
    /// Slack/Discord/generic webhook URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Telegram bot token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_token: Option<String>,
    /// Generic webhook signing secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("url", &self.url.as_ref().map(|_| "[redacted]"))
            .field("bot_token", &self.bot_token.as_ref().map(|_| "[redacted]"))
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

fn context(org: Uuid, channel: Uuid) -> SecretContext {
    SecretContext::org(OrgId::from_uuid(org), SECRET_PURPOSE).for_object(channel)
}

/// Encrypts credentials for a channel.
///
/// # Errors
///
/// Encryption failed (no master key, database).
pub async fn seal(
    state: &AppState,
    org: Uuid,
    channel: Uuid,
    c: &Credentials,
) -> Result<Option<Vec<u8>>, CryptoError> {
    if c.url.is_none() && c.bot_token.is_none() && c.signing_secret.is_none() {
        return Ok(None);
    }
    let json = zeroize::Zeroizing::new(serde_json::to_vec(c).unwrap_or_default());
    state
        .keyring
        .encrypt(&context(org, channel), &json)
        .await
        .map(Some)
}

/// Decrypts a channel's credentials (none stored: empty).
///
/// # Errors
///
/// Decryption failed.
pub async fn open(state: &AppState, ch: &Channel) -> Result<Credentials, CryptoError> {
    let Some(ct) = &ch.secret else {
        return Ok(Credentials::default());
    };
    let plain = state
        .keyring
        .decrypt(&context(ch.org_id, ch.id), ct)
        .await?;
    Ok(serde_json::from_slice(plain.expose()).unwrap_or_default())
}

/// Input for a channel's settings (create, or the changed fields of an
/// update). Credentials are write-only.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = NotificationChannelSettings)]
pub struct ChannelSettingsInput {
    /// Email: the address messages go to.
    #[serde(default)]
    pub address: Option<String>,
    /// Slack/Discord: the webhook URL (a credential: stored encrypted,
    /// never returned).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub webhook_url: Option<SecretString>,
    /// Telegram: the bot token from @BotFather (stored encrypted, never
    /// returned).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub bot_token: Option<SecretString>,
    /// Telegram: the chat ID (a number, or `@channelname`).
    #[serde(default)]
    pub chat_id: Option<String>,
    /// Generic webhook: the receiver URL (stored encrypted, never
    /// returned).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub url: Option<SecretString>,
    /// Generic webhook: a signing secret of your own (at least 24
    /// characters). Omit it on create to have Kubeify generate one (shown
    /// once).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub signing_secret: Option<SecretString>,
}

/// A validation failure on one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldProblem {
    /// Field.
    pub field: &'static str,
    /// Code.
    pub code: &'static str,
    /// Message.
    pub message: String,
}

fn problem(field: &'static str, code: &'static str, message: impl Into<String>) -> FieldProblem {
    FieldProblem {
        field,
        code,
        message: message.into(),
    }
}

/// Whether a Telegram bot token looks like one (`<digits>:<35+ chars>`).
#[must_use]
pub fn valid_bot_token(t: &str) -> bool {
    let Some((id, rest)) = t.split_once(':') else {
        return false;
    };
    !id.is_empty()
        && id.len() <= 20
        && id.bytes().all(|b| b.is_ascii_digit())
        && (30..=100).contains(&rest.len())
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether a Telegram chat ID looks like one (`-100123`, `@channel`).
#[must_use]
pub fn valid_chat_id(c: &str) -> bool {
    if let Some(name) = c.strip_prefix('@') {
        return (5..=32).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    let digits = c.strip_prefix('-').unwrap_or(c);
    !digits.is_empty() && digits.len() <= 20 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Merges `input` into the stored `config` and `creds` of a channel of
/// `kind` and validates the result. `creating`: every required field must
/// be present. Returns a newly generated signing secret (to show once).
///
/// # Errors
///
/// The field problems.
pub fn apply(
    kind: ChannelKind,
    input: &ChannelSettingsInput,
    config: &mut serde_json::Map<String, Value>,
    creds: &mut Credentials,
    creating: bool,
    official_only: bool,
) -> Result<Option<String>, Vec<FieldProblem>> {
    let mut errors = Vec::new();
    let mut generated = None;
    let foreign: &[(&'static str, bool)] = &[
        (
            "address",
            input.address.is_some() && kind != ChannelKind::Email,
        ),
        (
            "webhook_url",
            input.webhook_url.is_some()
                && !matches!(kind, ChannelKind::Slack | ChannelKind::Discord),
        ),
        (
            "bot_token",
            input.bot_token.is_some() && kind != ChannelKind::Telegram,
        ),
        (
            "chat_id",
            input.chat_id.is_some() && kind != ChannelKind::Telegram,
        ),
        ("url", input.url.is_some() && kind != ChannelKind::Webhook),
        (
            "signing_secret",
            input.signing_secret.is_some() && kind != ChannelKind::Webhook,
        ),
    ];
    for (field, bad) in foreign {
        if *bad {
            errors.push(problem(
                field,
                "not_applicable",
                format!("a {kind} channel has no {}", field.replace('_', " ")),
            ));
        }
    }
    match kind {
        ChannelKind::Email => match &input.address {
            Some(a) => match crate::mail::parse_email(a) {
                Ok(a) => {
                    config.insert("address".into(), json!(a));
                }
                Err(_) => errors.push(problem(
                    "address",
                    "invalid_email",
                    "not a valid email address",
                )),
            },
            None if creating => errors.push(problem(
                "address",
                "required",
                "an email address is required",
            )),
            None => {}
        },
        ChannelKind::Slack | ChannelKind::Discord => match &input.webhook_url {
            Some(u) => {
                let target = if kind == ChannelKind::Slack {
                    Target::Slack
                } else {
                    Target::Discord
                };
                match net::check_url(u.expose(), target, official_only) {
                    Ok(parsed) => {
                        config.insert("host".into(), json!(parsed.host_str().unwrap_or_default()));
                        creds.url = Some(parsed.to_string());
                    }
                    Err(m) => errors.push(problem("webhook_url", "invalid_url", m)),
                }
            }
            None if creating => {
                errors.push(problem(
                    "webhook_url",
                    "required",
                    "the webhook URL is required",
                ));
            }
            None => {}
        },
        ChannelKind::Telegram => {
            match &input.bot_token {
                Some(t) if valid_bot_token(t.expose().trim()) => {
                    creds.bot_token = Some(t.expose().trim().to_owned());
                }
                Some(_) => errors.push(problem(
                    "bot_token",
                    "invalid_token",
                    "not a Telegram bot token (it looks like 123456789:AA...)",
                )),
                None if creating => {
                    errors.push(problem(
                        "bot_token",
                        "required",
                        "the bot token is required",
                    ));
                }
                None => {}
            }
            match &input.chat_id {
                Some(c) if valid_chat_id(c.trim()) => {
                    config.insert("chat_id".into(), json!(c.trim()));
                }
                Some(_) => errors.push(problem(
                    "chat_id",
                    "invalid_chat_id",
                    "a chat ID is a number (like -1001234567890) or @channelname",
                )),
                None if creating => {
                    errors.push(problem("chat_id", "required", "the chat ID is required"))
                }
                None => {}
            }
        }
        ChannelKind::Webhook => {
            match &input.url {
                Some(u) => match net::check_url(u.expose(), Target::Webhook, official_only) {
                    Ok(parsed) => {
                        config.insert("host".into(), json!(parsed.host_str().unwrap_or_default()));
                        creds.url = Some(parsed.to_string());
                    }
                    Err(m) => errors.push(problem("url", "invalid_url", m)),
                },
                None if creating => errors.push(problem("url", "required", "the URL is required")),
                None => {}
            }
            match &input.signing_secret {
                Some(s) if (24..=256).contains(&s.expose().len()) => {
                    creds.signing_secret = Some(s.expose().to_owned());
                }
                Some(_) => errors.push(problem(
                    "signing_secret",
                    "invalid_secret",
                    "use 24 to 256 characters (or leave it out to have one generated)",
                )),
                None if creating => match sign::generate_secret() {
                    Ok(s) => {
                        creds.signing_secret = Some(s.clone());
                        generated = Some(s);
                    }
                    Err(_) => errors.push(problem(
                        "signing_secret",
                        "unavailable",
                        "cannot generate a secret right now; try again",
                    )),
                },
                None => {}
            }
        }
    }
    if errors.is_empty() {
        Ok(generated)
    } else {
        Err(errors)
    }
}

/// The test event sent by "Send test".
#[must_use]
pub fn test_event(org: Uuid, actor: &str) -> StoredEvent {
    StoredEvent {
        id: Uuid::now_v7(),
        version: super::event::VERSION,
        kind: "notification.test".to_owned(),
        severity: "info".to_owned(),
        org_id: Some(org),
        project_id: None,
        environment_id: None,
        resource_id: None,
        server_id: None,
        subject_user_id: None,
        actor: Some(actor.to_owned()),
        title: "Test notification from Kubeify".to_owned(),
        detail: Some(format!(
            "{actor} sent this to check the channel. No action is needed."
        )),
        link: Some("/settings/notifications".to_owned()),
        metadata: json!({}),
        coalesce_key: None,
        occurred_at: OffsetDateTime::now_utc(),
        dispatched_at: None,
    }
}

/// Sends one message on a channel.
///
/// # Errors
///
/// See [`SendError`] (never contains credentials).
pub async fn send(
    state: &AppState,
    ch: &Channel,
    creds: &Credentials,
    ev: &StoredEvent,
    msg: &Message,
) -> Result<(), SendError> {
    let official_only = state.config.notifications.official_hosts_only;
    let kind = ChannelKind::parse(&ch.kind)
        .ok_or_else(|| SendError::permanent(format!("unknown channel kind '{}'", ch.kind)))?;
    match kind {
        ChannelKind::Email => {
            let to = ch
                .config
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| SendError::permanent("the channel has no address"))?;
            send_email(state, to, msg).await
        }
        ChannelKind::Slack | ChannelKind::Discord => {
            let raw = creds
                .url
                .as_deref()
                .ok_or_else(|| SendError::permanent("the channel has no webhook URL"))?;
            let target = if kind == ChannelKind::Slack {
                Target::Slack
            } else {
                Target::Discord
            };
            let url = net::check_url(raw, target, official_only).map_err(SendError::Permanent)?;
            let body = if kind == ChannelKind::Slack {
                format::slack(msg)
            } else {
                format::discord(msg)
            };
            net::post_json(
                state,
                &url,
                &[],
                serde_json::to_vec(&body).unwrap_or_default(),
            )
            .await
        }
        ChannelKind::Telegram => {
            let token = creds
                .bot_token
                .as_deref()
                .ok_or_else(|| SendError::permanent("the channel has no bot token"))?;
            let chat = ch
                .config
                .get("chat_id")
                .and_then(Value::as_str)
                .ok_or_else(|| SendError::permanent("the channel has no chat ID"))?;
            let base = state
                .config
                .notifications
                .telegram_api_base
                .trim_end_matches('/');
            let url = url::Url::parse(&format!("{base}/bot{token}/sendMessage"))
                .map_err(|_| SendError::permanent("the Telegram API address is not valid"))?;
            let body = format::telegram(msg, chat);
            net::post_json(
                state,
                &url,
                &[],
                serde_json::to_vec(&body).unwrap_or_default(),
            )
            .await
        }
        ChannelKind::Webhook => {
            let raw = creds
                .url
                .as_deref()
                .ok_or_else(|| SendError::permanent("the channel has no URL"))?;
            let secret = creds
                .signing_secret
                .as_deref()
                .ok_or_else(|| SendError::permanent("the channel has no signing secret"))?;
            let url = net::check_url(raw, Target::Webhook, official_only)
                .map_err(SendError::Permanent)?;
            let body = serde_json::to_vec(&format::webhook_payload(ev, msg)).unwrap_or_default();
            let ts = OffsetDateTime::now_utc().unix_timestamp();
            let headers = [
                ("x-kubeify-event", ev.kind.clone()),
                ("x-kubeify-delivery", msg.delivery_id.clone()),
                ("x-kubeify-timestamp", ts.to_string()),
                (sign::HEADER, sign::signature_header(secret, ts, &body)),
            ];
            net::post_json(state, &url, &headers, body).await
        }
    }
}

/// Emails `msg` to `to` now.
///
/// # Errors
///
/// Mail not configured or the provider failed.
pub async fn send_email(state: &AppState, to: &str, msg: &Message) -> Result<(), SendError> {
    match state.mail.send_now(to, format::email(msg)).await {
        Ok(()) => Ok(()),
        Err(MailError::Transient(m)) => Err(SendError::transient(m)),
        Err(MailError::NotConfigured) => Err(SendError::permanent(
            "mail is not configured; an instance admin must set up a mail provider",
        )),
        Err(MailError::Db(e)) => Err(SendError::transient(e.to_string())),
        Err(e) => Err(SendError::permanent(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> ChannelSettingsInput {
        ChannelSettingsInput::default()
    }

    #[test]
    fn telegram_ids() {
        assert!(valid_bot_token(
            "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
        ));
        assert!(!valid_bot_token("123456789"));
        assert!(!valid_bot_token("abc:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"));
        assert!(!valid_bot_token("1:short"));
        assert!(!valid_bot_token(
            "1:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/../x"
        ));
        assert!(
            valid_chat_id("-1001234567890") && valid_chat_id("42") && valid_chat_id("@my_channel")
        );
        assert!(
            !valid_chat_id("")
                && !valid_chat_id("@ab")
                && !valid_chat_id("12a")
                && !valid_chat_id("-")
        );
    }

    #[test]
    fn create_requires_fields_and_generates_a_secret() {
        let mut cfg = serde_json::Map::new();
        let mut creds = Credentials::default();
        let errs = apply(
            ChannelKind::Webhook,
            &input(),
            &mut cfg,
            &mut creds,
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(errs.iter().map(|e| e.field).collect::<Vec<_>>(), ["url"]);

        let mut cfg = serde_json::Map::new();
        let mut creds = Credentials::default();
        let i = ChannelSettingsInput {
            url: Some(SecretString::new("https://hooks.example.com/kubeify?key=1")),
            ..input()
        };
        let secret = apply(ChannelKind::Webhook, &i, &mut cfg, &mut creds, true, true)
            .unwrap()
            .unwrap();
        assert!(secret.starts_with("whsec_"));
        assert_eq!(creds.signing_secret.as_deref(), Some(secret.as_str()));
        assert_eq!(cfg["host"], "hooks.example.com");
        assert!(
            !serde_json::to_string(&cfg).unwrap().contains("key=1"),
            "the URL stays secret"
        );
    }

    #[test]
    fn fields_of_other_kinds_are_refused() {
        let i = ChannelSettingsInput {
            address: Some("a@example.com".into()),
            chat_id: Some("1".into()),
            ..input()
        };
        let errs = apply(
            ChannelKind::Slack,
            &i,
            &mut serde_json::Map::new(),
            &mut Credentials::default(),
            false,
            true,
        )
        .unwrap_err();
        let fields: Vec<_> = errs.iter().map(|e| e.field).collect();
        assert_eq!(fields, ["address", "chat_id"]);
    }

    #[test]
    fn slack_must_be_official_by_default() {
        let i = ChannelSettingsInput {
            webhook_url: Some(SecretString::new("https://169.254.169.254/services/x")),
            ..input()
        };
        let mut c = Credentials::default();
        assert!(
            apply(
                ChannelKind::Slack,
                &i,
                &mut serde_json::Map::new(),
                &mut c,
                true,
                true
            )
            .is_err()
        );
        assert!(c.url.is_none());
    }

    #[test]
    fn credentials_debug_hides_values() {
        let c = Credentials {
            url: Some("https://hooks.slack.com/services/SECRET".into()),
            bot_token: Some("1:SECRET".into()),
            signing_secret: Some("whsec_SECRET".into()),
        };
        assert!(!format!("{c:?}").contains("SECRET"));
    }
}
