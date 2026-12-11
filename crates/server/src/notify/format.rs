//! Message formatting per channel: plain and short (title, detail, a link
//! to the dashboard), with each channel's escaping so event text (resource
//! names, error messages) can never inject formatting, links or mentions.

use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

use super::event::{Severity, info};
use crate::mail::RenderedMail;
use crate::mail::templates::escape_html;

/// What every channel renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Event ID.
    pub event_id: String,
    /// Delivery ID.
    pub delivery_id: String,
    /// Kind.
    pub kind: String,
    /// Kind label (`Deploy failed`).
    pub label: String,
    /// Severity.
    pub severity: Severity,
    /// Title.
    pub title: String,
    /// Detail.
    pub detail: Option<String>,
    /// Absolute dashboard URL.
    pub url: Option<String>,
    /// Similar events held back before this one.
    pub coalesced: i32,
    /// Other personal emails held back by the email rate limits since the
    /// person's last email (personal emails only).
    pub held_emails: i64,
}

impl Message {
    /// Builds the message of `ev` for one delivery. `base` is the
    /// dashboard's public URL (`AppState::public_base_url`: the panel
    /// domain once one is set, else `server.public_base_url`).
    #[must_use]
    pub fn of(
        ev: &kubeify_db::notify::StoredEvent,
        delivery_id: &str,
        coalesced: i32,
        base: Option<&str>,
    ) -> Self {
        let severity = Severity::parse(&ev.severity).unwrap_or(Severity::Info);
        Self {
            event_id: ev.id.to_string(),
            delivery_id: delivery_id.to_owned(),
            kind: ev.kind.clone(),
            label: info(&ev.kind).map_or_else(|| ev.kind.clone(), |k| k.label.to_owned()),
            severity,
            title: ev.title.clone(),
            detail: ev.detail.clone(),
            url: absolute_link(base, ev.link.as_deref()),
            coalesced,
            held_emails: 0,
        }
    }

    fn held_emails_line(&self) -> Option<String> {
        match self.held_emails {
            n if n <= 0 => None,
            1 => Some(
                "1 other notification email was held back (too many in a minute); your delivery log lists it.".to_owned(),
            ),
            n => Some(format!(
                "{n} other notification emails were held back (too many in a minute); your delivery log lists them."
            )),
        }
    }

    fn held_back(&self) -> Option<String> {
        match self.coalesced {
            0 => None,
            1 => Some("1 similar notification was held back before this one.".to_owned()),
            n => Some(format!(
                "{n} similar notifications were held back before this one."
            )),
        }
    }
}

/// `base` + `path`, only for an `http(s)` base and a dashboard path.
#[must_use]
pub fn absolute_link(base: Option<&str>, path: Option<&str>) -> Option<String> {
    let base = base?.trim_end_matches('/');
    let path = path?;
    if !(base.starts_with("https://") || base.starts_with("http://"))
        || !path.starts_with('/')
        || path.starts_with("//")
    {
        return None;
    }
    Some(format!("{base}{path}"))
}

fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::Info => "Info",
        Severity::Warning => "Warning",
        Severity::Error => "Error",
        Severity::Critical => "Critical",
    }
}

fn no_controls(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Slack `mrkdwn` text: `&`, `<` and `>` escaped (so no `<!channel>`,
/// `<@user>` or `<url|text>` can be injected).
#[must_use]
pub fn slack_escape(s: &str) -> String {
    no_controls(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Discord Markdown: punctuation escaped, `@` followed by a word joiner
/// (no mentions, also refused by `allowed_mentions`), no autolinks.
#[must_use]
pub fn discord_escape(s: &str) -> String {
    let mut out = String::new();
    for c in no_controls(s).chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '!' | '|' | '~'
            | ':' | '-' => {
                out.push('\\');
                out.push(c);
            }
            '@' => out.push_str("@\u{2060}"),
            _ => out.push(c),
        }
    }
    out
}

/// Telegram MarkdownV2: every reserved character escaped.
#[must_use]
pub fn telegram_escape(s: &str) -> String {
    let mut out = String::new();
    for c in no_controls(s).chars() {
        if "_*[]()~`>#+-=|{}.!\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A URL inside a MarkdownV2 link: only `)` and `\` need escaping.
fn telegram_url(u: &str) -> String {
    u.replace('\\', "\\\\").replace(')', "\\)")
}

/// Slack incoming-webhook body.
#[must_use]
pub fn slack(m: &Message) -> Value {
    let mut text = format!(
        "*{}* · {}\n{}",
        slack_escape(&m.label),
        severity_word(m.severity),
        slack_escape(&m.title)
    );
    if let Some(d) = &m.detail {
        text.push('\n');
        text.push_str(&slack_escape(&truncate(d, 1500)));
    }
    if let Some(h) = m.held_back() {
        text.push('\n');
        text.push_str(&format!("_{}_", slack_escape(&h)));
    }
    if let Some(u) = &m.url {
        // The URL is Kubeify's own; `|` and `>` would end the link early.
        text.push_str(&format!(
            "\n<{}|Open in Kubeify>",
            u.replace(['|', '>'], "")
        ));
    }
    json!({ "text": text, "unfurl_links": false, "unfurl_media": false })
}

/// Discord webhook body (mentions disabled, 2000 characters at most).
#[must_use]
pub fn discord(m: &Message) -> Value {
    let mut content = format!(
        "**{}** · {}\n{}",
        discord_escape(&m.label),
        severity_word(m.severity),
        discord_escape(&m.title)
    );
    if let Some(d) = &m.detail {
        content.push('\n');
        content.push_str(&discord_escape(&truncate(d, 1200)));
    }
    if let Some(h) = m.held_back() {
        content.push_str(&format!("\n*{}*", discord_escape(&h)));
    }
    if let Some(u) = &m.url {
        // Angle brackets: no preview embed.
        content.push_str(&format!(
            "\n[Open in Kubeify](<{}>)",
            u.replace(['>', ' '], "")
        ));
    }
    json!({
        "content": truncate(&content, 2000),
        "allowed_mentions": { "parse": [] },
    })
}

/// Telegram's limit on a message's text.
const TELEGRAM_MAX: usize = 4096;
/// Kept free below it.
const TELEGRAM_MARGIN: usize = 96;

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// [`telegram_escape`] of `s`, cut (between escape sequences, with `…`) so
/// the result is at most `budget` UTF-16 units.
fn telegram_escape_within(s: &str, budget: usize) -> String {
    let full = telegram_escape(s);
    if utf16_len(&full) <= budget {
        return full;
    }
    let mut out = String::new();
    let mut used = 0;
    let limit = budget.saturating_sub(1);
    for c in no_controls(s).chars() {
        let mut piece = String::new();
        if "_*[]()~`>#+-=|{}.!\\".contains(c) {
            piece.push('\\');
        }
        piece.push(c);
        let n = utf16_len(&piece);
        if used + n > limit {
            break;
        }
        used += n;
        out.push_str(&piece);
    }
    out.push('…');
    out
}

/// Telegram `sendMessage` body (MarkdownV2). Escaping can double the text,
/// so the escaped message is cut to fit Telegram's 4096 characters (with
/// a margin): the detail gives way first, then the title.
#[must_use]
pub fn telegram(m: &Message, chat_id: &str) -> Value {
    let mut tail = String::new();
    if let Some(h) = m.held_back() {
        tail.push_str(&format!("\n_{}_", telegram_escape(&h)));
    }
    if let Some(u) = &m.url {
        tail.push_str(&format!("\n[Open in Kubeify]({})", telegram_url(u)));
    }
    let budget = TELEGRAM_MAX - TELEGRAM_MARGIN;
    let head = format!(
        "*{}* · {}\n",
        telegram_escape(&m.label),
        telegram_escape(severity_word(m.severity)),
    );
    let room = budget.saturating_sub(utf16_len(&head) + utf16_len(&tail));
    let title = telegram_escape_within(&m.title, room);
    let mut text = format!("{head}{title}");
    if let Some(d) = &m.detail {
        let room = room.saturating_sub(utf16_len(&title) + 1);
        if room > 1 {
            text.push('\n');
            text.push_str(&telegram_escape_within(&truncate(d, 2500), room));
        }
    }
    text.push_str(&tail);
    json!({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "MarkdownV2",
        "disable_web_page_preview": true,
    })
}

/// Email subject and bodies (every value HTML-escaped).
#[must_use]
pub fn email(m: &Message) -> RenderedMail {
    let subject = truncate(
        &format!("[Kubeify] {}", no_controls(&m.title).replace('\n', " ")),
        200,
    );
    let mut text = format!(
        "{} ({})\n\n{}\n",
        m.label,
        severity_word(m.severity).to_lowercase(),
        m.title
    );
    let mut html = format!(
        "<p style=\"margin:0 0 8px;color:#555\">{} &middot; {}</p><p style=\"margin:0 0 12px;font-weight:600\">{}</p>",
        escape_html(&m.label),
        severity_word(m.severity),
        escape_html(&m.title)
    );
    if let Some(d) = &m.detail {
        text.push_str(&format!("\n{d}\n"));
        html.push_str(&format!(
            "<p style=\"margin:0 0 12px;white-space:pre-wrap\">{}</p>",
            escape_html(d)
        ));
    }
    for h in [m.held_back(), m.held_emails_line()].into_iter().flatten() {
        text.push_str(&format!("\n{h}\n"));
        html.push_str(&format!(
            "<p style=\"margin:0 0 12px;color:#555\">{}</p>",
            escape_html(&h)
        ));
    }
    if let Some(u) = &m.url {
        text.push_str(&format!("\nOpen in Kubeify: {u}\n"));
        html.push_str(&format!(
            "<p style=\"margin:0 0 12px\"><a href=\"{0}\">Open in Kubeify</a></p>",
            escape_html(u)
        ));
    }
    let footer = "You get this because of a notification rule in Kubeify, or your own notification settings.";
    text.push_str(&format!("\n--\n{footer}\n"));
    html.push_str(&format!(
        "<p style=\"margin:16px 0 0;color:#777;font-size:12px\">{footer}</p>"
    ));
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;font-size:14px;line-height:1.5;color:#111\">{html}</body></html>"
    );
    RenderedMail {
        subject,
        text,
        html,
    }
}

/// Generic webhook payload (schema version [`super::event::VERSION`];
/// documented in `docs/api.md`).
#[must_use]
pub fn webhook_payload(ev: &kubeify_db::notify::StoredEvent, m: &Message) -> Value {
    json!({
        "id": ev.id,
        "delivery_id": m.delivery_id,
        "type": ev.kind,
        "version": ev.version,
        "severity": ev.severity,
        "occurred_at": ev.occurred_at.format(&Rfc3339).unwrap_or_default(),
        "title": ev.title,
        "detail": ev.detail,
        "url": m.url,
        "org_id": ev.org_id,
        "project_id": ev.project_id,
        "environment_id": ev.environment_id,
        "resource_id": ev.resource_id,
        "server_id": ev.server_id,
        "actor": ev.actor,
        "coalesced": m.coalesced,
        "data": ev.metadata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn msg(title: &str, detail: Option<&str>) -> Message {
        Message {
            event_id: Uuid::nil().to_string(),
            delivery_id: "d1".into(),
            kind: "deploy.failed".into(),
            label: "Deploy failed".into(),
            severity: Severity::Error,
            title: title.into(),
            detail: detail.map(str::to_owned),
            url: Some("https://kubeify.example/resources/1/deployments".into()),
            coalesced: 0,
            held_emails: 0,
        }
    }

    #[test]
    fn links_are_absolute_dashboard_urls_only() {
        assert_eq!(
            absolute_link(Some("https://k.example/"), Some("/a")),
            Some("https://k.example/a".into())
        );
        assert_eq!(
            absolute_link(Some("https://k.example"), Some("//evil")),
            None
        );
        assert_eq!(absolute_link(Some("javascript:x"), Some("/a")), None);
        assert_eq!(absolute_link(None, Some("/a")), None);
        assert_eq!(absolute_link(Some("https://k.example"), None), None);
    }

    #[test]
    fn slack_cannot_be_injected() {
        let v = slack(&msg(
            "web <!channel> <https://evil|click> & co",
            Some("err <@U123>"),
        ));
        let t = v["text"].as_str().unwrap();
        assert!(
            !t.contains("<!channel>") && !t.contains("<@U123>") && !t.contains("<https://evil")
        );
        assert!(t.contains("&lt;!channel&gt;") && t.contains("&amp; co"));
        assert!(t.ends_with("<https://kubeify.example/resources/1/deployments|Open in Kubeify>"));
        assert_eq!(v["unfurl_links"], false);
    }

    #[test]
    fn discord_cannot_mention_or_link() {
        let v = discord(&msg("@everyone [x](https://evil) **bold**", None));
        let c = v["content"].as_str().unwrap();
        assert!(!c.contains("@everyone"));
        assert!(c.contains("\\[x\\]\\(https\\://evil\\)"));
        assert!(c.contains("\\*\\*bold\\*\\*"));
        assert_eq!(v["allowed_mentions"]["parse"], json!([]));
        let long = discord(&msg(&"x".repeat(300), Some(&"y".repeat(5000))));
        assert!(long["content"].as_str().unwrap().chars().count() <= 2000);
    }

    #[test]
    fn telegram_escapes_markdown_v2() {
        let v = telegram(&msg("v1.2 (beta)_x*", None), "-100123");
        let t = v["text"].as_str().unwrap();
        assert!(t.contains("v1\\.2 \\(beta\\)\\_x\\*"));
        assert!(t.contains("[Open in Kubeify](https://kubeify.example/resources/1/deployments)"));
        assert_eq!(v["parse_mode"], "MarkdownV2");
        assert_eq!(v["chat_id"], "-100123");
        assert_eq!(telegram_escape("a-b=c!"), "a\\-b\\=c\\!");
    }

    #[test]
    fn email_is_escaped() {
        let r = email(&msg("<script>alert(1)</script>", Some("a & b")));
        assert!(!r.html.contains("<script>"));
        assert!(r.html.contains("&lt;script&gt;") && r.html.contains("a &amp; b"));
        assert!(r.subject.starts_with("[Kubeify] "));
        assert!(r.text.contains("Open in Kubeify: https://kubeify.example/"));
        let crlf = email(&msg("a\r\nBcc: x@y", None));
        assert!(!crlf.subject.contains('\n') && !crlf.subject.contains('\r'));
    }

    #[test]
    fn coalesced_count_is_mentioned() {
        let mut m = msg("server offline", None);
        m.coalesced = 3;
        assert!(
            slack(&m)["text"]
                .as_str()
                .unwrap()
                .contains("3 similar notifications")
        );
        assert!(email(&m).text.contains("3 similar notifications"));
    }

    #[test]
    fn held_back_emails_are_summed_up() {
        let mut m = msg("deploy failed", None);
        assert!(!email(&m).text.contains("held back"));
        m.held_emails = 4;
        let r = email(&m);
        assert!(
            r.text
                .contains("4 other notification emails were held back")
        );
        assert!(
            r.html
                .contains("4 other notification emails were held back")
        );
        // Not a channel concept.
        assert!(!slack(&m)["text"].as_str().unwrap().contains("held back"));
    }

    /// Escaping doubles a detail of reserved characters; the final text
    /// still fits Telegram's limit, ends cleanly (no dangling backslash)
    /// and keeps the link.
    #[test]
    fn telegram_text_fits_after_escaping() {
        for (title, detail) in [
            ("t".to_owned(), ".".repeat(2000)),
            ("_".repeat(300), "-!.()[]".repeat(400)),
            ("x".to_owned(), "😀.".repeat(1500)),
        ] {
            let mut m = msg(&title, Some(&detail));
            m.coalesced = 2;
            let v = telegram(&m, "1");
            let t = v["text"].as_str().unwrap();
            assert!(
                utf16_len(t) <= TELEGRAM_MAX - TELEGRAM_MARGIN,
                "{}",
                utf16_len(t)
            );
            assert!(
                t.ends_with("[Open in Kubeify](https://kubeify.example/resources/1/deployments)")
            );
            assert!(t.contains("2 similar notifications"));
            // Every reserved character is still escaped (an odd run of
            // backslashes would be a cut escape).
            let body = t.split("\n").nth(2).unwrap_or("");
            assert!(body.ends_with('…'), "{body}");
            let before = body.trim_end_matches('…');
            let trailing = before.len() - before.trim_end_matches('\\').len();
            assert_eq!(trailing % 2, 0, "{before}");
        }
        // Short text is untouched.
        let v = telegram(&msg("ok", Some("a.b")), "1");
        assert!(v["text"].as_str().unwrap().contains("ok\na\\.b"));
    }
}
