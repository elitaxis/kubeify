//! Keeps each GitHub App's webhook URL at GitHub on Kubeify's public URL.
//!
//! The manifest flow registers `<server.public_base_url>/api/v1/github/
//! webhooks/<app>` as the app's webhook URL. `kubeify install --public-url`
//! can change the public URL later (decision n81), and GitHub then keeps
//! delivering to the old one. So:
//!
//! - **At start-up** every instance reads each active app's webhook
//!   configuration (`GET /app/hook/config`, app JWT). When GitHub's URL is
//!   a Kubeify webhook URL of that app under another base (same path), it
//!   is pointed at the current one (`PATCH /app/hook/config`, URL only).
//!   A URL Kubeify did not set (another path: a relay, an imported app's
//!   own receiver) is left alone and reported.
//! - **An admin** (`provider:manage`) can check again and point the app at
//!   Kubeify's URL whatever it was (`POST /github/apps/{id}/webhook/sync`).
//!
//! Each check is recorded (`github_app_webhook_sync`); the dashboard warns
//! when it failed or the URL points elsewhere. Without
//! `server.public_base_url` nothing is checked. Instances that start
//! together may both update an app: the requests are the same.

use std::time::Duration;

use kubeify_core::Error as CoreError;
use kubeify_db::github::{self as gdb, GithubApp, WebhookSync};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{app, client};
use crate::state::AppState;

/// How long one app's check may take at start-up.
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// Who asked for a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// Start-up: only a Kubeify webhook URL of the app is changed.
    Startup,
    /// An admin: any other URL is replaced by Kubeify's.
    Admin,
}

/// A recorded check and, when the URL was changed, the previous one.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The record.
    pub sync: WebhookSync,
    /// GitHub's previous URL, when Kubeify changed it.
    pub replaced: Option<String>,
}

/// Whether `url` is a Kubeify webhook URL of `app` (under any base).
#[must_use]
pub fn is_own_url(url: &str, app: Uuid) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        u.path()
            .trim_end_matches('/')
            .ends_with(&format!("/api/v1/github/webhooks/{app}"))
    })
}

/// Checks `a`'s webhook URL at GitHub and changes it as `trigger` allows,
/// recording the outcome. `None`: nothing to check (no public URL, or the
/// app is not registered yet, or it was removed meanwhile).
///
/// # Errors
///
/// Database errors (GitHub failures are recorded as `failed`).
pub async fn check(
    state: &AppState,
    a: &GithubApp,
    trigger: Trigger,
) -> Result<Option<Checked>, CoreError> {
    let Some(base) = state.config.server.public_base_url.as_deref() else {
        return Ok(None);
    };
    if a.state != "active" {
        return Ok(None);
    }
    let expected = app::webhook_url(base, a.id);
    let (github, outcome, message, replaced) = match client::hook_url(state, a).await {
        Err(e) => (
            None,
            "failed",
            Some(format!(
                "Kubeify couldn't read the app's webhook settings on GitHub: {e}"
            )),
            None,
        ),
        Ok(current) if current == expected => (Some(current), "ok", None, None),
        Ok(current) if trigger == Trigger::Startup && !is_own_url(&current, a.id) => {
            let shown = if current.is_empty() {
                "no URL".to_owned()
            } else {
                current.clone()
            };
            (
                Some(current),
                "foreign",
                Some(format!(
                    "GitHub sends this app's webhooks to {shown}, which Kubeify didn't set, so Kubeify left it alone. Update it if GitHub should deliver to {expected}."
                )),
                None,
            )
        }
        Ok(current) => match client::set_hook_url(state, a, &expected).await {
            Ok(()) => (Some(current.clone()), "updated", None, Some(current)),
            Err(e) => (
                Some(current),
                "failed",
                Some(format!(
                    "Kubeify couldn't change the app's webhook URL on GitHub to {expected}: {e}"
                )),
                None,
            ),
        },
    };
    let sync = gdb::put_webhook_sync(
        &state.pool,
        a.id,
        &expected,
        github.as_deref(),
        outcome,
        message.as_deref(),
    )
    .await?;
    Ok(sync.map(|sync| Checked { sync, replaced }))
}

/// Checks every active app once, in the background (see the module docs).
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> JoinHandle<()> {
    let (state, stop) = (state.clone(), stop.clone());
    tokio::spawn(async move {
        tokio::select! {
            () = stop.cancelled() => {}
            () = startup(&state) => {}
        }
    })
}

async fn startup(state: &AppState) {
    if state.config.server.public_base_url.is_none() {
        return;
    }
    let apps = match gdb::active_apps(&state.pool).await {
        Ok(apps) => apps,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list GitHub Apps to check their webhook URLs");
            return;
        }
    };
    for a in apps {
        match tokio::time::timeout(CHECK_TIMEOUT, check(state, &a, Trigger::Startup)).await {
            Ok(Ok(Some(c))) => record(state, &a, &c).await,
            Ok(Ok(None)) => {}
            Ok(Err(e)) => {
                tracing::warn!(app = %a.id, error = %e, "cannot record the GitHub App webhook check");
            }
            Err(_) => {
                tracing::warn!(app = %a.id, "checking the GitHub App webhook URL timed out");
                let expected = state
                    .config
                    .server
                    .public_base_url
                    .as_deref()
                    .map(|b| app::webhook_url(b, a.id))
                    .unwrap_or_default();
                let _ = gdb::put_webhook_sync(
                    &state.pool,
                    a.id,
                    &expected,
                    None,
                    "failed",
                    Some("Kubeify couldn't reach GitHub in time to check the app's webhook URL."),
                )
                .await;
            }
        }
    }
}

/// Logs a start-up check and audits a change.
async fn record(state: &AppState, a: &GithubApp, c: &Checked) {
    match c.sync.outcome.as_str() {
        "updated" => {
            tracing::info!(app = %a.id, from = ?c.replaced, to = %c.sync.expected_url, "GitHub App webhook URL updated");
            if let Ok(mut conn) = state.pool.acquire().await {
                let _ = crate::audit::record_system(&mut conn, audit_entry(a, c, "startup")).await;
            }
        }
        "failed" | "foreign" => tracing::warn!(
            app = %a.id,
            outcome = %c.sync.outcome,
            detail = c.sync.message.as_deref().unwrap_or_default(),
            "GitHub App webhook URL not on Kubeify's public URL"
        ),
        _ => {}
    }
}

/// The audit entry of a webhook URL change.
#[must_use]
pub fn audit_entry(a: &GithubApp, c: &Checked, trigger: &str) -> crate::audit::AuditEntry {
    crate::audit::AuditEntry::new(
        "github_app.webhook_url_update",
        crate::audit::AuditTarget::org(
            a.org_id,
            "github_app",
            a.id,
            a.slug.clone().unwrap_or_else(|| a.name.clone()),
        ),
    )
    .metadata(serde_json::json!({
        "from": c.replaced, "to": c.sync.expected_url, "trigger": trigger
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_urls_are_recognised_under_any_base() {
        let id = Uuid::from_u128(7);
        for own in [
            format!("https://cloud.example.com:8443/api/v1/github/webhooks/{id}"),
            format!("https://cloud.example.com/api/v1/github/webhooks/{id}/"),
            format!("https://example.com/kubeify/api/v1/github/webhooks/{id}"),
        ] {
            assert!(is_own_url(&own, id), "{own}");
        }
        for other in [
            String::new(),
            "https://relay.example.com/hooks/github".to_owned(),
            format!(
                "https://x.example/api/v1/github/webhooks/{}",
                Uuid::from_u128(8)
            ),
            format!("https://x.example/api/v1/github/webhooks/{id}x"),
            "not a url".to_owned(),
        ] {
            assert!(!is_own_url(&other, id), "{other}");
        }
    }
}
