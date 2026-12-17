//! Keeps each GitHub App's webhook URL at GitHub on Kubeify's public URL.
//!
//! The manifest flow registers `<server.public_base_url>/api/v1/github/
//! webhooks/<app>` as the app's webhook URL. `kubeify install --public-url`
//! can change the public URL later (decision n81), and GitHub then keeps
//! delivering to the old one. So:
//!
//! - **At start-up** every instance reads each active app's webhook
//!   configuration (`GET /app/hook/config`, app JWT). When GitHub's URL is
//!   the one Kubeify last gave GitHub itself (registered with the manifest,
//!   or changed) or found there as its own (`own_url` of the recorded
//!   check), it is pointed at the current one (`PATCH /app/hook/config`,
//!   URL only). Any other URL — a relay or proxy of the owner's, also one
//!   that keeps Kubeify's path, or an imported app's own receiver — is left
//!   alone and reported.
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

/// What a check does with GitHub's webhook URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Already Kubeify's current URL.
    Keep,
    /// Not a URL Kubeify gave GitHub: left alone at start-up.
    Leave,
    /// Changed to Kubeify's current URL.
    Change,
}

/// `current`: GitHub's URL; `own`: the one Kubeify last gave GitHub or
/// found there as its own ([`WebhookSync::own_url`]). At start-up only
/// that one is changed (a relay keeping Kubeify's path under another host
/// looks the same as an old public URL otherwise); an admin changes any.
fn decide(current: &str, expected: &str, own: Option<&str>, trigger: Trigger) -> Action {
    if current == expected {
        Action::Keep
    } else if trigger == Trigger::Admin || own == Some(current) {
        Action::Change
    } else {
        Action::Leave
    }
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
    let own = gdb::webhook_syncs(&state.pool, &[a.id])
        .await?
        .into_iter()
        .next()
        .and_then(|p| p.own_url);
    let (github, outcome, message, replaced) = match client::hook_url(state, a).await {
        Err(e) => (
            None,
            "failed",
            Some(format!(
                "Kubeify couldn't read the app's webhook settings on GitHub: {e}"
            )),
            None,
        ),
        Ok(current) => match decide(&current, &expected, own.as_deref(), trigger) {
            Action::Keep => (Some(current), "ok", None, None),
            Action::Leave => {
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
            Action::Change => match client::set_hook_url(state, a, &expected).await {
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
        },
    };
    // GitHub now has Kubeify's URL (found or set): the one start-up may
    // change later. A failed or foreign check keeps the recorded one.
    let own = matches!(outcome, "ok" | "updated").then_some(expected.as_str());
    let sync = gdb::put_webhook_sync(
        &state.pool,
        a.id,
        &expected,
        github.as_deref(),
        outcome,
        message.as_deref(),
        own,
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
                    None,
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
    use uuid::Uuid;

    /// n84 follow-up: at start-up only the URL Kubeify gave GitHub itself
    /// is replaced; a relay that keeps Kubeify's path under another host is
    /// not. An admin replaces anything.
    #[test]
    fn only_kubeify_s_own_url_is_replaced_at_start_up() {
        use Trigger::{Admin, Startup};
        let id = Uuid::from_u128(7);
        let path = format!("/api/v1/github/webhooks/{id}");
        let expected = format!("https://cloud.example.com{path}");
        let old = format!("https://cloud.example.com:8443{path}");
        let relay = format!("https://relay.example.com{path}");
        assert_eq!(decide(&expected, &expected, None, Startup), Action::Keep);
        assert_eq!(decide(&old, &expected, Some(&old), Startup), Action::Change);
        assert_eq!(
            decide(&relay, &expected, Some(&old), Startup),
            Action::Leave
        );
        // Nothing recorded yet (apps from before 1.4.6): reported only.
        assert_eq!(decide(&old, &expected, None, Startup), Action::Leave);
        assert_eq!(decide("", &expected, Some(&old), Startup), Action::Leave);
        for current in [&old, &relay, &String::new()] {
            assert_eq!(decide(current, &expected, None, Admin), Action::Change);
        }
    }
}
