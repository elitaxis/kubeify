//! The dashboard's effective public URL: what absolute links to the
//! dashboard and the API use (sign-in provider redirect URIs, invites,
//! password resets, notifications, GitHub statuses and comments).
//!
//! - An active panel domain (`routing_settings.panel_domain`; not the one
//!   being prepared, `panel_domain_pending`) wins: `https://<panel>` on the
//!   public HTTPS port (443, or `deploy.edge_websecure_port` when the edge
//!   passes the panel through on another port; the same URL the panel
//!   check probes). It works whether or not the bootstrap port is open.
//! - Otherwise `server.public_base_url` as configured (the installer writes
//!   the bootstrap URL, `https://<host>:<bootstrap port>`).
//!
//! The panel domain is cached in [`AppState`] so the many synchronous
//! callers never read the database:
//!
//! ```text
//!  start-up ──────────────────────────────────▶ refresh
//!  PUT /instance/routing (after commit) ──────▶ refresh (this instance)
//!  db::routing::put_settings ── NOTIFY kubeify_routing_settings (on commit)
//!                              ──▶ listen (every instance) ──▶ refresh
//!  NOTIFY kubeify_servers 'routing' (restore) ──▶ refresh
//!  listener reconnected / fell behind ────────▶ refresh
//!  every REFRESH_INTERVAL (lost notification) ▶ refresh
//! ```
//!
//! A refresh also tells the passkey relying party about the panel origin
//! (its RP ID never changes, see `auth::passkey`).
//!
//! Left on the configured URL on purpose: `Origin` checks (the configured
//! origin stays valid, and same-host requests to the panel already pass),
//! `routing::public_base_host` (the installer's own name kept on its
//! Traefik), the agents' join address, and GitHub App webhook and manifest
//! URLs (registered at GitHub; [`crate::github::hook`] moves existing apps'
//! webhooks to a changed configured URL at start-up).

use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use kubeify_db::PgPool;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::state::AppState;

/// Backstop re-read of the panel domain (a lost notification).
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// `https://<panel>` on the public HTTPS port (`port`), without a path.
#[must_use]
pub fn panel_base_url(panel: &str, port: u16) -> String {
    if port == 443 {
        format!("https://{panel}")
    } else {
        format!("https://{panel}:{port}")
    }
}

/// The effective public URL: the active panel domain's URL, else the
/// configured one.
#[must_use]
pub fn effective(configured: Option<&str>, panel: Option<&str>, port: u16) -> Option<String> {
    match panel.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => Some(panel_base_url(p, port)),
        None => configured.map(str::to_owned),
    }
}

/// The cached panel domain and what the effective URL is built from.
#[derive(Debug)]
pub struct PublicUrl {
    configured: Option<String>,
    port: u16,
    panel: RwLock<Option<String>>,
}

impl PublicUrl {
    /// No panel domain known yet (until the first [`refresh`]).
    #[must_use]
    pub fn new(config: &Config) -> Self {
        Self {
            configured: config.server.public_base_url.clone(),
            port: config.deploy.edge_websecure_port,
            panel: RwLock::new(None),
        }
    }

    /// The effective public URL (no trailing `/`), `None` when neither a
    /// panel domain nor `server.public_base_url` is set.
    #[must_use]
    pub fn base(&self) -> Option<String> {
        let panel = self.panel.read().unwrap_or_else(PoisonError::into_inner);
        effective(self.configured.as_deref(), panel.as_deref(), self.port)
    }

    /// The active panel domain's URL, if one is set.
    #[must_use]
    pub fn panel_url(&self) -> Option<String> {
        let panel = self.panel.read().unwrap_or_else(PoisonError::into_inner);
        panel.as_deref().map(|p| panel_base_url(p, self.port))
    }

    /// Records the active panel domain. Returns whether it changed.
    pub fn set_panel(&self, panel: Option<String>) -> bool {
        let mut cur = self.panel.write().unwrap_or_else(PoisonError::into_inner);
        if *cur == panel {
            return false;
        }
        *cur = panel;
        true
    }
}

/// Re-reads the panel domain into the cache (and the passkey origins).
///
/// # Errors
///
/// The settings could not be read (the cache keeps its value).
pub async fn refresh(state: &AppState) -> Result<(), kubeify_db::DbError> {
    let settings = kubeify_db::routing::settings(&state.pool).await?;
    if state.public_url.set_panel(settings.panel_domain) {
        tracing::info!(
            public_url = state.public_url.base().as_deref().unwrap_or_default(),
            "dashboard public URL changed"
        );
    }
    if let Some(rp) = &state.auth.webauthn {
        rp.set_panel(state.public_url.panel_url().as_deref());
    }
    Ok(())
}

async fn refresh_logged(state: &AppState) {
    if let Err(e) = refresh(state).await {
        tracing::warn!(error = %e, "cannot read the panel domain");
    }
}

/// The effective public URL for a process without an [`AppState`] (the
/// `kubeify-server admin` commands): one read of the panel domain; the
/// configured URL when it cannot be read.
pub async fn read(pool: &PgPool, config: &Config) -> Option<String> {
    let panel = match kubeify_db::routing::settings(pool).await {
        Ok(s) => s.panel_domain,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read the panel domain");
            None
        }
    };
    effective(
        config.server.public_base_url.as_deref(),
        panel.as_deref(),
        config.deploy.edge_websecure_port,
    )
}

/// Keeps the cache current on every instance (see the module docs).
pub async fn listen(state: AppState, stop: CancellationToken) {
    use kubeify_db::routing::CHANNEL_SETTINGS;
    use kubeify_db::servers::{CHANNEL_SERVERS, ROUTING_CHANGED};
    let mut backoff = Duration::from_millis(200);
    loop {
        let connect = async {
            let mut l = kubeify_db::pool::listener(&state.pool).await?;
            l.listen_all([CHANNEL_SETTINGS, CHANNEL_SERVERS]).await?;
            Ok::<_, sqlx::Error>(l)
        };
        let mut l = tokio::select! {
            () = stop.cancelled() => return,
            r = connect => match r {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "public URL listener: connect failed");
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(10));
                    continue;
                }
            },
        };
        backoff = Duration::from_millis(200);
        // Changes made before the subscription took effect.
        refresh_logged(&state).await;
        let mut tick = tokio::time::interval(REFRESH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.reset();
        loop {
            let n = tokio::select! {
                () = stop.cancelled() => return,
                _ = tick.tick() => {
                    refresh_logged(&state).await;
                    continue;
                }
                n = l.try_recv() => n,
            };
            match n {
                Ok(Some(n)) => {
                    let ours = n.channel() == CHANNEL_SETTINGS
                        || (n.channel() == CHANNEL_SERVERS && n.payload() == ROUTING_CHANGED);
                    if ours {
                        refresh_logged(&state).await;
                    }
                }
                // Some may have been missed.
                Ok(None) => refresh_logged(&state).await,
                Err(e) => {
                    tracing::warn!(error = %e, "public URL listener failed; reconnecting");
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_urls_use_the_public_https_port() {
        assert_eq!(
            panel_base_url("cloud.example.com", 443),
            "https://cloud.example.com"
        );
        assert_eq!(
            panel_base_url("cloud.example.com", 8444),
            "https://cloud.example.com:8444"
        );
    }

    #[test]
    fn an_active_panel_domain_wins_over_the_configured_url() {
        let configured = Some("https://cloud.example.com:8443");
        assert_eq!(
            effective(configured, None, 443).as_deref(),
            Some("https://cloud.example.com:8443"),
            "no panel domain: today's behaviour"
        );
        assert_eq!(
            effective(configured, Some("cloud.example.com"), 443).as_deref(),
            Some("https://cloud.example.com"),
            "same host, the bootstrap port dropped"
        );
        assert_eq!(
            effective(configured, Some("panel.example.org"), 443).as_deref(),
            Some("https://panel.example.org")
        );
        assert_eq!(
            effective(None, Some("panel.example.org"), 443).as_deref(),
            Some("https://panel.example.org"),
            "a panel domain alone is enough"
        );
        assert_eq!(effective(None, None, 443), None);
        assert_eq!(
            effective(configured, Some("  "), 443).as_deref(),
            configured,
            "blank is no panel"
        );
    }

    #[test]
    fn the_cache_follows_set_panel() {
        let env = [
            ("KUBEIFY_DATABASE_URL", "postgres://u@db/k"),
            ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "https://10.0.0.5:8443/"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        let config = crate::config::load_from(None, &env).unwrap().config;
        let u = PublicUrl::new(&config);
        assert_eq!(u.base().as_deref(), Some("https://10.0.0.5:8443"));
        assert_eq!(u.panel_url(), None);
        assert!(u.set_panel(Some("panel.example.com".into())));
        assert!(!u.set_panel(Some("panel.example.com".into())), "unchanged");
        assert_eq!(u.base().as_deref(), Some("https://panel.example.com"));
        assert_eq!(u.panel_url().as_deref(), Some("https://panel.example.com"));
        assert!(u.set_panel(None));
        assert_eq!(u.base().as_deref(), Some("https://10.0.0.5:8443"));
    }
}
