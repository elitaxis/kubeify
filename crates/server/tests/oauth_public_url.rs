//! Sign-in provider flows and the dashboard's public URL: the redirect URI
//! follows the panel domain on every instance (a flow started before the
//! change still finishes with the redirect URI it started with), and a
//! provider's error is logged (sanitized) but never shown.
//!
//! Own test binary: it installs a log-capturing subscriber.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use common::auth::{Browser, MockIdp, SESSION_COOKIE};
use common::{Api, expect};
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

const OLD_REDIRECT: &str = "https://kubeify.test/api/v1/auth/oauth/sso/callback";
const PANEL: &str = "panel.oidc-test.net";
const PANEL_REDIRECT: &str = "https://panel.oidc-test.net/api/v1/auth/oauth/sso/callback";

#[derive(Clone)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Captures this binary's `warn` logs (before any server starts, so the
/// shared `init_tracing` finds a subscriber installed).
fn logs() -> Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs(Arc::default());
        let w = logs.clone();
        tracing_subscriber::fmt()
            .with_env_filter("warn")
            .with_ansi(false)
            .with_writer(move || w.clone())
            .try_init()
            .expect("the first subscriber");
        logs
    })
    .clone()
}

async fn create_provider(admin: &Api, idp: &MockIdp) -> Value {
    expect(
        &admin
            .post(
                "/api/v1/instance/auth/providers",
                json!({
                    "kind": "oidc",
                    "slug": "sso",
                    "name": "Company SSO",
                    "client_id": "kubeify-client",
                    "client_secret": "s3cret-value",
                    "settings": {
                        "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
                    },
                }),
            )
            .await,
        201,
    )
}

async fn redirect_uri(admin: &Api, provider: &str) -> Value {
    expect(
        &admin
            .get(&format!("/api/v1/instance/auth/providers/{provider}"))
            .await,
        200,
    )["redirect_uri"]
        .clone()
}

/// Starts a sign-in; returns the authorize URL and its `redirect_uri`.
async fn start_flow(b: &Browser) -> (String, String) {
    let start = b
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(200);
    let url = start["authorize_url"].as_str().unwrap().to_owned();
    let redirect = url::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    (url, redirect)
}

async fn finish_flow(b: &Browser, idp: &MockIdp, authorize_url: &str, sub: &str, email: &str) {
    let (code, state) = idp.authorize(
        authorize_url,
        json!({"sub": sub, "email": email, "email_verified": true, "name": sub}),
    );
    let r = b
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
        ))
        .await;
    assert_eq!(r.status, 303, "{:?}", r.body);
    assert_eq!(r.location(), "/", "signed in (the token exchange worked)");
    assert!(b.cookie(SESSION_COOKIE).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_uri_follows_the_panel_domain_on_every_instance() {
    logs();
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let key = common::master_key();
    let a = common::start_with_key(&db, &key, &[]).await;
    let b = common::start_with_key(&db, &key, &[]).await;
    let admin_a = Api::new(&a, Some(&owner));
    let admin_b = Api::new(&b, Some(&owner));
    let idp = MockIdp::start("kubeify-client").await;
    let provider = create_provider(&admin_a, &idp).await;
    let id = provider["id"].as_str().unwrap().to_owned();
    assert_eq!(
        provider["redirect_uri"], OLD_REDIRECT,
        "no panel domain yet"
    );
    expect(
        &admin_a
            .patch(
                "/api/v1/instance/settings",
                json!({"registration_mode": "open"}),
            )
            .await,
        200,
    );

    // A sign-in started before the panel domain is set.
    let early = Browser::new(a.local_addr());
    let (early_url, early_redirect) = start_flow(&early).await;
    assert_eq!(early_redirect, OLD_REDIRECT);

    // The panel domain is set on instance A (the bootstrap port stays
    // open): A answers with the panel URL at once, B once notified.
    let v = expect(
        &admin_a
            .put("/api/v1/instance/routing", json!({"panel_domain": PANEL}))
            .await,
        200,
    );
    assert_eq!(v["panel_domain"], PANEL);
    assert_eq!(v["bootstrap_disabled"], false);
    assert_eq!(redirect_uri(&admin_a, &id).await, PANEL_REDIRECT);
    let deadline = Instant::now() + Duration::from_secs(15);
    while redirect_uri(&admin_b, &id).await != PANEL_REDIRECT {
        assert!(
            Instant::now() < deadline,
            "instance B never picked up the panel domain"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // New flows (on either instance) send the panel's redirect URI.
    let late = Browser::new(b.local_addr());
    let (late_url, late_redirect) = start_flow(&late).await;
    assert_eq!(late_redirect, PANEL_REDIRECT);
    let (_, a_redirect) = start_flow(&Browser::new(a.local_addr())).await;
    assert_eq!(a_redirect, PANEL_REDIRECT);

    // The early flow still finishes: its token request repeats the
    // redirect URI it started with (the mock refuses any other).
    finish_flow(&early, &idp, &early_url, "s-early", "early@example.com").await;
    finish_flow(&late, &idp, &late_url, "s-late", "late@example.com").await;
    assert_eq!(
        *idp.token_redirect_uris.lock().unwrap(),
        [OLD_REDIRECT, PANEL_REDIRECT]
    );

    // Only a panel domain being prepared (written by another process, which
    // notifies like `put_settings`): not used, the configured URL again.
    sqlx::query("UPDATE routing_settings SET panel_domain = NULL, panel_domain_pending = $1")
        .bind(PANEL)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("SELECT pg_notify('kubeify_routing_settings', 'changed')")
        .execute(&db.pool)
        .await
        .unwrap();
    for admin in [&admin_a, &admin_b] {
        let deadline = Instant::now() + Duration::from_secs(15);
        while redirect_uri(admin, &id).await != OLD_REDIRECT {
            assert!(
                Instant::now() < deadline,
                "an instance kept a panel domain that is only pending"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_errors_are_logged_but_never_shown() {
    let logs = logs();
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let admin = Api::new(&s, Some(&owner));
    let idp = MockIdp::start("kubeify-client").await;
    create_provider(&admin, &idp).await;

    let b = Browser::new(s.local_addr());
    let (url, _) = start_flow(&b).await;
    let state = url::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let description = format!(
        "User zed@example.com is not allowed to use this application\r\nFORGED line\u{1b}[2J{}",
        "x".repeat(1000)
    );
    let encoded: String = url::form_urlencoded::byte_serialize(description.as_bytes()).collect();
    let r = b
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?error=access_denied&error_description={encoded}&state={state}"
        ))
        .await;
    assert_eq!(r.status, 303);
    assert_eq!(
        r.location(),
        "/login?error=oauth_denied",
        "the provider's text never reaches the page"
    );
    assert!(b.cookie(SESSION_COOKIE).is_none());
    assert_eq!(
        idp.token_requests.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no token exchange after a provider error"
    );

    let text = logs.text();
    let line = text
        .lines()
        .find(|l| l.contains("the sign-in provider returned an error"))
        .unwrap_or_else(|| panic!("no warning logged:\n{text}"));
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("provider=sso"), "{line}");
    assert!(line.contains("error=access_denied"), "{line}");
    assert!(
        line.contains("is not allowed to use this applicationFORGED line[2J"),
        "control characters removed: {line}"
    );
    assert!(line.contains('…'), "capped: {line}");
    assert!(
        !line.contains(&"x".repeat(400)),
        "the description is capped: {line}"
    );
    assert!(
        !text.lines().any(|l| l.starts_with("FORGED")),
        "no forged log line"
    );
    s.shutdown().await;
}
