//! Phase 9 notifications end to end, against a real kubeify-server and
//! Postgres with in-process mock receivers (Slack, Discord, Telegram,
//! generic webhooks) and a mock SMTP server. Never calls the real services.
//!
//! - every source reaches the channels its org's rules select, exactly
//!   once: deploy started/succeeded/failed, approval requested, backup
//!   failed, certificate expiring, server offline (once per outage,
//!   flapping coalesced), disk low, host updates available, a security
//!   event (repeated failed sign-ins);
//! - project rules replace org defaults (a muted channel);
//! - personal email reaches only people who may read the event (a viewer
//!   of another project hears nothing; approvals only reach approvers);
//! - webhook payloads are signed (`X-Kubeify-Signature`, replay window);
//! - 5xx answers are retried with backoff until delivered;
//! - repeated permanent failures turn a channel off and say so;
//! - the API: write-only credentials, test sends, SSRF refusals,
//!   authorization of channels, rules and the delivery log.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use kubeify_core::SecretString;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use serde_json::{Value, json};
use uuid::Uuid;

use common::smtp::MockSmtp;
use common::{Api, expect};

const NGINX: &str = "mirror.gcr.io/library/nginx:1.29-alpine";
const BOT_TOKEN: &str = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw";

// --------------------------------------------------------- mock receivers

#[derive(Debug, Clone)]
struct Hit {
    path: String,
    headers: HashMap<String, String>,
    body: String,
    status: u16,
}

impl Hit {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

#[derive(Clone, Default)]
struct Receiver {
    hits: Arc<Mutex<Vec<Hit>>>,
    flaky_failures: Arc<AtomicUsize>,
}

async fn receive(
    State(r): State<Receiver>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let path = uri.path().to_owned();
    let status = if path.starts_with("/broken/") {
        StatusCode::NOT_FOUND
    } else if path.starts_with("/flaky/") && take_failure(&r.flaky_failures) {
        StatusCode::SERVICE_UNAVAILABLE
    } else if path.starts_with("/discord/") {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::OK
    };
    r.hits.lock().unwrap().push(Hit {
        path: path.clone(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
            .collect(),
        body: String::from_utf8_lossy(&body).into_owned(),
        status: status.as_u16(),
    });
    let body = if path.starts_with("/telegram/") {
        json!({"ok": true, "result": {}}).to_string()
    } else if status == StatusCode::NOT_FOUND {
        "no such hook".to_owned()
    } else {
        "ok".to_owned()
    };
    (status, body)
}

fn take_failure(left: &AtomicUsize) -> bool {
    let mut n = left.load(Ordering::SeqCst);
    while n > 0 {
        match left.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

impl Receiver {
    async fn start(flaky_failures: usize) -> (Self, String) {
        let r = Self {
            hits: Arc::default(),
            flaky_failures: Arc::new(AtomicUsize::new(flaky_failures)),
        };
        let app = axum::Router::new()
            .fallback(axum::routing::post(receive))
            .with_state(r.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (r, base)
    }

    fn hits(&self, prefix: &str) -> Vec<Hit> {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|h| h.path.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn ok_hits(&self, prefix: &str) -> Vec<Hit> {
        self.hits(prefix)
            .into_iter()
            .filter(|h| h.status < 300)
            .collect()
    }
}

// ----------------------------------------------------------------- setup

async fn start(db: &TestDatabase, telegram_base: &str, extra: &[(&str, &str)]) -> RunningServer {
    let mut overrides = vec![
        // Deploys fail at once ("agents are disabled"): no Docker needed.
        ("KUBEIFY_AGENT_ENABLED", "false"),
        ("KUBEIFY_NOTIFICATIONS_OFFICIAL_HOSTS_ONLY", "false"),
        ("KUBEIFY_NOTIFICATIONS_TELEGRAM_API_BASE", telegram_base),
        ("KUBEIFY_NOTIFICATIONS_RETRY_BASE", "100ms"),
        ("KUBEIFY_NOTIFICATIONS_DISPATCH_INTERVAL", "200ms"),
        ("KUBEIFY_JOBS_CONCURRENCY", "8"),
        ("KUBEIFY_AUTH_ARGON2_MEMORY_KIB", "8192"),
        ("KUBEIFY_AUTH_ARGON2_ITERATIONS", "1"),
        ("KUBEIFY_AUTH_LOCKOUT_THRESHOLD", "3"),
    ];
    overrides.extend_from_slice(extra);
    common::start(db, &overrides).await
}

async fn configure_mail(api: &Api, smtp: &MockSmtp) {
    expect(
        &api.put(
            "/api/v1/instance/mail",
            json!({"provider": "smtp", "from_address": "noreply@kubeify.test",
                   "smtp": {"host": "127.0.0.1", "port": smtp.port, "security": "none"}}),
        )
        .await,
        200,
    );
}

async fn member(api: &Api, org: &str, user: Uuid, role: BuiltinRole, project: Option<&str>) {
    let mut body = json!({"user_id": user, "role_id": role.id().to_string()});
    if let Some(p) = project {
        body["project_id"] = json!(p);
    }
    common::add_member(api, &format!("/api/v1/orgs/{org}/members"), body).await;
}

async fn insert_server(db: &TestDatabase, name: &str, status: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, facts, last_seen_at, updated_at)
         VALUES ($1, $2, $3, $2, '{\"docker\": {\"state\": \"running\"}, \"memory_total_bytes\": 8589934592}'::jsonb,
                 now(), now() - interval '1 hour')",
    )
    .bind(id)
    .bind(name)
    .bind(status)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn channel(api: &Api, org: &str, kind: &str, name: &str, settings: Value) -> Value {
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/notification-channels"),
            json!({"kind": kind, "name": name, "settings": settings}),
        )
        .await,
        201,
    )
}

/// Waits until every event was dispatched and nothing is pending.
async fn settle(db: &TestDatabase) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let (events, pending): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM notification_events WHERE dispatched_at IS NULL),
                    (SELECT count(*) FROM notification_deliveries WHERE status = 'pending')",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        if events == 0 && pending == 0 {
            // Anything sent twice would show up right after.
            tokio::time::sleep(Duration::from_millis(400)).await;
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "notifications did not settle: {events} undispatched, {pending} pending"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn wait_for<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !f().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn kinds_of_webhook(hits: &[Hit]) -> Vec<String> {
    let mut k: Vec<String> = hits
        .iter()
        .map(|h| h.json()["type"].as_str().unwrap_or("").to_owned())
        .collect();
    k.sort();
    k
}

fn count(v: &[String], what: &str) -> usize {
    v.iter().filter(|k| *k == what).count()
}

// ------------------------------------------------------------------ tests

/// The body awaits one future per source (image updates, automatic
/// security updates and image scans added theirs), and debug code does not
/// reuse stack slots: more than the 2 MiB of a test thread. It runs on a
/// thread of its own with a large stack (as `k8s_workloads.rs` does); the
/// server's tasks still run on ordinary runtime workers.
#[test]
fn every_source_reaches_the_right_channels_exactly_once() {
    let body = std::thread::Builder::new()
        .name("notifications-every-source".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap()
                .block_on(every_source());
        })
        .unwrap();
    if let Err(e) = body.join() {
        std::panic::resume_unwind(e);
    }
}

#[allow(clippy::too_many_lines)]
async fn every_source() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let org = org.to_string();
    let (rx, base) = Receiver::start(2).await;
    let smtp = MockSmtp::start().await;
    let s = start(&db, &format!("{base}/telegram"), &[]).await;
    let o = Api::new(&s, Some(&owner));
    configure_mail(&o, &smtp).await;

    // Projects A (staging + protected production) and B.
    let a = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["staging", "production"]}),
        )
        .await,
        201,
    );
    let project_a = a["project"]["id"].as_str().unwrap().to_owned();
    let staging_a = a["environments"][0]["id"].as_str().unwrap().to_owned();
    let production_a = a["environments"][1]["id"].as_str().unwrap().to_owned();
    let b = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Labs", "environments": ["staging"]}),
        )
        .await,
        201,
    );
    let project_b = b["project"]["id"].as_str().unwrap().to_owned();
    let staging_b = b["environments"][0]["id"].as_str().unwrap().to_owned();

    // People: an approver (org admin), a viewer of A, a viewer of B.
    let approver = common::user(&db, "approver@example.com").await;
    let viewer_a = common::user(&db, "viewer-a@example.com").await;
    let viewer_b = common::user(&db, "viewer-b@example.com").await;
    member(&o, &org, approver.id.as_uuid(), BuiltinRole::Admin, None).await;
    member(
        &o,
        &org,
        viewer_a.id.as_uuid(),
        BuiltinRole::Viewer,
        Some(&project_a),
    )
    .await;
    member(
        &o,
        &org,
        viewer_b.id.as_uuid(),
        BuiltinRole::Viewer,
        Some(&project_b),
    )
    .await;
    for v in [&viewer_a, &viewer_b] {
        let api = Api::new(&s, Some(v));
        let saved = expect(
            &api.put(
                "/api/v1/me/notifications",
                json!({"email_events": ["deploy.failed"]}),
            )
            .await,
            200,
        );
        assert_eq!(saved["defaults"], false);
        assert_eq!(saved["mail_configured"], true);
    }
    // Security alerts can't be chosen: they are always on.
    let refused = expect(
        &Api::new(&s, Some(&viewer_a))
            .put(
                "/api/v1/me/notifications",
                json!({"email_events": ["security.*"]}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "always_on");

    // Channels.
    let slack = channel(
        &o,
        &org,
        "slack",
        "Slack ops",
        json!({"webhook_url": format!("{base}/slack/T0/B0/xyz")}),
    )
    .await;
    let discord = channel(
        &o,
        &org,
        "discord",
        "Discord",
        json!({"webhook_url": format!("{base}/discord/api/webhooks/1/abc")}),
    )
    .await;
    let telegram = channel(
        &o,
        &org,
        "telegram",
        "Telegram",
        json!({"bot_token": BOT_TOKEN, "chat_id": "-1001234567890"}),
    )
    .await;
    let hook = channel(
        &o,
        &org,
        "webhook",
        "Audit sink",
        json!({"url": format!("{base}/hook/main")}),
    )
    .await;
    let email = channel(
        &o,
        &org,
        "email",
        "Ops list",
        json!({"address": "ops@example.com"}),
    )
    .await;
    let flaky = channel(
        &o,
        &org,
        "webhook",
        "Flaky",
        json!({"url": format!("{base}/flaky/x")}),
    )
    .await;
    let signing = hook["signing_secret"].as_str().unwrap().to_owned();
    assert!(signing.starts_with("whsec_"));
    // Credentials never come back.
    let listed = expect(
        &o.get(&format!("/api/v1/orgs/{org}/notification-channels"))
            .await,
        200,
    );
    let text = listed.to_string();
    for secret in [BOT_TOKEN, "xyz", "/hook/main", signing.as_str()] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    assert_eq!(listed["can_manage"], true);
    assert_eq!(listed["channels"].as_array().unwrap().len(), 6);
    let id = |v: &Value| v["channel"]["id"].as_str().unwrap().to_owned();

    // Org defaults, and project B mutes Slack.
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({"rules": [
                {"channel_id": id(&slack), "events": ["deploy.*"]},
                {"channel_id": id(&discord), "events": ["approval.requested", "backup.failed"]},
                {"channel_id": id(&telegram), "events": ["server.*", "certificate.*"]},
                {"channel_id": id(&hook), "events": ["*"]},
                {"channel_id": id(&email), "events": ["security.*", "update.*"]},
                {"channel_id": id(&flaky), "events": ["deploy.failed"], "min_severity": "error"},
            ]}),
        )
        .await,
        200,
    );
    let muted = expect(
        &o.put(
            &format!("/api/v1/projects/{project_b}/notification-rules"),
            json!({"rules": [{"channel_id": id(&slack), "events": []}]}),
        )
        .await,
        200,
    );
    assert_eq!(muted["org_defaults"].as_array().unwrap().len(), 6);
    // Viewers may read but not change rules.
    let va = Api::new(&s, Some(&viewer_a));
    let view = expect(
        &va.get(&format!("/api/v1/projects/{project_a}/notification-rules"))
            .await,
        200,
    );
    assert_eq!(view["can_edit"], false);
    expect(
        &va.put(
            &format!("/api/v1/projects/{project_a}/notification-rules"),
            json!({"rules": []}),
        )
        .await,
        403,
    );
    expect(
        &va.get(&format!("/api/v1/projects/{project_b}/notification-rules"))
            .await,
        404,
    );

    // --- Deploys: A and B each start and fail (agents are off) -------------
    let node = insert_server(&db, "node-1", "online").await;
    let app = |env: String, slug: &'static str| {
        let o = o.clone();
        async move {
            expect(
                &o.post(
                    &format!("/api/v1/environments/{env}/resources"),
                    json!({"name": slug, "slug": slug, "kind": "app",
                           "placement": {"server_id": node},
                           "spec": {"source": {"type": "image", "image": NGINX},
                                    "limits": {"memory_mb": 64}}}),
                )
                .await,
                201,
            )["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let app_a = app(staging_a.clone(), "shop-api").await;
    let app_b = app(staging_b.clone(), "labs-api").await;
    let prod_a = app(production_a.clone(), "shop-web").await;
    let mut deployments = Vec::new();
    for rid in [&app_a, &app_b] {
        let d = expect(
            &o.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
                .await,
            202,
        );
        deployments.push(d["id"].as_str().unwrap().to_owned());
    }
    for rid in [&app_a, &app_b] {
        let o = o.clone();
        let rid = rid.clone();
        wait_for("the deployment failed", move || {
            let o = o.clone();
            let rid = rid.clone();
            async move {
                let list = o
                    .get(&format!("/api/v1/resources/{rid}/deployments"))
                    .await
                    .1;
                list["items"][0]["state"] == "failed"
            }
        })
        .await;
    }
    // A success, through the same source mapping the deploy job uses.
    let d = kubeify_db::deploy::get_deployment(
        &db.pool,
        kubeify_core::DeploymentId::from_uuid(deployments[0].parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    {
        let mut tx = db.pool.begin().await.unwrap();
        let ev = kubeify_server::notify::sources::deploy_finished(
            &d,
            "shop-api",
            kubeify_core::deploy::DeploymentState::Succeeded,
            None,
            None,
            false,
        )
        .unwrap();
        kubeify_server::notify::emit(&mut tx, ev).await.unwrap();
        tx.commit().await.unwrap();
    }

    // --- Approval requested (protected production of A) ---------------------
    expect(
        &o.put(
            &format!("/api/v1/environments/{production_a}/protection"),
            json!({"protected": true, "required_approvals": 1,
                   "approver_role_id": BuiltinRole::Maintainer.id().to_string()}),
        )
        .await,
        200,
    );
    let req = expect(
        &o.post(
            &format!("/api/v1/resources/{prod_a}/deploy"),
            json!({"reason": "ship it"}),
        )
        .await,
        201,
    );
    assert_eq!(req["state"], "pending");

    // --- Backup failed (A) ----------------------------------------------------
    let backup_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger,
                              source_kind, status, dir)
         VALUES ($1, $2, $3, $4, $5, 'shop-api', 'schedule', 'volume', 'failed', 'workloads/x')",
    )
    .bind(backup_id)
    .bind(org.parse::<Uuid>().unwrap())
    .bind(project_a.parse::<Uuid>().unwrap())
    .bind(staging_a.parse::<Uuid>().unwrap())
    .bind(app_a.parse::<Uuid>().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    let backup = kubeify_db::backups::get_backup(&db.pool, backup_id)
        .await
        .unwrap()
        .unwrap();
    kubeify_server::backup::events::record(
        s.state(),
        "backup.failed",
        &backup,
        json!({"error": "destination 7f3c: unreachable: s3.internal.corp:9000/backups-prod connect failed",
               "password": "never-sent"}),
    )
    .await
    .unwrap();

    // --- Certificate expiring (custom, 2 days left) --------------------------
    let cert_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO certificates (id, org_id, source, name, domains, chain_pem, not_after)
         VALUES ($1, $2, 'custom', 'shop', ARRAY['shop.example.com'], 'x', now() + interval '2 days')",
    )
    .bind(cert_id)
    .bind(org.parse::<Uuid>().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    let cert = kubeify_db::certs::get_certificate(&db.pool, cert_id)
        .await
        .unwrap()
        .unwrap();
    let now = time::OffsetDateTime::now_utc();
    kubeify_server::certs::alerts::check(
        s.state(),
        std::slice::from_ref(&cert),
        &HashSet::new(),
        now,
    )
    .await;
    // Same threshold again: no second alert.
    kubeify_server::certs::alerts::check(
        s.state(),
        std::slice::from_ref(&cert),
        &HashSet::new(),
        now,
    )
    .await;

    // --- Server offline: once per outage; a flap within the window is held back.
    let edge = insert_server(&db, "edge-1", "offline").await;
    let grace = Duration::from_secs(1);
    kubeify_server::notify::sources::announce_offline_servers(&db.pool, grace).await;
    kubeify_server::notify::sources::announce_offline_servers(&db.pool, grace).await;
    settle(&db).await;
    sqlx::query("UPDATE servers SET status = 'online' WHERE id = $1")
        .bind(edge)
        .execute(&db.pool)
        .await
        .unwrap();
    kubeify_server::notify::sources::announce_offline_servers(&db.pool, grace).await;
    sqlx::query("UPDATE servers SET status = 'offline', updated_at = now() - interval '1 hour' WHERE id = $1")
        .bind(edge)
        .execute(&db.pool)
        .await
        .unwrap();
    kubeify_server::notify::sources::announce_offline_servers(&db.pool, grace).await;

    // --- Host maintenance: disk low, updates available ------------------------
    kubeify_server::hostmaint::events::record(
        s.state(),
        "disk.low",
        edge,
        "edge-1",
        json!({"free_percent": 4.2, "threshold_percent": 10, "available_bytes": 1, "total_bytes": 10}),
    )
    .await;
    kubeify_server::hostmaint::events::record(
        s.state(),
        "update.available",
        edge,
        "edge-1",
        json!({"items": [{"component": "docker", "current": "28.0", "latest": "29.0", "security_updates": 0}], "security_updates": 0}),
    )
    .await;

    // --- Security: repeated failed sign-ins on the owner's account -----------
    let hash = s
        .state()
        .auth
        .hasher
        .hash(&SecretString::new("correct horse battery"))
        .await
        .unwrap();
    kubeify_db::auth::set_password_hash(&db.pool, owner.id, &hash)
        .await
        .unwrap();
    let anon = common::auth::Browser::new(s.local_addr());
    for _ in 0..3 {
        let r = anon
            .post(
                "/api/v1/auth/login",
                json!({"email": owner.email, "password": "wrong password here"}),
            )
            .await;
        assert_eq!(r.status.as_u16(), 401, "{:?}", r.body);
    }

    settle(&db).await;

    // ---------------------------------------------------------------- checks
    let slack_kinds: Vec<String> = rx
        .ok_hits("/slack/")
        .iter()
        .map(|h| h.json()["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        slack_kinds.len(),
        3,
        "Slack: A's deploy started/failed/succeeded only: {slack_kinds:?}"
    );
    assert!(
        slack_kinds.iter().all(|t| t.contains("shop-api")),
        "{slack_kinds:?}"
    );
    assert!(
        slack_kinds
            .iter()
            .any(|t| t.contains("<https://kubeify.test/resources/")),
        "{slack_kinds:?}"
    );

    let dc_hits = rx.ok_hits("/discord/");
    assert_eq!(dc_hits.len(), 2, "Discord: approval + backup failure");
    let contents: Vec<String> = dc_hits
        .iter()
        .map(|h| h.json()["content"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        contents.iter().any(|c| c.contains("waits for approval")),
        "{contents:?}"
    );
    assert!(
        contents.iter().any(|c| c.contains("backup failed")),
        "{contents:?}"
    );
    assert!(
        !contents.iter().any(|c| c.contains("never-sent")),
        "no secrets in messages"
    );
    for h in &dc_hits {
        assert_eq!(h.json()["allowed_mentions"]["parse"], json!([]));
    }

    let tg_hits = rx.ok_hits("/telegram/");
    assert_eq!(
        tg_hits.len(),
        3,
        "Telegram: certificate, server offline (once), disk low"
    );
    for h in &tg_hits {
        assert_eq!(h.path, format!("/telegram/bot{BOT_TOKEN}/sendMessage"));
        assert_eq!(h.json()["chat_id"], "-1001234567890");
        assert_eq!(h.json()["parse_mode"], "MarkdownV2");
    }
    let tg_text: Vec<String> = tg_hits
        .iter()
        .map(|h| h.json()["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        tg_text.iter().filter(|t| t.contains("is offline")).count(),
        1,
        "{tg_text:?}"
    );

    // The generic webhook saw everything once, signed.
    let hooks = rx.ok_hits("/hook/");
    let kinds = kinds_of_webhook(&hooks);
    for (kind, n) in [
        ("deploy.started", 2),
        ("deploy.failed", 2),
        ("deploy.succeeded", 1),
        ("approval.requested", 1),
        ("backup.failed", 1),
        ("certificate.expiring", 1),
        ("server.offline", 1),
        ("disk.low", 1),
        ("update.available", 1),
        ("security.brute_force", 1),
    ] {
        assert_eq!(count(&kinds, kind), n, "{kind} in {kinds:?}");
    }
    assert_eq!(hooks.len(), 12, "{kinds:?}");
    let ids: HashSet<String> = hooks
        .iter()
        .map(|h| h.headers["x-kubeify-delivery"].clone())
        .collect();
    assert_eq!(ids.len(), hooks.len(), "one delivery each");
    let now_s = time::OffsetDateTime::now_utc().unix_timestamp();
    for h in &hooks {
        let sig = &h.headers["x-kubeify-signature"];
        kubeify_server::notify::sign::verify(&signing, sig, h.body.as_bytes(), now_s, 300).unwrap();
        // A replay outside the window is refused.
        assert!(
            kubeify_server::notify::sign::verify(
                &signing,
                sig,
                h.body.as_bytes(),
                now_s + 3600,
                300
            )
            .is_err()
        );
        assert_eq!(h.headers["x-kubeify-event"], h.json()["type"]);
        assert_eq!(h.json()["version"], 1);
        assert!(!h.body.contains("never-sent"));
    }
    let backup_hook = hooks
        .iter()
        .find(|h| h.json()["type"] == "backup.failed")
        .unwrap()
        .json();
    assert_eq!(backup_hook["project_id"], project_a.as_str());
    // The raw error (hosts, buckets) stays on the backup's page: the
    // message carries the Activity feed's code instead.
    assert_eq!(backup_hook["data"]["error_code"], "destination_unreachable");
    assert!(
        backup_hook["detail"]
            .as_str()
            .unwrap()
            .contains("could not be reached"),
        "{backup_hook}"
    );
    assert!(
        !backup_hook.to_string().contains("internal.corp"),
        "{backup_hook}"
    );
    assert!(!contents.iter().any(|c| c.contains("internal.corp")));
    assert_eq!(
        backup_hook["url"],
        format!("https://kubeify.test/backups/{backup_id}")
    );

    // Retries on 5xx: two 503s, then each failure delivered once.
    let flaky_hits = rx.hits("/flaky/");
    assert_eq!(rx.ok_hits("/flaky/").len(), 2, "{flaky_hits:?}");
    assert_eq!(flaky_hits.len(), 4);
    let attempts: i64 = sqlx::query_scalar(
        "SELECT sum(attempts)::bigint FROM notification_deliveries WHERE channel_id = $1 AND status = 'sent'",
    )
    .bind(id(&flaky).parse::<Uuid>().unwrap())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(attempts, 4);

    // Email: the ops list got the security event and the host updates once each.
    let mails = smtp.received();
    let to = |addr: &str| -> Vec<String> {
        mails
            .iter()
            .filter(|m| m.to.iter().any(|t| t.contains(addr)))
            // Joining the org was an (emailed) invite, not a notification.
            .filter(|m| !m.data.contains("invited you to join"))
            .map(|m| m.data.clone())
            .collect()
    };
    let ops = to("ops@example.com");
    assert_eq!(ops.len(), 2, "{ops:?}");
    assert!(ops.iter().any(|m| m.contains("Repeated failed sign-ins")));
    assert!(
        ops.iter()
            .any(|m| m.contains("Updates available for server edge-1"))
    );
    // Personal email: the approver hears about the approval; viewers only
    // about deploy failures in the project they can read.
    let approver_mail = to("approver@example.com");
    assert_eq!(approver_mail.len(), 1, "{approver_mail:?}");
    assert!(approver_mail[0].contains("waits for approval"));
    let va_mail = to("viewer-a@example.com");
    assert_eq!(va_mail.len(), 1, "{va_mail:?}");
    assert!(va_mail[0].contains("shop-api"));
    let vb_mail = to("viewer-b@example.com");
    assert_eq!(vb_mail.len(), 1, "{vb_mail:?}");
    assert!(vb_mail[0].contains("labs-api") && !vb_mail[0].contains("shop-api"));

    // The delivery log: suppressed repeats are visible, nothing failed.
    let log = expect(
        &o.get(&format!(
            "/api/v1/notification-channels/{}/deliveries",
            id(&telegram)
        ))
        .await,
        200,
    );
    let statuses: Vec<&str> = log["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == "sent").count(),
        3,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|s| **s == "suppressed").count(),
        1,
        "{statuses:?}"
    );
    let failed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_deliveries WHERE status = 'failed'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(failed, 0);
    let mine = expect(&va.get("/api/v1/me/notification-deliveries").await, 200);
    assert_eq!(mine["deliveries"].as_array().unwrap().len(), 1);
    expect(
        &va.get(&format!("/api/v1/orgs/{org}/notification-deliveries"))
            .await,
        403,
    );

    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channels_api_tests_and_turns_off_failing_channels() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let org = org.to_string();
    let (rx, base) = Receiver::start(0).await;
    let smtp = MockSmtp::start().await;
    let s = start(&db, &format!("{base}/telegram"), &[]).await;
    let o = Api::new(&s, Some(&owner));
    configure_mail(&o, &smtp).await;

    // Validation and SSRF refusals.
    let bad = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/notification-channels"),
            json!({"kind": "webhook", "name": "Meta", "settings": {"url": "http://169.254.169.254/latest/meta-data"}}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"][0]["field"], "settings/url");
    assert_eq!(bad["errors"][0]["code"], "address_refused");
    let bad = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/notification-channels"),
            json!({"kind": "telegram", "name": "T", "settings": {"bot_token": "nope", "chat_id": "x y", "address": "a@b.c"}}),
        )
        .await,
        422,
    );
    let fields: Vec<&str> = bad["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert!(
        fields.contains(&"settings/bot_token")
            && fields.contains(&"settings/chat_id")
            && fields.contains(&"settings/address"),
        "{fields:?}"
    );

    // Members see names, not destinations; strangers nothing; only managers change.
    let viewer = common::user(&db, "viewer@example.com").await;
    member(&o, &org, viewer.id.as_uuid(), BuiltinRole::Viewer, None).await;
    let stranger = common::user(&db, "stranger@example.com").await;
    let broken = channel(&o, &org, "webhook", "Broken", json!({"url": format!("{base}/broken/1"), "signing_secret": "a-signing-secret-of-our-own-123"})).await;
    assert!(
        broken["signing_secret"].is_null(),
        "own secrets are not echoed"
    );
    let cid = broken["channel"]["id"].as_str().unwrap().to_owned();
    let v = Api::new(&s, Some(&viewer));
    let seen = expect(
        &v.get(&format!("/api/v1/orgs/{org}/notification-channels"))
            .await,
        200,
    );
    assert_eq!(seen["can_manage"], false);
    assert!(seen["channels"][0]["host"].is_null());
    // Council R2 (GLM 9 N1): delivery health, the last success included,
    // is for managers only.
    sqlx::query("UPDATE notification_channels SET last_success_at = now()")
        .execute(&db.pool)
        .await
        .unwrap();
    let seen = expect(
        &v.get(&format!("/api/v1/orgs/{org}/notification-channels"))
            .await,
        200,
    );
    assert!(seen["channels"][0]["last_success_at"].is_null(), "{seen}");
    let managed = expect(
        &o.get(&format!("/api/v1/orgs/{org}/notification-channels"))
            .await,
        200,
    );
    assert!(
        managed["channels"][0]["last_success_at"].is_string(),
        "{managed}"
    );
    expect(
        &v.post(
            &format!("/api/v1/notification-channels/{cid}/test"),
            json!({}),
        )
        .await,
        403,
    );
    expect(
        &v.patch(
            &format!("/api/v1/notification-channels/{cid}"),
            json!({"enabled": false}),
        )
        .await,
        403,
    );
    expect(
        &Api::new(&s, Some(&stranger))
            .get(&format!("/api/v1/notification-channels/{cid}"))
            .await,
        404,
    );
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({"rules": [{"channel_id": cid, "events": ["deploy.exploded"]}]}),
        )
        .await,
        422,
    );

    // Test send reports the receiver's answer.
    let t = expect(
        &o.post(
            &format!("/api/v1/notification-channels/{cid}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], false);
    assert!(t["message"].as_str().unwrap().contains("404"), "{t}");
    let ok = channel(
        &o,
        &org,
        "slack",
        "Slack",
        json!({"webhook_url": format!("{base}/slack/T/B/c")}),
    )
    .await;
    let ok_id = ok["channel"]["id"].as_str().unwrap();
    let t = expect(
        &o.post(
            &format!("/api/v1/notification-channels/{ok_id}/test"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(t["ok"], true, "{t}");
    assert!(
        rx.ok_hits("/slack/")[0].json()["text"]
            .as_str()
            .unwrap()
            .contains("Test notification")
    );

    // Rotating the signing secret returns the new one once.
    let rotated = expect(
        &o.patch(
            &format!("/api/v1/notification-channels/{cid}"),
            json!({"rotate_signing_secret": true}),
        )
        .await,
        200,
    );
    assert!(
        rotated["signing_secret"]
            .as_str()
            .unwrap()
            .starts_with("whsec_")
    );

    // Five permanent failures in a row turn the channel off and tell the
    // notification managers (the owner, by personal email).
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({"rules": [{"channel_id": cid, "events": ["disk.low"]}]}),
        )
        .await,
        200,
    );
    for i in 0..5 {
        kubeify_server::hostmaint::events::record(
            s.state(),
            "disk.low",
            Uuid::now_v7(),
            &format!("node-{i}"),
            json!({"free_percent": 1.0, "threshold_percent": 10}),
        )
        .await;
    }
    settle(&db).await;
    let got = expect(
        &o.get(&format!("/api/v1/notification-channels/{cid}")).await,
        200,
    );
    assert_eq!(got["enabled"], false, "{got}");
    assert!(
        got["disabled_reason"]
            .as_str()
            .unwrap()
            .contains("repeated delivery failures")
    );
    assert!(got["last_error"].as_str().unwrap().contains("404"));
    let statuses: Vec<String> = sqlx::query_scalar(
        "SELECT status FROM notification_deliveries WHERE channel_id = $1 ORDER BY created_at",
    )
    .bind(cid.parse::<Uuid>().unwrap())
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        statuses.iter().filter(|s| *s == "failed").count(),
        5,
        "{statuses:?}"
    );
    assert_eq!(
        rx.hits("/broken/").len(),
        6,
        "5 failed deliveries + the test send"
    );
    let mails = smtp.wait_for(1).await;
    assert!(
        mails
            .iter()
            .any(|m| m.to.iter().any(|t| t.contains("owner@example.com"))
                && m.data.contains("was turned off")),
        "{mails:?}"
    );
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'notification_channel.disabled'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);

    // Turning it back on clears the failure count.
    let on = expect(
        &o.patch(
            &format!("/api/v1/notification-channels/{cid}"),
            json!({"enabled": true}),
        )
        .await,
        200,
    );
    assert_eq!(on["channel"]["enabled"], true);
    assert_eq!(on["channel"]["consecutive_failures"], 0);
    assert!(on["channel"]["disabled_reason"].is_null());

    // Deleting takes the rules with it.
    expect(
        &o.delete(&format!("/api/v1/notification-channels/{cid}"), None)
            .await,
        204,
    );
    let rules = expect(
        &o.get(&format!("/api/v1/orgs/{org}/notification-rules"))
            .await,
        200,
    );
    assert_eq!(rules["rules"], json!([]));
    s.shutdown().await;
}

/// Phase 10 security review A #2: a user's own security events reach only
/// the orgs they administer (`member:manage` or `audit:read`), never an
/// org that enrolled them (or that they joined as a viewer).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_events_reach_only_orgs_the_subject_administers() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org_a) = common::first_owner(&db).await;
    let org_a = org_a.to_string();
    let (rx, base) = Receiver::start(0).await;
    let s = start(&db, &format!("{base}/telegram"), &[]).await;
    let o = Api::new(&s, Some(&owner));

    // The victim administers tenant A.
    let victim = common::user(&db, "victim@tenant-a.example").await;
    member(&o, &org_a, victim.id.as_uuid(), BuiltinRole::Admin, None).await;
    // Tenant B (another org admin's): it "adds" the victim, who accepts
    // only as a viewer.
    let org_b = expect(
        &o.post("/api/v1/orgs", json!({"name": "Tenant B"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let invited = expect(
        &o.post(
            &format!("/api/v1/orgs/{org_b}/members"),
            json!({"email": "victim@tenant-a.example", "role_id": BuiltinRole::Viewer.id().to_string()}),
        )
        .await,
        202,
    );
    // Not a member until they accept.
    let v = Api::new(&s, Some(&victim));
    let orgs = expect(&v.get("/api/v1/orgs").await, 200);
    assert_eq!(orgs["items"].as_array().unwrap().len(), 1, "{orgs}");
    expect(
        &v.post(
            &format!(
                "/api/v1/me/invites/{}/accept",
                invited["invite"]["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await,
        200,
    );
    for (org, path) in [(&org_a, "/hook/a"), (&org_b, "/hook/b")] {
        let hook = channel(
            &o,
            org,
            "webhook",
            "Security sink",
            json!({"url": format!("{base}{path}")}),
        )
        .await;
        expect(
            &o.put(
                &format!("/api/v1/orgs/{org}/notification-rules"),
                json!({"rules": [{"channel_id": hook["channel"]["id"], "events": ["security.*"]}]}),
            )
            .await,
            200,
        );
    }

    // Repeated failed sign-ins on the victim's account.
    let hash = s
        .state()
        .auth
        .hasher
        .hash(&SecretString::new("correct horse battery"))
        .await
        .unwrap();
    kubeify_db::auth::set_password_hash(&db.pool, victim.id, &hash)
        .await
        .unwrap();
    let anon = common::auth::Browser::new(s.local_addr());
    for _ in 0..3 {
        let r = anon
            .post(
                "/api/v1/auth/login",
                json!({"email": victim.email, "password": "wrong password here"}),
            )
            .await;
        assert_eq!(r.status.as_u16(), 401, "{:?}", r.body);
    }
    settle(&db).await;
    let a = kinds_of_webhook(&rx.ok_hits("/hook/a"));
    assert_eq!(count(&a, "security.brute_force"), 1, "{a:?}");
    let b = rx.hits("/hook/b");
    assert!(b.is_empty(), "tenant B received {:?}", kinds_of_webhook(&b));
    s.shutdown().await;
}

/// Council round 1 (Phase 9): the delivery log pages through deliveries
/// that share a timestamp; a failed delivery does not reset the repeat
/// counter; channel rate limits hold under concurrent workers; one
/// person's email burst is held back and summed up in their next email;
/// instance-wide events load only the people who can hold the audience's
/// permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_paging_rate_limits_and_email_bursts() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let org = org.to_string();
    let (rx, base) = Receiver::start(0).await;
    let smtp = MockSmtp::start().await;
    let s = start(
        &db,
        &format!("{base}/telegram"),
        &[("KUBEIFY_NOTIFICATIONS_EMAIL_PER_MINUTE", "2")],
    )
    .await;
    let o = Api::new(&s, Some(&owner));
    configure_mail(&o, &smtp).await;
    let id = |v: &Value| v["channel"]["id"].as_str().unwrap().to_owned();

    // --- One event, seven channels: every delivery shares created_at. ----
    let mut hooks = Vec::new();
    for i in 0..7 {
        let c = channel(
            &o,
            &org,
            "webhook",
            &format!("Hook {i}"),
            json!({"url": format!("{base}/ok/{i}")}),
        )
        .await;
        hooks.push(json!({"channel_id": id(&c), "events": ["update.available"]}));
    }
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({ "rules": hooks }),
        )
        .await,
        200,
    );
    kubeify_server::hostmaint::events::record(
        s.state(),
        "update.available",
        Uuid::now_v7(),
        "node-u",
        json!({"items": [{}], "security_updates": 0}),
    )
    .await;
    settle(&db).await;
    let mut seen = HashSet::new();
    let mut events = HashSet::new();
    let mut before: Option<String> = None;
    let mut pages = 0;
    loop {
        let url = match &before {
            Some(b) => format!("/api/v1/orgs/{org}/notification-deliveries?limit=3&before={b}"),
            None => format!("/api/v1/orgs/{org}/notification-deliveries?limit=3"),
        };
        let page = expect(&o.get(&url).await, 200);
        for d in page["deliveries"].as_array().unwrap() {
            assert!(seen.insert(d["id"].as_str().unwrap().to_owned()), "{d}");
            events.insert(d["event_id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        match page["next_before"].as_str() {
            Some(b) => before = Some(b.to_owned()),
            None => break,
        }
        assert!(pages < 10);
    }
    assert_eq!(seen.len(), 7, "every delivery of the event, once");
    assert_eq!(events.len(), 1);
    assert_eq!(pages, 3);
    // A bare RFC 3339 time still works as `before`; garbage does not.
    let all = expect(
        &o.get(&format!(
            "/api/v1/orgs/{org}/notification-deliveries?before=2999-01-01T00:00:00Z"
        ))
        .await,
        200,
    );
    assert_eq!(all["deliveries"].as_array().unwrap().len(), 7);
    expect(
        &o.get(&format!(
            "/api/v1/orgs/{org}/notification-deliveries?before=nope"
        ))
        .await,
        422,
    );

    // --- A failed delivery does not reset the repeat counter. -------------
    let broken = channel(
        &o,
        &org,
        "webhook",
        "Broken",
        json!({"url": format!("{base}/broken/1")}),
    )
    .await;
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({"rules": [{"channel_id": id(&broken), "events": ["disk.low"]}]}),
        )
        .await,
        200,
    );
    let flappy = Uuid::now_v7();
    for _ in 0..2 {
        kubeify_server::hostmaint::events::record(
            s.state(),
            "disk.low",
            flappy,
            "node-f",
            json!({"free_percent": 1.0, "threshold_percent": 10}),
        )
        .await;
        settle(&db).await;
    }
    let rows: Vec<(String, i32)> = sqlx::query_as(
        "SELECT status, coalesced FROM notification_deliveries WHERE channel_id = $1
         ORDER BY created_at, id",
    )
    .bind(id(&broken).parse::<Uuid>().unwrap())
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [("failed".to_owned(), 0), ("failed".to_owned(), 1)],
        "the second message still reports the first, undelivered one"
    );

    // --- Rate limits under 8 concurrent workers. ---------------------------
    let burst = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/notification-channels"),
            json!({"kind": "webhook", "name": "Burst", "rate_limit_per_minute": 3,
                   "settings": {"url": format!("{base}/burst/1")}}),
        )
        .await,
        201,
    );
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({"rules": [{"channel_id": id(&burst), "events": ["disk.low"]}]}),
        )
        .await,
        200,
    );
    expect(
        &o.put(
            "/api/v1/me/notifications",
            json!({"email_events": ["disk.low"]}),
        )
        .await,
        200,
    );
    for i in 0..10 {
        kubeify_server::hostmaint::events::record(
            s.state(),
            "disk.low",
            Uuid::now_v7(),
            &format!("node-b{i}"),
            json!({"free_percent": 1.0, "threshold_percent": 10}),
        )
        .await;
    }
    let burst_id = id(&burst).parse::<Uuid>().unwrap();
    let owner_id = owner.id.as_uuid();
    let counts = || async {
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT count(*) FILTER (WHERE channel_id = $1 AND status = 'sent'),
                    count(*) FILTER (WHERE channel_id = $1 AND status = 'pending'),
                    count(*) FILTER (WHERE user_id = $2 AND status = 'sent'),
                    count(*) FILTER (WHERE user_id = $2 AND status = 'suppressed'
                                     AND last_error = $3)
             FROM notification_deliveries",
        )
        .bind(burst_id)
        .bind(owner_id)
        .bind(kubeify_db::notify::EMAIL_HELD_NOTE)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    wait_for("the burst to be sent or held", || async {
        let (sent, pending, mails, held) = counts().await;
        sent == 3 && pending == 7 && mails == 2 && held == 8
    })
    .await;
    // Nothing more goes out within the minute.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(counts().await, (3, 7, 2, 8));
    assert_eq!(rx.hits("/burst/").len(), 3, "at most 3 per minute");
    assert_eq!(smtp.wait_for(2).await.len(), 2);

    // A minute later, the next email says how many were held back.
    sqlx::query(
        "UPDATE notification_deliveries SET reserved_at = reserved_at - interval '2 minutes'
         WHERE user_id IS NOT NULL",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    kubeify_server::hostmaint::events::record(
        s.state(),
        "disk.low",
        Uuid::now_v7(),
        "node-late",
        json!({"free_percent": 1.0, "threshold_percent": 10}),
    )
    .await;
    let mails = smtp.wait_for(3).await;
    let last = mails
        .iter()
        .map(|m| m.data.replace("=\r\n", "").replace("=\n", ""))
        .find(|d| d.contains("node-late"))
        .unwrap();
    assert!(
        last.contains("8 other notification emails were held back"),
        "{last}"
    );

    // --- Instance-wide events load only possible recipients. ---------------
    use kubeify_db::notify::{PersonalReach, personal_candidates};
    let org_viewer = common::user(&db, "org-viewer@example.com").await;
    member(&o, &org, org_viewer.id.as_uuid(), BuiltinRole::Viewer, None).await;
    let p = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop"}),
        )
        .await,
        201,
    );
    let pid = p["project"]["id"].as_str().unwrap().to_owned();
    let project_viewer = common::user(&db, "project-viewer@example.com").await;
    member(
        &o,
        &org,
        project_viewer.id.as_uuid(),
        BuiltinRole::Viewer,
        Some(&pid),
    )
    .await;
    let _outsider = common::user(&db, "outsider@example.com").await;
    let ids = |reach| {
        let pool = db.pool.clone();
        async move {
            personal_candidates(&pool, reach)
                .await
                .unwrap()
                .into_iter()
                .map(|c| c.user_id)
                .collect::<HashSet<_>>()
        }
    };
    let owner_admin: bool = sqlx::query_scalar("SELECT instance_admin FROM users WHERE id = $1")
        .bind(owner_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(owner_admin);
    assert_eq!(
        ids(PersonalReach::InstanceAdmins).await,
        HashSet::from([owner_id])
    );
    assert_eq!(
        ids(PersonalReach::PoolReaders).await,
        HashSet::from([owner_id, org_viewer.id.as_uuid()])
    );
    assert_eq!(
        ids(PersonalReach::Members(org.parse().unwrap())).await,
        HashSet::from([
            owner_id,
            org_viewer.id.as_uuid(),
            project_viewer.id.as_uuid()
        ])
    );
    s.shutdown().await;
}

/// Council R2 (GLM 9 N2): personal emails held back by the rate limits are
/// not "similar ones held back" in the next message's coalescing count
/// (they have their own digest line).
#[tokio::test]
async fn rate_limit_holds_are_not_coalesced_repeats() {
    use kubeify_db::notify as ndb;
    let db = TestDatabase::migrated().await.unwrap();
    let user = common::user(&db, "held@example.com").await;
    let uid = user.id.as_uuid();
    let key = "disk.low:0193f0a0-0000-7000-8000-000000000001";
    for note in [Some(ndb::EMAIL_HELD_NOTE), None, Some(ndb::EMAIL_HELD_NOTE)] {
        let event = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO notification_events (id, version, kind, severity, title, coalesce_key)
             VALUES ($1, 1, 'disk.low', 'warning', 'Disk low', $2)",
        )
        .bind(event)
        .bind(key)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO notification_deliveries (id, event_id, user_id, status, last_error,
                                                  coalesce_key)
             VALUES ($1, $2, $3, 'suppressed', $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(event)
        .bind(uid)
        .bind(note)
        .bind(key)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    assert_eq!(
        ndb::suppressed_since_last(&db.pool, None, Some(uid), key)
            .await
            .unwrap(),
        1
    );
    assert_eq!(ndb::emails_held_since_last(&db.pool, uid).await.unwrap(), 2);
}

/// Final council: authorization is checked again when a queued delivery
/// is sent (and on every retry), not only when it was planned. A personal
/// email to someone removed from the org after planning, and a user's own
/// security event to the channel of an org they no longer administer, are
/// skipped with a reason; still-authorized targets get theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_deliveries_recheck_authorization_before_sending() {
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::notify::dispatch::DeliverJob;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org_a) = common::first_owner(&db).await;
    let org_a = org_a.to_string();
    let smtp = MockSmtp::start().await;
    let (rx, base) = Receiver::start(0).await;
    let s = start(&db, &format!("{base}/telegram"), &[]).await;
    let o = Api::new(&s, Some(&owner));
    configure_mail(&o, &smtp).await;
    let org_b = expect(
        &o.post("/api/v1/orgs", json!({"name": "Tenant B"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let stays = common::user(&db, "stays@example.com").await;
    let leaves = common::user(&db, "leaves@example.com").await;
    let victim = common::user(&db, "victim@example.com").await;
    let add = |org: String, user: Uuid, role: BuiltinRole| {
        let o = &o;
        async move {
            common::add_member(
                o,
                &format!("/api/v1/orgs/{org}/members"),
                json!({"user_id": user, "role_id": role.id().to_string()}),
            )
            .await["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    add(org_a.clone(), stays.id.as_uuid(), BuiltinRole::Viewer).await;
    let leaves_m = add(org_a.clone(), leaves.id.as_uuid(), BuiltinRole::Viewer).await;
    add(org_a.clone(), victim.id.as_uuid(), BuiltinRole::Admin).await;
    let victim_b = add(org_b.clone(), victim.id.as_uuid(), BuiltinRole::Admin).await;
    let mut hooks = HashMap::new();
    for (org, path) in [(&org_a, "/hook/a"), (&org_b, "/hook/b")] {
        let hook = channel(
            &o,
            org,
            "webhook",
            "Sink",
            json!({"url": format!("{base}{path}")}),
        )
        .await;
        hooks.insert(
            path,
            Uuid::parse_str(hook["channel"]["id"].as_str().unwrap()).unwrap(),
        );
    }

    // Planned while everyone was authorized (rows as the dispatcher
    // writes them; the events are already dispatched).
    let org_event = Uuid::now_v7();
    let subject_event = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO notification_events (id, version, kind, severity, title, org_id, dispatched_at)
         VALUES ($1, 1, 'certificate.expiring', 'warning', 'Certificate expiring', $2, now())",
    )
    .bind(org_event)
    .bind(Uuid::parse_str(&org_a).unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO notification_events (id, version, kind, severity, title, subject_user_id,
                                          dispatched_at)
         VALUES ($1, 1, 'security.brute_force', 'critical', 'Repeated failed sign-ins', $2, now())",
    )
    .bind(subject_event)
    .bind(victim.id.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    let delivery = |event: Uuid, org: Option<&str>, channel: Option<Uuid>, user: Option<Uuid>| {
        let pool = db.pool.clone();
        let org = org.map(|o| Uuid::parse_str(o).unwrap());
        async move {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO notification_deliveries (id, event_id, org_id, channel_id, user_id,
                                                      status)
                 VALUES ($1, $2, $3, $4, $5, 'pending')",
            )
            .bind(id)
            .bind(event)
            .bind(org)
            .bind(channel)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let d_stays = delivery(org_event, Some(&org_a), None, Some(stays.id.as_uuid())).await;
    let d_leaves = delivery(org_event, Some(&org_a), None, Some(leaves.id.as_uuid())).await;
    let d_hook_a = delivery(subject_event, Some(&org_a), Some(hooks["/hook/a"]), None).await;
    let d_hook_b = delivery(subject_event, Some(&org_b), Some(hooks["/hook/b"]), None).await;

    // Revoked while queued: `leaves` leaves org A, the victim leaves B.
    for m in [&leaves_m, &victim_b] {
        let (st, body) = o.delete(&format!("/api/v1/memberships/{m}"), None).await;
        assert!(st.is_success(), "{st} {body}");
    }
    for d in [d_stays, d_leaves, d_hook_a, d_hook_b] {
        s.state()
            .queue
            .enqueue(&DeliverJob { delivery_id: d }, EnqueueOptions::new())
            .await
            .unwrap();
    }
    settle(&db).await;

    let status = |d: Uuid| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT status, last_error FROM notification_deliveries WHERE id = $1",
            )
            .bind(d)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(status(d_stays).await.0, "sent");
    assert_eq!(status(d_hook_a).await.0, "sent");
    let (st, why) = status(d_leaves).await;
    assert_eq!(st, "skipped");
    assert!(why.unwrap_or_default().contains("revoked"));
    let (st, why) = status(d_hook_b).await;
    assert_eq!(st, "skipped");
    assert!(why.unwrap_or_default().contains("revoked"));

    // Only the notification emails (the invitations went to everyone).
    let to: Vec<String> = smtp
        .received()
        .iter()
        .filter(|m| m.data.contains("Certificate expiring"))
        .flat_map(|m| m.to.clone())
        .collect();
    assert!(to.iter().any(|t| t.contains("stays@")), "{to:?}");
    assert!(!to.iter().any(|t| t.contains("leaves@")), "{to:?}");
    assert_eq!(rx.ok_hits("/hook/a").len(), 1);
    assert!(rx.hits("/hook/b").is_empty(), "org B's channel was sent to");
    s.shutdown().await;
}

/// Security review (info): a Maintainer (`project:update`, no
/// `notification:manage`) may add and widen a project's rules, but not
/// mute or narrow an org default channel; an org admin may.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn narrowing_an_org_default_needs_notification_manage() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let org = org.to_string();
    let (_rx, base) = Receiver::start(0).await;
    let s = start(&db, &format!("{base}/telegram"), &[]).await;
    let o = Api::new(&s, Some(&owner));
    let project = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop"}),
        )
        .await,
        201,
    )["project"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let maint = common::user(&db, "maint@example.com").await;
    member(
        &o,
        &org,
        maint.id.as_uuid(),
        BuiltinRole::Maintainer,
        Some(&project),
    )
    .await;
    let m = Api::new(&s, Some(&maint));
    let id = |v: &Value| v["channel"]["id"].as_str().unwrap().to_owned();
    let alerts = id(&channel(
        &o,
        &org,
        "webhook",
        "Alerts",
        json!({"url": format!("{base}/hook/a")}),
    )
    .await);
    let extra = id(&channel(
        &o,
        &org,
        "webhook",
        "Extra",
        json!({"url": format!("{base}/hook/b")}),
    )
    .await);
    expect(
        &o.put(
            &format!("/api/v1/orgs/{org}/notification-rules"),
            json!({"rules": [{"channel_id": alerts, "events": ["deploy.*"]}]}),
        )
        .await,
        200,
    );
    let path = format!("/api/v1/projects/{project}/notification-rules");
    // Muting, fewer events, a higher severity: refused.
    for rule in [
        json!({"channel_id": alerts, "events": []}),
        json!({"channel_id": alerts, "events": ["deploy.failed"]}),
        json!({"channel_id": alerts, "events": ["deploy.*"], "min_severity": "error"}),
    ] {
        expect(&m.put(&path, json!({"rules": [rule.clone()]})).await, 403);
    }
    // Widening the default and adding a channel without one: allowed.
    expect(
        &m.put(
            &path,
            json!({"rules": [{"channel_id": alerts, "events": ["deploy.*", "backup.*"]},
                             {"channel_id": extra, "events": []}]}),
        )
        .await,
        200,
    );
    // The org admin may mute it; the Maintainer may then keep that rule
    // unchanged while editing others, but not narrow it further.
    expect(
        &o.put(
            &path,
            json!({"rules": [{"channel_id": alerts, "events": []}]}),
        )
        .await,
        200,
    );
    expect(
        &m.put(
            &path,
            json!({"rules": [{"channel_id": alerts, "events": []},
                             {"channel_id": extra, "events": ["deploy.failed"]}]}),
        )
        .await,
        200,
    );
    s.shutdown().await;
}
