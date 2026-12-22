//! `GET /orgs/{id}/attention`: what needs a look, filtered by the permission
//! of the page that shows each item.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use common::{Api, expect, first_owner, start, user};
use kubeify_core::ServerId;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

/// A server. Online ones hold a (pretend) stream of the running instance,
/// seen in the future, so the stale-session sweep leaves them online.
async fn add_server(db: &TestDatabase, name: &str, online: bool) -> ServerId {
    let id = ServerId::generate();
    let sql = if online {
        "INSERT INTO servers (id, name, status, last_seen_at, session_instance, session_id)
         VALUES ($1, $2, 'online', now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid())"
    } else {
        "INSERT INTO servers (id, name, status, last_seen_at)
         VALUES ($1, $2, 'offline', now() - interval '10 minutes')"
    };
    sqlx::query(sql)
        .bind(id.as_uuid())
        .bind(name)
        .execute(&db.pool)
        .await
        .unwrap();
    id
}

async fn app(api: &Api, env: &str, slug: &str, server: ServerId) -> String {
    expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": slug, "slug": slug, "kind": "app",
                   "placement": {"server_id": server.to_string()},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"},
                            "ports": [{"container_port": 80}]}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Records a finished deployment (the current release when it succeeded).
async fn deployment(db: &TestDatabase, resource: &str, number: i32, state: &str) {
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id, r.server_id, $3, 'deploy', $4, now()
         FROM resources r WHERE r.id = $2::uuid",
    )
    .bind(id)
    .bind(resource)
    .bind(number)
    .bind(state)
    .execute(&db.pool)
    .await
    .unwrap();
    if state == "succeeded" {
        sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2::uuid")
            .bind(id)
            .bind(resource)
            .execute(&db.pool)
            .await
            .unwrap();
    }
}

async fn set_status(db: &TestDatabase, resource: &str, state: &str) {
    sqlx::query(
        "UPDATE resources SET status = jsonb_build_object('state', $1::text), status_at = now()
         WHERE id = $2::uuid",
    )
    .bind(state)
    .bind(resource)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// A finished backup of `resource`, `ago` minutes ago.
async fn backup(db: &TestDatabase, resource: &str, status: &str, ago: i32) {
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name,
                              trigger, source_kind, status, dir, created_at, finished_at)
         SELECT gen_random_uuid(), r.org_id, r.project_id, r.environment_id, r.id, r.name,
                'manual', 'volume', $2, 'x', now() - make_interval(mins => $3),
                now() - make_interval(mins => $3)
         FROM resources r WHERE r.id = $1::uuid",
    )
    .bind(resource)
    .bind(status)
    .bind(ago)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// An uploaded certificate of `org` (None: the instance's) that expires in
/// `days` (negative: expired).
async fn certificate(db: &TestDatabase, org: Option<uuid::Uuid>, name: &str, days: i32) {
    sqlx::query(
        "INSERT INTO certificates (id, org_id, source, name, domains, chain_pem, key_ciphertext,
                                   not_before, not_after)
         VALUES (gen_random_uuid(), $1, 'custom', $2, ARRAY[$2], 'pem', '\\x00'::bytea,
                 now() - interval '60 days', now() + make_interval(days => $3))",
    )
    .bind(org)
    .bind(name)
    .bind(days)
    .execute(&db.pool)
    .await
    .unwrap();
}

fn kinds(list: &Value) -> Vec<(String, String)> {
    list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["kind"].as_str().unwrap().to_owned(),
                i["subject"]["name"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

fn has(list: &Value, kind: &str, subject: &str) -> bool {
    kinds(list).iter().any(|(k, s)| k == kind && s == subject)
}

fn item<'a>(list: &'a Value, kind: &str, subject: &str) -> &'a Value {
    list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == kind && i["subject"]["name"].as_str().unwrap_or("") == subject)
        .unwrap_or_else(|| panic!("no {kind} for {subject}: {list}"))
}

#[tokio::test]
async fn attention_lists_what_each_caller_may_open() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let core = add_server(&db, "core-1", true).await;
    let edge = add_server(&db, "edge-2", false).await;
    let shop = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let shop_id = shop["project"]["id"].as_str().unwrap().to_owned();
    let prod = shop["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = shop["environments"][1]["id"].as_str().unwrap().to_owned();

    // production: broken fails, steady runs but its latest deploy failed,
    // calm runs; staging: wobbly is degraded.
    let broken = app(&o, &prod, "broken", core).await;
    deployment(&db, &broken, 1, "succeeded").await;
    set_status(&db, &broken, "failed").await;
    let steady = app(&o, &prod, "steady", core).await;
    deployment(&db, &steady, 1, "succeeded").await;
    deployment(&db, &steady, 2, "failed").await;
    set_status(&db, &steady, "running").await;
    let calm = app(&o, &prod, "calm", core).await;
    deployment(&db, &calm, 1, "succeeded").await;
    set_status(&db, &calm, "running").await;
    let wobbly = app(&o, &staging, "wobbly", core).await;
    deployment(&db, &wobbly, 1, "succeeded").await;
    set_status(&db, &wobbly, "degraded").await;

    // Backups: broken's newest failed (an older one succeeded); calm's
    // newest succeeded after a failure; wobbly's newest is partial.
    backup(&db, &broken, "succeeded", 120).await;
    backup(&db, &broken, "failed", 10).await;
    backup(&db, &calm, "failed", 120).await;
    backup(&db, &calm, "succeeded", 10).await;
    backup(&db, &wobbly, "partial", 5).await;

    // Host maintenance on core-1: two packages, one a security update, and
    // a reboot pending; its last update run failed.
    sqlx::query(
        "INSERT INTO host_update_scans (server_id, scanned_at, report)
         VALUES ($1, now(), $2)",
    )
    .bind(core.as_uuid())
    .bind(json!({"package_manager": "apt", "reboot_required": true, "packages": [
        {"name": "openssl", "current": "3.0.1", "candidate": "3.0.2", "origin": "security", "security": true},
        {"name": "vim", "current": "9.0", "candidate": "9.1", "origin": "main", "security": false}
    ]}))
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO host_update_runs (id, server_id, group_key, kind, items, timing, state, finished_at)
         VALUES (gen_random_uuid(), $1, 'pool', 'update', '[]', 'now', 'failed', now())",
    )
    .bind(core.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();

    // Certificates: the org's expired, the instance's expires in 5 days, a
    // healthy one of each.
    certificate(&db, Some(org), "shop.example.com", -1).await;
    certificate(&db, Some(org), "fine.example.com", 60).await;
    certificate(&db, None, "panel.example.com", 5).await;
    certificate(&db, None, "steady.example.com", 80).await;

    // The owner (an instance admin) sees everything.
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert!(has(&list, "resource_failed", "broken"), "{list}");
    assert!(has(&list, "deploy_failed", "steady"), "{list}");
    assert!(has(&list, "resource_degraded", "wobbly"), "{list}");
    assert!(!has(&list, "resource_failed", "calm"), "{list}");
    assert!(has(&list, "server_offline", "edge-2"), "{list}");
    assert!(!has(&list, "server_offline", "core-1"), "{list}");
    let sec = item(&list, "security_updates", "core-1");
    assert_eq!(sec["count"], 1, "{sec}");
    assert_eq!(sec["total"], 2, "{sec}");
    assert_eq!(sec["section"], "servers", "{sec}");
    assert_eq!(sec["instance"], true, "{sec}");
    assert!(has(&list, "reboot_required", "core-1"), "{list}");
    assert_eq!(
        item(&list, "host_update_failed", "core-1")["detail"],
        "update"
    );
    assert!(has(&list, "backup_failed", "broken"), "{list}");
    assert!(!has(&list, "backup_failed", "calm"), "{list}");
    assert!(has(&list, "backup_partial", "wobbly"), "{list}");
    assert!(has(&list, "mail_not_configured", ""), "{list}");
    let expired = item(&list, "certificate_expired", "shop.example.com");
    assert_eq!(expired["severity"], "problem", "{expired}");
    assert_eq!(expired["instance"], false, "{expired}");
    let expiring = item(&list, "certificate_expiring", "panel.example.com");
    assert_eq!(expiring["severity"], "warning", "{expiring}");
    assert_eq!(expiring["instance"], true, "{expiring}");
    assert!(
        !kinds(&list)
            .iter()
            .any(|(_, s)| s.ends_with("steady.example.com") || s == "fine.example.com"),
        "{list}"
    );
    let broken_item = item(&list, "resource_failed", "broken");
    assert_eq!(
        broken_item["project"]["id"],
        shop_id.as_str(),
        "{broken_item}"
    );
    assert_eq!(broken_item["project"]["name"], "Shop", "{broken_item}");
    assert_eq!(
        broken_item["environment"]["name"], "production",
        "{broken_item}"
    );
    // Problems first.
    let severities: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["severity"].as_str().unwrap())
        .collect();
    let first_warning = severities.iter().position(|s| *s == "warning").unwrap();
    assert!(
        severities[first_warning..].iter().all(|s| *s == "warning"),
        "{severities:?}"
    );

    // An org-wide viewer reads the org and the pool, not the instance's
    // settings.
    let viewer = user(&db, "viewer@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": BuiltinRole::Viewer.id().to_string()}),
    )
    .await;
    let v = Api::new(&s, Some(&viewer));
    let list = expect(&v.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert!(has(&list, "resource_failed", "broken"), "{list}");
    assert!(has(&list, "backup_failed", "broken"), "{list}");
    assert!(
        has(&list, "server_offline", "edge-2"),
        "server:read at the org reads the pool: {list}"
    );
    assert!(has(&list, "security_updates", "core-1"), "{list}");
    assert!(
        has(&list, "certificate_expired", "shop.example.com"),
        "{list}"
    );
    assert!(!has(&list, "mail_not_configured", ""), "{list}");
    assert!(
        !has(&list, "certificate_expiring", "panel.example.com"),
        "{list}"
    );

    // A member granted only staging sees staging's resources and backups,
    // nothing of the pool (a scoped grant isn't an org-wide server:read)
    // and no org certificates (no org:read).
    let scoped = user(&db, "staging@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": scoped.id, "role_id": BuiltinRole::Viewer.id().to_string(),
               "project_id": shop_id, "environment_id": staging}),
    )
    .await;
    let sv = Api::new(&s, Some(&scoped));
    let list = expect(&sv.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    let got = kinds(&list);
    assert_eq!(
        got,
        vec![
            ("resource_degraded".to_owned(), "wobbly".to_owned()),
            ("backup_partial".to_owned(), "wobbly".to_owned()),
        ],
        "{list}"
    );

    // Someone outside the org can't tell it exists.
    let stranger = user(&db, "stranger@example.com").await;
    let st = Api::new(&s, Some(&stranger));
    expect(&st.get(&format!("/api/v1/orgs/{org}/attention")).await, 404);

    // Mail configured: no longer listed.
    sqlx::query(
        "INSERT INTO mail_settings (provider, from_address, settings)
         VALUES ('smtp', 'kubeify@example.com', '{}')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert!(!has(&list, "mail_not_configured", ""), "{list}");

    // A removed server's findings go with it.
    sqlx::query("UPDATE servers SET status = 'removed', removed_at = now() WHERE id = $1")
        .bind(edge.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert!(!has(&list, "server_offline", "edge-2"), "{list}");
}

/// A succeeded deployment of `resource` running `digest` (its current
/// release).
async fn release(db: &TestDatabase, resource: &str, digest: &str) {
    release_of(db, resource, &format!("registry.example.com/app@{digest}")).await;
}

/// A succeeded deployment of `resource` running the pinned `reference`
/// (its current release).
async fn release_of(db: &TestDatabase, resource: &str, reference: &str) {
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image_digest)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id, r.server_id,
                1 + (SELECT count(*) FROM deployments d WHERE d.resource_id = r.id)::int,
                'deploy', 'succeeded', now(), $3
         FROM resources r WHERE r.id = $2::uuid",
    )
    .bind(id)
    .bind(resource)
    .bind(reference)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2::uuid")
        .bind(id)
        .bind(resource)
        .execute(&db.pool)
        .await
        .unwrap();
    set_status(db, resource, "running").await;
}

/// The latest scan of `digest` on every server whose current release runs
/// it (results keyed by the digest itself): `None` counts for one not
/// scanned yet.
async fn scan(db: &TestDatabase, digest: &str, fixable: Option<(i32, i32)>) {
    if let Some((critical, high)) = fixable {
        sqlx::query(
            "INSERT INTO image_vuln_scans (scan_key, key_kind, platform, critical, high,
                                           fixable_critical, fixable_high)
             VALUES ($1, 'manifest', 'linux/amd64', $2, $3, $2, $3)
             ON CONFLICT (scan_key) DO UPDATE
                 SET critical = EXCLUDED.critical, high = EXCLUDED.high,
                     fixable_critical = EXCLUDED.fixable_critical,
                     fixable_high = EXCLUDED.fixable_high, scanned_at = now()",
        )
        .bind(digest)
        .bind(critical)
        .bind(high)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO image_scan_targets (image_digest, server_id, image_ref, state, scan_key)
         SELECT DISTINCT $1, d.server_id, d.image_digest, $2, $3
         FROM resources r JOIN deployments d ON d.id = r.current_deployment_id
         WHERE d.image_digest LIKE '%@' || $1
         ON CONFLICT (image_digest, server_id) DO UPDATE
             SET state = EXCLUDED.state, scan_key = EXCLUDED.scan_key",
    )
    .bind(digest)
    .bind(if fixable.is_some() { "ok" } else { "pending" })
    .bind(fixable.map(|_| digest))
    .execute(&db.pool)
    .await
    .unwrap();
}

/// An image update watch of `resource` whose last check ended in `result`.
async fn watch(db: &TestDatabase, resource: &str, enabled: bool, result: &str) {
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled, last_checked_at,
                                           last_result, last_message)
         SELECT r.id, r.org_id, $2, now(), $3, 'registry said no'
         FROM resources r WHERE r.id = $1::uuid",
    )
    .bind(resource)
    .bind(enabled)
    .bind(result)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// A finished update run of `server`; `automatic`: started by the
/// automatic security updates policy (`plan.automatic`).
async fn host_run(db: &TestDatabase, server: ServerId, state: &str, automatic: bool) {
    sqlx::query(
        "INSERT INTO host_update_runs (id, server_id, group_key, kind, items, plan, timing, state,
                                       finished_at)
         VALUES (gen_random_uuid(), $1, 'pool', 'update', '[]', jsonb_build_object('automatic', $2),
                 'window', $3, now())",
    )
    .bind(server.as_uuid())
    .bind(automatic)
    .bind(state)
    .execute(&db.pool)
    .await
    .unwrap();
}

const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const D3: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const D4: &str = "sha256:4444444444444444444444444444444444444444444444444444444444444444";
const D5: &str = "sha256:5555555555555555555555555555555555555555555555555555555555555555";

/// Image vulnerabilities, image update checks and automatic security
/// updates (decisions n68, n70-n72), filtered like the rest.
#[tokio::test]
async fn attention_lists_security_findings() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let core = add_server(&db, "core-1", true).await;
    let edge = add_server(&db, "edge-2", true).await;
    let shop = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let shop_id = shop["project"]["id"].as_str().unwrap().to_owned();
    let prod = shop["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = shop["environments"][1]["id"].as_str().unwrap().to_owned();

    // production: exposed (fixable critical + high), clean (nothing
    // fixable), fresh (not scanned yet); staging: patchy (fixable high).
    let exposed = app(&o, &prod, "exposed", core).await;
    release(&db, &exposed, D1).await;
    scan(&db, D1, Some((1, 2))).await;
    let clean = app(&o, &prod, "clean", core).await;
    release(&db, &clean, D2).await;
    scan(&db, D2, Some((0, 0))).await;
    let fresh = app(&o, &prod, "fresh", core).await;
    release(&db, &fresh, D3).await;
    scan(&db, D3, None).await;
    let patchy = app(&o, &staging, "patchy", core).await;
    release(&db, &patchy, D4).await;
    scan(&db, D4, Some((0, 1))).await;

    // Image updates: patchy's check fails; clean's watch (also failing) is off.
    watch(&db, &patchy, true, "error").await;
    watch(&db, &clean, false, "error").await;
    watch(&db, &fresh, true, "up_to_date").await;

    // Another org's vulnerable resource stays in that org.
    let other = expect(&o.post("/api/v1/orgs", json!({"name": "Bravo"})).await, 201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let elsewhere = expect(
        &o.post(
            &format!("/api/v1/orgs/{other}/projects"),
            json!({"name": "Elsewhere", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let elsewhere_env = elsewhere["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let foreign = app(&o, &elsewhere_env, "foreign", core).await;
    release(&db, &foreign, D5).await;
    scan(&db, D5, Some((3, 0))).await;

    // core-1: its last run was an automatic security update, rolled back;
    // edge-2: an update someone started failed.
    host_run(&db, core, "rolled_back", true).await;
    host_run(&db, edge, "failed", false).await;

    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    let v = item(&list, "image_vulnerabilities", "exposed");
    assert_eq!(v["severity"], "problem", "{v}");
    assert_eq!(v["section"], "projects", "{v}");
    assert_eq!(v["count"], 3, "{v}");
    assert_eq!(v["detail"], "critical", "{v}");
    assert_eq!(v["instance"], false, "{v}");
    assert_eq!(v["project"]["id"], shop_id.as_str(), "{v}");
    assert_eq!(v["environment"]["name"], "production", "{v}");
    let v = item(&list, "image_vulnerabilities", "patchy");
    assert_eq!(v["severity"], "warning", "{v}");
    assert_eq!(v["count"], 1, "{v}");
    assert_eq!(v["detail"], "high", "{v}");
    assert!(!has(&list, "image_vulnerabilities", "clean"), "{list}");
    assert!(!has(&list, "image_vulnerabilities", "fresh"), "{list}");
    assert!(!has(&list, "image_vulnerabilities", "foreign"), "{list}");
    let u = item(&list, "image_update_failed", "patchy");
    assert_eq!(u["severity"], "warning", "{u}");
    assert_eq!(u["environment"]["name"], "staging", "{u}");
    assert!(u["at"].is_string(), "{u}");
    assert!(!has(&list, "image_update_failed", "clean"), "{list}");
    assert!(!has(&list, "image_update_failed", "fresh"), "{list}");
    let a = item(&list, "auto_security_update_failed", "core-1");
    assert_eq!(a["severity"], "problem", "{a}");
    assert_eq!(a["section"], "servers", "{a}");
    assert_eq!(a["instance"], true, "{a}");
    assert!(!has(&list, "host_update_failed", "core-1"), "{list}");
    assert_eq!(
        item(&list, "host_update_failed", "edge-2")["detail"],
        "update"
    );
    assert!(
        !has(&list, "auto_security_update_failed", "edge-2"),
        "{list}"
    );

    // The other org lists its own.
    let list = expect(
        &o.get(&format!("/api/v1/orgs/{other}/attention")).await,
        200,
    );
    assert!(has(&list, "image_vulnerabilities", "foreign"), "{list}");
    assert!(!has(&list, "image_vulnerabilities", "exposed"), "{list}");

    // A member granted only staging: staging's findings, none of the pool.
    let scoped = user(&db, "staging@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": scoped.id, "role_id": BuiltinRole::Viewer.id().to_string(),
               "project_id": shop_id, "environment_id": staging}),
    )
    .await;
    let sv = Api::new(&s, Some(&scoped));
    let list = expect(&sv.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    let mut got = kinds(&list);
    got.sort();
    assert_eq!(
        got,
        vec![
            ("image_update_failed".to_owned(), "patchy".to_owned()),
            ("image_vulnerabilities".to_owned(), "patchy".to_owned()),
        ],
        "{list}"
    );

    // An org-wide viewer reads the pool too.
    let viewer = user(&db, "viewer@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": BuiltinRole::Viewer.id().to_string()}),
    )
    .await;
    let vw = Api::new(&s, Some(&viewer));
    let list = expect(&vw.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert!(has(&list, "image_vulnerabilities", "exposed"), "{list}");
    assert!(
        has(&list, "auto_security_update_failed", "core-1"),
        "{list}"
    );

    // A newer manual run that succeeded clears it; a fixed image clears its
    // finding.
    host_run(&db, core, "succeeded", false).await;
    sqlx::query(
        "UPDATE image_vuln_scans SET fixable_critical = 0, fixable_high = 0 WHERE scan_key = $1",
    )
    .bind(D1)
    .execute(&db.pool)
    .await
    .unwrap();
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert!(
        !has(&list, "auto_security_update_failed", "core-1"),
        "{list}"
    );
    assert!(!has(&list, "image_vulnerabilities", "exposed"), "{list}");
}

/// A deployment request of `resource` in `state`.
async fn request(
    db: &TestDatabase,
    resource: &str,
    state: &str,
    requested_by: Option<uuid::Uuid>,
    approver_role: Option<uuid::Uuid>,
) -> uuid::Uuid {
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployment_requests (id, org_id, project_id, environment_id, resource_id,
                                          number, trigger, state, required_approvals,
                                          approver_role_id, config, config_hash, replicas,
                                          requested_by, requested_label, expires_at)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id,
                1 + (SELECT count(*) FROM deployment_requests x WHERE x.resource_id = r.id)::int,
                'deploy', $3, 1, $5, '{}', 'h', 1, $4, 'someone', now() + interval '1 day'
         FROM resources r WHERE r.id = $2::uuid",
    )
    .bind(id)
    .bind(resource)
    .bind(state)
    .bind(requested_by)
    .bind(approver_role)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// Approvals wait for the users who can decide them: never one's own,
/// never one already decided, never without `deploy:approve` (or the
/// environment's approver role).
#[tokio::test]
async fn approvals_count_only_what_the_caller_can_decide() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let core = add_server(&db, "core-1", true).await;
    let shop = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let prod = shop["environments"][0]["id"].as_str().unwrap().to_owned();
    let shop_api = app(&o, &prod, "shop-api", core).await;
    let web = app(&o, &prod, "web", core).await;
    let owner_id = owner.id.as_uuid();
    // The owner's own request; Kubeify's (an image update); one the owner
    // already approved; one only owners may approve; a decided one.
    request(&db, &shop_api, "pending", Some(owner_id), None).await;
    request(&db, &shop_api, "pending", None, None).await;
    let approved = request(&db, &web, "pending", None, None).await;
    sqlx::query(
        "INSERT INTO deployment_approvals (request_id, user_id, user_label, decision)
         VALUES ($1, $2, 'owner', 'approve')",
    )
    .bind(approved)
    .bind(owner_id)
    .execute(&db.pool)
    .await
    .unwrap();
    request(
        &db,
        &web,
        "pending",
        None,
        Some(BuiltinRole::Owner.id().as_uuid()),
    )
    .await;
    request(&db, &web, "rejected", None, None).await;

    let waiting = |list: &Value| -> Option<i64> {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "approvals_waiting")
            .map(|i| i["count"].as_i64().unwrap())
    };
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert_eq!(waiting(&list), Some(2), "{list}");

    // A maintainer: everything pending but the owners-only one.
    let maintainer = user(&db, "maintainer@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": maintainer.id, "role_id": BuiltinRole::Maintainer.id().to_string()}),
    )
    .await;
    let m = Api::new(&s, Some(&maintainer));
    let list = expect(&m.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert_eq!(waiting(&list), Some(3), "{list}");

    // A viewer (and a deployer) can't approve: no approval item at all.
    for (email, role) in [
        ("viewer@example.com", BuiltinRole::Viewer),
        ("deployer@example.com", BuiltinRole::Deployer),
    ] {
        let u = user(&db, email).await;
        common::add_member(
            &o,
            &format!("/api/v1/orgs/{org}/members"),
            json!({"user_id": u.id, "role_id": role.id().to_string()}),
        )
        .await;
        let a = Api::new(&s, Some(&u));
        let list = expect(&a.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
        assert_eq!(waiting(&list), None, "{email}: {list}");
    }
}

/// `vulnerability.found` names the image as each recipient references it:
/// the same digest pulled through two orgs' repositories never shows one
/// org's repository name to the other.
#[tokio::test]
async fn vulnerability_announcements_use_each_resources_own_reference() {
    use kubeify_core::vulnscan::{Counts, Finding, Severity, Summary};
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let core = add_server(&db, "core-1", true).await;
    let env_of = |v: &Value| v["environments"][0]["id"].as_str().unwrap().to_owned();
    let a_env = env_of(&expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Alpha", "environments": ["production"]}),
        )
        .await,
        201,
    ));
    let other = expect(&o.post("/api/v1/orgs", json!({"name": "Bravo"})).await, 201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_env = env_of(&expect(
        &o.post(
            &format!("/api/v1/orgs/{other}/projects"),
            json!({"name": "Bravo app", "environments": ["production"]}),
        )
        .await,
        201,
    ));
    // The test drives scans itself: the scan leader stays out of it.
    sqlx::query("UPDATE vuln_scan_policy SET enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();
    let a_ref = format!("registry.example.com/alpha/app@{D1}");
    let b_ref = format!("registry.example.com/bravo-private/secret-name@{D1}");
    let a = app(&o, &a_env, "alpha-app", core).await;
    release_of(&db, &a, &a_ref).await;
    let b = app(&o, &b_env, "bravo-app", core).await;
    release_of(&db, &b, &b_ref).await;
    // Scanned through org A's reference: the platform image both run.
    let platform = format!("sha256:{}", "ab".repeat(32));
    sqlx::query(
        "INSERT INTO image_vuln_scans (scan_key, key_kind, platform)
         VALUES ($1, 'manifest', 'linux/amd64')",
    )
    .bind(&platform)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO image_scan_targets (image_digest, server_id, image_ref, state, scan_key)
         VALUES ($1, $2, $3, 'ok', $4)",
    )
    .bind(D1)
    .bind(core.as_uuid())
    .bind(&a_ref)
    .bind(&platform)
    .execute(&db.pool)
    .await
    .unwrap();
    let summary = Summary {
        counts: Counts {
            critical: 1,
            ..Counts::default()
        },
        fixable: Counts {
            critical: 1,
            ..Counts::default()
        },
        findings: vec![Finding {
            id: "CVE-2026-0001".into(),
            severity: Severity::Critical,
            package: "openssl".into(),
            installed: "3.0.0".into(),
            fixed: Some("3.0.1".into()),
            source: "os".into(),
            title: None,
            url: None,
        }],
        ..Summary::default()
    };
    kubeify_server::vulnscan::announce(s.state(), &platform, &summary).await;
    let found: Vec<(String, Value)> = sqlx::query_as(
        "SELECT target_id, metadata FROM audit_log WHERE action = 'vulnerability.found'
         ORDER BY target_id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    for (target, meta) in &found {
        let want = if *target == a { &a_ref } else { &b_ref };
        assert_eq!(meta["image"], want.as_str(), "{target}: {meta}");
        assert_eq!(meta["image_digest"], D1, "{meta}");
        assert_eq!(meta["platform_digest"], platform.as_str(), "{meta}");
    }
    let leaked = found
        .iter()
        .find(|(t, _)| *t == b)
        .map(|(_, m)| m.to_string())
        .unwrap();
    assert!(!leaked.contains("alpha/app"), "{leaked}");
}

/// Scan results are per platform image (Sol R2 #5, #6): the same
/// multi-platform digest on an amd64 server and on two arm servers running
/// different variants (v6, v7) shows each resource the results of the
/// platform image its server runs. A claimed batch keeps its ID and its
/// members (reference, request generation) until its outcomes are stored;
/// a request under another reference meanwhile is a new generation the
/// old batch's outcome does not clear.
#[tokio::test]
async fn scans_are_per_platform_image_and_batches_keep_their_members() {
    use kubeify_db::vulnscan as vdb;
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    // The test drives scans itself: the scan leader stays out of it.
    sqlx::query("UPDATE vuln_scan_policy SET enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();
    let amd = add_server(&db, "amd-1", true).await;
    let arm6 = add_server(&db, "arm-6", true).await;
    let arm7 = add_server(&db, "arm-7", true).await;
    for (server, arch) in [(amd, "x86_64"), (arm6, "arm"), (arm7, "arm")] {
        sqlx::query("UPDATE servers SET arch = $2 WHERE id = $1")
            .bind(server.as_uuid())
            .bind(arch)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    let shop = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let prod = shop["environments"][0]["id"].as_str().unwrap().to_owned();
    let on_amd = app(&o, &prod, "on-amd", amd).await;
    release(&db, &on_amd, D1).await;
    let on_arm6 = app(&o, &prod, "on-arm6", arm6).await;
    release(&db, &on_arm6, D1).await;
    let on_arm7 = app(&o, &prod, "on-arm7", arm7).await;
    release(&db, &on_arm7, D1).await;

    // Requested by each server: one image per server.
    let reference = format!("registry.example.com/app@{D1}");
    for server in [amd, arm6, arm7] {
        assert!(
            vdb::request(&db.pool, D1, &reference, server.as_uuid(), None)
                .await
                .unwrap()
        );
    }
    let mut conn = db.pool.acquire().await.unwrap();
    let first = vdb::claim_batch(&mut conn, amd.as_uuid(), 4)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].image_ref, reference);
    assert_eq!(first.items[0].generation, 1);
    // Asked again under the same reference while claimed: the same
    // request.
    vdb::request(&db.pool, D1, &reference, amd.as_uuid(), None)
        .await
        .unwrap();
    // Asked under another repository name (an alias) while claimed: a new
    // generation, and the claimed batch keeps its members.
    let alias = format!("registry.example.com/other-name@{D1}");
    vdb::request(&db.pool, D1, &alias, amd.as_uuid(), None)
        .await
        .unwrap();
    // Claimed again (a new leader): the same batch and members, the same
    // command key.
    let again = vdb::claim_batch(&mut conn, amd.as_uuid(), 4)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(
        kubeify_server::vulnscan::batch_key(again.id),
        format!("vulnscan:{}", first.id)
    );
    let arm6_batch = vdb::claim_batch(&mut conn, arm6.as_uuid(), 4)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(arm6_batch.id, first.id);
    let arm7_batch = vdb::claim_batch(&mut conn, arm7.as_uuid(), 4)
        .await
        .unwrap()
        .unwrap();

    let summary = |critical: i32| {
        let c = json!({"critical": critical, "high": 0, "medium": 0, "low": 0, "unknown": 0});
        json!({"counts": c, "fixable": c, "findings": [], "more_findings": 0})
    };
    let key = |n: &str| format!("sha256:{}", n.repeat(64));
    let (s2, s5, s7) = (summary(2), summary(5), summary(7));
    let (k_amd, k_v6, k_v7) = (key("a"), key("b"), key("c"));
    fn outcome<'a>(
        critical: i32,
        key: &'a str,
        platform: &'a str,
        summary: &'a Value,
    ) -> vdb::Outcome<'a> {
        vdb::Outcome {
            state: "ok",
            reason: None,
            error: None,
            scanner_version: Some("0.76.2"),
            db_updated_at: None,
            found: Some(vdb::Found {
                scan_key: key,
                key_kind: "manifest",
                platform,
                image_id: key,
                critical,
                high: 0,
                fixable_critical: critical,
                fixable_high: 0,
                summary,
            }),
        }
    }
    for (server, batch, o) in [
        (amd, &first, outcome(2, &k_amd, "linux/amd64", &s2)),
        (arm6, &arm6_batch, outcome(5, &k_v6, "linux/arm/v6", &s5)),
        (arm7, &arm7_batch, outcome(7, &k_v7, "linux/arm/v7", &s7)),
    ] {
        vdb::put_outcome(&mut conn, server.as_uuid(), batch.id, &batch.items[0], &o)
            .await
            .unwrap();
        vdb::end_batch(&mut *conn, batch.id).await.unwrap();
    }
    // The alias's request (a newer generation) was not cleared by the old
    // batch's outcome: it is the next batch, under the alias.
    let next = vdb::claim_batch(&mut conn, amd.as_uuid(), 4)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(next.id, first.id);
    assert_eq!(next.items[0].image_ref, alias);
    assert_eq!(next.items[0].generation, 2);
    // The arm servers' requests were their batches' generation: cleared.
    assert!(
        vdb::claim_batch(&mut conn, arm6.as_uuid(), 4)
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);

    sqlx::query("UPDATE vuln_scan_policy SET enabled = true")
        .execute(&db.pool)
        .await
        .unwrap();
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/attention")).await, 200);
    assert_eq!(item(&list, "image_vulnerabilities", "on-amd")["count"], 2);
    assert_eq!(item(&list, "image_vulnerabilities", "on-arm6")["count"], 5);
    assert_eq!(item(&list, "image_vulnerabilities", "on-arm7")["count"], 7);
    let view = expect(
        &o.get(&format!("/api/v1/resources/{on_arm7}/vulnerabilities"))
            .await,
        200,
    );
    assert_eq!(view["fixable"]["critical"], 7, "{view}");
    assert_eq!(view["images"][0]["platform"], "linux/arm/v7", "{view}");
}

/// An agent announcing `image_scan` but not `image_scan_platform` (from
/// before scans named the platform image they scanned) is never asked to
/// scan: its images show unavailable, "needs a newer agent", not failed.
#[tokio::test]
async fn agents_without_verified_scans_show_unavailable() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let old = add_server(&db, "old-agent", true).await;
    sqlx::query("UPDATE servers SET arch = 'x86_64', agent_capabilities = ARRAY['image_scan'] WHERE id = $1")
        .bind(old.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let shop = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let prod = shop["environments"][0]["id"].as_str().unwrap().to_owned();
    let web = app(&o, &prod, "web", old).await;
    release(&db, &web, D1).await;
    expect(
        &o.post(
            &format!("/api/v1/resources/{web}/vulnerabilities/scan"),
            json!({}),
        )
        .await,
        202,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let view = loop {
        let v = expect(
            &o.get(&format!("/api/v1/resources/{web}/vulnerabilities"))
                .await,
            200,
        );
        if v["images"][0]["state"] != "pending" || std::time::Instant::now() > deadline {
            break v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    };
    assert_eq!(view["images"][0]["state"], "unavailable", "{view}");
    assert_eq!(view["images"][0]["reason"], "agent_outdated", "{view}");
    assert!(
        view["images"][0]["error"]
            .as_str()
            .unwrap()
            .contains("needs a newer Kubeify agent"),
        "{view}"
    );
}

/// Sol R3 F2: `vulnerability.found` is deduplicated per recipient resource
/// and platform image. Server A scans the platform image first; server B
/// starts running it later and its own scan finds the same results: B's
/// resource is told once, A's is not told again, and another scan with
/// the same findings tells nobody.
#[tokio::test]
async fn vulnerability_announcements_reach_a_server_that_runs_the_image_later() {
    use kubeify_core::vulnscan::{Counts, Finding, Severity, Summary};
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let server_a = add_server(&db, "core-1", true).await;
    let server_b = add_server(&db, "core-2", true).await;
    let env = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Alpha", "environments": ["production"]}),
        )
        .await,
        201,
    )["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE vuln_scan_policy SET enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();
    let reference = format!("registry.example.com/alpha/app@{D1}");
    let platform = format!("sha256:{}", "ab".repeat(32));
    sqlx::query(
        "INSERT INTO image_vuln_scans (scan_key, key_kind, platform)
         VALUES ($1, 'manifest', 'linux/amd64')",
    )
    .bind(&platform)
    .execute(&db.pool)
    .await
    .unwrap();
    let link = |server: ServerId| {
        let (pool, reference, platform) = (db.pool.clone(), reference.clone(), platform.clone());
        async move {
            sqlx::query(
                "INSERT INTO image_scan_targets (image_digest, server_id, image_ref, state, scan_key)
                 VALUES ($1, $2, $3, 'ok', $4)",
            )
            .bind(D1)
            .bind(server.as_uuid())
            .bind(&reference)
            .bind(&platform)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let summary = Summary {
        counts: Counts {
            critical: 1,
            ..Counts::default()
        },
        fixable: Counts {
            critical: 1,
            ..Counts::default()
        },
        findings: vec![Finding {
            id: "CVE-2026-0001".into(),
            severity: Severity::Critical,
            package: "openssl".into(),
            installed: "3.0.0".into(),
            fixed: Some("3.0.1".into()),
            source: "os".into(),
            title: None,
            url: None,
        }],
        ..Summary::default()
    };
    let found = || async {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT target_id FROM audit_log WHERE action = 'vulnerability.found'
             ORDER BY occurred_at, id",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        rows.into_iter().map(|r| r.0).collect::<Vec<_>>()
    };

    // Server A runs it and scans first.
    let a = app(&o, &env, "app-a", server_a).await;
    release_of(&db, &a, &reference).await;
    link(server_a).await;
    kubeify_server::vulnscan::announce(s.state(), &platform, &summary).await;
    assert_eq!(found().await, vec![a.clone()]);

    // Server B runs it later; its scan finds the same platform image.
    let b = app(&o, &env, "app-b", server_b).await;
    release_of(&db, &b, &reference).await;
    link(server_b).await;
    kubeify_server::vulnscan::announce(s.state(), &platform, &summary).await;
    assert_eq!(found().await, vec![a.clone(), b.clone()], "B is told once");

    // The same findings again: nobody is told twice.
    kubeify_server::vulnscan::announce(s.state(), &platform, &summary).await;
    assert_eq!(found().await.len(), 2);

    // Fixed, then found again: both hear of it again.
    kubeify_server::vulnscan::announce(s.state(), &platform, &Summary::default()).await;
    kubeify_server::vulnscan::announce(s.state(), &platform, &summary).await;
    let all = found().await;
    assert_eq!(all.len(), 4, "{all:?}");
}

/// Sol R4 L6: scan results are ordered by the scanner's vulnerability
/// database. A server whose database is older than the one behind the
/// stored results cannot replace them (nor reset what resources were told):
/// a newer database's results with a fixable critical finding, then an
/// older database's without it, keep the first; announcements follow only
/// the accepted result. An equal or newer database replaces them.
#[tokio::test]
async fn an_older_vulnerability_database_never_replaces_fresher_results() {
    use kubeify_core::vulnscan::{Counts, Finding, Severity, Summary};
    use kubeify_db::vulnscan::Wanted;
    use kubeify_proto::agent::v1 as pb;

    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let server_a = add_server(&db, "core-1", true).await;
    let server_b = add_server(&db, "core-2", true).await;
    let env = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Alpha", "environments": ["production"]}),
        )
        .await,
        201,
    )["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE vuln_scan_policy SET enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();
    let reference = format!("registry.example.com/alpha/app@{D1}");
    let platform = format!("sha256:{}", "cd".repeat(32));
    for server in [server_a, server_b] {
        sqlx::query(
            "INSERT INTO image_scan_targets (image_digest, server_id, image_ref, state)
             VALUES ($1, $2, $3, 'pending')",
        )
        .bind(D1)
        .bind(server.as_uuid())
        .bind(&reference)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let a = app(&o, &env, "app-a", server_a).await;
    release_of(&db, &a, &reference).await;
    let found = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log WHERE action = 'vulnerability.found'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let stored = || async {
        sqlx::query_as::<_, (i32, Option<time::OffsetDateTime>)>(
            "SELECT fixable_critical, db_updated_at FROM image_vuln_scans WHERE scan_key = $1",
        )
        .bind(&platform)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let vulnerable = Summary {
        counts: Counts {
            critical: 1,
            ..Counts::default()
        },
        fixable: Counts {
            critical: 1,
            ..Counts::default()
        },
        findings: vec![Finding {
            id: "CVE-2026-0002".into(),
            severity: Severity::Critical,
            package: "openssl".into(),
            installed: "3.0.0".into(),
            fixed: Some("3.0.1".into()),
            source: "os".into(),
            title: None,
            url: None,
        }],
        ..Summary::default()
    };
    let report = pb::ImageScanReport {
        image: reference.clone(),
        status: "ok".into(),
        image_id: format!("sha256:{}", "ef".repeat(32)),
        platform: "linux/amd64".into(),
        platform_digest: platform.clone(),
        platform_digest_kind: "manifest".into(),
        ..pb::ImageScanReport::default()
    };
    let wanted = Wanted {
        image_digest: D1.into(),
        image_ref: reference.clone(),
        generation: 0,
    };
    let at = |t: i64| time::OffsetDateTime::from_unix_timestamp(t).unwrap();
    let newer = at(1_796_882_400);
    let older = at(1_796_709_600);
    let state = s.state();

    // Server A, newer database: the critical finding is stored and told.
    let ok = kubeify_server::vulnscan::store_ok(
        state,
        server_a.as_uuid(),
        uuid::Uuid::now_v7(),
        &wanted,
        &report,
        &vulnerable,
        ("0.60.0", Some(newer)),
    )
    .await
    .unwrap();
    assert!(ok);
    assert_eq!(stored().await, (1, Some(newer)));
    assert_eq!(found().await, 1);

    // Server B runs the image too (another resource) and scans it with an
    // older database that finds nothing: its results are ignored, but its
    // resource hears of the stored findings (Sol R5).
    let b = app(&o, &env, "app-b", server_b).await;
    release_of(&db, &b, &reference).await;
    let ok = kubeify_server::vulnscan::store_ok(
        state,
        server_b.as_uuid(),
        uuid::Uuid::now_v7(),
        &wanted,
        &report,
        &Summary::default(),
        ("0.58.0", Some(older)),
    )
    .await
    .unwrap();
    assert!(!ok, "an older database's results are ignored");
    assert_eq!(stored().await, (1, Some(newer)));
    assert_eq!(
        found().await,
        2,
        "B's resource is told of the stored findings"
    );
    let told: Vec<String> = sqlx::query_scalar(
        "SELECT r.slug FROM image_vuln_announcements a JOIN resources r ON r.id = a.resource_id
          WHERE a.scan_key = $1 AND a.fingerprint <> '' ORDER BY r.slug",
    )
    .bind(&platform)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        told,
        ["app-a", "app-b"],
        "what A was told is not reset; B is told"
    );
    // Unknown database age: ignored too.
    let ok = kubeify_server::vulnscan::store_ok(
        state,
        server_b.as_uuid(),
        uuid::Uuid::now_v7(),
        &wanted,
        &report,
        &Summary::default(),
        ("", None),
    )
    .await
    .unwrap();
    assert!(!ok);
    // The same findings again with the same database: accepted, nobody is
    // told twice.
    let ok = kubeify_server::vulnscan::store_ok(
        state,
        server_b.as_uuid(),
        uuid::Uuid::now_v7(),
        &wanted,
        &report,
        &vulnerable,
        ("0.60.0", Some(newer)),
    )
    .await
    .unwrap();
    assert!(ok);
    assert_eq!(found().await, 2);
    // A newer database that no longer finds it: stored.
    let newest = at(1_796_968_800);
    let ok = kubeify_server::vulnscan::store_ok(
        state,
        server_b.as_uuid(),
        uuid::Uuid::now_v7(),
        &wanted,
        &report,
        &Summary::default(),
        ("0.60.0", Some(newest)),
    )
    .await
    .unwrap();
    assert!(ok);
    assert_eq!(stored().await, (0, Some(newest)));
}
