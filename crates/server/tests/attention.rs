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
