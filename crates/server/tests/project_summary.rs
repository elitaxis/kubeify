//! The project list's per-project status summary (UI audit F01): one query,
//! filtered per resource by `resource:read`, without deleted resources or
//! environments.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use common::{Api, expect, first_owner, start, user};
use kubeify_core::ServerId;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

/// An online server. Its (pretend) stream is held by the running instance
/// and seen in the future, so the stale-session sweep leaves it online.
async fn add_server(db: &TestDatabase) -> ServerId {
    let id = ServerId::generate();
    sqlx::query(
        "INSERT INTO servers (id, name, status, last_seen_at, session_instance, session_id)
         VALUES ($1, 'core-1', 'online', now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid())",
    )
    .bind(id.as_uuid())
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

/// Records a deployment of `resource` in `state` (and makes it the current
/// release when it succeeded), as the deploy job would.
async fn deployment(db: &TestDatabase, resource: &str, number: i32, state: &str) {
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id, r.server_id, $3, 'deploy', $4,
                CASE WHEN $4 IN ('succeeded', 'failed') THEN now() END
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

fn summary_of<'a>(list: &'a Value, project: &str) -> &'a Value {
    let item = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == project)
        .unwrap_or_else(|| panic!("{project} not listed: {list}"));
    &item["summary"]
}

#[tokio::test]
async fn project_list_summarizes_readable_live_resources() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let server = add_server(&db).await;
    let shop = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let empty = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Empty"}),
        )
        .await,
        201,
    );
    let shop_id = shop["project"]["id"].as_str().unwrap().to_owned();
    let empty_id = empty["project"]["id"].as_str().unwrap().to_owned();
    let prod = shop["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = shop["environments"][1]["id"].as_str().unwrap().to_owned();

    // production: web runs, api is degraded, fresh was never deployed (the
    // status collector still reports "failed" for it: nothing runs), and
    // gone is deleted.
    let web = app(&o, &prod, "web", server).await;
    deployment(&db, &web, 1, "succeeded").await;
    set_status(&db, &web, "running").await;
    let api = app(&o, &prod, "backend", server).await;
    deployment(&db, &api, 1, "succeeded").await;
    set_status(&db, &api, "degraded").await;
    let fresh = app(&o, &prod, "fresh", server).await;
    set_status(&db, &fresh, "failed").await;
    let gone = app(&o, &prod, "gone", server).await;
    deployment(&db, &gone, 1, "succeeded").await;
    set_status(&db, &gone, "failed").await;
    expect(
        &o.delete(
            &format!("/api/v1/resources/{gone}"),
            Some(json!({"confirm": "gone"})),
        )
        .await,
        200,
    );
    // staging: worker is deploying (its earlier release runs), plus a
    // volume, which has no running state.
    let worker = app(&o, &staging, "worker", server).await;
    deployment(&db, &worker, 1, "succeeded").await;
    set_status(&db, &worker, "running").await;
    deployment(&db, &worker, 2, "building").await;
    let vol = app(&o, &staging, "data", server).await;
    sqlx::query("UPDATE resources SET kind = 'volume' WHERE id = $1::uuid")
        .bind(&vol)
        .execute(&db.pool)
        .await
        .unwrap();

    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    let sum = summary_of(&list, &shop_id);
    assert_eq!(sum["resources"], 5, "{sum}");
    assert_eq!(sum["running"], 1, "{sum}");
    assert_eq!(sum["degraded"], 1, "{sum}");
    assert_eq!(sum["deploying"], 1, "{sum}");
    assert_eq!(sum["not_deployed"], 1, "{sum}");
    assert_eq!(sum["failed"], 0, "the deleted one doesn't count: {sum}");
    assert_eq!(sum["attention"]["state"], "degraded", "{sum}");
    assert_eq!(sum["attention"]["resource_name"], "backend", "{sum}");
    assert_eq!(sum["attention"]["environment_name"], "production", "{sum}");
    assert!(sum["last_deployed_at"].is_string(), "{sum}");
    let none = summary_of(&list, &empty_id);
    assert_eq!(none["resources"], 0, "{none}");
    assert_eq!(none["attention"], Value::Null, "{none}");
    assert_eq!(none["last_deployed_at"], Value::Null, "{none}");

    // A member granted only staging sees only staging's resources.
    let viewer = user(&db, "staging-viewer@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": BuiltinRole::Viewer.id().to_string(),
               "project_id": shop_id, "environment_id": staging}),
    )
    .await;
    let v = Api::new(&s, Some(&viewer));
    let list = expect(&v.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    let sum = summary_of(&list, &shop_id);
    assert_eq!(sum["resources"], 2, "{sum}");
    assert_eq!(sum["degraded"], 0, "{sum}");
    assert_eq!(sum["deploying"], 1, "{sum}");
    assert_eq!(sum["attention"]["state"], "deploying", "{sum}");
    assert_eq!(sum["attention"]["resource_name"], "worker", "{sum}");
    assert_eq!(sum["attention"]["environment_name"], "staging", "{sum}");
    assert!(sum["last_deployed_at"].is_string(), "{sum}");

    // A failed first deploy is a failure, and it leads.
    deployment(&db, &fresh, 1, "failed").await;
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    let sum = summary_of(&list, &shop_id);
    assert_eq!(sum["failed"], 1, "{sum}");
    assert_eq!(sum["not_deployed"], 0, "{sum}");
    assert_eq!(sum["attention"]["resource_name"], "fresh", "{sum}");

    // The server goes offline: what it last reported is no longer known
    // to run (deploying, failed and never-deployed ones keep their state).
    sqlx::query("UPDATE servers SET status = 'offline', session_instance = NULL WHERE id = $1")
        .bind(server.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    let sum = summary_of(&list, &shop_id);
    assert_eq!(sum["running"], 0, "{sum}");
    assert_eq!(sum["degraded"], 0, "{sum}");
    assert_eq!(sum["unknown"], 2, "{sum}");
    assert_eq!(sum["deploying"], 1, "{sum}");
    assert_eq!(sum["failed"], 1, "{sum}");
    assert_eq!(sum["attention"]["resource_name"], "fresh", "{sum}");
    sqlx::query("UPDATE servers SET status = 'online' WHERE id = $1")
        .bind(server.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();

    // A deleted environment's resources drop out.
    expect(
        &o.delete(
            &format!("/api/v1/environments/{staging}"),
            Some(json!({"confirm": "staging"})),
        )
        .await,
        200,
    );
    let list = expect(&o.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    let sum = summary_of(&list, &shop_id);
    assert_eq!(sum["resources"], 3, "{sum}");
    assert_eq!(sum["deploying"], 0, "{sum}");

    // Only the live list carries summaries.
    expect(
        &o.delete(
            &format!("/api/v1/projects/{empty_id}"),
            Some(json!({"confirm": "empty"})),
        )
        .await,
        200,
    );
    let deleted = expect(
        &o.get(&format!("/api/v1/orgs/{org}/projects?deleted=true"))
            .await,
        200,
    );
    assert!(
        deleted["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p.get("summary").is_none()),
        "{deleted}"
    );
    s.shutdown().await;
}
