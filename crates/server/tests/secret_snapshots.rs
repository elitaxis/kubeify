//! A variable that becomes secret takes its old plaintext value out of the
//! stored deployment snapshots too (`GET /deployments/{id}` shows non-secret
//! values to anyone with `env:read`), including variables that embedded it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Api, expect, first_owner, start};
use kubeify_core::ServerId;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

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

/// A deployment whose snapshot recorded `vars` (as the deploy job does).
async fn deployment(db: &TestDatabase, resource: &str, vars: &Value) -> String {
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, config)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id, r.server_id,
                (SELECT count(*) + 1 FROM deployments WHERE resource_id = r.id), 'deploy',
                'succeeded', now(), jsonb_build_object('variables', $3::jsonb)
         FROM resources r WHERE r.id = $2::uuid",
    )
    .bind(id)
    .bind(resource)
    .bind(vars)
    .execute(&db.pool)
    .await
    .unwrap();
    id.to_string()
}

fn values(d: &Value) -> Vec<(String, Value)> {
    d["config"]["variables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["name"].as_str().unwrap().to_owned(), v["value"].clone()))
        .collect()
}

#[tokio::test]
async fn making_a_variable_secret_scrubs_old_snapshots() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let server = add_server(&db).await;
    let p = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let prod = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = p["environments"][1]["id"].as_str().unwrap().to_owned();
    let app = |env: String, slug: &'static str| {
        let o = &o;
        async move {
            expect(
                &o.post(
                    &format!("/api/v1/environments/{env}/resources"),
                    json!({"name": slug, "slug": slug, "kind": "app",
                           "placement": {"server_id": server.to_string()},
                           "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"}}}),
                )
                .await,
                201,
            )["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let web = app(prod.clone(), "web").await;
    let worker = app(prod.clone(), "worker").await;
    let other = app(staging.clone(), "other").await;

    // An environment variable, still plain, as deployed snapshots saw it.
    let var = expect(
        &o.post(
            &format!("/api/v1/environments/{prod}/variables"),
            json!({"name": "API_KEY", "value": "sk-live-1234567890"}),
        )
        .await,
        201,
    );
    let var_id = var["items"][0]["id"].as_str().unwrap().to_owned();
    let snap = json!([
        {"name": "API_KEY", "secret": false, "value": "sk-live-1234567890"},
        {"name": "CALLBACK", "secret": false, "value": "https://x.example/?key=sk-live-1234567890"},
        {"name": "PLAIN", "secret": false, "value": "kept"},
        {"name": "TOKEN", "secret": true, "value": null}
    ]);
    let d_web = deployment(&db, &web, &snap).await;
    let d_worker = deployment(&db, &worker, &snap).await;
    // Another environment: the variable does not resolve there.
    let d_other = deployment(&db, &other, &snap).await;

    expect(
        &o.patch(
            &format!("/api/v1/variables/{var_id}"),
            json!({"secret": true}),
        )
        .await,
        200,
    );

    for d in [&d_web, &d_worker] {
        let got = expect(&o.get(&format!("/api/v1/deployments/{d}")).await, 200);
        assert_eq!(
            values(&got),
            vec![
                ("API_KEY".to_owned(), Value::Null),
                ("CALLBACK".to_owned(), Value::Null),
                ("PLAIN".to_owned(), json!("kept")),
                ("TOKEN".to_owned(), Value::Null),
            ],
            "{got}"
        );
        assert!(!got.to_string().contains("sk-live-1234567890"));
    }
    let untouched = expect(&o.get(&format!("/api/v1/deployments/{d_other}")).await, 200);
    assert_eq!(values(&untouched)[0].1, json!("sk-live-1234567890"));
}
