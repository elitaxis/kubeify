//! Project activity feed (`GET /projects/{id}/activity`) and resource
//! release summaries, against a real Postgres.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Api, expect, first_owner, start, user};
use kubeify_core::authz::BuiltinRole;
use kubeify_core::{EnvironmentId, OrgId, ProjectId};
use kubeify_db::audit::{ActorType, NewAuditEvent};
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

fn actions(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect()
}

async fn event(
    db: &TestDatabase,
    org: &str,
    project: &str,
    env: Option<&str>,
    action: &str,
    metadata: Value,
) {
    kubeify_db::audit::insert(
        &db.pool,
        &NewAuditEvent {
            org_id: Some(OrgId::from_uuid(org.parse().unwrap())),
            project_id: Some(ProjectId::from_uuid(project.parse().unwrap())),
            environment_id: env.map(|e| EnvironmentId::from_uuid(e.parse().unwrap())),
            actor_type: ActorType::System,
            actor_user_id: None,
            actor_token_id: None,
            actor_label: "system".into(),
            ip: Some("198.51.100.7".parse().unwrap()),
            user_agent: Some("agent".into()),
            request_id: None,
            action: action.into(),
            target_type: "resource".into(),
            target_id: Some("r1".into()),
            target_label: "web".into(),
            changes: Some(json!({"value": {"before": "a", "after": "b"}})),
            metadata,
        },
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn project_readers_see_activity_without_audit_access() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = first_owner(&db).await;
    let s = start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let p = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let other = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Other"}),
        )
        .await,
        201,
    );
    let org_s = org.to_string();
    let pid = p["project"]["id"].as_str().unwrap().to_owned();
    let prod = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = p["environments"][1]["id"].as_str().unwrap().to_owned();
    let other_id = other["project"]["id"].as_str().unwrap().to_owned();

    event(
        &db,
        &org_s,
        &pid,
        Some(&staging),
        "deployment.deploy",
        json!({"number": 1, "config_hash": "abc"}),
    )
    .await;
    event(
        &db,
        &org_s,
        &pid,
        Some(&prod),
        "deployment.failed",
        json!({"number": 2, "error_code": "health_check_failed",
               "error_message": "secret token=s3cr3t", "kept_previous": true}),
    )
    .await;
    event(
        &db,
        &org_s,
        &pid,
        Some(&staging),
        "variable.reveal",
        json!({}),
    )
    .await;
    event(
        &db,
        &org_s,
        &pid,
        Some(&staging),
        "terminal.open",
        json!({}),
    )
    .await;
    event(&db, &org_s, &other_id, None, "deployment.deploy", json!({})).await;

    // A project viewer (Viewer has no `audit:read`).
    let pv = user(&db, "project-viewer@example.com").await;
    expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"user_id": pv.id, "role_id": BuiltinRole::Viewer.id().to_string(),
                   "project_id": pid}),
        )
        .await,
        201,
    );
    let v = Api::new(&s, Some(&pv));
    expect(&v.get(&format!("/api/v1/orgs/{org}/audit")).await, 403);
    let page = expect(
        &v.get(&format!("/api/v1/projects/{pid}/activity")).await,
        200,
    );
    let got = actions(&page);
    assert_eq!(
        &got[..2],
        ["deployment.failed", "deployment.deploy"],
        "{page}"
    );
    assert!(got.contains(&"project.create".to_owned()), "{got:?}");
    assert!(!got.contains(&"variable.reveal".to_owned()), "{got:?}");
    assert!(!got.contains(&"terminal.open".to_owned()), "{got:?}");
    // Other projects' events stay out (only one deployment.deploy).
    assert_eq!(
        got.iter().filter(|a| *a == "deployment.deploy").count(),
        1,
        "{got:?}"
    );
    // Only listed, non-secret metadata; no request details or diffs.
    let failed = &page["items"][0];
    assert_eq!(
        failed["metadata"],
        json!({"number": 2, "error_code": "health_check_failed", "kept_previous": true})
    );
    assert_eq!(failed["environment_id"], prod.as_str());
    assert_eq!(failed["actor"]["type"], "system");
    assert_eq!(failed["target"]["label"], "web");
    let text = page.to_string();
    for leaked in ["s3cr3t", "198.51.100.7", "before", "config_hash"] {
        assert!(!text.contains(leaked), "{leaked}: {text}");
    }

    // Paging.
    let first = expect(
        &v.get(&format!("/api/v1/projects/{pid}/activity?limit=1"))
            .await,
        200,
    );
    assert_eq!(actions(&first), ["deployment.failed"]);
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = expect(
        &v.get(&format!(
            "/api/v1/projects/{pid}/activity?limit=1&cursor={cursor}"
        ))
        .await,
        200,
    );
    assert_eq!(actions(&second), ["deployment.deploy"]);
    let only_staging = expect(
        &v.get(&format!(
            "/api/v1/projects/{pid}/activity?environment_id={staging}"
        ))
        .await,
        200,
    );
    // (the environment's creation is recorded in it too)
    assert_eq!(
        actions(&only_staging),
        ["deployment.deploy", "environment.create"]
    );
    expect(
        &v.get(&format!("/api/v1/projects/{pid}/activity?limit=0"))
            .await,
        422,
    );
    expect(
        &v.get(&format!("/api/v1/projects/{pid}/activity?cursor=zz"))
            .await,
        422,
    );

    // An environment-scoped viewer sees only that environment's events.
    let ev = user(&db, "env-viewer@example.com").await;
    expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"user_id": ev.id, "role_id": BuiltinRole::Viewer.id().to_string(),
                   "project_id": pid, "environment_id": staging}),
        )
        .await,
        201,
    );
    let e = Api::new(&s, Some(&ev));
    let page = expect(
        &e.get(&format!("/api/v1/projects/{pid}/activity")).await,
        200,
    );
    assert_eq!(
        actions(&page),
        ["deployment.deploy", "environment.create"],
        "{page}"
    );
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["environment_id"] == staging.as_str()),
        "{page}"
    );
    // Not in the other project at all.
    expect(
        &e.get(&format!("/api/v1/projects/{other_id}/activity"))
            .await,
        404,
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_route_and_release_summaries() {
    let db = TestDatabase::migrated().await.unwrap();
    assert!(
        kubeify_db::activity::control_route(&db.pool)
            .await
            .unwrap()
            .is_none()
    );
    kubeify_db::activity::set_control_route(&db.pool, "public")
        .await
        .unwrap();
    let r = kubeify_db::activity::control_route(&db.pool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.route, "public");
    assert!(
        kubeify_db::activity::set_control_route(&db.pool, "elsewhere")
            .await
            .is_err(),
        "only public or mesh"
    );
    // No deployments: nothing to summarize.
    let none =
        kubeify_db::activity::release_summaries(&db.pool, &[kubeify_core::ResourceId::generate()])
            .await
            .unwrap();
    assert!(none.is_empty());
}
