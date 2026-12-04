//! Deploy-control guards from the Phase 4 council (round 1), against a
//! real kubeify-server and Postgres with an enrolled but **offline** server
//! (no Docker needed: deployments stay in flight, releases are recorded
//! directly in the database):
//!
//! - quotas count deployments in flight (several first deploys at once
//!   cannot together exceed `max_replicas`);
//! - starting or restarting one container runs the runtime policy, the
//!   quotas and the desired state like a start of the resource;
//! - creating a database with a deploy needs `deploy:create`, and a
//!   refused deploy still returns the created database with the reason;
//! - an approved rollback whose target image was retired meanwhile goes
//!   `stale` (`image_retired`) at dispatch;
//! - finished deployment requests lose their sealed secret bundle.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::mesh::NoMesh;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};

const NGINX: &str = "mirror.gcr.io/library/nginx:1.29-alpine";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn paths(dir: &Path) -> Paths {
    Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    }
}

struct Ctx {
    db: TestDatabase,
    s: kubeify_server::server::RunningServer,
    api: Api,
    org: String,
    project: String,
    env: String,
    server_id: String,
    _dir: tempfile::TempDir,
}

/// A server with an enrolled (never connected) node, an owner, a project.
async fn setup() -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let enroll = free_port();
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            (
                "KUBEIFY_AGENT_ENROLL_LISTEN",
                &format!("127.0.0.1:{enroll}"),
            ),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", &format!("127.0.0.1:{enroll}")),
            ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1s"),
            ("KUBEIFY_JOBS_CONCURRENCY", "16"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Guards", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let project = p["project"]["id"].as_str().unwrap().to_owned();
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let enrolled = kubeify_agent::enroll::enroll(&paths(dir.path()), &token, None, &NoMesh, false)
        .await
        .unwrap();
    Ctx {
        db,
        s,
        api,
        org: org.to_string(),
        project,
        env,
        server_id: enrolled.server_id,
        _dir: dir,
    }
}

async fn app(c: &Ctx, slug: &str, replicas: u32) -> String {
    let r = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                json!({"name": slug, "slug": slug, "kind": "app",
                       "placement": {"server_id": c.server_id},
                       "spec": {"source": {"type": "image", "image": NGINX}, "replicas": replicas,
                                "limits": {"cpu_millicores": 100, "memory_mb": 64}}}),
            )
            .await,
        201,
    );
    r["id"].as_str().unwrap().to_owned()
}

async fn wait_for<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !f().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Records successful releases of `resource` (cloned from a real, then
/// cancelled, deployment's snapshot), the last one current. Returns their
/// IDs, oldest first.
async fn releases(c: &Ctx, resource: &str, n: usize) -> Vec<Uuid> {
    let d = c
        .api
        .post(&format!("/api/v1/resources/{resource}/deploy"), json!({}))
        .await;
    assert!(d.0.is_success(), "{d:?}");
    let d0 = d.1["id"].as_str().unwrap().to_owned();
    let (st, _) = c
        .api
        .post(&format!("/api/v1/deployments/{d0}/cancel"), json!({}))
        .await;
    assert!(st.is_success() || st.as_u16() == 409, "{st}");
    wait_for("cancelled", || async {
        let d = expect(&c.api.get(&format!("/api/v1/deployments/{d0}")).await, 200);
        ["cancelled", "failed"].contains(&d["deployment"]["state"].as_str().unwrap())
    })
    .await;
    let rid = Uuid::parse_str(resource).unwrap();
    let base = Uuid::parse_str(&d0).unwrap();
    let mut ids = Vec::new();
    for i in 0..n {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                 number, trigger, state, stages, image, image_digest, config, config_hash,
                 secrets_ciphertext, replicas, requested_label, started_at, finished_at)
             SELECT $1, org_id, project_id, environment_id, resource_id, server_id,
                 (SELECT max(number) + 1 FROM deployments WHERE resource_id = $2), 'deploy',
                 'succeeded', '[]'::jsonb, image, $4, config, config_hash, secrets_ciphertext,
                 replicas, 'test', now(), now()
             FROM deployments WHERE id = $3",
        )
        .bind(id)
        .bind(rid)
        .bind(base)
        .bind(format!("10.9.9.9:5000/kubeify/app@sha256:{}", i.to_string().repeat(64)))
        .execute(&c.db.pool)
        .await
        .unwrap();
        ids.push(id);
    }
    sqlx::query(
        "UPDATE resources SET current_deployment_id = $2, desired_state = 'running' WHERE id = $1",
    )
    .bind(rid)
    .bind(ids.last().copied())
    .execute(&c.db.pool)
    .await
    .unwrap();
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quotas_count_deployments_in_flight() {
    let c = setup().await;
    let quota = format!("/api/v1/projects/{}/quota", c.project);
    expect(
        &c.api
            .put(
                &quota,
                json!({"max_replicas": 3, "max_cpu_millicores": 1000}),
            )
            .await,
        200,
    );
    // Three resources that each fit alone (2 replicas), never deployed.
    let mut ids = Vec::new();
    for s in ["a", "b", "c"] {
        ids.push(app(&c, s, 2).await);
    }
    // Deployed at once: only one fits; the others see it in flight.
    let calls = ids.iter().map(|id| {
        let api = &c.api;
        let path = format!("/api/v1/resources/{id}/deploy");
        async move { api.post(&path, json!({})).await }
    });
    let results = futures::future::join_all(calls).await;
    let ok = results.iter().filter(|(st, _)| st.is_success()).count();
    let refused: Vec<&Value> = results
        .iter()
        .filter(|(st, _)| st.as_u16() == 403)
        .map(|(_, b)| b)
        .collect();
    assert_eq!(ok, 1, "{results:?}");
    assert_eq!(refused.len(), 2, "{results:?}");
    for b in refused {
        assert_eq!(b["reason"], "quota_exceeded", "{b}");
        assert_eq!(b["quota"]["dimension"], "replicas", "{b}");
        assert_eq!(b["quota"]["used"], 4, "{b}");
    }
    // The usage counts the deployment in flight.
    let usage = expect(&c.api.get(&quota).await, 200);
    assert_eq!(usage["usage"]["replicas"], 2, "{usage}");
    assert_eq!(usage["usage"]["cpu_millicores"], 200, "{usage}");
    // Still refused one by one while it is in flight.
    let idle = results
        .iter()
        .zip(&ids)
        .find(|((st, _), _)| !st.is_success())
        .map(|(_, id)| id.clone())
        .unwrap();
    let again = expect(
        &c.api
            .post(&format!("/api/v1/resources/{idle}/deploy"), json!({}))
            .await,
        403,
    );
    assert_eq!(again["reason"], "quota_exceeded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn container_start_and_restart_follow_policy_quota_and_desired_state() {
    let c = setup().await;
    let rid = app(&c, "web", 1).await;
    let action = |what: &'static str| {
        let (api, rid) = (&c.api, rid.clone());
        async move {
            api.post(
                &format!("/api/v1/resources/{rid}/containers/web-1/actions"),
                json!({"action": what}),
            )
            .await
        }
    };
    // No release yet: nothing to start.
    let r = expect(&action("start").await, 409);
    assert_eq!(r["reason"], "not_deployed", "{r}");
    releases(&c, &rid, 1).await;

    // Runtime policy (against the current release): the image is not
    // pinned by digest.
    let org_policy = format!("/api/v1/orgs/{}/runtime-policy", c.org);
    let base = expect(&c.api.get(&org_policy).await, 200);
    let mut strict = base.clone();
    strict["require_pinned_digest"] = json!(true);
    expect(&c.api.put(&org_policy, strict).await, 200);
    for what in ["start", "restart"] {
        let r = expect(&action(what).await, 403);
        assert_eq!(r["reason"], "policy_violation", "{what} {r}");
        assert_eq!(r["rule"], "require_pinned_digest", "{what} {r}");
    }
    expect(&c.api.put(&org_policy, base).await, 200);

    // Quotas.
    let quota = format!("/api/v1/projects/{}/quota", c.project);
    expect(&c.api.put(&quota, json!({"max_replicas": 0})).await, 200);
    for what in ["start", "restart"] {
        let r = expect(&action(what).await, 403);
        assert_eq!(r["reason"], "quota_exceeded", "{what} {r}");
    }
    expect(&c.api.put(&quota, json!({})).await, 200);

    // A stopped resource is started as a whole.
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1")
        .bind(Uuid::parse_str(&rid).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    for what in ["start", "restart"] {
        let r = expect(&action(what).await, 409);
        assert_eq!(r["reason"], "resource_stopped", "{what} {r}");
        assert!(
            r["detail"]
                .as_str()
                .unwrap()
                .contains("use Start on the resource"),
            "{r}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn database_create_with_deploy_needs_deploy_create_and_reports_refusals() {
    let c = setup().await;
    let databases = format!("/api/v1/environments/{}/databases", c.env);
    // A custom role that may create resources but not deploy.
    let role = expect(
        &c.api
            .post(
                &format!("/api/v1/orgs/{}/roles", c.org),
                json!({"name": "Creator", "permissions": ["org:read", "project:read", "resource:read", "resource:create"]}),
            )
            .await,
        201,
    );
    let creator = common::user(&c.db, "creator@example.com").await;
    expect(
        &c.api
            .post(
                &format!("/api/v1/orgs/{}/members", c.org),
                json!({"user_id": creator.id, "role_id": role["id"]}),
            )
            .await,
        201,
    );
    let creator = Api::new(&c.s, Some(&creator));
    let refused = expect(
        &creator
            .post(&databases, json!({"name": "Pg", "engine": "postgres", "placement": {"server_id": c.server_id}}))
            .await,
        403,
    );
    assert_eq!(refused["code"], "permission_denied", "{refused}");
    let list = expect(&c.api.get(&databases).await, 200);
    assert_eq!(list["items"], json!([]), "nothing created: {list}");
    // Without a deploy it may create.
    let made = expect(
        &creator
            .post(
                &databases,
                json!({"name": "Pg", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    );
    assert!(made.get("deploy_refused").is_none(), "{made}");

    // A deploy control refuses the deploy: the database is created and
    // the refusal comes with it.
    expect(
        &c.api
            .put(
                &format!("/api/v1/projects/{}/quota", c.project),
                json!({"max_replicas": 0}),
            )
            .await,
        200,
    );
    let made = expect(
        &c.api
            .post(&databases, json!({"name": "Cache", "engine": "redis", "placement": {"server_id": c.server_id}}))
            .await,
        201,
    );
    assert_eq!(made["deploy_refused"]["code"], "quota_exceeded", "{made}");
    assert!(
        !made["deploy_refused"]["message"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    let list = expect(&c.api.get(&databases).await, 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_rollbacks_recheck_retention_and_finished_requests_are_pruned() {
    let c = setup().await;
    let rid = app(&c, "svc", 1).await;
    let ids = releases(&c, &rid, 2).await;
    sqlx::query("UPDATE managed_registry SET address = '10.9.9.9:5000'")
        .execute(&c.db.pool)
        .await
        .unwrap();
    let approver_u = common::user(&c.db, "approver@example.com").await;
    expect(
        &c.api
            .post(
                &format!("/api/v1/orgs/{}/members", c.org),
                json!({"user_id": approver_u.id, "role_id": BuiltinRole::Maintainer.id().to_string()}),
            )
            .await,
        201,
    );
    let approver = Api::new(&c.s, Some(&approver_u));
    expect(
        &c.api
            .put(
                &format!("/api/v1/environments/{}/protection", c.env),
                json!({"protected": true, "required_approvals": 1,
                       "approver_role_id": BuiltinRole::Maintainer.id().to_string()}),
            )
            .await,
        200,
    );
    // Requested while the target is in the rollback window...
    let req = expect(
        &c.api
            .post(
                &format!("/api/v1/resources/{rid}/rollback"),
                json!({"deployment_id": ids[0]}),
            )
            .await,
        201,
    );
    let req_id = req["id"].as_str().unwrap().to_owned();
    assert_eq!(req["state"], "pending");
    // ...its image retired before the approval.
    sqlx::query("UPDATE deployments SET images_retired_at = now() WHERE id = $1")
        .bind(ids[0])
        .execute(&c.db.pool)
        .await
        .unwrap();
    let (st, body) = approver
        .post(
            &format!("/api/v1/deployment-requests/{req_id}/approve"),
            json!({}),
        )
        .await;
    assert!(st.is_success(), "{st} {body}");
    let r = expect(
        &c.api
            .get(&format!("/api/v1/deployment-requests/{req_id}"))
            .await,
        200,
    );
    assert_eq!(r["state"], "stale", "{r}");
    assert_eq!(r["blocked_code"], "image_retired", "{r}");
    let deployed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM deployments WHERE request_id = $1")
            .bind(Uuid::parse_str(&req_id).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(deployed, 0);

    // Housekeeping drops the sealed bundle of the finished request, not of
    // an open one.
    let open = expect(
        &c.api
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        201,
    );
    let sealed = |id: String| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT secrets_ciphertext IS NOT NULL FROM deployment_requests WHERE id = $1",
            )
            .bind(Uuid::parse_str(&id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    wait_for("finished request pruned", || {
        let id = req_id.clone();
        let s = sealed;
        async move { !s(id).await }
    })
    .await;
    assert!(sealed(open["id"].as_str().unwrap().to_owned()).await);
    let r = expect(
        &c.api
            .get(&format!("/api/v1/deployment-requests/{req_id}"))
            .await,
        200,
    );
    assert_eq!(r["state"], "stale", "metadata kept: {r}");
}
