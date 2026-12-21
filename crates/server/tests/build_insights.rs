//! Build insights and the shared build cache (decision n87), without
//! Docker: a real kubeify-server on Postgres, a server inserted directly
//! (no agent connects), and build rows and cache entries written the way
//! the deploy job records them.
//!
//! Covered: a deployment's insights (and 404 when it built nothing),
//! analytics math (counts, success rate, p50/p95, cache hit rate, time
//! saved, the 7/30-day windows, empty data, a bad window), history filters
//! and pages, rows limited to resources the caller may read, the cache list
//! and clear (one branch, everything, an unknown branch), viewers reading but
//! not clearing, a failed or cancelled deployment closing its build, and
//! the registry collector keeping live cache tags and deleting evicted ones
//! and those of deleted resources.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use kubeify_core::authz::BuiltinRole;
use kubeify_db::build_insights as idb;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};

const URL: &str = "https://git.example.com/acme/app.git";
const REGISTRY: &str = "10.9.9.9:8447";

async fn insert_server(db: &TestDatabase, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, purpose, agent_version, agent_capabilities,
                              facts, last_seen_at, session_instance, session_id, arch)
         VALUES ($1, $2, 'online', $2, 'apps', '1.0.0', ARRAY['host_facts', 'build_cache_registry'],
                 '{\"docker\": {\"state\": \"running\"}}'::jsonb, now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid(), 'x86_64')",
    )
    .bind(id)
    .bind(name)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

struct Ctx {
    db: TestDatabase,
    _s: kubeify_server::RunningServer,
    api: Api,
    org: Uuid,
    project: String,
    other_project: String,
    env: String,
    other_env: String,
    server: Uuid,
}

async fn setup() -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Insights", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let q = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Other", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let server = insert_server(&db, "builder-1").await;
    Ctx {
        project: p["project"]["id"].as_str().unwrap().to_owned(),
        env: p["environments"][0]["id"].as_str().unwrap().to_owned(),
        other_project: q["project"]["id"].as_str().unwrap().to_owned(),
        other_env: q["environments"][0]["id"].as_str().unwrap().to_owned(),
        db,
        _s: s,
        api,
        org,
        server,
    }
}

async fn create_app(c: &Ctx, env: &str, name: &str) -> Uuid {
    let r = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{env}/resources"),
                json!({"name": name, "kind": "app", "placement": {"server_id": c.server},
                       "spec": {"source": {"type": "git", "url": URL, "ref": "main"}}}),
            )
            .await,
        201,
    );
    r["id"].as_str().unwrap().parse().unwrap()
}

/// A deployment row of `resource` (number `n`) with a build in `state`
/// that started `ago_minutes` ago and took `ms`.
#[allow(clippy::too_many_arguments)]
async fn build(
    c: &Ctx,
    resource: Uuid,
    n: i32,
    git_ref: &str,
    state: &str,
    ago_minutes: i64,
    ms: i64,
    steps: (i32, i32, i64),
) -> Uuid {
    let d = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, build_server_id)
         SELECT $1, org_id, project_id, environment_id, id, $3, $4, 'deploy', 'succeeded', $3
         FROM resources WHERE id = $2",
    )
    .bind(d)
    .bind(resource)
    .bind(c.server)
    .bind(n)
    .execute(&c.db.pool)
    .await
    .unwrap();
    idb::start_run(
        &c.db.pool,
        &idb::NewRun {
            deployment_id: d,
            org_id: c.org,
            resource_id: resource,
            server_id: c.server,
            git_ref,
            arch: "amd64",
            cache_backend: "registry",
        },
    )
    .await
    .unwrap();
    let (total, cached, saved) = steps;
    match state {
        "succeeded" => {
            let list = json!([
                {"component": "", "platform": "linux/amd64", "name": "[internal] load build definition from Dockerfile",
                 "duration_ms": 20, "cached": false, "state": "done", "index": 0, "internal": true, "saved_ms": null},
                {"component": "", "platform": "linux/amd64", "name": "[2/3] RUN npm ci",
                 "duration_ms": 0, "cached": true, "state": "cached", "index": 1, "internal": false, "saved_ms": saved},
            ]);
            idb::finish_run(
                &c.db.pool,
                d,
                &idb::RunResult {
                    commit_sha: Some("0123456789abcdef0123456789abcdef01234567"),
                    total_steps: total,
                    cached_steps: cached,
                    time_saved_ms: saved,
                    steps: &list,
                    steps_truncated: false,
                },
            )
            .await
            .unwrap();
        }
        "failed" | "cancelled" => {
            idb::end_running(&c.db.pool, d, state, Some("build_failed"))
                .await
                .unwrap();
        }
        _ => {}
    }
    sqlx::query(
        "UPDATE build_runs SET started_at = now() - make_interval(mins => $2::int),
                finished_at = CASE WHEN state = 'running' THEN NULL
                              ELSE now() - make_interval(mins => $2::int)
                                   + make_interval(secs => $3::float8 / 1000) END
         WHERE deployment_id = $1",
    )
    .bind(d)
    .bind(i32::try_from(ago_minutes).unwrap())
    .bind(ms as f64)
    .execute(&c.db.pool)
    .await
    .unwrap();
    d
}

#[allow(clippy::too_many_arguments)]
async fn cache_entry(
    c: &Ctx,
    resource: Uuid,
    branch: &str,
    backend: &str,
    size: i64,
    exported: bool,
    steps: (i64, i64),
) -> Uuid {
    let key = kubeify_core::deploy::build_cache::branch_key(branch, false);
    let repo = format!("{}/{}/cache", c.org.simple(), resource.simple());
    let tag = format!("{key}-amd64");
    let location = if backend == "local" {
        key.clone()
    } else {
        format!("{REGISTRY}/{repo}:{tag}")
    };
    idb::record_cache_use(
        &c.db.pool,
        &idb::CacheUse {
            org_id: c.org,
            resource_id: resource,
            component: "",
            branch,
            branch_key: &key,
            arch: "amd64",
            backend,
            server_id: (backend == "local").then_some(c.server),
            location: &location,
            registry: if backend == "registry" { REGISTRY } else { "" },
            registry_kind: if backend == "registry" { "managed" } else { "" },
            repository: if backend == "registry" { &repo } else { "" },
            tag: if backend == "registry" { &tag } else { "" },
            untrusted: false,
            size_bytes: size,
            hit: steps.0 > 0,
            cached_steps: steps.0,
            total_steps: steps.1,
            exported,
        },
    )
    .await
    .unwrap()
    .unwrap()
}

async fn viewer(c: &Ctx, email: &str, project: Option<&str>) -> Api {
    let u = common::user(&c.db, email).await;
    let mut body = json!({"user_id": u.id, "role_id": BuiltinRole::Viewer.id().to_string()});
    if let Some(p) = project {
        body["project_id"] = json!(p);
    }
    common::add_member(&c.api, &format!("/api/v1/orgs/{}/members", c.org), body).await;
    Api::new(&c._s, Some(&u))
}

fn approx(v: &Value, want: f64) {
    let got = v.as_f64().unwrap_or_else(|| panic!("not a number: {v}"));
    assert!((got - want).abs() < 1e-6, "{got} != {want}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn insights_history_and_analytics() {
    let c = setup().await;
    let app = create_app(&c, &c.env, "web").await;
    let other = create_app(&c, &c.other_env, "worker").await;

    // Empty data: zeros and nulls, every day listed.
    let a = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds/analytics", c.org))
            .await,
        200,
    );
    assert_eq!(a["days"], 7);
    assert_eq!(a["daily"].as_array().unwrap().len(), 7);
    assert_eq!(a["summary"]["total"], 0);
    assert_eq!(a["summary"]["success_rate"], Value::Null);
    assert_eq!(a["summary"]["p50_seconds"], Value::Null);
    assert_eq!(a["summary"]["cache_hit_rate"], Value::Null);
    approx(&a["summary"]["time_saved_seconds"], 0.0);
    let h = expect(
        &c.api.get(&format!("/api/v1/orgs/{}/builds", c.org)).await,
        200,
    );
    assert_eq!(h["items"], json!([]));
    assert_eq!(h["next_before"], Value::Null);
    expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds/analytics?days=14", c.org))
            .await,
        422,
    );

    // Four builds this week (two succeeded, one failed, one cancelled), one
    // ten days ago, one still running, one of another project.
    let d1 = build(&c, app, 1, "main", "succeeded", 60, 10_000, (4, 2, 30_000)).await;
    build(&c, app, 2, "main", "succeeded", 50, 30_000, (4, 4, 50_000)).await;
    build(&c, app, 3, "dev", "failed", 40, 20_000, (0, 0, 0)).await;
    build(&c, app, 4, "dev", "cancelled", 30, 5_000, (0, 0, 0)).await;
    build(
        &c,
        app,
        5,
        "main",
        "succeeded",
        10 * 24 * 60,
        99_000,
        (10, 0, 0),
    )
    .await;
    let running = build(&c, app, 6, "main", "running", 1, 0, (0, 0, 0)).await;
    build(&c, other, 1, "main", "succeeded", 20, 40_000, (2, 1, 1_000)).await;

    let a = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds/analytics", c.org))
            .await,
        200,
    );
    let s = &a["summary"];
    assert_eq!(s["total"], 6, "{a}");
    assert_eq!(s["succeeded"], 3);
    assert_eq!(s["failed"], 1);
    assert_eq!(s["cancelled"], 1);
    assert_eq!(s["running"], 1);
    // 3 of 4 finished successfully-or-not.
    approx(&s["success_rate"], 0.75);
    // Finished durations 5, 10, 20, 30, 40 s: p50 20 s, p95 38 s.
    approx(&s["p50_seconds"], 20.0);
    approx(&s["p95_seconds"], 38.0);
    assert_eq!(s["cached_steps"], 7);
    assert_eq!(s["total_steps"], 10);
    approx(&s["cache_hit_rate"], 0.7);
    approx(&s["time_saved_seconds"], 81.0);
    let today: i64 = a["daily"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["stats"]["total"].as_i64().unwrap())
        .sum();
    assert_eq!(today, 6);
    // The 30-day window includes the build ten days ago.
    let a30 = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds/analytics?days=30", c.org))
            .await,
        200,
    );
    assert_eq!(a30["summary"]["total"], 7);
    assert_eq!(a30["daily"].as_array().unwrap().len(), 30);

    // A deployment's insights.
    let i = expect(
        &c.api
            .get(&format!("/api/v1/deployments/{d1}/build-insights"))
            .await,
        200,
    );
    assert_eq!(i["state"], "succeeded");
    assert_eq!(i["cache_backend"], "registry");
    assert_eq!(i["total_steps"], 4);
    approx(&i["cache_hit_rate"], 0.5);
    assert_eq!(i["time_saved_ms"], 30_000);
    assert_eq!(i["duration_ms"], 10_000);
    assert_eq!(i["steps"][1]["cached"], true);
    assert_eq!(i["steps"][1]["saved_ms"], 30_000);
    assert_eq!(i["steps"][0]["internal"], true);
    let r = expect(
        &c.api
            .get(&format!("/api/v1/deployments/{running}/build-insights"))
            .await,
        200,
    );
    assert_eq!(r["state"], "running");
    assert_eq!(r["finished_at"], Value::Null);
    // A deployment that built nothing, and one that does not exist.
    let nothing = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state)
         SELECT $1, org_id, project_id, environment_id, id, $3, 7, 'restart', 'succeeded'
         FROM resources WHERE id = $2",
    )
    .bind(nothing)
    .bind(app)
    .bind(c.server)
    .execute(&c.db.pool)
    .await
    .unwrap();
    expect(
        &c.api
            .get(&format!("/api/v1/deployments/{nothing}/build-insights"))
            .await,
        404,
    );
    expect(
        &c.api
            .get(&format!(
                "/api/v1/deployments/{}/build-insights",
                Uuid::now_v7()
            ))
            .await,
        404,
    );

    // History: newest first, filters, pages.
    let h = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds?days=7", c.org))
            .await,
        200,
    );
    let items = h["items"].as_array().unwrap();
    assert_eq!(items.len(), 6);
    assert_eq!(items[0]["deployment_id"], running.to_string());
    assert_eq!(items[0]["state"], "running");
    assert_eq!(items[0]["server_name"], "builder-1");
    let failed = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds?state=failed", c.org))
            .await,
        200,
    );
    assert_eq!(failed["items"].as_array().unwrap().len(), 1);
    assert_eq!(failed["items"][0]["error_code"], "build_failed");
    let dev = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds?branch=dev", c.org))
            .await,
        200,
    );
    assert_eq!(dev["items"].as_array().unwrap().len(), 2);
    let by_resource = expect(
        &c.api
            .get(&format!(
                "/api/v1/orgs/{}/builds?resource_id={other}",
                c.org
            ))
            .await,
        200,
    );
    assert_eq!(by_resource["items"].as_array().unwrap().len(), 1);
    assert_eq!(by_resource["items"][0]["resource_name"], "worker");
    let p1 = expect(
        &c.api
            .get(&format!("/api/v1/orgs/{}/builds?limit=4", c.org))
            .await,
        200,
    );
    assert_eq!(p1["items"].as_array().unwrap().len(), 4);
    let before = p1["next_before"].as_str().unwrap().to_owned();
    let p2 = expect(
        &c.api
            .get(&format!(
                "/api/v1/orgs/{}/builds?limit=4&before={}",
                c.org,
                urlencode(&before)
            ))
            .await,
        200,
    );
    assert_eq!(p2["items"].as_array().unwrap().len(), 3);
    assert_eq!(p2["next_before"], Value::Null);
    for bad in ["state=done", "days=0", "limit=500", "before=yesterday"] {
        expect(
            &c.api
                .get(&format!("/api/v1/orgs/{}/builds?{bad}", c.org))
                .await,
            422,
        );
    }

    // A member of the other project sees only its builds.
    let scoped = viewer(&c, "scoped@example.com", Some(&c.other_project)).await;
    let h = expect(
        &scoped.get(&format!("/api/v1/orgs/{}/builds", c.org)).await,
        200,
    );
    let items = h["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{h}");
    assert_eq!(items[0]["resource_name"], "worker");
    let a = expect(
        &scoped
            .get(&format!("/api/v1/orgs/{}/builds/analytics", c.org))
            .await,
        200,
    );
    assert_eq!(a["summary"]["total"], 1);
    expect(
        &scoped
            .get(&format!("/api/v1/deployments/{d1}/build-insights"))
            .await,
        404,
    );
    let _ = &c.project;
}

fn urlencode(s: &str) -> String {
    s.replace('+', "%2B").replace(':', "%3A")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_list_clear_and_permissions() {
    let c = setup().await;
    let app = create_app(&c, &c.env, "web").await;
    let path = format!("/api/v1/resources/{app}/build-cache");

    let empty = expect(&c.api.get(&path).await, 200);
    assert_eq!(empty["setting"], "auto");
    // The managed registry (no external one): shared.
    assert_eq!(empty["backend"], "registry");
    assert_eq!(empty["cache_mb"], 4096);
    assert_eq!(empty["items"], json!([]));

    cache_entry(&c, app, "main", "registry", 300, true, (3, 4)).await;
    cache_entry(&c, app, "dev", "registry", 100, true, (0, 4)).await;
    cache_entry(&c, app, "dev", "local", 50, true, (2, 4)).await;
    // A second build of main: counted, its size replaced.
    cache_entry(&c, app, "main", "registry", 400, true, (1, 4)).await;
    let l = expect(&c.api.get(&path).await, 200);
    let items = l["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{l}");
    assert_eq!(l["used_bytes"], 550);
    let main = items.iter().find(|e| e["branch"] == "main").unwrap();
    assert_eq!(main["builds"], 2);
    assert_eq!(main["hits"], 2);
    assert_eq!(main["size_bytes"], 400);
    approx(&main["hit_rate"], 0.5);
    assert!(main["reference"].as_str().unwrap().contains("/cache:"));
    let local = items.iter().find(|e| e["backend"] == "local").unwrap();
    assert_eq!(local["server_name"], "builder-1");
    assert_eq!(local["reference"], Value::Null);

    // Viewers read but cannot clear.
    let v = viewer(&c, "viewer@example.com", None).await;
    expect(&v.get(&path).await, 200);
    expect(&v.post(&format!("{path}/clear"), json!({})).await, 403);
    expect(
        &v.post(&format!("{path}/clear?branch=main"), json!({}))
            .await,
        403,
    );

    // An unknown branch: 404, nothing changes.
    expect(
        &c.api
            .post(&format!("{path}/clear?branch=nope"), json!({}))
            .await,
        404,
    );
    // One branch: its local cache is removed on its server, its registry
    // cache is evicted (gone from the list, collected later).
    let r = expect(
        &c.api
            .post(&format!("{path}/clear?branch=refs/heads/dev"), json!({}))
            .await,
        202,
    );
    assert_eq!(r["local_entries"], 1);
    assert_eq!(r["registry_entries"], 1);
    assert_eq!(r["servers"], json!([c.server]));
    let l = expect(&c.api.get(&path).await, 200);
    let items = l["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["branch"], "main");
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_commands WHERE server_id = $1 AND kind = 'build_cache_clear'",
    )
    .bind(c.server)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(queued, 1, "one removal for the branch's local cache");
    // A build of a cleared branch writes it again (revived).
    cache_entry(&c, app, "dev", "registry", 120, true, (0, 4)).await;
    assert_eq!(
        expect(&c.api.get(&path).await, 200)["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // A build whose export failed does not bring an evicted entry back.
    expect(
        &c.api
            .post(&format!("{path}/clear?branch=dev"), json!({}))
            .await,
        202,
    );
    let key = kubeify_core::deploy::build_cache::branch_key("dev", false);
    let repo = format!("{}/{}/cache", c.org.simple(), app.simple());
    let not_written = idb::record_cache_use(
        &c.db.pool,
        &idb::CacheUse {
            org_id: c.org,
            resource_id: app,
            component: "",
            branch: "dev",
            branch_key: &key,
            arch: "amd64",
            backend: "registry",
            server_id: None,
            location: &format!("{REGISTRY}/{repo}:{key}-amd64"),
            registry: REGISTRY,
            registry_kind: "managed",
            repository: &repo,
            tag: &format!("{key}-amd64"),
            untrusted: false,
            size_bytes: 0,
            hit: false,
            cached_steps: 0,
            total_steps: 4,
            exported: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(not_written, None);

    // Everything.
    let r = expect(&c.api.post(&format!("{path}/clear"), json!({})).await, 202);
    assert_eq!(r["registry_entries"], 1);
    assert_eq!(expect(&c.api.get(&path).await, 200)["items"], json!([]));
    // Audited.
    let audit = expect(
        &c.api
            .get(&format!(
                "/api/v1/orgs/{}/audit?action=resource.build_cache.clear",
                c.org
            ))
            .await,
        200,
    );
    assert!(audit["items"].as_array().unwrap().len() >= 3, "{audit}");

    // The setting: explicit values are stored, `auto` is omitted.
    let mut r = expect(&c.api.get(&format!("/api/v1/resources/{app}")).await, 200);
    let mut spec = r["spec"].take();
    assert!(spec["build"].get("cache_backend").is_none(), "{spec}");
    spec["build"]["cache_backend"] = json!("local");
    expect(
        &c.api
            .patch(
                &format!("/api/v1/resources/{app}"),
                json!({"spec": spec.clone()}),
            )
            .await,
        200,
    );
    let l = expect(&c.api.get(&path).await, 200);
    assert_eq!(l["setting"], "local");
    assert_eq!(l["backend"], "local");
    spec["build"]["cache_backend"] = json!("everywhere");
    expect(
        &c.api
            .patch(&format!("/api/v1/resources/{app}"), json!({"spec": spec}))
            .await,
        422,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployment_end_closes_its_build() {
    let c = setup().await;
    let app = create_app(&c, &c.env, "web").await;
    let d = build(&c, app, 1, "main", "running", 1, 0, (0, 0, 0)).await;
    // `end_running` only closes a running build, once.
    idb::end_running(&c.db.pool, d, "cancelled", Some("cancelled"))
        .await
        .unwrap();
    idb::end_running(&c.db.pool, d, "failed", Some("build_failed"))
        .await
        .unwrap();
    let r = idb::get_run(&c.db.pool, d).await.unwrap().unwrap();
    assert_eq!(r.state, "cancelled");
    assert_eq!(r.error_code.as_deref(), Some("cancelled"));
    assert!(r.finished_at.is_some());
    // A retried attempt starts it again.
    idb::start_run(
        &c.db.pool,
        &idb::NewRun {
            deployment_id: d,
            org_id: c.org,
            resource_id: app,
            server_id: c.server,
            git_ref: "main",
            arch: "amd64",
            cache_backend: "local",
        },
    )
    .await
    .unwrap();
    let r = idb::get_run(&c.db.pool, d).await.unwrap().unwrap();
    assert_eq!(
        (r.state.as_str(), r.cache_backend.as_str()),
        ("running", "local")
    );
    assert!(r.finished_at.is_none());
    // Nothing built: forgotten.
    idb::forget_running(&c.db.pool, d).await.unwrap();
    assert!(idb::get_run(&c.db.pool, d).await.unwrap().is_none());
    // Step durations: the last uncached one wins.
    idb::record_step_durations(
        &c.db.pool,
        app,
        &[("".into(), "linux/amd64".into(), "RUN npm ci".into(), 40_000)],
    )
    .await
    .unwrap();
    idb::record_step_durations(
        &c.db.pool,
        app,
        &[("".into(), "linux/amd64".into(), "RUN npm ci".into(), 35_000)],
    )
    .await
    .unwrap();
    idb::record_step_durations(&c.db.pool, app, &[])
        .await
        .unwrap();
    let npm = (
        String::new(),
        "linux/amd64".to_owned(),
        "RUN npm ci".to_owned(),
    );
    assert_eq!(
        idb::step_durations(&c.db.pool, app, std::slice::from_ref(&npm))
            .await
            .unwrap(),
        vec![(npm.0.clone(), npm.1.clone(), npm.2.clone(), 35_000)]
    );
    // Only the steps asked for are read.
    let other = (
        String::new(),
        "linux/amd64".to_owned(),
        "RUN make".to_owned(),
    );
    assert!(
        idb::step_durations(&c.db.pool, app, &[other])
            .await
            .unwrap()
            .is_empty()
    );
    // At most MAX_STEP_DURATIONS_PER_RESOURCE per resource, the most
    // recently updated (steps named after a timestamp cannot grow it).
    let many: Vec<(String, String, String, i64)> = (0..idb::MAX_STEP_DURATIONS_PER_RESOURCE + 5)
        .map(|i| (String::new(), String::new(), format!("RUN echo {i}"), 1))
        .collect();
    idb::record_step_durations(&c.db.pool, app, &many)
        .await
        .unwrap();
    // The first row is now the oldest.
    sqlx::query("UPDATE build_step_durations SET updated_at = now() - interval '1 day' WHERE step = 'RUN npm ci'")
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(idb::trim_step_durations(&c.db.pool, app).await.unwrap(), 6);
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM build_step_durations WHERE resource_id = $1")
            .bind(app)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(kept, idb::MAX_STEP_DURATIONS_PER_RESOURCE);
    assert!(
        idb::step_durations(&c.db.pool, app, &[npm])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registry_collection_keeps_live_cache_tags() {
    let c = setup().await;
    sqlx::query("UPDATE managed_registry SET address = $1")
        .bind(REGISTRY)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let app = create_app(&c, &c.env, "web").await;
    let gone = create_app(&c, &c.env, "gone").await;
    let live = cache_entry(&c, app, "main", "registry", 100, true, (1, 2)).await;
    let evicted = cache_entry(&c, app, "old", "registry", 100, true, (1, 2)).await;
    cache_entry(&c, app, "dev", "local", 100, true, (1, 2)).await;
    let orphan = cache_entry(&c, gone, "main", "registry", 100, true, (1, 2)).await;
    idb::evict(&c.db.pool, &[evicted]).await.unwrap();
    // The resource is deleted (soft, within its recovery window).
    sqlx::query("UPDATE resources SET deleted_at = now(), purge_after = now() + interval '7 days' WHERE id = $1")
        .bind(gone)
        .execute(&c.db.pool)
        .await
        .unwrap();

    let tag_of = |id: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            let (repo, tag): (String, String) =
                sqlx::query_as("SELECT repository, tag FROM build_cache_entries WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            format!("{repo}:{tag}")
        }
    };
    // While a build of the resource is in flight its evicted tags wait:
    // the build may export the same tag again before it records it.
    let running = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, build_server_id)
         SELECT $1, org_id, project_id, environment_id, id, $3, 99, 'deploy', 'building', $3
         FROM resources WHERE id = $2",
    )
    .bind(running)
    .bind(app)
    .bind(c.server)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let plan = expect(&c.api.get("/api/v1/instance/registry/gc").await, 200);
    assert!(
        !plan["delete"].to_string().contains(&tag_of(evicted).await),
        "{plan}"
    );
    sqlx::query("UPDATE deployments SET state = 'failed' WHERE id = $1")
        .bind(running)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let plan = expect(&c.api.get("/api/v1/instance/registry/gc").await, 200);
    let delete: Vec<String> = serde_json::from_value(plan["delete"].clone()).unwrap();
    assert!(delete.contains(&tag_of(evicted).await), "{plan}");
    assert!(delete.contains(&tag_of(orphan).await), "{plan}");
    assert!(!delete.contains(&tag_of(live).await), "{plan}");
    assert_eq!(
        idb::live_cache_tags(&c.db.pool, REGISTRY).await.unwrap(),
        vec![{
            let t = tag_of(live).await;
            let (r, g) = t.rsplit_once(':').unwrap();
            (r.to_owned(), g.to_owned())
        }]
    );
    // A purged resource's tags still reach the collector; its local rows
    // are pruned.
    let local_gone = cache_entry(&c, gone, "dev", "local", 1, true, (0, 1)).await;
    sqlx::query("DELETE FROM resources WHERE id = $1")
        .bind(gone)
        .execute(&c.db.pool)
        .await
        .ok();
    let purged = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM resources WHERE id = $1")
        .bind(gone)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    if purged == 0 {
        assert_eq!(idb::prune_orphans(&c.db.pool).await.unwrap(), 1);
        let tags = idb::collectable_cache_tags(&c.db.pool, REGISTRY)
            .await
            .unwrap();
        assert!(tags.iter().any(|(id, _, _)| *id == orphan));
        let _ = local_gone;
    }
    // Other registries are not this collector's business.
    assert!(
        idb::collectable_cache_tags(&c.db.pool, "elsewhere:5000")
            .await
            .unwrap()
            .is_empty()
    );
    // Collected tags are forgotten (as after a collection).
    let collected: Vec<Uuid> = idb::collectable_cache_tags(&c.db.pool, REGISTRY)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _, _)| id)
        .collect();
    idb::delete_entries(&c.db.pool, &collected).await.unwrap();
    let plan = expect(&c.api.get("/api/v1/instance/registry/gc").await, 200);
    assert!(!plan["delete"].to_string().contains("/cache:"), "{plan}");
}
