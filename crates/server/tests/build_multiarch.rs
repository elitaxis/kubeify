//! Native multi-arch builds and build capacity (decision n86), without
//! Docker: a real kubeify-server on Postgres with servers of different
//! architectures inserted directly (no agent connects, so a dispatched
//! build stays pending until the test cancels it).
//!
//! Covered: the build plan API, the fan-out into one build per native
//! group (slots, commands and stage), the deploy server's arch as the
//! default target, emulation as the fallback, `no_builder_for_platform`,
//! an agent without `multiarch_builds` (`agent_outdated`), the server
//! build settings API, queueing with a race for the last slot, the
//! visible queue position, `build_queue_timeout` and cancel while queued.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};

const URL: &str = "https://git.example.com/acme/app.git";
/// A commit SHA as the ref: the fan-out needs no Git lookup first.
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const ALL_CAPS: &[&str] = &[
    "host_facts",
    "railpack",
    "untrusted_builds",
    "multiarch_builds",
];

/// An online server with Docker running and `arch`; `builder` makes it a
/// dedicated build server. Its (pretend) stream is held by the running
/// instance and seen in the future, so it stays online.
async fn insert_server(
    db: &TestDatabase,
    name: &str,
    arch: &str,
    builder: bool,
    caps: &[&str],
    facts: Value,
) -> Uuid {
    let id = Uuid::now_v7();
    let mut f = json!({"docker": {"state": "running"}, "memory_total_bytes": 8_589_934_592_u64, "cpu_cores": 4});
    for (k, v) in facts.as_object().unwrap() {
        f[k] = v.clone();
    }
    let caps: Vec<String> = caps.iter().map(|c| (*c).to_owned()).collect();
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, purpose, arch, agent_version, agent_capabilities,
                              facts, last_seen_at, session_instance, session_id)
         VALUES ($1, $2, 'online', $2, $3, $4, '1.5.0', $5, $6,
                 now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid())",
    )
    .bind(id)
    .bind(name)
    .bind(if builder { "builds" } else { "apps" })
    .bind(arch)
    .bind(&caps)
    .bind(&f)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

struct Ctx {
    db: TestDatabase,
    _s: kubeify_server::RunningServer,
    api: Api,
    env: String,
}

async fn setup(overrides: &[(&str, &str)]) -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, overrides).await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Multiarch", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    // An external registry: builds push there (nothing connects to it here).
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org}/registry"),
            json!({"mode": "external", "external_url": "registry.example.com/acme",
                   "external_username": "ci", "external_password": "registry-pw"}),
        )
        .await,
        200,
    );
    Ctx {
        db,
        _s: s,
        api,
        env,
    }
}

async fn create_app(c: &Ctx, server: Uuid, platforms: &[&str]) -> String {
    let app = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                json!({"name": format!("app-{}", &Uuid::now_v7().simple().to_string()[20..]),
                       "kind": "app", "placement": {"server_id": server},
                       "spec": {"source": {"type": "dockerfile",
                                           "repository": {"type": "git", "url": URL, "ref": SHA}},
                                "build": {"platforms": platforms}}}),
            )
            .await,
        201,
    );
    app["id"].as_str().unwrap().to_owned()
}

async fn deploy(c: &Ctx, rid: &str) -> String {
    let d = expect(
        &c.api
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    d["id"].as_str().unwrap().to_owned()
}

async fn deployment(c: &Ctx, id: &str) -> Value {
    expect(&c.api.get(&format!("/api/v1/deployments/{id}")).await, 200)["deployment"].clone()
}

fn build_stage(d: &Value) -> String {
    d["stages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["stage"] == "build")
        .and_then(|s| s["message"].as_str())
        .unwrap_or_default()
        .to_owned()
}

async fn logs(c: &Ctx, id: &str) -> String {
    let l = expect(
        &c.api
            .get(&format!("/api/v1/deployments/{id}/logs?limit=10000"))
            .await,
        200,
    );
    l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["line"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Waits until `f` holds for the deployment (or panics with it).
async fn wait_for(c: &Ctx, id: &str, what: &str, f: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    for _ in 0..240 {
        last = deployment(c, id).await;
        if f(&last) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("timed out waiting for {what}: {last}");
}

async fn finished(c: &Ctx, id: &str) -> Value {
    wait_for(c, id, "the deployment to finish", |d| {
        ["failed", "cancelled", "succeeded"].contains(&d["state"].as_str().unwrap_or_default())
    })
    .await
}

/// `(group_key, server_id, emulated, released)` of a deployment's slots.
async fn slots(c: &Ctx, id: &str) -> Vec<(String, Option<Uuid>, bool, bool)> {
    sqlx::query_as::<_, (String, Option<Uuid>, bool, bool)>(
        "SELECT group_key, server_id, emulated, released_at IS NOT NULL
         FROM build_slots WHERE deployment_id = $1 ORDER BY group_key",
    )
    .bind(Uuid::parse_str(id).unwrap())
    .fetch_all(&c.db.pool)
    .await
    .unwrap()
}

async fn wait_slots(c: &Ctx, id: &str, claimed: usize) -> Vec<(String, Option<Uuid>, bool, bool)> {
    for _ in 0..240 {
        let s = slots(c, id).await;
        if s.iter().filter(|x| x.1.is_some()).count() >= claimed {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!(
        "{id}: fewer than {claimed} claimed slots: {:?}\n{}\n{}",
        slots(c, id).await,
        deployment(c, id).await,
        logs(c, id).await
    );
}

/// `(server_id, idempotency_key)` of the build commands queued for a
/// deployment.
async fn build_commands(c: &Ctx, id: &str) -> Vec<(Uuid, String)> {
    sqlx::query_as::<_, (Uuid, String)>(
        "SELECT server_id, idempotency_key FROM agent_commands
         WHERE kind = 'build_image' AND idempotency_key LIKE $1 ORDER BY idempotency_key",
    )
    .bind(format!("deploy:{id}:%"))
    .fetch_all(&c.db.pool)
    .await
    .unwrap()
}

async fn cancel(c: &Ctx, id: &str) {
    let r = c
        .api
        .post(&format!("/api/v1/deployments/{id}/cancel"), json!({}))
        .await;
    assert!(r.0.is_success(), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn platforms_fan_out_one_build_per_native_server() {
    let c = setup(&[]).await;
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    let arm = insert_server(&c.db, "build-arm", "aarch64", true, ALL_CAPS, json!({})).await;
    let rid = create_app(&c, app, &["linux/amd64", "linux/arm64", "linux/386"]).await;

    // The plan: amd64 (with 386) on the app server, arm64 on the arm64
    // build server, both native.
    let plan = expect(
        &c.api
            .get(&format!("/api/v1/resources/{rid}/build-plan"))
            .await,
        200,
    );
    assert_eq!(plan["source"], "build_platforms", "{plan}");
    let groups = plan["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 2, "{plan}");
    assert_eq!(
        groups[0]["platforms"],
        json!(["linux/amd64", "linux/386"]),
        "{plan}"
    );
    assert_eq!(groups[0]["server_name"], "app-amd", "{plan}");
    assert_eq!(groups[1]["platforms"], json!(["linux/arm64"]), "{plan}");
    assert_eq!(groups[1]["server_name"], "build-arm", "{plan}");
    assert!(
        groups
            .iter()
            .all(|g| g["native"] == true && g["busy"] == false),
        "{plan}"
    );

    let id = deploy(&c, &rid).await;
    let s = wait_slots(&c, &id, 2).await;
    assert_eq!(
        s,
        vec![
            ("linux/amd64".to_owned(), Some(app), false, false),
            ("linux/arm64".to_owned(), Some(arm), false, false),
        ]
    );
    // One build command per group, on its server; the first keeps the
    // single build's idempotency key.
    let mut cmds = Vec::new();
    for _ in 0..40 {
        cmds = build_commands(&c, &id).await;
        if cmds.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(
        cmds,
        vec![
            (app, format!("deploy:{id}:build")),
            (arm, format!("deploy:{id}:build:linux-arm64")),
        ]
    );
    let d = wait_for(&c, &id, "the per-platform stage", |d| {
        build_stage(d).contains("linux/arm64") && build_stage(d).contains("linux/amd64+linux/386")
    })
    .await;
    assert_eq!(d["state"], "building", "{d}");
    let log = logs(&c, &id).await;
    assert!(
        log.contains(
            "building for linux/amd64, linux/arm64, linux/386 (the resource's build platforms)"
        ),
        "{log}"
    );
    assert!(
        log.contains("building linux/arm64 on server build-arm"),
        "{log}"
    );
    assert!(
        log.contains("building linux/amd64+linux/386 on server app-amd"),
        "{log}"
    );

    // Cancel: both builds stop, the slots are freed.
    cancel(&c, &id).await;
    let d = finished(&c, &id).await;
    assert_eq!(d["state"], "cancelled", "{d}");
    assert!(
        slots(&c, &id).await.iter().all(|s| s.3),
        "slots not released"
    );
    let states: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM agent_commands WHERE kind = 'build_image' AND idempotency_key LIKE $1",
    )
    .bind(format!("deploy:{id}:%"))
    .fetch_all(&c.db.pool)
    .await
    .unwrap();
    assert!(states.iter().all(|s| s == "cancelled"), "{states:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_target_is_the_deploy_servers_arch() {
    let c = setup(&[]).await;
    // An arm64 app server and an amd64 dedicated build server: the build
    // used to land on the amd64 build server and build amd64.
    let app = insert_server(&c.db, "app-arm", "aarch64", false, ALL_CAPS, json!({})).await;
    insert_server(&c.db, "build-amd", "x86_64", true, ALL_CAPS, json!({})).await;
    let rid = create_app(&c, app, &[]).await;
    let plan = expect(
        &c.api
            .get(&format!("/api/v1/resources/{rid}/build-plan"))
            .await,
        200,
    );
    assert_eq!(plan["platforms"], json!(["linux/arm64"]), "{plan}");
    assert_eq!(plan["source"], "deploy_servers", "{plan}");
    assert_eq!(plan["groups"][0]["server_name"], "app-arm", "{plan}");

    let id = deploy(&c, &rid).await;
    let s = wait_slots(&c, &id, 1).await;
    assert_eq!(s, vec![("linux/arm64".to_owned(), Some(app), false, false)]);
    let log = logs(&c, &id).await;
    assert!(
        log.contains("(the platform of the servers it deploys to)"),
        "{log}"
    );
    cancel(&c, &id).await;
    assert_eq!(finished(&c, &id).await["state"], "cancelled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_native_server_means_emulation_or_a_clear_failure() {
    let c = setup(&[]).await;
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    let rid = create_app(&c, app, &["linux/s390x"]).await;
    let plan = expect(
        &c.api
            .get(&format!("/api/v1/resources/{rid}/build-plan"))
            .await,
        200,
    );
    assert_eq!(
        plan["groups"][0]["error_code"], "no_builder_for_platform",
        "{plan}"
    );
    let id = deploy(&c, &rid).await;
    let d = finished(&c, &id).await;
    assert_eq!(d["state"], "failed", "{d}");
    assert_eq!(d["error_code"], "no_builder_for_platform", "{d}");
    assert!(
        d["error_message"].as_str().unwrap().contains("linux/s390x"),
        "{d}"
    );
    assert!(d["kept_previous"].as_bool().unwrap(), "{d}");

    // A build server with QEMU for s390x takes it, by emulation.
    let emu = insert_server(
        &c.db,
        "build-emu",
        "x86_64",
        true,
        ALL_CAPS,
        json!({"build_emulation": ["linux/s390x", "linux/arm64"]}),
    )
    .await;
    let server = expect(&c.api.get(&format!("/api/v1/servers/{emu}")).await, 200);
    assert_eq!(
        server["build"]["emulated_platforms"],
        json!(["linux/s390x", "linux/arm64"]),
        "{server}"
    );
    assert_eq!(server["build"]["platform"], "linux/amd64", "{server}");
    let plan = expect(
        &c.api
            .get(&format!("/api/v1/resources/{rid}/build-plan"))
            .await,
        200,
    );
    assert_eq!(plan["groups"][0]["native"], false, "{plan}");
    assert_eq!(plan["groups"][0]["server_name"], "build-emu", "{plan}");
    let id = deploy(&c, &rid).await;
    let s = wait_slots(&c, &id, 1).await;
    assert_eq!(s, vec![("linux/s390x".to_owned(), Some(emu), true, false)]);
    let log = logs(&c, &id).await;
    assert!(log.contains("by emulation (QEMU)"), "{log}");
    cancel(&c, &id).await;
    assert_eq!(finished(&c, &id).await["state"], "cancelled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fan_out_onto_an_old_agent_says_update_it() {
    let c = setup(&[]).await;
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    insert_server(
        &c.db,
        "old-arm",
        "aarch64",
        true,
        &["host_facts", "railpack", "untrusted_builds"],
        json!({}),
    )
    .await;
    let rid = create_app(&c, app, &["linux/amd64", "linux/arm64"]).await;
    let id = deploy(&c, &rid).await;
    let d = finished(&c, &id).await;
    assert_eq!(d["state"], "failed", "{d}");
    assert_eq!(d["error_code"], "agent_outdated", "{d}");
    let msg = d["error_message"].as_str().unwrap();
    assert!(
        msg.contains("old-arm") && msg.contains("several platforms"),
        "{msg}"
    );
    assert!(msg.contains("Update agent"), "{msg}");
    // The amd64 group that had started was stopped with it.
    assert!(
        slots(&c, &id).await.iter().all(|s| s.3),
        "slots not released"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_build_settings_are_validated_and_shown() {
    let c = setup(&[]).await;
    let s = insert_server(
        &c.db,
        "build-1",
        "x86_64",
        true,
        ALL_CAPS,
        json!({"cpu_cores": 16}),
    )
    .await;
    let v = expect(&c.api.get(&format!("/api/v1/servers/{s}")).await, 200);
    assert_eq!(v["build"]["concurrency"], Value::Null, "{v}");
    assert_eq!(v["build"]["effective_concurrency"], 8, "{v}");
    assert_eq!(v["build"]["running"], 0, "{v}");
    let bad = expect(
        &c.api
            .patch(
                &format!("/api/v1/servers/{s}"),
                json!({"build": {"concurrency": 0, "cpus": 0.01, "memory_mb": 64}}),
            )
            .await,
        422,
    );
    let fields = bad["errors"].to_string();
    for f in ["build/concurrency", "build/cpus", "build/memory_mb"] {
        assert!(fields.contains(f), "{f} missing: {bad}");
    }
    let v = expect(
        &c.api
            .patch(
                &format!("/api/v1/servers/{s}"),
                json!({"build": {"concurrency": 3, "cpus": 1.5, "memory_mb": 4096}}),
            )
            .await,
        200,
    );
    assert_eq!(v["build"]["concurrency"], 3, "{v}");
    assert_eq!(v["build"]["effective_concurrency"], 3, "{v}");
    assert_eq!(v["build"]["cpus"], 1.5, "{v}");
    assert_eq!(v["build"]["memory_mb"], 4096, "{v}");
    // The list shows it too; renaming keeps it; `build: {}` resets it.
    let list = expect(&c.api.get("/api/v1/servers").await, 200);
    let row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == s.to_string())
        .unwrap()
        .clone();
    assert_eq!(row["build"]["concurrency"], 3, "{row}");
    let v = expect(
        &c.api
            .patch(&format!("/api/v1/servers/{s}"), json!({"name": "build-2"}))
            .await,
        200,
    );
    assert_eq!(v["build"]["memory_mb"], 4096, "{v}");
    let v = expect(
        &c.api
            .patch(&format!("/api/v1/servers/{s}"), json!({"build": {}}))
            .await,
        200,
    );
    assert_eq!(v["build"]["concurrency"], Value::Null, "{v}");
    assert_eq!(v["build"]["cpus"], Value::Null, "{v}");
    assert_eq!(v["build"]["effective_concurrency"], 8, "{v}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM server_build_settings")
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_build_servers_queue_race_free_then_time_out_or_cancel() {
    let c = setup(&[("KUBEIFY_DEPLOY_BUILD_QUEUE_TIMEOUT", "6s")]).await;
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    let b = insert_server(&c.db, "build-1", "x86_64", true, ALL_CAPS, json!({})).await;
    expect(
        &c.api
            .patch(
                &format!("/api/v1/servers/{b}"),
                json!({"build": {"concurrency": 1}}),
            )
            .await,
        200,
    );
    // Only the build server may build.
    expect(
        &c.api
            .put(
                &format!("/api/v1/environments/{}/build-settings", c.env),
                json!({"builds_on_app_servers": false}),
            )
            .await,
        200,
    );
    let r1 = create_app(&c, app, &[]).await;
    let r2 = create_app(&c, app, &[]).await;
    // Two deploys at once race for the one slot: exactly one gets it.
    let (a, b2) = tokio::join!(deploy(&c, &r1), deploy(&c, &r2));
    let mut holder = None;
    let mut waiter = None;
    for _ in 0..240 {
        let (sa, sb) = (slots(&c, &a).await, slots(&c, &b2).await);
        let claimed = |s: &Vec<(String, Option<Uuid>, bool, bool)>| s.iter().any(|x| x.1.is_some());
        let waiting = |s: &Vec<(String, Option<Uuid>, bool, bool)>| s.iter().any(|x| x.1.is_none());
        assert!(
            !(claimed(&sa) && claimed(&sb)),
            "both claimed the last slot: {sa:?} {sb:?}"
        );
        if claimed(&sa) && waiting(&sb) {
            (holder, waiter) = (Some(a.clone()), Some(b2.clone()));
            break;
        }
        if claimed(&sb) && waiting(&sa) {
            (holder, waiter) = (Some(b2.clone()), Some(a.clone()));
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (holder, waiter) = (holder.expect("no slot claimed"), waiter.unwrap());
    let d = wait_for(&c, &waiter, "the queue position", |d| {
        build_stage(d).contains("waiting for a build server (0 ahead)")
    })
    .await;
    assert_eq!(d["state"], "building", "{d}");
    let v = expect(&c.api.get(&format!("/api/v1/servers/{b}")).await, 200);
    assert_eq!(v["build"]["running"], 1, "{v}");
    // The waiter gives up after the queue timeout.
    let d = finished(&c, &waiter).await;
    assert_eq!(d["state"], "failed", "{d}");
    assert_eq!(d["error_code"], "build_queue_timeout", "{d}");
    assert!(
        d["error_message"]
            .as_str()
            .unwrap()
            .contains("build concurrency"),
        "{d}"
    );

    // Another one waits; cancelling it while queued works at once.
    let r3 = create_app(&c, app, &[]).await;
    let w = deploy(&c, &r3).await;
    wait_for(&c, &w, "the queue", |d| {
        build_stage(d).contains("waiting for a build server")
    })
    .await;
    cancel(&c, &w).await;
    let d = finished(&c, &w).await;
    assert_eq!(d["state"], "cancelled", "{d}");
    assert!(
        slots(&c, &w).await.iter().all(|s| s.1.is_none() && s.3),
        "{:?}",
        slots(&c, &w).await
    );
    cancel(&c, &holder).await;
    assert_eq!(finished(&c, &holder).await["state"], "cancelled");
}

/// A7: the groups are fixed when the build is first planned (their order
/// names the commands); a resumed build gets that plan back, whatever
/// servers exist by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resumed_build_keeps_its_first_plan() {
    use kubeify_db::build_capacity::{PlannedGroup, fix_plan};
    let c = setup(&[]).await;
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    let arm = insert_server(&c.db, "build-arm", "aarch64", true, ALL_CAPS, json!({})).await;
    let rid = create_app(&c, app, &["linux/amd64", "linux/arm64"]).await;
    let id = deploy(&c, &rid).await;
    wait_slots(&c, &id, 2).await;
    let planned: Vec<(i32, String, Vec<String>, bool)> = sqlx::query_as(
        "SELECT group_index, group_key, platforms, native FROM build_slots
         WHERE deployment_id = $1 ORDER BY group_index",
    )
    .bind(Uuid::parse_str(&id).unwrap())
    .fetch_all(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(
        planned,
        vec![
            (0, "linux/amd64".into(), vec!["linux/amd64".into()], true),
            (1, "linux/arm64".into(), vec!["linux/arm64".into()], true),
        ]
    );
    // The arm64 server went away: a plan made now would build arm64 by
    // emulation as one group with amd64 (or not at all). The resumed
    // build gets its first plan back.
    let dep = kubeify_core::DeploymentId::from_uuid(Uuid::parse_str(&id).unwrap());
    let now = vec![PlannedGroup {
        index: 0,
        key: "linux/amd64".into(),
        platforms: vec!["linux/amd64".into(), "linux/arm64".into()],
        native: false,
    }];
    let mut conn = c.db.pool.acquire().await.unwrap();
    let fixed = fix_plan(&mut conn, dep, &now).await.unwrap();
    assert_eq!(fixed.len(), 2);
    assert_eq!(fixed[1].key, "linux/arm64");
    assert!(fixed.iter().all(|g| g.native && g.platforms.len() == 1));
    drop(conn);
    // R8: every tag the groups may push was recorded before any dispatch.
    let built: Value = sqlx::query_scalar("SELECT built_images FROM deployments WHERE id = $1")
        .bind(Uuid::parse_str(&id).unwrap())
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    let simple = Uuid::parse_str(&id).unwrap().simple().to_string();
    let tags: Vec<&str> = built
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["tag"].as_str().unwrap())
        .collect();
    assert!(
        tags.contains(&format!("{simple}-linux-amd64").as_str()),
        "{built}"
    );
    assert!(
        tags.contains(&format!("{simple}-linux-arm64").as_str()),
        "{built}"
    );
    let _ = arm;
    cancel(&c, &id).await;
    assert_eq!(finished(&c, &id).await["state"], "cancelled");
}

/// A9/O1: builds compete only for servers both may use. Org A's build
/// server is full with an A build waiting; org B's own build server is
/// idle, so B's build starts at once (not after A's waiter).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_org_never_holds_up_another_orgs_idle_server() {
    let c = setup(&[("KUBEIFY_DEPLOY_BUILD_QUEUE_TIMEOUT", "120s")]).await;
    let org_a: Uuid = sqlx::query_scalar("SELECT org_id FROM environments WHERE id = $1")
        .bind(Uuid::parse_str(&c.env).unwrap())
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    let org_b = expect(
        &c.api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let org_b = Uuid::parse_str(&org_b).unwrap();
    expect(
        &c.api
            .put(
                &format!("/api/v1/orgs/{org_b}/registry"),
                json!({"mode": "external", "external_url": "registry.example.com/bravo",
                       "external_username": "ci", "external_password": "registry-pw"}),
            )
            .await,
        200,
    );
    let p = expect(
        &c.api
            .post(
                &format!("/api/v1/orgs/{org_b}/projects"),
                json!({"name": "Bravo", "environments": ["production"]}),
            )
            .await,
        201,
    );
    let env_b = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let dedicate = |server: Uuid, org: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query("UPDATE servers SET dedicated_org_id = $2 WHERE id = $1")
                .bind(server)
                .bind(org)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let app_a = insert_server(&c.db, "app-a", "x86_64", false, ALL_CAPS, json!({})).await;
    let build_a = insert_server(&c.db, "build-a", "x86_64", true, ALL_CAPS, json!({})).await;
    let app_b = insert_server(&c.db, "app-b", "x86_64", false, ALL_CAPS, json!({})).await;
    let build_b = insert_server(&c.db, "build-b", "x86_64", true, ALL_CAPS, json!({})).await;
    for (s, o) in [
        (app_a, org_a),
        (build_a, org_a),
        (app_b, org_b),
        (build_b, org_b),
    ] {
        dedicate(s, o).await;
    }
    for s in [build_a, build_b] {
        expect(
            &c.api
                .patch(
                    &format!("/api/v1/servers/{s}"),
                    json!({"build": {"concurrency": 1}}),
                )
                .await,
            200,
        );
    }
    for env in [&c.env, &env_b] {
        expect(
            &c.api
                .put(
                    &format!("/api/v1/environments/{env}/build-settings"),
                    json!({"builds_on_app_servers": false}),
                )
                .await,
            200,
        );
    }
    // Org A: one build holds build-a, the next waits for it.
    let a1 = create_app(&c, app_a, &[]).await;
    let a2 = create_app(&c, app_a, &[]).await;
    let d1 = deploy(&c, &a1).await;
    wait_slots(&c, &d1, 1).await;
    let d2 = deploy(&c, &a2).await;
    wait_for(&c, &d2, "A's second build to wait", |d| {
        build_stage(d).contains("waiting for a build server")
    })
    .await;
    // Org B: its own idle build server takes its build at once.
    let rb = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{env_b}/resources"),
                json!({"name": "bravo-app", "kind": "app", "placement": {"server_id": app_b},
                       "spec": {"source": {"type": "dockerfile",
                                           "repository": {"type": "git", "url": URL, "ref": SHA}}}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let db = deploy(&c, &rb).await;
    let s = wait_slots(&c, &db, 1).await;
    assert_eq!(s[0].1, Some(build_b), "{s:?}");
    let d = deployment(&c, &db).await;
    assert!(!build_stage(&d).contains("waiting"), "{d}");
    // A's waiter still waits for build-a.
    assert!(slots(&c, &d2).await.iter().all(|x| x.1.is_none()));
    for id in [&db, &d2, &d1] {
        cancel(&c, id).await;
        assert_eq!(finished(&c, id).await["state"], "cancelled");
    }
}

/// O5: platforms inferred from the servers it deploys to keep only what
/// some server may build: an arm64 app server whose environment builds
/// only on an amd64 build server (no emulation) builds as before n86,
/// with a warning, instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inferred_platforms_no_server_builds_are_left_out() {
    let c = setup(&[]).await;
    let app = insert_server(&c.db, "app-arm", "aarch64", false, ALL_CAPS, json!({})).await;
    let b = insert_server(&c.db, "build-amd", "x86_64", true, ALL_CAPS, json!({})).await;
    expect(
        &c.api
            .put(
                &format!("/api/v1/environments/{}/build-settings", c.env),
                json!({"builds_on_app_servers": false}),
            )
            .await,
        200,
    );
    let rid = create_app(&c, app, &[]).await;
    let plan = expect(
        &c.api
            .get(&format!("/api/v1/resources/{rid}/build-plan"))
            .await,
        200,
    );
    assert_eq!(plan["platforms"], json!([]), "{plan}");
    assert_eq!(plan["groups"][0]["server_name"], "build-amd", "{plan}");
    let id = deploy(&c, &rid).await;
    let s = wait_slots(&c, &id, 1).await;
    assert_eq!(s, vec![(String::new(), Some(b), false, false)]);
    let log = logs(&c, &id).await;
    assert!(
        log.contains("warning: the servers it deploys to also run linux/arm64"),
        "{log}"
    );
    cancel(&c, &id).await;
    assert_eq!(finished(&c, &id).await["state"], "cancelled");
    // Listed explicitly, it still fails clearly.
    let rid = create_app(&c, app, &["linux/arm64"]).await;
    let id = deploy(&c, &rid).await;
    let d = finished(&c, &id).await;
    assert_eq!(d["error_code"], "no_builder_for_platform", "{d}");
}

/// Two build servers of concurrency 1, building only on build servers.
async fn two_build_servers(c: &Ctx) -> (Uuid, Uuid, Uuid) {
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    let bs1 = insert_server(&c.db, "bs-1", "x86_64", true, ALL_CAPS, json!({})).await;
    let bs2 = insert_server(&c.db, "bs-2", "x86_64", true, ALL_CAPS, json!({})).await;
    for s in [bs1, bs2] {
        expect(
            &c.api
                .patch(
                    &format!("/api/v1/servers/{s}"),
                    json!({"build": {"concurrency": 1}}),
                )
                .await,
            200,
        );
    }
    expect(
        &c.api
            .put(
                &format!("/api/v1/environments/{}/build-settings", c.env),
                json!({"builds_on_app_servers": false}),
            )
            .await,
        200,
    );
    (app, bs1, bs2)
}

async fn app_built_on(c: &Ctx, app: Uuid, build_server: Option<Uuid>) -> String {
    let mut build = json!({});
    if let Some(s) = build_server {
        build["server_id"] = json!(s);
    }
    expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                json!({"name": format!("app-{}", &Uuid::now_v7().simple().to_string()[20..]),
                       "kind": "app", "placement": {"server_id": app},
                       "spec": {"source": {"type": "dockerfile",
                                           "repository": {"type": "git", "url": URL, "ref": SHA}},
                                "build": build}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// R4 (Opus N1): fairness is per server. W holds BS1; X waits pinned to
/// BS1. Y may use BS1 or BS2: BS2 is free and X cannot use it, so Y takes
/// BS2 at once instead of waiting behind X.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiter_for_a_full_server_never_holds_up_a_free_one() {
    // Three builds of one org at once: more than the default two jobs per
    // org of the workload class.
    let c = setup(&[
        ("KUBEIFY_DEPLOY_BUILD_QUEUE_TIMEOUT", "120s"),
        ("KUBEIFY_JOBS_CLASSES", "workload=8/4"),
    ])
    .await;
    let (app, bs1, bs2) = two_build_servers(&c).await;
    let w = deploy(&c, &app_built_on(&c, app, Some(bs1)).await).await;
    assert_eq!(wait_slots(&c, &w, 1).await[0].1, Some(bs1));
    let x = deploy(&c, &app_built_on(&c, app, Some(bs1)).await).await;
    wait_for(&c, &x, "X to wait for BS1", |d| {
        build_stage(d).contains("waiting for a build server")
    })
    .await;
    let y = deploy(&c, &app_built_on(&c, app, None).await).await;
    let s = wait_slots(&c, &y, 1).await;
    assert_eq!(s[0].1, Some(bs2), "{s:?}");
    assert!(slots(&c, &x).await.iter().all(|r| r.1.is_none()));
    for id in [&y, &x, &w] {
        cancel(&c, id).await;
        assert_eq!(finished(&c, id).await["state"], "cancelled");
    }
}

/// R4 (Opus N2): a build still being planned (its rows recorded, no
/// capacity asked for yet: Git lookups, registry preparation) is never
/// ahead of anyone, whatever its group key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rows_of_a_build_being_planned_never_compete() {
    let c = setup(&[("KUBEIFY_DEPLOY_BUILD_QUEUE_TIMEOUT", "120s")]).await;
    let (app, _bs1, _bs2) = two_build_servers(&c).await;
    // Another build in flight, planned (an older row of the same group
    // key) but not yet waiting for capacity.
    let planning = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state)
         SELECT $1, org_id, project_id, environment_id, id, $2, 1, 'deploy', 'building'
         FROM resources WHERE id = $3",
    )
    .bind(planning)
    .bind(app)
    .bind(Uuid::parse_str(&app_built_on(&c, app, None).await).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO build_slots (deployment_id, group_key, platforms, group_index, queued_at)
         VALUES ($1, 'linux/amd64', '{linux/amd64}', 0, now() - interval '1 hour')",
    )
    .bind(planning)
    .execute(&c.db.pool)
    .await
    .unwrap();
    // Fill BS1 so exactly one free slot is left (BS2).
    let w = deploy(&c, &app_built_on(&c, app, None).await).await;
    wait_slots(&c, &w, 1).await;
    let y = deploy(&c, &app_built_on(&c, app, None).await).await;
    let s = wait_slots(&c, &y, 1).await;
    assert!(s[0].1.is_some(), "{s:?}");
    let d = deployment(&c, &y).await;
    assert!(!build_stage(&d).contains("1 ahead"), "{d}");
    sqlx::query("UPDATE deployments SET state = 'failed' WHERE id = $1")
        .bind(planning)
        .execute(&c.db.pool)
        .await
        .unwrap();
    for id in [&y, &w] {
        cancel(&c, id).await;
        assert_eq!(finished(&c, id).await["state"], "cancelled");
    }
}

/// CI round 5 (C1): a build that fails while its registry is prepared (here
/// the managed registry, whose control-plane host has no enrolled agent)
/// still says where it was going to build, before the failure, as before
/// n86 (the browser core flows wait for that line).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_names_its_server_before_the_registry_is_prepared() {
    let c = setup(&[]).await;
    let org: Uuid = sqlx::query_scalar("SELECT org_id FROM environments WHERE id = $1")
        .bind(Uuid::parse_str(&c.env).unwrap())
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    expect(
        &c.api
            .put(
                &format!("/api/v1/orgs/{org}/registry"),
                json!({"mode": "managed"}),
            )
            .await,
        200,
    );
    let app = insert_server(&c.db, "app-amd", "x86_64", false, ALL_CAPS, json!({})).await;
    let rid = create_app(&c, app, &[]).await;
    let id = deploy(&c, &rid).await;
    let d = finished(&c, &id).await;
    assert_eq!(d["error_code"], "registry_unavailable", "{d}");
    let log = logs(&c, &id).await;
    let named = log
        .find("building on server app-amd")
        .unwrap_or_else(|| panic!("{log}"));
    // Said once, and before the failure.
    assert_eq!(
        log.matches("building on server app-amd").count(),
        1,
        "{log}"
    );
    let failed = log.find("registry").unwrap_or(usize::MAX);
    assert!(named < failed, "{log}");
}
