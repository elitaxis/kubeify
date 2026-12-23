//! Railpack's gates, without Docker or internet: a real kubeify-server on
//! Postgres with servers inserted directly (no agent connects).
//!
//! Covered: who may detect (environment, `resource_id` of another
//! environment or repository, `resource:update` on it), which server may
//! run a detection (an explicit app server, agents too old, the per-server
//! cap), the audit entry for reusing a resource's credentials, the
//! default port on create and update, the single-platform rule, and a
//! build on an agent too old for Railpack failing with what to do.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};

const URL: &str = "https://git.example.com/acme/app.git";

/// An online server with Docker running; `builder` makes it a dedicated
/// build server, `capable` makes its agent announce Railpack support.
/// Its (pretend) stream is held by the running instance and seen in the
/// future, so the stale-session sweep leaves it online.
async fn insert_server(db: &TestDatabase, name: &str, builder: bool, capable: bool) -> Uuid {
    let id = Uuid::now_v7();
    let purpose = if builder { "builds" } else { "apps" };
    let caps: Vec<String> = if capable {
        vec!["host_facts".into(), "railpack".into()]
    } else {
        vec!["host_facts".into()]
    };
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, purpose, agent_version, agent_capabilities,
                              facts, last_seen_at, session_instance, session_id)
         VALUES ($1, $2, 'online', $2, $3, '1.0.0', $4,
                 '{\"docker\": {\"state\": \"running\"}, \"memory_total_bytes\": 8589934592}'::jsonb,
                 now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid())",
    )
    .bind(id)
    .bind(name)
    .bind(purpose)
    .bind(&caps)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

struct Ctx {
    db: TestDatabase,
    s: kubeify_server::RunningServer,
    api: Api,
    org: String,
    env: String,
    other_env: String,
}

async fn setup() -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Gates", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let other_env = p["environments"][1]["id"].as_str().unwrap().to_owned();
    Ctx {
        db,
        s,
        api,
        org,
        env,
        other_env,
    }
}

fn git_source(git_ref: &str) -> Value {
    json!({"type": "git", "url": URL, "ref": git_ref, "builder": "auto"})
}

async fn create_app(c: &Ctx, env: &str, server: Uuid, spec: Value) -> Value {
    expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{env}/resources"),
                json!({"name": format!("app-{}", Uuid::now_v7().simple()), "kind": "app",
                       "placement": {"server_id": server}, "spec": spec}),
            )
            .await,
        201,
    )
}

async fn detect(api: &Api, env: &str, body: Value) -> (reqwest::StatusCode, Value) {
    api.post(&format!("/api/v1/environments/{env}/source/detect"), body)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detection_authorization_and_credential_audit() {
    let c = setup().await;
    let app_server = insert_server(&c.db, "app-1", false, true).await;
    let app = create_app(
        &c,
        &c.env,
        app_server,
        json!({"source": git_source("main")}),
    )
    .await;
    let rid = app["id"].as_str().unwrap().to_owned();
    let elsewhere = create_app(
        &c,
        &c.other_env,
        app_server,
        json!({"source": git_source("main")}),
    )
    .await;
    let other_repo = create_app(
        &c,
        &c.env,
        app_server,
        json!({"source": {"type": "git", "url": "https://git.example.com/acme/other.git", "builder": "auto"}}),
    )
    .await;

    // Another environment's resource, or one of another repository.
    for r in [&elsewhere, &other_repo] {
        let v = expect(
            &detect(
                &c.api,
                &c.env,
                json!({"source": git_source("main"), "resource_id": r["id"]}),
            )
            .await,
            422,
        );
        assert!(v.to_string().contains("resource_mismatch"), "{v}");
    }
    // An environment the caller cannot see.
    expect(
        &detect(
            &c.api,
            &Uuid::now_v7().to_string(),
            json!({"source": git_source("main")}),
        )
        .await,
        404,
    );

    // A member who may create resources but not change them may detect,
    // but not with a resource's credentials.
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
    common::add_member(
        &c.api,
        &format!("/api/v1/orgs/{}/members", c.org),
        json!({"user_id": creator.id, "role_id": role["id"]}),
    )
    .await;
    let creator = Api::new(&c.s, Some(&creator));
    let denied = expect(
        &detect(
            &creator,
            &c.env,
            json!({"source": git_source("main"), "resource_id": rid}),
        )
        .await,
        403,
    );
    assert_eq!(denied["code"], "permission_denied", "{denied}");
    // (Without resource_id it runs: with no build server, on the app
    // server (n54), whose agent is not connected here.)
    let plain = expect(
        &detect(&creator, &c.env, json!({"source": git_source("main")})).await,
        200,
    );
    assert_eq!(plain["problems"][0]["code"], "agent_unavailable", "{plain}");
    assert_eq!(plain["server_id"], json!(app_server), "{plain}");
    // A viewer may not detect at all.
    let viewer = common::user(&c.db, "viewer@example.com").await;
    let viewer_role = expect(
        &c.api
            .post(
                &format!("/api/v1/orgs/{}/roles", c.org),
                json!({"name": "Looker", "permissions": ["org:read", "project:read", "resource:read"]}),
            )
            .await,
        201,
    );
    common::add_member(
        &c.api,
        &format!("/api/v1/orgs/{}/members", c.org),
        json!({"user_id": viewer.id, "role_id": viewer_role["id"]}),
    )
    .await;
    expect(
        &detect(
            &Api::new(&c.s, Some(&viewer)),
            &c.env,
            json!({"source": git_source("main")}),
        )
        .await,
        403,
    );

    // Reusing the resource's stored credentials is audited, plain
    // detection is not.
    let audited = |action: &'static str| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE action = $1")
                .bind(action)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(audited("source.detect_with_credentials").await, 0);
    let v = expect(
        &detect(
            &c.api,
            &c.env,
            json!({"source": git_source("main"), "resource_id": rid}),
        )
        .await,
        200,
    );
    assert_eq!(v["problems"][0]["code"], "agent_unavailable", "{v}");
    assert_eq!(audited("source.detect_with_credentials").await, 1);
    let (target, meta): (String, Value) = sqlx::query_as(
        "SELECT target_id, metadata FROM audit_log WHERE action = 'source.detect_with_credentials'",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(target, rid);
    assert_eq!(meta["url"], URL, "{meta}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detection_server_eligibility_capability_and_cap() {
    let c = setup().await;
    let app_server = insert_server(&c.db, "app-1", false, true).await;
    let old_builder = insert_server(&c.db, "builder-old", true, false).await;
    let body = |server: Option<Uuid>| {
        let mut b = json!({"source": git_source("main")});
        if let Some(s) = server {
            b["build_server_id"] = json!(s);
        }
        b
    };
    let code = |v: &Value| {
        v["problems"][0]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };

    // This environment requires a build server: an explicit app server is
    // refused before anything runs.
    expect(
        &c.api
            .put(
                &format!("/api/v1/environments/{}/build-settings", c.env),
                json!({"builds_on_app_servers": false}),
            )
            .await,
        200,
    );
    let v = expect(&detect(&c.api, &c.env, body(Some(app_server))).await, 200);
    assert_eq!(code(&v), "build_server_required", "{v}");
    assert_eq!(v["server_id"], Value::Null, "{v}");
    // The placement server (the create flow's Server fold) is a hint, as
    // for the build: here the build server is used (its agent is too old).
    let hint = |server: Uuid| json!({"source": git_source("main"), "app_server_id": server});
    let v = expect(&detect(&c.api, &c.env, hint(app_server)).await, 200);
    assert_eq!(code(&v), "agent_outdated", "{v}");
    // The only builder's agent predates Railpack, chosen or not.
    let v = expect(&detect(&c.api, &c.env, body(None)).await, 200);
    assert_eq!(code(&v), "agent_outdated", "{v}");
    assert!(
        v["problems"][0]["hint"]
            .as_str()
            .unwrap()
            .contains("Update the agent"),
        "{v}"
    );
    let v = expect(&detect(&c.api, &c.env, body(Some(old_builder))).await, 200);
    assert_eq!(code(&v), "agent_outdated", "{v}");
    // An unknown server.
    let v = expect(
        &detect(&c.api, &c.env, body(Some(Uuid::now_v7()))).await,
        200,
    );
    assert_eq!(code(&v), "build_server_unavailable", "{v}");

    // A capable builder already running two detections takes no third.
    let busy = insert_server(&c.db, "builder-busy", true, true).await;
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO agent_commands (id, server_id, kind, payload, state, deliver_by, deadline)
             VALUES ($1, $2, 'source_detect', '\\x'::bytea, 'running', now() + interval '1 minute',
                     now() + interval '5 minutes')",
        )
        .bind(Uuid::now_v7())
        .bind(busy)
        .execute(&c.db.pool)
        .await
        .unwrap();
    }
    let v = expect(&detect(&c.api, &c.env, body(Some(busy))).await, 200);
    assert_eq!(code(&v), "build_server_busy", "{v}");
    let v = expect(&detect(&c.api, &c.env, body(None)).await, 200);
    assert_eq!(code(&v), "build_server_busy", "{v}");

    // Where no build server is required and none is free, detection runs
    // where the build would: the placement server, not another app server.
    let other_app = insert_server(&c.db, "app-2", false, true).await;
    for server in [app_server, other_app] {
        let v = expect(&detect(&c.api, &c.other_env, hint(server)).await, 200);
        assert_eq!(v["server_id"], json!(server), "{v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_port_on_create_and_update() {
    let c = setup().await;
    let server = insert_server(&c.db, "app-1", false, true).await;
    let default =
        json!([{"container_port": 8080, "protocol": "tcp", "publish": null, "defaulted": true}]);

    // Created without a port: Kubeify's default, marked as such.
    let app = create_app(&c, &c.env, server, json!({"source": git_source("main")})).await;
    let rid = app["id"].as_str().unwrap().to_owned();
    assert_eq!(app["spec"]["ports"], default, "{app}");
    // Sending back what was read keeps the mark.
    let mut spec = app["spec"].clone();
    spec["ports"][0]
        .as_object_mut()
        .unwrap()
        .remove("defaulted");
    let same = expect(
        &c.api
            .patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    assert_eq!(same["spec"]["ports"], default, "{same}");
    // Choosing a port makes it the user's.
    let mut spec = app["spec"].clone();
    spec["ports"][0]["container_port"] = json!(3000);
    let typed = expect(
        &c.api
            .patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    assert_eq!(
        typed["spec"]["ports"],
        json!([{"container_port": 3000, "protocol": "tcp", "publish": null}]),
        "{typed}"
    );
    // A client cannot claim a typed port is Kubeify's.
    let made = create_app(
        &c,
        &c.env,
        server,
        json!({"source": git_source("main"), "ports": [{"container_port": 5000, "defaulted": true}]}),
    )
    .await;
    assert!(
        made["spec"]["ports"][0].get("defaulted").is_none(),
        "{made}"
    );

    // A portless Dockerfile app switched to auto gets the default port.
    let docker = create_app(
        &c,
        &c.env,
        server,
        json!({"source": {"type": "git", "url": URL}}),
    )
    .await;
    assert_eq!(docker["spec"]["ports"], json!([]), "{docker}");
    let did = docker["id"].as_str().unwrap();
    let switched = expect(
        &c.api
            .patch(
                &format!("/api/v1/resources/{did}"),
                json!({"spec": {"source": {"type": "git", "url": URL, "builder": "railpack"}}}),
            )
            .await,
        200,
    );
    assert_eq!(switched["spec"]["ports"], default, "{switched}");

    // Railpack builds several platforms only as linux/amd64 + linux/arm64,
    // each natively on a server of its own (n86).
    expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                json!({"name": "multi", "kind": "app", "placement": {"server_id": server},
                       "spec": {"source": {"type": "git", "url": URL, "builder": "railpack"},
                                "build": {"platforms": ["linux/amd64", "linux/arm64"]}}}),
            )
            .await,
        201,
    );
    let bad = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                json!({"name": "multi-386", "kind": "app", "placement": {"server_id": server},
                       "spec": {"source": {"type": "git", "url": URL, "builder": "railpack"},
                                "build": {"platforms": ["linux/amd64", "linux/386"]}}}),
            )
            .await,
        422,
    );
    assert!(
        bad.to_string().contains("railpack_single_platform"),
        "{bad}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builds_on_an_outdated_agent_say_what_to_do() {
    let c = setup().await;
    let server = insert_server(&c.db, "old-1", false, false).await;
    let app = create_app(
        &c,
        &c.env,
        server,
        json!({"source": git_source("main"), "build": {"allow_app_server": true}}),
    )
    .await;
    let rid = app["id"].as_str().unwrap().to_owned();
    let dep = expect(
        &c.api
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let id = dep["id"].as_str().unwrap().to_owned();
    let mut last = Value::Null;
    for _ in 0..120 {
        last = expect(&c.api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        if last["deployment"]["state"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let d = &last["deployment"];
    assert_eq!(d["state"], "failed", "{last}");
    assert_eq!(d["error_code"], "agent_outdated", "{last}");
    let msg = d["error_message"].as_str().unwrap();
    assert!(
        msg.contains("needs a newer Kubeify agent for automatic builds"),
        "{msg}"
    );
    assert!(msg.contains("Update agent"), "{msg}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identical_detections_share_one_run() {
    let c = setup().await;
    // A capable builder whose agent never connects: the command waits for
    // delivery, so the two requests overlap.
    let builder = insert_server(&c.db, "builder-1", true, true).await;
    let body = json!({"source": git_source("main"), "build_server_id": builder});
    let started = std::time::Instant::now();
    let (a, b) = tokio::join!(detect(&c.api, &c.env, body.clone()), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        detect(&c.api, &c.env, body.clone()).await
    });
    let (a, b) = (expect(&a, 200), expect(&b, 200));
    assert_eq!(a, b, "the second request waited for the first one's result");
    assert_eq!(a["server_id"], json!(builder), "{a}");
    assert_eq!(a["problems"][0]["code"], "agent_unavailable", "{a}");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_commands WHERE kind = 'source_detect' AND server_id = $1",
    )
    .bind(builder)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(
        n,
        1,
        "one command for both requests ({:?})",
        started.elapsed()
    );
    // Once it ended, the same request runs again.
    let again = expect(&detect(&c.api, &c.env, body).await, 200);
    assert_eq!(again["server_id"], json!(builder), "{again}");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_commands WHERE kind = 'source_detect' AND server_id = $1",
    )
    .bind(builder)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(n, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_port_is_reconciled_only_before_it_goes_live() {
    let c = setup().await;
    let server = insert_server(&c.db, "app-1", false, true).await;
    let old_agent = insert_server(&c.db, "old-1", false, false).await;
    let app = create_app(&c, &c.env, server, json!({"source": git_source("main")})).await;
    let rid = app["id"].as_str().unwrap().to_owned();
    let resource = |id: &str| kubeify_core::ResourceId::from_uuid(Uuid::parse_str(id).unwrap());
    let domain = expect(
        &c.api
            .post(
                &format!("/api/v1/resources/{rid}/domains"),
                json!({"hostname": "gates.railpack-test.net"}),
            )
            .await,
        201,
    );
    assert_eq!(domain["target_port"], 8080, "{domain}");
    let port_of = |id: String| {
        let api = &c.api;
        async move {
            let r = expect(&api.get(&format!("/api/v1/resources/{id}")).await, 200);
            let d = expect(
                &api.get(&format!("/api/v1/resources/{id}/domains")).await,
                200,
            );
            (
                r["spec"]["ports"][0]["container_port"].as_u64().unwrap(),
                r["spec"]["ports"][0]["defaulted"]
                    .as_bool()
                    .unwrap_or(false),
                d["domains"][0]["target_port"].as_u64(),
            )
        }
    };
    let reconcile = |id: kubeify_core::ResourceId, old: u16, new: u16| {
        let pool = c.db.pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            let applied = kubeify_db::deploy::reconcile_default_port(&mut tx, id, old, new)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            applied
        }
    };

    // Before anything went live: the first build's port (say the
    // Dockerfile exposes 3000) is taken, with the domain on it.
    assert!(reconcile(resource(&rid), 8080, 3000).await);
    assert_eq!(port_of(rid.clone()).await, (3000, true, Some(3000)));
    // A stale compare (the build saw 8080) applies nothing.
    assert!(!reconcile(resource(&rid), 8080, 9090).await);

    // The user sets a port while the first build runs: theirs wins.
    let current = expect(&c.api.get(&format!("/api/v1/resources/{rid}")).await, 200);
    let mut spec = current["spec"].clone();
    spec["ports"] = json!([{"container_port": 5000}]);
    expect(
        &c.api
            .patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    assert!(!reconcile(resource(&rid), 3000, 9090).await);
    assert_eq!(port_of(rid.clone()).await, (5000, false, Some(3000)));

    // Once a release with the default port has gone live, it is fixed.
    let live = create_app(
        &c,
        &c.env,
        old_agent,
        json!({"source": git_source("main"), "build": {"allow_app_server": true}}),
    )
    .await;
    let lid = live["id"].as_str().unwrap().to_owned();
    let dep = expect(
        &c.api
            .post(&format!("/api/v1/resources/{lid}/deploy"), json!({}))
            .await,
        202,
    );
    let dep_id = Uuid::parse_str(dep["id"].as_str().unwrap()).unwrap();
    // (Pretend it went live; its snapshot carries the defaulted port.)
    sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
        .bind(Uuid::parse_str(&lid).unwrap())
        .bind(dep_id)
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert!(!reconcile(resource(&lid), 8080, 3000).await);
    assert_eq!(port_of(lid.clone()).await.0, 8080);

    // Live on a port the user pinned (not defaulted), then the user
    // clears the ports: the default comes back on that same port, and a
    // build must not move it (or the domains on it) while the live release
    // serves there.
    let pinned = |port: u16| {
        let c = &c;
        async move {
            let app = create_app(
                c,
                &c.env,
                old_agent,
                json!({"source": git_source("main"), "ports": [{"container_port": port}],
                       "build": {"allow_app_server": true}}),
            )
            .await;
            let id = app["id"].as_str().unwrap().to_owned();
            expect(
                &c.api
                    .post(
                        &format!("/api/v1/resources/{id}/domains"),
                        json!({"hostname": format!("p{port}.railpack-test.net")}),
                    )
                    .await,
                201,
            );
            let dep = expect(
                &c.api
                    .post(&format!("/api/v1/resources/{id}/deploy"), json!({}))
                    .await,
                202,
            );
            sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
                .bind(Uuid::parse_str(&id).unwrap())
                .bind(Uuid::parse_str(dep["id"].as_str().unwrap()).unwrap())
                .execute(&c.db.pool)
                .await
                .unwrap();
            let current = expect(&c.api.get(&format!("/api/v1/resources/{id}")).await, 200);
            let mut spec = current["spec"].clone();
            spec["ports"] = json!([]);
            let cleared = expect(
                &c.api
                    .patch(&format!("/api/v1/resources/{id}"), json!({"spec": spec}))
                    .await,
                200,
            );
            assert_eq!(cleared["spec"]["ports"][0]["defaulted"], true, "{cleared}");
            assert_eq!(
                cleared["spec"]["ports"][0]["container_port"], 8080,
                "{cleared}"
            );
            id
        }
    };
    let on_8080 = pinned(8080).await;
    assert!(!reconcile(resource(&on_8080), 8080, 3000).await);
    assert_eq!(port_of(on_8080.clone()).await, (8080, true, Some(8080)));
    // Live on 5000 instead: nothing serves 8080, so the default may follow
    // the build.
    let on_5000 = pinned(5000).await;
    assert!(reconcile(resource(&on_5000), 8080, 3000).await);
    assert_eq!(port_of(on_5000.clone()).await.0, 3000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detection_says_build_variables_are_not_applied() {
    let c = setup().await;
    let v = expect(
        &detect(&c.api, &c.env, json!({"source": git_source("main")})).await,
        200,
    );
    assert_eq!(v["warnings"], json!([]), "{v}");
    expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/variables", c.env),
                json!({"name": "RAILPACK_NODE_VERSION", "value": "20", "build": true, "runtime": false}),
            )
            .await,
        201,
    );
    let mut source = git_source("main");
    source["build_args"] = json!({"NPM_FLAGS": "--x"});
    let v = expect(
        &detect(&c.api, &c.env, json!({"source": source})).await,
        200,
    );
    assert_eq!(
        v["warnings"][0]["code"], "build_variables_not_applied",
        "{v}"
    );
    let msg = v["warnings"][0]["message"].as_str().unwrap();
    assert!(
        msg.contains("RAILPACK_NODE_VERSION") && msg.contains("NPM_FLAGS"),
        "{msg}"
    );
    // (The run itself found no build server here.)
    assert_eq!(v["problems"][0]["code"], "build_server_unavailable", "{v}");

    // A shared group attached to the resource whose credentials are used
    // counts too.
    let server = insert_server(&c.db, "app-1", false, true).await;
    let app = create_app(&c, &c.env, server, json!({"source": git_source("main")})).await;
    let rid = app["id"].as_str().unwrap().to_owned();
    let group = expect(
        &c.api
            .post(
                &format!("/api/v1/orgs/{}/variable-groups", c.org),
                json!({"name": "npm"}),
            )
            .await,
        201,
    );
    let gid = group["id"].as_str().unwrap().to_owned();
    expect(
        &c.api
            .post(
                &format!("/api/v1/variable-groups/{gid}/variables"),
                json!({"name": "NPM_TOKEN", "value": "tok-123456", "secret": true, "build": true, "runtime": false}),
            )
            .await,
        201,
    );
    expect(
        &c.api
            .put(
                &format!("/api/v1/resources/{rid}/variable-groups"),
                json!({"group_ids": [gid]}),
            )
            .await,
        200,
    );
    let v = expect(
        &detect(
            &c.api,
            &c.env,
            json!({"source": git_source("main"), "resource_id": rid}),
        )
        .await,
        200,
    );
    let msg = v["warnings"][0]["message"].as_str().unwrap();
    assert!(msg.contains("NPM_TOKEN"), "{v}");
    assert!(!msg.contains("tok-123456"), "names only: {v}");
}
