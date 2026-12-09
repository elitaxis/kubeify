//! Build placement (decision n54), without Docker or internet: a real
//! kubeify-server on Postgres with servers inserted directly (no agent
//! connects).
//!
//! Covered: a build runs on the app's own server by default; a dedicated
//! build server is preferred; an environment that requires a build server
//! never builds on app servers; resources cannot be placed on, or deployed
//! to, a dedicated build server; a server becomes one only while nothing
//! runs there; the purpose is chosen at join and shown on the server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};

const URL: &str = "https://git.example.com/acme/app.git";

/// An online server with Docker running whose agent announces Railpack
/// support, of `purpose` (`apps` or `builds`). Its (pretend) stream is
/// held by the running instance and seen in the future, so the
/// stale-session sweep leaves it online.
async fn insert_server(db: &TestDatabase, name: &str, purpose: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, purpose, agent_version, agent_capabilities,
                              facts, last_seen_at, session_instance, session_id)
         VALUES ($1, $2, 'online', $2, $3, '1.0.0', ARRAY['host_facts', 'railpack'],
                 '{\"docker\": {\"state\": \"running\"}, \"memory_total_bytes\": 8589934592}'::jsonb,
                 now() + interval '1 hour',
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 gen_random_uuid())",
    )
    .bind(id)
    .bind(name)
    .bind(purpose)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn set_offline(db: &TestDatabase, server: Uuid) {
    sqlx::query("UPDATE servers SET status = 'offline' WHERE id = $1")
        .bind(server)
        .execute(&db.pool)
        .await
        .unwrap();
}

struct Ctx {
    db: TestDatabase,
    s: kubeify_server::RunningServer,
    api: Api,
    env: String,
}

async fn setup() -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Placement", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    Ctx { db, s, api, env }
}

fn git_app(server: Option<Uuid>) -> Value {
    let mut body = json!({"name": format!("app-{}", Uuid::now_v7().simple()), "kind": "app",
                          "spec": {"source": {"type": "git", "url": URL, "ref": "main",
                                              "builder": "dockerfile"}}});
    if let Some(s) = server {
        body["placement"] = json!({"server_id": s});
    }
    body
}

async fn create_app(c: &Ctx, server: Option<Uuid>) -> (reqwest::StatusCode, Value) {
    c.api
        .post(
            &format!("/api/v1/environments/{}/resources", c.env),
            git_app(server),
        )
        .await
}

async fn require_build_server(c: &Ctx, on: bool) {
    let v = expect(
        &c.api
            .put(
                &format!("/api/v1/environments/{}/build-settings", c.env),
                json!({"builds_on_app_servers": !on}),
            )
            .await,
        200,
    );
    assert_eq!(v["builds_on_app_servers"], !on, "{v}");
}

/// The build server [`kubeify_server::deploy::build::choose_builder`]
/// picks for resource `rid` (`Err(code)` when none).
async fn builder_for(c: &Ctx, rid: &str, chosen: Option<Uuid>) -> Result<Uuid, String> {
    let res = kubeify_db::deploy::get_resource(
        &c.db.pool,
        kubeify_core::ResourceId::from_uuid(rid.parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let mut spec: ResourceSpec = serde_json::from_value(res.spec.clone()).unwrap();
    spec.build.server_id = chosen;
    kubeify_server::deploy::build::choose_builder(c.s.state(), &res, &spec, res.server_id)
        .await
        .map(|s| s.as_uuid())
        .map_err(|(code, _)| code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builds_default_to_the_app_server_and_prefer_build_servers() {
    let c = setup().await;
    // A fresh environment does not require a build server.
    let v = expect(
        &c.api
            .get(&format!("/api/v1/environments/{}/build-settings", c.env))
            .await,
        200,
    );
    assert_eq!(v["builds_on_app_servers"], true, "{v}");

    // One server: it builds its own apps.
    let app_server = insert_server(&c.db, "app-1", "apps").await;
    let app = expect(&create_app(&c, None).await, 201);
    assert_eq!(app["server_id"], json!(app_server), "{app}");
    let rid = app["id"].as_str().unwrap().to_owned();
    assert_eq!(builder_for(&c, &rid, None).await, Ok(app_server));
    // Another app server is never picked automatically.
    let other = insert_server(&c.db, "app-2", "apps").await;
    assert_eq!(builder_for(&c, &rid, None).await, Ok(app_server));
    // ... but may be chosen.
    assert_eq!(builder_for(&c, &rid, Some(other)).await, Ok(other));

    // A dedicated build server takes the build, the least busy first.
    let builder = insert_server(&c.db, "builder-1", "builds").await;
    assert_eq!(builder_for(&c, &rid, None).await, Ok(builder));
    // Offline, the app's own server builds again.
    set_offline(&c.db, builder).await;
    assert_eq!(builder_for(&c, &rid, None).await, Ok(app_server));
    // The app's server offline too: nothing builds, and the message says
    // what to do.
    set_offline(&c.db, app_server).await;
    assert_eq!(
        builder_for(&c, &rid, None).await,
        Err("no_build_server".into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_environment_can_require_a_build_server() {
    let c = setup().await;
    let app_server = insert_server(&c.db, "app-1", "apps").await;
    let app = expect(&create_app(&c, Some(app_server)).await, 201);
    let rid = app["id"].as_str().unwrap().to_owned();
    require_build_server(&c, true).await;

    // No build server: the build is refused rather than run on the app's
    // server, chosen or not.
    assert_eq!(
        builder_for(&c, &rid, None).await,
        Err("no_build_server".into())
    );
    assert_eq!(
        builder_for(&c, &rid, Some(app_server)).await,
        Err("build_server_required".into())
    );
    // The git check says so too, in words.
    let check = expect(
        &c.api
            .post(&format!("/api/v1/resources/{rid}/git/check"), json!({}))
            .await,
        200,
    );
    assert_eq!(check["ok"], false, "{check}");
    assert_eq!(check["code"], "no_build_server", "{check}");
    let msg = check["message"].as_str().unwrap();
    assert!(msg.contains("requires a dedicated build server"), "{msg}");
    assert!(msg.contains("Require a build server"), "{msg}");

    // With one, it builds there.
    let builder = insert_server(&c.db, "builder-1", "builds").await;
    assert_eq!(builder_for(&c, &rid, None).await, Ok(builder));
    assert_eq!(builder_for(&c, &rid, Some(builder)).await, Ok(builder));

    // Turned off again, the app's server builds when the builder is gone.
    require_build_server(&c, false).await;
    set_offline(&c.db, builder).await;
    assert_eq!(builder_for(&c, &rid, None).await, Ok(app_server));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_but_builds_runs_on_a_build_server() {
    let c = setup().await;
    let builder = insert_server(&c.db, "builder-1", "builds").await;

    // Explicit placement is refused with a stable code.
    let (status, v) = create_app(&c, Some(builder)).await;
    assert_eq!(status, 422, "{v}");
    assert_eq!(v["errors"][0]["code"], "server_builds_only", "{v}");
    assert_eq!(v["errors"][0]["field"], "placement/server_id", "{v}");
    // Databases too.
    let (status, v) = c
        .api
        .post(
            &format!("/api/v1/environments/{}/databases", c.env),
            json!({"name": "db", "engine": "postgres", "placement": {"server_id": builder}}),
        )
        .await;
    assert_eq!(status, 422, "{v}");
    assert!(v.to_string().contains("server_builds_only"), "{v}");

    // Automatic placement skips it, and says so when nothing else exists.
    let (status, v) = create_app(&c, None).await;
    assert_eq!(status, 409, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("every online server is a dedicated build server"),
        "{v}"
    );
    let app_server = insert_server(&c.db, "app-1", "apps").await;
    let app = expect(&create_app(&c, None).await, 201);
    assert_eq!(app["server_id"], json!(app_server), "{app}");
    // Moving an app there is refused as well.
    let rid = app["id"].as_str().unwrap().to_owned();
    let (status, v) = c
        .api
        .patch(
            &format!("/api/v1/resources/{rid}"),
            json!({"placement": {"server_id": builder}}),
        )
        .await;
    assert_eq!(status, 422, "{v}");
    assert!(v.to_string().contains("server_builds_only"), "{v}");

    // A resource that ended up there anyway (placed before, restored) is
    // not deployed there.
    sqlx::query("UPDATE servers SET purpose = 'builds' WHERE id = $1")
        .bind(app_server)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let (status, v) = c
        .api
        .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
        .await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason"], "server_builds_only", "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_becomes_a_build_server_only_while_nothing_runs_there() {
    let c = setup().await;
    let server = insert_server(&c.db, "app-1", "apps").await;
    // Another server keeps running apps (see the last_app_server test).
    insert_server(&c.db, "app-2", "apps").await;
    let v = expect(&c.api.get(&format!("/api/v1/servers/{server}")).await, 200);
    assert_eq!(v["purpose"], "apps", "{v}");
    let app = expect(&create_app(&c, Some(server)).await, 201);
    let slug = app["slug"].as_str().unwrap().to_owned();
    let rid = app["id"].as_str().unwrap().to_owned();

    let path = format!("/api/v1/servers/{server}");
    let (status, v) = c.api.patch(&path, json!({"purpose": "builds"})).await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason"], "workloads_present", "{v}");
    assert!(v["detail"].as_str().unwrap().contains(&slug), "{v}");
    let v = expect(&c.api.get(&path).await, 200);
    assert_eq!(v["purpose"], "apps", "{v}");

    // Once the app is gone (deleted resources do not count), it may.
    expect(
        &c.api
            .delete(
                &format!("/api/v1/resources/{rid}"),
                Some(json!({"confirm": slug})),
            )
            .await,
        200,
    );
    let v = expect(&c.api.patch(&path, json!({"purpose": "builds"})).await, 200);
    assert_eq!(v["purpose"], "builds", "{v}");
    let audit: Value = sqlx::query_scalar(
        "SELECT changes FROM audit_log WHERE action = 'server.update'
         ORDER BY occurred_at DESC LIMIT 1",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(audit["purpose"]["after"], "builds", "{audit}");
    // Back to apps is always allowed.
    let v = expect(&c.api.patch(&path, json!({"purpose": "apps"})).await, 200);
    assert_eq!(v["purpose"], "apps", "{v}");
    // Unknown purposes are rejected.
    let (status, _) = c.api.patch(&path, json!({"purpose": "builder"})).await;
    assert_eq!(status, 422);
}

/// The last server that runs apps cannot become a dedicated build server
/// (removed servers and build servers do not count), unless the install
/// has a cluster, which runs apps in Kubernetes mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_app_server_stays_one() {
    let c = setup().await;
    let server = insert_server(&c.db, "solo", "apps").await;
    insert_server(&c.db, "builder-1", "builds").await;
    let gone = insert_server(&c.db, "gone", "apps").await;
    sqlx::query("UPDATE servers SET status = 'removed', removed_at = now() WHERE id = $1")
        .bind(gone)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let path = format!("/api/v1/servers/{server}");
    let (status, v) = c.api.patch(&path, json!({"purpose": "builds"})).await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason"], "last_app_server", "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("last server that runs apps"),
        "{v}"
    );
    let v = expect(&c.api.get(&path).await, 200);
    assert_eq!(v["purpose"], "apps", "{v}");

    // An offline app server still counts: it runs apps once it is back.
    let other = insert_server(&c.db, "web-2", "apps").await;
    set_offline(&c.db, other).await;
    let v = expect(&c.api.patch(&path, json!({"purpose": "builds"})).await, 200);
    assert_eq!(v["purpose"], "builds", "{v}");
    // ... and is now the last one.
    let (status, v) = c
        .api
        .patch(
            &format!("/api/v1/servers/{other}"),
            json!({"purpose": "builds"}),
        )
        .await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason"], "last_app_server", "{v}");

    // With a cluster, apps run there.
    sqlx::query(
        "INSERT INTO clusters (id, name, kind, status) VALUES ($1, 'k1', 'imported', 'ready')",
    )
    .bind(Uuid::now_v7())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let v = expect(
        &c.api
            .patch(
                &format!("/api/v1/servers/{other}"),
                json!({"purpose": "builds"}),
            )
            .await,
        200,
    );
    assert_eq!(v["purpose"], "builds", "{v}");
}

/// A server or cluster dedicated to an org runs apps only for that org, so
/// it does not keep a shared server from being the last app server of the
/// other orgs (the refusal names them); one dedicated to each org does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dedicated_servers_count_only_for_their_org() {
    let c = setup().await;
    let org_b = Uuid::now_v7();
    sqlx::query("INSERT INTO orgs (id, slug, name) VALUES ($1, 'beta', 'Beta')")
        .bind(org_b)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let org_a: (Uuid, String) =
        sqlx::query_as("SELECT id, name FROM orgs WHERE id <> $1 ORDER BY created_at LIMIT 1")
            .bind(org_b)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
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
    let shared = insert_server(&c.db, "shared", "apps").await;
    let for_b = insert_server(&c.db, "beta-1", "apps").await;
    dedicate(for_b, org_b).await;
    // A cluster dedicated to Beta does not help the first org either.
    let cluster = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO clusters (id, name, kind, status, dedicated_org_id)
         VALUES ($1, 'k-beta', 'imported', 'unreachable', $2)",
    )
    .bind(cluster)
    .bind(org_b)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let path = format!("/api/v1/servers/{shared}");
    let (status, v) = c.api.patch(&path, json!({"purpose": "builds"})).await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason"], "last_app_server", "{v}");
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.contains(&org_a.1), "{v}");
    assert!(!detail.contains("Beta"), "{v}");

    // Beta's own server may become a build server: Beta keeps the shared
    // one (and its cluster).
    let v = expect(
        &c.api
            .patch(
                &format!("/api/v1/servers/{for_b}"),
                json!({"purpose": "builds"}),
            )
            .await,
        200,
    );
    assert_eq!(v["purpose"], "builds", "{v}");

    // A server dedicated to the first org leaves every org somewhere to
    // run apps (Beta has its cluster, unreachable or not).
    let for_a = insert_server(&c.db, "alpha-1", "apps").await;
    dedicate(for_a, org_a.0).await;
    let v = expect(&c.api.patch(&path, json!({"purpose": "builds"})).await, 200);
    assert_eq!(v["purpose"], "builds", "{v}");
    expect(&c.api.patch(&path, json!({"purpose": "apps"})).await, 200);

    // A server dedicated to an org is that org's last one when nothing
    // else serves it.
    sqlx::query("UPDATE clusters SET deleted_at = now(), status = 'deleting' WHERE id = $1")
        .bind(cluster)
        .execute(&c.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE servers SET purpose = 'builds' WHERE id = $1")
        .bind(shared)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let (status, v) = c
        .api
        .patch(
            &format!("/api/v1/servers/{for_a}"),
            json!({"purpose": "builds"}),
        )
        .await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason"], "last_app_server", "{v}");
}

/// A purpose change and a create on the same server, sent at nearly the
/// same time through the API: whichever commits first wins, and a resource
/// never ends up on a dedicated build server (the share lock in
/// `placement::pick` against the purpose change's row lock). The two
/// start at offsets swept across the time a create takes, so both orders,
/// and the overlap between them, are exercised.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn purpose_change_and_create_race() {
    let c = setup().await;
    let server = insert_server(&c.db, "app-1", "apps").await;
    insert_server(&c.db, "app-2", "apps").await;
    let path = format!("/api/v1/servers/{server}");
    // How long a create takes here (warmed up once).
    let mut took = std::time::Duration::ZERO;
    for _ in 0..3 {
        let t = std::time::Instant::now();
        let v = expect(&create_app(&c, Some(server)).await, 201);
        took = t.elapsed();
        expect(
            &c.api
                .delete(
                    &format!("/api/v1/resources/{}", v["id"].as_str().unwrap()),
                    Some(json!({"confirm": v["slug"]})),
                )
                .await,
            200,
        );
    }
    let (mut created_first, mut changed_first) = (0, 0);
    const ROUNDS: u32 = 24;
    for round in 0..ROUNDS {
        let explicit = round % 2 == 0;
        // From one create's duration before the create is sent to one
        // after it.
        let step = took * 2 * round / ROUNDS;
        let (create_delay, change_delay) = if step < took {
            (took - step, std::time::Duration::ZERO)
        } else {
            (std::time::Duration::ZERO, step - took)
        };
        let create = {
            let (api, env) = (c.api.clone(), c.env.clone());
            let body = git_app(explicit.then_some(server));
            tokio::spawn(async move {
                tokio::time::sleep(create_delay).await;
                api.post(&format!("/api/v1/environments/{env}/resources"), body)
                    .await
            })
        };
        let change = {
            let (api, path) = (c.api.clone(), path.clone());
            tokio::spawn(async move {
                tokio::time::sleep(change_delay).await;
                api.patch(&path, json!({"purpose": "builds"})).await
            })
        };
        let (cs, cv) = create.await.unwrap();
        let (ps, pv) = change.await.unwrap();
        let on_builder: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM resources r JOIN servers s ON s.id = r.server_id
              WHERE s.purpose = 'builds' AND r.deleted_at IS NULL",
        )
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
        assert_eq!(on_builder, 0, "round {round}: {cs} {cv} / {ps} {pv}");
        if ps == 200 {
            changed_first += 1;
            // The create either failed or went to the other server.
            if cs == 201 {
                assert!(!explicit, "round {round}: {cv}");
                assert_ne!(cv["server_id"], server.to_string(), "{cv}");
            } else if explicit {
                assert_eq!(cs, 422, "round {round}: {cv}");
            }
        } else {
            assert_eq!(ps, 409, "round {round}: {pv}");
            assert_eq!(pv["reason"], "workloads_present", "round {round}: {pv}");
            assert_eq!(cs, 201, "round {round}: {cv}");
            created_first += 1;
        }
        // Reset: no resource on the server, purpose back to apps.
        if cs == 201 {
            expect(
                &c.api
                    .delete(
                        &format!("/api/v1/resources/{}", cv["id"].as_str().unwrap()),
                        Some(json!({"confirm": cv["slug"]})),
                    )
                    .await,
                200,
            );
        }
        sqlx::query("UPDATE servers SET purpose = 'apps' WHERE id = $1")
            .bind(server)
            .execute(&c.db.pool)
            .await
            .unwrap();
    }
    assert!(
        created_first > 0 && changed_first > 0,
        "only one order was exercised (a create takes {took:?}): created first \
         {created_first}, changed first {changed_first}"
    );
}

/// A create racing a purpose change cannot land on a server that has just
/// become a build server: placement share-locks the chosen row, so it waits
/// for the change and then sees it (automatic and explicit placement).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn placement_waits_for_a_purpose_change() {
    let c = setup().await;
    let server = insert_server(&c.db, "app-1", "apps").await;
    for explicit in [false, true] {
        // What `PATCH /servers/{id} {purpose: builds}` does, held open.
        let mut tx = c.db.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM servers WHERE id = $1 FOR UPDATE")
            .bind(server)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE servers SET purpose = 'builds' WHERE id = $1")
            .bind(server)
            .execute(&mut *tx)
            .await
            .unwrap();
        let create = {
            let api = c.api.clone();
            let env = c.env.clone();
            let body = git_app(explicit.then_some(server));
            tokio::spawn(async move {
                api.post(&format!("/api/v1/environments/{env}/resources"), body)
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            !create.is_finished(),
            "the create did not wait for the row lock"
        );
        tx.commit().await.unwrap();
        let (status, v) = create.await.unwrap();
        if explicit {
            assert_eq!(status, 422, "{v}");
            assert_eq!(v["errors"][0]["code"], "server_builds_only", "{v}");
        } else {
            assert_eq!(status, 409, "{v}");
        }
        sqlx::query("UPDATE servers SET purpose = 'apps' WHERE id = $1")
            .bind(server)
            .execute(&c.db.pool)
            .await
            .unwrap();
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM resources WHERE server_id = $1")
        .bind(server)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// Security review (medium 1): in Kubernetes mode the server that pins an
/// image (it receives the org's registry credentials) and the agent that
/// runs a backup pipeline (content key, destination credentials, a
/// `pods/exec` token) are shared or dedicated to the resource's org — never
/// a server dedicated to another org, and never "any online server". The
/// backup runner is never a dedicated build server (n54).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kubernetes_anchors_and_backup_runners_respect_dedication() {
    let c = setup().await;
    let pool = &c.db.pool;
    let org_b = Uuid::now_v7();
    sqlx::query("INSERT INTO orgs (id, slug, name) VALUES ($1, 'beta', 'Beta')")
        .bind(org_b)
        .execute(pool)
        .await
        .unwrap();
    let dedicate = |server: Uuid, org: Uuid| async move {
        sqlx::query("UPDATE servers SET dedicated_org_id = $2 WHERE id = $1")
            .bind(server)
            .bind(org)
            .execute(pool)
            .await
            .unwrap();
    };
    let set_online = |server: Uuid| async move {
        sqlx::query("UPDATE servers SET status = 'online' WHERE id = $1")
            .bind(server)
            .execute(pool)
            .await
            .unwrap();
    };

    // An image app; then its environment moves to a cluster (Kubernetes
    // mode: no server of its own).
    let shared = insert_server(&c.db, "shared", "apps").await;
    let app = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                json!({"name": "img", "kind": "app",
                       "spec": {"source": {"type": "image",
                                           "image": "mirror.gcr.io/library/nginx:1"}}}),
            )
            .await,
        201,
    );
    let rid: Uuid = app["id"].as_str().unwrap().parse().unwrap();
    let cluster = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO clusters (id, name, kind, status, api_url, load_balancer, kubeconfig,
                               credentials_revision)
         VALUES ($1, 'k-alpha', 'k3s', 'ready', 'https://10.213.128.1:6443', 'servicelb',
                 '\\x00'::bytea, 1)",
    )
    .bind(cluster)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE environments SET cluster_id = $2, cluster_namespace = 'alpha-prod' WHERE id = $1",
    )
    .bind(c.env.parse::<Uuid>().unwrap())
    .bind(cluster)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET server_id = NULL WHERE id = $1")
        .bind(rid)
        .execute(pool)
        .await
        .unwrap();
    let load = || async move {
        kubeify_db::deploy::get_resource(pool, kubeify_core::ResourceId::from_uuid(rid))
            .await
            .unwrap()
            .unwrap()
    };
    let res = load().await;
    let org_a = res.org_id;
    let spec: ResourceSpec = serde_json::from_value(res.spec.clone()).unwrap();
    let anchor = || async {
        kubeify_server::k8s::deploy::anchor_server(c.s.state(), &res, &spec)
            .await
            .map(|s| s.as_uuid())
            .map_err(|e| format!("{} {e:?}", e.status()))
    };

    // Only Beta's servers online (its build server would be preferred):
    // refused, not handed Alpha's registry credentials.
    let b_builder = insert_server(&c.db, "beta-builds", "builds").await;
    dedicate(b_builder, org_b).await;
    let b_apps = insert_server(&c.db, "beta-apps", "apps").await;
    dedicate(b_apps, org_b).await;
    set_offline(&c.db, shared).await;
    let refused = anchor().await.unwrap_err();
    assert!(
        refused.starts_with("409") && refused.contains("dedicated to this org"),
        "{refused}"
    );
    // A shared server resolves the image.
    set_online(shared).await;
    assert_eq!(anchor().await, Ok(shared));
    // A build server dedicated to Alpha is preferred.
    let a_builder = insert_server(&c.db, "alpha-builds", "builds").await;
    dedicate(a_builder, org_a.as_uuid()).await;
    assert_eq!(anchor().await, Ok(a_builder));

    // The job checks the queued server again (it may have been dedicated
    // elsewhere since).
    let elsewhere = |server: Uuid| async move {
        kubeify_server::deploy::dedication::anchor_dedicated_elsewhere(
            pool,
            org_a,
            kubeify_core::ServerId::from_uuid(server),
        )
        .await
        .unwrap()
    };
    assert!(elsewhere(b_builder).await.is_some());
    assert!(elsewhere(a_builder).await.is_none());
    assert!(elsewhere(shared).await.is_none());

    // The backup runner: a node of the cluster first, then the server
    // that pinned the release; Beta's servers and build servers never.
    let state = c.s.state();
    let runner = |res: kubeify_db::deploy::Resource| async move {
        kubeify_server::backup::kube::runner(state, cluster, org_a, Some(&res))
            .await
            .map(|s| s.as_uuid())
    };
    for (server, name) in [(b_apps, "beta-node"), (a_builder, "builder-node")] {
        sqlx::query(
            "INSERT INTO cluster_nodes (id, cluster_id, server_id, name, role, state)
             VALUES ($1, $2, $3, $4, 'server', 'active')",
        )
        .bind(Uuid::now_v7())
        .bind(cluster)
        .bind(server)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    }
    // The only shared server offline: nothing may run it.
    set_offline(&c.db, shared).await;
    let none = runner(load().await).await.unwrap_err();
    assert!(none.contains("no online Kubeify server"), "{none}");
    // A release pinned by Beta's build server (from before its
    // dedication) does not make it a runner either.
    let pinned_on = |server: Uuid| async move {
        let d = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id,
                                      server_id, number, trigger, state)
             SELECT $1, org_id, project_id, environment_id, id, $3,
                    (SELECT count(*) + 1 FROM deployments WHERE resource_id = $2),
                    'deploy', 'succeeded'
             FROM resources WHERE id = $2",
        )
        .bind(d)
        .bind(rid)
        .bind(server)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
            .bind(rid)
            .bind(d)
            .execute(pool)
            .await
            .unwrap();
    };
    pinned_on(b_builder).await;
    assert!(runner(load().await).await.is_err());
    // Without a node or pinning server that may run it: any shared server,
    // the org's own dedicated ones first (never Beta's, never a build
    // server).
    set_online(shared).await;
    assert_eq!(runner(load().await).await, Ok(shared));
    let a_apps = insert_server(&c.db, "alpha-apps", "apps").await;
    dedicate(a_apps, org_a.as_uuid()).await;
    assert_eq!(runner(load().await).await, Ok(a_apps));
    // The server that pinned the release comes before those.
    pinned_on(shared).await;
    assert_eq!(runner(load().await).await, Ok(shared));
    // A shared node of the cluster comes first.
    let node = insert_server(&c.db, "node-1", "apps").await;
    sqlx::query(
        "INSERT INTO cluster_nodes (id, cluster_id, server_id, name, role, state)
         VALUES ($1, $2, $3, 'node-1', 'agent', 'active')",
    )
    .bind(Uuid::now_v7())
    .bind(cluster)
    .bind(node)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(runner(load().await).await, Ok(node));
}

/// Fork pull requests build on a per-org BuildKit daemon that only agents
/// announcing `untrusted_builds` run: such servers are preferred, and an
/// older agent is refused with "update the agent" instead of building
/// untrusted code on its shared daemon. Trusted builds are unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_builds_need_an_agent_that_isolates_them() {
    use kubeify_server::deploy::build::{agent_outdated_for, choose_builder_for};
    let c = setup().await;
    // An older agent (announces Railpack, not untrusted builds).
    let old = insert_server(&c.db, "app-old", "apps").await;
    let app = expect(&create_app(&c, None).await, 201);
    let rid = app["id"].as_str().unwrap().to_owned();
    let res = kubeify_db::deploy::get_resource(
        &c.db.pool,
        kubeify_core::ResourceId::from_uuid(rid.parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let spec: ResourceSpec = serde_json::from_value(res.spec.clone()).unwrap();
    let row = |id: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            kubeify_db::servers::get_server(&pool, kubeify_core::ServerId::from_uuid(id))
                .await
                .unwrap()
                .unwrap()
        }
    };
    let pick = |untrusted: bool| {
        let (s, res, spec) = (&c.s, &res, &spec);
        async move {
            choose_builder_for(s.state(), res, spec, res.server_id, untrusted)
                .await
                .map(|s| s.as_uuid())
                .map_err(|(code, _)| code)
        }
    };
    // Trusted: the old agent builds as before.
    assert_eq!(pick(false).await, Ok(old));
    assert_eq!(
        agent_outdated_for(c.s.state(), &spec, false, &row(old).await)
            .await
            .unwrap(),
        None
    );
    // Untrusted: no capable server, so it falls back to the old agent,
    // and the build is refused there with what to do.
    assert_eq!(pick(true).await, Ok(old));
    let (code, msg) = agent_outdated_for(c.s.state(), &spec, true, &row(old).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code, "agent_outdated");
    assert!(
        msg.contains("update that agent") && msg.contains("app-old"),
        "{msg}"
    );

    // A build server whose agent isolates untrusted builds takes them.
    let isolating = insert_server(&c.db, "builder-new", "builds").await;
    sqlx::query(
        "UPDATE servers SET agent_capabilities = agent_capabilities || 'untrusted_builds'::text
         WHERE id = $1",
    )
    .bind(isolating)
    .execute(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(pick(true).await, Ok(isolating));
    assert_eq!(
        agent_outdated_for(c.s.state(), &spec, true, &row(isolating).await)
            .await
            .unwrap(),
        None
    );
}
