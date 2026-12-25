//! Phases 7–8 review fixes that need a server but no Docker: who may copy
//! a backup's data elsewhere (H2), who may create host destinations (L5),
//! retention never removing a backup a restore uses (M5), and the contract
//! step waiting for every control-plane host (M6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use kubeify_agent::config::Paths;
use kubeify_agent::mesh::NoMesh;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use common::ports::free_port;
use common::{Api, expect};

fn paths(dir: &Path) -> Paths {
    Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    }
}

struct Ctx {
    db: TestDatabase,
    s: kubeify_server::server::RunningServer,
    owner: kubeify_db::tenancy::User,
    org: Uuid,
    server_id: String,
    _dir: tempfile::TempDir,
    /// A leader role the test holds instead of the server (released on
    /// drop).
    _held: Option<(kubeify_db::LeaderHandle, tokio_util::sync::DropGuard)>,
}

async fn setup() -> Ctx {
    setup_with(&[]).await
}

async fn setup_with(extra: &[(&str, &str)]) -> Ctx {
    setup_keyed(&common::master_key(), extra).await
}

async fn setup_keyed(key: &str, extra: &[(&str, &str)]) -> Ctx {
    Box::pin(setup_inner(key, extra, None)).await
}

/// Like [`setup_with`], with `role` held by the test before the server
/// starts, so the server never runs that leader's loop: a test that drives
/// `backup::schedule::tick` itself is not raced by the scheduler's own pass
/// every `TICK`.
async fn setup_holding(role: &str, extra: &[(&str, &str)]) -> Ctx {
    Box::pin(setup_inner(&common::master_key(), extra, Some(role))).await
}

async fn setup_inner(key: &str, extra: &[(&str, &str)], hold: Option<&str>) -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let mut held = None;
    if let Some(role) = hold {
        let stop = tokio_util::sync::CancellationToken::new();
        let (mut leader, _election) =
            kubeify_db::LeaderElection::new(&db.pool, role, "test").spawn(stop.clone());
        leader.acquired().await.unwrap();
        held = Some((leader, stop.drop_guard()));
    }
    let enroll = free_port();
    let enroll_listen = format!("127.0.0.1:{enroll}");
    let mut overrides = vec![
        ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll_listen.as_str()),
        ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll_listen.as_str()),
    ];
    overrides.extend_from_slice(extra);
    let s = common::start_with_key(&db, key, &overrides).await;
    let api = Api::new(&s, Some(&owner));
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
        owner,
        org,
        server_id: enrolled.server_id,
        _dir: dir,
        _held: held,
    }
}

async fn project(api: &Api, org: &str, name: &str) -> (String, String) {
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": name}),
        )
        .await,
        201,
    );
    (
        p["project"]["id"].as_str().unwrap().to_owned(),
        p["environments"][0]["id"].as_str().unwrap().to_owned(),
    )
}

async fn database(api: &Api, env: &str, slug: &str, server: &str) -> String {
    let d = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/databases"),
            json!({"name": slug, "slug": slug, "engine": "postgres",
                   "placement": {"server_id": server}}),
        )
        .await,
        201,
    );
    d["id"].as_str().unwrap().to_owned()
}

async fn member(owner: &Api, org: &str, user: Uuid, role: BuiltinRole, project: &str) {
    common::add_member(
        owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": user, "role_id": role.id().to_string(), "project_id": project}),
    )
    .await;
}

/// A stored, successful backup of `resource` (no copies: never read).
async fn backup_row(db: &TestDatabase, resource: &str) -> Uuid {
    let id = Uuid::now_v7();
    let r: Uuid = resource.parse().unwrap();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name,
             trigger, source_kind, engine, status, dir, finished_at)
         SELECT $1, org_id, project_id, environment_id, id, slug, 'manual', 'database',
                'postgres', 'succeeded', 'workloads/' || id || '/' || $1, now()
         FROM resources WHERE id = $2",
    )
    .bind(id)
    .bind(r)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// H2: restoring into another or a new resource discloses the backup's
/// data there, so it needs `backup:restore` on the backup's own scope too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restoring_elsewhere_needs_restore_permission_on_the_source() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (prod, prod_env) = project(&owner, &org, "Production").await;
    let (staging, staging_env) = project(&owner, &org, "Staging").await;
    let prod_db = database(&owner, &prod_env, "proddb", &c.server_id).await;
    let staging_db = database(&owner, &staging_env, "stagedb", &c.server_id).await;
    let b = backup_row(&c.db, &prod_db).await;

    // Viewer on production, Admin on staging.
    let mixed_user = common::user(&c.db, "mixed@example.com").await;
    member(
        &owner,
        &org,
        mixed_user.id.as_uuid(),
        BuiltinRole::Viewer,
        &prod,
    )
    .await;
    member(
        &owner,
        &org,
        mixed_user.id.as_uuid(),
        BuiltinRole::Admin,
        &staging,
    )
    .await;
    // Admin on both.
    let admin_user = common::user(&c.db, "both@example.com").await;
    member(
        &owner,
        &org,
        admin_user.id.as_uuid(),
        BuiltinRole::Admin,
        &prod,
    )
    .await;
    member(
        &owner,
        &org,
        admin_user.id.as_uuid(),
        BuiltinRole::Admin,
        &staging,
    )
    .await;
    let mixed = Api::new(&c.s, Some(&mixed_user));
    let admin = Api::new(&c.s, Some(&admin_user));

    let other = json!({"mode": "other", "target_resource_id": staging_db, "confirm": "stagedb",
                       "safety_backup": false});
    let new = json!({"mode": "new", "new": {"environment_id": staging_env, "name": "copy"}});
    let same = json!({"mode": "same", "confirm": "proddb"});
    let path = format!("/api/v1/backups/{b}/restore");
    // (who, body, allowed)
    let table: Vec<(&str, &Api, &Value, bool)> = vec![
        ("viewer-prod/admin-staging other", &mixed, &other, false),
        ("viewer-prod/admin-staging new", &mixed, &new, false),
        ("viewer-prod/admin-staging same", &mixed, &same, false),
        ("admin-both new", &admin, &new, true),
        ("admin-both other", &admin, &other, true),
    ];
    for (who, api, body, allowed) in table {
        let (st, v) = api.post(&path, (*body).clone()).await;
        if allowed {
            assert_ne!(st, StatusCode::FORBIDDEN, "{who}: {v}");
            assert_ne!(st, StatusCode::NOT_FOUND, "{who}: {v}");
        } else {
            assert_eq!(st, StatusCode::FORBIDDEN, "{who}: {v}");
        }
    }
    // The other restore was queued for the admin.
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM backup_restores WHERE backup_id = $1 AND mode = 'other'",
    )
    .bind(b)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    c.s.shutdown().await;
}

/// Security review (low): a `new` restore needs `backup:restore` on the
/// target environment before anything is created there. A Maintainer of
/// the target (who may create databases but not restore) is refused, and
/// no database is created or deployed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_restores_authorize_the_target_before_creating_it() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (prod, prod_env) = project(&owner, &org, "Production").await;
    let (staging, staging_env) = project(&owner, &org, "Staging").await;
    let prod_db = database(&owner, &prod_env, "proddb", &c.server_id).await;
    let b = backup_row(&c.db, &prod_db).await;
    let user = common::user(&c.db, "maint@example.com").await;
    member(&owner, &org, user.id.as_uuid(), BuiltinRole::Admin, &prod).await;
    member(
        &owner,
        &org,
        user.id.as_uuid(),
        BuiltinRole::Maintainer,
        &staging,
    )
    .await;
    let api = Api::new(&c.s, Some(&user));
    let count = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM resources WHERE environment_id = $1::uuid",
        )
        .bind(&staging_env)
        .fetch_one(&c.db.pool)
        .await
        .unwrap()
    };
    let before = count().await;
    let (st, v) = api
        .post(
            &format!("/api/v1/backups/{b}/restore"),
            json!({"mode": "new", "new": {"environment_id": staging_env, "name": "copy",
                   "server_id": c.server_id}}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(count().await, before, "nothing is created on a refusal");
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_restores WHERE backup_id = $1")
        .bind(b)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(jobs, 0);
    c.s.shutdown().await;
}

/// Security review (low): S3 and SFTP endpoints run in the control plane,
/// whose container cannot see the host's addresses. A test against a
/// control-plane host's address (as its agent reports it) is refused like
/// one against the server's own address, and nothing is sent there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destination_tests_refuse_the_control_plane_hosts_addresses() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    sqlx::query(
        "INSERT INTO servers (id, name, status, is_control_plane, facts)
         VALUES ($1, 'cp-host', 'online', true,
                 jsonb_build_object('host_addresses', '[\"198.51.100.20\", \"2001:db8:1::9\"]'::jsonb))",
    )
    .bind(Uuid::now_v7())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let url = format!("/api/v1/orgs/{org}/backup-destinations");
    for (name, config) in [
        (
            "s3 v4",
            json!({"kind": "s3", "endpoint": "https://198.51.100.20:9000", "path_style": true,
                   "region": "us-east-1", "bucket": "backups", "access_key_id": "a",
                   "secret_access_key": "s"}),
        ),
        (
            "s3 mapped",
            json!({"kind": "s3", "endpoint": "https://[::ffff:198.51.100.20]:9000",
                   "path_style": true, "region": "us-east-1", "bucket": "backups",
                   "access_key_id": "a", "secret_access_key": "s"}),
        ),
        (
            "sftp v6",
            json!({"kind": "sftp", "host": "2001:db8:1::9", "port": 22, "username": "u",
                   "password": "p", "path": "/b"}),
        ),
    ] {
        let d = expect(
            &owner
                .post(&url, json!({"name": name, "config": config}))
                .await,
            201,
        );
        let id = d["id"].as_str().unwrap();
        let out = expect(
            &owner
                .post(&format!("/api/v1/backup-destinations/{id}/test"), json!({}))
                .await,
            200,
        );
        assert_eq!(out["ok"], false, "{name}: {out}");
        let msg = out["message"].as_str().unwrap();
        assert!(msg.contains("this server’s address"), "{name}: {msg}");
    }
    c.s.shutdown().await;
}

/// L5: org admins create local/mesh destinations (files on a pool server)
/// only with `instance:servers`; sensitive and system roots are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_destinations_need_the_server_permission() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let org_admin_user = common::user(&c.db, "orgadmin@example.com").await;
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": org_admin_user.id, "role_id": BuiltinRole::Admin.id().to_string()}),
    )
    .await;
    let org_admin = Api::new(&c.s, Some(&org_admin_user));
    let body = |path: &str| {
        json!({"name": format!("local {path}"), "server_id": c.server_id,
               "config": {"kind": "local", "path": path}})
    };
    let url = format!("/api/v1/orgs/{org}/backup-destinations");
    let (st, v) = org_admin.post(&url, body("/srv/kubeify-backups")).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    // S3 needs no server permission (validation errors are not 403).
    let (st, v) = org_admin
        .post(
            &url,
            json!({"name": "s3", "config": {"kind": "s3", "endpoint": "https://s3.example.com",
                   "region": "us-east-1", "bucket": "b", "access_key_id": "a",
                   "secret_access_key": "s"}}),
        )
        .await;
    assert_ne!(st, StatusCode::FORBIDDEN, "{v}");
    // The owner (instance admin) may; sensitive roots are refused.
    for bad in [
        "/root/b",
        "/home/x/b",
        "/tmp",
        "/var/lib/postgresql/b",
        "/etc/kubeify",
    ] {
        let (st, v) = owner.post(&url, body(bad)).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
    }
    let d = expect(&owner.post(&url, body("/srv/kubeify-backups")).await, 201);
    let id = d["id"].as_str().unwrap();
    let name = d["name"].as_str().unwrap();
    // Testing (writes a probe object on the server) and deleting (drops
    // the server's store namespace) need the server permission as well.
    let (st, v) = org_admin
        .post(&format!("/api/v1/backup-destinations/{id}/test"), json!({}))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "test: {v}");
    let (st, v) = org_admin
        .delete(
            &format!(
                "/api/v1/backup-destinations/{id}?confirm={}",
                urlencoding(name)
            ),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "delete: {v}");
    // Still there; the instance admin may delete it.
    expect(
        &owner
            .get(&format!("/api/v1/backup-destinations/{id}"))
            .await,
        200,
    );
    let (st, v) = owner
        .delete(
            &format!(
                "/api/v1/backup-destinations/{id}?confirm={}",
                urlencoding(name)
            ),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{v}");
    c.s.shutdown().await;
}

fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// M5: retention never deletes a backup a queued restore or restore test
/// uses, and no restore starts on a backup being pruned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pruning_skips_backups_in_use() {
    use kubeify_server::backup::schedule::{Pruned, prune_backup};
    // No job workers: the queued restore below must stay queued. With
    // workers, this server could run (and finish) it before the delete,
    // which then rightly answers 200 instead of 409 (flaky under load).
    let c = setup_with(&[("KUBEIFY_JOBS_ENABLED", "false")]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Prune").await;
    let db_id = database(&owner, &env, "pdb", &c.server_id).await;
    let state = c.s.state().clone();

    // A queued restore holds the backup.
    let b = backup_row(&c.db, &db_id).await;
    let r = expect(
        &owner
            .post(
                &format!("/api/v1/backups/{b}/restore"),
                json!({"mode": "same", "confirm": "pdb", "safety_backup": false}),
            )
            .await,
        202,
    );
    assert_eq!(r["steps"].as_array().unwrap().len(), 3, "{r}");
    assert!(r["job_id"].is_string(), "{r}");
    assert_eq!(prune_backup(&state, b, None).await.unwrap(), Pruned::InUse);
    let (st, _) = owner
        .delete(&format!("/api/v1/backups/{b}?confirm=pdb"), None)
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let pruned: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT pruned_at FROM backups WHERE id = $1")
            .bind(b)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert!(pruned.is_none());

    // A pending restore test holds it too.
    let t = backup_row(&c.db, &db_id).await;
    sqlx::query("UPDATE backups SET restore_test_status = 'pending' WHERE id = $1")
        .bind(t)
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(prune_backup(&state, t, None).await.unwrap(), Pruned::InUse);

    // Unused: pruned (no copies to delete).
    let free = backup_row(&c.db, &db_id).await;
    assert_eq!(
        prune_backup(&state, free, None).await.unwrap(),
        Pruned::Complete
    );
    // A backup being pruned cannot be restored or restore-tested.
    let busy = backup_row(&c.db, &db_id).await;
    sqlx::query("UPDATE backups SET pruning_at = now() WHERE id = $1")
        .bind(busy)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let (st, v) = owner
        .post(&format!("/api/v1/backups/{busy}/restore-test"), json!({}))
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    c.s.shutdown().await;
}

/// Council R1 (GLM M3 / DS F5): a prune that died leaves a marker; a
/// retried delete must not report success while nothing was deleted, and
/// a stale marker is taken over or cleared so the backup is not wedged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crashed_prune_does_not_wedge_the_backup() {
    use kubeify_server::backup::schedule::{Pruned, prune_backup, tick};
    // The test drives `tick` itself: the server's own scheduler pass would
    // race it for the copyless backup below.
    let c = setup_holding(
        kubeify_server::backup::ROLE,
        &[("KUBEIFY_JOBS_ENABLED", "false")],
    )
    .await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Crash").await;
    let db_id = database(&owner, &env, "cdb", &c.server_id).await;
    let state = c.s.state().clone();
    let pruned_at = |id: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<time::OffsetDateTime>>(
                "SELECT pruned_at FROM backups WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // A fresh marker: a prune is in progress. Not "complete".
    let busy = backup_row(&c.db, &db_id).await;
    sqlx::query("UPDATE backups SET pruning_at = now() WHERE id = $1")
        .bind(busy)
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(
        prune_backup(&state, busy, None).await.unwrap(),
        Pruned::InProgress
    );
    let (st, v) = owner
        .delete(&format!("/api/v1/backups/{busy}?confirm=cdb"), None)
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert!(pruned_at(busy).await.is_none());

    // A stale marker (the prune died): a new prune takes it over and
    // finishes (no copies left: pruned).
    let stale = backup_row(&c.db, &db_id).await;
    sqlx::query("UPDATE backups SET pruning_at = now() - interval '2 hours' WHERE id = $1")
        .bind(stale)
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(
        prune_backup(&state, stale, None).await.unwrap(),
        Pruned::Complete
    );
    assert!(pruned_at(stale).await.is_some());

    // The scheduler tick clears stale markers: the backup is usable again
    // (restorable and seen by retention), not pruned.
    let wedged = backup_row(&c.db, &db_id).await;
    sqlx::query("UPDATE backups SET pruning_at = now() - interval '2 hours' WHERE id = $1")
        .bind(wedged)
        .execute(&c.db.pool)
        .await
        .unwrap();
    // A restore test whose job died (GLM low 6) no longer holds its backup.
    let tested = backup_row(&c.db, &db_id).await;
    sqlx::query(
        "UPDATE backups SET restore_test_status = 'running',
                restore_test_at = now() - interval '10 minutes' WHERE id = $1",
    )
    .bind(tested)
    .execute(&c.db.pool)
    .await
    .unwrap();
    tick(&state).await.unwrap();
    let st: Option<String> =
        sqlx::query_scalar("SELECT restore_test_status FROM backups WHERE id = $1")
            .bind(tested)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(st.as_deref(), Some("failed"));
    assert_eq!(
        prune_backup(&state, tested, None).await.unwrap(),
        Pruned::Complete
    );
    let marker: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT pruning_at FROM backups WHERE id = $1")
            .bind(wedged)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert!(marker.is_none());
    assert!(pruned_at(wedged).await.is_none());
    let mut conn = c.db.pool.acquire().await.unwrap();
    assert!(
        kubeify_db::backups::lock_for_restore(&mut conn, wedged)
            .await
            .unwrap()
    );
    drop(conn);

    // Council R2 (GLM 7–8 info): a manual backup outside every policy
    // whose copies are all gone (destinations deleted) is marked pruned
    // by the tick; a just-finished one (`wedged`, above) is left alone.
    let orphan = backup_row(&c.db, &db_id).await;
    sqlx::query("UPDATE backups SET finished_at = now() - interval '1 hour' WHERE id = $1")
        .bind(orphan)
        .execute(&c.db.pool)
        .await
        .unwrap();
    tick(&state).await.unwrap();
    assert!(pruned_at(orphan).await.is_some());
    assert!(pruned_at(wedged).await.is_none());
    c.s.shutdown().await;
}

/// Council R1 (DS F7): no backup starts while a restore into the same
/// resource is queued or running (the reverse was already refused).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_backup_next_to_a_restore() {
    let c = setup_with(&[("KUBEIFY_JOBS_ENABLED", "false")]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Busy").await;
    let db_id = database(&owner, &env, "bdb", &c.server_id).await;
    let dest = expect(
        &owner
            .post(
                &format!("/api/v1/orgs/{org}/backup-destinations"),
                json!({"name": "disk", "server_id": c.server_id,
                       "config": {"kind": "local", "path": "/srv/kubeify-backups"}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b = backup_row(&c.db, &db_id).await;
    expect(
        &owner
            .post(
                &format!("/api/v1/backups/{b}/restore"),
                json!({"mode": "same", "confirm": "bdb", "safety_backup": false}),
            )
            .await,
        202,
    );
    let (st, v) = owner
        .post(
            &format!("/api/v1/resources/{db_id}/backups"),
            json!({"destination_ids": [dest]}),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("restore"), "{v}");
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM backups WHERE resource_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(db_id.parse::<Uuid>().unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(queued, 0);
    c.s.shutdown().await;
}

/// Council R1 (GLM low 9 / DS F14): queued backups and restores can be
/// cancelled through the API (permission-checked), and restoring a Redis
/// or volume backup over live data without a safety backup needs a typed
/// phrase.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_routes_and_the_no_safety_backup_phrase() {
    let c = setup_with(&[("KUBEIFY_JOBS_ENABLED", "false")]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Cancel").await;
    let r = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "rdb", "slug": "rdb", "engine": "redis",
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    );
    let rdb = r["id"].as_str().unwrap().to_owned();
    let b = backup_row(&c.db, &rdb).await;
    sqlx::query("UPDATE backups SET engine = 'redis' WHERE id = $1")
        .bind(b)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let url = format!("/api/v1/backups/{b}/restore");
    let (st, v) = owner
        .post(
            &url,
            json!({"mode": "same", "confirm": "rdb", "safety_backup": false}),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("confirm_no_safety_backup"), "{v}");
    let restore = expect(
        &owner
            .post(
                &url,
                json!({"mode": "same", "confirm": "rdb", "safety_backup": false,
                       "confirm_no_safety_backup": "no safety backup"}),
            )
            .await,
        202,
    );
    let rid = restore["id"].as_str().unwrap();

    // Someone who may only read backups cannot cancel it.
    let viewer = common::user(&c.db, "viewer@example.com").await;
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": BuiltinRole::Viewer.id().to_string()}),
    )
    .await;
    let (st, v) = Api::new(&c.s, Some(&viewer))
        .post(&format!("/api/v1/backup-restores/{rid}/cancel"), json!({}))
        .await;
    assert!(
        st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
        "{st}: {v}"
    );
    // The owner cancels the queued restore: it ends at once.
    let v = expect(
        &owner
            .post(&format!("/api/v1/backup-restores/{rid}/cancel"), json!({}))
            .await,
        202,
    );
    assert_eq!(v["status"], "cancelled", "{v}");
    let (st, _) = owner
        .post(&format!("/api/v1/backup-restores/{rid}/cancel"), json!({}))
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // A queued backup is cancelled too.
    let queued = backup_row(&c.db, &rdb).await;
    sqlx::query("UPDATE backups SET status = 'queued', finished_at = NULL WHERE id = $1")
        .bind(queued)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let v = expect(
        &owner
            .post(&format!("/api/v1/backups/{queued}/cancel"), json!({}))
            .await,
        202,
    );
    assert_eq!(v["status"], "cancelled", "{v}");
    c.s.shutdown().await;
}

/// Council R1 (GLM M4 / DS F9): one agent is never updated twice at once —
/// the per-server "updating" state is a conditional transition, and
/// "Update this agent" is refused while an update run is in progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_updates_are_never_owned_twice() {
    use kubeify_db::self_update::{finish_agent_update, start_agent_update};
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let sid: Uuid = c.server_id.parse().unwrap();
    let pool = &c.db.pool;
    assert!(
        start_agent_update(pool, sid, None, "0.0.1", "9.9.9", None)
            .await
            .unwrap()
    );
    assert!(
        !start_agent_update(pool, sid, None, "0.0.1", "9.9.9", None)
            .await
            .unwrap(),
        "a second manual update"
    );
    let run = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO self_update_runs (id, kind, from_version, to_version, state, trigger)
         VALUES ($1, 'agents', '0.0.1', '9.9.9', 'running', 'manual')",
    )
    .bind(run)
    .execute(pool)
    .await
    .unwrap();
    assert!(
        !start_agent_update(pool, sid, Some(run), "0.0.1", "9.9.9", None)
            .await
            .unwrap(),
        "a run must not take over a manual update"
    );
    finish_agent_update(pool, sid, "succeeded", None)
        .await
        .unwrap();
    assert!(
        start_agent_update(pool, sid, Some(run), "0.0.1", "9.9.9", None)
            .await
            .unwrap()
    );
    // The same run re-entering after a control-plane restart may.
    assert!(
        start_agent_update(pool, sid, Some(run), "0.0.1", "9.9.9", None)
            .await
            .unwrap()
    );
    finish_agent_update(pool, sid, "succeeded", None)
        .await
        .unwrap();

    // While the run is active, the agent view says why and the manual
    // update is refused.
    sqlx::query("UPDATE servers SET agent_version = '0.0.1' WHERE id = $1")
        .bind(sid)
        .execute(pool)
        .await
        .unwrap();
    let v = expect(
        &owner
            .get(&format!("/api/v1/servers/{sid}/agent-update"))
            .await,
        200,
    );
    assert_eq!(v["can_update"], false, "{v}");
    assert!(
        v["blocked_reason"]
            .as_str()
            .unwrap()
            .contains("Wait for the current Kubeify update to finish"),
        "{v}"
    );
    let (st, v) = owner
        .post(&format!("/api/v1/servers/{sid}/agent-update"), json!({}))
        .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED, "{v}");
    c.s.shutdown().await;
}

/// M6: contract migrations wait for every control-plane host (stale or
/// offline ones too) unless an admin declares a host gone (audited).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_waits_for_every_control_plane_host() {
    use kubeify_server::selfupdate::run::{contract_blockers, ignored_hosts};
    // The host is set `online` below without an agent session: the agents
    // leader's sweep would mark it offline again before the 412 check.
    let c = setup_holding(kubeify_server::agents::ROLE, &[]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let sid: Uuid = c.server_id.parse().unwrap();
    // The enrolled host is a control-plane host still on an old release
    // (and offline: its agent never ran).
    sqlx::query(
        "UPDATE servers SET is_control_plane = true, agent_version = '0.0.1' WHERE id = $1",
    )
    .bind(sid)
    .execute(&c.db.pool)
    .await
    .unwrap();
    // A stale instance row on the old release.
    sqlx::query(
        "INSERT INTO control_plane_instances (id, hostname, version, heartbeat_at)
         VALUES ($1, 'old-cp', '0.0.1', now() - interval '45 seconds')",
    )
    .bind(Uuid::now_v7())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let to = "9.9.9";
    let instances =
        kubeify_db::self_update::live_instances(&c.db.pool, time::OffsetDateTime::UNIX_EPOCH)
            .await
            .unwrap();
    let servers = kubeify_db::servers::list_servers(&c.db.pool, false)
        .await
        .unwrap();
    let b = contract_blockers(&instances, &servers, &[], to);
    assert!(b.iter().any(|x| x.contains("old-cp")), "{b:?}");
    // The gate's rows (shared with `update status`): a stale row still
    // counts, one long past the grace period (no leader purged it) not.
    sqlx::query(
        "INSERT INTO control_plane_instances (id, hostname, version, heartbeat_at)
         VALUES ($1, 'long-gone-cp', '0.0.1', now() - interval '20 minutes')",
    )
    .bind(Uuid::now_v7())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let gate = kubeify_server::selfupdate::run::contract_instances(&c.db.pool)
        .await
        .unwrap();
    assert!(gate.iter().any(|i| i.hostname == "old-cp"), "{gate:?}");
    assert!(
        !gate.iter().any(|i| i.hostname == "long-gone-cp"),
        "{gate:?}"
    );
    let st = kubeify_server::selfupdate::admin::status(&c.db.pool)
        .await
        .unwrap();
    assert!(
        st.contract_blockers.iter().any(|x| x.contains("old-cp")),
        "{:?}",
        st.contract_blockers
    );
    assert!(
        b.iter()
            .any(|x| x.contains(&c.server_id) && x.contains("0.0.1")),
        "{b:?}"
    );
    // Declared gone on an active update run: the host no longer blocks.
    let run = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO self_update_runs (id, kind, from_version, to_version, trigger, state)
         VALUES ($1, 'update', '0.0.1', $2, 'manual', 'running')",
    )
    .bind(run)
    .bind(to)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let path = format!("/api/v1/instance/updates/runs/{run}/contract-ignore-host");
    expect(
        &owner
            .post(&path, json!({"server_id": sid, "reason": ""}))
            .await,
        422,
    );
    let v = expect(
        &owner
            .post(
                &path,
                json!({"server_id": sid, "reason": "the machine burned down, replaced by cp-2"}),
            )
            .await,
        200,
    );
    assert_eq!(
        v["contract_ignored_hosts"][0]["server_id"],
        sid.to_string(),
        "{v}"
    );
    let row = kubeify_db::self_update::run(&c.db.pool, run)
        .await
        .unwrap()
        .unwrap();
    let ignored: Vec<Uuid> = ignored_hosts(&row).iter().map(|h| h.server_id).collect();
    let b = contract_blockers(&[], &servers, &ignored, to);
    assert!(b.is_empty(), "{b:?}");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'self_update.contract_host_ignored'",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    // An online host cannot be declared gone.
    sqlx::query("UPDATE servers SET status = 'online' WHERE id = $1")
        .bind(sid)
        .execute(&c.db.pool)
        .await
        .unwrap();
    expect(
        &owner
            .post(
                &path,
                json!({"server_id": sid, "reason": "trying anyway for the test"}),
            )
            .await,
        412,
    );
    c.s.shutdown().await;
}

/// The mesh backup store and the managed registry never share a port on
/// the mesh address (the registry host is often a mesh destination): the
/// defaults differ, and setting either to the other's port is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_store_and_registry_ports_never_collide() {
    let c = setup_with(&[("KUBEIFY_JOBS_ENABLED", "false")]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let s = expect(&owner.get("/api/v1/instance/backup-settings").await, 200);
    assert_eq!(s["mesh_store_port"], 8449, "{s}");
    let reg = expect(&owner.get("/api/v1/instance/registry").await, 200);
    assert_eq!(reg["port"], 8447, "{reg}");
    let r = expect(
        &owner
            .put(
                "/api/v1/instance/backup-settings",
                json!({"allow_private_endpoints": false, "mesh_store_port": 8447}),
            )
            .await,
        422,
    );
    assert_eq!(r["errors"][0]["code"], "port_in_use", "{r}");
    expect(
        &owner
            .put(
                "/api/v1/instance/backup-settings",
                json!({"allow_private_endpoints": false, "mesh_store_port": 9447}),
            )
            .await,
        200,
    );
    let r = expect(
        &owner
            .put(
                "/api/v1/instance/registry",
                json!({"enabled": true, "port": 9447}),
            )
            .await,
        422,
    );
    assert_eq!(r["errors"][0]["code"], "port_in_use", "{r}");
    // A collision that got into the database anyway is refused before an
    // agent is asked to listen.
    sqlx::query("UPDATE backup_settings SET mesh_store_port = 8447")
        .execute(&c.db.pool)
        .await
        .unwrap();
    let e = kubeify_server::backup::destinations::check_store_port(c.s.state(), 8447)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("8447"), "{e}");
    c.s.shutdown().await;
}

/// Council R3 (DS 7–8 N11): archives no policy keeps (manual, or whose
/// policy was deleted) with no stored copy left are marked pruned by the
/// scheduler ten minutes after they finished; ones with a stored copy, a
/// policy, or that finished recently are left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copyless_unmanaged_backups_are_pruned() {
    // The test runs the scheduler pass itself: the server's own pass (every
    // 10 s) could prune `copyless` between its setup and the query below.
    let c = setup_holding(
        kubeify_server::backup::ROLE,
        &[("KUBEIFY_JOBS_ENABLED", "false")],
    )
    .await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Copyless").await;
    let db_id = database(&owner, &env, "cdb", &c.server_id).await;
    let pool = &c.db.pool;
    let dest = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_destinations (id, org_id, name, kind, server_id, config_ciphertext)
         VALUES ($1, $2, 'disk', 'local', $3, '\\x00')",
    )
    .bind(dest)
    .bind(c.org)
    .bind(c.server_id.parse::<Uuid>().unwrap())
    .execute(pool)
    .await
    .unwrap();
    let policy = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_policies (id, org_id, resource_id, name) VALUES ($1, $2, $3, 'nightly')",
    )
    .bind(policy)
    .bind(c.org)
    .bind(db_id.parse::<Uuid>().unwrap())
    .execute(pool)
    .await
    .unwrap();
    // A backup finished `minutes` ago, with an optional copy.
    let (tdb, resource) = (&c.db, db_id.as_str());
    let backup = |minutes: i32, policy: Option<Uuid>, copy: Option<&'static str>| async move {
        let id = backup_row(tdb, resource).await;
        sqlx::query(
            "UPDATE backups SET finished_at = now() - make_interval(mins => $2), policy_id = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(minutes)
        .bind(policy)
        .execute(pool)
        .await
        .unwrap();
        if let Some(status) = copy {
            sqlx::query(
                "INSERT INTO backup_copies (backup_id, destination_id, status) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(dest)
            .bind(status)
            .execute(pool)
            .await
            .unwrap();
        }
        id
    };
    let copyless = backup(11, None, None).await;
    let copies_pruned = backup(11, None, Some("pruned")).await;
    let recent = backup(5, None, None).await;
    let stored = backup(11, None, Some("stored")).await;
    let kept = backup(11, Some(policy), None).await;
    let orphaned = backup(11, Some(policy), None).await;
    // Its policy is deleted later: the backup becomes policy-less.
    let other_policy = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_policies (id, org_id, resource_id, name) VALUES ($1, $2, $3, 'gone')",
    )
    .bind(other_policy)
    .bind(c.org)
    .bind(db_id.parse::<Uuid>().unwrap())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE backups SET policy_id = $2 WHERE id = $1")
        .bind(orphaned)
        .bind(other_policy)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM backup_policies WHERE id = $1")
        .bind(other_policy)
        .execute(pool)
        .await
        .unwrap();

    let due = kubeify_db::backups::copyless_unmanaged(pool).await.unwrap();
    for (id, expected) in [
        (copyless, true),
        (copies_pruned, true),
        (orphaned, true),
        (recent, false),
        (stored, false),
        (kept, false),
    ] {
        assert_eq!(due.contains(&id), expected, "{id}: {due:?}");
    }
    kubeify_server::backup::schedule::tick(c.s.state())
        .await
        .unwrap();
    for (id, expected) in [
        (copyless, true),
        (copies_pruned, true),
        (orphaned, true),
        (recent, false),
        (stored, false),
        (kept, false),
    ] {
        let pruned: Option<time::OffsetDateTime> =
            sqlx::query_scalar("SELECT pruned_at FROM backups WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(pruned.is_some(), expected, "{id}");
    }
    c.s.shutdown().await;
}

/// Council R3 (DS 7–8 N11): a prune refreshes its marker right before each
/// copy's deletion (not only after it), so the time spent before a slow
/// deletion never makes the marker look stale. A trigger records every
/// marker write; at least two (the start and the refresh) precede the
/// deletion command, which waits for the (offline) agent meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prunes_refresh_their_marker_before_each_copy() {
    use kubeify_server::backup::schedule::prune_backup;
    let c = setup_with(&[("KUBEIFY_JOBS_ENABLED", "false")]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Marker").await;
    let db_id = database(&owner, &env, "mdb", &c.server_id).await;
    let pool = c.db.pool.clone();
    let d = expect(
        &owner
            .post(
                &format!("/api/v1/orgs/{org}/backup-destinations"),
                json!({"name": "disk", "server_id": c.server_id,
                       "config": {"kind": "local", "path": "/srv/kubeify-test-backups"}}),
            )
            .await,
        201,
    );
    let dest: Uuid = d["id"].as_str().unwrap().parse().unwrap();
    let b = backup_row(&c.db, &db_id).await;
    sqlx::query(
        "INSERT INTO backup_copies (backup_id, destination_id, status) VALUES ($1, $2, 'stored')",
    )
    .bind(b)
    .bind(dest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE prune_marks (backup_id UUID, at TIMESTAMPTZ);
         CREATE FUNCTION note_prune_mark() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF NEW.pruning_at IS NOT NULL THEN
                 INSERT INTO prune_marks VALUES (NEW.id, clock_timestamp());
             END IF;
             RETURN NEW;
         END $$;
         CREATE TRIGGER note_prune_mark BEFORE UPDATE OF pruning_at ON backups
             FOR EACH ROW EXECUTE FUNCTION note_prune_mark();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let state = c.s.state().clone();
    let prune = tokio::spawn(async move { prune_backup(&state, b, None).await });
    // The deletion is queued for the agent (which is not connected).
    let mut queued_at = None;
    for _ in 0..100 {
        queued_at = sqlx::query_scalar::<_, time::OffsetDateTime>(
            "SELECT created_at FROM agent_commands WHERE kind = 'backup_prune'
             ORDER BY created_at LIMIT 1",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        if queued_at.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let queued_at = queued_at.expect("the deletion was dispatched");
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prune_marks WHERE backup_id = $1 AND at <= $2")
            .bind(b)
            .bind(queued_at)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        before >= 2,
        "start + refresh before the deletion, got {before}"
    );
    prune.abort();
    c.s.shutdown().await;
}

/// A restore row of `backup` into `target`, `running` since a while, with
/// the run state an attempt records before it dispatches (Docker mode:
/// the server only).
async fn running_restore(
    db: &TestDatabase,
    org: Uuid,
    backup: Uuid,
    target: &str,
    server: &str,
    job: Option<Uuid>,
    command: Option<Uuid>,
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_restores (id, org_id, backup_id, target_resource_id,
             target_resource_name, mode, status, job_id, agent_command_id, run_state,
             started_at, created_at)
         VALUES ($1, $2, $3, $4, 'target', 'same', 'running', $5, $6,
                 jsonb_build_object('server_id', $7::text), now(),
                 now() - interval '5 minutes')",
    )
    .bind(id)
    .bind(org)
    .bind(backup)
    .bind(target.parse::<Uuid>().unwrap())
    .bind(job)
    .bind(command)
    .bind(server)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// The restore command an earlier attempt dispatched. The agent is
/// offline, so it stays pending (live) until the test answers for it.
async fn restore_command(
    s: &kubeify_server::server::RunningServer,
    server: &str,
    restore: Uuid,
) -> Uuid {
    keyed_restore_command(s, server, &format!("backup-restore:{restore}")).await
}

/// A restore command with an idempotency key (see [`restore_command`]).
async fn keyed_restore_command(
    s: &kubeify_server::server::RunningServer,
    server: &str,
    key: &str,
) -> Uuid {
    use kubeify_server::agents::commands::{AgentCommand, DispatchOptions};
    let hub = s.state().agents.as_ref().unwrap();
    hub.dispatch(
        server.parse().unwrap(),
        &AgentCommand::BackupRestore(Box::default()),
        &DispatchOptions {
            deliver_within: std::time::Duration::from_secs(3600),
            timeout: Some(std::time::Duration::from_secs(4 * 3600)),
            idempotency_key: Some(key.to_owned()),
            requested_by: "test".into(),
        },
    )
    .await
    .unwrap()
    .id
    .as_uuid()
}

/// The agent's answer to a restore command.
async fn answer(db: &TestDatabase, command: Uuid, ok: bool) {
    use kubeify_proto::agent::v1 as pb;
    let output = ok.then(|| {
        pb::command_result::Output::BackupRestore(pb::BackupRestoreResult {
            artifacts: vec![pb::BackupRestoreOutcome {
                bytes: 42,
                ..Default::default()
            }],
        })
    });
    answer_with(db, command, ok, output).await;
}

/// The agent's answer to a command, with its output.
async fn answer_with(
    db: &TestDatabase,
    command: Uuid,
    ok: bool,
    output: Option<kubeify_proto::agent::v1::command_result::Output>,
) {
    use kubeify_db::servers::{self as sdb, CommandState};
    use kubeify_proto::agent::v1 as pb;
    use prost::Message;
    let result = pb::CommandResult {
        status: if ok {
            pb::command_result::Status::Succeeded
        } else {
            pb::command_result::Status::Failed
        }
        .into(),
        error_message: if ok {
            String::new()
        } else {
            "disk full".into()
        },
        output,
        ..Default::default()
    }
    .encode_to_vec();
    // `running` first: an agent answers only what it runs.
    sqlx::query("UPDATE agent_commands SET state = 'running', started_at = now() WHERE id = $1")
        .bind(command)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(
        sdb::finish_command(
            &db.pool,
            kubeify_core::AgentCommandId::from_uuid(command),
            &sdb::CommandOutcome {
                state: if ok {
                    CommandState::Succeeded
                } else {
                    CommandState::Failed
                },
                result: Some(&result),
                error_code: (!ok).then_some("failed"),
                error_message: (!ok).then_some("disk full"),
            },
        )
        .await
        .unwrap()
    );
}

async fn restore_status(db: &TestDatabase, id: Uuid) -> (String, Option<String>, Option<Uuid>) {
    sqlx::query_as("SELECT status, error, agent_command_id FROM backup_restores WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn wait_until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Council R4 (DS 7–8 N12): a restore's write survives a control-plane
/// restart or crash. A re-run of its job (released at a restart) takes
/// over the command the first attempt dispatched — found by its
/// idempotency key even when the attempt died before recording it — and
/// never prepares again (no safety backup, no second command, nothing
/// torn down); the row ends with that command's answer. A job that died
/// (crash): the scheduler's sweep leaves the row `running` — the target
/// locked for backups, restores and the reconciler — while the command
/// is live, maps its eventual answer onto the row, and a cancel asks the
/// agent instead of freeing the target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restores_survive_a_control_plane_restart() {
    // Boxed: the body's future overflows the test thread's stack in debug
    // builds otherwise.
    Box::pin(takeover_body()).await;
}

#[allow(clippy::too_many_lines)]
async fn takeover_body() {
    use kubeify_db::backups as bdb;
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::backup::restore::RestoreJob;
    // The scheduler pass is run by the test, never beside it by the server.
    let c = setup_holding(kubeify_server::backup::ROLE, &[]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Takeover").await;
    let state = c.s.state();
    let commands_for = |restore: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM agent_commands WHERE idempotency_key = $1",
            )
            .bind(format!("backup-restore:{restore}"))
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let backups_of = |resource: String| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM backups WHERE resource_id = $1")
                .bind(resource.parse::<Uuid>().unwrap())
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };

    // 1. Re-run with a live command (not recorded on the row yet).
    let d1 = database(&owner, &env, "tdb1", &c.server_id).await;
    let b1 = backup_row(&c.db, &d1).await;
    let r1 = running_restore(&c.db, c.org, b1, &d1, &c.server_id, None, None).await;
    let cmd1 = restore_command(&c.s, &c.server_id, r1).await;
    let job = state
        .queue
        .enqueue(
            &RestoreJob {
                restore_id: r1,
                safety_backup: true,
                target_volume: None,
            },
            EnqueueOptions::new(),
        )
        .await
        .unwrap();
    bdb::set_restore_job(&c.db.pool, r1, job.id().as_uuid())
        .await
        .unwrap();
    wait_until("the command taken over", || async {
        restore_status(&c.db, r1).await.2 == Some(cmd1)
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(restore_status(&c.db, r1).await.0, "running");
    assert_eq!(commands_for(r1).await, 1, "no second command");
    assert_eq!(backups_of(d1.clone()).await, 1, "no new safety backup");
    assert!(
        bdb::active_restores(&c.db.pool, d1.parse().unwrap())
            .await
            .unwrap()
            .contains(&r1)
    );
    answer(&c.db, cmd1, true).await;
    wait_until("the answer recorded", || async {
        restore_status(&c.db, r1).await.0 == "succeeded"
    })
    .await;
    assert_eq!(commands_for(r1).await, 1);

    // 2. Re-run after the command answered: finished from that answer.
    let d2 = database(&owner, &env, "tdb2", &c.server_id).await;
    let b2 = backup_row(&c.db, &d2).await;
    let r2 = running_restore(&c.db, c.org, b2, &d2, &c.server_id, None, None).await;
    let cmd2 = restore_command(&c.s, &c.server_id, r2).await;
    sqlx::query("UPDATE backup_restores SET agent_command_id = $2 WHERE id = $1")
        .bind(r2)
        .bind(cmd2)
        .execute(&c.db.pool)
        .await
        .unwrap();
    answer(&c.db, cmd2, false).await;
    let job = state
        .queue
        .enqueue(
            &RestoreJob {
                restore_id: r2,
                safety_backup: true,
                target_volume: None,
            },
            EnqueueOptions::new(),
        )
        .await
        .unwrap();
    bdb::set_restore_job(&c.db.pool, r2, job.id().as_uuid())
        .await
        .unwrap();
    wait_until("finished from the answer", || async {
        restore_status(&c.db, r2).await.0 == "failed"
    })
    .await;
    assert_eq!(
        restore_status(&c.db, r2).await.1.as_deref(),
        Some("disk full")
    );
    assert_eq!(commands_for(r2).await, 1);
    assert_eq!(backups_of(d2).await, 1);

    // 3. The job died (crash): the sweep leaves a live command's row
    //    running and the target locked, then records the answer.
    let d3 = database(&owner, &env, "tdb3", &c.server_id).await;
    let b3 = backup_row(&c.db, &d3).await;
    let r3 = running_restore(
        &c.db,
        c.org,
        b3,
        &d3,
        &c.server_id,
        Some(Uuid::now_v7()),
        None,
    )
    .await;
    let cmd3 = restore_command(&c.s, &c.server_id, r3).await;
    kubeify_server::backup::schedule::tick(state).await.unwrap();
    assert_eq!(restore_status(&c.db, r3).await.0, "running");
    assert!(
        bdb::active_restores(&c.db.pool, d3.parse().unwrap())
            .await
            .unwrap()
            .contains(&r3)
    );
    assert!(
        bdb::restore_active_in_environment(&c.db.pool, env.parse().unwrap())
            .await
            .unwrap()
    );
    answer(&c.db, cmd3, true).await;
    kubeify_server::backup::schedule::tick(state).await.unwrap();
    assert_eq!(restore_status(&c.db, r3).await.0, "succeeded");

    // 4. Cancelling such a restore asks the agent and leaves the row to
    //    the sweep (a pending command is cancelled outright).
    let d4 = database(&owner, &env, "tdb4", &c.server_id).await;
    let b4 = backup_row(&c.db, &d4).await;
    let r4 = running_restore(
        &c.db,
        c.org,
        b4,
        &d4,
        &c.server_id,
        Some(Uuid::now_v7()),
        None,
    )
    .await;
    let cmd4 = restore_command(&c.s, &c.server_id, r4).await;
    let v = expect(
        &owner
            .post(&format!("/api/v1/backup-restores/{r4}/cancel"), json!({}))
            .await,
        202,
    );
    assert_eq!(v["status"], "running", "{v}");
    let st: String = sqlx::query_scalar("SELECT state FROM agent_commands WHERE id = $1")
        .bind(cmd4)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(st, "cancelled");
    kubeify_server::backup::schedule::tick(state).await.unwrap();
    assert_eq!(restore_status(&c.db, r4).await.0, "cancelled");

    // 5. No command at all: it failed before writing anything.
    let d5 = database(&owner, &env, "tdb5", &c.server_id).await;
    let b5 = backup_row(&c.db, &d5).await;
    let r5 = running_restore(
        &c.db,
        c.org,
        b5,
        &d5,
        &c.server_id,
        Some(Uuid::now_v7()),
        None,
    )
    .await;
    kubeify_server::backup::schedule::tick(state).await.unwrap();
    let (st, err, _) = restore_status(&c.db, r5).await;
    assert_eq!(st, "failed");
    assert_eq!(err.as_deref(), Some("The restore was interrupted."));
    c.s.shutdown().await;
}

/// Council R4 (DS 7–8 N12): a control-plane restart while a restore
/// waits for its agent neither cancels the command nor finishes the row:
/// the job goes back to the queue, and the next instance takes the
/// command over and records its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_leaves_the_restore_command_running() {
    use kubeify_db::backups as bdb;
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::backup::restore::RestoreJob;
    let key = common::master_key();
    let Ctx {
        db,
        s,
        owner,
        org,
        server_id,
        _dir,
        ..
    } = Box::pin(setup_keyed(&key, &[("KUBEIFY_JOBS_SHUTDOWN_GRACE", "1s")])).await;
    let api = Api::new(&s, Some(&owner));
    let (_, env) = project(&api, &org.to_string(), "Restart").await;
    let d = database(&api, &env, "rdb", &server_id).await;
    let b = backup_row(&db, &d).await;
    let r = running_restore(&db, org, b, &d, &server_id, None, None).await;
    let cmd = restore_command(&s, &server_id, r).await;
    let job = s
        .state()
        .queue
        .enqueue(
            &RestoreJob {
                restore_id: r,
                safety_backup: false,
                target_volume: None,
            },
            EnqueueOptions::new(),
        )
        .await
        .unwrap();
    bdb::set_restore_job(&db.pool, r, job.id().as_uuid())
        .await
        .unwrap();
    wait_until("the command taken over", || async {
        restore_status(&db, r).await.2 == Some(cmd)
    })
    .await;
    s.shutdown().await;
    let command_state = || async {
        sqlx::query_scalar::<_, String>("SELECT state FROM agent_commands WHERE id = $1")
            .bind(cmd)
            .fetch_one(&db.pool)
            .await
            .unwrap()
    };
    assert_eq!(command_state().await, "pending", "not cancelled");
    assert_eq!(restore_status(&db, r).await.0, "running");
    let job_state: String = sqlx::query_scalar("SELECT state FROM jobs WHERE id = $1")
        .bind(job.id().as_uuid())
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(job_state, "queued", "released for the next instance");

    let s2 = Box::pin(common::start_with_key(&db, &key, &[])).await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(restore_status(&db, r).await.0, "running");
    answer(&db, cmd, true).await;
    wait_until("the answer recorded", || async {
        restore_status(&db, r).await.0 == "succeeded"
    })
    .await;
    s2.shutdown().await;
}

async fn restore_test_status(db: &TestDatabase, backup: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT restore_test_status, restore_test_message FROM backups WHERE id = $1")
        .bind(backup)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

/// A restore test an earlier attempt or instance left `running`, as old
/// as the sweep requires; `run` is the current test (its job's ID), `None`
/// for one queued by an older release.
async fn running_restore_test(db: &TestDatabase, backup: Uuid, run: Option<Uuid>) {
    sqlx::query(
        "UPDATE backups SET restore_test_status = 'running', restore_test_message = NULL,
                restore_test_at = now() - interval '5 minutes', restore_test_run = $2
         WHERE id = $1",
    )
    .bind(backup)
    .bind(run)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// Council R5 (DS 7–8 note 1): restore tests survive a control-plane
/// restart or crash like restores. A re-run of the job takes over the
/// command an earlier attempt left running (no second command); when the
/// job died, the scheduler's sweep leaves the test `running` while the
/// command is live and then records the command's real result (a passed
/// test is not reported failed); only without a command does it fail as
/// interrupted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_tests_survive_a_control_plane_crash() {
    Box::pin(restore_test_takeover_body()).await;
}

async fn restore_test_takeover_body() {
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::backup::restore::RestoreTestJob;
    use kubeify_server::backup::schedule::tick;
    // The scheduler pass is run by the test, never beside it by the server.
    let c = setup_holding(kubeify_server::backup::ROLE, &[]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Tests").await;
    let state = c.s.state();
    let key = |b: Uuid, run: Uuid| format!("backup-restore-test:{b}:{run}");
    let legacy_key = |b: Uuid| format!("backup-restore-test:{b}");
    let commands_for = |b: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM agent_commands
                  WHERE idempotency_key = 'backup-restore-test:' || $1
                     OR idempotency_key LIKE 'backup-restore-test:' || $1 || ':%'",
            )
            .bind(b.to_string())
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let taken_over = |b: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            wait_until("the test taken over", || async {
                sqlx::query_scalar::<_, Option<time::OffsetDateTime>>(
                    "SELECT restore_test_at FROM backups WHERE id = $1",
                )
                .bind(b)
                .fetch_one(&pool)
                .await
                .unwrap()
                .is_some_and(|t| t > time::OffsetDateTime::now_utc() - time::Duration::minutes(1))
            })
            .await;
        }
    };

    // 1. Re-run with a live command: taken over, finished from its answer.
    // The job, its run and its command appear together (the command keyed
    // by the job, as an earlier attempt of it dispatched).
    let d1 = database(&owner, &env, "ttdb1", &c.server_id).await;
    let b1 = backup_row(&c.db, &d1).await;
    let mut tx = c.db.pool.begin().await.unwrap();
    let job1 = state
        .queue
        .enqueue_in(
            &mut tx,
            &RestoreTestJob { backup_id: b1 },
            EnqueueOptions::new(),
        )
        .await
        .unwrap()
        .id()
        .as_uuid();
    running_restore_test(&c.db, b1, Some(job1)).await;
    let cmd1 = keyed_restore_command(&c.s, &c.server_id, &key(b1, job1)).await;
    tx.commit().await.unwrap();
    taken_over(b1).await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(restore_test_status(&c.db, b1).await.0, "running");
    assert_eq!(commands_for(b1).await, 1, "no second command");
    answer(&c.db, cmd1, true).await;
    wait_until("the answer recorded", || async {
        restore_test_status(&c.db, b1).await.0 == "passed"
    })
    .await;
    assert_eq!(commands_for(b1).await, 1);

    // 1b. The same for a test queued by an older release (no run, the
    // command keyed by the backup only).
    let d1b = database(&owner, &env, "ttdb1b", &c.server_id).await;
    let b1b = backup_row(&c.db, &d1b).await;
    running_restore_test(&c.db, b1b, None).await;
    let cmd1b = keyed_restore_command(&c.s, &c.server_id, &legacy_key(b1b)).await;
    state
        .queue
        .enqueue(&RestoreTestJob { backup_id: b1b }, EnqueueOptions::new())
        .await
        .unwrap();
    taken_over(b1b).await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(restore_test_status(&c.db, b1b).await.0, "running");
    assert_eq!(commands_for(b1b).await, 1, "no second command");
    answer(&c.db, cmd1b, true).await;
    wait_until("the answer recorded", || async {
        restore_test_status(&c.db, b1b).await.0 == "passed"
    })
    .await;

    // 2. The job died, the command answered: the sweep records the answer.
    let d2 = database(&owner, &env, "ttdb2", &c.server_id).await;
    let b2 = backup_row(&c.db, &d2).await;
    let run2 = Uuid::now_v7();
    running_restore_test(&c.db, b2, Some(run2)).await;
    let cmd2 = keyed_restore_command(&c.s, &c.server_id, &key(b2, run2)).await;
    answer(&c.db, cmd2, true).await;
    tick(state).await.unwrap();
    let (st, msg) = restore_test_status(&c.db, b2).await;
    assert_eq!(st, "passed", "{msg:?}");
    assert!(msg.unwrap_or_default().contains("Restored 42 bytes"));
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'backup.restore_test_passed'
           AND metadata->>'backup_id' = $1",
    )
    .bind(b2.to_string())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(events, 1, "the result recorded as an event");

    // 3. The job died, the command is live: left running, then recorded.
    let d3 = database(&owner, &env, "ttdb3", &c.server_id).await;
    let b3 = backup_row(&c.db, &d3).await;
    let run3 = Uuid::now_v7();
    running_restore_test(&c.db, b3, Some(run3)).await;
    let cmd3 = keyed_restore_command(&c.s, &c.server_id, &key(b3, run3)).await;
    tick(state).await.unwrap();
    assert_eq!(restore_test_status(&c.db, b3).await.0, "running");
    answer(&c.db, cmd3, false).await;
    tick(state).await.unwrap();
    assert_eq!(
        restore_test_status(&c.db, b3).await,
        ("failed".to_owned(), Some("disk full".to_owned()))
    );

    // 4. No command: interrupted before anything ran.
    let d4 = database(&owner, &env, "ttdb4", &c.server_id).await;
    let b4 = backup_row(&c.db, &d4).await;
    running_restore_test(&c.db, b4, Some(Uuid::now_v7())).await;
    tick(state).await.unwrap();
    assert_eq!(
        restore_test_status(&c.db, b4).await,
        (
            "failed".to_owned(),
            Some("The restore test was interrupted.".to_owned())
        )
    );

    c.s.shutdown().await;
}

/// Each restore test's agent command is keyed by its run (the job queued
/// for it), not by the backup: testing a backup again on the same server
/// is never answered — by a re-run or by the sweep — with the last test's
/// finished command, and a job superseded by a newer test of its backup
/// does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_tests_are_keyed_per_run() {
    Box::pin(restore_test_runs_body()).await;
}

async fn restore_test_runs_body() {
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::backup::restore::RestoreTestJob;
    use kubeify_server::backup::schedule::tick;
    // The test runs the scheduler pass itself: the server's own pass (every
    // 10 s) could finish the first test from its answer after the second
    // test was set running, leaving "passed" where "interrupted" is checked.
    let c = setup_holding(kubeify_server::backup::ROLE, &[]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Runs").await;
    let state = c.s.state();
    let key = |b: Uuid, run: Uuid| format!("backup-restore-test:{b}:{run}");
    let commands_for = |b: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM agent_commands
                  WHERE idempotency_key LIKE 'backup-restore-test:' || $1 || '%'",
            )
            .bind(b.to_string())
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // A second test of a backup on the same server: never finished from
    // the first test's command. The first test passed from its command;
    // the second one's job died before dispatching, so it failed as
    // interrupted (not "passed" from the old answer).
    let d5 = database(&owner, &env, "ttdb5", &c.server_id).await;
    let b5 = backup_row(&c.db, &d5).await;
    let first = Uuid::now_v7();
    running_restore_test(&c.db, b5, Some(first)).await;
    let cmd5 = keyed_restore_command(&c.s, &c.server_id, &key(b5, first)).await;
    answer(&c.db, cmd5, true).await;
    tick(state).await.unwrap();
    assert_eq!(restore_test_status(&c.db, b5).await.0, "passed");
    running_restore_test(&c.db, b5, Some(Uuid::now_v7())).await;
    tick(state).await.unwrap();
    assert_eq!(
        restore_test_status(&c.db, b5).await,
        (
            "failed".to_owned(),
            Some("The restore test was interrupted.".to_owned())
        )
    );
    // Its command is its own: a live one keeps the second test running.
    let second = Uuid::now_v7();
    running_restore_test(&c.db, b5, Some(second)).await;
    let cmd5b = keyed_restore_command(&c.s, &c.server_id, &key(b5, second)).await;
    assert_ne!(cmd5b, cmd5, "a new command for the new test");
    tick(state).await.unwrap();
    assert_eq!(restore_test_status(&c.db, b5).await.0, "running");
    answer(&c.db, cmd5b, false).await;
    tick(state).await.unwrap();
    assert_eq!(
        restore_test_status(&c.db, b5).await,
        ("failed".to_owned(), Some("disk full".to_owned()))
    );

    // A job superseded by a newer test of its backup does nothing.
    let d6 = database(&owner, &env, "ttdb6", &c.server_id).await;
    let b6 = backup_row(&c.db, &d6).await;
    running_restore_test(&c.db, b6, Some(Uuid::now_v7())).await;
    let stale = state
        .queue
        .enqueue(&RestoreTestJob { backup_id: b6 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id()
        .as_uuid();
    wait_until("the superseded job finished", || async {
        sqlx::query_scalar::<_, String>("SELECT state FROM jobs WHERE id = $1")
            .bind(stale)
            .fetch_one(&c.db.pool)
            .await
            .unwrap()
            == "succeeded"
    })
    .await;
    // Untouched by the job (the background sweep may have failed it as
    // interrupted meanwhile; a job that ran would have failed it for its
    // missing copy).
    let (st, msg) = restore_test_status(&c.db, b6).await;
    assert!(
        st == "running" || msg.as_deref() == Some("The restore test was interrupted."),
        "{st} {msg:?}"
    );
    assert_eq!(commands_for(b6).await, 0);
    c.s.shutdown().await;
}

/// Council R5 (DS 7–8 note 2): cancelling a restore whose job is gone and
/// whose command already answered records that answer (after the cleanup
/// the attempt recorded) instead of "cancelled"; with no command at all
/// it is cancelled as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_after_a_crash_records_the_answer() {
    Box::pin(cancel_after_crash_body()).await;
}

async fn cancel_after_crash_body() {
    let c = Box::pin(setup()).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Cancel").await;
    let cancel = |r: Uuid| {
        let owner = owner.clone();
        async move {
            expect(
                &owner
                    .post(&format!("/api/v1/backup-restores/{r}/cancel"), json!({}))
                    .await,
                202,
            )
        }
    };
    // Succeeded (command found by its idempotency key, not on the row).
    let d1 = database(&owner, &env, "cdb1", &c.server_id).await;
    let b1 = backup_row(&c.db, &d1).await;
    let r1 = running_restore(
        &c.db,
        c.org,
        b1,
        &d1,
        &c.server_id,
        Some(Uuid::now_v7()),
        None,
    )
    .await;
    let cmd1 = restore_command(&c.s, &c.server_id, r1).await;
    answer(&c.db, cmd1, true).await;
    let v = cancel(r1).await;
    assert_eq!(v["status"], "succeeded", "{v}");
    // Failed: its error, not "cancelled".
    let d2 = database(&owner, &env, "cdb2", &c.server_id).await;
    let b2 = backup_row(&c.db, &d2).await;
    let cmd2 = keyed_restore_command(&c.s, &c.server_id, "unused").await;
    let r2 = running_restore(
        &c.db,
        c.org,
        b2,
        &d2,
        &c.server_id,
        Some(Uuid::now_v7()),
        Some(cmd2),
    )
    .await;
    answer(&c.db, cmd2, false).await;
    let v = cancel(r2).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert_eq!(
        restore_status(&c.db, r2).await.1.as_deref(),
        Some("disk full")
    );
    // No command: nothing reached the agent, cancelled.
    let d3 = database(&owner, &env, "cdb3", &c.server_id).await;
    let b3 = backup_row(&c.db, &d3).await;
    let r3 = running_restore(
        &c.db,
        c.org,
        b3,
        &d3,
        &c.server_id,
        Some(Uuid::now_v7()),
        None,
    )
    .await;
    let v = cancel(r3).await;
    assert_eq!(v["status"], "cancelled", "{v}");
    c.s.shutdown().await;
}

/// Council R5 (DS 7–8 note 3): a Docker prune execution whose request is
/// cut (request limit, client gone) while the agent still prunes records
/// its result and the `docker.prune.result` audit entry once the agent
/// answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_execution_records_its_result_after_the_request_is_cut() {
    use kubeify_proto::agent::v1 as pb;
    let c = Box::pin(setup()).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let server: Uuid = c.server_id.parse().unwrap();
    let name: String = sqlx::query_scalar("SELECT name FROM servers WHERE id = $1")
        .bind(server)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    let plan = Uuid::now_v7();
    kubeify_db::hostmaint::insert_prune_plan(
        &c.db.pool,
        plan,
        server,
        &json!({
            "candidates": [{"kind": "image", "id": "sha256:old", "name": "old:1", "size": 10,
                            "kubeify": true, "default_selected": true, "reason": ""}],
            "protected": [],
            "usage": {"images_bytes": 10, "containers_bytes": 0, "volumes_bytes": 0,
                      "build_cache_bytes": 0, "reclaimable_bytes": 10},
        }),
        &[],
        None,
        time::OffsetDateTime::now_utc() + time::Duration::minutes(30),
    )
    .await
    .unwrap();
    // The agent (offline here) is slow: the request is cut first.
    let cut = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        owner.post(
            &format!("/api/v1/servers/{server}/docker/prune"),
            json!({"plan_id": plan, "confirm": name}),
        ),
    )
    .await;
    assert!(cut.is_err(), "the request waits for the agent: {cut:?}");
    let command = || async {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM agent_commands WHERE idempotency_key = $1")
            .bind(format!("prune:{plan}"))
            .fetch_optional(&c.db.pool)
            .await
            .unwrap()
    };
    wait_until("the prune dispatched", || async {
        command().await.is_some()
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let item = pb::docker_prune_result::Item {
        kind: "image".into(),
        id: "sha256:old".into(),
        size: 10,
        reason: String::new(),
    };
    answer_with(
        &c.db,
        command().await.unwrap(),
        true,
        Some(pb::command_result::Output::DockerPrune(
            pb::DockerPruneResult {
                removed: vec![item],
                skipped: Vec::new(),
                reclaimed_bytes: 10,
            },
        )),
    )
    .await;
    wait_until("the result recorded", || async {
        sqlx::query_scalar::<_, Option<serde_json::Value>>(
            "SELECT result FROM docker_prune_plans WHERE id = $1",
        )
        .bind(plan)
        .fetch_one(&c.db.pool)
        .await
        .unwrap()
        .is_some_and(|r| r["reclaimed_bytes"] == 10)
    })
    .await;
    wait_until("the result audited", || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log WHERE action = 'docker.prune.result'
               AND metadata->>'plan_id' = $1 AND (metadata->>'removed')::int = 1",
        )
        .bind(plan.to_string())
        .fetch_one(&c.db.pool)
        .await
        .unwrap()
            == 1
    })
    .await;
    c.s.shutdown().await;
}

/// An app with two private volumes (Docker mode, on the test server).
async fn volume_app(api: &Api, env: &str, slug: &str, server: &str, volumes: &[&str]) -> String {
    let volumes: Vec<Value> = volumes
        .iter()
        .map(|v| json!({"name": v, "path": format!("/{v}")}))
        .collect();
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": slug, "slug": slug, "kind": "app",
                   "placement": {"server_id": server},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"},
                            "volumes": volumes}}),
        )
        .await,
        201,
    );
    r["id"].as_str().unwrap().to_owned()
}

/// Final council (Sol #3): a restore resolves one target volume when it
/// is requested — one of the target's own volumes — stores it on the
/// restore, and backs up exactly the volume it overwrites.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_backs_up_the_volume_it_overwrites() {
    let c = Box::pin(setup()).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&owner, &org, "Volumes").await;
    let web = volume_app(&owner, &env, "web", &c.server_id, &["uploads", "cache"]).await;
    let other = volume_app(&owner, &env, "other", &c.server_id, &["logs"]).await;
    // A stored volume backup of web's `uploads`, with a copy on a local
    // destination of the server (never opened: the safety backup fails).
    let backup = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name,
             trigger, source_kind, volume, status, dir, finished_at)
         SELECT $1, org_id, project_id, environment_id, id, slug, 'manual', 'volume', 'uploads',
                'succeeded', 'workloads/' || id || '/' || $1, now()
         FROM resources WHERE id = $2",
    )
    .bind(backup)
    .bind(web.parse::<Uuid>().unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let dest = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_destinations (id, org_id, name, kind, server_id, config_ciphertext)
         VALUES ($1, $2, 'disk', 'local', $3, '\\x00'::bytea)",
    )
    .bind(dest)
    .bind(c.org)
    .bind(c.server_id.parse::<Uuid>().unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO backup_copies (backup_id, destination_id, status) VALUES ($1, $2, 'stored')",
    )
    .bind(backup)
    .bind(dest)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let path = format!("/api/v1/backups/{backup}/restore");
    let field = |v: &Value| {
        (
            v["errors"][0]["field"].clone(),
            v["errors"][0]["code"].clone(),
        )
    };

    // Into another app: its own volumes only (the backup's `uploads` is
    // not one of them), never a made-up one.
    for body in [
        json!({"mode": "other", "target_resource_id": other, "confirm": "other"}),
        json!({"mode": "other", "target_resource_id": other, "confirm": "other",
               "target_volume": "uploads"}),
    ] {
        let r = expect(&owner.post(&path, body).await, 422);
        assert_eq!(
            field(&r),
            (json!("target_volume"), json!("volume_unknown")),
            "{r}"
        );
        assert!(
            r["errors"][0]["message"].as_str().unwrap().contains("logs"),
            "{r}"
        );
    }
    // The confirmation names the volume that is overwritten.
    let r = expect(
        &owner
            .post(
                &path,
                json!({"mode": "same", "confirm": "nope", "target_volume": "cache"}),
            )
            .await,
        422,
    );
    assert!(
        r["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("volume cache"),
        "{r}"
    );
    // A database dump has no target volume.
    let db_backup = backup_row(&c.db, &web).await;
    let r = expect(
        &owner
            .post(
                &format!("/api/v1/backups/{db_backup}/restore"),
                json!({"mode": "same", "confirm": "web", "target_volume": "cache"}),
            )
            .await,
        422,
    );
    assert_eq!(
        field(&r),
        (json!("target_volume"), json!("not_a_volume_backup")),
        "{r}"
    );

    // Over web's `cache` (not the backed-up `uploads`): recorded on the
    // restore, and the safety backup reads `cache` too.
    let r = expect(
        &owner
            .post(
                &path,
                json!({"mode": "same", "confirm": "web", "target_volume": "cache"}),
            )
            .await,
        202,
    );
    let id: Uuid = r["id"].as_str().unwrap().parse().unwrap();
    let recorded: Option<String> =
        sqlx::query_scalar("SELECT target_volume FROM backup_restores WHERE id = $1")
            .bind(id)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(recorded.as_deref(), Some("cache"));
    wait_until("the safety backup", || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM backups WHERE resource_id = $1 AND trigger = 'pre_restore'",
        )
        .bind(web.parse::<Uuid>().unwrap())
        .fetch_one(&c.db.pool)
        .await
        .unwrap()
            > 0
    })
    .await;
    let volumes: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT volume FROM backups WHERE resource_id = $1 AND trigger = 'pre_restore'",
    )
    .bind(web.parse::<Uuid>().unwrap())
    .fetch_all(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(volumes, vec![Some("cache".to_owned())]);
}

/// DeepSeek final F1: restore tests count against their org's share of
/// the `backup` class like backups and restores — manual ones
/// (`POST /backups/{id}/restore-test`) and the automatic one after a
/// backup — so one org's tests cannot hold every slot while another
/// org's backup waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_tests_queue_under_their_org() {
    let c = Box::pin(setup()).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org_a = c.org;
    let org_b: Uuid = expect(
        &owner.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (_, env_a) = project(&owner, &org_a.to_string(), "Alpha").await;
    let (_, env_b) = project(&owner, &org_b.to_string(), "Bravo").await;
    // Interleaved: A, B, A, B, A.
    let mut queued = Vec::new();
    for (i, (org, env)) in [
        (org_a, &env_a),
        (org_b, &env_b),
        (org_a, &env_a),
        (org_b, &env_b),
        (org_a, &env_a),
    ]
    .into_iter()
    .enumerate()
    {
        let d = database(&owner, env, &format!("rt{i}"), &c.server_id).await;
        let b = backup_row(&c.db, &d).await;
        if i == 4 {
            // The automatic test after a backup.
            kubeify_server::backup::restore::queue_restore_test(c.s.state(), b, org)
                .await
                .unwrap();
        } else {
            expect(
                &owner
                    .post(&format!("/api/v1/backups/{b}/restore-test"), json!({}))
                    .await,
                202,
            );
        }
        queued.push((b, org));
    }
    for (b, org) in queued {
        let keys: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT fairness_key FROM jobs
             WHERE kind = 'backup.restore_test' AND payload->>'backup_id' = $1",
        )
        .bind(b.to_string())
        .fetch_all(&c.db.pool)
        .await
        .unwrap();
        assert_eq!(keys, vec![Some(format!("org:{org}"))], "backup {b}");
    }
}

/// Final council round 3 (Sol note): an archive restore records
/// `"recovery": null` (older writes) or no recovery at all; neither holds
/// the deploys of its environment. Only a recorded CSI recovery does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_recorded_recovery_holds_deploys() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "recov").await;
    let target = database(&owner, &env, "rdb1", &c.server_id).await;
    let other = database(&owner, &env, "rdb2", &c.server_id).await;
    let b = backup_row(&c.db, &target).await;
    let r = running_restore(&c.db, c.org, b, &target, &c.server_id, None, None).await;
    let env_id: Uuid = env.parse().unwrap();
    let recovering = || async {
        kubeify_db::backups::restore_recovering_in_environment(&c.db.pool, env_id)
            .await
            .unwrap()
    };
    let deploy_reason = || async {
        let (status, v) = owner
            .post(&format!("/api/v1/resources/{other}/deploy"), json!({}))
            .await;
        (status, v["reason"].as_str().map(str::to_owned))
    };
    // What an archive restore records before its dispatch, `null` included.
    for rs in [
        json!({"server_id": c.server_id, "kubernetes": null, "recovery": null}),
        json!({"server_id": c.server_id, "kubernetes": null}),
    ] {
        kubeify_db::backups::set_restore_run_state(&c.db.pool, r, &rs)
            .await
            .unwrap();
        assert!(!recovering().await, "{rs}");
        let (status, reason) = deploy_reason().await;
        assert_ne!(
            reason.as_deref(),
            Some("restore_recovering"),
            "{status} {rs}"
        );
    }
    // A recorded CSI recovery does hold them, and survives a later write
    // of the run state.
    kubeify_db::backups::set_restore_recovery(
        &c.db.pool,
        r,
        &json!({"reason": "cannot reach the cluster", "attempts": 1, "next_at": 0}),
    )
    .await
    .unwrap();
    assert!(recovering().await);
    kubeify_db::backups::set_restore_run_state(
        &c.db.pool,
        r,
        &json!({"server_id": null, "kubernetes": null}),
    )
    .await
    .unwrap();
    assert!(recovering().await, "kept across a run-state write");
    let (status, reason) = deploy_reason().await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(reason.as_deref(), Some("restore_recovering"));
}
