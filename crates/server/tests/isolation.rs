//! Tenant isolation without Docker: managed-registry repositories a
//! resource may pull, shared variable groups a reference may reach, and
//! the atomic purge of deleted resources.
//!
//! A real kubeify-server and an enrolled agent identity (its agent never
//! runs) provide a server row to place resources on.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use kubeify_agent::config::Paths;
use kubeify_agent::mesh::NoMesh;
use kubeify_core::authz::BuiltinRole;
use kubeify_core::{OrgId, ResourceId};
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};

/// The managed registry's address in these tests (never contacted).
const REGISTRY: &str = "10.210.0.1:8447";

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
    owner: kubeify_db::tenancy::User,
    org: Uuid,
    server_id: String,
    _dir: tempfile::TempDir,
}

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
        ],
    )
    .await;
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

fn image_app(slug: &str, server: &str, image: &str) -> Value {
    json!({"name": slug, "slug": slug, "kind": "app", "placement": {"server_id": server},
           "spec": {"source": {"type": "image", "image": image}}})
}

fn repo(org: &str, resource: &str) -> String {
    kubeify_core::deploy::naming::registry_repository(
        Uuid::parse_str(org).unwrap(),
        Uuid::parse_str(resource).unwrap(),
        "",
    )
}

/// A resource may only pull its own repositories from the managed
/// registry: another org's, or another resource's in the same org (any
/// project), are refused when saved, when deployed, and by the deploy
/// job's pull-credential step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_registry_pulls_are_limited_to_own_repositories() {
    let c = setup().await;
    sqlx::query("UPDATE managed_registry SET address = $1")
        .bind(REGISTRY)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let api = Api::new(&c.s, Some(&c.owner));
    let org_a = c.org.to_string();
    let (_, env_a) = project(&api, &org_a, "Alpha").await;
    let (_, env_a2) = project(&api, &org_a, "Other").await;
    let org_b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, env_b) = project(&api, &org_b, "Bravo app").await;

    // org A's built app (its image would be pushed to its own repository).
    let victim = expect(
        &api.post(
            &format!("/api/v1/environments/{env_a}/resources"),
            image_app(
                "victim",
                &c.server_id,
                "mirror.gcr.io/library/nginx:1.29-alpine",
            ),
        )
        .await,
        201,
    );
    let victim_id = victim["id"].as_str().unwrap().to_owned();
    let stolen = format!("{REGISTRY}/{}:1", repo(&org_a, &victim_id));

    // Org B pointing at org A's repository: refused at save time.
    let refused = expect(
        &api.post(
            &format!("/api/v1/environments/{env_b}/resources"),
            image_app("thief", &c.server_id, &stolen),
        )
        .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"], "registry_repository_not_owned",
        "{refused}"
    );
    assert_eq!(refused["errors"][0]["field"], "spec/source/image");
    // Same org, another project: refused too.
    let refused = expect(
        &api.post(
            &format!("/api/v1/environments/{env_a2}/resources"),
            image_app("sibling", &c.server_id, &stolen),
        )
        .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"],
        "registry_repository_not_owned"
    );
    // An inline compose service pointing there: refused.
    let refused = expect(
        &api.post(
            &format!("/api/v1/environments/{env_b}/resources"),
            json!({"name": "stack", "slug": "stack", "kind": "app",
                   "placement": {"server_id": c.server_id},
                   "spec": {"source": {"type": "compose",
                            "inline": format!("services:\n  web:\n    image: {stolen}\n")}}}),
        )
        .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"],
        "registry_repository_not_owned"
    );
    assert_eq!(
        refused["errors"][0]["field"],
        "spec/source/inline/services/web/image"
    );
    // ... and on update.
    let thief = expect(
        &api.post(
            &format!("/api/v1/environments/{env_b}/resources"),
            image_app(
                "thief",
                &c.server_id,
                "mirror.gcr.io/library/nginx:1.29-alpine",
            ),
        )
        .await,
        201,
    );
    let thief_id = thief["id"].as_str().unwrap().to_owned();
    let refused = expect(
        &api.patch(
            &format!("/api/v1/resources/{thief_id}"),
            json!({"spec": {"source": {"type": "image", "image": stolen}}}),
        )
        .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"],
        "registry_repository_not_owned"
    );

    // A spec that got there some other way (written before this check):
    // the deploy request refuses it ...
    sqlx::query("UPDATE resources SET spec = jsonb_set(spec, '{source,image}', to_jsonb($1::text)) WHERE id = $2")
        .bind(&stolen)
        .bind(Uuid::parse_str(&thief_id).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    let refused = expect(
        &api.post(&format!("/api/v1/resources/{thief_id}/deploy"), json!({}))
            .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"],
        "registry_repository_not_owned"
    );
    // ... and the job's pull-credential step never mints a token for it.
    let thief_row = kubeify_db::deploy::get_resource(
        &c.db.pool,
        ResourceId::from_uuid(Uuid::parse_str(&thief_id).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let pinned = format!(
        "{REGISTRY}/{}@sha256:{}",
        repo(&org_a, &victim_id),
        "a".repeat(64)
    );
    let err = kubeify_server::deploy::build::pull_auth(c.s.state(), &thief_row, &pinned, None)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, kubeify_core::Error::InvalidInput(f) if f[0].code == "registry_repository_not_owned"),
        "{err:?}"
    );
    // Its own repositories (plain or per compose service) pass the scope
    // check; images outside the managed registry are not its business.
    let own_org = OrgId::from_uuid(Uuid::parse_str(&org_b).unwrap());
    for own in [
        format!("{REGISTRY}/{}:3", repo(&org_b, &thief_id)),
        format!("{REGISTRY}/{}-web:3", repo(&org_b, &thief_id)),
        "mirror.gcr.io/library/nginx:1.29-alpine".to_owned(),
    ] {
        kubeify_server::deploy::registry::check_pull_scope(
            c.s.state(),
            own_org,
            thief_row.id,
            &own,
            "image",
        )
        .await
        .unwrap();
    }
    c.s.shutdown().await;
}

fn role_id(r: BuiltinRole) -> String {
    r.id().to_string()
}

/// `${{ shared.GROUP.NAME }}` reaches only groups attached to the
/// resource, and authors cannot even write references to groups they may
/// not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_references_respect_group_permissions() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (p1, env1) = project(&owner, &org, "One").await;
    let maint_user = common::user(&c.db, "maint@example.com").await;
    expect(
        &owner
            .post(
                &format!("/api/v1/orgs/{org}/members"),
                json!({"user_id": maint_user.id, "role_id": role_id(BuiltinRole::Maintainer),
                       "project_id": p1}),
            )
            .await,
        201,
    );
    let maint = Api::new(&c.s, Some(&maint_user));
    // An org-level group a project-scoped maintainer cannot read.
    let group = expect(
        &owner
            .post(
                &format!("/api/v1/orgs/{org}/variable-groups"),
                json!({"name": "vault"}),
            )
            .await,
        201,
    );
    let group_id = group["id"].as_str().unwrap().to_owned();
    expect(
        &owner
            .post(
                &format!("/api/v1/variable-groups/{group_id}/variables"),
                json!({"name": "ROOT_PW", "value": "org-root-secret", "secret": true}),
            )
            .await,
        201,
    );
    expect(
        &maint
            .get(&format!("/api/v1/variable-groups/{group_id}"))
            .await,
        403,
    );
    let app = expect(
        &maint
            .post(
                &format!("/api/v1/environments/{env1}/resources"),
                image_app(
                    "app",
                    &c.server_id,
                    "mirror.gcr.io/library/nginx:1.29-alpine",
                ),
            )
            .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();

    // Writing the reference is refused: create, import and update.
    let refused = expect(
        &maint
            .post(
                &format!("/api/v1/resources/{rid}/variables"),
                json!({"name": "LEAK", "value": "${{ shared.vault.ROOT_PW }}"}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_group_forbidden");
    let refused = expect(
        &maint
            .post(
                &format!("/api/v1/environments/{env1}/variables/import"),
                json!({"dotenv": "OK=1\nLEAK=${{ shared.vault.ROOT_PW }}\n"}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_group_forbidden");
    assert_eq!(refused["errors"][0]["field"], "dotenv/1");
    let plain = expect(
        &maint
            .post(
                &format!("/api/v1/resources/{rid}/variables"),
                json!({"name": "LEAK", "value": "nothing"}),
            )
            .await,
        201,
    );
    let var_id = plain["items"][0]["id"].as_str().unwrap().to_owned();
    let refused = expect(
        &maint
            .patch(
                &format!("/api/v1/variables/{var_id}"),
                json!({"value": "${{ shared.vault.ROOT_PW }}"}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_group_forbidden");
    // Nor can they attach it.
    let refused = expect(
        &maint
            .put(
                &format!("/api/v1/resources/{rid}/variable-groups"),
                json!({"group_ids": [group_id]}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "group_forbidden");

    // A reference that exists anyway (written by someone who may read the
    // group) does not resolve while the group is not attached.
    let w = expect(
        &owner
            .patch(
                &format!("/api/v1/variables/{var_id}"),
                json!({"value": "${{ shared.vault.ROOT_PW }}"}),
            )
            .await,
        200,
    );
    assert!(
        w["warnings"].to_string().contains("attached"),
        "warned: {w}"
    );
    let resolved = expect(
        &maint
            .get(&format!("/api/v1/resources/{rid}/variables/resolved"))
            .await,
        200,
    );
    assert_eq!(
        resolved["errors"][0]["code"], "reference_group_not_attached",
        "{resolved}"
    );
    assert!(!resolved.to_string().contains("org-root-secret"));
    let refused = expect(
        &maint
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"], "reference_group_not_attached",
        "{refused}"
    );

    // Attached by someone who can read it, it works.
    expect(
        &owner
            .put(
                &format!("/api/v1/resources/{rid}/variable-groups"),
                json!({"group_ids": [group_id]}),
            )
            .await,
        200,
    );
    let resolved = expect(
        &owner
            .get(&format!("/api/v1/resources/{rid}/variables/resolved"))
            .await,
        200,
    );
    assert!(
        resolved["errors"].as_array().is_none_or(Vec::is_empty),
        "{resolved}"
    );
    let leak = resolved["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "LEAK")
        .unwrap()
        .clone();
    assert_eq!(leak["secret"], true, "secret taint: {leak}");
    // A readable project group the maintainer references directly works.
    let pg = expect(
        &maint
            .post(
                &format!("/api/v1/orgs/{org}/variable-groups"),
                json!({"name": "app-config", "project_id": p1}),
            )
            .await,
        201,
    );
    let pg_id = pg["id"].as_str().unwrap().to_owned();
    expect(
        &maint
            .post(
                &format!("/api/v1/variable-groups/{pg_id}/variables"),
                json!({"name": "MODE", "value": "fast"}),
            )
            .await,
        201,
    );
    expect(
        &maint
            .post(
                &format!("/api/v1/resources/{rid}/variables"),
                json!({"name": "M", "value": "${{ shared.app-config.MODE }}"}),
            )
            .await,
        201,
    );
    c.s.shutdown().await;
}

/// Purging a resource past its recovery window deletes the row, queues
/// its volume teardown and records the audit entry in one transaction: a
/// failure in between leaves the resource for the next run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn purge_is_atomic() {
    let c = setup().await;
    let api = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&api, &c.org.to_string(), "Purge").await;
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            image_app(
                "gone",
                &c.server_id,
                "mirror.gcr.io/library/nginx:1.29-alpine",
            ),
        )
        .await,
        201,
    );
    let rid = Uuid::parse_str(r["id"].as_str().unwrap()).unwrap();
    expect(
        &api.delete(
            &format!("/api/v1/resources/{rid}"),
            Some(json!({"confirm": "gone"})),
        )
        .await,
        200,
    );
    // Fail the step after the delete and the enqueue: the audit entry.
    sqlx::raw_sql(
        "CREATE FUNCTION fail_purge_audit() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'forced failure'; END $$;
         CREATE TRIGGER fail_purge_audit BEFORE INSERT ON audit_log
           FOR EACH ROW WHEN (NEW.action = 'resource.purge') EXECUTE FUNCTION fail_purge_audit();",
    )
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET purge_after = now() - interval '1 second' WHERE id = $1")
        .bind(rid)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let key = format!("teardown:{rid}:volumes");
    let state = (
        "SELECT count(*) FROM resources WHERE id = $1",
        "SELECT count(*) FROM jobs WHERE idempotency_key = $1",
    );
    assert!(
        kubeify_server::deploy::purge_due(c.s.state())
            .await
            .is_err()
    );
    let rows: i64 = sqlx::query_scalar(state.0)
        .bind(rid)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    let jobs: i64 = sqlx::query_scalar(state.1)
        .bind(&key)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!((rows, jobs), (1, 0), "nothing changed after the failure");

    sqlx::raw_sql("DROP TRIGGER fail_purge_audit ON audit_log; DROP FUNCTION fail_purge_audit();")
        .execute(&c.db.pool)
        .await
        .unwrap();
    kubeify_server::deploy::purge_due(c.s.state())
        .await
        .unwrap();
    let rows: i64 = sqlx::query_scalar(state.0)
        .bind(rid)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    let jobs: i64 = sqlx::query_scalar(state.1)
        .bind(&key)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'resource.purge' AND target_id = $1",
    )
    .bind(rid.to_string())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!((rows, jobs, audits), (0, 1, 1));
    c.s.shutdown().await;
}

/// Volume file contents never linger in finished agent commands, even when
/// the API request that should have cleared them never got to (a crash,
/// a dropped request): housekeeping sweeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leftover_volume_file_contents_are_swept() {
    let c = setup().await;
    let server = Uuid::parse_str(&c.server_id).unwrap();
    let (done, open, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    for (id, kind, state) in [
        (done, "docker_volume_files", "succeeded"),
        (open, "docker_volume_files", "running"),
        (other, "docker_status", "succeeded"),
    ] {
        sqlx::query(
            "INSERT INTO agent_commands (id, server_id, kind, payload, state, deliver_by, result)
             VALUES ($1, $2, $3, 'file-contents'::bytea, $4, now(), 'result-bytes'::bytea)",
        )
        .bind(id)
        .bind(server)
        .bind(kind)
        .bind(state)
        .execute(&c.db.pool)
        .await
        .unwrap();
    }
    kubeify_server::deploy::housekeeping(c.s.state())
        .await
        .unwrap();
    let row = |id: Uuid| {
        let pool = c.db.pool.clone();
        async move {
            sqlx::query_as::<_, (i32, bool)>(
                "SELECT octet_length(payload), result IS NULL FROM agent_commands WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(row(done).await, (0, true), "finished file command cleared");
    assert_eq!(row(open).await, (13, false), "a running one is left alone");
    assert_eq!(
        row(other).await,
        (13, false),
        "other commands are left alone"
    );
    c.s.shutdown().await;
}

/// Git and registry hosts given as loopback, link-local or metadata
/// addresses are refused when saved; ordinary LAN hosts are fine. (Names
/// are checked by the agent when it resolves them; see the agent's tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_git_and_registry_hosts_are_refused() {
    let c = setup().await;
    let api = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (_, env) = project(&api, &org, "Hosts").await;
    let git = |slug: &str, url: &str| {
        json!({"name": slug, "slug": slug, "kind": "app", "placement": {"server_id": c.server_id},
               "spec": {"source": {"type": "git", "url": url}}})
    };
    for (slug, url) in [
        ("loop", "ssh://git@127.0.0.1:22/app.git"),
        ("meta", "https://169.254.169.254/app.git"),
        ("six", "ssh://git@[::1]/app.git"),
    ] {
        let r = expect(
            &api.post(
                &format!("/api/v1/environments/{env}/resources"),
                git(slug, url),
            )
            .await,
            422,
        );
        assert_eq!(r["errors"][0]["code"], "host_not_allowed", "{url}: {r}");
        assert_eq!(r["errors"][0]["field"], "spec/source/url");
    }
    expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            git("lan", "ssh://git@10.0.0.5/app.git"),
        )
        .await,
        201,
    );
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            image_app("img", &c.server_id, "169.254.169.254:5000/x/y:1"),
        )
        .await,
        422,
    );
    assert_eq!(r["errors"][0]["code"], "host_not_allowed", "{r}");
    let r = expect(
        &api.put(
            &format!("/api/v1/orgs/{org}/registry"),
            json!({"mode": "external", "external_url": "127.0.0.1:5000/acme",
                   "external_username": "u", "external_password": "p"}),
        )
        .await,
        422,
    );
    assert_eq!(r["errors"][0]["code"], "host_not_allowed", "{r}");
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org}/registry"),
            json!({"mode": "external", "external_url": "registry.example.com/acme",
                   "external_username": "u", "external_password": "p"}),
        )
        .await,
        200,
    );
    c.s.shutdown().await;
}
