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

use common::ports::free_port;
use common::{Api, expect};

/// The managed registry's address in these tests (never contacted).
const REGISTRY: &str = "10.210.0.1:8447";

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
    setup_with(&[]).await
}

async fn setup_with(extra: &[(&str, &str)]) -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let enroll = free_port();
    let enroll_listen = format!("127.0.0.1:{enroll}");
    let mut overrides = vec![
        ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll_listen.as_str()),
        ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll_listen.as_str()),
    ];
    overrides.extend_from_slice(extra);
    let s = common::start_with_key(&db, &common::master_key(), &overrides).await;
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
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": maint_user.id, "role_id": role_id(BuiltinRole::Maintainer),
                       "project_id": p1}),
    )
    .await;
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
        w["warnings"]
            .to_string()
            .contains("attach the shared group “vault”"),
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

/// `${{ RESOURCE.NAME }}` reaches another resource's variables only with
/// the author's (or the deploy initiator's) `env:read`, and its secrets
/// only with `env:read_secret`: refused at write time and again at deploy
/// time once the author lost access.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resource_references_respect_secret_permissions() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (p1, env1) = project(&owner, &org, "Refs").await;
    // A config editor: may read and write variables, deploy, but not read
    // secrets.
    let role = expect(
        &owner
            .post(
                &format!("/api/v1/orgs/{org}/roles"),
                json!({"name": "Config Editor", "permissions": [
                    "org:read", "project:read", "resource:read", "env:read", "env:write",
                    "deploy:create"]}),
            )
            .await,
        201,
    );
    let editor_user = common::user(&c.db, "editor@example.com").await;
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": editor_user.id, "role_id": role["id"], "project_id": p1}),
    )
    .await;
    let editor = Api::new(&c.s, Some(&editor_user));
    let mk = |slug: &str| {
        image_app(
            slug,
            &c.server_id,
            "mirror.gcr.io/library/nginx:1.29-alpine",
        )
    };
    let db_res = expect(
        &owner
            .post(&format!("/api/v1/environments/{env1}/resources"), mk("db"))
            .await,
        201,
    );
    let db_id = db_res["id"].as_str().unwrap().to_owned();
    let web = expect(
        &owner
            .post(&format!("/api/v1/environments/{env1}/resources"), mk("web"))
            .await,
        201,
    );
    let web_id = web["id"].as_str().unwrap().to_owned();
    // A secret too short to be masked in logs is accepted with a warning.
    let short = expect(
        &owner
            .post(
                &format!("/api/v1/resources/{db_id}/variables"),
                json!({"name": "PIN", "value": "123", "secret": true}),
            )
            .await,
        201,
    );
    assert!(
        short["warnings"].to_string().contains("Kubeify can’t hide"),
        "{short}"
    );
    for (name, value, secret) in [("PASSWORD", "db-root-secret", true), ("USER", "app", false)] {
        expect(
            &owner
                .post(
                    &format!("/api/v1/resources/{db_id}/variables"),
                    json!({"name": name, "value": value, "secret": secret}),
                )
                .await,
            201,
        );
    }

    // Write time: create, import (resource and environment) and update.
    let refused = expect(
        &editor
            .post(
                &format!("/api/v1/resources/{web_id}/variables"),
                json!({"name": "LEAK", "value": "pw=${{ db.PASSWORD }}"}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_resource_forbidden");
    let refused = expect(
        &editor
            .post(
                &format!("/api/v1/environments/{env1}/variables/import"),
                json!({"dotenv": "OK=1\nLEAK=${{ db.PASSWORD }}\n"}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_resource_forbidden");
    assert_eq!(refused["errors"][0]["field"], "dotenv/1");
    // Non-secret values and built-ins are fine.
    expect(
        &editor
            .post(
                &format!("/api/v1/resources/{web_id}/variables"),
                json!({"name": "DB_USER", "value": "${{ db.USER }}@${{ db.KUBEIFY_HOSTNAME }}"}),
            )
            .await,
        201,
    );
    // The owner may wire the secret in; the editor may not take over the
    // definition (becoming its author) even by changing a flag.
    let owned = expect(
        &owner
            .post(
                &format!("/api/v1/resources/{web_id}/variables"),
                json!({"name": "DB_PW", "value": "${{ db.PASSWORD }}"}),
            )
            .await,
        201,
    );
    let owned_id = owned["items"][0]["id"].as_str().unwrap().to_owned();
    let refused = expect(
        &editor
            .patch(
                &format!("/api/v1/variables/{owned_id}"),
                json!({"build": true}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_resource_forbidden");

    // Deploy time: the owner's definition resolves with the owner's access,
    // so the editor's deploy works (the value stays masked for them).
    let resolved = expect(
        &editor
            .get(&format!("/api/v1/resources/{web_id}/variables/resolved"))
            .await,
        200,
    );
    assert!(
        !resolved.to_string().contains("db-root-secret"),
        "{resolved}"
    );
    expect(
        &editor
            .post(&format!("/api/v1/resources/{web_id}/deploy"), json!({}))
            .await,
        202,
    );

    // A maintainer writes a reference, then loses access: deploys started
    // by someone who cannot read db's secrets fail.
    let m_user = common::user(&c.db, "maint2@example.com").await;
    let membership = common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": m_user.id, "role_id": role_id(BuiltinRole::Maintainer),
                       "project_id": p1}),
    )
    .await;
    let maint = Api::new(&c.s, Some(&m_user));
    let worker_res = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env1}/resources"),
                mk("worker"),
            )
            .await,
        201,
    );
    let api_id = worker_res["id"].as_str().unwrap().to_owned();
    expect(
        &maint
            .post(
                &format!("/api/v1/resources/{api_id}/variables"),
                json!({"name": "PW", "value": "${{ db.PASSWORD }}"}),
            )
            .await,
        201,
    );
    let membership_id = membership["id"].as_str().unwrap().to_owned();
    expect(
        &owner
            .delete(&format!("/api/v1/memberships/{membership_id}"), None)
            .await,
        204,
    );
    let refused = expect(
        &editor
            .post(&format!("/api/v1/resources/{api_id}/deploy"), json!({}))
            .await,
        422,
    );
    assert_eq!(
        refused["errors"][0]["code"], "reference_resource_forbidden",
        "{refused}"
    );
    assert!(!refused.to_string().contains("db-root-secret"));
    // Someone who may read db's secrets can deploy it.
    expect(
        &owner
            .post(&format!("/api/v1/resources/{api_id}/deploy"), json!({}))
            .await,
        202,
    );
    c.s.shutdown().await;
}

/// Counts audit entries with `action` (straight from the database).
async fn audit_count(db: &TestDatabase, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

/// Ends a deployment the (never running) agent would have finished.
async fn finish_deployments(db: &TestDatabase, resource: &str) {
    sqlx::query(
        "UPDATE deployments SET state = 'failed', finished_at = now()
          WHERE resource_id = $1 AND state NOT IN ('succeeded', 'failed', 'cancelled')",
    )
    .bind(Uuid::parse_str(resource).unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
}

/// Publishing a database only sticks when its deploy starts (or waits for
/// approval): a deploy in flight (409) or a refusal (freeze) leaves it
/// private, with no audit entry; two concurrent deploys → one 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_exposure_needs_a_started_deploy() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Expose").await;
    let pg = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "Main", "slug": "main", "engine": "postgres",
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    );
    let pg_id = pg["id"].as_str().unwrap().to_owned();
    let exposure = format!("/api/v1/databases/{pg_id}/exposure");
    let publish = json!({"public": true, "confirm": "main"});
    let is_public = || async {
        expect(&owner.get(&format!("/api/v1/databases/{pg_id}")).await, 200)["public"]
            .as_bool()
            .unwrap()
    };
    // The create's deployment is still in flight (no agent runs here).
    let refused = expect(&owner.put(&exposure, publish.clone()).await, 409);
    assert!(
        refused["detail"].as_str().unwrap().contains("still"),
        "{refused}"
    );
    assert!(!is_public().await);
    assert_eq!(audit_count(&c.db, "database.expose").await, 0);

    // Two concurrent deploys: exactly one starts.
    finish_deployments(&c.db, &pg_id).await;
    let deploy = format!("/api/v1/resources/{pg_id}/deploy");
    let (a, b) = tokio::join!(
        owner.post(&deploy, json!({})),
        owner.post(&deploy, json!({}))
    );
    let mut codes = [a.0.as_u16(), b.0.as_u16()];
    codes.sort_unstable();
    assert_eq!(codes, [202, 409], "{a:?} {b:?}");
    finish_deployments(&c.db, &pg_id).await;

    // Two concurrent exposure changes: one applies with its deploy, the
    // other is refused and changes nothing; what is stored matches the
    // deploy that started.
    let unpublish = json!({"public": false});
    let (a, b) = tokio::join!(
        owner.put(&exposure, publish.clone()),
        owner.put(&exposure, unpublish.clone())
    );
    let mut codes = [a.0.as_u16(), b.0.as_u16()];
    codes.sort_unstable();
    assert_eq!(codes, [200, 409], "{a:?} {b:?}");
    let published_won = a.0.as_u16() == 200;
    assert_eq!(is_public().await, published_won);
    let (spec, deployed): (Value, Value) = sqlx::query_as(
        "SELECT r.spec, d.config FROM resources r JOIN deployments d ON d.resource_id = r.id
          WHERE r.id = $1 ORDER BY d.created_at DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(&pg_id).unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    let published = |v: &Value| {
        v["ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| !p["publish"].is_null())
    };
    assert_eq!(published(&spec), published_won, "{spec}");
    assert_eq!(published(&deployed["spec"]), published_won, "{deployed}");
    // The host port allocated with the change is in the deployment's
    // snapshot (what the rollout publishes).
    let host_ports = |cfg: &Value| {
        cfg["ports"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["host_port"].as_i64().is_some_and(|h| h > 0))
            .count()
    };
    assert_eq!(host_ports(&deployed) > 0, published_won, "{deployed}");
    finish_deployments(&c.db, &pg_id).await;
    if published_won {
        expect(&owner.put(&exposure, unpublish).await, 200);
        finish_deployments(&c.db, &pg_id).await;
    }
    let expose_audits = audit_count(&c.db, "database.expose").await;

    // A freeze window refuses the deploy: the change is undone.
    let now = time::OffsetDateTime::now_utc();
    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let w = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/freeze-windows"),
                json!({"name": "Freeze", "schedule": {"kind": "one_off",
                       "starts_at": fmt(now - time::Duration::hours(1)),
                       "ends_at": fmt(now + time::Duration::hours(1))}}),
            )
            .await,
        201,
    );
    let frozen = expect(&owner.put(&exposure, publish.clone()).await, 412);
    assert_eq!(frozen["reason"], "frozen");
    assert!(!is_public().await, "exposure rolled back");
    let view = expect(&owner.get(&format!("/api/v1/databases/{pg_id}")).await, 200);
    assert!(view["connection"]["public_url"].is_null(), "{view}");
    let ports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM port_allocations WHERE resource_id = $1")
            .bind(Uuid::parse_str(&pg_id).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(ports, 0, "the published port is released again");
    assert_eq!(audit_count(&c.db, "database.expose").await, expose_audits);
    expect(
        &owner
            .delete(
                &format!("/api/v1/freeze-windows/{}", w["id"].as_str().unwrap()),
                None,
            )
            .await,
        204,
    );

    // Protected environment: published, with a deployment request.
    expect(
        &owner
            .put(
                &format!("/api/v1/environments/{env}/protection"),
                json!({"protected": true, "required_approvals": 1}),
            )
            .await,
        200,
    );
    // The change waits with the request: nothing is published (and nothing
    // audited as exposed) until the request is dispatched.
    let ok = expect(&owner.put(&exposure, publish.clone()).await, 200);
    assert!(ok["deployment_id"].is_null(), "{ok}");
    let req = ok["deployment_request_id"].as_str().unwrap().to_owned();
    assert!(!is_public().await, "published before approval");
    assert_eq!(audit_count(&c.db, "database.expose").await, expose_audits);
    let pending: Value =
        sqlx::query_scalar("SELECT pending_exposure FROM deployment_requests WHERE id = $1")
            .bind(Uuid::parse_str(&req).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(pending["public"], true);
    // Cancelled: still private.
    expect(
        &owner
            .post(
                &format!("/api/v1/deployment-requests/{req}/cancel"),
                json!({"reason": "not now"}),
            )
            .await,
        200,
    );
    assert!(!is_public().await);
    // Approved and dispatched: applied with its deployment, then audited.
    let ok = expect(&owner.put(&exposure, publish).await, 200);
    let req = Uuid::parse_str(ok["deployment_request_id"].as_str().unwrap()).unwrap();
    assert!(!is_public().await);
    sqlx::query(
        "UPDATE deployment_requests SET state = 'approved', decided_at = now() WHERE id = $1",
    )
    .bind(req)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let d = kubeify_server::deploy::controls::requests::dispatch(c.s.state(), req, None)
        .await
        .unwrap();
    assert!(d.is_some(), "dispatched");
    assert!(is_public().await);
    let cfg: Value = sqlx::query_scalar("SELECT config FROM deployments WHERE id = $1")
        .bind(d.unwrap().as_uuid())
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(host_ports(&cfg), 1, "{cfg}");
    assert_eq!(
        audit_count(&c.db, "database.expose").await,
        expose_audits + 1
    );
    c.s.shutdown().await;
}

/// Marks the resource's latest deployment succeeded and current (the agent
/// never runs here); returns its ID.
async fn succeed_latest(db: &TestDatabase, resource: &str) -> Uuid {
    let rid = Uuid::parse_str(resource).unwrap();
    let id: Uuid = sqlx::query_scalar(
        "UPDATE deployments SET state = 'succeeded', finished_at = now()
          WHERE id = (SELECT id FROM deployments WHERE resource_id = $1
                      ORDER BY created_at DESC LIMIT 1)
          RETURNING id",
    )
    .bind(rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE resources SET current_deployment_id = $2, desired_state = 'running' WHERE id = $1",
    )
    .bind(rid)
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn request_state(db: &TestDatabase, id: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT state, error_code FROM deployment_requests WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn deployment_count(db: &TestDatabase, resource: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM deployments WHERE resource_id = $1")
        .bind(Uuid::parse_str(resource).unwrap())
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn approve_sql(db: &TestDatabase, id: Uuid) {
    sqlx::query(
        "UPDATE deployment_requests SET state = 'approved', decided_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// Approved requests never start after a cancel or supersede that won the
/// race, against a release that changed since (stale), or from a source
/// that is no longer allowed; an emergency rollback supersedes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn approved_requests_dispatch_only_when_still_valid() {
    use kubeify_server::deploy::controls::requests::dispatch;
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Dispatch").await;
    let app = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/resources"),
                image_app(
                    "svc",
                    &c.server_id,
                    "mirror.gcr.io/library/nginx:1.29-alpine",
                ),
            )
            .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    let deploy = format!("/api/v1/resources/{rid}/deploy");
    // Two releases with different configurations.
    expect(&owner.post(&deploy, json!({})).await, 202);
    let r1 = succeed_latest(&c.db, &rid).await;
    expect(
        &owner
            .post(
                &format!("/api/v1/resources/{rid}/variables"),
                json!({"name": "MODE", "value": "two"}),
            )
            .await,
        201,
    );
    expect(&owner.post(&deploy, json!({})).await, 202);
    let r2 = succeed_latest(&c.db, &rid).await;
    expect(
        &owner
            .put(
                &format!("/api/v1/environments/{env}/protection"),
                json!({"protected": true, "required_approvals": 1, "supersede_pending": false}),
            )
            .await,
        200,
    );
    let request = || async {
        let q = expect(&owner.post(&deploy, json!({})).await, 201);
        Uuid::parse_str(q["id"].as_str().unwrap()).unwrap()
    };

    // A cancel (or supersede) commits while the dispatch waits for the
    // request's lock: nothing starts.
    for end in ["cancelled", "superseded"] {
        let q = request().await;
        approve_sql(&c.db, q).await;
        let before = deployment_count(&c.db, &rid).await;
        let mut tx = c.db.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM deployment_requests WHERE id = $1 FOR UPDATE")
            .bind(q)
            .execute(&mut *tx)
            .await
            .unwrap();
        let st = c.s.state().clone();
        let h = tokio::spawn(async move { dispatch(&st, q, None).await });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sqlx::query("UPDATE deployment_requests SET state = $2 WHERE id = $1")
            .bind(q)
            .bind(end)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(h.await.unwrap().unwrap(), None, "{end}");
        assert_eq!(deployment_count(&c.db, &rid).await, before, "{end}");
        assert_eq!(request_state(&c.db, q).await.0, end);
    }

    // An emergency rollback supersedes waiting requests.
    let q = request().await;
    approve_sql(&c.db, q).await;
    let rb = expect(
        &owner
            .post(
                &format!("/api/v1/resources/{rid}/rollback"),
                json!({"deployment_id": r1, "emergency": true, "reason": "incident"}),
            )
            .await,
        202,
    );
    assert_eq!(request_state(&c.db, q).await.0, "superseded");
    assert_eq!(dispatch(c.s.state(), q, None).await.unwrap(), None);
    let rb_id = succeed_latest(&c.db, &rid).await;
    assert_eq!(rb_id.to_string(), rb["id"].as_str().unwrap());

    // Approved against the rollback, but the running release changed
    // since: stale, never started.
    let q = request().await;
    approve_sql(&c.db, q).await;
    sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
        .bind(Uuid::parse_str(&rid).unwrap())
        .bind(r2)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let before = deployment_count(&c.db, &rid).await;
    assert_eq!(dispatch(c.s.state(), q, None).await.unwrap(), None);
    assert_eq!(
        request_state(&c.db, q).await,
        ("stale".to_owned(), Some("base_changed".to_owned()))
    );
    assert_eq!(deployment_count(&c.db, &rid).await, before);
    assert_eq!(audit_count(&c.db, "deployment_request.stale").await, 1);

    // Allowed sources tightened after approval: refused at dispatch.
    let q = request().await;
    approve_sql(&c.db, q).await;
    expect(
        &owner
            .put(
                &format!("/api/v1/environments/{env}/allowed-sources"),
                json!({"restrict_images": true, "images": ["ghcr.io/acme/*"]}),
            )
            .await,
        200,
    );
    assert_eq!(dispatch(c.s.state(), q, None).await.unwrap(), None);
    assert_eq!(
        request_state(&c.db, q).await,
        ("failed".to_owned(), Some("source_not_allowed".to_owned()))
    );
    assert_eq!(deployment_count(&c.db, &rid).await, before);
    c.s.shutdown().await;
}

/// Restart never runs a stopped resource (and counts against quotas);
/// nothing deploys into a deleted environment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_needs_a_running_resource_and_its_quota() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (pid, env) = project(&owner, &c.org.to_string(), "Restart").await;
    let app = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/resources"),
                image_app(
                    "web",
                    &c.server_id,
                    "mirror.gcr.io/library/nginx:1.29-alpine",
                ),
            )
            .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    expect(
        &owner
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    succeed_latest(&c.db, &rid).await;
    let restart = format!("/api/v1/resources/{rid}/restart");
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1")
        .bind(Uuid::parse_str(&rid).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    let before = deployment_count(&c.db, &rid).await;
    let stopped = expect(&owner.post(&restart, json!({})).await, 409);
    assert_eq!(stopped["reason"], "resource_stopped", "{stopped}");
    assert_eq!(deployment_count(&c.db, &rid).await, before);
    // Running, but a replica quota was lowered meanwhile: refused.
    sqlx::query("UPDATE resources SET desired_state = 'running' WHERE id = $1")
        .bind(Uuid::parse_str(&rid).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    expect(
        &owner
            .put(
                &format!("/api/v1/projects/{pid}/quota"),
                json!({"max_replicas": 0}),
            )
            .await,
        200,
    );
    let quota = expect(&owner.post(&restart, json!({})).await, 403);
    assert_eq!(quota["reason"], "quota_exceeded", "{quota}");
    expect(
        &owner
            .put(&format!("/api/v1/projects/{pid}/quota"), json!({}))
            .await,
        200,
    );
    expect(&owner.post(&restart, json!({})).await, 202);
    finish_deployments(&c.db, &rid).await;
    // A deleted environment takes no deploys (even from a stale view).
    sqlx::query("UPDATE environments SET deleted_at = now(), purge_after = now() + interval '7 days' WHERE id = $1")
        .bind(Uuid::parse_str(&env).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    let before = deployment_count(&c.db, &rid).await;
    let (code, _) = owner
        .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
        .await;
    assert!(code.as_u16() == 404 || code.as_u16() == 409, "{code}");
    assert_eq!(deployment_count(&c.db, &rid).await, before);
    c.s.shutdown().await;
}

/// A project override that says nothing is not stored, so an org that
/// tightens later wins; a loosening applies only with an org-level
/// approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn org_tightening_beats_unapproved_project_loosening() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (pid, _) = project(&owner, &c.org.to_string(), "Policy").await;
    let org_policy = format!("/api/v1/orgs/{}/runtime-policy", c.org);
    let project_policy = format!("/api/v1/projects/{pid}/runtime-policy");
    let base = expect(&owner.get(&org_policy).await, 200);
    assert_eq!(base["block_root_user"], false);
    let saved = expect(
        &owner
            .put(&project_policy, json!({"block_root_user": false}))
            .await,
        200,
    );
    assert!(saved["overrides"]["block_root_user"].is_null(), "{saved}");
    let mut strict = base.clone();
    strict["block_root_user"] = json!(true);
    expect(&owner.put(&org_policy, strict).await, 200);
    let v = expect(&owner.get(&project_policy).await, 200);
    assert_eq!(v["effective"]["block_root_user"], true, "{v}");
    // An override stored without an approval (e.g. before this rule): the
    // org's toggle wins and the view says so.
    sqlx::query(
        "UPDATE project_runtime_policies SET block_root_user = false WHERE project_id = $1",
    )
    .bind(Uuid::parse_str(&pid).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let v = expect(&owner.get(&project_policy).await, 200);
    assert_eq!(v["effective"]["block_root_user"], true, "{v}");
    assert_eq!(v["unapproved"], json!(["block_root_user"]), "{v}");
    // Saved by someone with settings:manage at the org: approved, applies.
    let v = expect(
        &owner
            .put(&project_policy, json!({"block_root_user": false}))
            .await,
        200,
    );
    assert_eq!(v["effective"]["block_root_user"], false, "{v}");
    assert_eq!(v["approvals"][0]["rule"], "block_root_user", "{v}");
    assert!(v["unapproved"].as_array().unwrap().is_empty());
    c.s.shutdown().await;
}

/// Registry hosts in brackets (IPv6 literals) are checked like any other:
/// loopback, cloud metadata and mapped/compatible IPv4 forms are refused
/// at save, for single images and compose services.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bracketed_ipv6_registries_are_checked() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Hosts").await;
    let create = format!("/api/v1/environments/{env}/resources");
    for (i, image) in [
        "[::1]:5000/x:1",
        "[fd00:ec2::254]:5000/x:1",
        "[fd20:ce::254]/x:1",
        "[::ffff:169.254.169.254]:80/x:1",
    ]
    .iter()
    .enumerate()
    {
        let e = expect(
            &owner
                .post(&create, image_app(&format!("img{i}"), &c.server_id, image))
                .await,
            422,
        );
        assert_eq!(e["errors"][0]["code"], "host_not_allowed", "{image}: {e}");
        let compose = expect(
            &owner
                .post(
                    &create,
                    json!({"name": format!("stack{i}"), "slug": format!("stack{i}"), "kind": "app",
                           "placement": {"server_id": c.server_id},
                           "spec": {"source": {"type": "compose",
                                    "inline": format!("services:\n  web:\n    image: \"{image}\"\n")}}}),
                )
                .await,
            422,
        );
        assert_eq!(
            compose["errors"][0]["code"], "host_not_allowed",
            "{image}: {compose}"
        );
    }
    c.s.shutdown().await;
}

/// A compose stack's published ports skip ports the server's agent
/// reports as listening on the host (like single-container resources).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compose_ports_skip_host_listeners() {
    let c = setup().await;
    let api = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&api, &c.org.to_string(), "Ports").await;
    let stack = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "stack", "slug": "stack", "kind": "app",
                   "placement": {"server_id": c.server_id},
                   "spec": {"source": {"type": "compose", "inline":
                       "services:\n  web:\n    image: mirror.gcr.io/library/nginx:1.29-alpine\n"}}}),
        )
        .await,
        201,
    );
    let server = Uuid::parse_str(&c.server_id).unwrap();
    let (start, _): (i32, i32) =
        sqlx::query_as("SELECT port_range_start, port_range_end FROM servers WHERE id = $1")
            .bind(server)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    // Something outside Kubeify listens on the first two ports of the range.
    sqlx::query(
        "UPDATE servers SET facts = jsonb_set(coalesce(facts, '{}'::jsonb), '{listening_ports}', $2)
          WHERE id = $1",
    )
    .bind(server)
    .bind(json!([{"port": start, "protocol": "tcp"}, {"port": start + 1, "protocol": "tcp"}]))
    .execute(&c.db.pool)
    .await
    .unwrap();
    let state = c.s.state();
    let resource = kubeify_db::deploy::get_resource(
        &state.pool,
        ResourceId::from_uuid(Uuid::parse_str(stack["id"].as_str().unwrap()).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let services = |host: Value| {
        vec![json!({"name": "web", "spec": {"ports": [
            {"container_port": 80, "publish": {"host_port": host}}]}})]
    };
    let server_id = kubeify_core::ServerId::from_uuid(server);
    // Explicitly asking for a listening port is refused.
    let refused = kubeify_server::deploy::build::sync_compose_ports(
        state,
        &resource,
        server_id,
        &services(json!(start)),
    )
    .await
    .unwrap();
    assert!(
        refused
            .as_ref()
            .is_err_and(|m| m.contains("already in use")),
        "{refused:?}"
    );
    // An automatic one skips them.
    kubeify_server::deploy::build::sync_compose_ports(
        state,
        &resource,
        server_id,
        &services(Value::Null),
    )
    .await
    .unwrap()
    .unwrap();
    let ports = kubeify_db::builds::component_ports(&state.pool, resource.id)
        .await
        .unwrap();
    assert_eq!(ports.len(), 1, "{ports:?}");
    assert_eq!(ports[0].host_port, start + 2, "{ports:?}");
    // Its own port is not "in use" when the stack deploys again.
    sqlx::query(
        "UPDATE servers SET facts = jsonb_set(facts, '{listening_ports}', $2) WHERE id = $1",
    )
    .bind(server)
    .bind(json!([{"port": start + 2, "protocol": "tcp"}]))
    .execute(&c.db.pool)
    .await
    .unwrap();
    kubeify_server::deploy::build::sync_compose_ports(
        state,
        &resource,
        server_id,
        &services(Value::Null),
    )
    .await
    .unwrap()
    .unwrap();
    c.s.shutdown().await;
}

/// Every service image of an inline compose file goes through the same
/// registry host check as an image source.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compose_images_on_internal_registries_are_refused() {
    let c = setup().await;
    let api = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&api, &c.org.to_string(), "Compose hosts").await;
    // The mesh overlay is one of Kubeify's private networks.
    let n = sqlx::query("UPDATE mesh_settings SET overlay_cidr = '10.0.0.0/24'")
        .execute(&c.db.pool)
        .await
        .unwrap()
        .rows_affected();
    if n == 0 {
        sqlx::query("INSERT INTO mesh_settings (overlay_cidr) VALUES ('10.0.0.0/24')")
            .execute(&c.db.pool)
            .await
            .unwrap();
    }
    let compose = |slug: &str, image: &str| {
        json!({"name": slug, "slug": slug, "kind": "app", "placement": {"server_id": c.server_id},
               "spec": {"source": {"type": "compose", "inline": format!(
                   "services:\n  ok:\n    image: mirror.gcr.io/library/nginx:1.29-alpine\n  bad:\n    image: {image}\n")}}})
    };
    for (slug, image) in [
        ("meta", "169.254.169.254/x"),
        ("mesh", "10.0.0.5:5000/x"),
        ("loop", "127.0.0.1:5000/x:1"),
    ] {
        let r = expect(
            &api.post(
                &format!("/api/v1/environments/{env}/resources"),
                compose(slug, image),
            )
            .await,
            422,
        );
        assert_eq!(r["errors"][0]["code"], "host_not_allowed", "{image}: {r}");
        assert_eq!(
            r["errors"][0]["field"], "spec/source/inline/services/bad/image",
            "{r}"
        );
    }
    // An ordinary LAN registry outside Kubeify's networks is fine.
    let lan = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            compose("lan", "192.168.1.20:5000/x:1"),
        )
        .await,
        201,
    );
    // The dry run lists the stack's services (nothing deployed yet).
    let preview = expect(
        &api.get(&format!(
            "/api/v1/resources/{}/deploy/preview",
            lan["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    let services = preview["diff"]["compose"].as_array().unwrap();
    assert_eq!(services.len(), 2, "{preview}");
    let bad = services.iter().find(|s| s["name"] == "bad").unwrap();
    assert_eq!(bad["change"], "added");
    assert_eq!(bad["fields"]["image"], "192.168.1.20:5000/x:1");
    c.s.shutdown().await;
}

/// The per-user terminal session limit holds under concurrent opens (the
/// count and the insert are serialized per user).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_session_limit_is_atomic() {
    use argon2::PasswordHasher as _;
    let c = setup().await;
    const PW: &str = "correct horse battery staple";
    let salt = argon2::password_hash::SaltString::encode_b64(b"kubeify-test-salt").unwrap();
    let hash = argon2::Argon2::default()
        .hash_password(PW.as_bytes(), &salt)
        .unwrap()
        .to_string();
    kubeify_db::auth::set_password_hash(&c.db.pool, c.owner.id, &hash)
        .await
        .unwrap();
    // Separate sign-ins (a browser session's own requests are serialized).
    let mut browsers = Vec::new();
    for _ in 0..6 {
        let b = common::auth::Browser::new(c.s.local_addr());
        b.post(
            "/api/v1/auth/login",
            json!({"email": "owner@example.com", "password": PW}),
        )
        .await
        .expect(200);
        browsers.push(b);
    }
    // Widen the window between the count and the commit: every insert
    // waits a little (test database only).
    sqlx::raw_sql(
        "CREATE FUNCTION slow_insert() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$;
         CREATE TRIGGER slow_insert BEFORE INSERT ON terminal_sessions
           FOR EACH ROW EXECUTE FUNCTION slow_insert();",
    )
    .execute(&c.db.pool)
    .await
    .unwrap();
    let tickets = format!("/api/v1/servers/{}/host-shell/tickets", c.server_id);
    let replies = futures::future::join_all(
        browsers
            .iter()
            .chain(browsers.iter())
            .map(|b| b.post(&tickets, json!({}))),
    )
    .await;
    let mut codes: Vec<u16> = replies.iter().map(|r| r.status.as_u16()).collect();
    codes.sort_unstable();
    let created = codes.iter().filter(|c| **c == 201).count();
    assert_eq!(
        created,
        usize::try_from(kubeify_server::ops::terminal::MAX_SESSIONS_PER_USER).unwrap(),
        "{codes:?}"
    );
    assert!(codes.iter().all(|c| *c == 201 || *c == 429), "{codes:?}");
    c.s.shutdown().await;
}

/// Rollback is offered (and accepted) only for releases whose images are
/// still kept: outside `keep_images`, a release built into the managed
/// registry is retired; one pulled from elsewhere can be pulled again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_to_a_retired_image_is_refused() {
    let c = setup().await;
    sqlx::query("UPDATE managed_registry SET address = $1")
        .bind(REGISTRY)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let api = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&api, &c.org.to_string(), "Retention").await;
    let mut body = image_app(
        "keep",
        &c.server_id,
        "mirror.gcr.io/library/nginx:1.29-alpine",
    );
    body["spec"]["keep_images"] = json!(1);
    let r = expect(
        &api.post(&format!("/api/v1/environments/{env}/resources"), body)
            .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    let managed = |n: u8| {
        format!(
            "{REGISTRY}/{}@sha256:{}",
            repo(&c.org.to_string(), &rid),
            format!("{n:x}").repeat(64)
        )
    };
    let external = "mirror.gcr.io/library/nginx@sha256:".to_owned() + &"e".repeat(64);
    // Three releases: #1 managed, #2 external, #3 managed (current).
    let mut ids = Vec::new();
    for digest in [managed(1), external.clone(), managed(3)] {
        let d = expect(
            &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
                .await,
            202,
        );
        let id = Uuid::parse_str(d["id"].as_str().unwrap()).unwrap();
        sqlx::query(
            "UPDATE deployments SET state = 'succeeded', image_digest = $2, finished_at = now()
              WHERE id = $1",
        )
        .bind(id)
        .bind(&digest)
        .execute(&c.db.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
            .bind(Uuid::parse_str(&rid).unwrap())
            .bind(id)
            .execute(&c.db.pool)
            .await
            .unwrap();
        ids.push(id.to_string());
    }
    let list = expect(
        &api.get(&format!("/api/v1/resources/{rid}/deployments"))
            .await,
        200,
    );
    let avail = |id: &str| {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id)
            .unwrap()["rollback_available"]
            .clone()
    };
    assert_eq!(avail(&ids[0]), json!(false), "retired: {list}");
    assert_eq!(avail(&ids[1]), json!(true), "pullable again: {list}");
    assert_eq!(avail(&ids[2]), json!(false), "current");
    let one = expect(
        &api.get(&format!("/api/v1/deployments/{}", ids[0])).await,
        200,
    );
    assert_eq!(one["deployment"]["rollback_available"], false);
    let refused = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": ids[0]}),
        )
        .await,
        409,
    );
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("You can’t roll back to deploy"),
        "{refused}"
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": ids[1]}),
        )
        .await,
        202,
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
/// a dropped request): housekeeping sweeps them once they are five minutes
/// old. A result that just arrived is left for the request waiting on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leftover_volume_file_contents_are_swept() {
    let c = setup().await;
    let server = Uuid::parse_str(&c.server_id).unwrap();
    let (done, fresh, open, other) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    for (id, kind, state, finished_ago) in [
        (done, "docker_volume_files", "succeeded", Some(600)),
        (fresh, "docker_volume_files", "succeeded", Some(1)),
        (open, "docker_volume_files", "running", None),
        (other, "docker_status", "succeeded", Some(600)),
    ] {
        sqlx::query(
            "INSERT INTO agent_commands (id, server_id, kind, payload, state, deliver_by, result, finished_at)
             VALUES ($1, $2, $3, 'file-contents'::bytea, $4, now(), 'result-bytes'::bytea,
                     now() - make_interval(secs => $5))",
        )
        .bind(id)
        .bind(server)
        .bind(kind)
        .bind(state)
        .bind(finished_ago.map(f64::from))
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
    assert_eq!(
        row(fresh).await,
        (0, false),
        "a result that just arrived waits for its request"
    );
    assert_eq!(row(open).await, (13, false), "a running one is left alone");
    // Every finished command loses its payload as it finishes (the
    // `agent_commands_drop_finished_payload` trigger, secfix-e); the sweep
    // leaves other kinds' results alone.
    assert_eq!(
        row(other).await,
        (0, false),
        "other commands keep their result"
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

/// A release recorded as retired (its images were removed) stays out of
/// the rollback window when `keep_images` is raised later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_releases_stay_unavailable_after_keep_images_grows() {
    let c = setup().await;
    sqlx::query("UPDATE managed_registry SET address = $1")
        .bind(REGISTRY)
        .execute(&c.db.pool)
        .await
        .unwrap();
    let api = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&api, &c.org.to_string(), "Retired").await;
    let mut body = image_app(
        "kept",
        &c.server_id,
        "mirror.gcr.io/library/nginx:1.29-alpine",
    );
    body["spec"]["keep_images"] = json!(1);
    let r = expect(
        &api.post(&format!("/api/v1/environments/{env}/resources"), body)
            .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    let mut ids = Vec::new();
    for n in 1..=3_u8 {
        let digest = format!(
            "{REGISTRY}/{}@sha256:{}",
            repo(&c.org.to_string(), &rid),
            format!("{n:x}").repeat(64)
        );
        let d = expect(
            &api.post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
                .await,
            202,
        );
        let id = Uuid::parse_str(d["id"].as_str().unwrap()).unwrap();
        sqlx::query(
            "UPDATE deployments SET state = 'succeeded', image_digest = $2, finished_at = now()
              WHERE id = $1",
        )
        .bind(id)
        .bind(&digest)
        .execute(&c.db.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
            .bind(Uuid::parse_str(&rid).unwrap())
            .bind(id)
            .execute(&c.db.pool)
            .await
            .unwrap();
        ids.push(id);
    }
    // #1's images were removed (recorded from the agent's answer).
    kubeify_db::deploy::mark_images_retired(
        &c.db.pool,
        &[kubeify_core::DeploymentId::from_uuid(ids[0])],
    )
    .await
    .unwrap();
    // keep_images raised afterwards.
    sqlx::query(
        "UPDATE resources SET spec = jsonb_set(spec, '{keep_images}', '10'::jsonb) WHERE id = $1",
    )
    .bind(Uuid::parse_str(&rid).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let list = expect(
        &api.get(&format!("/api/v1/resources/{rid}/deployments"))
            .await,
        200,
    );
    let avail = |id: Uuid| {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id.to_string())
            .unwrap()["rollback_available"]
            .clone()
    };
    assert_eq!(avail(ids[0]), json!(false), "retired stays out: {list}");
    assert_eq!(avail(ids[1]), json!(true), "back in the window: {list}");
    let refused = expect(
        &api.post(
            &format!("/api/v1/resources/{rid}/rollback"),
            json!({"deployment_id": ids[0]}),
        )
        .await,
        409,
    );
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("You can’t roll back to deploy"),
        "{refused}"
    );
    c.s.shutdown().await;
}

/// Cron runs get registry credentials exactly like deploys: a resource's
/// own credentials for registry A are never sent with an image from
/// registry B (the agent passes the run's credentials to `docker pull`
/// when the image is not on the host).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cron_runs_send_registry_credentials_only_to_their_registry() {
    let c = setup().await;
    let api = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&api, &c.org.to_string(), "Cron creds").await;
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            image_app("jobs", &c.server_id, "registry-a.test/acme/jobs:1"),
        )
        .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    expect(
        &api.put(
            &format!("/api/v1/resources/{rid}/registry-credentials"),
            json!({"server": "registry-a.test", "username": "a-user", "password": "a-secret"}),
        )
        .await,
        200,
    );
    let resource = kubeify_db::deploy::get_resource(
        &c.db.pool,
        ResourceId::from_uuid(Uuid::parse_str(&rid).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let state = c.s.state();
    let auth = |image: &'static str| {
        let resource = resource.clone();
        async move {
            kubeify_server::ops::cron::run_pull_auth(state, &resource, image)
                .await
                .unwrap()
                .unwrap()
        }
    };
    // The release's image is in registry A: A's credentials.
    let a = auth("registry-a.test/acme/jobs@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    assert_eq!(a.server, "registry-a.test");
    assert_eq!(a.password, "a-secret");
    // An image in registry B (the release changed source): nothing of A's.
    assert!(auth("registry-b.test/acme/jobs:2").await.is_none());
    assert!(auth("nginx:1").await.is_none());
    c.s.shutdown().await;
}

/// Unticking `secret` on a stored secret file needs new content: the
/// stored secret is never unsealed into a file anyone with
/// `resource:read` can see (security review: secret files flipped to
/// non-secret). Sealing a plain file stays a flag change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_files_are_not_unsealed_by_a_flag_change() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (p1, env1) = project(&owner, &org, "Files").await;
    let role = expect(
        &owner
            .post(
                &format!("/api/v1/orgs/{org}/roles"),
                json!({"name": "Resource Editor", "permissions": [
                    "org:read", "project:read", "resource:read", "resource:update", "env:read"]}),
            )
            .await,
        201,
    );
    let editor_user = common::user(&c.db, "files-editor@example.com").await;
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": editor_user.id, "role_id": role["id"], "project_id": p1}),
    )
    .await;
    let editor = Api::new(&c.s, Some(&editor_user));
    let image = json!({"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"});
    let app = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env1}/resources"),
                json!({"name": "app", "slug": "app", "kind": "app",
                       "placement": {"server_id": c.server_id},
                       "spec": {"source": image,
                                "files": [{"path": "/etc/app/key.pem", "secret": true},
                                          {"path": "/etc/app/plain.txt"}]},
                       "files": [{"path": "/etc/app/key.pem", "content": "file-s3cret-KEY"},
                                 {"path": "/etc/app/plain.txt", "content": "plain-text"}]}),
            )
            .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    let unsealed = json!({"source": image,
                          "files": [{"path": "/etc/app/key.pem", "secret": false},
                                    {"path": "/etc/app/plain.txt"}]});

    // The flag alone is refused (and changes nothing).
    let refused = expect(
        &editor
            .patch(
                &format!("/api/v1/resources/{rid}"),
                json!({"spec": unsealed}),
            )
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "file_content_required");
    assert_eq!(refused["errors"][0]["field"], "spec/files/0/secret");
    let view = expect(&editor.get(&format!("/api/v1/resources/{rid}")).await, 200);
    assert!(!view.to_string().contains("file-s3cret-KEY"), "{view}");
    let key = view["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "/etc/app/key.pem")
        .unwrap()
        .clone();
    assert_eq!(key["secret"], true, "{key}");
    // Even the owner (who may read secrets) must give the content.
    expect(
        &owner
            .patch(
                &format!("/api/v1/resources/{rid}"),
                json!({"spec": unsealed}),
            )
            .await,
        422,
    );

    // With new content it is allowed, and the new content is what's kept.
    let view = expect(
        &editor
            .patch(
                &format!("/api/v1/resources/{rid}"),
                json!({"spec": unsealed,
                       "files": [{"path": "/etc/app/key.pem", "content": "replaced"}]}),
            )
            .await,
        200,
    );
    assert!(!view.to_string().contains("file-s3cret-KEY"), "{view}");
    let key = view["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "/etc/app/key.pem")
        .unwrap()
        .clone();
    assert_eq!(key["secret"], false, "{key}");
    assert_eq!(key["content"], "replaced", "{key}");

    // Sealing a plain file is a flag change; its content is then hidden.
    let view = expect(
        &editor
            .patch(
                &format!("/api/v1/resources/{rid}"),
                json!({"spec": {"source": image,
                                "files": [{"path": "/etc/app/key.pem", "secret": false},
                                          {"path": "/etc/app/plain.txt", "secret": true}]}}),
            )
            .await,
        200,
    );
    assert!(!view.to_string().contains("plain-text"), "{view}");
    let revealed = expect(
        &owner
            .post(
                &format!("/api/v1/resources/{rid}/files/reveal"),
                json!({"path": "/etc/app/plain.txt"}),
            )
            .await,
        200,
    );
    assert_eq!(revealed["content"], "plain-text");
    // A flag change together with new content keeps the new content.
    expect(
        &owner
            .patch(
                &format!("/api/v1/resources/{rid}"),
                json!({"spec": {"source": image,
                                "files": [{"path": "/etc/app/key.pem", "secret": true},
                                          {"path": "/etc/app/plain.txt", "secret": true}]},
                       "files": [{"path": "/etc/app/key.pem", "content": "sealed-new"}]}),
            )
            .await,
        200,
    );
    let revealed = expect(
        &owner
            .post(
                &format!("/api/v1/resources/{rid}/files/reveal"),
                json!({"path": "/etc/app/key.pem"}),
            )
            .await,
        200,
    );
    assert_eq!(revealed["content"], "sealed-new");
    c.s.shutdown().await;
}

/// A group's secrets need `env:read_secret` on the group: attaching a
/// group that holds secrets, and referencing one of its secret variables,
/// are refused without it (security review: an org-level Viewer who
/// maintains one project attached an org group of secrets to their app).
/// A secret added to a group that is already attached is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn group_secrets_need_read_secret_to_attach_or_reference() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (p1, env1) = project(&owner, &org, "Mixed").await;
    let user = common::user(&c.db, "viewer-maint@example.com").await;
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": user.id, "role_id": role_id(BuiltinRole::Viewer)}),
    )
    .await;
    common::add_member(
        &owner,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": user.id, "role_id": role_id(BuiltinRole::Maintainer),
               "project_id": p1}),
    )
    .await;
    let vm = Api::new(&c.s, Some(&user));
    let group = |name: &'static str| {
        let owner = owner.clone();
        let org = org.clone();
        async move {
            expect(
                &owner
                    .post(
                        &format!("/api/v1/orgs/{org}/variable-groups"),
                        json!({"name": name}),
                    )
                    .await,
                201,
            )["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let secrets = group("prod-secrets").await;
    let plain = group("plain-config").await;
    for (g, name, value, secret) in [
        (&secrets, "DB_PASSWORD", "prod-db-s3cret", true),
        (&secrets, "REGION", "eu-west", false),
        (&plain, "MODE", "fast", false),
    ] {
        expect(
            &owner
                .post(
                    &format!("/api/v1/variable-groups/{g}/variables"),
                    json!({"name": name, "value": value, "secret": secret}),
                )
                .await,
            201,
        );
    }
    // The org Viewer reads the group (secrets masked) ...
    let seen = expect(
        &vm.get(&format!("/api/v1/variable-groups/{secrets}/variables"))
            .await,
        200,
    );
    assert!(!seen.to_string().contains("prod-db-s3cret"), "{seen}");
    let app = expect(
        &vm.post(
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
    let attach = format!("/api/v1/resources/{rid}/variable-groups");

    // ... but cannot attach it to their app.
    let refused = expect(&vm.put(&attach, json!({"group_ids": [secrets]})).await, 422);
    assert_eq!(refused["errors"][0]["code"], "group_forbidden", "{refused}");
    assert_eq!(refused["errors"][0]["field"], "group_ids/0");
    assert!(
        expect(&vm.get(&attach).await, 200)["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // A group without secrets attaches.
    expect(&vm.put(&attach, json!({"group_ids": [plain]})).await, 200);

    // References: a secret variable of the group is refused (create,
    // import, update); a non-secret one is fine.
    let refused = expect(
        &vm.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "LEAK", "value": "${{ shared.prod-secrets.DB_PASSWORD }}"}),
        )
        .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_group_forbidden");
    let refused = expect(
        &vm.post(
            &format!("/api/v1/environments/{env1}/variables/import"),
            json!({"dotenv": "OK=1\nLEAK=${{ shared.prod-secrets.DB_PASSWORD }}\n"}),
        )
        .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_group_forbidden");
    assert_eq!(refused["errors"][0]["field"], "dotenv/1");
    let region = expect(
        &vm.post(
            &format!("/api/v1/resources/{rid}/variables"),
            json!({"name": "REGION", "value": "${{ shared.prod-secrets.REGION }}"}),
        )
        .await,
        201,
    );
    let var_id = region["items"][0]["id"].as_str().unwrap().to_owned();
    let refused = expect(
        &vm.patch(
            &format!("/api/v1/variables/{var_id}"),
            json!({"value": "${{ shared.prod-secrets.DB_PASSWORD }}"}),
        )
        .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "reference_group_forbidden");

    // Attached by the owner, the group stays when the maintainer edits the
    // list (attachments are checked when made).
    expect(
        &owner
            .put(&attach, json!({"group_ids": [plain, secrets]}))
            .await,
        200,
    );
    expect(&vm.put(&attach, json!({"group_ids": [secrets]})).await, 200);
    expect(
        &vm.put(&attach, json!({"group_ids": [plain, secrets]}))
            .await,
        200,
    );

    // A secret added to an attached group is reported to its writer.
    let added = expect(
        &owner
            .post(
                &format!("/api/v1/variable-groups/{plain}/variables"),
                json!({"name": "API_KEY", "value": "late-s3cret-key", "secret": true}),
            )
            .await,
        201,
    );
    assert!(
        added["warnings"]
            .to_string()
            .contains("shared with 1 resource"),
        "{added}"
    );
    // Detached and attached again, it now needs `env:read_secret`.
    expect(&vm.put(&attach, json!({"group_ids": [secrets]})).await, 200);
    let refused = expect(
        &vm.put(&attach, json!({"group_ids": [secrets, plain]}))
            .await,
        422,
    );
    assert_eq!(refused["errors"][0]["field"], "group_ids/1", "{refused}");
    c.s.shutdown().await;
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens a WebSocket as `user` (test identity) or with a session cookie.
async fn open_ws(api: &Api, path: &str, auth: (&str, &str)) -> Ws {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = api.url(path).replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().unwrap();
    let name =
        tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(auth.0.as_bytes()).unwrap();
    req.headers_mut().insert(name, auth.1.parse().unwrap());
    // Cookie-authenticated handshakes must come from the dashboard's origin.
    req.headers_mut()
        .insert("origin", "https://kubeify.test".parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws
}

/// Reads until the server closes the socket; returns the close code and
/// reason (panics after `within`).
async fn closed_by_server(ws: &mut Ws, within: std::time::Duration) -> (u16, String) {
    use futures::StreamExt as _;
    use tokio_tungstenite::tungstenite::Message;
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, ws.next()).await {
            Err(_) => panic!("the stream stayed open"),
            Ok(Some(Ok(Message::Close(Some(f))))) => {
                return (u16::from(f.code), f.reason.to_string());
            }
            Ok(Some(Ok(Message::Close(None))) | None | Some(Err(_))) => {
                return (0, String::new());
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// The stream is still open after `wait` (messages are drained).
async fn still_open(ws: &mut Ws, wait: std::time::Duration) {
    use futures::StreamExt as _;
    use tokio_tungstenite::tungstenite::Message;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, ws.next()).await {
            Err(_) => return,
            Ok(Some(Ok(Message::Close(f)))) => panic!("closed: {f:?}"),
            Ok(None | Some(Err(_))) => panic!("stream ended"),
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// Open live log tails and deployment event streams re-check their caller
/// on a timer (`server.stream_recheck_interval`, 1 s here): they close
/// (1008, with the reason) once the browser session is revoked, the
/// membership removed or the user disabled — and stay open otherwise
/// (security review: streams survived revocation).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn open_streams_close_when_access_ends() {
    use kubeify_db::auth as adb;
    let c = setup_with(&[("KUBEIFY_SERVER_STREAM_RECHECK_INTERVAL", "1s")]).await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let org = c.org.to_string();
    let (p1, env1) = project(&owner, &org, "Streams").await;
    let app = expect(
        &owner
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
    // The agent never runs: the deployment stays in progress.
    let d = expect(
        &owner
            .post(&format!("/api/v1/resources/{rid}/deploy"), json!({}))
            .await,
        202,
    );
    let deployment = d["id"].as_str().unwrap().to_owned();
    let viewer = |email: &'static str| {
        let (owner, org, p1, db) = (owner.clone(), org.clone(), p1.clone(), &c.db);
        async move {
            let u = common::user(db, email).await;
            let m = common::add_member(
                &owner,
                &format!("/api/v1/orgs/{org}/members"),
                json!({"user_id": u.id, "role_id": role_id(BuiltinRole::Viewer),
                       "project_id": p1}),
            )
            .await;
            (u, m["id"].as_str().unwrap().to_owned())
        }
    };
    let header = common::TEST_USER_HEADER;
    let logs = format!("/api/v1/resources/{rid}/logs/live?tail=0");
    let events = format!("/api/v1/deployments/{deployment}/events");

    // A membership removed mid-stream: live logs and deployment events.
    let (removed, membership) = viewer("removed@example.com").await;
    let removed_id = removed.id.to_string();
    let mut tail = open_ws(&owner, &logs, (header, &removed_id)).await;
    let mut evs = open_ws(&owner, &events, (header, &removed_id)).await;
    let mut owner_tail = open_ws(&owner, &logs, (header, &c.owner.id.to_string())).await;
    still_open(&mut tail, std::time::Duration::from_millis(2500)).await;
    expect(
        &owner
            .delete(&format!("/api/v1/memberships/{membership}"), None)
            .await,
        204,
    );
    let (code, why) = closed_by_server(&mut tail, std::time::Duration::from_secs(10)).await;
    assert_eq!(code, 1008, "{why}");
    assert!(why.contains("revoked"), "{why}");
    let (code, why) = closed_by_server(&mut evs, std::time::Duration::from_secs(10)).await;
    assert_eq!(code, 1008, "{why}");
    // Everyone else's streams stay open.
    still_open(&mut owner_tail, std::time::Duration::from_millis(2500)).await;

    // A revoked browser session.
    let (signed_in, _) = viewer("session@example.com").await;
    let (token, hash) =
        kubeify_server::auth::tokens::generate(kubeify_server::auth::tokens::SESSION).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let session = adb::create_session(
        &c.db.pool,
        &adb::NewSession {
            user_id: signed_in.id,
            token_hash: &hash,
            auth_methods: &["password".to_owned()],
            ip: None,
            user_agent: None,
            idle_expires_at: now + time::Duration::hours(1),
            expires_at: now + time::Duration::hours(2),
        },
    )
    .await
    .unwrap();
    let cookie = format!("__Host-kubeify_session={}", token.expose());
    let mut tail = open_ws(&owner, &logs, ("cookie", &cookie)).await;
    let mut evs = open_ws(&owner, &events, ("cookie", &cookie)).await;
    still_open(&mut tail, std::time::Duration::from_millis(2500)).await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(session.as_uuid())
        .execute(&c.db.pool)
        .await
        .unwrap();
    for ws in [&mut tail, &mut evs] {
        let (code, why) = closed_by_server(ws, std::time::Duration::from_secs(10)).await;
        assert_eq!(code, 1008, "{why}");
        assert!(why.contains("signed out"), "{why}");
    }

    // A disabled user.
    let (disabled, _) = viewer("disabled@example.com").await;
    let disabled_id = disabled.id.to_string();
    let mut tail = open_ws(&owner, &logs, (header, &disabled_id)).await;
    still_open(&mut tail, std::time::Duration::from_millis(1500)).await;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(disabled.id.as_uuid())
        .execute(&c.db.pool)
        .await
        .unwrap();
    let (code, _) = closed_by_server(&mut tail, std::time::Duration::from_secs(10)).await;
    assert_eq!(code, 1008);
    still_open(&mut owner_tail, std::time::Duration::from_millis(1500)).await;
    c.s.shutdown().await;
}

/// Security review (secfix-a #1): the generic resource edit cannot change
/// what Kubeify manages in a database's spec — publishing its port,
/// swapping its image or command (Redis's `requirepass`), adding files —
/// only limits, storage and Kubernetes settings. Public access goes through
/// the exposure endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_spec_is_managed_by_kubeify() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Managed").await;
    let mut ids = Vec::new();
    for (slug, engine) in [("main", "postgres"), ("cache", "redis")] {
        let d = expect(
            &owner
                .post(
                    &format!("/api/v1/environments/{env}/databases"),
                    json!({"name": slug, "slug": slug, "engine": engine, "deploy": false,
                           "placement": {"server_id": c.server_id}}),
                )
                .await,
            201,
        );
        ids.push(d["id"].as_str().unwrap().to_owned());
    }
    let (pg, redis) = (ids[0].clone(), ids[1].clone());
    let resource = |id: &str| {
        let owner = owner.clone();
        let id = id.to_owned();
        async move { expect(&owner.get(&format!("/api/v1/resources/{id}")).await, 200) }
    };
    let patch = |id: &str, body: Value| {
        let owner = owner.clone();
        let id = id.to_owned();
        async move { owner.patch(&format!("/api/v1/resources/{id}"), body).await }
    };
    let codes = |v: &Value| -> Vec<(String, String)> {
        v["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["field"].as_str().unwrap().to_owned(),
                    e["code"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };

    // Publishing the port through the resource edit is refused.
    let mut spec = resource(&pg).await["spec"].clone();
    spec["ports"][0]["publish"] = json!({});
    let r = patch(&pg, json!({"spec": spec})).await;
    assert_eq!(r.0.as_u16(), 422, "{}", r.1);
    assert_eq!(
        codes(&r.1),
        vec![("spec/ports".to_owned(), "database_managed".to_owned())]
    );
    // So are a new command (dropping requirepass), image, user, files.
    let mut spec = resource(&redis).await["spec"].clone();
    spec["command"] = json!(["redis-server", "--protected-mode", "no"]);
    spec["source"]["image"] = json!("mirror.gcr.io/library/redis:8-alpine");
    spec["user"] = json!("0");
    let r = patch(&redis, json!({"spec": spec})).await;
    assert_eq!(r.0.as_u16(), 422, "{}", r.1);
    let got = codes(&r.1);
    for f in ["spec/command", "spec/source", "spec/user"] {
        assert!(
            got.contains(&(f.to_owned(), "database_managed".to_owned())),
            "{f}: {got:?}"
        );
    }
    let mut spec = resource(&redis).await["spec"].clone();
    spec["files"] = json!([{"path": "/etc/x.conf"}]);
    let r = patch(
        &redis,
        json!({"spec": spec, "files": [{"path": "/etc/x.conf", "content": "x"}]}),
    )
    .await;
    assert_eq!(r.0.as_u16(), 422, "{}", r.1);
    let got = codes(&r.1);
    assert!(got.contains(&("spec/files".to_owned(), "database_managed".to_owned())));
    assert!(got.contains(&("files".to_owned(), "database_managed".to_owned())));
    // Nothing changed, nothing booked.
    let stored = resource(&pg).await;
    assert!(stored["spec"]["ports"][0]["publish"].is_null());
    let ports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM port_allocations WHERE resource_id = $1")
            .bind(Uuid::parse_str(&pg).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(ports, 0);

    // What the Database settings send is accepted: limits and storage
    // (with the rest unchanged), name and placement without a spec.
    let mut spec = stored["spec"].clone();
    spec["limits"] = json!({"cpu_millicores": 500, "memory_mb": 256});
    spec["storage_mb"] = json!(4096);
    let ok = expect(&patch(&pg, json!({"spec": spec})).await, 200);
    assert_eq!(ok["spec"]["limits"]["memory_mb"], 256);
    assert_eq!(ok["spec"]["storage_mb"], 4096);
    let placement = stored["placement"].clone();
    expect(
        &patch(
            &pg,
            json!({"name": "Main DB", "placement": placement, "spec": ok["spec"].clone()}),
        )
        .await,
        200,
    );
    // Stored replicas of a stopped database stay at one.
    let scale = owner
        .post(
            &format!("/api/v1/resources/{pg}/scale"),
            json!({"replicas": 3}),
        )
        .await;
    assert_eq!(scale.0.as_u16(), 409, "{}", scale.1);
    c.s.shutdown().await;
}

/// Security review (secfix-a #2): a public database serves TLS with a
/// server certificate from Kubeify's internal CA (key sealed at rest),
/// its public connection string requires verified TLS, Redis publishes a
/// TLS-only listener, and turning public access off drops the material. A
/// database published before TLS existed is switched to TLS by its next
/// deploy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn public_databases_serve_tls_from_the_internal_ca() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Tls").await;
    let mut ids = Vec::new();
    for (slug, engine) in [("main", "postgres"), ("cache", "redis"), ("old", "mysql")] {
        let d = expect(
            &owner
                .post(
                    &format!("/api/v1/environments/{env}/databases"),
                    json!({"name": slug, "slug": slug, "engine": engine, "deploy": false,
                           "placement": {"server_id": c.server_id}}),
                )
                .await,
            201,
        );
        ids.push(d["id"].as_str().unwrap().to_owned());
    }
    let (pg, redis, old) = (ids[0].clone(), ids[1].clone(), ids[2].clone());
    let tls_files = |id: &str| {
        let pool = c.db.pool.clone();
        let id = Uuid::parse_str(id).unwrap();
        async move {
            sqlx::query_as::<_, (String, bool, Vec<u8>)>(
                "SELECT path, secret, content FROM resource_files
                  WHERE resource_id = $1 AND path LIKE '/etc/kubeify-tls/%' ORDER BY path",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };

    // Postgres: TLS offered (not required) on its one port.
    let exposed = expect(
        &owner
            .put(
                &format!("/api/v1/databases/{pg}/exposure"),
                json!({"public": true, "confirm": "main"}),
            )
            .await,
        200,
    );
    let warning = exposed["warning"].as_str().unwrap();
    assert!(
        warning.contains("also accepts unencrypted connections"),
        "{warning}"
    );
    let view = &exposed["database"];
    assert_eq!(view["public"], true);
    let tls = &view["connection"]["tls"];
    assert_eq!(tls["required"], false, "{view}");
    let ca = tls["ca_certificate"].as_str().unwrap().to_owned();
    assert!(ca.starts_with("-----BEGIN CERTIFICATE-----"), "{tls}");
    assert!(tls["expires_at"].is_string(), "{tls}");
    let url = view["connection"]["public_url"].as_str().unwrap();
    assert!(
        url.starts_with("postgresql://") && url.ends_with("?sslmode=verify-full"),
        "{url}"
    );
    let files = tls_files(&pg).await;
    let paths: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "/etc/kubeify-tls/ca.crt",
            "/etc/kubeify-tls/server.crt",
            "/etc/kubeify-tls/server.key"
        ]
    );
    let key = &files[2];
    assert!(key.1, "the key is a secret file");
    assert!(
        !String::from_utf8_lossy(&key.2).contains("PRIVATE KEY"),
        "sealed at rest"
    );
    assert_eq!(String::from_utf8_lossy(&files[0].2), ca);
    // The certificate chains to the CA the view hands out and names the
    // database.
    let chain = x509_parser::pem::Pem::iter_from_buffer(&files[1].2)
        .map(|p| p.unwrap())
        .collect::<Vec<_>>();
    assert_eq!(chain.len(), 2, "leaf and intermediate");
    let leaf = chain[0].parse_x509().unwrap();
    let inter = chain[1].parse_x509().unwrap();
    let roots = x509_parser::pem::Pem::iter_from_buffer(ca.as_bytes())
        .map(|p| p.unwrap())
        .collect::<Vec<_>>();
    let root = roots[0].parse_x509().unwrap();
    leaf.verify_signature(Some(inter.public_key())).unwrap();
    inter.verify_signature(Some(root.public_key())).unwrap();
    let sans: Vec<String> = leaf
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(sans.iter().any(|n| n.contains("main")), "{sans:?}");
    // The deployment carries the files (the key only in its sealed
    // bundle) and the TLS command.
    let cfg: Value = sqlx::query_scalar(
        "SELECT config FROM deployments WHERE resource_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(&pg).unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    let cfg_paths: Vec<&str> = cfg["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(cfg_paths.contains(&"/etc/kubeify-tls/server.key"), "{cfg}");
    assert!(
        cfg["spec"]["command"][2]
            .as_str()
            .unwrap()
            .contains("ssl=on"),
        "{cfg}"
    );
    // A later deploy keeps the certificate (still valid, same names).
    finish_deployments(&c.db, &pg).await;
    expect(
        &owner
            .post(&format!("/api/v1/resources/{pg}/deploy"), json!({}))
            .await,
        202,
    );
    assert_eq!(tls_files(&pg).await[1].2, files[1].2, "not reissued");
    finish_deployments(&c.db, &pg).await;
    // Renewal without a deploy (secfix-d #1): a renewal issues a new
    // certificate in the background; with no agent to reload it live, the
    // job redeploys the database through the deploy controls as the system.
    let pg_uuid = Uuid::parse_str(&pg).unwrap();
    sqlx::query(
        "UPDATE deployments SET state = 'succeeded' WHERE id =
           (SELECT id FROM deployments WHERE resource_id = $1 ORDER BY created_at DESC LIMIT 1)",
    )
    .bind(pg_uuid)
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE resources SET current_deployment_id =
           (SELECT id FROM deployments WHERE resource_id = $1 ORDER BY created_at DESC LIMIT 1)
         WHERE id = $1",
    )
    .bind(pg_uuid)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let deployments = |pool: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deployments WHERE resource_id = $1")
            .bind(pg_uuid)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = deployments(c.db.pool.clone()).await;
    expect(
        &owner
            .post(&format!("/api/v1/databases/{pg}/tls/renew"), json!({}))
            .await,
        202,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while tls_files(&pg).await[1].2 == files[1].2 || deployments(c.db.pool.clone()).await == before
    {
        assert!(
            std::time::Instant::now() < deadline,
            "renewal and redeploy did not happen"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let (label, cfg): (String, Value) = sqlx::query_as(
        "SELECT requested_label, config FROM deployments WHERE resource_id = $1
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(pg_uuid)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(label, "system:database-tls");
    let renewed_print = |cfg: &Value| {
        cfg["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == "/etc/kubeify-tls/server.crt")
            .map(|f| f["fingerprint"].clone())
    };
    let first_print = renewed_print(
        &serde_json::from_value::<Value>(
            sqlx::query_scalar::<_, Value>(
                "SELECT config FROM deployments WHERE resource_id = $1 ORDER BY created_at LIMIT 1",
            )
            .bind(pg_uuid)
            .fetch_one(&c.db.pool)
            .await
            .unwrap(),
        )
        .unwrap(),
    );
    assert_ne!(
        renewed_print(&cfg),
        first_print,
        "the redeploy carries the renewed certificate"
    );
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'database.tls_renew' ORDER BY occurred_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(meta["reason"], "requested", "{meta}");
    assert_eq!(meta["delivery"], "redeploy", "{meta}");
    assert!(meta["reload_error"].is_string(), "{meta}");
    let v = expect(&owner.get(&format!("/api/v1/databases/{pg}")).await, 200);
    assert_eq!(v["connection"]["tls"]["last_delivery"], "redeploy", "{v}");
    assert_eq!(v["connection"]["tls"]["issuer"], "kubeify", "{v}");
    finish_deployments(&c.db, &pg).await;
    // Private again: no TLS material, nothing published.
    expect(
        &owner
            .put(
                &format!("/api/v1/databases/{pg}/exposure"),
                json!({"public": false}),
            )
            .await,
        200,
    );
    assert!(tls_files(&pg).await.is_empty());
    let r = expect(&owner.get(&format!("/api/v1/resources/{pg}")).await, 200);
    assert!(r["spec"]["files"].as_array().unwrap().is_empty(), "{r}");
    // The private command: the app-user init (secfix-e) and no TLS.
    let command = r["spec"]["command"][2].as_str().unwrap();
    assert!(
        command.contains("50-kubeify-app-user.sh")
            && command.ends_with("exec docker-entrypoint.sh postgres")
            && !command.contains("ssl"),
        "{r}"
    );
    finish_deployments(&c.db, &pg).await;

    // Redis: the published listener is the TLS-only one.
    let exposed = expect(
        &owner
            .put(
                &format!("/api/v1/databases/{redis}/exposure"),
                json!({"public": true, "confirm": "cache"}),
            )
            .await,
        200,
    );
    assert_eq!(exposed["database"]["connection"]["tls"]["required"], true);
    assert!(
        exposed["database"]["connection"]["public_url"]
            .as_str()
            .unwrap()
            .starts_with("rediss://")
    );
    let booked: Vec<i32> =
        sqlx::query_scalar("SELECT container_port FROM port_allocations WHERE resource_id = $1")
            .bind(Uuid::parse_str(&redis).unwrap())
            .fetch_all(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(booked, vec![6380]);
    let public_url_var: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM variables WHERE resource_id = $1 AND name = 'DATABASE_PUBLIC_URL'",
    )
    .bind(Uuid::parse_str(&redis).unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(public_url_var, 1);

    // Published before TLS (as earlier releases stored it): the next deploy
    // switches it to TLS on the same host port, audited.
    sqlx::query(
        "UPDATE resources SET spec = jsonb_set(spec, '{ports,0,publish}', '{\"host_port\": 21234}')
          WHERE id = $1",
    )
    .bind(Uuid::parse_str(&old).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE database_settings SET public = true WHERE resource_id = $1")
        .bind(Uuid::parse_str(&old).unwrap())
        .execute(&c.db.pool)
        .await
        .unwrap();
    expect(
        &owner
            .post(&format!("/api/v1/resources/{old}/deploy"), json!({}))
            .await,
        202,
    );
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 1);
    let r = expect(&owner.get(&format!("/api/v1/resources/{old}")).await, 200);
    assert_eq!(r["spec"]["ports"][0]["publish"]["host_port"], 21234, "{r}");
    assert_eq!(tls_files(&old).await.len(), 3);
    let v = expect(&owner.get(&format!("/api/v1/databases/{old}")).await, 200);
    assert_eq!(v["connection"]["public_port"], 21234, "{v}");
    assert!(
        v["connection"]["public_url"]
            .as_str()
            .unwrap()
            .ends_with("?ssl-mode=VERIFY_IDENTITY"),
        "{v}"
    );
    c.s.shutdown().await;
}

/// The latest deployment of a resource: ID and snapshot.
async fn latest_config(db: &TestDatabase, resource: &str) -> (Uuid, Value) {
    sqlx::query_as(
        "SELECT id, config FROM deployments WHERE resource_id = $1
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(resource).unwrap())
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

/// The TLS file paths a deployment's snapshot and its sealed bundle carry.
async fn snapshot_tls(c: &Ctx, resource: &str, deployment: Uuid) -> (Vec<String>, Vec<String>) {
    let (config, sealed): (Value, Vec<u8>) =
        sqlx::query_as("SELECT config, secrets_ciphertext FROM deployments WHERE id = $1")
            .bind(deployment)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    let tls = |p: &str| p.starts_with("/etc/kubeify-tls/");
    let listed = config["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["path"].as_str())
        .filter(|p| tls(p))
        .map(str::to_owned)
        .collect();
    let bundle = kubeify_server::deploy::snapshot::open_bundle(
        &c.s.state().keyring,
        OrgId::from_uuid(c.org),
        ResourceId::from_uuid(Uuid::parse_str(resource).unwrap()),
        &sealed,
    )
    .await
    .unwrap();
    let sealed = bundle
        .files
        .iter()
        .filter(|f| tls(&f.path))
        .map(|f| f.path.clone())
        .collect();
    (listed, sealed)
}

/// A reused database release runs with the database's current exposure
/// (council round 4 #1): rolling back to a release from when it was
/// public, after making it private, publishes nothing and carries no TLS
/// material; rolling back to the private release while it is public again
/// publishes the port allocated now with the certificate stored now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn database_rollback_keeps_the_current_exposure() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Rollback").await;
    let pg = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "Main", "slug": "main", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pg_uuid = Uuid::parse_str(&pg).unwrap();
    let exposure = format!("/api/v1/databases/{pg}/exposure");
    let host_ports = |cfg: &Value| -> Vec<i64> {
        cfg["ports"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["host_port"].as_i64())
            .filter(|h| *h > 0)
            .collect()
    };
    let published = |cfg: &Value| {
        cfg["spec"]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| !p["publish"].is_null())
    };
    let ssl = |cfg: &Value| {
        cfg["spec"]["command"][2]
            .as_str()
            .unwrap()
            .contains("ssl=on")
    };
    let allocations = || async {
        sqlx::query_scalar::<_, i32>(
            "SELECT host_port FROM port_allocations WHERE resource_id = $1",
        )
        .bind(pg_uuid)
        .fetch_all(&c.db.pool)
        .await
        .unwrap()
    };

    // Release A: public (TLS, a host port).
    expect(
        &owner
            .put(&exposure, json!({"public": true, "confirm": "main"}))
            .await,
        200,
    );
    let a = succeed_latest(&c.db, &pg).await;
    let (_, a_cfg) = latest_config(&c.db, &pg).await;
    let a_port = host_ports(&a_cfg);
    assert_eq!(a_port.len(), 1, "{a_cfg}");
    assert!(published(&a_cfg) && ssl(&a_cfg), "{a_cfg}");
    // Release B: private again (the port freed, the TLS material dropped).
    expect(&owner.put(&exposure, json!({"public": false})).await, 200);
    let b = succeed_latest(&c.db, &pg).await;
    assert!(allocations().await.is_empty());

    // Rolling back to A keeps the database private.
    let before = audit_count(&c.db, "database.expose").await;
    let d = expect(
        &owner
            .post(
                &format!("/api/v1/resources/{pg}/rollback"),
                json!({"deployment_id": a}),
            )
            .await,
        202,
    );
    let (id, cfg) = latest_config(&c.db, &pg).await;
    assert_eq!(d["id"].as_str().unwrap(), id.to_string());
    assert!(host_ports(&cfg).is_empty(), "nothing published: {cfg}");
    assert!(!published(&cfg), "{cfg}");
    assert!(!ssl(&cfg), "the private command: {cfg}");
    assert_eq!(
        snapshot_tls(&c, &pg, id).await,
        (Vec::new(), Vec::new()),
        "no TLS material in the snapshot or its bundle"
    );
    // What the release ran otherwise is A's.
    assert_eq!(cfg["image"], a_cfg["image"]);
    assert_eq!(cfg["variables"], a_cfg["variables"]);
    let view = expect(&owner.get(&format!("/api/v1/databases/{pg}")).await, 200);
    assert_eq!(view["public"], false, "{view}");
    assert!(view["connection"]["public_url"].is_null(), "{view}");
    assert!(allocations().await.is_empty(), "no port taken again");
    assert_eq!(audit_count(&c.db, "database.expose").await, before);
    let r = expect(&owner.get(&format!("/api/v1/resources/{pg}")).await, 200);
    assert!(r["spec"]["files"].as_array().unwrap().is_empty(), "{r}");
    finish_deployments(&c.db, &pg).await;

    // Public again (release C), then roll back to the private B: it
    // publishes the port allocated now, with the certificate stored now.
    expect(
        &owner
            .put(&exposure, json!({"public": true, "confirm": "main"}))
            .await,
        200,
    );
    succeed_latest(&c.db, &pg).await;
    let (_, c_cfg) = latest_config(&c.db, &pg).await;
    expect(
        &owner
            .post(
                &format!("/api/v1/resources/{pg}/rollback"),
                json!({"deployment_id": b}),
            )
            .await,
        202,
    );
    let (id, cfg) = latest_config(&c.db, &pg).await;
    assert_eq!(host_ports(&cfg), host_ports(&c_cfg), "{cfg}");
    assert_eq!(
        host_ports(&cfg)
            .iter()
            .map(|p| i32::try_from(*p).unwrap())
            .collect::<Vec<_>>(),
        allocations().await
    );
    assert!(published(&cfg) && ssl(&cfg), "{cfg}");
    let tls_paths = vec![
        "/etc/kubeify-tls/server.crt".to_owned(),
        "/etc/kubeify-tls/server.key".to_owned(),
        "/etc/kubeify-tls/ca.crt".to_owned(),
    ];
    assert_eq!(
        snapshot_tls(&c, &pg, id).await,
        (tls_paths.clone(), tls_paths)
    );
    let print = |cfg: &Value| {
        cfg["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == "/etc/kubeify-tls/server.crt")
            .map(|f| f["fingerprint"].clone())
    };
    assert_eq!(print(&cfg), print(&c_cfg), "the certificate stored now");
    assert!(print(&cfg).is_some_and(|p| p.as_str().is_some_and(|p| !p.is_empty())));
    c.s.shutdown().await;
}

/// A database published by 1.1 (no TLS) is switched to TLS by its next
/// deploy together with that deployment (council round 4 #2): a deploy
/// refused by a freeze window leaves it unswitched and unaudited; one
/// waiting for approval switches it only when dispatched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn old_public_database_switches_to_tls_only_with_its_deploy() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Upgrade").await;
    // Two Redis databases as 1.1 left them: the plain port published.
    let mut ids = Vec::new();
    for (slug, port) in [("cache", 21235), ("queue", 21236)] {
        let id = expect(
            &owner
                .post(
                    &format!("/api/v1/environments/{env}/databases"),
                    json!({"name": slug, "slug": slug, "engine": "redis", "deploy": false,
                           "placement": {"server_id": c.server_id}}),
                )
                .await,
            201,
        )["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let uuid = Uuid::parse_str(&id).unwrap();
        sqlx::query(
            "UPDATE resources SET spec = jsonb_set(spec, '{ports,0,publish}', jsonb_build_object('host_port', $2::int))
              WHERE id = $1",
        )
        .bind(uuid)
        .bind(port)
        .execute(&c.db.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE database_settings SET public = true WHERE resource_id = $1")
            .bind(uuid)
            .execute(&c.db.pool)
            .await
            .unwrap();
        ids.push(id);
    }
    let state = |id: &str| {
        let pool = c.db.pool.clone();
        let id = Uuid::parse_str(id).unwrap();
        async move {
            let spec: Value = sqlx::query_scalar("SELECT spec FROM resources WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
            let ports: Vec<(i32, i32)> = sqlx::query_as(
                "SELECT container_port, host_port FROM port_allocations WHERE resource_id = $1",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
            let url: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM variables WHERE resource_id = $1 AND name = 'DATABASE_PUBLIC_URL'",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            (spec, ports, url)
        }
    };
    let tls = |spec: &Value| {
        spec["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "/etc/kubeify-tls/server.key")
    };
    let (cache, queue) = (ids[0].clone(), ids[1].clone());
    let before = state(&cache).await;
    assert!(!tls(&before.0));

    // A freeze window refuses the deploy: nothing switched, nothing audited.
    let now = time::OffsetDateTime::now_utc();
    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let w = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/freeze-windows"),
                json!({"name": "Freeze", "schedule": {"kind": "one_off",
                       "starts_at": fmt(now - time::Duration::hours(1)),
                       "ends_at": fmt(now + time::Duration::hours(1))}}),
            )
            .await,
        201,
    );
    let deploy = |id: &str| format!("/api/v1/resources/{id}/deploy");
    let frozen = expect(&owner.post(&deploy(&cache), json!({})).await, 412);
    assert_eq!(frozen["reason"], "frozen");
    assert_eq!(state(&cache).await, before, "the switch was applied");
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 0);
    assert_eq!(deployment_count(&c.db, &cache).await, 0);
    expect(
        &owner
            .delete(
                &format!("/api/v1/freeze-windows/{}", w["id"].as_str().unwrap()),
                None,
            )
            .await,
        204,
    );

    // The deploy that starts switches it with its deployment: the TLS-only
    // listener on the same host port, `rediss://`, audited once.
    expect(&owner.post(&deploy(&cache), json!({})).await, 202);
    let (spec, ports, url) = state(&cache).await;
    assert!(tls(&spec), "{spec}");
    assert_eq!(spec["ports"][1]["container_port"], 6380, "{spec}");
    assert_eq!(spec["ports"][1]["publish"]["host_port"], 21235, "{spec}");
    assert!(spec["ports"][0]["publish"].is_null(), "{spec}");
    assert_eq!(ports, vec![(6380, 21235)]);
    assert_eq!(url, 1);
    let (_, cfg) = latest_config(&c.db, &cache).await;
    assert_eq!(cfg["ports"][0]["host_port"], 21235, "{cfg}");
    assert_eq!(cfg["ports"][0]["container_port"], 6380, "{cfg}");
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 1);
    let v = expect(&owner.get(&format!("/api/v1/databases/{cache}")).await, 200);
    assert!(
        v["connection"]["public_url"]
            .as_str()
            .unwrap()
            .starts_with("rediss://"),
        "{v}"
    );

    // Protected environment: the deploy waits for approval unswitched; the
    // dispatched request switches it (audited with the request).
    expect(
        &owner
            .put(
                &format!("/api/v1/environments/{env}/protection"),
                json!({"protected": true, "required_approvals": 1}),
            )
            .await,
        200,
    );
    let before = state(&queue).await;
    let waiting = expect(&owner.post(&deploy(&queue), json!({})).await, 201);
    let req = Uuid::parse_str(waiting["id"].as_str().unwrap()).unwrap();
    assert_eq!(state(&queue).await, before, "switched before approval");
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 1);
    approve_sql(&c.db, req).await;
    let d = kubeify_server::deploy::controls::requests::dispatch(c.s.state(), req, None)
        .await
        .unwrap();
    assert!(d.is_some(), "dispatched");
    let (spec, ports, _) = state(&queue).await;
    assert!(tls(&spec), "{spec}");
    assert_eq!(ports, vec![(6380, 21236)]);
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 2);
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'database.tls_enable'
          ORDER BY occurred_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(meta["engine"], "redis", "{meta}");
    assert_eq!(meta["host_port"], 21236, "{meta}");
    assert_eq!(meta["deployment_request_id"], json!(req), "{meta}");
    c.s.shutdown().await;
}

/// The TLS switch a waiting deploy request carries is checked again when
/// it is dispatched (council round 5 S1): a 1.1 public database made
/// private while the request waited stays private (no host port allocated
/// again, no `database.tls_enable`) and the request fails as stale; one
/// switched meanwhile by another request deploys without switching again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn waiting_tls_switch_never_republishes_a_private_database() {
    use kubeify_server::deploy::controls::requests::dispatch;
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Stale switch").await;
    let mut ids = Vec::new();
    for (slug, port) in [("cache", 21237), ("queue", 21238)] {
        let id = expect(
            &owner
                .post(
                    &format!("/api/v1/environments/{env}/databases"),
                    json!({"name": slug, "slug": slug, "engine": "redis", "deploy": false,
                           "placement": {"server_id": c.server_id}}),
                )
                .await,
            201,
        )["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let uuid = Uuid::parse_str(&id).unwrap();
        sqlx::query(
            "UPDATE resources SET spec = jsonb_set(spec, '{ports,0,publish}', jsonb_build_object('host_port', $2::int))
              WHERE id = $1",
        )
        .bind(uuid)
        .bind(port)
        .execute(&c.db.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE database_settings SET public = true WHERE resource_id = $1")
            .bind(uuid)
            .execute(&c.db.pool)
            .await
            .unwrap();
        ids.push(id);
    }
    let (cache, queue) = (ids[0].clone(), ids[1].clone());
    expect(
        &owner
            .put(
                &format!("/api/v1/environments/{env}/protection"),
                json!({"protected": true, "required_approvals": 1, "supersede_pending": false}),
            )
            .await,
        200,
    );
    let deploy = |id: &str| format!("/api/v1/resources/{id}/deploy");
    let request_id = |v: &Value, field: &str| Uuid::parse_str(v[field].as_str().unwrap()).unwrap();
    let ports = |id: &str| {
        let pool = c.db.pool.clone();
        let id = Uuid::parse_str(id).unwrap();
        async move {
            sqlx::query_as::<_, (i32, i32)>(
                "SELECT container_port, host_port FROM port_allocations WHERE resource_id = $1",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let public = |id: &str| {
        let pool = c.db.pool.clone();
        let id = Uuid::parse_str(id).unwrap();
        async move {
            let public: bool =
                sqlx::query_scalar("SELECT public FROM database_settings WHERE resource_id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let spec: Value = sqlx::query_scalar("SELECT spec FROM resources WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
            let published = spec["ports"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| !p["publish"].is_null());
            (public, published)
        }
    };

    // User A deploys the old public database (the request carries the TLS
    // switch); user B makes it private, approved and applied first.
    let a = request_id(
        &expect(&owner.post(&deploy(&cache), json!({})).await, 201),
        "id",
    );
    let b = expect(
        &owner
            .put(
                &format!("/api/v1/databases/{cache}/exposure"),
                json!({"public": false}),
            )
            .await,
        200,
    );
    let b = request_id(&b, "deployment_request_id");
    approve_sql(&c.db, b).await;
    assert!(dispatch(c.s.state(), b, None).await.unwrap().is_some());
    finish_deployments(&c.db, &cache).await;
    assert_eq!(public(&cache).await, (false, false));
    assert_eq!(ports(&cache).await, vec![]);
    let deployments = deployment_count(&c.db, &cache).await;

    // A's request is approved now: refused, the database stays private.
    approve_sql(&c.db, a).await;
    assert_eq!(dispatch(c.s.state(), a, None).await.unwrap(), None);
    assert_eq!(
        request_state(&c.db, a).await,
        ("failed".to_owned(), Some("exposure_changed".to_owned()))
    );
    assert_eq!(public(&cache).await, (false, false), "published again");
    assert_eq!(ports(&cache).await, vec![], "host port allocated again");
    assert_eq!(deployment_count(&c.db, &cache).await, deployments);
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 0);
    let fail: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'deployment_request.fail'
          ORDER BY occurred_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(fail["code"], "exposure_changed", "{fail}");

    // Two deploys of the other one wait; the one dispatched first switches it,
    // the other deploys without switching (or auditing) again.
    let first = request_id(
        &expect(&owner.post(&deploy(&queue), json!({})).await, 201),
        "id",
    );
    let second = request_id(
        &expect(&owner.post(&deploy(&queue), json!({})).await, 201),
        "id",
    );
    approve_sql(&c.db, second).await;
    assert!(dispatch(c.s.state(), second, None).await.unwrap().is_some());
    finish_deployments(&c.db, &queue).await;
    assert_eq!(ports(&queue).await, vec![(6380, 21238)]);
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 1);
    approve_sql(&c.db, first).await;
    assert!(dispatch(c.s.state(), first, None).await.unwrap().is_some());
    assert_eq!(request_state(&c.db, first).await.0, "dispatched");
    assert_eq!(ports(&queue).await, vec![(6380, 21238)]);
    assert_eq!(public(&queue).await, (true, true));
    assert_eq!(audit_count(&c.db, "database.tls_enable").await, 1);
    let (_, cfg) = latest_config(&c.db, &queue).await;
    assert_eq!(cfg["ports"][0]["container_port"], 6380, "{cfg}");
    assert_eq!(cfg["ports"][0]["host_port"], 21238, "{cfg}");
    c.s.shutdown().await;
}

/// A certificate renewal's redeploy never starts a database stopped after
/// the renewal job read it (council round 5 N1): `only_if_running` is
/// checked with the resource row locked; a redeploy without it would start
/// the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_redeploy_leaves_a_stopped_database_stopped() {
    use kubeify_server::deploy::ops::{Outcome, Request, start};
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Stopped renewal").await;
    let pg = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "Main", "slug": "main", "engine": "postgres",
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    succeed_latest(&c.db, &pg).await;
    // Stopped after the renewal job read the resource as running.
    let rid = ResourceId::from_uuid(Uuid::parse_str(&pg).unwrap());
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1")
        .bind(rid.as_uuid())
        .execute(&c.db.pool)
        .await
        .unwrap();
    let r = kubeify_db::deploy::get_resource(&c.db.pool, rid)
        .await
        .unwrap()
        .unwrap();
    let project = kubeify_db::tenancy::get_project(&c.db.pool, r.project_id)
        .await
        .unwrap()
        .unwrap();
    let envr = kubeify_db::tenancy::get_environment(&c.db.pool, r.environment_id)
        .await
        .unwrap()
        .unwrap();
    let caller = kubeify_server::actor::Caller::new(
        kubeify_core::authz::Actor::system(),
        kubeify_server::ops::database_tls::ACTOR_LABEL,
        kubeify_server::actor::RequestMeta::default(),
    );
    let deployments = deployment_count(&c.db, &pg).await;
    let state = c.s.state();
    let err = start(
        state,
        &caller,
        &r,
        &project,
        &envr,
        Request {
            only_if_running: true,
            ..Request::new(kubeify_core::deploy::Trigger::Redeploy)
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.reason(), Some("resource_stopped"));
    assert_eq!(deployment_count(&c.db, &pg).await, deployments);
    let desired = |pool: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, String>("SELECT desired_state FROM resources WHERE id = $1")
            .bind(rid.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(desired(c.db.pool.clone()).await, "stopped");
    // Without the flag (a user's redeploy) it starts.
    let out = start(
        state,
        &caller,
        &r,
        &project,
        &envr,
        Request::new(kubeify_core::deploy::Trigger::Redeploy),
    )
    .await
    .unwrap();
    assert!(matches!(out, Outcome::Queued { .. }));
    assert_eq!(desired(c.db.pool.clone()).await, "running");
    c.s.shutdown().await;
}

/// A certificate renewal that falls back to a redeploy ships the running
/// release with only the new TLS files (council round 4 #3): a variable
/// saved but not deployed stays staged instead of going out under
/// `system:database-tls`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn renewal_redeploys_do_not_ship_staged_changes() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Renewal").await;
    let pg = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "Main", "slug": "main", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pg_uuid = Uuid::parse_str(&pg).unwrap();
    expect(
        &owner
            .put(
                &format!("/api/v1/databases/{pg}/exposure"),
                json!({"public": true, "confirm": "main"}),
            )
            .await,
        200,
    );
    let running = succeed_latest(&c.db, &pg).await;
    let (_, running_cfg) = latest_config(&c.db, &pg).await;
    // Saved, not deployed.
    expect(
        &owner
            .post(
                &format!("/api/v1/resources/{pg}/variables"),
                json!({"name": "STAGED_ONLY", "value": "not-yet"}),
            )
            .await,
        201,
    );
    let print = |cfg: &Value| {
        cfg["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == "/etc/kubeify-tls/server.crt")
            .map(|f| f["fingerprint"].clone())
    };
    // A forced renewal: the agent never answers here, so the live reload
    // fails and the job falls back to a redeploy.
    expect(
        &owner
            .post(&format!("/api/v1/databases/{pg}/tls/renew"), json!({}))
            .await,
        202,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
    while deployment_count(&c.db, &pg).await < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "the renewal did not redeploy"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let (id, cfg) = latest_config(&c.db, &pg).await;
    let (trigger, label, source, sealed): (String, String, Option<Uuid>, Vec<u8>) = sqlx::query_as(
        "SELECT trigger, requested_label, source_deployment_id, secrets_ciphertext
               FROM deployments WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(label, "system:database-tls");
    assert_eq!(trigger, "redeploy", "a redeploy of the running release");
    assert_eq!(source, Some(running));
    // The staged variable is in neither the snapshot nor its bundle.
    let names = |cfg: &Value| -> Vec<String> {
        cfg["variables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(!names(&cfg).contains(&"STAGED_ONLY".to_owned()), "{cfg}");
    assert_eq!(names(&cfg), names(&running_cfg));
    let bundle = kubeify_server::deploy::snapshot::open_bundle(
        &c.s.state().keyring,
        OrgId::from_uuid(c.org),
        ResourceId::from_uuid(pg_uuid),
        &sealed,
    )
    .await
    .unwrap();
    assert!(!bundle.env.contains_key("STAGED_ONLY"));
    // Only the certificate changed: the new one, as stored now.
    assert_ne!(print(&cfg), print(&running_cfg), "the renewed certificate");
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT content FROM resource_files WHERE resource_id = $1 AND path = '/etc/kubeify-tls/server.crt'",
    )
    .bind(pg_uuid)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(
        print(&cfg),
        Some(json!(kubeify_server::ops::database_tls::file_print(
            &stored
        )))
    );
    let pem = bundle
        .files
        .iter()
        .find(|f| f.path == "/etc/kubeify-tls/server.crt")
        .unwrap();
    assert_eq!(pem.content, stored, "the bundle carries the stored chain");
    assert_eq!(cfg["spec"], {
        // The spec is the running release's (the TLS mounts are the same).
        running_cfg["spec"].clone()
    });
    assert_eq!(cfg["ports"], running_cfg["ports"]);
    // Still staged for the next deploy.
    let vars = expect(
        &owner
            .get(&format!("/api/v1/resources/{pg}/variables"))
            .await,
        200,
    );
    assert!(vars.to_string().contains("STAGED_ONLY"), "{vars}");
    c.s.shutdown().await;
}

/// A database has at most one domain, also under concurrent writes
/// (council round 4 #4): the check runs again with the resource row
/// locked, so of several domains created at once exactly one is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_database_domains_store_one() {
    let c = setup().await;
    let owner = Api::new(&c.s, Some(&c.owner));
    let (_, env) = project(&owner, &c.org.to_string(), "Domains").await;
    let pg = expect(
        &owner
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "Main", "slug": "main", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": c.server_id}}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &owner
            .put(
                &format!("/api/v1/databases/{pg}/exposure"),
                json!({"public": true, "confirm": "main"}),
            )
            .await,
        200,
    );
    let path = format!("/api/v1/resources/{pg}/domains");
    for round in 0..3 {
        let results = futures::future::join_all((0..6).map(|i| {
            owner.post(
                &path,
                json!({"hostname": format!("db{round}-{i}.kp5c-race.net")}),
            )
        }))
        .await;
        let created = results.iter().filter(|r| r.0.as_u16() == 201).count();
        for r in &results {
            assert!(
                r.0.as_u16() == 201
                    || (r.0.as_u16() == 409 && r.1["reason"] == "database_domain_exists"),
                "{r:?}"
            );
        }
        assert_eq!(created, usize::from(round == 0), "{results:?}");
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE resource_id = $1")
            .bind(Uuid::parse_str(&pg).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
        assert_eq!(stored, 1);
    }
    c.s.shutdown().await;
}
