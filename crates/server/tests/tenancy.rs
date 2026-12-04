//! Tenancy, RBAC and audit API tests against a real Postgres.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Api, expect, first_owner, start, user};
use kubeify_core::authz::BuiltinRole;
use kubeify_db::tenancy::{self, UserStatus};
use kubeify_db::testing::TestDatabase;
use kubeify_server::actor::RequestMeta;
use serde_json::{Value, json};

fn role_id(r: BuiltinRole) -> String {
    r.id().to_string()
}

fn actions(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authentication_is_required() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let anon = Api::new(&s, None);
    for path in [
        "/api/v1/orgs",
        "/api/v1/me/permissions",
        "/api/v1/permissions",
        "/api/v1/instance/settings",
    ] {
        let r = anon.get(path).await;
        let body = expect(&r, 401);
        assert_eq!(body["code"], "unauthenticated", "{path}");
    }
    // Unknown and disabled users are not authenticated either.
    let ghost = kubeify_db::tenancy::User {
        id: kubeify_core::UserId::generate(),
        ..user(&db, "ghost@example.com").await
    };
    expect(&Api::new(&s, Some(&ghost)).get("/api/v1/orgs").await, 401);
    let disabled = user(&db, "disabled@example.com").await;
    tenancy::set_user_status(&db.pool, disabled.id, UserStatus::Disabled)
        .await
        .unwrap();
    expect(
        &Api::new(&s, Some(&disabled)).get("/api/v1/orgs").await,
        401,
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_manages_projects_with_soft_delete_and_audit() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    assert!(owner.instance_admin, "first owner is an instance admin");
    let api = Api::new(&s, Some(&owner));

    // Setup can't run twice.
    let mut tx = db.pool.begin().await.unwrap();
    let again = kubeify_server::tenancy::bootstrap_first_owner(
        &mut tx,
        &owner,
        "x",
        &RequestMeta::default(),
    )
    .await;
    assert!(again.is_err());
    drop(tx);

    let orgs = expect(&api.get("/api/v1/orgs").await, 200);
    assert_eq!(orgs["items"].as_array().unwrap().len(), 1);
    assert_eq!(orgs["items"][0]["is_default"], true);
    assert_eq!(orgs["items"][0]["slug"], "acme-inc");

    let me = expect(
        &api.get(&format!("/api/v1/me/permissions?org_id={org}"))
            .await,
        200,
    );
    assert_eq!(me["instance_admin"], true);
    assert_eq!(me["secrets"], "revealed");
    assert!(
        me["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("org:delete"))
    );
    assert!(
        me["instance_permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("instance:mail"))
    );

    // Create (default "production" environment), invalid input, duplicates.
    let created = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Web Shop"}),
        )
        .await,
        201,
    );
    let pid = created["project"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["project"]["slug"], "web-shop");
    assert_eq!(created["environments"][0]["slug"], "production");
    let bad = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "", "slug": "Bad Slug"}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"].as_array().unwrap().len(), 2);
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Other", "slug": "web-shop"}),
        )
        .await,
        409,
    );

    let updated = expect(
        &api.patch(
            &format!("/api/v1/projects/{pid}"),
            json!({"description": "The shop"}),
        )
        .await,
        200,
    );
    assert_eq!(updated["description"], "The shop");

    // Environments.
    let env = expect(
        &api.post(
            &format!("/api/v1/projects/{pid}/environments"),
            json!({"name": "Staging"}),
        )
        .await,
        201,
    );
    let eid = env["id"].as_str().unwrap().to_owned();
    expect(
        &api.patch(
            &format!("/api/v1/environments/{eid}"),
            json!({"protected": true}),
        )
        .await,
        200,
    );
    let r = api
        .delete(
            &format!("/api/v1/environments/{eid}"),
            Some(json!({"confirm": "nope"})),
        )
        .await;
    assert_eq!(
        expect(&r, 422)["errors"][0]["code"],
        "confirmation_mismatch"
    );
    let deleted = expect(
        &api.delete(
            &format!("/api/v1/environments/{eid}"),
            Some(json!({"confirm": "staging"})),
        )
        .await,
        200,
    );
    assert!(deleted["purge_after"].is_string());
    expect(&api.get(&format!("/api/v1/environments/{eid}")).await, 404);
    expect(
        &api.post(&format!("/api/v1/environments/{eid}/restore"), json!({}))
            .await,
        200,
    );

    // Soft delete + restore of the project.
    expect(
        &api.delete(
            &format!("/api/v1/projects/{pid}"),
            Some(json!({"confirm": "wrong"})),
        )
        .await,
        422,
    );
    let gone = expect(
        &api.delete(
            &format!("/api/v1/projects/{pid}"),
            Some(json!({"confirm": "web-shop"})),
        )
        .await,
        200,
    );
    let purge_after = time::OffsetDateTime::parse(
        gone["purge_after"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let days = (purge_after - time::OffsetDateTime::now_utc()).whole_hours();
    assert!(
        (7 * 24 - 1..=7 * 24).contains(&days),
        "default window is 7 days, got {days}h"
    );
    expect(&api.get(&format!("/api/v1/projects/{pid}")).await, 404);
    let listed = expect(
        &api.get(&format!("/api/v1/orgs/{org}/projects?deleted=true"))
            .await,
        200,
    );
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    expect(
        &api.post(&format!("/api/v1/projects/{pid}/restore"), json!({}))
            .await,
        200,
    );
    expect(&api.get(&format!("/api/v1/projects/{pid}")).await, 200);

    // Audit trail: actor, IP, user agent, request ID, diff.
    let page = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?limit=200"))
            .await,
        200,
    );
    let acts = actions(&page);
    for a in [
        "org.create",
        "member.add",
        "project.create",
        "environment.create",
        "project.update",
        "environment.update",
        "environment.delete",
        "environment.restore",
        "project.delete",
        "project.restore",
    ] {
        assert!(acts.contains(&a.to_owned()), "missing {a} in {acts:?}");
    }
    let upd = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "project.update")
        .unwrap();
    assert_eq!(upd["actor"]["type"], "user");
    assert_eq!(upd["actor"]["user_id"], owner.id.to_string());
    assert_eq!(upd["actor"]["label"], "owner@example.com");
    assert_eq!(upd["ip"], "127.0.0.1");
    assert_eq!(upd["user_agent"], "kubeify-tests/1.0");
    assert_eq!(upd["request_id"], "test-req-1");
    assert_eq!(upd["changes"]["description"]["before"], "");
    assert_eq!(upd["changes"]["description"]["after"], "The shop");
    assert!(upd["changes"].get("name").is_none(), "only changed fields");

    // Filters and pagination.
    let only = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?action=project.*"))
            .await,
        200,
    );
    assert!(actions(&only).iter().all(|a| a.starts_with("project.")));
    let p1 = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?limit=2")).await,
        200,
    );
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    let cursor = p1["next_cursor"].as_str().unwrap();
    let p2 = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?limit=2&cursor={cursor}"))
            .await,
        200,
    );
    assert_ne!(p1["items"][0]["id"], p2["items"][0]["id"]);
    expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?since=yesterday"))
            .await,
        422,
    );

    // Exports stream every matching row and are themselves audited.
    let nd = api
        .raw(
            reqwest::Method::GET,
            &format!("/api/v1/orgs/{org}/audit/export?action=project.*"),
            None,
        )
        .await;
    assert_eq!(nd.status(), 200);
    assert_eq!(nd.headers()["content-type"], "application/x-ndjson");
    let text = nd.text().await.unwrap();
    let rows: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 4);
    let csv = api
        .raw(
            reqwest::Method::GET,
            &format!("/api/v1/orgs/{org}/audit/export?format=csv"),
            None,
        )
        .await;
    assert!(
        csv.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    let csv = csv.text().await.unwrap();
    assert!(csv.starts_with("id,occurred_at,"));
    assert!(csv.lines().count() > 10);
    let page = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?action=audit.export"))
            .await,
        200,
    );
    assert_eq!(page["items"].as_array().unwrap().len(), 2);

    // Org deletion: typed confirmation, last org refused.
    expect(
        &api.delete(
            &format!("/api/v1/orgs/{org}"),
            Some(json!({"confirm": "acme-inc"})),
        )
        .await,
        409,
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_scopes_and_escalation() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let p1 = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "One"}),
        )
        .await,
        201,
    );
    let p2 = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Two"}),
        )
        .await,
        201,
    );
    let p1id = p1["project"]["id"].as_str().unwrap().to_owned();
    let p2id = p2["project"]["id"].as_str().unwrap().to_owned();

    let viewer = user(&db, "viewer@example.com").await;
    let admin = user(&db, "admin@example.com").await;
    let maint = user(&db, "maint@example.com").await;
    let outsider = user(&db, "outsider@example.com").await;
    for (u, r, project) in [
        (&viewer, BuiltinRole::Viewer, None),
        (&admin, BuiltinRole::Admin, None),
        (&maint, BuiltinRole::Maintainer, Some(p1id.clone())),
    ] {
        let mut body = json!({"user_id": u.id, "role_id": role_id(r)});
        if let Some(p) = project {
            body["project_id"] = json!(p);
        }
        common::add_member(&o, &format!("/api/v1/orgs/{org}/members"), body).await;
    }
    // Duplicate grant at the same scope: the invite goes out, accepting it
    // conflicts.
    let dup = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"user_id": viewer.id, "role_id": role_id(BuiltinRole::Admin)}),
        )
        .await,
        202,
    );
    expect(
        &Api::new(&s, Some(&viewer))
            .post(
                &format!(
                    "/api/v1/me/invites/{}/accept",
                    dup["invite"]["id"].as_str().unwrap()
                ),
                json!({}),
            )
            .await,
        409,
    );

    let v = Api::new(&s, Some(&viewer));
    let a = Api::new(&s, Some(&admin));
    let m = Api::new(&s, Some(&maint));
    let x = Api::new(&s, Some(&outsider));

    // Outsiders can't even see the org exists.
    expect(&x.get(&format!("/api/v1/orgs/{org}")).await, 404);
    expect(&x.get(&format!("/api/v1/projects/{p1id}")).await, 404);
    assert_eq!(
        expect(&x.get("/api/v1/orgs").await, 200)["items"],
        json!([])
    );

    // Viewer: reads, but no writes, no audit, secrets masked.
    expect(&v.get(&format!("/api/v1/projects/{p1id}")).await, 200);
    let r = expect(
        &v.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Nope"}),
        )
        .await,
        403,
    );
    assert_eq!(r["code"], "permission_denied");
    assert!(r["detail"].as_str().unwrap().contains("project:create"));
    expect(&v.get(&format!("/api/v1/orgs/{org}/audit")).await, 403);
    let me = expect(
        &v.get(&format!(
            "/api/v1/me/permissions?org_id={org}&project_id={p1id}"
        ))
        .await,
        200,
    );
    assert_eq!(me["secrets"], "masked");
    assert!(
        !me["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("env:read_secret"))
    );
    assert_eq!(me["instance_permissions"], json!([]));
    expect(&v.get("/api/v1/instance/settings").await, 403);

    // Project-scoped maintainer: p1 only; inherits into p1's environments.
    let ok = expect(
        &m.post(
            &format!("/api/v1/projects/{p1id}/environments"),
            json!({"name": "QA"}),
        )
        .await,
        201,
    );
    expect(
        &m.get(&format!(
            "/api/v1/environments/{}",
            ok["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    expect(&m.get(&format!("/api/v1/projects/{p2id}")).await, 404);
    expect(
        &m.post(
            &format!("/api/v1/projects/{p2id}/environments"),
            json!({"name": "QA"}),
        )
        .await,
        404,
    );
    // Can see the org (member somewhere in it) but not create projects.
    expect(&m.get(&format!("/api/v1/orgs/{org}")).await, 200);
    expect(
        &m.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Mine"}),
        )
        .await,
        403,
    );
    // Protecting an environment needs settings:manage.
    expect(
        &m.patch(
            &format!("/api/v1/environments/{}", ok["id"].as_str().unwrap()),
            json!({"protected": true}),
        )
        .await,
        403,
    );
    // Only its own project in the list.
    let listed = expect(&m.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);

    // Admin: manages members but can't create owners or delete the org.
    let r = expect(
        &a.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"email": "OUTSIDER@example.com", "role_id": role_id(BuiltinRole::Owner)}),
        )
        .await,
        403,
    );
    assert!(r["detail"].as_str().unwrap().contains("owner:manage"));
    // Adding an existing user only invites them; they join by accepting.
    let invited = expect(
        &a.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"email": "OUTSIDER@example.com", "role_id": role_id(BuiltinRole::Deployer)}),
        )
        .await,
        202,
    );
    expect(&x.get(&format!("/api/v1/orgs/{org}")).await, 404);
    expect(
        &x.post(
            &format!(
                "/api/v1/me/invites/{}/accept",
                invited["invite"]["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await,
        200,
    );
    expect(
        &a.delete(
            &format!("/api/v1/orgs/{org}"),
            Some(json!({"confirm": "acme-inc"})),
        )
        .await,
        403,
    );

    // Members list shows every scope; admin can't touch the owner's grant.
    let members = expect(&a.get(&format!("/api/v1/orgs/{org}/members")).await, 200);
    let items = members["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    let owner_m = items.iter().find(|i| i["role_key"] == "owner").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &a.patch(
            &format!("/api/v1/memberships/{owner_m}"),
            json!({"role_id": role_id(BuiltinRole::Viewer)}),
        )
        .await,
        403,
    );
    expect(
        &a.delete(&format!("/api/v1/memberships/{owner_m}"), None)
            .await,
        403,
    );

    // Last owner: can't leave or demote themselves...
    let r = expect(
        &o.delete(&format!("/api/v1/memberships/{owner_m}"), None)
            .await,
        409,
    );
    assert!(r["detail"].as_str().unwrap().contains("at least one owner"));
    expect(
        &o.patch(
            &format!("/api/v1/memberships/{owner_m}"),
            json!({"role_id": role_id(BuiltinRole::Admin)}),
        )
        .await,
        409,
    );
    // ...until a second owner exists.
    let admin_m = items
        .iter()
        .find(|i| i["user"]["email"] == "admin@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &o.patch(
            &format!("/api/v1/memberships/{admin_m}"),
            json!({"role_id": role_id(BuiltinRole::Owner)}),
        )
        .await,
        200,
    );
    expect(
        &o.patch(
            &format!("/api/v1/memberships/{owner_m}"),
            json!({"role_id": role_id(BuiltinRole::Admin)}),
        )
        .await,
        200,
    );
    assert_eq!(
        tenancy::count_org_owners(&db.pool, kubeify_core::OrgId::from_uuid(org))
            .await
            .unwrap(),
        1
    );

    // Viewer leaves on their own.
    let viewer_m = items
        .iter()
        .find(|i| i["user"]["email"] == "viewer@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &v.delete(&format!("/api/v1/memberships/{viewer_m}"), None)
            .await,
        204,
    );
    expect(&v.get(&format!("/api/v1/orgs/{org}")).await, 404);

    let page = expect(
        &a.get(&format!(
            "/api/v1/orgs/{org}/audit?action=member.*&limit=200"
        ))
        .await,
        200,
    );
    let acts = actions(&page);
    assert!(acts.contains(&"member.role_change".to_owned()));
    assert!(acts.contains(&"member.leave".to_owned()));
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_roles_and_invites() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));

    let catalog = expect(&o.get("/api/v1/permissions").await, 200);
    assert_eq!(
        catalog["permissions"].as_array().unwrap().len(),
        kubeify_core::authz::Permission::ALL.len()
    );
    assert_eq!(catalog["builtin_roles"].as_array().unwrap().len(), 5);

    // Validation: unknown and owner-only permissions, reserved keys.
    let r = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": "Bad", "permissions": ["nope:x", "org:delete"]}),
        )
        .await,
        422,
    );
    let codes: Vec<&str> = r["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"unknown_permission"), "{codes:?}");
    expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": "x", "key": "viewer", "permissions": ["org:read"]}),
        )
        .await,
        422,
    );

    let role = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": "Release Manager", "permissions": ["project:read", "resource:read", "deploy:create", "deploy:approve", "member:read"]}),
        )
        .await,
        201,
    );
    assert_eq!(role["key"], "release-manager");
    let rid = role["id"].as_str().unwrap().to_owned();
    let roles = expect(&o.get(&format!("/api/v1/orgs/{org}/roles")).await, 200);
    assert_eq!(roles["items"].as_array().unwrap().len(), 6);

    // Assign it and check effective permissions.
    let rm = user(&db, "rm@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": rm.id, "role_id": rid}),
    )
    .await;
    let me = expect(
        &Api::new(&s, Some(&rm))
            .get(&format!("/api/v1/me/permissions?org_id={org}"))
            .await,
        200,
    );
    let perms: Vec<&str> = me["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert_eq!(
        perms,
        [
            "member:read",
            "project:read",
            "resource:read",
            "deploy:create",
            "deploy:approve"
        ]
    );

    // In use: can't delete. Editing applies to holders.
    expect(&o.delete(&format!("/api/v1/roles/{rid}"), None).await, 409);
    expect(
        &o.put(
            &format!("/api/v1/roles/{rid}"),
            json!({"name": "Release Manager", "permissions": ["project:read"]}),
        )
        .await,
        200,
    );
    let me = expect(
        &Api::new(&s, Some(&rm))
            .get(&format!("/api/v1/me/permissions?org_id={org}"))
            .await,
        200,
    );
    assert_eq!(me["permissions"], json!(["project:read"]));
    // Built-in roles are immutable.
    expect(
        &o.put(
            &format!("/api/v1/roles/{}", role_id(BuiltinRole::Viewer)),
            json!({"name": "V", "permissions": ["org:read"]}),
        )
        .await,
        409,
    );

    // Invites (no mail provider: created, not emailed).
    let inv = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/invites"),
            json!({"email": "New.Person@Example.com", "role_id": role_id(BuiltinRole::Maintainer)}),
        )
        .await,
        201,
    );
    assert_eq!(inv["email_queued"], false);
    assert_eq!(inv["email_skipped_reason"], "mail is not configured");
    let token = inv["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("kbi_"));
    assert!(
        inv["accept_url"]
            .as_str()
            .unwrap()
            .starts_with("https://kubeify.test/invite#token=kbi_")
    );
    let listed = expect(&o.get(&format!("/api/v1/orgs/{org}/invites")).await, 200);
    // The newest pending invite (adding `rm` above was accepted).
    assert_eq!(listed["items"][0]["status"], "pending");
    assert!(
        listed.to_string().find("kbi_").is_none(),
        "tokens are never listed"
    );
    // The token is stored only as its SHA-256.
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT token_hash FROM invites WHERE email = 'New.Person@Example.com'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        stored,
        kubeify_server::tenancy::hash_invite_token(&token).to_vec()
    );
    expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/invites"),
            json!({"email": "not-an-email", "role_id": rid}),
        )
        .await,
        422,
    );

    // Acceptance (the auth layer calls this): wrong email refused, right one works once.
    let wrong = user(&db, "someone@example.com").await;
    let mut tx = db.pool.begin().await.unwrap();
    assert!(
        kubeify_server::tenancy::accept_invite(&mut tx, &token, &wrong, &RequestMeta::default())
            .await
            .is_err()
    );
    drop(tx);
    let invited = user(&db, "new.person@example.com").await;
    let mut tx = db.pool.begin().await.unwrap();
    let accepted =
        kubeify_server::tenancy::accept_invite(&mut tx, &token, &invited, &RequestMeta::default())
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(accepted.role_id, BuiltinRole::Maintainer.id());
    let mut tx = db.pool.begin().await.unwrap();
    assert!(
        kubeify_server::tenancy::accept_invite(&mut tx, &token, &invited, &RequestMeta::default())
            .await
            .is_err()
    );
    drop(tx);
    expect(
        &Api::new(&s, Some(&invited))
            .get(&format!("/api/v1/orgs/{org}"))
            .await,
        200,
    );

    // Revoke.
    let inv2 = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/invites"),
            json!({"email": "later@example.com", "role_id": rid, "send_email": false}),
        )
        .await,
        201,
    );
    let iid = inv2["invite"]["id"].as_str().unwrap();
    expect(
        &o.delete(&format!("/api/v1/invites/{iid}"), None).await,
        204,
    );
    expect(
        &o.delete(&format!("/api/v1/invites/{iid}"), None).await,
        409,
    );

    // A maintainer can't invite (no member:manage).
    expect(
        &Api::new(&s, Some(&invited))
            .post(
                &format!("/api/v1/orgs/{org}/invites"),
                json!({"email": "x@example.com", "role_id": rid}),
            )
            .await,
        403,
    );
    let page = expect(
        &o.get(&format!("/api/v1/orgs/{org}/audit?action=invite.*"))
            .await,
        200,
    );
    let acts = actions(&page);
    for a in ["invite.create", "invite.accept", "invite.revoke"] {
        assert!(acts.contains(&a.to_owned()), "{a} in {acts:?}");
    }
    assert!(
        !page.to_string().contains(&token),
        "tokens never reach the audit log"
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instance_settings_orgs_and_purge() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));

    let settings = expect(&o.get("/api/v1/instance/settings").await, 200);
    assert_eq!(settings["registration_mode"], "disabled");
    assert_eq!(settings["soft_delete_retention_days"], 7);
    expect(
        &o.patch(
            "/api/v1/instance/settings",
            json!({"registration_mode": "email_domain"}),
        )
        .await,
        422,
    );
    expect(
        &o.patch(
            "/api/v1/instance/settings",
            json!({"registration_domains": ["not a domain"]}),
        )
        .await,
        422,
    );
    let updated = expect(
        &o.patch(
            "/api/v1/instance/settings",
            json!({"registration_mode": "email_domain", "registration_domains": ["Example.COM"], "soft_delete_retention_days": 3}),
        )
        .await,
        200,
    );
    assert_eq!(updated["registration_domains"], json!(["example.com"]));

    // Instance admins create orgs; a second org can be deleted (typed slug).
    let org2 = expect(
        &o.post("/api/v1/orgs", json!({"name": "Second Org"})).await,
        201,
    );
    let org2id = org2["id"].as_str().unwrap().to_owned();
    let normal = user(&db, "normal@example.com").await;
    expect(
        &Api::new(&s, Some(&normal))
            .post("/api/v1/orgs", json!({"name": "Mine"}))
            .await,
        403,
    );
    // A custom role in use doesn't block deleting the whole org.
    let r2 = expect(
        &o.post(
            &format!("/api/v1/orgs/{org2id}/roles"),
            json!({"name": "Ops", "permissions": ["project:read"]}),
        )
        .await,
        201,
    );
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org2id}/members"),
        json!({"user_id": normal.id, "role_id": r2["id"]}),
    )
    .await;
    expect(
        &o.delete(
            &format!("/api/v1/orgs/{org2id}"),
            Some(json!({"confirm": "second-org"})),
        )
        .await,
        204,
    );
    let inst = expect(&o.get("/api/v1/instance/audit").await, 200);
    let acts = actions(&inst);
    for a in [
        "org.delete",
        "instance.settings_update",
        "user.instance_admin_grant",
    ] {
        assert!(acts.contains(&a.to_owned()), "{a} in {acts:?}");
    }

    // Purge after the recovery window (simulated by moving purge_after).
    let p = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Old"}),
        )
        .await,
        201,
    );
    let pid = p["project"]["id"].as_str().unwrap().to_owned();
    let gone = expect(
        &o.delete(
            &format!("/api/v1/projects/{pid}"),
            Some(json!({"confirm": "old"})),
        )
        .await,
        200,
    );
    let purge_after = time::OffsetDateTime::parse(
        gone["purge_after"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let hours = (purge_after - time::OffsetDateTime::now_utc()).whole_hours();
    assert!(
        (3 * 24 - 1..=3 * 24).contains(&hours),
        "configured window is 3 days"
    );
    let report = kubeify_server::tenancy::purge_expired(&db.pool)
        .await
        .unwrap();
    assert_eq!(report.projects, 0, "not yet expired");
    sqlx::query(
        "UPDATE projects SET purge_after = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(&pid)
    .execute(&db.pool)
    .await
    .unwrap();
    let report = kubeify_server::tenancy::purge_expired(&db.pool)
        .await
        .unwrap();
    assert_eq!(report.projects, 1);
    expect(
        &o.post(&format!("/api/v1/projects/{pid}/restore"), json!({}))
            .await,
        404,
    );
    let page = expect(
        &o.get(&format!("/api/v1/orgs/{org}/audit?action=project.purge"))
            .await,
        200,
    );
    assert_eq!(page["items"][0]["actor"]["type"], "system");
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_log_is_append_only_with_retention() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = first_owner(&db).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(n >= 3);
    for sql in [
        "UPDATE audit_log SET action = 'tampered'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ] {
        let err = sqlx::query(sql).execute(&db.pool).await.unwrap_err();
        assert!(err.to_string().contains("append-only"), "{sql}: {err}");
    }
    // Retention purge is the only delete path.
    sqlx::query(
        "INSERT INTO audit_log (id, occurred_at, actor_type, action, target_type)
         VALUES (gen_random_uuid(), now() - interval '400 days', 'system', 'old.event', 'x')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let report = kubeify_server::tenancy::purge_expired(&db.pool)
        .await
        .unwrap();
    assert_eq!(report.audit_entries, 1, "default retention is 365 days");
    let n2: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n2, n);
    // The purge flag does not leak outside the purge function.
    let err = sqlx::query("DELETE FROM audit_log")
        .execute(&db.pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"));

    // Secret reads are recorded (helper used by every endpoint that reveals one).
    let caller = kubeify_server::actor::Caller::new(
        kubeify_core::authz::Actor::new(
            kubeify_core::authz::Identity::User { user_id: owner.id },
            true,
            vec![],
        ),
        "owner@example.com",
        RequestMeta {
            ip: Some("192.0.2.7".parse().unwrap()),
            user_agent: Some("ua".into()),
            request_id: Some("req-9".into()),
        },
    );
    let org_id = kubeify_core::OrgId::from_uuid(org);
    kubeify_server::audit::record_secret_read(
        &db.pool,
        &caller,
        kubeify_server::audit::AuditTarget::org(org_id, "env_var", "DATABASE_URL", "DATABASE_URL"),
        "env:DATABASE_URL",
    )
    .await
    .unwrap();
    let rows = kubeify_db::audit::list(
        &db.pool,
        kubeify_db::audit::AuditLog::Org(org_id),
        &kubeify_db::audit::AuditFilter {
            action: Some("secret.read".into()),
            ..Default::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ip.as_deref(), Some("192.0.2.7"));
    assert_eq!(rows[0].request_id.as_deref(), Some("req-9"));
    assert_eq!(rows[0].metadata["name"], "env:DATABASE_URL");
}

/// An environment-scoped member can navigate to their environment (org →
/// project → environment) and sees nothing else; visibility grants no
/// permission on the project itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn environment_scoped_members_can_navigate_to_their_environment() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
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
    let pid = p["project"]["id"].as_str().unwrap().to_owned();
    let prod = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = p["environments"][1]["id"].as_str().unwrap().to_owned();
    let other_id = other["project"]["id"].as_str().unwrap().to_owned();
    let viewer = user(&db, "env-viewer@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": role_id(BuiltinRole::Viewer),
                   "project_id": pid, "environment_id": staging}),
    )
    .await;
    let v = Api::new(&s, Some(&viewer));

    // The org and the containing project are listed; other projects aren't.
    expect(&v.get(&format!("/api/v1/orgs/{org}")).await, 200);
    let projects = expect(&v.get(&format!("/api/v1/orgs/{org}/projects")).await, 200);
    let ids: Vec<&str> = projects["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [pid.as_str()]);
    // The project opens, showing only the granted environment.
    let detail = expect(&v.get(&format!("/api/v1/projects/{pid}")).await, 200);
    let envs: Vec<&str> = detail["environments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(envs, [staging.as_str()]);
    let list = expect(
        &v.get(&format!("/api/v1/projects/{pid}/environments")).await,
        200,
    );
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], staging.as_str());
    expect(
        &v.get(&format!("/api/v1/environments/{staging}")).await,
        200,
    );
    expect(&v.get(&format!("/api/v1/environments/{prod}")).await, 404);
    expect(&v.get(&format!("/api/v1/projects/{other_id}")).await, 404);
    // Permissions resolve at the environment, and are empty at the project.
    let at_env = expect(
        &v.get(&format!(
            "/api/v1/me/permissions?org_id={org}&project_id={pid}&environment_id={staging}"
        ))
        .await,
        200,
    );
    assert!(
        at_env["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("project:read"))
    );
    let at_project = expect(
        &v.get(&format!(
            "/api/v1/me/permissions?org_id={org}&project_id={pid}"
        ))
        .await,
        200,
    );
    assert_eq!(at_project["permissions"], json!([]));
    // Visibility is not permission.
    let r = expect(
        &v.patch(
            &format!("/api/v1/projects/{pid}"),
            json!({"description": "x"}),
        )
        .await,
        403,
    );
    assert!(r["detail"].as_str().unwrap().contains("project:update"));
    expect(
        &v.post(
            &format!("/api/v1/projects/{pid}/environments"),
            json!({"name": "dev"}),
        )
        .await,
        403,
    );
    s.shutdown().await;
}

/// The last-owner rule counts *active* owners that remain: a disabled
/// owner's membership can be removed while another active owner exists,
/// and the org never ends up without an active owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_owner_rule_counts_active_owners() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let second = user(&db, "second-owner@example.com").await;
    let m = common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": second.id, "role_id": role_id(BuiltinRole::Owner)}),
    )
    .await;
    let second_membership = m["id"].as_str().unwrap().to_owned();
    tenancy::set_user_status(&db.pool, second.id, UserStatus::Disabled)
        .await
        .unwrap();
    let members = expect(&o.get(&format!("/api/v1/orgs/{org}/members")).await, 200);
    let own_membership = members["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user"]["id"] == json!(owner.id))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The only active owner can't leave or be demoted (the disabled one
    // doesn't count)...
    expect(
        &o.delete(&format!("/api/v1/memberships/{own_membership}"), None)
            .await,
        409,
    );
    expect(
        &o.patch(
            &format!("/api/v1/memberships/{own_membership}"),
            json!({"role_id": role_id(BuiltinRole::Admin)}),
        )
        .await,
        409,
    );
    // ...but the disabled owner's membership can be removed.
    expect(
        &o.delete(&format!("/api/v1/memberships/{second_membership}"), None)
            .await,
        204,
    );
    assert_eq!(
        tenancy::count_org_owners(&db.pool, kubeify_core::OrgId::from_uuid(org))
            .await
            .unwrap(),
        1
    );
    s.shutdown().await;
}

/// Revoking an invite needs the same rights as granting its role.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_an_invite_needs_the_roles_permissions() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let admin = user(&db, "admin@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": admin.id, "role_id": role_id(BuiltinRole::Admin)}),
    )
    .await;
    let invite = |email: &str, role: BuiltinRole| {
        let o = o.clone();
        let body = json!({"email": email, "role_id": role_id(role)});
        async move {
            expect(
                &o.post(&format!("/api/v1/orgs/{org}/invites"), body).await,
                201,
            )["invite"]["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let owner_invite = invite("future-owner@example.com", BuiltinRole::Owner).await;
    let viewer_invite = invite("viewer@example.com", BuiltinRole::Viewer).await;
    let a = Api::new(&s, Some(&admin));
    // An Admin (member:manage, but not owner:manage) cannot revoke an
    // Owner invite...
    let r = expect(
        &a.delete(&format!("/api/v1/invites/{owner_invite}"), None)
            .await,
        403,
    );
    assert!(
        r["detail"].as_str().unwrap().contains("owner:manage"),
        "{r}"
    );
    // ...but can revoke one for a role they could grant.
    expect(
        &a.delete(&format!("/api/v1/invites/{viewer_invite}"), None)
            .await,
        204,
    );
    expect(
        &o.delete(&format!("/api/v1/invites/{owner_invite}"), None)
            .await,
        204,
    );
    s.shutdown().await;
}

/// Two concurrent deletions of the last two orgs: exactly one succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_org_deletions_keep_one_org() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let org2 = expect(
        &o.post("/api/v1/orgs", json!({"name": "Second"})).await,
        201,
    );
    let org2id = org2["id"].as_str().unwrap().to_owned();
    let first = expect(&o.get(&format!("/api/v1/orgs/{org}")).await, 200);
    let (p1, p2) = (
        format!("/api/v1/orgs/{org}"),
        format!("/api/v1/orgs/{org2id}"),
    );
    let (a, b) = tokio::join!(
        o.delete(&p1, Some(json!({"confirm": first["slug"]}))),
        o.delete(&p2, Some(json!({"confirm": "second"}))),
    );
    let mut codes = [a.0.as_u16(), b.0.as_u16()];
    codes.sort_unstable();
    assert_eq!(codes, [204, 409], "{a:?} {b:?}");
    assert_eq!(tenancy::count_orgs(&db.pool).await.unwrap(), 1);
    s.shutdown().await;
}
