//! Project activity feed (`GET /projects/{id}/activity`) and resource
//! release summaries, against a real Postgres.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Api, expect, first_owner, start, user};
use kubeify_core::authz::BuiltinRole;
use kubeify_core::{EnvironmentId, OrgId, ProjectId};
use kubeify_db::audit::{ActorType, NewAuditEvent};
use kubeify_db::tenancy::User;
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
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": pv.id, "role_id": BuiltinRole::Viewer.id().to_string(),
                   "project_id": pid}),
    )
    .await;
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
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": ev.id, "role_id": BuiltinRole::Viewer.id().to_string(),
                   "project_id": pid, "environment_id": staging}),
    )
    .await;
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

/// Environment readability is filtered in SQL: an environment-scoped
/// reader whose events sit behind far more than ten pages of unreadable
/// ones still gets them on the first page, and paging never ends while
/// readable history remains.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_history_never_truncates_the_feed() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = first_owner(&db).await;
    let s = start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let p = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Busy", "environments": ["production", "staging"]}),
        )
        .await,
        201,
    );
    let org_s = org.to_string();
    let pid = p["project"]["id"].as_str().unwrap().to_owned();
    let prod = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let staging = p["environments"][1]["id"].as_str().unwrap().to_owned();
    for n in 0..3 {
        event(
            &db,
            &org_s,
            &pid,
            Some(&staging),
            "deployment.deploy",
            json!({"number": n}),
        )
        .await;
    }
    // 120 newer production events: 24 pages of 5 (the old scan gave up
    // after 10 batches and returned an empty page with no cursor).
    for n in 0..120 {
        event(
            &db,
            &org_s,
            &pid,
            Some(&prod),
            "deployment.deploy",
            json!({"number": n}),
        )
        .await;
    }
    let ev = user(&db, "staging-only@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": ev.id, "role_id": BuiltinRole::Viewer.id().to_string(),
               "project_id": pid, "environment_id": staging}),
    )
    .await;
    let e = Api::new(&s, Some(&ev));
    let page = expect(
        &e.get(&format!("/api/v1/projects/{pid}/activity?limit=5"))
            .await,
        200,
    );
    assert_eq!(
        actions(&page),
        [
            "deployment.deploy",
            "deployment.deploy",
            "deployment.deploy",
            "environment.create"
        ],
        "{page}"
    );
    assert!(page["next_cursor"].is_null(), "{page}");
    // Limit 2: two full pages, then the rest.
    let first = expect(
        &e.get(&format!("/api/v1/projects/{pid}/activity?limit=2"))
            .await,
        200,
    );
    assert_eq!(actions(&first).len(), 2);
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = expect(
        &e.get(&format!(
            "/api/v1/projects/{pid}/activity?limit=2&cursor={cursor}"
        ))
        .await,
        200,
    );
    assert_eq!(
        actions(&second),
        ["deployment.deploy", "environment.create"],
        "{second}"
    );
    assert!(second["next_cursor"].is_null(), "{second}");

    // A project-wide reader pages through every event exactly once.
    let mut seen = std::collections::HashSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let url = match &cursor {
            Some(c) => format!("/api/v1/projects/{pid}/activity?limit=7&cursor={c}"),
            None => format!("/api/v1/projects/{pid}/activity?limit=7"),
        };
        let page = expect(&o.get(&url).await, 200);
        for i in page["items"].as_array().unwrap() {
            assert!(seen.insert(i["id"].as_str().unwrap().to_owned()), "{i}");
        }
        pages += 1;
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    let deploys = 123;
    assert!(seen.len() > deploys, "{} in {pages} pages", seen.len());
    s.shutdown().await;
}

/// An audit event with the given scope, actor and target.
#[allow(clippy::too_many_arguments)]
async fn raw_event(
    db: &TestDatabase,
    org: &str,
    project: Option<&str>,
    env: Option<&str>,
    actor: Option<&User>,
    action: &str,
    target: (&str, &str, &str),
    metadata: Value,
) {
    let (actor_type, actor_user_id, actor_label) = match actor {
        Some(u) => (ActorType::User, Some(u.id), u.email.clone()),
        None => (ActorType::System, None, "system".to_owned()),
    };
    kubeify_db::audit::insert(
        &db.pool,
        &NewAuditEvent {
            org_id: Some(OrgId::from_uuid(org.parse().unwrap())),
            project_id: project.map(|p| ProjectId::from_uuid(p.parse().unwrap())),
            environment_id: env.map(|e| EnvironmentId::from_uuid(e.parse().unwrap())),
            actor_type,
            actor_user_id,
            actor_token_id: None,
            actor_label,
            ip: None,
            user_agent: None,
            request_id: None,
            action: action.into(),
            target_type: target.0.into(),
            target_id: Some(target.1.into()),
            target_label: target.2.into(),
            changes: None,
            metadata,
        },
    )
    .await
    .unwrap();
}

async fn seed_domain(db: &TestDatabase, org: &str, project: &str, env: &str, host: &str) {
    let rid = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2, $3, $4, 'app', $5, $5, '{}'::jsonb)",
    )
    .bind(rid)
    .bind(uuid::Uuid::parse_str(org).unwrap())
    .bind(uuid::Uuid::parse_str(project).unwrap())
    .bind(uuid::Uuid::parse_str(env).unwrap())
    .bind(format!("r{}", &rid.simple().to_string()[24..]))
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO domains (id, org_id, project_id, environment_id, resource_id, hostname, target_port)
         VALUES ($1, $2, $3, $4, $5, $6, 8080)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(uuid::Uuid::parse_str(org).unwrap())
    .bind(uuid::Uuid::parse_str(project).unwrap())
    .bind(uuid::Uuid::parse_str(env).unwrap())
    .bind(rid)
    .bind(host)
    .execute(&db.pool)
    .await
    .unwrap();
}

async fn seed_certificate(db: &TestDatabase, org: &str, names: &[&str]) -> String {
    let id = uuid::Uuid::now_v7();
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    sqlx::query(
        "INSERT INTO certificates (id, org_id, source, name, domains)
         VALUES ($1, $2, 'acme', $3, $4)",
    )
    .bind(id)
    .bind(uuid::Uuid::parse_str(org).unwrap())
    .bind(&names[0])
    .bind(&names)
    .execute(&db.pool)
    .await
    .unwrap();
    id.to_string()
}

/// Phases 5–9 actions reach the feed with their kind; `kind`, `actor`,
/// `actor_id` and `environment_id` filter it; org certificates show up only
/// in the project whose domains they cover; nothing from projects or
/// environments the caller can't read ever appears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn later_phases_filters_and_access() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = first_owner(&db).await;
    // The seeded ACME certificates have no material: the server's `certs`
    // reconciler would order them, fail against the closed test directory
    // and add `certificate.issue_failed` to the feed.
    let _certs = common::hold_role(&db, kubeify_server::certs::ROLE).await;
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
    let other_env = other["environments"][0]["id"].as_str().unwrap().to_owned();

    seed_domain(&db, &org_s, &pid, &prod, "shop.example.com").await;
    seed_domain(&db, &org_s, &other_id, &other_env, "other.example.com").await;
    let ours = seed_certificate(&db, &org_s, &["shop.example.com"]).await;
    let shared = seed_certificate(&db, &org_s, &["shop.example.com", "other.example.com"]).await;
    let theirs = seed_certificate(&db, &org_s, &["other.example.com"]).await;

    let alice = user(&db, "alice@example.com").await;
    let (p_, pr, st) = (
        Some(pid.as_str()),
        Some(prod.as_str()),
        Some(staging.as_str()),
    );
    let res = ("resource", "r1", "web");
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        Some(&alice),
        "domain.create",
        ("domain", "d1", "shop.example.com"),
        json!({"resource_id": "r1", "secret": "x"}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        None,
        None,
        None,
        "certificate.issue",
        ("certificate", &ours, "shop.example.com"),
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        None,
        None,
        None,
        "certificate.issue_failed",
        ("certificate", &shared, "shared"),
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        None,
        None,
        None,
        "certificate.issue",
        ("certificate", &theirs, "other.example.com"),
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        Some(&alice),
        "deployment.rollback",
        res,
        json!({"number": 4}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        st,
        Some(&alice),
        "pod.restart",
        res,
        json!({"pod": "web-1"}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        None,
        "resource.kubernetes_drift",
        res,
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        None,
        "backup.succeeded",
        ("backup", "b1", "db"),
        json!({"backup_id": "b1"}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        Some(&alice),
        "restore.succeeded",
        ("restore", "x1", "db"),
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        st,
        Some(&alice),
        "freeze_window.create",
        ("environment", &staging, "staging"),
        json!({"freeze_window_id": "f"}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        None,
        Some(&alice),
        "notification_rules.update",
        ("notification_rules", &pid, "Shop"),
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        None,
        None,
        "environment.create",
        ("environment", "e9", "pr-7"),
        json!({"preview": true, "pull_request": 7, "repository": "acme/shop"}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        st,
        None,
        "github.preview.secrets_withdrawn",
        ("github_preview", "gp", "acme/shop"),
        json!({"pull_request": 7}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        Some(&alice),
        "deployment_request.approve",
        ("deployment_request", "q1", "web"),
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        Some(&alice),
        "secret.read",
        res,
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        p_,
        pr,
        Some(&alice),
        "terminal.open",
        res,
        json!({}),
    )
    .await;
    raw_event(
        &db,
        &org_s,
        Some(&other_id),
        Some(&other_env),
        Some(&alice),
        "domain.create",
        ("domain", "d2", "other.example.com"),
        json!({}),
    )
    .await;

    let feed = |api: &Api, query: &str| {
        let url = format!("/api/v1/projects/{pid}/activity?limit=100{query}");
        let api = api.clone();
        async move { expect(&api.get(&url).await, 200) }
    };
    let all = feed(&o, "").await;
    let got = actions(&all);
    for want in [
        "domain.create",
        "certificate.issue",
        "deployment.rollback",
        "pod.restart",
        "resource.kubernetes_drift",
        "backup.succeeded",
        "restore.succeeded",
        "freeze_window.create",
        "notification_rules.update",
        "environment.create",
        "github.preview.secrets_withdrawn",
        "deployment_request.approve",
    ] {
        assert!(got.contains(&want.to_owned()), "{want}: {got:?}");
    }
    for never in ["secret.read", "terminal.open", "certificate.issue_failed"] {
        assert!(!got.contains(&never.to_owned()), "{never}: {got:?}");
    }
    let text = all.to_string();
    // Not another project's hostnames (directly or through a shared
    // certificate), and no metadata outside the list.
    assert!(!text.contains("other.example.com"), "{text}");
    assert!(!text.contains("\"secret\""), "{text}");
    let kind_of = |page: &Value, action: &str| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["action"] == action)
            .map(|i| i["kind"].as_str().unwrap().to_owned())
    };
    assert_eq!(
        kind_of(&all, "certificate.issue").as_deref(),
        Some("domains")
    );
    assert_eq!(kind_of(&all, "pod.restart").as_deref(), Some("deploys"));
    assert_eq!(
        kind_of(&all, "restore.succeeded").as_deref(),
        Some("backups")
    );
    assert_eq!(
        kind_of(&all, "notification_rules.update").as_deref(),
        Some("config")
    );
    assert_eq!(
        kind_of(&all, "deployment_request.approve").as_deref(),
        Some("approvals")
    );
    let preview = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["action"] == "environment.create" && i["target"]["label"] == "pr-7")
        .unwrap();
    assert_eq!(
        preview["metadata"],
        json!({"preview": true, "pull_request": 7})
    );

    // Kind.
    let domains = feed(&o, "&kind=domains").await;
    let mut got = actions(&domains);
    got.sort();
    assert_eq!(got, ["certificate.issue", "domain.create"], "{domains}");
    let deploys = feed(&o, "&kind=deploys").await;
    assert_eq!(
        actions(&deploys),
        ["pod.restart", "deployment.rollback"],
        "{deploys}"
    );
    let backups = feed(&o, "&kind=backups").await;
    assert_eq!(
        actions(&backups),
        ["restore.succeeded", "backup.succeeded"],
        "{backups}"
    );
    expect(
        &o.get(&format!("/api/v1/projects/{pid}/activity?kind=secrets"))
            .await,
        422,
    );
    // Actor.
    let system = feed(&o, "&actor=system&kind=config").await;
    assert!(
        system["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["actor"]["type"] == "system"),
        "{system}"
    );
    assert!(
        actions(&system).contains(&"resource.kubernetes_drift".to_owned()),
        "{system}"
    );
    let by_alice = feed(&o, &format!("&actor_id={}", alice.id)).await;
    let mut got = actions(&by_alice);
    got.sort();
    assert_eq!(
        got,
        [
            "deployment.rollback",
            "deployment_request.approve",
            "domain.create",
            "freeze_window.create",
            "notification_rules.update",
            "pod.restart",
            "restore.succeeded",
        ],
        "{by_alice}"
    );
    // Environment (project-wide events and certificates are left out).
    let staging_only = feed(&o, &format!("&environment_id={staging}")).await;
    assert!(
        staging_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["environment_id"] == staging.as_str()),
        "{staging_only}"
    );
    assert!(
        actions(&staging_only).contains(&"pod.restart".to_owned()),
        "{staging_only}"
    );
    // Combined with paging.
    let first = expect(
        &o.get(&format!(
            "/api/v1/projects/{pid}/activity?kind=deploys&limit=1"
        ))
        .await,
        200,
    );
    assert_eq!(actions(&first), ["pod.restart"], "{first}");
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = expect(
        &o.get(&format!(
            "/api/v1/projects/{pid}/activity?kind=deploys&limit=1&cursor={cursor}"
        ))
        .await,
        200,
    );
    assert_eq!(actions(&second), ["deployment.rollback"], "{second}");
    assert!(second["next_cursor"].is_null(), "{second}");

    // An environment-scoped viewer (production): no project-wide events, no
    // certificates, nothing from staging — even when asking for it.
    let ev = user(&db, "prod-viewer@example.com").await;
    common::add_member(
        &o,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": ev.id, "role_id": BuiltinRole::Viewer.id().to_string(),
                   "project_id": pid, "environment_id": prod}),
    )
    .await;
    let e = Api::new(&s, Some(&ev));
    let page = feed(&e, "").await;
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["environment_id"] == prod.as_str()),
        "{page}"
    );
    assert!(
        !actions(&page).contains(&"certificate.issue".to_owned()),
        "{page}"
    );
    assert!(
        actions(&page).contains(&"domain.create".to_owned()),
        "{page}"
    );
    let asked = feed(&e, &format!("&environment_id={staging}")).await;
    assert_eq!(asked["items"], json!([]), "{asked}");
    // A project the caller has no grant in at all.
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
