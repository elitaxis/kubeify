//! Phase 6 council round 1 and Phase 10 security review B fixes, at the
//! API and database level, plus one k3s-in-Docker test of Kubeify's
//! scoped identity:
//!
//! - **Dedication / instance ceiling** (Sec B #1, DS F9): an org's policy
//!   may loosen host-escape rules only on a server or cluster dedicated to
//!   it; other orgs cannot place on (or bind to) a dedicated target; `/proc`
//!   host paths are refused everywhere (Sec B #5).
//! - **Kubernetes saves** (DS F1, F7): generated-suffix slugs and refused
//!   published ports are rejected on save; the nodes' published-port
//!   registry comes from deployed releases only, keeps stopped resources'
//!   ports (GLM F4) and never carries a reserved port.
//! - **Purges** (DS F2, F12): hard deletes record what the k8s leader must
//!   remove.
//! - **Scoped identity** (DS F5, GLM F6, DS F4): TokenRequest credentials,
//!   no token Secret, the Phase 7 backup grant under the scoped role,
//!   `DenyServiceExternalIPs`, and importing a cluster that keeps its own
//!   Traefik.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use k8s_openapi::api::core::v1::{Namespace, Pod, Secret, Service};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, ListParams, PostParams};
use kubeify_core::cluster::ClusterId;
use kubeify_db::testing::TestDatabase;
use kubeify_server::kube_access::{self, testing::TestCluster};
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api as Http, expect};

/// An `online` server row without an agent session. The `agents` leader's
/// sweep marks such a row offline (no live stream holder), after which
/// placement, builder choice and node joins refuse it: a test using these
/// rows holds `agents::ROLE` (`common::hold_role`) before its server starts.
async fn insert_server(db: &TestDatabase, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO servers (id, name, status, hostname, facts, last_seen_at)
         VALUES ($1, $2, 'online', $2,
                 '{\"docker\": {\"state\": \"running\"}, \"memory_total_bytes\": 8589934592}'::jsonb,
                 now())",
    )
    .bind(id)
    .bind(name)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn project(api: &Http, org: &str, name: &str) -> (String, String) {
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": name, "environments": ["production"]}),
        )
        .await,
        201,
    );
    (
        p["project"]["id"].as_str().unwrap().to_owned(),
        p["environments"][0]["id"].as_str().unwrap().to_owned(),
    )
}

/// Sec B #1 (the PoC: an org admin turns host-escape rules off and
/// deploys a privileged container with a host mount to a shared server)
/// and DS F9's placement rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_escape_needs_a_dedicated_target() {
    let db = TestDatabase::migrated().await.unwrap();
    let _agents = common::hold_role(&db, kubeify_server::agents::ROLE).await;
    let s = common::start(&db, &[]).await;
    let (owner, org_a) = common::first_owner(&db).await;
    let o = Http::new(&s, Some(&owner));
    let org_b = expect(&o.post("/api/v1/orgs", json!({"name": "Bravo"})).await, 201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let server = insert_server(&db, "pool-1").await;
    let (_, env) = project(&o, &org_a.to_string(), "Shop").await;

    // Org A turns the host-escape rules off for itself.
    let policy = format!("/api/v1/orgs/{org_a}/runtime-policy");
    let mut loose = expect(&o.get(&policy).await, 200);
    loose["block_privileged"] = json!(false);
    loose["block_host_path_mounts"] = json!(false);
    expect(&o.put(&policy, loose).await, 200);

    let r = expect(
        &o.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "root", "slug": "root", "kind": "app",
                   "placement": {"server_id": server},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"},
                            "privileged": true,
                            "host_mounts": [{"host_path": "/srv/data", "path": "/host"}]}}),
        )
        .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    let deploy = format!("/api/v1/resources/{rid}/deploy");

    // Shared server: refused, saying why.
    let refused = expect(&o.post(&deploy, json!({})).await, 403);
    assert_eq!(refused["reason"], "policy_violation", "{refused}");
    assert_eq!(refused["rule"], "block_privileged", "{refused}");
    assert!(
        refused["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("dedicated to the org"),
        "{refused}"
    );

    // Dedicated to org A: allowed.
    let v = expect(
        &o.put(
            &format!("/api/v1/servers/{server}/dedication"),
            json!({"org_id": org_a}),
        )
        .await,
        200,
    );
    assert_eq!(v["dedicated_org_id"], json!(org_a.to_string()));
    let ok = expect(&o.post(&deploy, json!({})).await, 202);
    assert!(ok["id"].is_string(), "{ok}");

    // `/proc/1/root` is never mounted, dedicated or not (Sec B #5).
    expect(
        &o.patch(
            &format!("/api/v1/resources/{rid}"),
            json!({"spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"},
                            "host_mounts": [{"host_path": "/proc/1/root", "path": "/host"}]}}),
        )
        .await,
        200,
    );
    let proc = expect(&o.post(&deploy, json!({})).await, 403);
    assert_eq!(proc["rule"], "host_path_forbidden", "{proc}");

    // Org B cannot place on A's server, nor take it over while A runs there.
    let (_, env_b) = project(&o, &org_b, "Other").await;
    let placed = expect(
        &o.post(
            &format!("/api/v1/environments/{env_b}/resources"),
            json!({"name": "web", "slug": "web", "kind": "app",
                   "placement": {"server_id": server},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"}}}),
        )
        .await,
        422,
    );
    assert_eq!(placed["errors"][0]["code"], "server_dedicated", "{placed}");
    let taken = expect(
        &o.put(
            &format!("/api/v1/servers/{server}/dedication"),
            json!({"org_id": org_b}),
        )
        .await,
        409,
    );
    // Its privileged deploy is in flight there (final council Sol #1).
    assert_eq!(taken["reason"], "relaxed_workloads_present", "{taken}");
    // Back to the pool (final council Sol #1): org A's workloads could
    // use host-level access there, so the change needs acknowledging once
    // its deploys ended.
    sqlx::query("UPDATE deployments SET state = 'failed' WHERE resource_id = $1")
        .bind(rid.parse::<Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let ack = expect(
        &o.put(
            &format!("/api/v1/servers/{server}/dedication"),
            json!({"org_id": null}),
        )
        .await,
        409,
    );
    assert_eq!(
        ack["reason"], "host_access_acknowledgement_required",
        "{ack}"
    );
    expect(
        &o.put(
            &format!("/api/v1/servers/{server}/dedication"),
            json!({"org_id": null, "acknowledge_host_access": true}),
        )
        .await,
        200,
    );
    expect(
        &o.patch(
            &format!("/api/v1/resources/{rid}"),
            json!({"spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"},
                            "privileged": true}}),
        )
        .await,
        200,
    );
    let again = expect(&o.post(&deploy, json!({})).await, 403);
    assert_eq!(again["rule"], "block_privileged", "{again}");
}

async fn node_server(db: &TestDatabase, name: &str, labels: Value) -> Uuid {
    let id = insert_server(db, name).await;
    sqlx::query("UPDATE servers SET arch = 'x86_64', labels = $2 WHERE id = $1")
        .bind(id)
        .bind(labels)
        .execute(&db.pool)
        .await
        .unwrap();
    id
}

async fn join(db: &TestDatabase, cluster: ClusterId, server: Uuid, name: &str) {
    sqlx::query(
        "INSERT INTO cluster_nodes (id, cluster_id, server_id, name, role, state)
         VALUES ($1, $2, $3, $4, 'server', 'active')",
    )
    .bind(Uuid::now_v7())
    .bind(cluster.as_uuid())
    .bind(server)
    .bind(name)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// A resource row with a current release running `spec` (Docker mode on
/// `server`, or `None` for a Kubernetes environment).
async fn running(
    db: &TestDatabase,
    api: &Http,
    env: &str,
    slug: &str,
    server: Option<Uuid>,
    spec: Value,
) -> Uuid {
    let plain = json!({"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"}});
    let mut body = json!({"name": slug, "slug": slug, "kind": "app", "spec": plain});
    if let Some(s) = server {
        body["placement"] = json!({"server_id": s});
    }
    let r = expect(
        &api.post(&format!("/api/v1/environments/{env}/resources"), body)
            .await,
        201,
    );
    let rid: Uuid = r["id"].as_str().unwrap().parse().unwrap();
    let (org, project, environment, placed): (Uuid, Uuid, Uuid, Option<Uuid>) = sqlx::query_as(
        "SELECT org_id, project_id, environment_id, server_id FROM resources WHERE id = $1",
    )
    .bind(rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let host = match placed {
        Some(s) => s,
        None => insert_server(db, &format!("pin-{}", Uuid::now_v7().simple())).await,
    };
    let release = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, config)
         VALUES ($1, $2, $3, $4, $5, $6, 1, 'deploy', 'succeeded', $7)",
    )
    .bind(release)
    .bind(org)
    .bind(project)
    .bind(environment)
    .bind(rid)
    .bind(host)
    .bind(json!({"spec": spec}))
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET current_deployment_id = $2 WHERE id = $1")
        .bind(rid)
        .bind(release)
        .execute(&db.pool)
        .await
        .unwrap();
    rid
}

/// Final council (Sol #1): dedication holds on the physical hosts. A
/// cluster's dedication is its node servers' (Docker placement, builds,
/// the policy ceiling); nodes join only compatible clusters; a dedication
/// changes only without the dedicated org's host-access workloads or
/// builds, and with an acknowledgement once host access was possible.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dedication_covers_the_hosts() {
    let db = TestDatabase::migrated().await.unwrap();
    let _agents = common::hold_role(&db, kubeify_server::agents::ROLE).await;
    let s = common::start(&db, &[]).await;
    let state = s.state();
    let (owner, org_a) = common::first_owner(&db).await;
    let o = Http::new(&s, Some(&owner));
    let org_b: Uuid = expect(&o.post("/api/v1/orgs", json!({"name": "Bravo"})).await, 201)["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let builder = json!({kubeify_core::deploy::build::BUILDER_LABEL.0:
                         kubeify_core::deploy::build::BUILDER_LABEL.1});
    let node = node_server(&db, "node-1", builder.clone()).await;
    let shared = node_server(&db, "shared-1", builder).await;
    let cluster = cluster_row(&db, "dedicated-a").await;
    join(&db, cluster, node, "node-1").await;
    let dedicate = |path: String, body: Value| {
        let o = o.clone();
        async move { o.put(&path, body).await }
    };
    let cluster_ded = format!("/api/v1/clusters/{cluster}/dedication");
    let node_ded = format!("/api/v1/servers/{node}/dedication");

    // The cluster's dedication reaches its node server.
    expect(
        &dedicate(cluster_ded.clone(), json!({"org_id": org_a})).await,
        200,
    );
    let v = expect(&o.get(&format!("/api/v1/servers/{node}")).await, 200);
    assert_eq!(v["dedicated_org_id"], json!(org_a.to_string()), "{v}");
    // ... and a node's own dedication follows the cluster's only.
    for body in [json!({"org_id": org_b}), json!({"org_id": null})] {
        let r = expect(&dedicate(node_ded.clone(), body).await, 409);
        assert_eq!(r["reason"], "server_in_cluster", "{r}");
    }

    // Docker placement: org B never lands on the node.
    let (_, env_b) = project(&o, &org_b.to_string(), "Other").await;
    let image = json!({"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"}});
    let pinned = expect(
        &o.post(
            &format!("/api/v1/environments/{env_b}/resources"),
            json!({"name": "pinned", "slug": "pinned", "kind": "app",
                   "placement": {"server_id": node}, "spec": image}),
        )
        .await,
        422,
    );
    assert_eq!(pinned["errors"][0]["code"], "server_dedicated", "{pinned}");
    let auto = expect(
        &o.post(
            &format!("/api/v1/environments/{env_b}/resources"),
            json!({"name": "auto", "slug": "auto", "kind": "app", "spec": image}),
        )
        .await,
        201,
    );
    assert_eq!(auto["server_id"], json!(shared.to_string()), "{auto}");

    // Builds: org B's resource never builds on the node.
    let auto_id: Uuid = auto["id"].as_str().unwrap().parse().unwrap();
    let res =
        kubeify_db::deploy::get_resource(&db.pool, kubeify_core::ResourceId::from_uuid(auto_id))
            .await
            .unwrap()
            .unwrap();
    let mut spec: kubeify_core::deploy::spec::ResourceSpec =
        serde_json::from_value(image.clone()).unwrap();
    spec.build.server_id = Some(node);
    let chosen = kubeify_server::deploy::build::choose_builder(
        state,
        &res,
        &spec,
        kubeify_core::ServerId::from_uuid(shared),
    )
    .await;
    assert!(chosen.is_err(), "{chosen:?}");
    spec.build.server_id = None;
    // The only other builder is the app's own server, not allowed here.
    let any = kubeify_server::deploy::build::choose_builder(
        state,
        &res,
        &spec,
        kubeify_core::ServerId::from_uuid(Uuid::now_v7()),
    )
    .await
    .unwrap();
    assert_eq!(any.as_uuid(), shared);

    // Joining: a server dedicated to B, and a shared one running B's
    // resource, cannot join A's cluster.
    let b_server = node_server(&db, "b-only", json!({})).await;
    expect(
        &dedicate(
            format!("/api/v1/servers/{b_server}/dedication"),
            json!({"org_id": org_b}),
        )
        .await,
        200,
    );
    for (server, code) in [
        (b_server, "server_dedicated_elsewhere"),
        (shared, "other_orgs_present"),
    ] {
        let r = expect(
            &o.post(
                &format!("/api/v1/clusters/{cluster}/nodes"),
                json!({"nodes": [{"server_id": server, "role": "agent"}]}),
            )
            .await,
            422,
        );
        assert_eq!(r["errors"][0]["code"], code, "{r}");
    }

    // Dedicating a cluster whose node hosts another org's resource, or is
    // dedicated to another org: refused.
    let busy = cluster_row(&db, "busy").await;
    join(&db, busy, shared, "shared-1").await;
    let r = expect(
        &dedicate(
            format!("/api/v1/clusters/{busy}/dedication"),
            json!({"org_id": org_a}),
        )
        .await,
        409,
    );
    assert_eq!(r["reason"], "other_orgs_present", "{r}");
    let taken = cluster_row(&db, "taken").await;
    join(&db, taken, b_server, "b-only").await;
    let r = expect(
        &dedicate(
            format!("/api/v1/clusters/{taken}/dedication"),
            json!({"org_id": org_a}),
        )
        .await,
        409,
    );
    assert_eq!(r["reason"], "server_dedicated_elsewhere", "{r}");

    // Changing a dedication: org A loosens the host-escape rules and runs
    // a privileged workload on a server dedicated to it.
    let policy = format!("/api/v1/orgs/{org_a}/runtime-policy");
    let mut loose = expect(&o.get(&policy).await, 200);
    loose["block_privileged"] = json!(false);
    expect(&o.put(&policy, loose).await, 200);
    let solo = node_server(&db, "solo", json!({})).await;
    let solo_ded = format!("/api/v1/servers/{solo}/dedication");
    expect(
        &dedicate(solo_ded.clone(), json!({"org_id": org_a})).await,
        200,
    );
    let (project_a, env_a) = project(&o, &org_a.to_string(), "Shop").await;
    let privileged = json!({"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"},
                            "privileged": true});
    let root = running(&db, &o, &env_a, "root", Some(solo), privileged.clone()).await;
    // The deploy-time check against the dedication records host access.
    let eff = kubeify_server::deploy::policy::effective_detail(
        &db.pool,
        kubeify_core::OrgId::from_uuid(org_a),
        kubeify_core::ProjectId::from_uuid(project_a.parse().unwrap()),
        kubeify_core::EnvironmentId::from_uuid(env_a.parse().unwrap()),
        Some(kubeify_core::ServerId::from_uuid(solo)),
    )
    .await
    .unwrap();
    assert!(eff.capped.is_empty(), "{eff:?}");
    let host_access = |id: Uuid| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<Uuid>>(
                "SELECT host_access_org_id FROM servers WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(host_access(solo).await, Some(org_a));
    // Refused while it runs, to another org or back to the pool.
    for body in [
        json!({"org_id": org_b}),
        json!({"org_id": null, "acknowledge_host_access": true}),
    ] {
        let r = expect(&dedicate(solo_ded.clone(), body).await, 409);
        assert_eq!(r["reason"], "relaxed_workloads_present", "{r}");
        assert!(r["detail"].as_str().unwrap().contains("root"), "{r}");
    }
    // Stopped: host access was possible, so it needs acknowledging.
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1")
        .bind(root)
        .execute(&db.pool)
        .await
        .unwrap();
    let r = expect(
        &dedicate(solo_ded.clone(), json!({"org_id": null})).await,
        409,
    );
    assert_eq!(r["reason"], "host_access_acknowledgement_required", "{r}");
    expect(
        &dedicate(
            solo_ded.clone(),
            json!({"org_id": null, "acknowledge_host_access": true}),
        )
        .await,
        200,
    );
    assert_eq!(host_access(solo).await, None);
    let audited: Value = sqlx::query_scalar(
        "SELECT changes FROM audit_log WHERE action = 'server.dedicate' AND target_id = $1
         ORDER BY occurred_at DESC, id DESC LIMIT 1",
    )
    .bind(solo.to_string())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        audited["acknowledged_host_access"]["after"], true,
        "{audited}"
    );
    // An empty target that never granted host access changes freely.
    let empty = node_server(&db, "empty", json!({})).await;
    let empty_ded = format!("/api/v1/servers/{empty}/dedication");
    expect(
        &dedicate(empty_ded.clone(), json!({"org_id": org_a})).await,
        200,
    );
    expect(
        &dedicate(empty_ded.clone(), json!({"org_id": org_b})).await,
        200,
    );
    expect(&dedicate(empty_ded, json!({"org_id": null})).await, 200);

    // The cluster: A's privileged workload in an environment bound to it.
    let (_, env_k) = project(&o, &org_a.to_string(), "Pods").await;
    let runtime = format!("/api/v1/environments/{env_k}/runtime");
    expect(&o.put(&runtime, json!({"cluster_id": cluster})).await, 200);
    let pod = running(&db, &o, &env_k, "pod", None, privileged).await;
    let r = expect(
        &dedicate(cluster_ded.clone(), json!({"org_id": null})).await,
        409,
    );
    assert_eq!(r["reason"], "relaxed_workloads_present", "{r}");
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1")
        .bind(pod)
        .execute(&db.pool)
        .await
        .unwrap();
    // No deploy was checked against the cluster's dedication, so no host
    // access was recorded: the change goes through, the node follows.
    expect(&dedicate(cluster_ded, json!({"org_id": null})).await, 200);
    let v = expect(&o.get(&format!("/api/v1/servers/{node}")).await, 200);
    assert_eq!(v["dedicated_org_id"], Value::Null, "{v}");
}

/// Final council round 2 (Sol #1, #2): dedication across the lifecycle.
/// Deleted resources and environments count until purged; nothing of
/// another org is restored onto, or started on, a dedicated target
/// (placements from before the dedication held on the hosts included),
/// and the agents leader reports such placements; an org that owns
/// dedicated targets is not deleted (nor by a database cascade).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dedication_lifecycle() {
    let db = TestDatabase::migrated().await.unwrap();
    let _agents = common::hold_role(&db, kubeify_server::agents::ROLE).await;
    let s = common::start(&db, &[]).await;
    let (owner, org_a) = common::first_owner(&db).await;
    let o = Http::new(&s, Some(&owner));
    let b = expect(&o.post("/api/v1/orgs", json!({"name": "Bravo"})).await, 201);
    let org_b: Uuid = b["id"].as_str().unwrap().parse().unwrap();
    let host = insert_server(&db, "host-1").await;
    let (_, env_a) = project(&o, &org_a.to_string(), "Alpha").await;
    let plain = json!({"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1"}});
    let live = running(&db, &o, &env_a, "live", Some(host), plain.clone()).await;
    let gone = running(&db, &o, &env_a, "gone", Some(host), plain.clone()).await;
    for (id, slug) in [(gone, "gone"), (live, "live")] {
        expect(
            &o.delete(
                &format!("/api/v1/resources/{id}"),
                Some(json!({"confirm": slug})),
            )
            .await,
            200,
        );
    }
    let ded = format!("/api/v1/servers/{host}/dedication");

    // Deleted resources still count: a restore would bring them back.
    let r = expect(&o.put(&ded, json!({"org_id": org_b})).await, 409);
    assert_eq!(r["reason"], "other_orgs_present", "{r}");

    // A placement from before the dedication held on the hosts (what the
    // upgrade stamping a cluster's org on its nodes leaves).
    sqlx::query("UPDATE servers SET dedicated_org_id = $2 WHERE id = $1")
        .bind(host)
        .bind(org_b)
        .execute(&db.pool)
        .await
        .unwrap();
    // Not restored onto it...
    let r = expect(
        &o.post(&format!("/api/v1/resources/{gone}/restore"), json!({}))
            .await,
        409,
    );
    assert_eq!(r["reason"], "target_dedicated_elsewhere", "{r}");
    assert!(
        r["detail"].as_str().unwrap().contains("host-1"),
        "names the server: {r}"
    );
    // ... and nothing of org A starts there (a resource restored before
    // the dedication changed, here).
    sqlx::query("UPDATE resources SET deleted_at = NULL, purge_after = NULL WHERE id = $1")
        .bind(live)
        .execute(&db.pool)
        .await
        .unwrap();
    for (path, body) in [
        ("deploy", json!({})),
        ("start", json!({})),
        ("scale", json!({"replicas": 2})),
    ] {
        let r = expect(
            &o.post(&format!("/api/v1/resources/{live}/{path}"), body)
                .await,
            409,
        );
        assert_eq!(r["reason"], "target_dedicated_elsewhere", "{path}: {r}");
    }
    assert!(
        kubeify_server::deploy::dedication::foreign_dedication(
            &db.pool,
            kubeify_core::OrgId::from_uuid(org_a),
            kubeify_core::EnvironmentId::from_uuid(env_a.parse().unwrap()),
            Some(kubeify_core::ServerId::from_uuid(host)),
        )
        .await
        .unwrap()
        .is_some(),
        "the worker's check refuses it too"
    );

    // The leader reports the conflict once (a server event naming them).
    let audit = || async {
        kubeify_server::deploy::dedication::audit_conflicts(&db.pool, None)
            .await
            .unwrap()
    };
    assert_eq!(audit().await, 1);
    assert_eq!(audit().await, 1);
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT message FROM server_events WHERE server_id = $1 AND kind = 'dedication_conflict'",
    )
    .bind(host)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(
        events[0].contains("gone, live"),
        "deleted ones too: {events:?}"
    );

    // Round 3 (Sol #1): while org A's workloads are still placed there,
    // org B does not get host-level access on its dedicated server: the
    // shared ceiling stays in force until the conflict is resolved.
    let policy_b = format!("/api/v1/orgs/{org_b}/runtime-policy");
    let mut loose = expect(&o.get(&policy_b).await, 200);
    loose["block_privileged"] = json!(false);
    expect(&o.put(&policy_b, loose).await, 200);
    // (No project of org B: one would keep it from being deleted below.
    // An environment bound to no cluster places on the server.)
    let eff_b = || async {
        kubeify_server::deploy::policy::effective_detail(
            &db.pool,
            kubeify_core::OrgId::from_uuid(org_b),
            kubeify_core::ProjectId::from_uuid(Uuid::now_v7()),
            kubeify_core::EnvironmentId::from_uuid(Uuid::now_v7()),
            Some(kubeify_core::ServerId::from_uuid(host)),
        )
        .await
        .unwrap()
    };
    let host_access = || async {
        sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT host_access_org_id FROM servers WHERE id = $1",
        )
        .bind(host)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let eff = eff_b().await;
    assert!(eff.capped.contains(&"block_privileged"), "{eff:?}");
    assert!(eff.policy.block_privileged, "{eff:?}");
    assert_eq!(host_access().await, None, "no host access recorded");
    // Resolved (org A's resources moved elsewhere): the dedication counts.
    let elsewhere = insert_server(&db, "host-2").await;
    let move_to = |to: Uuid, from: Uuid| {
        let pool = db.pool.clone();
        async move {
            sqlx::query("UPDATE resources SET server_id = $1 WHERE server_id = $2")
                .bind(to)
                .bind(from)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    move_to(elsewhere, host).await;
    let eff = eff_b().await;
    assert!(eff.capped.is_empty(), "{eff:?}");
    assert!(!eff.policy.block_privileged, "{eff:?}");
    assert_eq!(host_access().await, Some(org_b));
    // (Back as it was for the rest of this test.)
    move_to(host, elsewhere).await;
    kubeify_db::dedication::clear_server_host_access(
        &db.pool,
        kubeify_core::ServerId::from_uuid(host),
    )
    .await
    .unwrap();

    // An environment on a cluster dedicated to another org meanwhile is
    // not restored either.
    let cluster = cluster_row(&db, "bravo-only").await;
    sqlx::query(
        "UPDATE environments SET cluster_id = $2, cluster_namespace = 'alpha-prod' WHERE id = $1",
    )
    .bind(env_a.parse::<Uuid>().unwrap())
    .bind(cluster.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE environments SET deleted_at = now(), purge_after = now() + interval '7 days' WHERE id = $1")
        .bind(env_a.parse::<Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let r = expect(
        &o.put(
            &format!("/api/v1/clusters/{cluster}/dedication"),
            json!({"org_id": org_b}),
        )
        .await,
        409,
    );
    assert_eq!(
        r["reason"], "other_orgs_present",
        "deleted environments count: {r}"
    );
    sqlx::query("UPDATE clusters SET dedicated_org_id = $2 WHERE id = $1")
        .bind(cluster.as_uuid())
        .bind(org_b)
        .execute(&db.pool)
        .await
        .unwrap();
    let r = expect(
        &o.post(&format!("/api/v1/environments/{env_a}/restore"), json!({}))
            .await,
        409,
    );
    assert_eq!(r["reason"], "target_dedicated_elsewhere", "{r}");
    assert_eq!(audit().await, 2, "the cluster is reported too");

    // Sol #2: org B owns dedicated targets, so it is not deleted — not
    // through the API, nor by a cascade from a plain SQL delete.
    let del = format!("/api/v1/orgs/{org_b}");
    let r = expect(
        &o.delete(&del, Some(json!({"confirm": "bravo"}))).await,
        409,
    );
    assert_eq!(r["reason"], "dedicated_targets_remain", "{r}");
    assert!(
        r["detail"].as_str().unwrap().contains("server host-1"),
        "{r}"
    );
    let err = sqlx::query("DELETE FROM orgs WHERE id = $1")
        .bind(org_b)
        .execute(&db.pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("dedicated"), "{err}");
    // Released through the normal checks, it can go.
    for path in [
        ded.clone(),
        format!("/api/v1/clusters/{cluster}/dedication"),
    ] {
        expect(&o.put(&path, json!({"org_id": null})).await, 200);
    }
    expect(
        &o.delete(&del, Some(json!({"confirm": "bravo"}))).await,
        204,
    );
}

async fn cluster_row(db: &TestDatabase, name: &str) -> ClusterId {
    let id = ClusterId::from_uuid(Uuid::now_v7());
    sqlx::query(
        "INSERT INTO clusters (id, name, kind, status, api_url, load_balancer, kubeconfig,
                               credentials_revision)
         VALUES ($1, $2, 'k3s', 'ready', 'https://10.213.128.1:6443', 'servicelb', '\\x00'::bytea, 1)",
    )
    .bind(id.as_uuid())
    .bind(name)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn workload_row(
    db: &TestDatabase,
    resource: &str,
    cluster: ClusterId,
    ns: &str,
    spec: Value,
) {
    let rid: Uuid = resource.parse().unwrap();
    let r = sqlx::query_as::<_, (Uuid, Uuid, Uuid)>(
        "SELECT org_id, project_id, environment_id FROM resources WHERE id = $1",
    )
    .bind(rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let server = insert_server(db, &format!("pin-{}", Uuid::now_v7().simple())).await;
    let release = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, config)
         VALUES ($1, $2, $3, $4, $5, $6, 1, 'deploy', 'succeeded', $7)",
    )
    .bind(release)
    .bind(r.0)
    .bind(r.1)
    .bind(r.2)
    .bind(rid)
    .bind(server)
    .bind(json!({"spec": spec}))
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO k8s_workloads (resource_id, cluster_id, namespace, release_id, deployment_id)
         VALUES ($1, $2, $3, $4, $4)",
    )
    .bind(rid)
    .bind(cluster.as_uuid())
    .bind(ns)
    .bind(release)
    .execute(&db.pool)
    .await
    .unwrap();
}

/// DS F1, F7, F12, GLM F4 and the dedicated-cluster binding (DS F9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kubernetes_saves_ports_and_purges() {
    let db = TestDatabase::migrated().await.unwrap();
    let _agents = common::hold_role(&db, kubeify_server::agents::ROLE).await;
    let s = common::start(&db, &[]).await;
    let state = s.state();
    let (owner, org_a) = common::first_owner(&db).await;
    let o = Http::new(&s, Some(&owner));
    let org_b = expect(&o.post("/api/v1/orgs", json!({"name": "Bravo"})).await, 201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cluster = cluster_row(&db, "p6c1-ports").await;
    let (_, env) = project(&o, &org_a.to_string(), "Shop").await;
    let runtime = format!("/api/v1/environments/{env}/runtime");

    // A cluster dedicated to org B refuses org A's environment.
    expect(
        &o.put(
            &format!("/api/v1/clusters/{cluster}/dedication"),
            json!({"org_id": org_b}),
        )
        .await,
        200,
    );
    let refused = expect(&o.put(&runtime, json!({"cluster_id": cluster})).await, 409);
    assert_eq!(refused["reason"], "cluster_dedicated", "{refused}");
    expect(
        &o.put(
            &format!("/api/v1/clusters/{cluster}/dedication"),
            json!({"org_id": null}),
        )
        .await,
        200,
    );
    let bound = expect(&o.put(&runtime, json!({"cluster_id": cluster})).await, 200);
    let ns = bound["namespace"].as_str().unwrap().to_owned();
    let view = expect(&o.get(&format!("/api/v1/clusters/{cluster}")).await, 200);
    assert_eq!(view["cluster"]["dedicated_org_id"], Value::Null);
    assert_eq!(view["cluster"]["credential_scope"], "unknown");
    // Dedicating it to B now: A's environment is bound there.
    let busy = expect(
        &o.put(
            &format!("/api/v1/clusters/{cluster}/dedication"),
            json!({"org_id": org_b}),
        )
        .await,
        409,
    );
    assert_eq!(busy["reason"], "other_orgs_present");

    let image = json!({"type": "image", "image": "mirror.gcr.io/library/nginx:1"});
    let create = |slug: &str, spec: Value| {
        let o = o.clone();
        let path = format!("/api/v1/environments/{env}/resources");
        let body = json!({"name": slug, "slug": slug, "kind": "app", "spec": spec});
        async move { o.post(&path, body).await }
    };
    // DS F7: a slug that names another resource's objects.
    let bad = expect(&create("web-public", json!({"source": image})).await, 422);
    assert_eq!(bad["errors"][0]["code"], "slug_reserved_suffix", "{bad}");
    // DS F1: reserved and (without the node port range) refused ports.
    let reserved = expect(
        &create(
            "worker",
            json!({"source": image, "ports": [{"container_port": 8445, "publish": {}}]}),
        )
        .await,
        422,
    );
    assert_eq!(
        reserved["errors"][0]["code"], "publish_refused",
        "{reserved}"
    );
    let web = expect(
        &create(
            "web",
            json!({"source": image, "ports": [{"container_port": 31000, "publish": {}}]}),
        )
        .await,
        201,
    );
    let web_id = web["id"].as_str().unwrap().to_owned();
    let other = expect(&create("other", json!({"source": image})).await, 201);
    let other_id = other["id"].as_str().unwrap().to_owned();

    // Saved but never deployed: nothing reaches the nodes.
    let nr = kubeify_server::clusters::registry::node_registry(state, cluster)
        .await
        .unwrap();
    assert!(nr.public_ports.is_empty(), "{:?}", nr.public_ports);
    // Deployed releases count, whatever the saved spec says now; a release
    // that publishes a reserved port (an older one) never opens it.
    workload_row(
        &db,
        &web_id,
        cluster,
        &ns,
        json!({"source": image, "ports": [{"container_port": 30100, "publish": {}}]}),
    )
    .await;
    workload_row(
        &db,
        &other_id,
        cluster,
        &ns,
        json!({"source": image, "ports": [{"container_port": 6443, "publish": {}}]}),
    )
    .await;
    sqlx::query("UPDATE resources SET spec = $2 WHERE id = $1")
        .bind(web_id.parse::<Uuid>().unwrap())
        .bind(json!({"source": image, "ports": [{"container_port": 8447, "publish": {}}]}))
        .execute(&db.pool)
        .await
        .unwrap();
    let nr = kubeify_server::clusters::registry::node_registry(state, cluster)
        .await
        .unwrap();
    assert_eq!(nr.public_ports, vec!["30100/tcp".to_owned()]);
    // GLM F4: stopped, its Service keeps the node port: still taken.
    sqlx::query("UPDATE k8s_workloads SET stopped = TRUE WHERE resource_id = $1")
        .bind(web_id.parse::<Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let taken = kubeifyserver_published(state, cluster).await;
    assert!(taken.contains_key(&(30100, "tcp".to_owned())), "{taken:?}");

    // DS F2/F12: purges are recorded for the leader.
    sqlx::query("DELETE FROM resources WHERE id = $1")
        .bind(other_id.parse::<Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let p = kubeify_db::k8s::list_purges(&db.pool, cluster.as_uuid(), 10)
        .await
        .unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].resource_id, Some(other_id.parse().unwrap()));
    assert_eq!(p[0].namespace, ns);
    sqlx::query("DELETE FROM resources WHERE environment_id = $1")
        .bind(env.parse::<Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(env.parse::<Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let p = kubeify_db::k8s::list_purges(&db.pool, cluster.as_uuid(), 10)
        .await
        .unwrap();
    let whole: Vec<_> = p.iter().filter(|x| x.resource_id.is_none()).collect();
    assert_eq!(whole.len(), 1, "{p:?}");
    assert_eq!(whole[0].environment_id, env.parse::<Uuid>().unwrap());
    // A Docker-mode resource records nothing (no cluster).
}

async fn kubeifyserver_published(
    state: &kubeify_server::state::AppState,
    cluster: ClusterId,
) -> std::collections::BTreeMap<(u16, String), String> {
    kubeify_server::k8s::edge::published_ports(state, cluster.as_uuid(), None)
        .await
        .unwrap()
}

fn crd(plural: &str, kind: &str) -> CustomResourceDefinition {
    serde_json::from_value(json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.traefik.io")},
        "spec": {"group": "traefik.io", "scope": "Namespaced",
                 "names": {"plural": plural, "kind": kind, "singular": kind.to_lowercase()},
                 "versions": [{"name": "v1alpha1", "served": true, "storage": true,
                               "schema": {"openAPIV3Schema": {"type": "object",
                                          "x-kubernetes-preserve-unknown-fields": true}}}]}
    }))
    .unwrap()
}

/// DS F5 / GLM F6 (scoped identity, short-lived tokens, the Phase 7
/// backup grant under the scoped role, `DenyServiceExternalIPs`) and DS F4
/// (importing a cluster that keeps its own Traefik).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scoped_identity_and_own_ingress() {
    if !kube_access::testing::docker_available().await {
        eprintln!("skipping: Docker is not available");
        return;
    }
    let cluster = TestCluster::start_with(&[&format!(
        "--kube-apiserver-arg=enable-admission-plugins={}",
        kubeify_core::cluster::k3s::ADMISSION_PLUGINS
    )])
    .await
    .expect("k3s in Docker");
    let admin = cluster.client().await.unwrap();
    let policy = cluster.policy();

    // Kubeify's identity, as provisioning creates it.
    kubeify_server::clusters::provision::install_identity(&admin, true)
        .await
        .unwrap();
    let (token, expires) = kubeify_server::clusters::provision::mint_token(&admin)
        .await
        .unwrap();
    assert!(expires > time::OffsetDateTime::now_utc() + time::Duration::days(1));
    let ca = {
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&cluster.kubeconfig).unwrap();
        v["clusters"][0]["cluster"]["certificate-authority-data"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let server = format!("https://127.0.0.1:{}", cluster.port);
    let kc = kubeify_core::cluster::kubeconfig::normalize(
        "kubeify",
        &server,
        Some(&ca),
        None,
        Some(&token),
        None,
    );
    let (sa, _) = kube_access::client_from_kubeconfig(&kc, None, &policy)
        .await
        .unwrap();
    // No long-lived token Secret anywhere in kubeify-system.
    let secrets: Api<Secret> = Api::namespaced(admin.clone(), "kubeify-system");
    let tokens: Vec<_> = secrets
        .list(&ListParams::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .filter(|s| s.type_.as_deref() == Some("kubernetes.io/service-account-token"))
        .collect();
    assert!(tokens.is_empty(), "{tokens:?}");
    // Scoped: no impersonation; it renews its own token.
    let caps = kubeify_server::clusters::health::capabilities(&sa).await;
    assert_eq!(caps.get("users:impersonate"), Some(&false));
    assert_eq!(caps.get("namespaces:create"), Some(&true));
    assert_eq!(
        kubeify_server::clusters::health::credential_scope(&serde_json::to_value(&caps).unwrap()),
        "scoped"
    );
    kubeify_server::clusters::provision::mint_token(&sa)
        .await
        .unwrap();

    // The Phase 7 per-run backup grant works under the scoped role.
    let nss: Api<Namespace> = Api::all(sa.clone());
    nss.create(
        &PostParams::default(),
        &serde_json::from_value(json!({"metadata": {"name": "council-ns"}})).unwrap(),
    )
    .await
    .unwrap();
    let run = Uuid::now_v7();
    let (grant, run_token) =
        kubeify_server::backup::kube::grant(&sa, "council-ns", "kb-council", &["db-0".into()], run)
            .await
            .unwrap();
    assert!(!run_token.is_empty());
    kubeify_server::backup::kube::revoke(&sa, &grant).await;

    // DenyServiceExternalIPs is active (CVE-2020-8554).
    let svcs: Api<Service> = Api::namespaced(admin.clone(), "council-ns");
    let e = svcs
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({"metadata": {"name": "grab"},
                "spec": {"ports": [{"port": 80}], "externalIPs": ["10.213.128.1"]}}))
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("external IPs is denied"), "{e}");

    // --- Import keeping the cluster's own Traefik (DS F4) ----------------
    let db = TestDatabase::migrated().await.unwrap();
    let allowed = format!("127.0.0.1:{}", cluster.port);
    let s = common::start(
        &db,
        &[("KUBEIFY_DEPLOY_ALLOWED_INTERNAL_HOSTS", allowed.as_str())],
    )
    .await;
    let (owner, _) = common::first_owner(&db).await;
    let o = Http::new(&s, Some(&owner));
    let import = |body: Value| {
        let o = o.clone();
        async move { o.post("/api/v1/clusters/import", body).await }
    };
    let base = json!({"name": "own", "kubeconfig": cluster.kubeconfig, "install_ingress": false});
    let missing = expect(&import(base.clone()).await, 422);
    let codes: Vec<&str> = missing["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["field"].as_str())
        .collect();
    assert!(
        codes.contains(&"ingress_namespace") && codes.contains(&"ingress_class"),
        "{missing}"
    );
    let mut with = base.clone();
    with["ingress_namespace"] = json!("edge");
    with["ingress_class"] = json!("edge-traefik");
    let no_traefik = expect(&import(with.clone()).await, 422);
    assert_eq!(
        no_traefik["errors"][0]["code"], "ingress_not_compatible",
        "{no_traefik}"
    );
    // A Traefik with the CRDs in `edge`.
    let crds: Api<CustomResourceDefinition> = Api::all(admin.clone());
    for (plural, kind) in [
        ("ingressroutes", "IngressRoute"),
        ("middlewares", "Middleware"),
    ] {
        crds.create(&PostParams::default(), &crd(plural, kind))
            .await
            .unwrap();
    }
    let admin_ns: Api<Namespace> = Api::all(admin.clone());
    admin_ns
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({"metadata": {"name": "edge"}})).unwrap(),
        )
        .await
        .unwrap();
    kube_access::testing::wait_for_default_service_account(&admin, "edge").await;
    let pods: Api<Pod> = Api::namespaced(admin.clone(), "edge");
    pods.create(
        &PostParams::default(),
        &serde_json::from_value(json!({
            "metadata": {"name": "traefik-0", "labels": {"app.kubernetes.io/name": "traefik"}},
            "spec": {"containers": [{"name": "t", "image": kube_access::testing::PAUSE_IMAGE}]}
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let imported = expect(&import(with).await, 201);
    assert_eq!(imported["cluster"]["ingress_namespace"], "edge");
    assert_eq!(imported["cluster"]["ingress_class"], "edge-traefik");
    // The admin kubeconfig: full access, shown as such.
    let id: Uuid = imported["cluster"]["id"].as_str().unwrap().parse().unwrap();
    let row = kubeify_db::clusters::get_cluster(&db.pool, ClusterId::from_uuid(id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        kubeify_server::clusters::health::credential_scope(&row.capabilities),
        "full"
    );
    // Routes and tenant policies use the cluster's own controller.
    let t = kube_access::target_of(&row);
    assert_eq!(t.ingress_namespace, "edge");
    assert_eq!(t.ingress_class.as_deref(), Some("edge-traefik"));
    let env_objs =
        kubeify_server::k8s::render::environment(&kubeify_server::k8s::render::EnvironmentInput {
            org: Uuid::now_v7(),
            project: Uuid::now_v7(),
            env: Uuid::now_v7(),
            namespace: "shop-prod",
            policy: kubeify_core::deploy::RuntimePolicy::default(),
            quota: kubeify_server::k8s::render::NamespaceQuota::default(),
            cluster: &t,
            blocked_priority_classes: &[],
        });
    let allow = env_objs
        .iter()
        .find(|o| o.name == "kubeify-allow-ingress")
        .unwrap();
    assert_eq!(
        allow.body["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
        "edge"
    );
    cluster.stop().await;
}
