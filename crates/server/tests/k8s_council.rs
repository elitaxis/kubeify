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
    assert_eq!(taken["reason"], "other_orgs_present", "{taken}");
    // Back to the pool: the ceiling applies again.
    expect(
        &o.put(
            &format!("/api/v1/servers/{server}/dedication"),
            json!({"org_id": null}),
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
