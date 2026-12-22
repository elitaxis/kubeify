//! Kubernetes clusters (Phase 6, clusters half) against a real k3s running
//! in Docker (`kube_access::testing`, the image k3d uses; nothing touches
//! the host): importing its kubeconfig (and refusing exec plugins and
//! loopback API servers that are not allowlisted), reading nodes,
//! Kubeify's Traefik install, `kube_access::client` and the
//! `ClusterAccess` contract, cordon/drain (bare pods block, PodDisruption
//! Budgets hold, forced drains evict)/uncordon, the node endpoints, the
//! environment ↔ cluster binding and deletion guards.
//!
//! Skips when Docker is not available.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

mod common;

use std::time::Duration;

use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{Namespace, Node, Pod};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, DeleteParams, ListParams, PostParams};
use kubeify_core::EnvironmentId;
use kubeify_core::cluster::ClusterId;
use kubeify_db::testing::TestDatabase;
use kubeify_server::clusters::nodes;
use kubeify_server::kube_access::{self, testing::TestCluster};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::{Api as Http, expect};

async fn wait_op(api: &Http, cluster: &str, timeout: Duration) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ops = expect(
            &api.get(&format!("/api/v1/clusters/{cluster}/operations"))
                .await,
            200,
        );
        if let Some(op) = ops.as_array().and_then(|a| a.first())
            && !["queued", "running"].contains(&op["state"].as_str().unwrap_or_default())
        {
            return op.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "operation did not finish: {ops}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn pod_json(name: &str, labels: Value) -> Pod {
    serde_json::from_value(json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": { "name": name, "labels": labels },
        "spec": { "containers": [{ "name": "p", "image": kube_access::testing::PAUSE_IMAGE }],
                  "terminationGracePeriodSeconds": 0 }
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imported_cluster_end_to_end() {
    // Boxed: the whole flow as one future overflows the test thread's stack
    // in debug builds.
    Box::pin(imported_cluster_body()).await;
}

async fn imported_cluster_body() {
    if !kube_access::testing::docker_available().await {
        eprintln!("skipping: Docker is not available");
        return;
    }
    let cluster = TestCluster::start().await.expect("k3s in Docker");
    let db = TestDatabase::migrated().await.unwrap();
    let allowed = format!("127.0.0.1:{}", cluster.port);
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_DEPLOY_ALLOWED_INTERNAL_HOSTS", allowed.as_str()),
            ("KUBEIFY_CLUSTERS_HEALTH_INTERVAL", "1s"),
        ],
    )
    .await;
    let (owner, org) = common::first_owner(&db).await;
    let o = Http::new(&s, Some(&owner));
    let outsider = common::user(&db, "outsider@example.com").await;
    let x = Http::new(&s, Some(&outsider));

    // --- Refusals: exec plugins, loopback API servers not allowlisted ----
    let exec = cluster.kubeconfig.replace(
        "    client-certificate-data:",
        "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/sh\n    client-certificate-data:",
    );
    let bad = expect(
        &o.post(
            "/api/v1/clusters/import",
            json!({"name": "bad", "kubeconfig": exec}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"][0]["code"], "invalid_kubeconfig", "{bad}");
    assert!(
        bad["errors"][0]["field"]
            .as_str()
            .unwrap()
            .ends_with(".exec")
    );
    let other_port = cluster.kubeconfig.replace(
        &format!("127.0.0.1:{}", cluster.port),
        &format!("127.0.0.1:{}", cluster.port + 1),
    );
    let bad = expect(
        &o.post(
            "/api/v1/clusters/import",
            json!({"name": "bad", "kubeconfig": other_port}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"][0]["code"], "api_server_not_allowed", "{bad}");
    assert!(
        bad["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("loopback")
    );
    let metadata = cluster.kubeconfig.replace(
        &format!("127.0.0.1:{}", cluster.port),
        "169.254.169.254:443",
    );
    let bad = expect(
        &o.post(
            "/api/v1/clusters/import",
            json!({"name": "bad", "kubeconfig": metadata}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"][0]["code"], "api_server_not_allowed", "{bad}");
    // Not an instance admin: refused.
    expect(
        &x.post(
            "/api/v1/clusters/import",
            json!({"name": "x", "kubeconfig": cluster.kubeconfig}),
        )
        .await,
        403,
    );

    // --- Import -----------------------------------------------------------
    let imported = expect(
        &o.post(
            "/api/v1/clusters/import",
            json!({"name": "test", "kubeconfig": cluster.kubeconfig}),
        )
        .await,
        201,
    );
    let id = imported["cluster"]["id"].as_str().unwrap().to_owned();
    assert_eq!(imported["cluster"]["kind"], "imported");
    assert_eq!(imported["manages_nodes"], false);
    assert!(
        imported["cluster"]["kubernetes_version"]
            .as_str()
            .unwrap()
            .starts_with("v1.36"),
        "{imported}"
    );
    assert_eq!(imported["cluster"]["capabilities"]["nodes:list"], true);
    // Council R2 (GLM 6 N1): a detected k3s gets its pod and Service
    // networks recorded (the tenant egress policy excludes them).
    assert_eq!(
        imported["cluster"]["cluster_cidr"], "10.42.0.0/16",
        "{imported}"
    );
    assert_eq!(
        imported["cluster"]["service_cidr"], "10.43.0.0/16",
        "{imported}"
    );
    let node = &imported["nodes"][0];
    assert_eq!(node["name"], "test-node", "{imported}");
    assert_eq!(node["status"]["label"], "Ready", "{node}");
    assert_eq!(node["role"], "server");
    // The kubeconfig is never returned.
    assert!(!imported.to_string().contains("client-key-data"));
    let dup = expect(
        &o.post(
            "/api/v1/clusters/import",
            json!({"name": "test", "kubeconfig": cluster.kubeconfig}),
        )
        .await,
        409,
    );
    assert_eq!(dup["code"], "already_exists");
    // Org owners read the pool; outsiders do not.
    expect(&o.get("/api/v1/clusters").await, 200);
    expect(&x.get("/api/v1/clusters").await, 403);

    // Kubeify's Traefik is installed by the `addons` operation.
    let op = wait_op(&o, &id, Duration::from_secs(120)).await;
    assert_eq!(op["kind"], "addons");
    assert_eq!(op["state"], "succeeded", "{op}");
    let client = kube_access::client(s.state(), ClusterId::from_uuid(id.parse().unwrap()))
        .await
        .unwrap();
    let crds: Api<CustomResourceDefinition> = Api::all(client.clone());
    assert!(
        crds.get_opt("ingressroutes.traefik.io")
            .await
            .unwrap()
            .is_some()
    );
    let deps: Api<Deployment> = Api::namespaced(client.clone(), "kubeify-system");
    let traefik = deps.get("kubeify-traefik").await.unwrap();
    let args = traefik.spec.unwrap().template.spec.unwrap().containers[0]
        .args
        .clone()
        .unwrap();
    assert!(args.contains(&"--metrics.prometheus=true".to_owned()));
    let ns: Api<Namespace> = Api::all(client.clone());
    let sys = ns.get("kubeify-system").await.unwrap();
    assert_eq!(
        sys.metadata.labels.unwrap()["pod-security.kubernetes.io/enforce"],
        "restricted"
    );

    // --- The ClusterAccess contract ---------------------------------------
    let access = s.state().k8s.access().expect("cluster access installed");
    let targets = access.clusters().await.unwrap();
    let t = targets
        .iter()
        .find(|t| t.cluster_id.to_string() == id)
        .expect("cluster listed");
    assert_eq!(t.ingress_namespace, "kubeify-system");
    assert_eq!(t.websecure_entrypoint, "websecure");
    let c2 = access.client(id.parse().unwrap()).await.unwrap();
    c2.apiserver_version().await.unwrap();

    // --- Imported clusters: node lifecycle is read-only --------------------
    let r = expect(
        &o.post(
            &format!("/api/v1/clusters/{id}/nodes/test-node/cordon"),
            json!({}),
        )
        .await,
        409,
    );
    assert_eq!(r["reason"], "imported_cluster");

    // --- Node operations (the code k3s clusters use) -------------------------
    let pods: Api<Pod> = Api::namespaced(client.clone(), "default");
    let deps: Api<Deployment> = Api::namespaced(client.clone(), "default");
    let web: Deployment = serde_json::from_value(json!({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": { "name": "web" },
        "spec": { "replicas": 2, "selector": { "matchLabels": { "app": "web" } },
                  "template": { "metadata": { "labels": { "app": "web" } },
                                "spec": { "containers": [{ "name": "p", "image": kube_access::testing::PAUSE_IMAGE }],
                                          "terminationGracePeriodSeconds": 0 } } }
    }))
    .unwrap();
    deps.create(&PostParams::default(), &web).await.unwrap();
    pods.create(
        &PostParams::default(),
        &pod_json("bare", json!({"app": "bare"})),
    )
    .await
    .unwrap();
    let pdbs: Api<PodDisruptionBudget> = Api::namespaced(client.clone(), "default");
    let pdb: PodDisruptionBudget = serde_json::from_value(json!({
        "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
        "metadata": { "name": "web" },
        "spec": { "minAvailable": 2, "selector": { "matchLabels": { "app": "web" } } }
    }))
    .unwrap();
    pdbs.create(&PostParams::default(), &pdb).await.unwrap();
    // Both web pods Ready and the budget observed (pods that are not
    // running yet are always evictable).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    loop {
        let healthy = pdbs
            .get("web")
            .await
            .unwrap()
            .status
            .is_some_and(|s| s.current_healthy == 2 && s.disruptions_allowed == 0);
        if healthy {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "web pods not Ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let plan = nodes::drain_plan(&client, "test-node", false)
        .await
        .unwrap();
    assert_eq!(plan.blockers.len(), 1, "{plan:?}");
    assert_eq!(plan.blockers[0].pod, "default/bare");
    assert!(
        plan.evict
            .iter()
            .filter(|p| p.starts_with("default/web-"))
            .count()
            == 2
    );
    assert!(
        plan.skipped.iter().all(|s| !s.pod.starts_with("default/")),
        "{plan:?}"
    );
    let cancel = CancellationToken::new();
    let e = nodes::drain(
        &client,
        "test-node",
        false,
        Duration::from_secs(10),
        &cancel,
        &|_| {},
    )
    .await
    .unwrap_err();
    assert!(e.contains("Nothing will recreate them"), "{e}");
    let node_api: Api<Node> = Api::all(client.clone());
    let n = node_api.get("test-node").await.unwrap();
    assert_eq!(n.spec.unwrap().unschedulable, Some(true), "cordoned first");
    // The PodDisruptionBudget would hold forever on this single-node
    // cluster (the evicted pods cannot run anywhere else): the drain
    // deletes the protected pods with a warning instead of stalling.
    let reports = std::sync::Mutex::new(Vec::<String>::new());
    let plan = nodes::drain(
        &client,
        "test-node",
        true,
        Duration::from_secs(120),
        &cancel,
        &|m| reports.lock().unwrap().push(m),
    )
    .await
    .unwrap();
    let reports = reports.into_inner().unwrap();
    assert!(
        reports.iter().any(
            |m| m.starts_with("Warning: No other server can run default/web-")
                && m.contains("despite its availability protection")
        ),
        "{reports:?}"
    );
    pdbs.delete("web", &DeleteParams::default()).await.unwrap();
    assert_eq!(
        plan.evict
            .iter()
            .filter(|p| p.starts_with("default/web-"))
            .count(),
        2,
        "{plan:?}"
    );
    let left: Vec<String> = nodes::pods_on(&client, "test-node")
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.namespace == "default")
        .map(|p| p.name)
        .collect();
    assert!(left.is_empty(), "drained: {left:?}");
    nodes::set_unschedulable(&client, "test-node", false)
        .await
        .unwrap();
    let n = node_api.get("test-node").await.unwrap();
    assert_ne!(n.spec.unwrap().unschedulable, Some(true));

    // --- The node endpoints (as for a provisioned cluster) --------------------
    // With a short-lived token that is not due (a k3s cluster without one
    // counts as on the legacy token Secret, and the clusters leader would
    // queue a reconfigure that the drain below then waits behind).
    sqlx::query(
        "UPDATE clusters SET kind = 'k3s', credential_expires_at = now() + interval '365 days'
         WHERE id = $1",
    )
    .bind(uuid::Uuid::parse_str(&id).unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    let v = expect(
        &o.post(
            &format!("/api/v1/clusters/{id}/nodes/test-node/cordon"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(v["unschedulable"], true, "{v}");
    assert_eq!(v["status"]["label"], "Ready, new apps paused");
    let v = expect(
        &o.post(
            &format!("/api/v1/clusters/{id}/nodes/test-node/uncordon"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(v["unschedulable"], false);
    let plan = expect(
        &o.get(&format!("/api/v1/clusters/{id}/nodes/test-node/drain-plan"))
            .await,
        200,
    );
    assert!(plan["blockers"].as_array().unwrap().is_empty(), "{plan}");
    expect(
        &o.post(
            &format!("/api/v1/clusters/{id}/nodes/test-node/drain"),
            json!({"timeout_secs": 120}),
        )
        .await,
        202,
    );
    // One operation at a time.
    let busy = o
        .post(&format!("/api/v1/clusters/{id}/addons"), json!({}))
        .await;
    assert!(busy.0 == 409 || busy.0 == 202, "{busy:?}");
    let op = wait_op(&o, &id, Duration::from_secs(150)).await;
    if op["kind"] == "drain" {
        assert_eq!(op["state"], "succeeded", "{op}");
    }
    expect(
        &o.post(
            &format!("/api/v1/clusters/{id}/nodes/test-node/uncordon"),
            json!({}),
        )
        .await,
        200,
    );
    // The last control-plane node cannot be removed.
    let r = expect(
        &o.delete(
            &format!("/api/v1/clusters/{id}/nodes/test-node"),
            Some(json!({"confirm": "test-node"})),
        )
        .await,
        409,
    );
    assert_eq!(r["reason"], "control_plane_size", "{r}");
    // Upgrade plans need a newer catalogued version than every node runs.
    let r = o
        .get(&format!(
            "/api/v1/clusters/{id}/upgrade-plan?version=v1.37.2%2Bk3s1"
        ))
        .await;
    let plan = expect(&r, 200);
    assert_eq!(plan["steps"][0]["node"], "test-node", "{plan}");
    assert_eq!(plan["steps"][0]["to"], "v1.37.2+k3s1");
    let r = o
        .get(&format!(
            "/api/v1/clusters/{id}/upgrade-plan?version=v1.35.10%2Bk3s1"
        ))
        .await;
    assert_eq!(r.0, 412, "downgrade refused: {r:?}");
    sqlx::query(
        "UPDATE clusters SET kind = 'imported', credential_expires_at = NULL WHERE id = $1",
    )
    .bind(uuid::Uuid::parse_str(&id).unwrap())
    .execute(&db.pool)
    .await
    .unwrap();

    // --- Environment binding --------------------------------------------------
    let project = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let pid = project["project"]["id"].as_str().unwrap().to_owned();
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let runtime = format!("/api/v1/environments/{env}/runtime");
    let v = expect(&o.get(&runtime).await, 200);
    assert_eq!(v["mode"], "docker");
    let v = expect(&o.put(&runtime, json!({"cluster_id": id})).await, 200);
    assert_eq!(v["mode"], "kubernetes");
    let ns = v["namespace"].as_str().unwrap().to_owned();
    assert!(ns.starts_with("shop-production-"), "{ns}");
    let target = access
        .environment_target(EnvironmentId::from_uuid(env.parse().unwrap()))
        .await
        .unwrap()
        .expect("bound");
    assert_eq!(target.namespace, ns);
    assert_eq!(target.cluster.cluster_id.to_string(), id);
    // Namespaces are unique per cluster: a taken short name makes the next
    // environment use a longer suffix, and the database refuses a clash.
    let other = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Other", "environments": ["staging"]}),
        )
        .await,
        201,
    );
    let env2 = other["environments"][0]["id"].as_str().unwrap().to_owned();
    let cands = kubeify_core::cluster::environment_namespace_candidates(
        "other",
        "staging",
        env2.parse().unwrap(),
    );
    let set_ns = |ns: String| {
        let pool = db.pool.clone();
        let env = env.clone();
        async move {
            sqlx::query("UPDATE environments SET cluster_namespace = $2 WHERE id = $1")
                .bind(uuid::Uuid::parse_str(&env).unwrap())
                .bind(ns)
                .execute(&pool)
                .await
        }
    };
    set_ns(cands[0].clone()).await.unwrap();
    let v = expect(
        &o.put(
            &format!("/api/v1/environments/{env2}/runtime"),
            json!({"cluster_id": id}),
        )
        .await,
        200,
    );
    assert_eq!(v["namespace"], cands[1], "{v}");
    let clash = set_ns(cands[1].clone()).await;
    assert!(
        clash.is_err_and(|e| e.to_string().contains("environments_cluster_namespace_key")),
        "the unique index refuses a shared namespace"
    );
    set_ns(ns.clone()).await.unwrap();
    expect(
        &o.put(
            &format!("/api/v1/environments/{env2}/runtime"),
            json!({"cluster_id": null}),
        )
        .await,
        200,
    );
    // A resource pins the target.
    let rid = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2, $3, $4, 'app', 'api', 'Api', '{}'::jsonb)",
    )
    .bind(rid)
    .bind(uuid::Uuid::parse_str(&org.to_string()).unwrap())
    .bind(uuid::Uuid::parse_str(&pid).unwrap())
    .bind(uuid::Uuid::parse_str(&env).unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    let r = expect(&o.put(&runtime, json!({"cluster_id": null})).await, 409);
    assert_eq!(r["reason"], "environment_has_resources");
    // A cluster in use cannot be deleted.
    let r = expect(
        &o.delete(
            &format!("/api/v1/clusters/{id}"),
            Some(json!({"confirm": "test"})),
        )
        .await,
        409,
    );
    assert_eq!(r["reason"], "cluster_in_use");
    sqlx::query("UPDATE resources SET deleted_at = now(), purge_after = now() WHERE id = $1")
        .bind(rid)
        .execute(&db.pool)
        .await
        .unwrap();
    // Council R2 (DS 6 N1): a deleted resource still in its recovery
    // window pins the target too (its namespace would leave every purge
    // path); once purged, the runtime changes.
    let r = expect(&o.put(&runtime, json!({"cluster_id": null})).await, 409);
    assert_eq!(r["reason"], "environment_has_deleted_resources");
    sqlx::query("DELETE FROM resources WHERE id = $1")
        .bind(rid)
        .execute(&db.pool)
        .await
        .unwrap();
    let v = expect(&o.put(&runtime, json!({"cluster_id": null})).await, 200);
    assert_eq!(v["mode"], "docker");

    // --- Delete (imported: forgotten, the cluster untouched) --------------------
    expect(
        &o.delete(
            &format!("/api/v1/clusters/{id}"),
            Some(json!({"confirm": "nope"})),
        )
        .await,
        422,
    );
    let r = o
        .delete(
            &format!("/api/v1/clusters/{id}"),
            Some(json!({"confirm": "test"})),
        )
        .await;
    assert_eq!(r.0, 204, "{r:?}");
    expect(&o.get(&format!("/api/v1/clusters/{id}")).await, 404);
    assert!(
        kube_access::client(s.state(), ClusterId::from_uuid(id.parse().unwrap()))
            .await
            .is_err(),
        "credentials forgotten"
    );
    // Still there: Kubeify left the cluster alone.
    let pods_all: Api<Pod> = Api::all(cluster.client().await.unwrap());
    pods_all.list(&ListParams::default()).await.unwrap();

    // Audit trail.
    let audit = expect(
        &o.get("/api/v1/instance/audit?action=cluster.import").await,
        200,
    );
    assert!(audit.to_string().contains("cluster.import"), "{audit}");

    s.shutdown().await;
    cluster.stop().await;
}
