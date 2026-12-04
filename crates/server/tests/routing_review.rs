//! Phase 5 review fixes without Docker: the panel domain while the
//! bootstrap port is closed, cross-org wildcard ownership, and the
//! routing revision race.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use kubeify_core::{OrgId, ServerId};
use kubeify_db::testing::TestDatabase;
use kubeify_server::certs::{EdgeTarget, RoutedHost, set_routed_hosts};
use serde_json::{Value, json};

use common::{Api, expect};

async fn add_server(db: &TestDatabase, name: &str) -> ServerId {
    let id = ServerId::generate();
    sqlx::query("INSERT INTO servers (id, name, status) VALUES ($1, $2, 'offline')")
        .bind(id.as_uuid())
        .bind(name)
        .execute(&db.pool)
        .await
        .unwrap();
    id
}

/// An app resource in a fresh project of `org` (returns its ID).
async fn app(api: &Api, org: &str, slug: &str, server: ServerId) -> String {
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": slug}),
        )
        .await,
        201,
    );
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": slug, "slug": slug, "kind": "app",
                   "placement": {"server_id": server.to_string()},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"},
                            "ports": [{"container_port": 80}]}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn add_domain(api: &Api, resource: &str, host: &str) -> (u16, Value) {
    let (st, v) = api
        .post(
            &format!("/api/v1/resources/{resource}/domains"),
            json!({"hostname": host}),
        )
        .await;
    (st.as_u16(), v)
}

#[tokio::test]
async fn panel_domain_changes_wait_for_readiness_while_bootstrap_is_closed() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    // A working panel domain with the bootstrap port closed (set directly:
    // the readiness check needs real HTTPS).
    sqlx::query(
        "UPDATE routing_settings SET panel_domain = 'old.panel-test.net', bootstrap_disabled = TRUE",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    // A new name that does not work yet: refused with 412, kept pending,
    // and the current name keeps serving.
    let r = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "New.Panel-Test.net"}),
        )
        .await,
        412,
    );
    let detail = r["detail"].as_str().unwrap();
    assert!(detail.contains("new.panel-test.net is not ready"), "{r}");
    assert!(detail.contains("stays at old.panel-test.net"), "{r}");
    let v = expect(&api.get("/api/v1/instance/routing").await, 200);
    assert_eq!(v["panel_domain"], "old.panel-test.net");
    assert_eq!(v["panel_domain_pending"], "new.panel-test.net");
    assert_eq!(v["bootstrap_disabled"], true);
    // Retrying re-checks and still refuses.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "new.panel-test.net"}),
        )
        .await,
        412,
    );
    // The pending name is not available as the wildcard base either.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "new.panel-test.net"}),
        )
        .await,
        422,
    );
    // Sending the current name cancels the pending change.
    let v = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "old.panel-test.net"}),
        )
        .await,
        200,
    );
    assert_eq!(v["panel_domain"], "old.panel-test.net");
    assert_eq!(v["panel_domain_pending"], serde_json::Value::Null);
    assert_eq!(v["bootstrap_disabled"], true);
    // Removing the panel domain reopens the bootstrap port (never locks
    // anyone out).
    let v = expect(
        &api.put("/api/v1/instance/routing", json!({"panel_domain": ""}))
            .await,
        200,
    );
    assert_eq!(v["panel_domain"], serde_json::Value::Null);
    assert_eq!(v["bootstrap_disabled"], false);
    // With the bootstrap port open, a change applies directly.
    let v = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "panel.panel-test.net"}),
        )
        .await,
        200,
    );
    assert_eq!(v["panel_domain"], "panel.panel-test.net");
    assert_eq!(v["panel_domain_pending"], serde_json::Value::Null);
    s.shutdown().await;
}

#[tokio::test]
async fn wildcards_never_cover_other_orgs_or_instance_names() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org_a) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    let org_a = org_a.to_string();
    let org_b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ra = app(&api, &org_a, "alpha", server).await;
    let rb = app(&api, &org_b, "bravo", server).await;

    // A wildcard covering another org's name is refused; the same org may.
    assert_eq!(add_domain(&api, &ra, "x.apps.t3.net").await.0, 201);
    let (st, v) = add_domain(&api, &rb, "*.apps.t3.net").await;
    assert_eq!(st, 409, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("x.apps.t3.net"),
        "{v}"
    );
    assert_eq!(add_domain(&api, &ra, "*.apps.t3.net").await.0, 201);
    // A www alias counts as a name too.
    let (st, _) = api
        .post(
            &format!("/api/v1/resources/{ra}/domains"),
            json!({"hostname": "site.t3.net", "www_redirect": "www_to_apex"}),
        )
        .await;
    assert_eq!(st.as_u16(), 201);
    assert_eq!(add_domain(&api, &rb, "*.site.t3.net").await.0, 409);
    // A name under another org's wildcard is refused.
    assert_eq!(add_domain(&api, &rb, "*.other.t3.net").await.0, 201);
    let (st, v) = add_domain(&api, &ra, "y.other.t3.net").await;
    assert_eq!(st, 409, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("wildcard"), "{v}");
    // Deeper names are not covered (a wildcard covers one label).
    assert_eq!(add_domain(&api, &ra, "a.b.other.t3.net").await.0, 201);

    // Instance-owned names: the panel domain and the wildcard base.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "panel.p.t3.net", "preview_base_domain": "gen.t3.net"}),
        )
        .await,
        200,
    );
    assert_eq!(add_domain(&api, &rb, "*.p.t3.net").await.0, 409);
    assert_eq!(add_domain(&api, &ra, "*.gen.t3.net").await.0, 409);
    assert_eq!(add_domain(&api, &ra, "foo.gen.t3.net").await.0, 409);

    // Org wildcard bases.
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org_b}/routing"),
            json!({"preview_base_domain": "bbase.t3.net"}),
        )
        .await,
        200,
    );
    assert_eq!(add_domain(&api, &ra, "q.bbase.t3.net").await.0, 409);
    assert_eq!(add_domain(&api, &ra, "*.bbase.t3.net").await.0, 409);
    // An org base over names another org uses (or its wildcard) is refused.
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org_a}/routing"),
            json!({"preview_base_domain": "other.t3.net"}),
        )
        .await,
        409,
    );
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org_b}/routing"),
            json!({"preview_base_domain": "apps.t3.net"}),
        )
        .await,
        409,
    );
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org_a}/routing"),
            json!({"preview_base_domain": "bbase.t3.net"}),
        )
        .await,
        409,
    );
    s.shutdown().await;
}

#[tokio::test]
async fn instance_dns_providers_serve_org_names_only_under_the_instance_base() {
    use kubeify_server::certs::acme;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org_id = OrgId::from_uuid(org);
    // An instance provider with no zone list (it would answer anything).
    expect(
        &api.post(
            "/api/v1/instance/dns-providers",
            json!({"name": "Instance CF", "kind": "cloudflare",
                   "credentials": {"api_token": "instance-token"}}),
        )
        .await,
        201,
    );
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "gen.t3.net"}),
        )
        .await,
        200,
    );
    // Certificate rows to ask about.
    let row = |org: Option<OrgId>, name: &'static str| {
        let pool = db.pool.clone();
        async move {
            let mut conn = pool.acquire().await.unwrap();
            kubeify_db::certs::insert_certificate(
                &mut conn,
                &kubeify_db::certs::NewCertificate {
                    id: uuid::Uuid::now_v7(),
                    org_id: org,
                    source: "custom",
                    name,
                    domains: &[name.to_owned()],
                    auto: false,
                    challenge: None,
                    dns_provider_id: None,
                    key_type: "ecdsa_p256",
                    created_by: None,
                },
            )
            .await
            .unwrap()
        }
    };
    let state = s.state();
    // An org's own name: the instance provider is not offered.
    let c = row(Some(org_id), "app.customer.net").await;
    let e = acme::provider_for(state, &c, "app.customer.net")
        .await
        .err()
        .unwrap();
    assert!(e.to_string().contains("no DNS provider"), "{e}");
    // Under the instance's wildcard base: it is.
    let c = row(Some(org_id), "web.gen.t3.net").await;
    assert!(
        acme::provider_for(state, &c, "web.gen.t3.net")
            .await
            .is_ok()
    );
    // Instance certificates use instance providers for any name.
    let c = row(None, "anything.t3.net").await;
    assert!(
        acme::provider_for(state, &c, "anything.t3.net")
            .await
            .is_ok()
    );
    assert!(acme::under_base("*.gen.t3.net", "gen.t3.net"));
    assert!(!acme::under_base("evilgen.t3.net", "gen.t3.net"));
    s.shutdown().await;
}

#[tokio::test]
async fn preview_names_share_one_wildcard_certificate() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // The test runs the passes itself: hold the `certs` leadership so the
    // server's reconciler (its first tick, every NOTIFY) cannot run its own
    // in between.
    let held = tokio_util::sync::CancellationToken::new();
    let (mut leader, election) =
        kubeify_db::LeaderElection::new(&db.pool, kubeify_server::certs::ROLE, "test")
            .spawn(held.clone());
    leader.acquired().await.unwrap();
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org_id = OrgId::from_uuid(org);
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "gen.t3.net"}),
        )
        .await,
        200,
    );
    let server = add_server(&db, "edge-1").await;
    let mut tx = db.pool.begin().await.unwrap();
    let hosts: Vec<RoutedHost> = ["pr-1", "pr-2", "pr-3"]
        .iter()
        .map(|l| RoutedHost {
            hostname: format!("{l}.gen.t3.net"),
            org_id: Some(org_id),
            domain_id: None,
        })
        .chain(std::iter::once(RoutedHost {
            hostname: "custom.customer.net".into(),
            org_id: Some(org_id),
            domain_id: None,
        }))
        .collect();
    set_routed_hosts(&mut tx, server, EdgeTarget::Edge, &hosts)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let names = || async {
        let mut v: Vec<(Option<uuid::Uuid>, Vec<String>)> =
            sqlx::query_as("SELECT org_id, domains FROM certificates WHERE auto ORDER BY domains")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        v.sort();
        v
    };
    // Without a DNS provider for the base: one HTTP-01 order per name, even
    // from overlapping passes (a leader change).
    let (a, b) = tokio::join!(
        kubeify_server::certs::reconcile::pass(s.state()),
        kubeify_server::certs::reconcile::pass(s.state())
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(names().await.len(), 4);
    assert_eq!(
        kubeify_server::certs::reconcile::preview_base_wildcard(s.state()).await,
        None
    );
    sqlx::query("DELETE FROM certificates")
        .execute(&db.pool)
        .await
        .unwrap();
    // With an instance provider for the zone: one instance-owned wildcard.
    expect(
        &api.post(
            "/api/v1/instance/dns-providers",
            json!({"name": "Instance CF", "kind": "cloudflare", "zones": ["t3.net"],
                   "credentials": {"api_token": "instance-token"}}),
        )
        .await,
        201,
    );
    kubeify_server::certs::reconcile::pass(s.state())
        .await
        .unwrap();
    assert_eq!(
        names().await,
        vec![
            (None, vec!["*.gen.t3.net".to_owned()]),
            (Some(org), vec!["custom.customer.net".to_owned()]),
        ]
    );
    s.shutdown().await;
    held.cancel();
    election.await.unwrap();
}

/// An org's wildcard order (DNS-01 through the org's own provider for the
/// zone) gets its issuance job at once and fails with the reason against
/// the closed test CA: the Phase 5 certificates e2e ("Issuing failed").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_org_wildcard_order_is_issued_and_fails_with_a_reason() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/dns-providers"),
            json!({"name": "Cloudflare", "kind": "cloudflare", "zones": ["certs.example.com"],
                   "credentials": {"api_token": "cf-token-not-real"}}),
        )
        .await,
        201,
    );
    let created = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates"),
            json!({"domains": ["*.certs.example.com"]}),
        )
        .await,
        201,
    );
    let c = &created["certificate"];
    assert_eq!(c["challenge"], "dns-01");
    assert_eq!(c["state"], "pending");
    let id = c["id"].as_str().unwrap().to_owned();
    let jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE kind = 'cert.issue' AND payload->>'certificate_id' = $1",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(jobs, 1, "the order enqueues its issuance");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let view = loop {
        let v = expect(&api.get(&format!("/api/v1/certificates/{id}")).await, 200);
        if v["state"] == "failed" {
            break v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the order never failed: {v}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let error = view["last_error"].as_str().unwrap();
    assert!(error.contains("Connection refused"), "{error}");
    s.shutdown().await;
}

#[tokio::test]
async fn a_stale_routing_document_never_gets_a_newer_revision() {
    use kubeify_core::routing::ServerRouting;
    use kubeify_server::routing::{Document, hash, record_document};
    let db = TestDatabase::migrated().await.unwrap();
    let server = add_server(&db, "edge-1").await;
    let doc = |acme: bool| Document {
        spec: ServerRouting {
            acme: if acme {
                kubeify_core::routing::model::AcmeTarget::Local
            } else {
                kubeify_core::routing::model::AcmeTarget::None
            },
            ..ServerRouting::default()
        },
        edge_hosts: Vec::new(),
        control_plane_hosts: Vec::new(),
    };
    // Instance B: snapshot revision 0, builds the newer document, stores it.
    let newer = doc(true);
    let rec = record_document(&db.pool, server, 0, &newer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.revision, 1);
    assert!(rec.changed);
    // Instance A built its (older) document from the same snapshot: refused,
    // nothing written; it must rebuild.
    assert!(
        record_document(&db.pool, server, 0, &doc(false))
            .await
            .unwrap()
            .is_none()
    );
    let row = kubeify_db::routing::server_routing(&db.pool, server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.revision, 1);
    assert_eq!(row.spec_hash, hash(&newer.spec));
    // Rebuilt from the current snapshot: the same document, no new revision.
    let rec = record_document(&db.pool, server, 1, &newer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.revision, 1);
    assert!(!rec.changed);
}
