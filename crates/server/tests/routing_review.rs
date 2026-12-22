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
    assert!(detail.contains("new.panel-test.net isn’t ready"), "{r}");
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
    // While the instance has a single org, an instance Cloudflare
    // connection whose zones hold the org's name answers for it (n78);
    // with a second org it no longer does.
    sqlx::query("UPDATE cloudflare_connections SET zones = $1 WHERE org_id IS NULL")
        .bind(json!([{"id": "zone-customer", "name": "customer.net"}]))
        .execute(&db.pool)
        .await
        .unwrap();
    let c = row(Some(org_id), "shop.customer.net").await;
    assert!(
        acme::provider_for(state, &c, "shop.customer.net")
            .await
            .is_ok()
    );
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let e = acme::provider_for(state, &c, "shop.customer.net")
        .await
        .err()
        .unwrap();
    assert!(e.to_string().contains("no DNS provider"), "{e}");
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
        origin: Default::default(),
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

/// Council P5 R1 (DS M6, GLM F6): one instance-name check for domain
/// writes and for the panel domain, the instance and org wildcard bases:
/// the base apex, the public base URL's host, org wildcards and bases
/// covering a name the instance takes.
#[tokio::test]
async fn instance_names_are_checked_both_ways() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org_a) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "https://ctl.pub.t3.net"),
        ],
    )
    .await;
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
    let put_settings = |body: Value| {
        let api = &api;
        async move {
            let (st, v) = api.put("/api/v1/instance/routing", body).await;
            (st.as_u16(), v)
        }
    };

    // The instance base apex itself is not an org's name.
    assert_eq!(
        put_settings(json!({"preview_base_domain": "gen.t3.net"}))
            .await
            .0,
        200
    );
    let (st, v) = add_domain(&api, &ra, "gen.t3.net").await;
    assert_eq!(st, 409, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("generated addresses"),
        "{v}"
    );

    // The public base URL's host, and any wildcard covering it.
    let (st, v) = add_domain(&api, &ra, "ctl.pub.t3.net").await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(add_domain(&api, &rb, "*.pub.t3.net").await.0, 409);

    // An org wildcard base equal to, or one label under, the instance base,
    // or covering the public host: refused.
    for b in ["gen.t3.net", "acme.gen.t3.net", "pub.t3.net"] {
        let (st, v) = api
            .put(
                &format!("/api/v1/orgs/{org_b}/routing"),
                json!({"preview_base_domain": b}),
            )
            .await;
        assert_eq!(st.as_u16(), 409, "{b}: {v}");
    }

    // The panel domain under an org's wildcard domain would be served by
    // that org: refused (before, only exact names were checked).
    assert_eq!(add_domain(&api, &ra, "*.wild.t3.net").await.0, 201);
    let (st, v) = put_settings(json!({"panel_domain": "panel.wild.t3.net"})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("wildcard"), "{v}");
    // ...and the instance base where an org has the wildcard.
    let (st, v) = put_settings(json!({"preview_base_domain": "wild.t3.net"})).await;
    assert_eq!(st, 409, "{v}");
    // ...or the base apex as an org's domain.
    assert_eq!(add_domain(&api, &ra, "apex.t3.net").await.0, 201);
    assert_eq!(
        put_settings(json!({"preview_base_domain": "apex.t3.net"}))
            .await
            .0,
        409
    );
    // The panel domain on, or one label under, an org's wildcard base.
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org_b}/routing"),
            json!({"preview_base_domain": "bbase.t3.net"}),
        )
        .await,
        200,
    );
    assert_eq!(
        put_settings(json!({"panel_domain": "bbase.t3.net"}))
            .await
            .0,
        409
    );
    assert_eq!(
        put_settings(json!({"panel_domain": "x.bbase.t3.net"}))
            .await
            .0,
        409
    );
    assert_eq!(
        put_settings(json!({"preview_base_domain": "bbase.t3.net"}))
            .await
            .0,
        409
    );
    // Nothing changed by the refused writes.
    let v = expect(&api.get("/api/v1/instance/routing").await, 200);
    assert_eq!(v["preview_base_domain"], "gen.t3.net");
    assert_eq!(v["panel_domain"], Value::Null);

    // GLM F6: org names already under a new base are listed.
    assert_eq!(add_domain(&api, &rb, "shop.newbase.t3.net").await.0, 201);
    let (st, v) = put_settings(json!({"preview_base_domain": "newbase.t3.net"})).await;
    assert_eq!(st, 200, "{v}");
    let w = v["warnings"].to_string();
    assert!(w.contains("shop.newbase.t3.net"), "{v}");
    s.shutdown().await;
}

/// Council P5 R1 (GLM F4): generated and preview domains keep their name.
#[tokio::test]
async fn generated_domains_keep_their_hostname() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    let r = app(&api, &org.to_string(), "gen", server).await;
    let (st, d) = add_domain(&api, &r, "web.gen-keep.net").await;
    assert_eq!(st, 201, "{d}");
    let id = d["id"].as_str().unwrap().to_owned();
    for kind in ["generated", "preview"] {
        sqlx::query("UPDATE domains SET kind = $1 WHERE id = $2::uuid")
            .bind(kind)
            .bind(&id)
            .execute(&db.pool)
            .await
            .unwrap();
        let (st, v) = api
            .put(
                &format!("/api/v1/domains/{id}"),
                json!({"hostname": "other.gen-keep.net"}),
            )
            .await;
        assert_eq!(st.as_u16(), 422, "{kind}: {v}");
        assert_eq!(v["errors"][0]["code"], "generated_hostname", "{v}");
        // Other options still change.
        let v = expect(
            &api.put(
                &format!("/api/v1/domains/{id}"),
                json!({"hostname": "web.gen-keep.net", "https_redirect": false}),
            )
            .await,
            200,
        );
        assert_eq!(v["https_redirect"], false);
    }
    s.shutdown().await;
}

/// Council P5 R1 (GLM F1): `/api/v1/ready` answers a panel probe only with
/// the answer this installation stored, so the panel check proves the name
/// reaches this instance.
#[tokio::test]
async fn ready_answers_only_this_instances_probes() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, None);
    let nonce = "0123456789abcdef0123456789abcdef";
    kubeify_db::routing::put_panel_probe(&db.pool, nonce, "the-answer", 60)
        .await
        .unwrap();
    let v = expect(&api.get(&format!("/api/v1/ready?probe={nonce}")).await, 200);
    assert_eq!(v["probe"], "the-answer");
    for other in [
        "ffffffffffffffffffffffffffffffff",
        "short",
        "not-hex-not-hex-not-hex-not-hex!",
    ] {
        let v = expect(&api.get(&format!("/api/v1/ready?probe={other}")).await, 200);
        assert!(v.get("probe").is_none(), "{other}: {v}");
    }
    let v = expect(&api.get("/api/v1/ready").await, 200);
    assert!(v.get("probe").is_none(), "{v}");
    // Expired probes are not answered.
    kubeify_db::routing::delete_panel_probe(&db.pool, nonce)
        .await
        .unwrap();
    let v = expect(&api.get(&format!("/api/v1/ready?probe={nonce}")).await, 200);
    assert!(v.get("probe").is_none(), "{v}");
    s.shutdown().await;
}

/// Council P5 R1 (GLM F3): without a working control-plane mesh address
/// the HTTP-01 upstreams keep the last address that worked; with none ever,
/// orders for names routed only there wait with an explicit reason instead
/// of failing at the CA.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http01_paths_fall_back_and_report_when_missing() {
    use kubeify_server::routing::{acme_mesh_urls, http01_blocked};
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "300ms")]).await;
    let api = Api::new(&s, Some(&owner));
    let cp = add_server(&db, "cp-1").await;
    sqlx::query("UPDATE servers SET is_control_plane = TRUE WHERE id = $1")
        .bind(cp.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let edge = add_server(&db, "edge-1").await;
    let mut conn = db.pool.acquire().await.unwrap();

    // No mesh report ever: no path, and orders wait with the reason.
    assert!(acme_mesh_urls(&mut conn).await.unwrap().is_empty());
    let why = http01_blocked(&mut conn, edge).await.unwrap().unwrap();
    assert!(
        why.contains("certificate provider can’t reach Kubeify through edge-1"),
        "{why}"
    );
    assert_eq!(http01_blocked(&mut conn, cp).await.unwrap(), None);
    let mut tx = db.pool.begin().await.unwrap();
    set_routed_hosts(
        &mut tx,
        edge,
        EdgeTarget::Edge,
        &[RoutedHost {
            hostname: "blocked.t3.net".into(),
            org_id: Some(OrgId::from_uuid(org)),
            domain_id: None,
        }],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let status = loop {
        let v = expect(
            &api.get(&format!(
                "/api/v1/orgs/{org}/certificates/status?hostnames=blocked.t3.net"
            ))
            .await,
            200,
        );
        if v.to_string()
            .contains("certificate provider can’t reach Kubeify through")
        {
            break v;
        }
        assert!(tokio::time::Instant::now() < deadline, "{v}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    assert!(status.to_string().contains("\"pending\""), "{status}");
    // Never counted as a CA failure.
    let failures: i32 = sqlx::query_scalar(
        "SELECT failures FROM certificates WHERE 'blocked.t3.net' = ANY(domains)",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(failures, 0);

    // A working address is used and remembered...
    kubeify_db::mesh::record_mesh_status(
        &mut *conn,
        cp,
        &json!({"overlay_address": "10.77.0.1/16", "error": ""}),
        1,
    )
    .await
    .unwrap();
    let up = acme_mesh_urls(&mut conn).await.unwrap();
    assert_eq!(up.len(), 1);
    assert!(up[0].starts_with("http://10.77.0.1:"), "{up:?}");
    assert_eq!(http01_blocked(&mut conn, edge).await.unwrap(), None);
    // ...and kept while the status shows no working address.
    kubeify_db::mesh::record_mesh_status(
        &mut *conn,
        cp,
        &json!({"overlay_address": "", "error": "handshake pending"}),
        2,
    )
    .await
    .unwrap();
    assert_eq!(acme_mesh_urls(&mut conn).await.unwrap(), up);
    drop(conn);
    s.shutdown().await;
}

/// Council R2 (DS 5 #1): an org cannot order certificates for names
/// another org routes or for the instance's names (the shared HTTP-01
/// responder would validate them and the CA's duplicate limit is per name
/// set); names nobody routes stay allowed. Checked again at order time.
#[tokio::test]
async fn certificates_only_for_names_no_one_else_routes() {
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
    assert_eq!(add_domain(&api, &ra, "shop.c5.net").await.0, 201);
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "panel.c5.net"}),
        )
        .await,
        200,
    );
    let order = |org: String, names: Value| {
        let api = api.clone();
        async move {
            api.post(
                &format!("/api/v1/orgs/{org}/certificates"),
                json!({"domains": names, "challenge": "http-01"}),
            )
            .await
        }
    };
    // Another org's routed name, and the panel: refused.
    let (st, v) = order(org_b.clone(), json!(["shop.c5.net"])).await;
    assert_eq!(st.as_u16(), 409, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("Only the organization handling traffic for"),
        "{v}"
    );
    let (st, v) = order(org_b.clone(), json!(["www.free.c5.net", "panel.c5.net"])).await;
    assert_eq!(st.as_u16(), 409, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("panel.c5.net"),
        "{v}"
    );
    // The routing org may; a name nobody routes is allowed.
    let (st, v) = order(org_a.clone(), json!(["shop.c5.net"])).await;
    assert_eq!(st.as_u16(), 201, "{v}");
    let (st, v) = order(org_b.clone(), json!(["late.c5.net"])).await;
    assert_eq!(st.as_u16(), 201, "{v}");
    let late: uuid::Uuid = v["certificate"]["id"].as_str().unwrap().parse().unwrap();
    // Routed by org A afterwards: org B's next order is refused before the
    // CA is contacted.
    assert_eq!(add_domain(&api, &ra, "late.c5.net").await.0, 201);
    let cert = kubeify_db::certs::get_certificate(&db.pool, late)
        .await
        .unwrap()
        .unwrap();
    let e = kubeify_server::certs::acme::order(s.state(), &cert, None)
        .await
        .err()
        .unwrap();
    assert!(
        e.to_string()
            .contains("Only the organization handling traffic for"),
        "{e}"
    );
    s.shutdown().await;
}

/// Council R3 (DS 5 #1): an org may order a certificate for its own
/// generated name under the instance's wildcard base (and renew one it
/// has) — the rule against names there applies only to names it does not
/// route. A failed manual certificate does not keep the reconciler from
/// ordering an automatic one for the routed name.
#[tokio::test]
async fn own_generated_names_get_certificates() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org_a) = common::first_owner(&db).await;
    // No CA is ever reached: the directory is a closed local port.
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                "https://127.0.0.1:9/directory",
            ),
            ("KUBEIFY_JOBS_ENABLED", "false"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    let org_a_s = org_a.to_string();
    let org_b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ra = app(&api, &org_a_s, "web", server).await;
    let (st, d) = add_domain(&api, &ra, "web-prod.gen.r3c5.net").await;
    assert_eq!(st, 201, "{d}");
    // Generated by the instance under its wildcard base.
    sqlx::query("UPDATE domains SET kind = 'generated' WHERE id = $1::uuid")
        .bind(d["id"].as_str().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "gen.r3c5.net"}),
        )
        .await,
        200,
    );
    let order = |org: String, names: Value| {
        let api = api.clone();
        async move {
            api.post(
                &format!("/api/v1/orgs/{org}/certificates"),
                json!({"domains": names, "challenge": "http-01"}),
            )
            .await
        }
    };
    let (st, v) = order(org_a_s.clone(), json!(["web-prod.gen.r3c5.net"])).await;
    assert_eq!(st.as_u16(), 201, "{v}");
    let id: uuid::Uuid = v["certificate"]["id"].as_str().unwrap().parse().unwrap();
    // Not another org, and not a name there nobody routes.
    let (st, v) = order(org_b, json!(["web-prod.gen.r3c5.net"])).await;
    assert_eq!(st.as_u16(), 409, "{v}");
    let (st, v) = order(org_a_s.clone(), json!(["free.gen.r3c5.net"])).await;
    assert_eq!(st.as_u16(), 409, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("generates addresses"),
        "{v}"
    );
    // The order passes the name check (it fails reaching the closed CA).
    let cert = kubeify_db::certs::get_certificate(&db.pool, id)
        .await
        .unwrap()
        .unwrap();
    let e = kubeify_server::certs::acme::order(s.state(), &cert, None)
        .await
        .err()
        .unwrap();
    let e = e.to_string();
    assert!(
        !e.contains("couldn’t get a certificate for") && !e.contains("generates addresses"),
        "{e}"
    );

    // The manual certificate failed: the reconciler orders an automatic
    // one for the routed name next to it.
    sqlx::query(
        "UPDATE certificates SET issue_state = 'failed', failures = 3,
             next_attempt_at = now() + interval '1 day' WHERE id = $1",
    )
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tls_routed_hosts (server_id, target, hostname, org_id)
         VALUES ($1, 'edge', 'web-prod.gen.r3c5.net', $2)
         ON CONFLICT (server_id, target, hostname) DO UPDATE SET org_id = EXCLUDED.org_id",
    )
    .bind(server.as_uuid())
    .bind(org_a)
    .execute(&db.pool)
    .await
    .unwrap();
    kubeify_server::certs::reconcile::pass(s.state())
        .await
        .unwrap();
    let auto: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM certificates
         WHERE auto AND org_id = $1 AND 'web-prod.gen.r3c5.net' = ANY(domains)",
    )
    .bind(org_a)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(auto, 1);
    // A failed automatic one is retried, not duplicated.
    sqlx::query("UPDATE certificates SET issue_state = 'failed' WHERE auto")
        .execute(&db.pool)
        .await
        .unwrap();
    kubeify_server::certs::reconcile::pass(s.state())
        .await
        .unwrap();
    let auto: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM certificates
         WHERE auto AND org_id = $1 AND 'web-prod.gen.r3c5.net' = ANY(domains)",
    )
    .bind(org_a)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(auto, 1);
    s.shutdown().await;
}

/// Council R2 (DS 5 #4): user-supplied hosts (RFC 2136 servers, Git,
/// webhooks) are kept off every control-plane host's own addresses, not
/// only the first host's.
#[tokio::test]
async fn internal_networks_cover_every_control_plane_host() {
    let db = TestDatabase::migrated().await.unwrap();
    for (name, addrs) in [
        ("cp-1", json!(["203.0.113.10", "192.168.1.10"])),
        ("cp-2", json!(["203.0.113.20", "10.20.0.5"])),
        ("worker", json!(["198.51.100.9"])),
    ] {
        sqlx::query(
            "INSERT INTO servers (id, name, status, is_control_plane, facts)
             VALUES ($1, $2, 'online', $3, jsonb_build_object('host_addresses', $4::jsonb))",
        )
        .bind(ServerId::generate().as_uuid())
        .bind(name)
        .bind(name != "worker")
        .bind(addrs)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let got = kubeify_db::servers::control_plane_host_addresses(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        got,
        ["10.20.0.5", "192.168.1.10", "203.0.113.10", "203.0.113.20"]
    );
}

/// Council R2 (DS 5 #5): an instance routing write (panel domain + base)
/// and an org's base write over the same names take their hostname locks
/// in one global order: concurrent writes end in a success or a conflict,
/// never a deadlock (a 500).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routing_settings_writes_never_deadlock() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    for i in 0..12 {
        let instance = {
            let api = api.clone();
            async move {
                api.put(
                    "/api/v1/instance/routing",
                    json!({"panel_domain": format!("panel.x{i}.d5.net"),
                           "preview_base_domain": format!("gen{i}.d5.net")}),
                )
                .await
            }
        };
        let org_base = {
            let api = api.clone();
            async move {
                api.put(
                    &format!("/api/v1/orgs/{org}/routing"),
                    json!({"preview_base_domain": format!("x{i}.d5.net")}),
                )
                .await
            }
        };
        let ((a, va), (b, vb)) = tokio::join!(instance, org_base);
        for (st, v) in [(a, va), (b, vb)] {
            assert!(matches!(st.as_u16(), 200 | 409 | 412), "{st} {v}");
        }
    }
    s.shutdown().await;
}

/// A resource in `env` (returns its ID).
async fn resource(
    api: &Api,
    env: &str,
    slug: &str,
    kind: &str,
    ports: Value,
    server: ServerId,
) -> String {
    expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": slug, "slug": slug, "kind": kind,
                   "placement": {"server_id": server.to_string()},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"},
                            "ports": ports}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The routing state of environment `env`.
async fn env_routing(api: &Api, env: &str) -> Value {
    expect(
        &api.get(&format!("/api/v1/environments/{env}/routing"))
            .await,
        200,
    )
}

/// A new project's default environment and one added to it (their IDs).
async fn new_environments(api: &Api, org: &str, name: &str) -> (String, String) {
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": name}),
        )
        .await,
        201,
    );
    let pid = p["project"]["id"].as_str().unwrap();
    let added = expect(
        &api.post(
            &format!("/api/v1/projects/{pid}/environments"),
            json!({"name": "staging"}),
        )
        .await,
        201,
    );
    (
        p["environments"][0]["id"].as_str().unwrap().to_owned(),
        added["id"].as_str().unwrap().to_owned(),
    )
}

/// Decision n56 (private by default, replacing n55's default): every
/// environment starts with generated names off, whatever base the org has;
/// an app stays private until a name is generated on request, a custom
/// domain is added or someone turns the environment's switch on. Services
/// get a name only on request; a removed name stays removed.
#[tokio::test]
async fn apps_stay_private_until_a_domain_is_generated() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // The test runs the generation pass itself.
    let _routing = common::hold_role(&db, kubeify_server::routing::ROLE).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    let generated = |rid: String| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT hostname FROM domains WHERE resource_id = $1::uuid AND kind = 'generated'
                 ORDER BY hostname",
            )
            .bind(rid)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let domain_count = |rid: String| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM domains WHERE resource_id = $1::uuid",
            )
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let pass = || async {
        kubeify_server::routing::ensure_generated(s.state())
            .await
            .unwrap();
    };

    // Before any base: off, and nothing can be generated.
    let (old_env, _) = new_environments(&api, &org.to_string(), "old").await;
    let legacy = resource(
        &api,
        &old_env,
        "legacy",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    assert_eq!(
        env_routing(&api, &old_env).await,
        json!({"auto_domains": false, "base_available": false})
    );
    let list = expect(
        &api.get(&format!("/api/v1/resources/{legacy}/domains"))
            .await,
        200,
    );
    assert_eq!(list["generated_available"], false, "{list}");
    assert_eq!(list["generated_unavailable"], "no_generated_base", "{list}");
    let refused = expect(
        &api.post(
            &format!("/api/v1/resources/{legacy}/domains/generate"),
            json!({}),
        )
        .await,
        409,
    );
    assert_eq!(refused["reason"], "no_generated_base", "{refused}");

    // sslip.io-style names on: new environments still start off.
    expect(
        &api.put("/api/v1/instance/routing", json!({"sslip_enabled": true}))
            .await,
        200,
    );
    let (sslip_env, sslip_added) = new_environments(&api, &org.to_string(), "sslip").await;
    for env in [&sslip_env, &sslip_added] {
        assert_eq!(
            env_routing(&api, env).await,
            json!({"auto_domains": false, "base_available": true}),
            "sslip.io names turn nothing on"
        );
    }
    // The server has no public address to make an sslip.io name from: the
    // reason says so instead of "no base".
    let list = expect(
        &api.get(&format!("/api/v1/resources/{legacy}/domains"))
            .await,
        200,
    );
    assert_eq!(list["generated_available"], false, "{list}");
    assert_eq!(list["generated_unavailable"], "no_public_address", "{list}");
    let refused = expect(
        &api.post(
            &format!("/api/v1/resources/{legacy}/domains/generate"),
            json!({}),
        )
        .await,
        409,
    );
    assert_eq!(refused["reason"], "no_public_address", "{refused}");
    expect(
        &api.put("/api/v1/instance/routing", json!({"sslip_enabled": false}))
            .await,
        200,
    );

    // An org base: still off.
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org}/routing"),
            json!({"preview_base_domain": "apps.org.t3.net"}),
        )
        .await,
        200,
    );
    let (org_env, org_added) = new_environments(&api, &org.to_string(), "orgbase").await;
    for env in [&org_env, &org_added] {
        assert_eq!(
            env_routing(&api, env).await,
            json!({"auto_domains": false, "base_available": true}),
            "an org base turns nothing on"
        );
    }
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org}/routing"),
            json!({"preview_base_domain": null}),
        )
        .await,
        200,
    );

    // The instance's wildcard base: existing and new environments off.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "apps.t3.net"}),
        )
        .await,
        200,
    );
    assert_eq!(
        env_routing(&api, &old_env).await,
        json!({"auto_domains": false, "base_available": true})
    );
    let (env, added) = new_environments(&api, &org.to_string(), "shop").await;
    for e in [&env, &added] {
        assert_eq!(
            env_routing(&api, e).await,
            json!({"auto_domains": false, "base_available": true}),
            "an instance base turns nothing on"
        );
    }

    // A placed app with a port stays private: no domain of any kind.
    let web = resource(
        &api,
        &env,
        "web",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    let cache = resource(
        &api,
        &env,
        "cache",
        "service",
        json!([{"container_port": 6379}]),
        server,
    )
    .await;
    let worker = resource(&api, &env, "worker", "app", json!([]), server).await;
    pass().await;
    for rid in [&web, &cache, &worker, &legacy] {
        assert_eq!(domain_count(rid.clone()).await, 0, "{rid} stays private");
    }
    let list = expect(
        &api.get(&format!("/api/v1/resources/{web}/domains")).await,
        200,
    );
    assert_eq!(list["domains"], json!([]), "{list}");
    assert_eq!(list["auto_domains"], false, "{list}");
    assert_eq!(list["generated_available"], true, "{list}");
    assert_eq!(list["generated_unavailable"], Value::Null, "{list}");
    let list = expect(
        &api.get(&format!("/api/v1/resources/{worker}/domains"))
            .await,
        200,
    );
    assert_eq!(list["generated_unavailable"], "no_port", "{list}");

    // On request: the app, a service, and an app of the older environment.
    let made = expect(
        &api.post(
            &format!("/api/v1/resources/{web}/domains/generate"),
            json!({}),
        )
        .await,
        201,
    );
    assert_eq!(
        made["hostname"], "web-production-shop.apps.t3.net",
        "{made}"
    );
    assert_eq!(made["kind"], "generated", "{made}");
    let again = expect(
        &api.post(
            &format!("/api/v1/resources/{web}/domains/generate"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(again["id"], made["id"], "{again}");
    expect(
        &api.post(
            &format!("/api/v1/resources/{cache}/domains/generate"),
            json!({}),
        )
        .await,
        201,
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{legacy}/domains/generate"),
            json!({}),
        )
        .await,
        201,
    );
    let refused = expect(
        &api.post(
            &format!("/api/v1/resources/{worker}/domains/generate"),
            json!({}),
        )
        .await,
        409,
    );
    assert_eq!(refused["reason"], "no_port", "{refused}");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'domain.generate' AND actor_user_id = $1",
    )
    .bind(owner.id.as_uuid())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 3, "generated on request is the caller's action");

    // Turning the switch on is the explicit opt-in: apps get names, a
    // service still only on request.
    let store = resource(
        &api,
        &added,
        "store",
        "app",
        json!([{"container_port": 8080}]),
        server,
    )
    .await;
    let queue = resource(
        &api,
        &added,
        "queue",
        "service",
        json!([{"container_port": 5672}]),
        server,
    )
    .await;
    pass().await;
    assert!(generated(store.clone()).await.is_empty(), "off: private");
    let r = expect(
        &api.put(
            &format!("/api/v1/environments/{added}/routing"),
            json!({"auto_domains": true}),
        )
        .await,
        200,
    );
    assert_eq!(r["auto_domains"], true, "{r}");
    pass().await;
    assert_eq!(
        generated(store.clone()).await,
        vec!["store-staging-shop.apps.t3.net"]
    );
    assert!(generated(queue.clone()).await.is_empty());
    let list = expect(
        &api.get(&format!("/api/v1/resources/{store}/domains")).await,
        200,
    );
    assert_eq!(list["auto_domains"], true, "{list}");

    // Removing the automatic name keeps it removed; generating brings it back.
    let id = list["domains"][0]["id"].as_str().unwrap();
    let (st, _) = api.delete(&format!("/api/v1/domains/{id}"), None).await;
    assert_eq!(st.as_u16(), 204);
    pass().await;
    assert!(
        generated(store.clone()).await.is_empty(),
        "a removed name stays removed"
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{store}/domains/generate"),
            json!({}),
        )
        .await,
        201,
    );
    assert_eq!(
        generated(store.clone()).await,
        vec!["store-staging-shop.apps.t3.net"]
    );

    // Anyone who can read the environment sees whether a base exists, but
    // generating needs domain:manage.
    let viewer = common::user(&db, "viewer@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id,
               "role_id": kubeify_core::authz::BuiltinRole::Viewer.id().to_string()}),
    )
    .await;
    let v = Api::new(&s, Some(&viewer));
    assert_eq!(env_routing(&v, &env).await["base_available"], true);
    expect(
        &v.post(
            &format!("/api/v1/resources/{worker}/domains/generate"),
            json!({}),
        )
        .await,
        403,
    );
    s.shutdown().await;
}

/// Removing a preview's name stays removed (the routing pass does not
/// bring it back), and the pull request's preview URL moves to the
/// environment's next generated name, or is cleared, instead of naming a
/// host that no longer answers.
#[tokio::test]
async fn removing_a_preview_name_repoints_the_preview_url() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _routing = common::hold_role(&db, kubeify_server::routing::ROLE).await;
    // The preview below is written by hand, outside its template's
    // settings: the maintenance leader's sweep would close it mid-test.
    let _maintenance = common::hold_role(&db, kubeify_server::maintenance::ROLE).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    let web = app(&api, &org.to_string(), "pr-web", server).await;
    let env = expect(&api.get(&format!("/api/v1/resources/{web}")).await, 200)["environment_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let worker = resource(
        &api,
        &env,
        "pr-worker",
        "service",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    let mut ids = Vec::new();
    for (rid, host, https) in [
        (&web, "web.pr-1.t3.net", true),
        (&worker, "worker.pr-1.t3.net", false),
    ] {
        let (st, d) = add_domain(&api, rid, host).await;
        assert_eq!(st, 201, "{d}");
        let id = d["id"].as_str().unwrap().to_owned();
        sqlx::query("UPDATE domains SET kind = 'preview', https_redirect = $2 WHERE id = $1::uuid")
            .bind(&id)
            .bind(https)
            .execute(&db.pool)
            .await
            .unwrap();
        ids.push(id);
    }
    // An active preview of a pull request, its URL on the app's name.
    sqlx::query(
        "WITH a AS (INSERT INTO github_apps (id, org_id, state, name, web_url, api_url)
                    VALUES (gen_random_uuid(), $1, 'pending', 'app', 'https://github.com',
                            'https://api.github.com') RETURNING id),
              i AS (INSERT INTO github_installations (id, app_ref, org_id, installation_id,
                                                      account_login, account_type)
                    SELECT gen_random_uuid(), a.id, $1, 1, 'acme', 'Organization' FROM a
                    RETURNING id)
         INSERT INTO github_previews (id, org_id, project_id, template_environment_id,
                                      environment_id, installation_ref, repository_id,
                                      repository, pull_request, head_sha, state, url)
         SELECT gen_random_uuid(), $1, e.project_id, e.id, e.id, i.id, 1, 'acme/app', 1, 'abc',
                'active', 'https://web.pr-1.t3.net'
           FROM i, environments e WHERE e.id = $2::uuid",
    )
    .bind(org)
    .bind(&env)
    .execute(&db.pool)
    .await
    .unwrap();
    let url = || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT url FROM github_previews")
            .fetch_one(&db.pool)
            .await
            .unwrap()
    };
    let declined = |rid: String| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT generated_domain_declined FROM resources WHERE id = $1::uuid",
            )
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    expect(
        &api.delete(&format!("/api/v1/domains/{}", ids[0]), None)
            .await,
        204,
    );
    assert!(
        declined(web.clone()).await,
        "a removed preview name stays removed"
    );
    assert_eq!(url().await.as_deref(), Some("http://worker.pr-1.t3.net"));
    // The routing pass leaves the app without a name.
    kubeify_server::routing::ensure_generated(s.state())
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE resource_id = $1::uuid")
        .bind(&web)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);

    expect(
        &api.delete(&format!("/api/v1/domains/{}", ids[1]), None)
            .await,
        204,
    );
    assert_eq!(url().await, None);
    s.shutdown().await;
}

/// A preview whose resources get their names in one pass points at the
/// same name as when one is removed later: the first app's (apps before
/// services, then by creation), not whichever was named last.
#[tokio::test]
async fn a_preview_url_names_the_first_app() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _routing = common::hold_role(&db, kubeify_server::routing::ROLE).await;
    // The preview below is written by hand, outside its template's
    // settings: the maintenance leader's sweep would close it mid-test.
    let _maintenance = common::hold_role(&db, kubeify_server::maintenance::ROLE).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "gen.t3.net"}),
        )
        .await,
        200,
    );
    let server = add_server(&db, "edge-1").await;
    let web = app(&api, &org.to_string(), "pr-web", server).await;
    let env = expect(&api.get(&format!("/api/v1/resources/{web}")).await, 200)["environment_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Named after the app in the same pass: a service, then another app.
    resource(
        &api,
        &env,
        "pr-worker",
        "service",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    let api_app = resource(
        &api,
        &env,
        "pr-api",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    sqlx::query(
        "WITH a AS (INSERT INTO github_apps (id, org_id, state, name, web_url, api_url)
                    VALUES (gen_random_uuid(), $1, 'pending', 'app', 'https://github.com',
                            'https://api.github.com') RETURNING id),
              i AS (INSERT INTO github_installations (id, app_ref, org_id, installation_id,
                                                      account_login, account_type)
                    SELECT gen_random_uuid(), a.id, $1, 1, 'acme', 'Organization' FROM a
                    RETURNING id)
         INSERT INTO github_previews (id, org_id, project_id, template_environment_id,
                                      environment_id, installation_ref, repository_id,
                                      repository, pull_request, head_sha, state)
         SELECT gen_random_uuid(), $1, e.project_id, e.id, e.id, i.id, 1, 'acme/app', 1, 'abc',
                'active'
           FROM i, environments e WHERE e.id = $2::uuid",
    )
    .bind(org)
    .bind(&env)
    .execute(&db.pool)
    .await
    .unwrap();
    kubeify_server::routing::ensure_generated(s.state())
        .await
        .unwrap();
    let host_of = |rid: String| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT hostname FROM domains WHERE resource_id = $1::uuid AND kind = 'preview'",
            )
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE environment_id = $1::uuid")
        .bind(&env)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, 3, "every resource of the preview is named");
    let url: Option<String> = sqlx::query_scalar("SELECT url FROM github_previews")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let web_host = host_of(web.clone()).await;
    assert_eq!(url, Some(format!("https://{web_host}")));
    assert_eq!(
        kubeify_db::routing::preview_hostname(
            &db.pool,
            kubeify_core::EnvironmentId::from_uuid(env.parse().unwrap())
        )
        .await
        .unwrap(),
        Some(web_host)
    );
    // Removing it moves the URL to the next app, as before.
    let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM domains WHERE resource_id = $1::uuid")
        .bind(&web)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    expect(
        &api.delete(&format!("/api/v1/domains/{id}"), None).await,
        204,
    );
    let url: Option<String> = sqlx::query_scalar("SELECT url FROM github_previews")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(url, Some(format!("https://{}", host_of(api_app).await)));
    s.shutdown().await;
}

/// The resource view's resolved exposure (decision n56): private by
/// default; a published port, the host's network or a domain make it
/// public, and so do a compose stack's services (`network_mode: host`, a
/// host side to a port), which the stack's own spec does not show.
#[tokio::test]
async fn the_resource_view_resolves_its_exposure() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _routing = common::hold_role(&db, kubeify_server::routing::ROLE).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    let web = app(&api, &org.to_string(), "web", server).await;
    let view = |rid: String| {
        let api = api.clone();
        async move {
            expect(&api.get(&format!("/api/v1/resources/{rid}")).await, 200)["exposure"].clone()
        }
    };
    assert_eq!(
        view(web.clone()).await,
        json!({"kind": "private", "domain": null, "ports": [], "services": []})
    );
    let env = expect(&api.get(&format!("/api/v1/resources/{web}")).await, 200)["environment_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // A domain: its own name before a generated one. A wildcard alone
    // still makes it public (every name under it routes here); it is shown
    // only until a plain name exists.
    let (st, d) = add_domain(&api, &web, "*.shop.t3.net").await;
    assert_eq!(st, 201, "{d}");
    let v = view(web.clone()).await;
    assert_eq!(v["kind"], "public-domain", "{v}");
    assert_eq!(v["domain"]["hostname"], "*.shop.t3.net", "{v}");
    let (st, d) = add_domain(&api, &web, "shop.t3.net").await;
    assert_eq!(st, 201, "{d}");
    let v = view(web.clone()).await;
    assert_eq!(v["kind"], "public-domain", "{v}");
    assert_eq!(v["domain"]["hostname"], "shop.t3.net", "{v}");
    assert_eq!(v["domain"]["url"], "https://shop.t3.net", "{v}");
    // The environment's list carries it too.
    let list = expect(
        &api.get(&format!("/api/v1/environments/{env}/resources"))
            .await,
        200,
    );
    let item = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == web.as_str())
        .unwrap();
    assert_eq!(item["exposure"]["kind"], "public-domain", "{item}");

    // A published port: public at the server's address.
    let published = resource(
        &api,
        &env,
        "panel",
        "app",
        json!([{"container_port": 80, "publish": {"host_port": 18080}}]),
        server,
    )
    .await;
    let v = view(published).await;
    assert_eq!(v["kind"], "public-port", "{v}");
    assert_eq!(v["ports"], json!([18080]), "{v}");

    // A compose stack: short ports stay internal...
    let stack = expect(
        &api.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "stack", "slug": "stack", "kind": "app",
                   "placement": {"server_id": server.to_string()},
                   "spec": {"source": {"type": "compose", "inline":
                       "services:\n  web:\n    image: nginx\n    ports: ['80']\n"}}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(view(stack.clone()).await["kind"], "private");
    // ...a service on the host's network makes it public (the runtime
    // policy may allow it), though the stack's own spec says nothing.
    sqlx::query(
        "UPDATE resources SET spec = jsonb_set(spec, '{source,inline}', to_jsonb($2::text))
          WHERE id = $1::uuid",
    )
    .bind(&stack)
    .bind(
        "services:\n  web:\n    image: nginx\n    ports: ['80']\n  agent:\n    image: agent\n    \
         network_mode: host\n",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let v = view(stack.clone()).await;
    assert_eq!(
        v,
        json!({"kind": "public-host-network", "domain": null, "ports": [],
               "services": ["agent"]})
    );
    let spec = expect(&api.get(&format!("/api/v1/resources/{stack}")).await, 200)["spec"].clone();
    assert_ne!(spec["host_network"], true, "{spec}");
    // ...and so does a published port of a service.
    sqlx::query(
        "UPDATE resources SET spec = jsonb_set(spec, '{source,inline}', to_jsonb($2::text))
          WHERE id = $1::uuid",
    )
    .bind(&stack)
    .bind("services:\n  web:\n    image: nginx\n    ports: ['8081:80']\n")
    .execute(&db.pool)
    .await
    .unwrap();
    let v = view(stack).await;
    assert_eq!(
        v,
        json!({"kind": "public-port", "domain": null, "ports": [8081], "services": ["web"]})
    );
    s.shutdown().await;
}

/// What turning on sslip.io-style names or setting a base would publish
/// now (decision n56): the apps of environments that publish every app
/// (on with no base) and have no name yet, counted per scope. Instance
/// admins see every org's; an org's own count names only resources the
/// caller may read, and never another org's.
#[tokio::test]
async fn settings_say_what_a_base_would_publish() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org_a) = common::first_owner(&db).await;
    // The test runs the generation pass itself.
    let _routing = common::hold_role(&db, kubeify_server::routing::ROLE).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "edge-1").await;
    expect(
        &api.put(
            &format!("/api/v1/servers/{server}/routing"),
            json!({"public_address": "198.51.99.40"}),
        )
        .await,
        200,
    );
    let org_b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let publish_every_app = |env: String| {
        let api = api.clone();
        async move {
            expect(
                &api.put(
                    &format!("/api/v1/environments/{env}/routing"),
                    json!({"auto_domains": true}),
                )
                .await,
                200,
            );
        }
    };
    // Org A: two environments that publish every app (one app each, and a
    // service that waits for a request), one that does not.
    let (prod, staging) = new_environments(&api, &org_a.to_string(), "shop").await;
    publish_every_app(prod.clone()).await;
    publish_every_app(staging.clone()).await;
    resource(
        &api,
        &prod,
        "web",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    resource(
        &api,
        &prod,
        "queue",
        "service",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    resource(
        &api,
        &staging,
        "orders",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    let (quiet, _) = new_environments(&api, &org_a.to_string(), "quiet").await;
    resource(
        &api,
        &quiet,
        "calm",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;
    // Org B: one.
    let (b_env, _) = new_environments(&api, &org_b, "bravo").await;
    publish_every_app(b_env.clone()).await;
    resource(
        &api,
        &b_env,
        "secret-app",
        "app",
        json!([{"container_port": 80}]),
        server,
    )
    .await;

    let instance = expect(&api.get("/api/v1/instance/routing").await, 200);
    for scope in ["sslip", "base"] {
        let w = &instance["would_publish"][scope];
        assert_eq!(w["resources"], 3, "{scope}: {instance}");
        assert_eq!(w["environments"], 3, "{scope}: {instance}");
        let names: Vec<&str> = w["examples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["resource"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"secret-app"), "{instance}");
        assert!(
            !names.contains(&"queue") && !names.contains(&"calm"),
            "{instance}"
        );
        assert!(
            w["examples"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["org"].is_string()),
            "{instance}"
        );
    }

    // An org admin of A: A's count, A's names only, no instance view.
    let admin = common::user(&db, "admin-a@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org_a}/members"),
        json!({"user_id": admin.id,
               "role_id": kubeify_core::authz::BuiltinRole::Admin.id().to_string()}),
    )
    .await;
    let a = Api::new(&s, Some(&admin));
    expect(&a.get("/api/v1/instance/routing").await, 403);
    let mine = expect(&a.get(&format!("/api/v1/orgs/{org_a}/routing")).await, 200);
    let w = &mine["would_publish"];
    assert_eq!(w["resources"], 2, "{mine}");
    assert_eq!(w["environments"], 2, "{mine}");
    let text = w.to_string();
    assert!(
        text.contains("\"web\"") && text.contains("\"orders\""),
        "{mine}"
    );
    assert!(
        !text.contains("secret-app") && !text.contains("bravo"),
        "{mine}"
    );
    assert!(w["examples"][0]["org"].is_null(), "{mine}");
    // Not a member of B: nothing about B at all.
    expect(&a.get(&format!("/api/v1/orgs/{org_b}/routing")).await, 404);
    // A viewer of one environment: nothing (only those who set the base see it).
    let viewer = common::user(&db, "viewer-a@example.com").await;
    let project: String =
        sqlx::query_scalar("SELECT project_id::text FROM environments WHERE id = $1::uuid")
            .bind(&prod)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org_a}/members"),
        json!({"user_id": viewer.id,
               "role_id": kubeify_core::authz::BuiltinRole::Viewer.id().to_string(),
               "project_id": project, "environment_id": staging}),
    )
    .await;
    let v = Api::new(&s, Some(&viewer));
    let seen = expect(&v.get(&format!("/api/v1/orgs/{org_a}/routing")).await, 200);
    // It can't set the base, so it learns nothing about what waits in the
    // projects it can't read: not even the counts.
    assert!(seen["would_publish"].is_null(), "{seen}");

    // Once B has its own base (and the pass named its app), the instance's
    // settings would publish only A's; once A's names are out, nothing.
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org_b}/routing"),
            json!({"preview_base_domain": "apps.bravo.t3.net"}),
        )
        .await,
        200,
    );
    kubeify_server::routing::ensure_generated(s.state())
        .await
        .unwrap();
    let instance = expect(&api.get("/api/v1/instance/routing").await, 200);
    assert_eq!(
        instance["would_publish"]["base"]["resources"], 2,
        "{instance}"
    );
    expect(
        &api.put("/api/v1/instance/routing", json!({"sslip_enabled": true}))
            .await,
        200,
    );
    kubeify_server::routing::ensure_generated(s.state())
        .await
        .unwrap();
    let instance = expect(&api.get("/api/v1/instance/routing").await, 200);
    for scope in ["sslip", "base"] {
        assert_eq!(
            instance["would_publish"][scope],
            json!({"resources": 0, "environments": 0, "examples": []}),
            "{instance}"
        );
    }
    let mine = expect(&a.get(&format!("/api/v1/orgs/{org_a}/routing")).await, 200);
    assert_eq!(mine["would_publish"]["resources"], 0, "{mine}");
    s.shutdown().await;
}

/// Hostnames routed on `server`'s edge (what its last synced document
/// routes).
async fn routed_on(db: &TestDatabase, server: ServerId) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT hostname FROM tls_routed_hosts WHERE server_id = $1 AND target = 'edge'
         ORDER BY hostname",
    )
    .bind(server.as_uuid())
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// Moving a (stopped) resource to another server re-syncs both servers'
/// routing at once: its domains leave the old edge and reach the new one
/// without waiting for the routing backstop (minutes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_a_resource_moves_its_routes_at_once() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let a = add_server(&db, "edge-a").await;
    let b = add_server(&db, "edge-b").await;
    let r = app(&api, &org.to_string(), "mover", a).await;
    let (st, d) = add_domain(&api, &r, "web.mover-route.net").await;
    assert_eq!(st, 201, "{d}");
    let host = vec!["web.mover-route.net".to_owned()];
    let within = std::time::Duration::from_secs(20);
    let deadline = tokio::time::Instant::now() + within;
    while routed_on(&db, a).await != host {
        assert!(tokio::time::Instant::now() < deadline, "never routed on A");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    expect(
        &api.patch(
            &format!("/api/v1/resources/{r}"),
            json!({"placement": {"server_id": b.to_string()}}),
        )
        .await,
        200,
    );
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let (on_a, on_b) = (routed_on(&db, a).await, routed_on(&db, b).await);
        if on_a.is_empty() && on_b == host {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "routes did not follow the move: A {on_a:?}, B {on_b:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    s.shutdown().await;
}
