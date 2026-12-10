//! Named middlewares (decision n61), backend options (n62) and route from
//! any server (n60) through the API and the routing documents, without
//! Docker: CRUD, attach/detach/order, RBAC, audit, sealed basic auth,
//! agents too old for the document, and the forwarding sections each
//! server's document carries.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use kubeify_core::ServerId;
use kubeify_core::routing::MiddlewareConfig;
use kubeify_core::routing::model::MESH_INGRESS_CAPABILITY;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

use common::{Api, expect};

/// A server with a mesh address and, if `capable`, the routing
/// capability (its agent announced it).
async fn add_server(db: &TestDatabase, name: &str, mesh_ip: &str, capable: bool) -> ServerId {
    let id = ServerId::generate();
    let caps: Vec<String> = if capable {
        vec![MESH_INGRESS_CAPABILITY.to_owned()]
    } else {
        Vec::new()
    };
    sqlx::query(
        "INSERT INTO servers (id, name, status, mesh, agent_capabilities)
         VALUES ($1, $2, 'offline', $3, $4)",
    )
    .bind(id.as_uuid())
    .bind(name)
    .bind(json!({"provider": "wireguard", "overlay_ip": mesh_ip}))
    .bind(&caps)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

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

async fn audit_count(db: &TestDatabase, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn document(
    s: &kubeify_server::RunningServer,
    server: ServerId,
) -> kubeify_core::routing::ServerRouting {
    let mut conn = s.state().pool.acquire().await.unwrap();
    kubeify_server::routing::document(s.state(), &mut conn, server)
        .await
        .unwrap()
        .spec
}

#[tokio::test]
async fn named_middlewares_crud_attach_rbac_and_audit() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let server = add_server(&db, "node-1", "10.213.128.2", true).await;
    let res = app(&api, &org, "web", server).await;
    let dom = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "app.mw-test.net", "upstream_scheme": "https",
                   "upstream_insecure_skip_verify": true}),
        )
        .await,
        201,
    );
    let dom_id = dom["id"].as_str().unwrap().to_owned();
    assert_eq!(dom["upstream_scheme"], "https");
    assert_eq!(dom["upstream_insecure_skip_verify"], true);
    assert_eq!(dom["middlewares"], json!([]));
    // Skip-verify needs HTTPS.
    let bad = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "plain.mw-test.net", "upstream_insecure_skip_verify": true}),
        )
        .await,
        422,
    );
    assert!(bad.to_string().contains("requires_https"), "{bad}");

    // Typed configuration only, validated field by field.
    let mws = format!("/api/v1/orgs/{org}/middlewares");
    let auth = expect(
        &api.post(
            &mws,
            json!({"name": "tinyauth", "description": "TinyAuth",
                   "config": {"type": "forward_auth",
                              "address": "https://auth.mw-test.net/api/auth/traefik",
                              "trust_forward_header": true,
                              "auth_response_headers": ["Remote-User", "Remote-Email"]}}),
        )
        .await,
        201,
    );
    assert_eq!(auth["kind"], "forward_auth");
    assert_eq!(
        auth["config"]["auth_response_headers"],
        json!(["Remote-Email", "Remote-User"])
    );
    for (body, code) in [
        (
            json!({"name": "internal", "config": {"type": "forward_auth",
                   "address": "http://tinyauth:3000/api/auth/traefik"}}),
            "forward_auth_address_invalid",
        ),
        (
            json!({"name": "Bad Name", "config": {"type": "rate_limit", "average": 1, "burst": 1}}),
            "name_invalid",
        ),
        (
            json!({"name": "inject", "config": {"type": "headers",
                   "request": {"X-A": "{{env `HOME`}}"}}}),
            "header_value_invalid",
        ),
        (
            json!({"name": "rx", "config": {"type": "redirect_regex", "regex": "([",
                   "replacement": "https://x.mw-test.net/"}}),
            "regex_invalid",
        ),
        (
            json!({"name": "raw", "config": {"type": "plugin", "anything": {"x": 1}}}),
            "",
        ),
    ] {
        let (st, v) = api.post(&mws, body.clone()).await;
        assert_eq!(st.as_u16(), 422, "{body}: {v}");
        assert!(v.to_string().contains(code), "{code}: {v}");
    }
    expect(
        &api.post(
            &mws,
            json!({"name": "tinyauth", "config": {"type": "rate_limit", "average": 1, "burst": 1}}),
        )
        .await,
        409,
    );
    // Basic auth: hashed, sealed, never returned.
    let basic = expect(
        &api.post(
            &mws,
            json!({"name": "ops-login", "config": {"type": "basic_auth"},
                   "basic_auth": [{"username": "ops", "password": "correct horse"}]}),
        )
        .await,
        201,
    );
    assert_eq!(
        basic["config"],
        json!({"type": "basic_auth", "users": ["ops"]})
    );
    let basic_id = basic["id"].as_str().unwrap().to_owned();
    let (cfg, sealed): (Value, Option<Vec<u8>>) =
        sqlx::query_as("SELECT config, secret_sealed FROM routing_middlewares WHERE id = $1::uuid")
            .bind(&basic_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!cfg.to_string().contains("$2"), "{cfg}");
    assert!(sealed.is_some_and(|b| !String::from_utf8_lossy(&b).contains("ops:")));
    // Kept password, no kind change.
    expect(
        &api.put(
            &format!("/api/v1/middlewares/{basic_id}"),
            json!({"name": "ops-login", "config": {"type": "basic_auth"},
                   "basic_auth": [{"username": "ops"}]}),
        )
        .await,
        200,
    );
    let changed = expect(
        &api.put(
            &format!("/api/v1/middlewares/{basic_id}"),
            json!({"name": "ops-login", "config": {"type": "rate_limit", "average": 1, "burst": 1}}),
        )
        .await,
        422,
    );
    assert!(changed.to_string().contains("kind_immutable"), "{changed}");

    // Attach, order, detach.
    let auth_id = auth["id"].as_str().unwrap().to_owned();
    let list = expect(
        &api.post(
            &format!("/api/v1/domains/{dom_id}/middlewares"),
            json!({"middleware_id": auth_id}),
        )
        .await,
        200,
    );
    assert_eq!(list[0]["name"], "tinyauth");
    let list = expect(
        &api.post(
            &format!("/api/v1/domains/{dom_id}/middlewares"),
            json!({"middleware_id": basic_id, "position": 0}),
        )
        .await,
        200,
    );
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["ops-login", "tinyauth"]);
    let d = expect(&api.get(&format!("/api/v1/domains/{dom_id}")).await, 200);
    assert_eq!(d["middlewares"].as_array().unwrap().len(), 2);
    let listed = expect(
        &api.get(&format!("/api/v1/resources/{res}/domains")).await,
        200,
    );
    assert_eq!(
        listed["domains"][0]["middlewares"][1]["kind"],
        "forward_auth"
    );
    assert_eq!(listed["route_from_any_server"], true);
    // Setting the same list again changes nothing (and is not audited).
    let before = audit_count(&db, "domain.middlewares.update").await;
    expect(
        &api.put(
            &format!("/api/v1/domains/{dom_id}/middlewares"),
            json!({"middlewares": [basic_id, auth_id]}),
        )
        .await,
        200,
    );
    assert_eq!(audit_count(&db, "domain.middlewares.update").await, before);
    // Duplicates and other orgs' middlewares are refused.
    expect(
        &api.put(
            &format!("/api/v1/domains/{dom_id}/middlewares"),
            json!({"middlewares": [auth_id, auth_id]}),
        )
        .await,
        422,
    );
    expect(
        &api.put(
            &format!("/api/v1/domains/{dom_id}/middlewares"),
            json!({"middlewares": [uuid::Uuid::now_v7()]}),
        )
        .await,
        422,
    );
    // An attached middleware cannot be deleted.
    let busy = expect(
        &api.delete(&format!("/api/v1/middlewares/{auth_id}"), None)
            .await,
        409,
    );
    assert_eq!(busy["reason"], "middleware_in_use", "{busy}");
    let detail = expect(
        &api.get(&format!("/api/v1/middlewares/{auth_id}")).await,
        200,
    );
    assert_eq!(detail["used_by"][0]["hostname"], "app.mw-test.net");

    // The document: the agent announced the capability, so the route
    // carries both middlewares in order, basic auth with its hash, and the
    // HTTPS backend options.
    let doc = document(&s, server).await;
    doc.validate().unwrap();
    let r = &doc.routes[0];
    assert_eq!(r.middlewares, [basic_id.clone(), auth_id.clone()]);
    assert_eq!(
        r.upstream,
        kubeify_core::routing::Upstream {
            scheme: kubeify_core::routing::UpstreamScheme::Https,
            insecure_skip_verify: true,
        }
    );
    match &doc.middlewares[&basic_id] {
        MiddlewareConfig::BasicAuth { users } => {
            assert!(users[0].starts_with("ops:$2y$"), "{users:?}");
        }
        other => panic!("{other:?}"),
    }
    // An agent of an earlier release would drop the middlewares: the route
    // is left out instead of being served without its forward-auth.
    sqlx::query("UPDATE servers SET agent_capabilities = '{}' WHERE id = $1")
        .bind(server.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let old = document(&s, server).await;
    assert!(old.routes.is_empty(), "{old:?}");
    assert!(old.middlewares.is_empty() && old.mesh.is_none());

    // RBAC: a member without domain:manage reads but cannot write; a
    // stranger sees nothing.
    let viewer = common::user(&db, "viewer@mw-test.net").await;
    let role = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": "Looker", "permissions": ["org:read", "project:read", "resource:read"]}),
        )
        .await,
        201,
    );
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": role["id"]}),
    )
    .await;
    let v = Api::new(&s, Some(&viewer));
    expect(&v.get(&mws).await, 200);
    expect(
        &v.post(
            &mws,
            json!({"name": "x", "config": {"type": "rate_limit", "average": 1, "burst": 1}}),
        )
        .await,
        403,
    );
    expect(
        &v.delete(
            &format!("/api/v1/domains/{dom_id}/middlewares/{auth_id}"),
            None,
        )
        .await,
        403,
    );
    let stranger = common::user(&db, "stranger@mw-test.net").await;
    let x = Api::new(&s, Some(&stranger));
    expect(&x.get(&mws).await, 404);
    expect(&x.get(&format!("/api/v1/middlewares/{auth_id}")).await, 404);

    // Detach, then delete; every write is audited.
    expect(
        &api.delete(
            &format!("/api/v1/domains/{dom_id}/middlewares/{auth_id}"),
            None,
        )
        .await,
        200,
    );
    expect(
        &api.delete(&format!("/api/v1/middlewares/{auth_id}"), None)
            .await,
        204,
    );
    for action in [
        "middleware.create",
        "middleware.update",
        "middleware.delete",
        "domain.middlewares.update",
    ] {
        assert!(audit_count(&db, action).await > 0, "{action}");
    }
    s.shutdown().await;
}

/// Route from any server (n60): with a WireGuard mesh every capable app
/// server gets mesh entrypoints and forwards the other servers' names; the
/// panel goes to the control plane; build servers, old agents and the
/// setting turned off get nothing; the ingress host name is a setting.
#[tokio::test]
async fn every_server_forwards_the_others_names() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    sqlx::query(
        "INSERT INTO mesh_settings (id, provider, overlay_cidr) VALUES (TRUE, 'wireguard', '10.213.128.0/17')
         ON CONFLICT (id) DO UPDATE SET provider = 'wireguard', overlay_cidr = '10.213.128.0/17'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let cp = add_server(&db, "panel", "10.213.128.1", true).await;
    sqlx::query("UPDATE servers SET is_control_plane = TRUE WHERE id = $1")
        .bind(cp.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let a = add_server(&db, "node-a", "10.213.128.2", true).await;
    let b = add_server(&db, "node-b", "10.213.128.3", true).await;
    let old = add_server(&db, "node-old", "10.213.128.4", false).await;
    let builder = add_server(&db, "builder", "10.213.128.5", true).await;
    sqlx::query("UPDATE servers SET purpose = 'builds' WHERE id = $1")
        .bind(builder.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let res = app(&api, &org, "shop", a).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.fwd-test.net", "ip_allowlist": ["203.0.113.0/24"]}),
        )
        .await,
        201,
    );
    let v = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "cloud.fwd-test.net", "ingress_hostname": "Prod.Fwd-Test.net"}),
        )
        .await,
        200,
    );
    assert_eq!(v["ingress_hostname"], "prod.fwd-test.net");
    assert_eq!(v["route_from_any_server"], true);

    // The owner: mesh entrypoints, its own route, nothing to forward.
    let da = document(&s, a).await;
    da.validate().unwrap();
    let mesh = da.mesh.as_ref().unwrap();
    assert_eq!(mesh.address.to_string(), "10.213.128.2");
    // Trusted: the forwarding servers' exact addresses (not the old agent's
    // or the build server's), never the overlay's whole range.
    assert_eq!(
        mesh.trusted,
        ["10.213.128.1/32", "10.213.128.2/32", "10.213.128.3/32"]
    );
    assert_eq!(da.routes.len(), 1);
    assert!(da.forwarding.tls.is_empty());
    // …but the panel goes to the control plane.
    let panel = da.forwarding.panel.as_ref().unwrap();
    // (with the public base URL's host, which webhooks use)
    assert!(
        panel.names.contains(&"cloud.fwd-test.net".to_owned()),
        "{panel:?}"
    );
    assert_eq!(panel.peers, [cp.to_string()]);

    // Another node forwards the owner's name (TLS passthrough and port 80,
    // restricted: it has an allowlist) and the panel.
    let db_ = document(&s, b).await;
    db_.validate().unwrap();
    assert!(db_.routes.is_empty());
    assert_eq!(db_.forwarding.tls[0].hostname, "shop.fwd-test.net");
    assert_eq!(db_.forwarding.tls[0].peer, a.to_string());
    assert!(db_.forwarding.tls[0].restricted);
    assert!(db_.forwarding.http[0].https_redirect);
    assert!(db_.http_enabled());
    let peers: Vec<String> = db_.forwarding.peers.iter().map(|p| p.key.clone()).collect();
    assert!(peers.contains(&a.to_string()) && peers.contains(&cp.to_string()));

    // The control plane forwards too, but not its own panel name.
    let dcp = document(&s, cp).await;
    assert_eq!(dcp.forwarding.tls.len(), 1);
    assert!(dcp.forwarding.panel.is_none());
    assert!(dcp.control_plane.is_some());

    // Old agents and build servers get no forwarding.
    for srv in [old, builder] {
        let d = document(&s, srv).await;
        assert!(d.mesh.is_none() && d.forwarding.is_empty(), "{d:?}");
    }

    // Moving the app to another server moves the name.
    sqlx::query("UPDATE resources SET server_id = $1 WHERE id = $2::uuid")
        .bind(b.as_uuid())
        .bind(&res)
        .execute(&db.pool)
        .await
        .unwrap();
    let da = document(&s, a).await;
    assert_eq!(da.forwarding.tls[0].peer, b.to_string());
    assert!(document(&s, b).await.forwarding.tls.is_empty());

    // Turned off: per-server routing as before.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"route_from_any_server": false}),
        )
        .await,
        200,
    );
    let d = document(&s, a).await;
    assert!(d.mesh.is_none() && d.forwarding.is_empty());
    assert!(audit_count(&db, "instance.routing.update").await >= 2);
    s.shutdown().await;
}

/// Forwarding carries exactly the routes their owners serve: a stored row
/// that fails validation (written before a rule existed) or whose
/// middleware is broken is left out of its owner's document, and so of
/// every other server's forwarding, whose documents stay valid.
#[tokio::test]
async fn rows_their_owner_leaves_out_are_not_forwarded() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    sqlx::query(
        "INSERT INTO mesh_settings (id, provider, overlay_cidr) VALUES (TRUE, 'wireguard', '10.213.128.0/17')
         ON CONFLICT (id) DO UPDATE SET provider = 'wireguard', overlay_cidr = '10.213.128.0/17'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let cp = add_server(&db, "panel", "10.213.128.1", true).await;
    sqlx::query("UPDATE servers SET is_control_plane = TRUE WHERE id = $1")
        .bind(cp.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let a = add_server(&db, "node-a", "10.213.128.2", true).await;
    let b = add_server(&db, "node-b", "10.213.128.3", true).await;
    let res = app(&api, &org, "shop", a).await;
    let mut ids = Vec::new();
    for host in [
        "good.bad-row.net",
        "legacy.bad-row.net",
        "guarded.bad-row.net",
    ] {
        let d = expect(
            &api.post(
                &format!("/api/v1/resources/{res}/domains"),
                json!({"hostname": host}),
            )
            .await,
            201,
        );
        ids.push(d["id"].as_str().unwrap().to_owned());
    }
    // A path prefix from before the trailing-slash rule.
    sqlx::query("UPDATE domains SET path_prefix = '/api/' WHERE id = $1::uuid")
        .bind(&ids[1])
        .execute(&db.pool)
        .await
        .unwrap();
    // A middleware whose stored configuration no longer validates.
    let mw = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/middlewares"),
            json!({"name": "limit", "config": {"type": "rate_limit", "average": 10, "burst": 20}}),
        )
        .await,
        201,
    );
    let mw_id = mw["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/domains/{}/middlewares", ids[2]),
            json!({"middleware_id": mw_id}),
        )
        .await,
        200,
    );
    sqlx::query(
        "UPDATE routing_middlewares SET config = jsonb_set(config, '{average}', '0') WHERE id = $1::uuid",
    )
    .bind(&mw_id)
    .execute(&db.pool)
    .await
    .unwrap();

    let names = |d: &kubeify_core::routing::ServerRouting| -> Vec<String> {
        d.forwarding
            .tls
            .iter()
            .map(|t| t.hostname.clone())
            .collect()
    };
    let da = document(&s, a).await;
    da.validate().unwrap();
    let own: Vec<&str> = da.routes.iter().map(|r| r.hostname.as_str()).collect();
    assert_eq!(own, ["good.bad-row.net"]);
    for other in [b, cp] {
        let d = document(&s, other).await;
        d.validate().unwrap();
        assert_eq!(names(&d), ["good.bad-row.net"], "{d:?}");
        assert!(
            d.forwarding
                .http
                .iter()
                .all(|h| h.hostname == "good.bad-row.net"),
            "{:?}",
            d.forwarding.http
        );
    }
    s.shutdown().await;
}

/// A middleware used only by domains in the trash can be deleted: they
/// cannot be edited there, so they lose it (and come back without it).
/// One used outside the trash still cannot.
#[tokio::test]
async fn trashed_domains_do_not_keep_a_middleware_alive() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let server = add_server(&db, "node", "10.213.128.2", true).await;
    let live = app(&api, &org, "live", server).await;
    let gone = app(&api, &org, "gone", server).await;
    let mut domains = Vec::new();
    for (res, host) in [
        (&live, "live.trash-test.net"),
        (&gone, "gone.trash-test.net"),
    ] {
        let d = expect(
            &api.post(
                &format!("/api/v1/resources/{res}/domains"),
                json!({"hostname": host}),
            )
            .await,
            201,
        );
        domains.push(d["id"].as_str().unwrap().to_owned());
    }
    let mw =
        |name: &str| json!({"name": name, "config": {"type": "headers", "request": {"X-A": "1"}}});
    let mut ids = Vec::new();
    for name in ["both", "trash-only"] {
        let m = expect(
            &api.post(&format!("/api/v1/orgs/{org}/middlewares"), mw(name))
                .await,
            201,
        );
        ids.push(m["id"].as_str().unwrap().to_owned());
    }
    // `both` on both domains, `trash-only` on the one going to the trash.
    for (domain, mw_id) in [
        (&domains[0], &ids[0]),
        (&domains[1], &ids[0]),
        (&domains[1], &ids[1]),
    ] {
        expect(
            &api.post(
                &format!("/api/v1/domains/{domain}/middlewares"),
                json!({"middleware_id": mw_id}),
            )
            .await,
            200,
        );
    }
    expect(
        &api.delete(
            &format!("/api/v1/resources/{gone}"),
            Some(json!({"confirm": "gone"})),
        )
        .await,
        200,
    );
    // Counts and usage leave the trash out.
    let list = expect(
        &api.get(&format!("/api/v1/orgs/{org}/middlewares")).await,
        200,
    );
    let count = |name: &str| {
        list["middlewares"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == name)
            .unwrap()["domains"]
            .clone()
    };
    assert_eq!(count("both"), 1, "{list}");
    assert_eq!(count("trash-only"), 0, "{list}");
    let busy = expect(
        &api.delete(&format!("/api/v1/middlewares/{}", ids[0]), None)
            .await,
        409,
    );
    assert!(busy.to_string().contains("live.trash-test.net"), "{busy}");
    expect(
        &api.delete(&format!("/api/v1/middlewares/{}", ids[1]), None)
            .await,
        204,
    );
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'middleware.delete' ORDER BY occurred_at DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        meta["detached_from_trash"],
        json!(["gone.trash-test.net"]),
        "{meta}"
    );
    // Restored, the domain keeps the middleware that still exists only.
    expect(
        &api.post(&format!("/api/v1/resources/{gone}/restore"), json!({}))
            .await,
        200,
    );
    let attached = expect(
        &api.get(&format!("/api/v1/domains/{}/middlewares", domains[1]))
            .await,
        200,
    );
    let names: Vec<&str> = attached
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["both"]);
    s.shutdown().await;
}

/// With route from any server the DNS hint accepts any forwarding
/// server's address, but not for a Kubernetes-mode resource: Docker edges
/// do not forward to clusters, so its names are checked against its own
/// target only.
#[tokio::test]
async fn cluster_names_get_the_per_target_dns_check() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    sqlx::query(
        "INSERT INTO mesh_settings (id, provider, overlay_cidr) VALUES (TRUE, 'wireguard', '10.213.128.0/17')
         ON CONFLICT (id) DO UPDATE SET provider = 'wireguard', overlay_cidr = '10.213.128.0/17'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let a = add_server(&db, "node-a", "10.213.128.2", true).await;
    let b = add_server(&db, "node-b", "10.213.128.3", true).await;
    for (server, address) in [(a, "198.51.99.61"), (b, "198.51.99.62")] {
        sqlx::query(
            "INSERT INTO server_routing (server_id, public_address) VALUES ($1, $2)
             ON CONFLICT (server_id) DO UPDATE SET public_address = $2",
        )
        .bind(server.as_uuid())
        .bind(address)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let docker_app = app(&api, &org, "docker", a).await;
    let cluster_app = app(&api, &org, "cluster", a).await;
    // As a Kubernetes-mode resource is stored: no server.
    sqlx::query("UPDATE resources SET server_id = NULL WHERE id = $1::uuid")
        .bind(&cluster_app)
        .execute(&db.pool)
        .await
        .unwrap();
    let check = |res: &str| {
        let api = &api;
        let path = format!("/api/v1/resources/{res}/domains/dns-check");
        async move {
            expect(
                &api.post(&path, json!({"hostname": "app.dns-route-test.example.com"}))
                    .await,
                200,
            )
        }
    };
    let any = check(&docker_app).await;
    assert_eq!(
        any["expected"],
        json!(["198.51.99.61", "198.51.99.62"]),
        "{any}"
    );
    let own = check(&cluster_app).await;
    assert_eq!(own["expected"], json!([]), "{own}");
    s.shutdown().await;
}

/// Decision n63: on an instance with a single organization its wildcard
/// base may be the apex the panel domain lives under.
#[tokio::test]
async fn a_single_org_may_use_the_panels_apex_as_its_base() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "cloud.apex-test.net"}),
        )
        .await,
        200,
    );
    expect(
        &api.put(
            &format!("/api/v1/orgs/{org}/routing"),
            json!({"preview_base_domain": "apex-test.net"}),
        )
        .await,
        200,
    );
    // Custom names under its own base stay allowed; the panel name stays
    // the instance's.
    let server = add_server(&db, "node", "10.213.128.9", true).await;
    let res = app(&api, &org.to_string(), "web", server).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "app.apex-test.net"}),
        )
        .await,
        201,
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "cloud.apex-test.net"}),
        )
        .await,
        409,
    );
    // The panel can still move within the base.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "panel.apex-test.net"}),
        )
        .await,
        200,
    );
    s.shutdown().await;
}
