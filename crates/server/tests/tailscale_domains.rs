//! Domains and projects behind Tailscale (decision n94) through the API,
//! the routing documents, certificates and managed DNS records, without
//! Docker: who may be Tailscale only, the project switch with what blocks it
//! and with writes racing it, that a private name is in no public list and
//! no forward, and why it cannot be reached.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use std::time::Duration;

use kubeify_core::ServerId;
use kubeify_core::routing::ServerRouting;
use kubeify_core::routing::model::{
    CLOUDFLARE_ORIGIN_CAPABILITY, MESH_INGRESS_CAPABILITY, TAILSCALE_INGRESS_CAPABILITY,
};
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use serde_json::{Value, json};
use uuid::Uuid;

use common::cloudflare::{ALL_PERMS, MockCloudflare};
use common::{Api, expect};

const IMAGE: &str = "mirror.gcr.io/library/nginx:1.29-alpine";
const TAILNET: [&str; 2] = ["100.64.0.7", "fd7a:115c:a1e0::7"];

async fn add_server(db: &TestDatabase, name: &str, mesh_ip: &str, tailscale: bool) -> ServerId {
    let id = ServerId::generate();
    let mut caps = vec![
        MESH_INGRESS_CAPABILITY.to_owned(),
        CLOUDFLARE_ORIGIN_CAPABILITY.to_owned(),
    ];
    if tailscale {
        caps.push(TAILSCALE_INGRESS_CAPABILITY.to_owned());
    }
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

/// What the server's agent says about Tailscale.
async fn tailscale(db: &TestDatabase, server: ServerId, state: &str, addresses: &[&str]) {
    kubeify_db::tailscale::put_status(
        &db.pool,
        &kubeify_db::tailscale::ServerTailscale {
            server_id: server,
            state: state.into(),
            version: "1.98.1".into(),
            addresses: addresses.iter().map(|a| (*a).to_owned()).collect(),
            dns_name: "node.tail1234.ts.net".into(),
            message: String::new(),
        },
    )
    .await
    .unwrap();
}

struct Fx {
    db: TestDatabase,
    s: RunningServer,
    api: Api,
    org: String,
    node: ServerId,
}

impl Fx {
    async fn new(extra: &[(&str, &str)]) -> Self {
        let db = TestDatabase::migrated().await.unwrap();
        let (owner, org) = common::first_owner(&db).await;
        let mut env = vec![("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")];
        env.extend(extra);
        let s = common::start(&db, &env).await;
        let api = Api::new(&s, Some(&owner));
        let node = add_server(&db, "node-1", "10.213.128.1", true).await;
        tailscale(&db, node, "ready", &TAILNET).await;
        Self {
            db,
            s,
            api,
            org: org.to_string(),
            node,
        }
    }

    /// A project: `(project, environment)`.
    async fn project(&self, name: &str) -> (String, String) {
        let p = expect(
            &self
                .api
                .post(
                    &format!("/api/v1/orgs/{}/projects", self.org),
                    json!({"name": name}),
                )
                .await,
            201,
        );
        assert_eq!(p["project"]["tailscale_only"], false);
        (
            p["project"]["id"].as_str().unwrap().to_owned(),
            p["environments"][0]["id"].as_str().unwrap().to_owned(),
        )
    }

    fn body(&self, slug: &str, spec: Value, server: ServerId) -> Value {
        let mut full = json!({"source": {"type": "image", "image": IMAGE},
                              "ports": [{"container_port": 80}]});
        for (k, v) in spec.as_object().unwrap() {
            full[k] = v.clone();
        }
        json!({"name": slug, "slug": slug, "kind": "app",
               "placement": {"server_id": server.to_string()}, "spec": full})
    }

    async fn app(&self, env: &str, slug: &str) -> String {
        self.app_on(env, slug, self.node).await
    }

    async fn app_on(&self, env: &str, slug: &str, server: ServerId) -> String {
        expect(
            &self
                .api
                .post(
                    &format!("/api/v1/environments/{env}/resources"),
                    self.body(slug, json!({}), server),
                )
                .await,
            201,
        )["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn domain(&self, res: &str, body: Value, want: u16) -> Value {
        expect(
            &self
                .api
                .post(&format!("/api/v1/resources/{res}/domains"), body)
                .await,
            want,
        )
    }

    async fn update(&self, id: &Value, body: Value, want: u16) -> Value {
        let id = id.as_str().unwrap();
        expect(
            &self.api.put(&format!("/api/v1/domains/{id}"), body).await,
            want,
        )
    }

    async fn switch(&self, project: &str, on: bool, want: u16) -> Value {
        expect(
            &self
                .api
                .patch(
                    &format!("/api/v1/projects/{project}"),
                    json!({"tailscale_only": on}),
                )
                .await,
            want,
        )
    }

    async fn document(&self, server: ServerId) -> ServerRouting {
        let mut conn = self.s.state().pool.acquire().await.unwrap();
        let spec = kubeify_server::routing::document(self.s.state(), &mut conn, server)
            .await
            .unwrap()
            .spec;
        assert_eq!(spec.validate(), Ok(()));
        spec
    }

    /// Stores the server's document of now as a sync does (nobody pushes it:
    /// no agent), and returns its revision.
    async fn record(&self, server: ServerId) -> i64 {
        for _ in 0..50 {
            let seen = kubeify_db::routing::server_routing(&self.db.pool, server)
                .await
                .unwrap()
                .map_or(0, |r| r.revision);
            let doc = {
                let mut conn = self.db.pool.acquire().await.unwrap();
                kubeify_server::routing::document(self.s.state(), &mut conn, server)
                    .await
                    .unwrap()
            };
            if let Some(r) =
                kubeify_server::routing::record_document(&self.db.pool, server, seen, &doc)
                    .await
                    .unwrap()
            {
                return r.revision;
            }
        }
        panic!("the routing keeps changing");
    }

    /// The server's agent confirms the document of now.
    async fn confirm(&self, server: ServerId) {
        let revision = self.record(server).await;
        kubeify_server::routing::record_applied(&self.db.pool, server, revision, false, &[], &[])
            .await
            .unwrap();
    }

    /// A finished deployment of a resource with `spec`, current unless it is
    /// a stop.
    async fn deployed(&self, resource: &str, trigger: &str, state: &str, spec: Value) {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id,
                 server_id, number, trigger, state, config, config_hash, replicas, stages,
                 requested_label, secrets_ciphertext, finished_at)
             SELECT $1, org_id, project_id, environment_id, id, server_id,
                 (SELECT COALESCE(max(number), 0) + 1 FROM deployments WHERE resource_id = r.id),
                 $3, $4, jsonb_build_object('spec', $5::jsonb), 'h', 1, '[]', 'test', '\\x00'::bytea,
                 now()
               FROM resources r WHERE id = $2::uuid",
        )
        .bind(id)
        .bind(resource)
        .bind(trigger)
        .bind(state)
        .bind(&spec)
        .execute(&self.db.pool)
        .await
        .unwrap();
        if trigger == "deploy" && state == "succeeded" {
            sqlx::query(
                "UPDATE resources SET current_deployment_id = $1, desired_state = 'running'
                 WHERE id = $2::uuid",
            )
            .bind(id)
            .bind(resource)
            .execute(&self.db.pool)
            .await
            .unwrap();
        }
    }

    async fn sql(&self, q: &str) {
        sqlx::query(sqlx::AssertSqlSafe(q.to_owned()))
            .execute(&self.db.pool)
            .await
            .unwrap();
    }
}

fn hosts(routes: &[kubeify_core::routing::HttpRoute]) -> Vec<&str> {
    routes.iter().map(|r| r.hostname.as_str()).collect()
}

fn private(d: &ServerRouting) -> Vec<&str> {
    d.tailscale
        .as_ref()
        .map(|t| hosts(&t.routes))
        .unwrap_or_default()
}

/// The `(field, code)` of a 422.
fn field_error(v: &Value) -> (String, String) {
    let e = &v["errors"][0];
    (
        e["field"].as_str().unwrap_or_default().to_owned(),
        e["code"].as_str().unwrap_or_default().to_owned(),
    )
}

#[track_caller]
fn refused(v: &Value, field: &str, code: &str) {
    assert_eq!(field_error(v), (field.to_owned(), code.to_owned()), "{v}");
}

/// A Tailscale-only domain: in its own section of its server's document and
/// nowhere else, what the API shows about it, and the reasons it cannot be
/// reached.
#[tokio::test]
async fn a_private_domain_is_in_no_public_list_and_says_why_it_is_unreachable() {
    let fx = Fx::new(&[]).await;
    let (_, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let plain = fx
        .domain(&res, json!({"hostname": "app.kb-ts.net"}), 201)
        .await;
    assert_eq!(plain["access"], "public");
    assert_eq!(plain["effective_access"], "public");
    assert_eq!(plain["access_source"], "domain");
    assert!(plain["access_problem"].is_null());
    // Nobody uses the feature: no section in the document.
    let before = fx.document(fx.node).await;
    assert!(before.tailscale.is_none());
    assert!(
        !serde_json::to_string(&before)
            .unwrap()
            .contains("tailscale")
    );

    let d = fx
        .domain(
            &res,
            json!({"hostname": "wiki.kb-ts.net", "access": "tailscale",
                   "www_redirect": "www_to_apex"}),
            201,
        )
        .await;
    assert_eq!(d["access"], "tailscale");
    assert_eq!(d["effective_access"], "tailscale");
    assert_eq!(d["access_source"], "domain");
    assert!(d["access_problem"].is_null(), "{d}");
    let doc = fx.document(fx.node).await;
    assert_eq!(hosts(&doc.routes), ["app.kb-ts.net"]);
    assert_eq!(private(&doc), ["wiki.kb-ts.net"]);
    assert_eq!(
        doc.tailscale.as_ref().unwrap().clients,
        ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
    );

    // Another server, with route from any server on: it forwards the public
    // name and knows nothing of the private one.
    fx.sql(
        "INSERT INTO mesh_settings (id, provider, overlay_cidr)
         VALUES (TRUE, 'wireguard', '10.213.128.0/17')
         ON CONFLICT (id) DO UPDATE SET provider = 'wireguard', overlay_cidr = '10.213.128.0/17'",
    )
    .await;
    let other = add_server(&fx.db, "node-2", "10.213.128.2", true).await;
    let there = fx.document(other).await;
    let text = serde_json::to_string(&there).unwrap();
    assert!(text.contains("app.kb-ts.net"), "{text}");
    assert!(!text.contains("wiki.kb-ts.net"), "{text}");
    assert!(there.tailscale.is_none());

    // The list says what the domain points at.
    let list = expect(
        &fx.api
            .get(&format!("/api/v1/resources/{res}/domains"))
            .await,
        200,
    );
    assert_eq!(
        list["tailscale"],
        json!({"state": "ready", "addresses": TAILNET, "dns_name": "node.tail1234.ts.net", "message": null})
    );
    let id = d["id"].as_str().unwrap();
    let server = expect(
        &fx.api.get(&format!("/api/v1/servers/{}", fx.node)).await,
        200,
    );
    assert_eq!(server["tailscale"]["state"], "ready");
    assert_eq!(server["tailscale"]["version"], "1.98.1");
    assert!(server["tailscale"]["message"].is_null());

    // Every reason it cannot be reached; it never becomes public.
    let problem = || async {
        let v = expect(&fx.api.get(&format!("/api/v1/domains/{id}")).await, 200);
        assert_eq!(v["effective_access"], "tailscale");
        v["access_problem"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    for (state, code) in [
        ("not_installed", "tailscale_not_installed"),
        ("logged_out", "tailscale_logged_out"),
        ("too_old", "tailscale_too_old"),
        ("conflict", "tailscale_conflict"),
        ("ready", ""),
    ] {
        tailscale(&fx.db, fx.node, state, &TAILNET).await;
        assert_eq!(problem().await, code);
        assert_eq!(hosts(&fx.document(fx.node).await.routes), ["app.kb-ts.net"]);
    }
    fx.sql("DELETE FROM server_tailscale").await;
    assert_eq!(problem().await, "server_unknown");
    // An agent that does not know the section gets no private route at all.
    fx.sql(&format!(
        "UPDATE servers SET agent_capabilities = ARRAY['{MESH_INGRESS_CAPABILITY}']"
    ))
    .await;
    assert_eq!(problem().await, "agent_too_old");
    let old = fx.document(fx.node).await;
    assert_eq!(hosts(&old.routes), ["app.kb-ts.net"]);
    assert!(old.tailscale.is_none());
    assert!(
        !serde_json::to_string(&old)
            .unwrap()
            .contains("wiki.kb-ts.net")
    );

    // The resource: public wins; with only the private name it is
    // `tailscale-domain`.
    let exposure = || async {
        expect(&fx.api.get(&format!("/api/v1/resources/{res}")).await, 200)["exposure"].clone()
    };
    assert_eq!(exposure().await["kind"], "public-domain");
    assert_eq!(exposure().await["domain"]["hostname"], "app.kb-ts.net");
    let pid = plain["id"].as_str().unwrap();
    expect(
        &fx.api.delete(&format!("/api/v1/domains/{pid}"), None).await,
        204,
    );
    assert_eq!(exposure().await["kind"], "tailscale-domain");
    assert_eq!(exposure().await["domain"]["hostname"], "wiki.kb-ts.net");
}

/// `access` on writes: kept when omitted, the same for every path of a host
/// name, audited.
#[tokio::test]
async fn every_path_of_a_name_has_the_same_access() {
    let fx = Fx::new(&[]).await;
    let (_, env) = fx.project("Shop").await;
    let web = fx.app(&env, "web").await;
    let api = fx.app(&env, "backend").await;
    let root = fx
        .domain(&web, json!({"hostname": "shop.kb-ts.net"}), 201)
        .await;
    let sub = json!({"hostname": "shop.kb-ts.net", "path_prefix": "/api"});
    let with = |access: &str| {
        let mut b = sub.clone();
        b["access"] = json!(access);
        b
    };
    // A new path cannot differ.
    refused(
        &fx.domain(&api, with("tailscale"), 422).await,
        "access",
        "tailscale_mixed_access",
    );
    let path = fx.domain(&api, sub.clone(), 201).await;

    // Changing one changes the other, both audited, both in the document.
    let v = fx
        .update(
            &root["id"],
            json!({"hostname": "shop.kb-ts.net", "access": "tailscale"}),
            200,
        )
        .await;
    assert_eq!(v["access"], "tailscale");
    let other = expect(
        &fx.api
            .get(&format!("/api/v1/domains/{}", path["id"].as_str().unwrap()))
            .await,
        200,
    );
    assert_eq!(other["access"], "tailscale");
    let doc = fx.document(fx.node).await;
    assert!(doc.routes.is_empty());
    assert_eq!(private(&doc).len(), 2);
    let changed: Vec<Value> = sqlx::query_scalar(
        "SELECT changes FROM audit_log WHERE action = 'domain.update' ORDER BY occurred_at",
    )
    .fetch_all(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(changed.len(), 2, "{changed:?}");

    // Omitted: kept (never public by leaving it out).
    let v = fx
        .update(
            &root["id"],
            json!({"hostname": "shop.kb-ts.net", "https_redirect": false}),
            200,
        )
        .await;
    assert_eq!(v["access"], "tailscale");
    // A new path that does not say is not silently public.
    let mut third = sub.clone();
    third["path_prefix"] = json!("/v2");
    refused(
        &fx.domain(&api, third, 422).await,
        "access",
        "tailscale_mixed_access",
    );

    // A path on another server: nothing forwards a private name there.
    let node2 = add_server(&fx.db, "node-2", "10.213.128.2", true).await;
    let far = fx.app_on(&env, "far", node2).await;
    let mut split = with("tailscale");
    split["path_prefix"] = json!("/far");
    refused(
        &fx.domain(&far, split, 422).await,
        "access",
        "tailscale_split_servers",
    );
    let v = expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{web}/domains"),
                json!({"hostname": "x.kb-ts.net", "access": "members"}),
            )
            .await,
        422,
    );
    assert!(v.to_string().contains("access"), "{v}");
}

/// What cannot be Tailscale only.
#[tokio::test]
async fn refusals_by_kind() {
    let fx = Fx::new(&[]).await;
    let (_, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let ts = |host: &str| json!({"hostname": host, "access": "tailscale"});

    // Cloudflare's proxy.
    let mut b = ts("a.kb-ts.net");
    b["cloudflare_proxy"] = json!("on");
    refused(
        &fx.domain(&res, b, 422).await,
        "cloudflare_proxy",
        "tailscale_only",
    );
    let on = fx
        .domain(
            &res,
            json!({"hostname": "a.kb-ts.net", "cloudflare_proxy": "on"}),
            201,
        )
        .await;
    refused(
        &fx.update(&on["id"], ts("a.kb-ts.net"), 422).await,
        "cloudflare_proxy",
        "tailscale_only",
    );
    let mut b = ts("a.kb-ts.net");
    b["cloudflare_proxy"] = json!("auto");
    fx.update(&on["id"], b, 200).await;

    // The origin of customer domains.
    let shop = fx
        .domain(&res, json!({"hostname": "shop.kb-ts.net"}), 201)
        .await;
    let conn = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cloudflare_connections (id, org_id, name, token, zones, status)
         VALUES ($1, $2::uuid, 'cf', '\\x00', '[]', 'ok')",
    )
    .bind(conn)
    .bind(&fx.org)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO customer_domain_settings
             (resource_id, org_id, connection_id, zone_id, zone_name, origin_hostname)
         VALUES ($1::uuid, $2::uuid, $3, 'z', 'kb-ts.net', 'shop.kb-ts.net')",
    )
    .bind(&res)
    .bind(&fx.org)
    .bind(conn)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    refused(
        &fx.update(&shop["id"], ts("shop.kb-ts.net"), 422).await,
        "access",
        "tailscale_customer_domains",
    );

    // A generated sslip.io-style name.
    fx.sql("UPDATE routing_settings SET sslip_enabled = TRUE")
        .await;
    expect(
        &fx.api
            .put(
                &format!("/api/v1/servers/{}/routing", fx.node),
                json!({"public_address": "198.51.99.10"}),
            )
            .await,
        200,
    );
    let other = fx.app(&env, "second").await;
    let g = expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{other}/domains/generate"),
                json!({}),
            )
            .await,
        201,
    );
    let host = g["hostname"].as_str().unwrap();
    assert!(host.ends_with(".sslip.io"), "{g}");
    let v = fx.update(&g["id"], ts(host), 422).await;
    refused(&v, "access", "tailscale_instant_address");

    // Kubernetes.
    let (_, kenv) = fx.project("Orbit").await;
    let cluster = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO clusters (id, name, kind, status) VALUES ($1, 'k1', 'imported', 'ready')",
    )
    .bind(cluster)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    let kres = fx.app(&kenv, "kapp").await;
    sqlx::query(
        "UPDATE environments SET cluster_id = $1, cluster_namespace = 'k' WHERE id = $2::uuid",
    )
    .bind(cluster)
    .bind(&kenv)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    refused(
        &fx.domain(&kres, ts("k.kb-ts.net"), 422).await,
        "access",
        "tailscale_kubernetes",
    );

    // A public database.
    let db = expect(
        &fx.api
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "pg", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": fx.node.to_string()}}),
            )
            .await,
        201,
    );
    let dbid = db["id"]
        .as_str()
        .or_else(|| db["resource_id"].as_str())
        .or_else(|| db["resource"]["id"].as_str())
        .unwrap_or_else(|| panic!("{db}"))
        .to_owned();
    fx.sql("UPDATE database_settings SET public = TRUE").await;
    refused(
        &fx.domain(&dbid, ts("pg.kb-ts.net"), 422).await,
        "access",
        "tailscale_database",
    );
}

/// The project's switch: what blocks it, what it changes, and every way of
/// opening something while it is on.
#[tokio::test]
async fn the_project_switch_and_what_it_refuses() {
    let fx = Fx::new(&[]).await;
    let (project, env) = fx.project("Back office").await;
    let web = fx.app(&env, "web").await;
    let d = fx
        .domain(&web, json!({"hostname": "in.kb-ts.net"}), 201)
        .await;
    let resources = format!("/api/v1/environments/{env}/resources");
    let add = |slug: &'static str, spec: Value| {
        let body = fx.body(slug, spec, fx.node);
        let path = resources.clone();
        let api = fx.api.clone();
        async move { api.post(&path, body).await }
    };
    let port = json!({"ports": [{"container_port": 80, "publish": {}}]});
    let host = json!({"ports": [], "host_network": true});
    let stack = json!({"ports": [], "source": {"type": "compose", "inline":
        "services:\n  web:\n    image: nginx\n    ports: ['8081:80']\n"}});

    // Off: everything goes, and all of it blocks the switch.
    let p = expect(&add("porty", port.clone()).await, 201);
    let h = expect(&add("hosty", host.clone()).await, 201);
    let c = expect(&add("stacky", stack.clone()).await, 201);
    let db = expect(
        &fx.api
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "pg", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": fx.node.to_string()}}),
            )
            .await,
        201,
    );
    let _ = db;
    fx.sql("UPDATE database_settings SET public = TRUE").await;
    let v = fx.switch(&project, true, 409).await;
    assert_eq!(v["reason"], "project_has_public_access", "{v}");
    let blockers = v["blockers"].as_array().unwrap();
    let mut kinds: Vec<(String, String)> = blockers
        .iter()
        .map(|b| {
            assert!(
                b["resource_id"].is_string() && b["detail"].is_string(),
                "{b}"
            );
            (
                b["resource_name"].as_str().unwrap().to_owned(),
                b["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    kinds.sort();
    let want: Vec<(String, String)> = [
        ("hosty", "host_network"),
        ("pg", "database"),
        ("porty", "port"),
        ("stacky", "port"),
    ]
    .iter()
    .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
    .collect();
    assert_eq!(kinds, want);
    let view = |v: &Value| v["tailscale_only"].as_bool().unwrap();
    let got = expect(
        &fx.api.get(&format!("/api/v1/projects/{project}")).await,
        200,
    );
    assert!(!view(&got["project"]));

    // One was deleted before the switch: it blocks nothing, but it cannot
    // come back while the switch is on.
    for r in [&h, &c] {
        let (id, slug) = (r["id"].as_str().unwrap(), r["slug"].as_str().unwrap());
        expect(
            &fx.api
                .delete(
                    &format!("/api/v1/resources/{id}"),
                    Some(json!({"confirm": slug})),
                )
                .await,
            200,
        );
    }
    fx.sql("UPDATE database_settings SET public = FALSE").await;
    // The running version still publishes a port that was removed from the
    // settings: it stays in the way until it is deployed again.
    let pid = p["id"].as_str().unwrap().to_owned();
    let published = p["spec"].clone();
    fx.deployed(&pid, "deploy", "succeeded", published).await;
    let closed = json!({"spec": {"source": {"type": "image", "image": IMAGE},
                                 "ports": [{"container_port": 80}]}});
    expect(
        &fx.api
            .patch(&format!("/api/v1/resources/{pid}"), closed.clone())
            .await,
        200,
    );
    let v = fx.switch(&project, true, 409).await;
    assert_eq!(v["blockers"].as_array().unwrap().len(), 1, "{v}");
    assert!(
        v["blockers"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("Deploy it again"),
        "{v}"
    );
    // Stopped: out of the way once the stop is done.
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1::uuid")
        .bind(&pid)
        .execute(&fx.db.pool)
        .await
        .unwrap();
    fx.deployed(&pid, "stop", "succeeded", json!({})).await;

    // On: every domain is private by its project; its own choice stays.
    let on = fx.switch(&project, true, 200).await;
    assert!(view(&on));
    let id = d["id"].as_str().unwrap();
    let v = expect(&fx.api.get(&format!("/api/v1/domains/{id}")).await, 200);
    assert_eq!(v["access"], "public");
    assert_eq!(v["effective_access"], "tailscale");
    assert_eq!(v["access_source"], "project");
    let doc = fx.document(fx.node).await;
    assert!(doc.routes.is_empty());
    assert_eq!(private(&doc), ["in.kb-ts.net"]);
    // A new domain too, whatever it asks for.
    let n = fx
        .domain(
            &web,
            json!({"hostname": "new.kb-ts.net", "access": "public"}),
            201,
        )
        .await;
    assert_eq!(n["effective_access"], "tailscale");
    assert_eq!(private(&fx.document(fx.node).await).len(), 2);

    // Every way of opening something is refused.
    let only = |got: &(reqwest::StatusCode, Value), kind: &str| {
        assert_eq!(got.0.as_u16(), 409, "{}", got.1);
        assert_eq!(got.1["reason"], "project_tailscale_only", "{}", got.1);
        assert_eq!(got.1["kind"], kind, "{}", got.1);
    };
    only(&add("p2", port.clone()).await, "port");
    only(&add("h2", host.clone()).await, "host_network");
    only(&add("s2", stack.clone()).await, "port");
    let patch = |id: String, spec: Value| {
        let api = fx.api.clone();
        let body = json!({"spec": fx.body("x", spec, fx.node)["spec"]});
        async move { api.patch(&format!("/api/v1/resources/{id}"), body).await }
    };
    only(&patch(web.clone(), port.clone()).await, "port");
    only(&patch(web.clone(), host.clone()).await, "host_network");
    only(&patch(web.clone(), stack.clone()).await, "port");
    for r in [&h, &c] {
        let rid = r["id"].as_str().unwrap();
        let got = fx
            .api
            .post(&format!("/api/v1/resources/{rid}/restore"), json!({}))
            .await;
        assert_eq!(got.0.as_u16(), 409, "{}", got.1);
        assert_eq!(got.1["reason"], "project_tailscale_only", "{}", got.1);
    }
    // The stopped app's old version published a port: it does not start.
    only(
        &fx.api
            .post(&format!("/api/v1/resources/{pid}/start"), json!({}))
            .await,
        "port",
    );
    let pg: Uuid = sqlx::query_scalar("SELECT resource_id FROM database_settings")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    only(
        &fx.api
            .put(
                &format!("/api/v1/databases/{pg}/exposure"),
                json!({"public": true, "confirm": "pg"}),
            )
            .await,
        "database",
    );
    // An instant address cannot be made here.
    fx.sql("UPDATE routing_settings SET sslip_enabled = TRUE")
        .await;
    expect(
        &fx.api
            .put(
                &format!("/api/v1/servers/{}/routing", fx.node),
                json!({"public_address": "198.51.99.10"}),
            )
            .await,
        200,
    );
    let g = expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{web}/domains/generate"),
                json!({}),
            )
            .await,
        409,
    );
    assert_eq!(g["reason"], "tailscale_instant_address", "{g}");
    // Under a wildcard base it can, and it is private.
    fx.sql("UPDATE routing_settings SET preview_base_domain = 'apps.kb-ts.net'")
        .await;
    let g = expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{web}/domains/generate"),
                json!({}),
            )
            .await,
        201,
    );
    assert_eq!(g["effective_access"], "tailscale", "{g}");
    assert!(g["access_problem"].is_null(), "{g}");
    // Asked again, the same name says what is wrong with it now.
    tailscale(&fx.db, fx.node, "logged_out", &[]).await;
    let again = expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{web}/domains/generate"),
                json!({}),
            )
            .await,
        200,
    );
    assert_eq!(again["id"], g["id"]);
    assert_eq!(
        again["access_problem"]["code"], "tailscale_logged_out",
        "{again}"
    );

    // Audited like any project change, with the switch in the diff.
    let diffs: Vec<Value> = sqlx::query_scalar(
        "SELECT changes FROM audit_log WHERE action = 'project.update' ORDER BY occurred_at",
    )
    .fetch_all(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(diffs.len(), 1);
    assert!(diffs[0].to_string().contains("tailscale_only"), "{diffs:?}");

    // Off again: each domain has its own access back.
    fx.switch(&project, false, 200).await;
    let v = expect(&fx.api.get(&format!("/api/v1/domains/{id}")).await, 200);
    assert_eq!(v["effective_access"], "public");
    expect(&add("p3", port).await, 201);
}

/// A host name shared by path with another project keeps one access.
#[tokio::test]
async fn a_name_shared_between_projects_blocks_the_switch() {
    let fx = Fx::new(&[]).await;
    let (a, env_a) = fx.project("A").await;
    let (b, env_b) = fx.project("B").await;
    let ra = fx.app(&env_a, "ra").await;
    let rb = fx.app(&env_b, "rb").await;
    fx.domain(&ra, json!({"hostname": "s.kb-ts.net"}), 201)
        .await;
    fx.domain(
        &rb,
        json!({"hostname": "s.kb-ts.net", "path_prefix": "/b"}),
        201,
    )
    .await;
    for p in [&a, &b] {
        let v = fx.switch(p, true, 409).await;
        assert_eq!(v["reason"], "project_shared_names", "{v}");
        assert_eq!(v["hostnames"], json!(["s.kb-ts.net"]));
    }
}

/// Writes that open the project race the switch: whichever commits first is
/// seen by the other. Never a Tailscale-only project with a published port.
#[tokio::test]
async fn writes_racing_the_switch_never_slip_through() {
    let fx = Fx::new(&[]).await;
    for i in 0..12 {
        let (project, env) = fx.project(&format!("Race {i}")).await;
        let web = fx.app(&env, &format!("web-{i}")).await;
        let create = fx.body(
            &format!("open-{i}"),
            json!({"ports": [{"container_port": 80, "publish": {}}]}),
            fx.node,
        );
        let edit = json!({"spec": fx.body("x", json!({"ports": [], "host_network": true}), fx.node)["spec"]});
        let (p1, p2, p3) = (
            format!("/api/v1/projects/{project}"),
            format!("/api/v1/environments/{env}/resources"),
            format!("/api/v1/resources/{web}"),
        );
        let (s, c, u) = tokio::join!(
            fx.api.patch(&p1, json!({"tailscale_only": true})),
            fx.api.post(&p2, create),
            fx.api.patch(&p3, edit),
        );
        let on = s.0.as_u16() == 200;
        let open = c.0.as_u16() == 201 || u.0.as_u16() == 200;
        assert!(on != open, "switch {s:?}\ncreate {c:?}\nupdate {u:?}");
        if on {
            assert_eq!(c.1["reason"], "project_tailscale_only", "{}", c.1);
        } else {
            assert_eq!(s.1["reason"], "project_has_public_access", "{}", s.1);
        }
    }

    // Deterministic: a write that holds the project makes the switch wait
    // and then see what it wrote.
    let (project, env) = fx.project("Held").await;
    let web = fx.app(&env, "held").await;
    let mut tx = fx.db.pool.begin().await.unwrap();
    let id = kubeify_core::ProjectId::from_uuid(project.parse().unwrap());
    assert!(
        !kubeify_db::tailscale::share_project(&mut tx, id)
            .await
            .unwrap()
    );
    let api = fx.api.clone();
    let path = format!("/api/v1/projects/{project}");
    let switch =
        tokio::spawn(async move { api.patch(&path, json!({"tailscale_only": true})).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!switch.is_finished(), "the switch waits for the write");
    sqlx::query(
        "UPDATE resources SET spec = jsonb_set(spec, '{host_network}', 'true') WHERE id = $1::uuid",
    )
    .bind(&web)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let got = switch.await.unwrap();
    assert_eq!(got.0.as_u16(), 409, "{}", got.1);
    assert_eq!(got.1["blockers"][0]["kind"], "host_network", "{}", got.1);
}

/// While a control-plane instance of an earlier release runs (it would
/// still publish the domain), nothing can be made Tailscale only.
#[tokio::test]
async fn an_older_control_plane_instance_refuses_the_feature() {
    let fx = Fx::new(&[]).await;
    let (project, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    sqlx::query(
        "INSERT INTO control_plane_instances (id, hostname, version, started_at, heartbeat_at)
         VALUES ($1, 'old-cp', '1.6.0', now(), now())",
    )
    .bind(Uuid::now_v7())
    .execute(&fx.db.pool)
    .await
    .unwrap();
    let v = fx
        .domain(
            &res,
            json!({"hostname": "w.kb-ts.net", "access": "tailscale"}),
            409,
        )
        .await;
    assert_eq!(v["reason"], "tailscale_needs_upgrade", "{v}");
    let v = fx.switch(&project, true, 409).await;
    assert_eq!(v["reason"], "tailscale_needs_upgrade", "{v}");
    // Public ones are as before.
    fx.domain(&res, json!({"hostname": "w.kb-ts.net"}), 201)
        .await;
}

/// A main server that is off during the update comes back on its old
/// release; and a rollback brings the old release to all of them. Either
/// would publish the private names.
#[tokio::test]
async fn an_old_release_can_never_come_back_to_private_names() {
    let fx = Fx::new(&[]).await;
    let (project, env) = fx.project("Vault").await;
    let res = fx.app(&env, "web").await;
    let ts = |host: &str| json!({"hostname": host, "access": "tailscale"});
    let current = kubeify_server::selfupdate::current_version().to_string();
    let main = add_server(&fx.db, "main-2", "10.213.128.9", false).await;
    let version = |v: String| {
        let pool = fx.db.pool.clone();
        async move {
            sqlx::query(
                "UPDATE servers SET is_control_plane = TRUE, agent_version = $2 WHERE id = $1",
            )
            .bind(main.as_uuid())
            .bind(v)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // Offline, on the old release or an unknown one.
    for v in ["1.0.0", ""] {
        version(v.to_owned()).await;
        let got = fx.domain(&res, ts("w.kb-ts.net"), 409).await;
        assert_eq!(got["reason"], "tailscale_needs_upgrade", "{got}");
        assert!(got["detail"].as_str().unwrap().contains("main-2"), "{got}");
        let got = fx.switch(&project, true, 409).await;
        assert_eq!(got["reason"], "tailscale_needs_upgrade", "{got}");
    }
    version(current.clone()).await;

    // While the main servers are replaced: a failed update rolls back by
    // itself, without asking.
    let run = |kind: &'static str, from: &'static str, to: String, state: &'static str| {
        let pool = fx.db.pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO self_update_runs (id, kind, from_version, to_version, trigger, state)
                 VALUES ($1, $2, $3, $4, 'manual', $5)",
            )
            .bind(Uuid::now_v7())
            .bind(kind)
            .bind(from)
            .bind(to)
            .bind(state)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    run("update", "1.0.0", current.clone(), "running").await;
    let got = fx.domain(&res, ts("w.kb-ts.net"), 409).await;
    assert_eq!(got["reason"], "tailscale_needs_upgrade", "{got}");
    let got = fx.switch(&project, true, 409).await;
    assert_eq!(got["reason"], "tailscale_needs_upgrade", "{got}");
    fx.sql("UPDATE self_update_runs SET state = 'succeeded', finished_at = now()")
        .await;
    fx.sql(
        "INSERT INTO control_plane_replacement_lease (holder, forced, expires_at)
         VALUES ('cli:main', FALSE, now() + interval '1 hour')",
    )
    .await;
    let got = fx.domain(&res, ts("w.kb-ts.net"), 409).await;
    assert_eq!(got["reason"], "tailscale_needs_upgrade", "{got}");
    fx.sql("DELETE FROM control_plane_replacement_lease").await;

    // Nothing private: the last update can be rolled back.
    let target = || async {
        kubeify_server::selfupdate::run::rollback_target(fx.s.state())
            .await
            .unwrap()
    };
    let status = || async {
        kubeify_server::selfupdate::admin::status(&fx.db.pool)
            .await
            .unwrap()
    };
    assert_eq!(target().await, Ok("1.0.0".to_owned()));
    assert_eq!(status().await.tailscale_only, None);
    let d = fx.domain(&res, ts("w.kb-ts.net"), 201).await;
    fx.switch(&project, true, 200).await;
    let why = target().await.unwrap_err();
    for want in ["1.0.0", "w.kb-ts.net", "Vault", "First turn off"] {
        assert!(why.contains(want), "{why}");
    }
    let e = kubeify_server::selfupdate::run::start_rollback(fx.s.state(), None)
        .await
        .unwrap_err();
    assert!(e.public_message().contains("w.kb-ts.net"), "{e:?}");
    // What `kubeify rollback` on the host reads.
    let st = status().await;
    assert!(st.tailscale_only.unwrap().contains("w.kb-ts.net"));
    assert_eq!(st.tailscale_releases, std::slice::from_ref(&current));
    // A release that knows them may come back.
    kubeify_db::servers::record_release(
        &fx.db.pool,
        "1.0.0",
        &[kubeify_server::tailscale::CONTROL_PLANE_FEATURE],
    )
    .await
    .unwrap();
    assert_eq!(target().await, Ok("1.0.0".to_owned()));
    fx.sql("DELETE FROM control_plane_releases WHERE version = '1.0.0'")
        .await;
    // Both changed first: again possible.
    fx.switch(&project, false, 200).await;
    fx.update(
        &d["id"],
        json!({"hostname": "w.kb-ts.net", "access": "public"}),
        200,
    )
    .await;
    assert_eq!(target().await, Ok("1.0.0".to_owned()));
}

/// Until every server that answered a name on the internet confirmed a
/// document without it, the name says that it may still be public, before
/// anything else that is wrong with it.
#[tokio::test]
async fn a_name_may_still_be_public_until_its_servers_confirm() {
    let fx = Fx::new(&[]).await;
    fx.sql(
        "INSERT INTO mesh_settings (id, provider, overlay_cidr)
         VALUES (TRUE, 'wireguard', '10.213.128.0/17')
         ON CONFLICT (id) DO UPDATE SET provider = 'wireguard', overlay_cidr = '10.213.128.0/17'",
    )
    .await;
    // The other server forwards the public name.
    let other = add_server(&fx.db, "node-2", "10.213.128.2", true).await;
    let (project, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let d = fx
        .domain(
            &res,
            json!({"hostname": "shop.kb-ts.net", "www_redirect": "www_to_apex"}),
            201,
        )
        .await;
    for s in [fx.node, other] {
        fx.confirm(s).await;
    }
    let id = d["id"].as_str().unwrap();
    let problem = || async {
        let v = expect(&fx.api.get(&format!("/api/v1/domains/{id}")).await, 200);
        let p = &v["access_problem"];
        (
            p["code"].as_str().unwrap_or_default().to_owned(),
            p["message"].as_str().unwrap_or_default().to_owned(),
        )
    };
    assert_eq!(problem().await.0, "");
    // Also when Tailscale does not work there.
    tailscale(&fx.db, fx.node, "logged_out", &[]).await;
    let to = |access: &'static str| {
        fx.update(
            &d["id"],
            json!({"hostname": "shop.kb-ts.net", "www_redirect": "www_to_apex", "access": access}),
            200,
        )
    };
    let v = to("tailscale").await;
    assert_eq!(v["access_problem"]["code"], "not_applied", "{v}");
    // The resource's own view (canvas tile) says it too.
    let shown = || async {
        expect(&fx.api.get(&format!("/api/v1/resources/{res}")).await, 200)["exposure"]["domain"]
            ["may_be_public"]
            .clone()
    };
    assert_eq!(shown().await, true);
    let said = v["access_problem"]["message"].as_str().unwrap();
    assert!(
        said.contains("node-1, node-2") && said.contains("may still be open to the internet"),
        "{said}"
    );
    // The new document went out and failed: nothing is confirmed.
    for s in [fx.node, other] {
        fx.record(s).await;
        kubeify_db::routing::record_error(&fx.db.pool, s, "the edge did not start")
            .await
            .unwrap();
    }
    assert_eq!(problem().await.0, "not_applied");
    // One of the two did.
    fx.confirm(fx.node).await;
    let (code, message) = problem().await;
    assert_eq!(code, "not_applied");
    assert!(
        message.contains("node-2") && !message.contains("node-1"),
        "{message}"
    );
    fx.confirm(other).await;
    assert_eq!(problem().await.0, "tailscale_logged_out");
    assert_eq!(shown().await, false);

    // A name that never was public has nothing to confirm.
    let new = fx
        .domain(
            &res,
            json!({"hostname": "new.kb-ts.net", "access": "tailscale"}),
            201,
        )
        .await;
    assert_eq!(
        new["access_problem"]["code"], "tailscale_logged_out",
        "{new}"
    );

    // The project's switch, and a server whose document an older release
    // wrote: it may answer anything.
    to("public").await;
    for s in [fx.node, other] {
        fx.confirm(s).await;
    }
    fx.switch(&project, true, 200).await;
    assert_eq!(problem().await.0, "not_applied");
    for s in [fx.node, other] {
        fx.confirm(s).await;
    }
    assert_eq!(problem().await.0, "tailscale_logged_out");
    fx.sql(&format!(
        "UPDATE server_routing SET names_revision = NULL WHERE server_id = '{other}'"
    ))
    .await;
    assert_eq!(problem().await.0, "not_applied");
    fx.confirm(other).await;
    assert_eq!(problem().await.0, "tailscale_logged_out");

    // After the upgrade from such a release: a server that is offline has
    // the same document still, so its names are read from that.
    fx.sql("UPDATE server_routing SET public_names = NULL, document_names = NULL, names_revision = NULL")
        .await;
    assert_eq!(problem().await.0, "not_applied");
    kubeify_server::routing::kick_all(fx.s.state());
    let mut code = String::new();
    for _ in 0..100 {
        code = problem().await.0;
        if code != "not_applied" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(code, "tailscale_logged_out");
}

/// What is being stopped, deleted or closed still answers until its server
/// did it: until then the project cannot be Tailscale only.
#[tokio::test]
async fn what_still_runs_blocks_the_switch() {
    // Housekeeping runs when the test says so.
    let fx = Fx::new(&[("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1h")]).await;
    let (project, env) = fx.project("Shop").await;
    let open = fx.body(
        "open",
        json!({"ports": [{"container_port": 80, "publish": {}}]}),
        fx.node,
    );
    let r = expect(
        &fx.api
            .post(
                &format!("/api/v1/environments/{env}/resources"),
                open.clone(),
            )
            .await,
        201,
    );
    let id = r["id"].as_str().unwrap().to_owned();
    let published = open["spec"].clone();
    fx.deployed(&id, "deploy", "succeeded", published.clone())
        .await;
    // The port is closed in the settings, and the app asked to stop.
    expect(
        &fx.api
            .patch(
                &format!("/api/v1/resources/{id}"),
                json!({"spec": fx.body("x", json!({}), fx.node)["spec"]}),
            )
            .await,
        200,
    );
    fx.sql("UPDATE resources SET desired_state = 'stopped'")
        .await;
    let blocked = |kind: &'static str, says: &'static str| {
        let (fx, project) = (&fx, &project);
        async move {
            let v = fx.switch(project, true, 409).await;
            assert_eq!(v["reason"], "project_has_public_access", "{v}");
            assert_eq!(v["blockers"].as_array().unwrap().len(), 1, "{v}");
            assert_eq!(v["blockers"][0]["kind"], kind, "{v}");
            assert!(
                v["blockers"][0]["detail"].as_str().unwrap().contains(says),
                "{v}"
            );
        }
    };
    let free = || async {
        fx.switch(&project, true, 200).await;
        fx.switch(&project, false, 200).await;
    };
    blocked("port", "still running").await;
    fx.deployed(&id, "stop", "failed", json!({})).await;
    blocked("port", "still running").await;
    fx.deployed(&id, "stop", "succeeded", json!({})).await;
    free().await;
    // Started again (the same release).
    fx.deployed(&id, "start", "succeeded", published.clone())
        .await;
    fx.sql("UPDATE resources SET desired_state = 'running'")
        .await;
    blocked("port", "Deploy it again").await;

    // Deleted: its containers go when its server answers.
    expect(
        &fx.api
            .delete(
                &format!("/api/v1/resources/{id}"),
                Some(json!({"confirm": "open"})),
            )
            .await,
        200,
    );
    blocked("port", "node-1 is offline").await;
    // Its server is offline, or a teardown is under way: nothing to queue.
    let state = fx.s.state();
    let again = || async {
        kubeify_server::deploy::requeue_teardowns(state)
            .await
            .unwrap()
    };
    assert_eq!(again().await, 0);
    let online = format!(
        "UPDATE servers SET status = 'online', last_seen_at = now() + interval '1 hour'
         WHERE id = '{}'",
        fx.node
    );
    fx.sql(&online).await;
    assert_eq!(again().await, 0);
    // It failed for good before the server was back, two hours ago.
    let failed = "UPDATE jobs SET state = 'failed', last_error = 'disk full', finished_at = now(),
                      lease_id = NULL, lease_expires_at = NULL,
                      created_at = now() - interval '2 hours'
                  WHERE kind = 'resource.teardown'";
    fx.sql(failed).await;
    blocked(
        "port",
        "failed. Kubeify tries again within an hour. Details: disk full",
    )
    .await;
    assert_eq!(again().await, 1);
    assert_eq!(again().await, 0, "one at a time");
    fx.sql(&failed.replace("- interval '2 hours'", "")).await;
    assert_eq!(again().await, 0, "not again within the hour");
    // An earlier release did it and recorded nothing: no job is left.
    fx.sql("DELETE FROM jobs WHERE kind = 'resource.teardown'")
        .await;
    assert_eq!(again().await, 1);
    fx.sql("UPDATE servers SET status = 'offline'").await;
    let rid = kubeify_core::ResourceId::from_uuid(id.parse().unwrap());
    let elsewhere = add_server(&fx.db, "node-2", "10.213.128.2", true).await;
    kubeify_db::deploy::torn_down(&fx.db.pool, rid, Some(elsewhere))
        .await
        .unwrap();
    blocked("port", "It was deleted").await;
    kubeify_db::deploy::torn_down(&fx.db.pool, rid, Some(fx.node))
        .await
        .unwrap();
    free().await;

    // Nothing removes the containers of a deleted environment's app from a
    // server that was removed, or a main one that is gone for good.
    let gone = expect(
        &fx.api
            .post(
                &format!("/api/v1/projects/{project}/environments"),
                json!({"name": "staging"}),
            )
            .await,
        201,
    );
    let gone = gone["id"].as_str().unwrap();
    let far = fx.app_on(gone, "far", elsewhere).await;
    fx.deployed(&far, "deploy", "succeeded", published.clone())
        .await;
    fx.sql(&format!(
        "UPDATE environments SET deleted_at = now(), purge_after = now() + interval '1 day'
         WHERE id = '{gone}'"
    ))
    .await;
    blocked("port", "node-2 is offline").await;
    fx.sql(&format!(
        "UPDATE servers SET is_control_plane = TRUE, declared_gone_at = now() WHERE id = '{elsewhere}'"
    ))
    .await;
    free().await;
    fx.sql(&format!(
        "UPDATE servers SET is_control_plane = FALSE, declared_gone_at = NULL, status = 'removed',
             removed_at = now() WHERE id = '{elsewhere}'"
    ))
    .await;
    free().await;

    // A database no longer public in the settings, whose deploy is not done.
    let db = expect(
        &fx.api
            .post(
                &format!("/api/v1/environments/{env}/databases"),
                json!({"name": "pg", "engine": "postgres", "deploy": false,
                       "placement": {"server_id": fx.node.to_string()}}),
            )
            .await,
        201,
    );
    let _ = db;
    let pg: Uuid = sqlx::query_scalar("SELECT resource_id FROM database_settings")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    let port = json!({"source": {"type": "image", "image": IMAGE},
                      "ports": [{"container_port": 5432, "publish": {"host_port": 30100}}]});
    fx.deployed(&pg.to_string(), "deploy", "succeeded", port)
        .await;
    blocked("database", "still open to the internet").await;
    fx.deployed(
        &pg.to_string(),
        "deploy",
        "succeeded",
        json!({"source": {"type": "image", "image": IMAGE}, "ports": [{"container_port": 5432}]}),
    )
    .await;
    free().await;

    // Customer domains switched off, on a server that has not heard of it.
    let web = fx.app(&env, "web").await;
    fx.confirm(fx.node).await;
    sqlx::query(
        "INSERT INTO custom_hostnames (id, org_id, resource_id, zone_id, hostname, state)
         VALUES ($1, $2::uuid, $3::uuid, 'z', 'shop.customer.test', 'deleting')",
    )
    .bind(Uuid::now_v7())
    .bind(&fx.org)
    .bind(&web)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    fx.sql("UPDATE server_routing SET public_names = '{shop.customer.test}'")
        .await;
    blocked("customer_domain", "still answers them").await;
    fx.confirm(fx.node).await;
    free().await;
}

/// Certificates of private names: never by HTTP-01, with a clear reason
/// while no DNS provider holds the name, and back when it is public again.
#[tokio::test]
async fn certificates_of_private_names_never_use_http01() {
    let fx = Fx::new(&[]).await;
    let (_, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let d = fx
        .domain(
            &res,
            json!({"hostname": "wiki.kb-ts.net", "access": "tailscale"}),
            201,
        )
        .await;
    // The write synced its server in the background (no agent answers the
    // push, the document is recorded).
    let mut routed = 0_i64;
    for _ in 0..100 {
        routed = sqlx::query_scalar(
            "SELECT count(*) FROM tls_routed_hosts WHERE hostname = 'wiki.kb-ts.net'",
        )
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
        if routed > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(routed, 1);
    let row = || async {
        sqlx::query_as::<_, (Uuid, Option<String>, String, Option<String>, i32)>(
            "SELECT id, challenge, issue_state, last_error, failures FROM certificates
             WHERE 'wiki.kb-ts.net' = ANY(domains)",
        )
        .fetch_optional(&fx.db.pool)
        .await
        .unwrap()
    };
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
    let mut last = None;
    for _ in 0..100 {
        last = row().await;
        if last.as_ref().is_some_and(|r| r.3.is_some()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = last.expect("a certificate row");
    assert_eq!(r.1.as_deref(), Some("dns-01"), "{r:?}");
    assert!(
        r.3.as_deref()
            .unwrap()
            .contains("needs a DNS provider or your own certificate"),
        "{r:?}"
    );
    // Deferred before the CA was contacted: not a failed order.
    assert_eq!(r.4, 0, "{r:?}");
    let v = expect(
        &fx.api
            .get(&format!(
                "/api/v1/orgs/{}/certificates/status?hostnames=wiki.kb-ts.net",
                fx.org
            ))
            .await,
        200,
    );
    assert!(v.to_string().contains("needs a DNS provider"), "{v}");
    // Asking for HTTP-01 by hand is refused with the same reason.
    let v = expect(
        &fx.api
            .post(
                &format!("/api/v1/orgs/{}/certificates", fx.org),
                json!({"domains": ["wiki.kb-ts.net"], "challenge": "http-01"}),
            )
            .await,
        422,
    );
    refused(&v, "challenge", "tailscale_needs_dns01");

    // Issued over HTTP-01 while it was public: renewals move to DNS-01.
    sqlx::query("UPDATE certificates SET challenge = 'http-01', chain_pem = 'x' WHERE id = $1")
        .bind(r.0)
        .execute(&fx.db.pool)
        .await
        .unwrap();
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
    assert_eq!(row().await.unwrap().1.as_deref(), Some("dns-01"));

    // One on DNS-01 for a reason of its own stays there.
    let other = fx
        .domain(&res, json!({"hostname": "other.kb-ts.net"}), 201)
        .await;
    assert_eq!(other["access"], "public");
    // Routed: an unused certificate is removed.
    fx.record(fx.node).await;
    let own = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO certificates (id, org_id, source, name, domains, auto, challenge, chain_pem)
         VALUES ($1, $2::uuid, 'acme', 'other.kb-ts.net', '{other.kb-ts.net}', TRUE, 'dns-01', 'x')",
    )
    .bind(own)
    .bind(&fx.org)
    .execute(&fx.db.pool)
    .await
    .unwrap();

    // Public again: back to HTTP-01, an issued one (its renewals would fail
    // for want of a DNS provider) and one that is not.
    let to = |access: &'static str| {
        fx.update(
            &d["id"],
            json!({"hostname": "wiki.kb-ts.net", "access": access}),
            200,
        )
    };
    let pass = || async {
        kubeify_server::certs::reconcile::pass(fx.s.state())
            .await
            .unwrap();
    };
    sqlx::query(
        "UPDATE certificates SET last_error = 'needs a DNS provider',
             next_attempt_at = now() + interval '1 day' WHERE id = $1",
    )
    .bind(r.0)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    to("public").await;
    pass().await;
    let back = row().await.unwrap();
    assert_eq!(back.1.as_deref(), Some("http-01"), "{back:?}");
    assert_ne!(back.3.as_deref(), Some("needs a DNS provider"), "{back:?}");
    to("tailscale").await;
    pass().await;
    assert_eq!(row().await.unwrap().1.as_deref(), Some("dns-01"));
    sqlx::query("UPDATE certificates SET chain_pem = NULL, issue_state = 'idle' WHERE id = $1")
        .bind(r.0)
        .execute(&fx.db.pool)
        .await
        .unwrap();
    to("public").await;
    // No order goes out here: its server has not confirmed the routing.
    pass().await;
    assert_eq!(row().await.unwrap().1.as_deref(), Some("http-01"));
    let kept: Option<String> =
        sqlx::query_scalar("SELECT challenge FROM certificates WHERE id = $1")
            .bind(own)
            .fetch_one(&fx.db.pool)
            .await
            .unwrap();
    assert_eq!(kept.as_deref(), Some("dns-01"));
}

/// Managed Cloudflare records of a private name: the server's tailnet
/// addresses, DNS only; the name does not count as revealing the origin.
#[tokio::test]
async fn managed_records_name_the_tailnet_addresses() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kb-ts.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;
    let fx = Fx::new(&[
        ("KUBEIFY_CLOUDFLARE_API_URL", &base),
        ("KUBEIFY_CLOUDFLARE_DNS_INTERVAL", "1s"),
    ])
    .await;
    expect(
        &fx.api
            .put(
                &format!("/api/v1/servers/{}/routing", fx.node),
                json!({"public_address": "198.51.99.10"}),
            )
            .await,
        200,
    );
    expect(
        &fx.api
            .post(
                &format!("/api/v1/orgs/{}/cloudflare-connections", fx.org),
                json!({"api_token": "tok"}),
            )
            .await,
        201,
    );
    let (project, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let d = fx
        .domain(
            &res,
            json!({"hostname": "wiki.kb-ts.net", "access": "tailscale"}),
            201,
        )
        .await;
    let records = |host: &'static str, want: Vec<(&'static str, &'static str)>| {
        let m = &m;
        async move {
            let mut got = Vec::new();
            for _ in 0..150 {
                got = m
                    .records_named(host)
                    .iter()
                    .map(|r| {
                        assert_eq!(r["proxied"], false, "never proxied: {r}");
                        (
                            r["type"].as_str().unwrap().to_owned(),
                            r["content"].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect::<Vec<_>>();
                got.sort();
                if got
                    .iter()
                    .map(|(a, b)| (a.as_str(), b.as_str()))
                    .eq(want.iter().copied())
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            panic!("{host}: {got:?}, wanted {want:?}");
        }
    };
    records(
        "wiki.kb-ts.net",
        vec![("A", TAILNET[0]), ("AAAA", TAILNET[1])],
    )
    .await;
    let id = d["id"].as_str().unwrap();
    // The DNS check knows the record is right.
    let mut check = Value::Null;
    for _ in 0..50 {
        check = expect(&fx.api.get(&format!("/api/v1/domains/{id}/dns")).await, 200);
        if check["status"] == "ok" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(check["status"], "ok", "{check}");
    assert_eq!(check["expected"], json!(TAILNET));
    // Nothing of it in what reveals the server.
    let origin = expect(
        &fx.api
            .get(&format!("/api/v1/servers/{}/origin", fx.node))
            .await,
        200,
    );
    assert!(!origin.to_string().contains("wiki.kb-ts.net"), "{origin}");

    // The address changes: the record follows.
    tailscale(&fx.db, fx.node, "ready", &["100.64.0.9"]).await;
    records("wiki.kb-ts.net", vec![("A", "100.64.0.9")]).await;

    // The project's switch moves a generated name under a wildcard base to
    // a record of its own.
    fx.switch(&project, true, 200).await;
    fx.domain(&res, json!({"hostname": "two.kb-ts.net"}), 201)
        .await;
    records("two.kb-ts.net", vec![("A", "100.64.0.9")]).await;
}

/// The check of a name before it is saved, for the access it will have.
#[tokio::test]
async fn the_dns_check_expects_the_tailnet_addresses() {
    let fx = Fx::new(&[]).await;
    let (_, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let v = expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{res}/domains/dns-check"),
                json!({"hostname": "nothing.kb-ts-check.net", "access": "tailscale"}),
            )
            .await,
        200,
    );
    assert_eq!(v["expected"], json!(TAILNET), "{v}");
}

/// A main server that burned down cannot be updated or removed: an admin
/// declares it gone. It counts again once it reports in, and if it does so
/// on a release that does not know private names, the database refuses what
/// that release would push.
#[tokio::test]
async fn a_main_server_declared_gone_blocks_nothing_until_it_reports_in() {
    let fx = Fx::new(&[]).await;
    let (_, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let ts = |host: &str| json!({"hostname": host, "access": "tailscale"});
    let main = add_server(&fx.db, "main-2", "10.213.128.9", false).await;
    fx.sql(&format!(
        "UPDATE servers SET is_control_plane = TRUE, agent_version = '1.0.0',
             last_seen_at = now() - interval '3 days' WHERE id = '{main}'"
    ))
    .await;
    let v = fx.domain(&res, ts("w.kb-ts.net"), 409).await;
    let said = v["detail"].as_str().unwrap();
    assert!(
        said.contains("main-2") && said.contains("mark it as gone"),
        "{said}"
    );

    let declare = |id: ServerId, confirm: &'static str, reason: &'static str| {
        let api = fx.api.clone();
        async move {
            api.post(
                &format!("/api/v1/servers/{id}/declare-gone"),
                json!({"confirm": confirm, "reason": reason}),
            )
            .await
        }
    };
    expect(&declare(main, "main-1", "It burned down.").await, 422);
    refused(
        &expect(&declare(main, "main-2", "  ").await, 422),
        "reason",
        "required",
    );
    // Any other server can be removed.
    expect(&declare(fx.node, "node-1", "Gone.").await, 412);
    fx.sql(&format!(
        "UPDATE servers SET status = 'online' WHERE id = '{main}'"
    ))
    .await;
    expect(&declare(main, "main-2", "It burned down.").await, 412);
    fx.sql(&format!(
        "UPDATE servers SET status = 'offline' WHERE id = '{main}'"
    ))
    .await;
    // Admins only.
    let member = common::user(&fx.db, "someone@example.com").await;
    let got = Api::new(&fx.s, Some(&member))
        .post(
            &format!("/api/v1/servers/{main}/declare-gone"),
            json!({"confirm": "main-2", "reason": "Gone."}),
        )
        .await;
    expect(&got, 403);
    let v = expect(&declare(main, "main-2", "It burned down.").await, 200);
    assert_eq!(v["gone"]["reason"], "It burned down.", "{v}");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'server.declare_gone'
           AND metadata ->> 'reason' = 'It burned down.'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    let d = fx.domain(&res, ts("w.kb-ts.net"), 201).await;
    let st = kubeify_server::selfupdate::admin::status(&fx.db.pool)
        .await
        .unwrap();
    assert!(
        st.contract_blockers.is_empty(),
        "{:?}",
        st.contract_blockers
    );

    // It is back, on its old release.
    fx.sql(&format!(
        "UPDATE servers SET last_seen_at = now() WHERE id = '{main}'"
    ))
    .await;
    let v = expect(&fx.api.get(&format!("/api/v1/servers/{main}")).await, 200);
    assert!(v["gone"].is_null(), "{v}");
    let v = fx.domain(&res, ts("x.kb-ts.net"), 409).await;
    assert_eq!(v["reason"], "tailscale_needs_upgrade", "{v}");
    // What releases without the feature run before they push a document.
    let revision = fx.record(fx.node).await;
    let push = || {
        sqlx::query(
            "UPDATE server_routing SET revision = $2, spec_hash = 'old', updated_at = now()
             WHERE server_id = $1",
        )
        .bind(fx.node.as_uuid())
        .bind(revision + 1)
        .execute(&fx.db.pool)
    };
    let e = push().await.unwrap_err().to_string();
    assert!(e.contains("routing refused"), "{e}");
    // This release still can.
    fx.update(
        &d["id"],
        json!({"hostname": "w.kb-ts.net", "access": "tailscale", "https_redirect": false}),
        200,
    )
    .await;
    assert!(fx.record(fx.node).await > revision);
    // Nothing private: nothing to protect.
    fx.update(
        &d["id"],
        json!({"hostname": "w.kb-ts.net", "access": "public"}),
        200,
    )
    .await;
    let revision = fx.record(fx.node).await;
    sqlx::query("UPDATE server_routing SET revision = $2 WHERE server_id = $1")
        .bind(fx.node.as_uuid())
        .bind(revision + 1)
        .execute(&fx.db.pool)
        .await
        .unwrap();
}

/// `kubeify update --force` with the control plane down gets no lease from
/// the old release: the new one takes it before it starts, and gives it back
/// once the update is confirmed. Nothing becomes private in between.
#[tokio::test]
async fn an_update_without_a_lease_lets_nothing_become_private() {
    use kubeify_server::selfupdate::admin;
    let fx = Fx::new(&[]).await;
    let (project, env) = fx.project("Shop").await;
    let res = fx.app(&env, "web").await;
    let ts = json!({"hostname": "w.kb-ts.net", "access": "tailscale"});
    let pool = &fx.db.pool;
    let confirm = || async {
        // It fails on this manifest; the update is confirmed either way.
        admin::record_cli_update(pool, &fx.s.state().config, "1.0.0", "!", "!")
            .await
            .unwrap_err();
    };
    assert_eq!(
        admin::reserve_lease(pool, "cli:main").await.unwrap()["reserved"],
        true
    );
    let v = fx.domain(&res, ts.clone(), 409).await;
    assert_eq!(v["reason"], "tailscale_needs_upgrade", "{v}");
    let v = fx.switch(&project, true, 409).await;
    assert_eq!(v["reason"], "tailscale_needs_upgrade", "{v}");
    confirm().await;
    fx.domain(&res, ts, 201).await;

    // One the old release did give stays with who took it.
    let took = admin::acquire_lease(pool, "cli:main", false, None)
        .await
        .unwrap();
    assert_eq!(took["acquired"], true, "{took}");
    assert_eq!(
        admin::reserve_lease(pool, "cli:main").await.unwrap()["reserved"],
        false
    );
    confirm().await;
    let v = fx.switch(&project, true, 409).await;
    assert_eq!(v["reason"], "tailscale_needs_upgrade", "{v}");
    admin::release_lease(pool, "cli:main").await.unwrap();
    fx.switch(&project, true, 200).await;
}
