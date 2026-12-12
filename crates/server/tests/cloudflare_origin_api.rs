//! Origin protection behind Cloudflare (decision n77) through the API and
//! the routing documents, without Docker: the instance setting, each
//! server's `cloudflare_only` (auto/on/off) and what decides it, the
//! refusal on a control-plane host whose join endpoint shares 443, the
//! exposure report, audit, RBAC, and the panel reading `CF-Connecting-IP`
//! only from Cloudflare's addresses.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use kubeify_core::ServerId;
use kubeify_core::routing::model::{CLOUDFLARE_ORIGIN_CAPABILITY, MESH_INGRESS_CAPABILITY};
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

use common::{Api, expect};

async fn add_server(db: &TestDatabase, name: &str, caps: &[&str], control_plane: bool) -> ServerId {
    let id = ServerId::generate();
    let caps: Vec<String> = caps.iter().map(|c| (*c).to_owned()).collect();
    sqlx::query(
        "INSERT INTO servers (id, name, status, mesh, agent_capabilities, is_control_plane)
         VALUES ($1, $2, 'offline', '{}'::jsonb, $3, $4)",
    )
    .bind(id.as_uuid())
    .bind(name)
    .bind(&caps)
    .bind(control_plane)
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

async fn domain(api: &Api, res: &str, host: &str) {
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": host}),
        )
        .await,
        201,
    );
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

fn kinds(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn cloudflare_only_settings_documents_and_exposure() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // The test writes the names' evidence itself: the `cloudflare_dns`
    // leader would look the test names up for real (they resolve to
    // nothing) and overwrite it.
    let _held = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let both = [MESH_INGRESS_CAPABILITY, CLOUDFLARE_ORIGIN_CAPABILITY];
    let node = add_server(&db, "node-1", &both, false).await;
    let old = add_server(&db, "node-old", &[MESH_INGRESS_CAPABILITY], false).await;
    let grey = add_server(&db, "node-grey", &both, false).await;
    let res = app(&api, &org, "web", node).await;
    domain(&api, &res, "app.cf-test.net").await;
    let res_old = app(&api, &org, "old", old).await;
    domain(&api, &res_old, "old.cf-test.net").await;
    let res_grey = app(&api, &org, "grey", grey).await;
    domain(&api, &res_grey, "grey.cf-test.net").await;
    domain(&api, &res_grey, "web.203-0-113-7.sslip.io").await;

    // Not behind Cloudflare: nothing in the documents, the report says so.
    assert!(document(&s, node).await.cloudflare.is_none());
    let v = expect(
        &api.get(&format!("/api/v1/servers/{node}/origin")).await,
        200,
    );
    assert_eq!(v["cloudflare_only"], "auto");
    assert_eq!(v["trusts_cloudflare"], false);
    assert_eq!(v["cloudflare_only_active"], false);
    assert_eq!(kinds(&v["blockers"]), ["not_behind_cloudflare"]);
    assert!(kinds(&v["exposures"]).contains(&"unproxied_name".to_owned()));
    assert!(kinds(&v["exposures"]).contains(&"web_ports_open".to_owned()));
    assert!(v["on_refused"].is_null());
    assert!(s.state().cloudflare_trust.ranges().is_empty());

    // Behind Cloudflare.
    let v = expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"behind_cloudflare": true}),
        )
        .await,
        200,
    );
    assert_eq!(v["behind_cloudflare"], true);
    let got = expect(&api.get("/api/v1/instance/routing").await, 200);
    assert_eq!(got["behind_cloudflare"], true);
    assert!(
        !s.state().cloudflare_trust.ranges().is_empty(),
        "this instance's panel trusts Cloudflare at once"
    );
    // The setting alone is no evidence that a name is proxied (Sol #13):
    // the edge trusts Cloudflare's headers, the firewall stays open.
    let cf = document(&s, node).await.cloudflare.unwrap();
    assert!(!cf.firewall_only);
    let v = expect(
        &api.get(&format!("/api/v1/servers/{node}/origin")).await,
        200,
    );
    assert_eq!(kinds(&v["blockers"]), ["unproxied_name"], "{v}");
    // The names resolve only to Cloudflare (what the evidence lookups
    // store).
    for host in ["app.cf-test.net", "old.cf-test.net", "grey.cf-test.net"] {
        sqlx::query(
            "INSERT INTO cloudflare_name_evidence (hostname, proxied, resolved, checked_at)
             VALUES ($1, TRUE, '{104.16.0.1}', now())
             ON CONFLICT (hostname) DO UPDATE SET proxied = TRUE, checked_at = now()",
        )
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    // Every name proxied, a capable agent: Cloudflare only.
    let doc = document(&s, node).await;
    let cf = doc.cloudflare.clone().unwrap();
    assert!(cf.firewall_only);
    assert!(cf.ranges.contains(&"173.245.48.0/20".to_owned()));
    assert!(cf.ranges.contains(&"2400:cb00::/32".to_owned()));
    doc.validate().unwrap();
    let v = expect(
        &api.get(&format!("/api/v1/servers/{node}/origin")).await,
        200,
    );
    assert_eq!(v["trusts_cloudflare"], true);
    assert_eq!(v["cloudflare_only_active"], true);
    assert_eq!(v["blockers"], json!([]));
    assert_eq!(v["exposures"], json!([]));
    // An agent too old: trusted headers are sent (it ignores them), the
    // firewall is not asked for.
    let doc = document(&s, old).await;
    assert!(!doc.cloudflare.unwrap().firewall_only);
    let v = expect(
        &api.get(&format!("/api/v1/servers/{old}/origin")).await,
        200,
    );
    assert_eq!(kinds(&v["blockers"]), ["agent_too_old"]);
    // An sslip.io-style name keeps the server open, and says why.
    assert!(!document(&s, grey).await.cloudflare.unwrap().firewall_only);
    let v = expect(
        &api.get(&format!("/api/v1/servers/{grey}/origin")).await,
        200,
    );
    assert_eq!(kinds(&v["blockers"]), ["unproxied_name"]);
    let ex = v["exposures"].as_array().unwrap();
    assert!(
        ex.iter()
            .any(|f| f["kind"] == "sslip_name" && f["subject"] == "web.203-0-113-7.sslip.io"),
        "{v}"
    );
    // Forced on: restricted anyway.
    let v = expect(
        &api.put(
            &format!("/api/v1/servers/{grey}/origin"),
            json!({"cloudflare_only": "on"}),
        )
        .await,
        200,
    );
    assert_eq!(v["cloudflare_only"], "on");
    assert_eq!(v["cloudflare_only_active"], true);
    assert!(document(&s, grey).await.cloudflare.unwrap().firewall_only);
    // Off: still trusted for the client address, not restricted.
    let v = expect(
        &api.put(
            &format!("/api/v1/servers/{node}/origin"),
            json!({"cloudflare_only": "off"}),
        )
        .await,
        200,
    );
    assert_eq!(v["trusts_cloudflare"], true);
    assert_eq!(v["cloudflare_only_active"], false);
    assert_eq!(kinds(&v["blockers"]), ["turned_off"]);
    let doc = document(&s, node).await;
    assert!(!doc.cloudflare.unwrap().firewall_only);
    let bad = expect(
        &api.put(
            &format!("/api/v1/servers/{node}/origin"),
            json!({"cloudflare_only": "sometimes"}),
        )
        .await,
        422,
    );
    assert!(bad.to_string().contains("cloudflare_only"), "{bad}");
    let audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'server.origin.update'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(audits, 2);

    // A control-plane host: `on` is refused until it is known that the
    // edge owns 443 (the join endpoint and the mesh relay share 443 when
    // the installer's Traefik owns it).
    let cp = add_server(&db, "cp", &both, true).await;
    let r = api
        .put(
            &format!("/api/v1/servers/{cp}/origin"),
            json!({"cloudflare_only": "on"}),
        )
        .await;
    let body = expect(&r, 409);
    assert_eq!(body["reason"], "edge_unknown", "{body}");
    sqlx::query(
        "INSERT INTO server_routing (server_id, applied_at, front_door) VALUES ($1, now(), TRUE)
         ON CONFLICT (server_id) DO UPDATE SET applied_at = now(), front_door = TRUE",
    )
    .bind(cp.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    let body = expect(
        &api.put(
            &format!("/api/v1/servers/{cp}/origin"),
            json!({"cloudflare_only": "on"}),
        )
        .await,
        409,
    );
    assert_eq!(body["reason"], "join_endpoint", "{body}");
    assert!(
        body["detail"].as_str().unwrap().contains("--join-port"),
        "{body}"
    );
    let v = expect(&api.get(&format!("/api/v1/servers/{cp}/origin")).await, 200);
    assert_eq!(v["on_refused"]["kind"], "join_endpoint");
    assert_eq!(v["cloudflare_only_active"], false);
    // Installed with another join port: the edge owns 443.
    sqlx::query("UPDATE server_routing SET front_door = FALSE WHERE server_id = $1")
        .bind(cp.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
    let v = expect(
        &api.put(
            &format!("/api/v1/servers/{cp}/origin"),
            json!({"cloudflare_only": "on"}),
        )
        .await,
        200,
    );
    assert_eq!(v["cloudflare_only_active"], true, "{v}");
    assert!(
        kinds(&v["exposures"]).contains(&"join_endpoint".to_owned()),
        "the join endpoint still reveals it: {v}"
    );

    // The instance report: every server, the ranges, instance exposures.
    let v = expect(&api.get("/api/v1/instance/origin").await, 200);
    assert_eq!(v["behind_cloudflare"], true);
    assert_eq!(v["ranges_source"], "built_in");
    assert!(
        v["cloudflare_ranges"]
            .as_array()
            .unwrap()
            .contains(&json!("2a06:98c0::/29"))
    );
    assert_eq!(v["servers"].as_array().unwrap().len(), 4);
    assert_eq!(v["exposures"], json!([]));
    expect(
        &api.put("/api/v1/instance/routing", json!({"sslip_enabled": true}))
            .await,
        200,
    );
    let v = expect(&api.get("/api/v1/instance/origin").await, 200);
    assert_eq!(kinds(&v["exposures"]), ["sslip_enabled"]);

    // Instance admins only.
    let member = common::user(&db, "member@cf-test.net").await;
    let other = Api::new(&s, Some(&member));
    expect(&other.get("/api/v1/instance/origin").await, 403);
    expect(
        &other.get(&format!("/api/v1/servers/{node}/origin")).await,
        403,
    );
    expect(
        &other
            .put(
                &format!("/api/v1/servers/{node}/origin"),
                json!({"cloudflare_only": "on"}),
            )
            .await,
        403,
    );

    // Back off Cloudflare: documents lose the section (only the forced
    // server keeps it), the panel stops believing CF-Connecting-IP.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"behind_cloudflare": false}),
        )
        .await,
        200,
    );
    assert!(document(&s, node).await.cloudflare.is_none());
    assert!(document(&s, grey).await.cloudflare.unwrap().firewall_only);
    assert!(s.state().cloudflare_trust.ranges().is_empty());
}

/// The panel behind Cloudflare: the audit log and rate limits see the
/// visitor in `CF-Connecting-IP` when the proxy in front of the server saw
/// a Cloudflare address, and the sender's own address otherwise.
#[tokio::test]
async fn the_panel_reads_the_visitor_only_from_cloudflare() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"behind_cloudflare": true}),
        )
        .await,
        200,
    );
    let http = reqwest::Client::new();
    // The test client is 127.0.0.1, a trusted proxy by default (the
    // installer's Traefik in production): its X-Forwarded-For names the
    // address it saw.
    let send = |xff: &'static str, ingress: &'static str| {
        let http = http.clone();
        let url = api.url("/api/v1/instance/routing");
        let user = owner.id.to_string();
        async move {
            let r = http
                .put(url)
                .header(common::TEST_USER_HEADER, user)
                .header("x-forwarded-for", xff)
                .header("cf-connecting-ip", "198.51.100.7")
                .json(&json!({"ingress_hostname": ingress}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }
    };
    send("104.16.0.9", "in1.cf-test.net").await;
    send("203.0.113.9", "in2.cf-test.net").await;
    let ips: Vec<String> = sqlx::query_scalar(
        "SELECT host(ip) FROM audit_log WHERE action = 'instance.routing.update'
         ORDER BY occurred_at, id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(ips.len(), 3, "{ips:?}");
    assert_eq!(ips[1], "198.51.100.7", "from Cloudflare: the visitor");
    assert_eq!(ips[2], "203.0.113.9", "a direct sender cannot claim one");
}

/// Live test (2026-12-12, second run): on a control-plane host the
/// installer's `--host` (`vps3.spwnd.dev`) was passed to the edge as a
/// kept SNI and counted as an unproxied served name, so `auto` never
/// turned the Cloudflare-only firewall on there. It names the bootstrap
/// dashboard (`https://host:8443`) and the join endpoint; the edge serves
/// nothing on 80/443 for it: it no longer counts, and the exposure report
/// names it with how to fix it.
#[tokio::test]
async fn the_installer_host_does_not_keep_auto_off_on_a_control_plane() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            (
                "KUBEIFY_SERVER_PUBLIC_BASE_URL",
                "https://cp.cf-test.net:8443",
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let both = [MESH_INGRESS_CAPABILITY, CLOUDFLARE_ORIGIN_CAPABILITY];
    let cp = add_server(&db, "cp", &both, true).await;
    let res = app(&api, &org, "web", cp).await;
    domain(&api, &res, "app.cf-test.net").await;
    sqlx::query(
        "INSERT INTO cloudflare_name_evidence (hostname, proxied, resolved, checked_at)
         VALUES ('app.cf-test.net', TRUE, '{104.16.0.1}', now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    // Installed with `--join-port 0`: the edge owns 443.
    sqlx::query(
        "INSERT INTO server_routing (server_id, applied_at, front_door) VALUES ($1, now(), FALSE)
         ON CONFLICT (server_id) DO UPDATE SET applied_at = now(), front_door = FALSE",
    )
    .bind(cp.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"behind_cloudflare": true}),
        )
        .await,
        200,
    );
    let doc = document(&s, cp).await;
    assert!(
        doc.control_plane
            .as_ref()
            .unwrap()
            .keep_sni
            .contains(&"cp.cf-test.net".to_owned()),
        "the edge still passes it to the installer's Traefik"
    );
    assert!(doc.cloudflare.unwrap().firewall_only);
    let v = expect(&api.get(&format!("/api/v1/servers/{cp}/origin")).await, 200);
    assert_eq!(v["blockers"], json!([]), "{v}");
    assert_eq!(v["cloudflare_only_active"], true, "{v}");
    let ex = v["exposures"].as_array().unwrap();
    let f = ex
        .iter()
        .find(|f| f["kind"] == "installer_host")
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(f["subject"], "cp.cf-test.net");
    let msg = f["message"].as_str().unwrap();
    assert!(
        msg.contains("8443") && msg.contains("panel domain"),
        "{msg}"
    );
    assert!(
        !ex.iter()
            .any(|f| f["kind"] == "unproxied_name" && f["subject"] == "cp.cf-test.net"),
        "{v}"
    );
    // Proxied at Cloudflare: nothing to report about it.
    sqlx::query(
        "INSERT INTO cloudflare_name_evidence (hostname, proxied, resolved, checked_at)
         VALUES ('cp.cf-test.net', TRUE, '{104.16.0.1}', now())",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let v = expect(&api.get(&format!("/api/v1/servers/{cp}/origin")).await, 200);
    assert!(
        !kinds(&v["exposures"]).contains(&"installer_host".to_owned()),
        "{v}"
    );
    s.shutdown().await;
}
