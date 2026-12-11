//! Managed DNS records, Origin CA certificates, per-host SSL rules and
//! Authenticated Origin Pulls behind Cloudflare (decision n78), against a
//! mock Cloudflare API and a real Postgres, with the real leader loops
//! (no Docker: servers are rows, certificate delivery is marked as done
//! by hand).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use std::future::Future;
use std::time::Duration;

use kubeify_core::ServerId;
use kubeify_core::routing::model::{CLOUDFLARE_ORIGIN_CAPABILITY, MESH_INGRESS_CAPABILITY};
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};

use common::cloudflare::{ALL_PERMS, MockCloudflare, Perm};
use common::{Api, expect};

const PHASE: &str = "http_config_settings";

async fn add_server(db: &TestDatabase, name: &str, control_plane: bool) -> ServerId {
    let id = ServerId::generate();
    let caps = vec![
        MESH_INGRESS_CAPABILITY.to_owned(),
        CLOUDFLARE_ORIGIN_CAPABILITY.to_owned(),
    ];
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

/// Polls `f` until it returns `Some` (30 s at most).
async fn wait_for<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Every Traefik confirms the certificate set it was meant to get (there
/// is no agent in these tests).
async fn deliver(db: &TestDatabase) {
    sqlx::query(
        "UPDATE cert_distributions SET applied_revision = desired_revision, applied_at = now()",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE server_routing SET applied_revision = revision")
        .execute(&db.pool)
        .await
        .unwrap();
}

async fn domain_view(api: &Api, id: &str) -> Value {
    expect(&api.get(&format!("/api/v1/domains/{id}")).await, 200)
}

fn cf_name<'a>(d: &'a Value, host: &str) -> Option<&'a Value> {
    d["cloudflare"]
        .as_array()?
        .iter()
        .find(|n| n["hostname"] == host)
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
async fn proxied_records_ssl_rules_origin_certificates_and_take_over() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    let limited = m.zone("dnsonly.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[
            (&zone, &ALL_PERMS),
            (&limited, &[Perm::ZoneRead, Perm::Dns]),
        ],
    );
    // A rule someone else made stays untouched.
    m.add_foreign_rule(
        &zone,
        PHASE,
        json!({"ref": "owner_rule", "expression": "(http.host eq \"blog.kbtest.net\")",
               "action": "set_config", "action_parameters": {"ssl": "flexible"}}),
    );
    // Records Kubeify did not create.
    let foreign = m.add_record(&zone, "A", "taken.kbtest.net", "192.0.2.50");
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_DNS_INTERVAL", "1s"),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1s"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let node = add_server(&db, "node-1", false).await;
    expect(
        &api.put(
            &format!("/api/v1/servers/{node}/routing"),
            json!({"public_address": "203.0.113.10"}),
        )
        .await,
        200,
    );
    let c = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "tok"}),
        )
        .await,
        201,
    );
    assert_eq!(c["manage_dns"], true);

    let res = app(&api, &org, "web", node).await;
    let d = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "app.kbtest.net"}),
        )
        .await,
        201,
    );
    assert_eq!(d["cloudflare_proxy"], "auto");
    let did = d["id"].as_str().unwrap().to_owned();

    // The record exists (DNS only first) and Kubeify's SSL rule covers
    // the name; the zone's AOP is on.
    let rec = wait_for("the managed record", || async {
        m.records_named("app.kbtest.net").into_iter().next()
    })
    .await;
    assert_eq!(rec["type"], "A");
    assert_eq!(rec["content"], "203.0.113.10");
    assert!(
        rec["comment"]
            .as_str()
            .unwrap()
            .starts_with("Managed by Kubeify")
    );
    let rules = wait_for("the SSL rule", || async {
        let r = m.phase_rules(&zone, PHASE);
        r.iter()
            .any(|x| x["ref"] == "kubeify_ssl_strict_0")
            .then_some(r)
    })
    .await;
    let mine = rules
        .iter()
        .find(|x| x["ref"] == "kubeify_ssl_strict_0")
        .unwrap();
    assert_eq!(mine["action_parameters"], json!({"ssl": "strict"}));
    assert!(
        mine["expression"]
            .as_str()
            .unwrap()
            .contains("\"app.kbtest.net\"")
    );
    assert!(rules.iter().any(|x| x["ref"] == "owner_rule"), "{rules:?}");
    assert_eq!(m.setting(&zone, "tls_client_auth"), json!("on"));
    assert_eq!(
        m.setting(&zone, "ssl"),
        json!("off"),
        "the zone's own mode is never changed"
    );

    // An Origin CA certificate: key here, CSR to Cloudflare.
    let cert = wait_for("the Origin CA certificate", || async {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT issuer, cloudflare_cert_id FROM certificates
             WHERE source = 'origin_ca' AND 'app.kbtest.net' = ANY(domains) AND chain_pem IS NOT NULL",
        )
        .fetch_optional(&db.pool)
        .await
        .unwrap();
        row
    })
    .await;
    assert!(cert.0.contains("Mock Cloudflare Origin"), "{cert:?}");
    let cf_id = cert.1.unwrap();
    assert!(m.origin_certs().iter().any(|c| c["id"] == cf_id.as_str()));
    // Not proxied until the certificate reached the servers.
    let v = domain_view(&api, &did).await;
    let n = cf_name(&v, "app.kbtest.net").unwrap();
    assert_eq!(n["proxied"], true);
    assert_eq!(n["certificate"], "origin_ca");
    assert_eq!(n["proxied_live"], false, "{n}");

    // Delivered: the record turns proxied, the edge requires Cloudflare's
    // client certificate for it, the instance counts as behind Cloudflare.
    let proxied = wait_for("the proxy", || async {
        deliver(&db).await;
        m.records_named("app.kbtest.net")
            .into_iter()
            .find(|r| r["proxied"] == true)
    })
    .await;
    assert_eq!(proxied["id"], rec["id"], "rewritten in place");
    let v = wait_for("the proxied state", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "app.kbtest.net")?["proxied_live"] == true).then_some(v)
    })
    .await;
    let n = cf_name(&v, "app.kbtest.net").unwrap();
    assert_eq!(n["state"], "ok", "{n}");
    assert_eq!(n["ssl_strict_rule"], true);
    assert_eq!(n["authenticated_origin_pulls"], true);
    let doc = wait_for("client auth in the document", || async {
        let d = document(&s, node).await;
        d.cloudflare
            .clone()
            .filter(|c| c.client_auth.contains(&"app.kbtest.net".to_owned()))
    })
    .await;
    assert!(doc.origin_pull_ca.unwrap().contains("BEGIN CERTIFICATE"));
    let o = expect(&api.get("/api/v1/instance/origin").await, 200);
    assert_eq!(o["behind_cloudflare"], true);
    assert_eq!(o["setting_behind_cloudflare"], false);
    assert_eq!(o["managed_proxied"], true);
    // The DNS hint reads the managed record.
    let hint = expect(&api.get(&format!("/api/v1/domains/{did}/dns")).await, 200);
    assert_eq!(hint["status"], "proxied", "{hint}");
    // The certificate status names the Origin CA certificate.
    let certs = expect(
        &api.get(&format!("/api/v1/orgs/{org}/certificates")).await,
        200,
    );
    assert!(certs.to_string().contains("origin_ca"), "{certs}");

    // A name with records Kubeify did not create: a conflict, nothing
    // changed, until an admin takes them over (audited).
    let d2 = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "taken.kbtest.net"}),
        )
        .await,
        201,
    );
    let d2id = d2["id"].as_str().unwrap().to_owned();
    let v = wait_for("the conflict", || async {
        let v = domain_view(&api, &d2id).await;
        (cf_name(&v, "taken.kbtest.net")?["state"] == "conflict").then_some(v)
    })
    .await;
    let n = cf_name(&v, "taken.kbtest.net").unwrap();
    assert_eq!(n["conflicts"][0]["content"], "192.0.2.50");
    let still = m.records_named("taken.kbtest.net");
    assert_eq!(still.len(), 1);
    assert_eq!(still[0]["id"], foreign.as_str());
    assert_eq!(still[0]["content"], "192.0.2.50");
    expect(
        &api.post(
            &format!("/api/v1/domains/{did}/cloudflare/take-over"),
            json!({"hostname": "taken.kbtest.net"}),
        )
        .await,
        404,
    );
    expect(
        &api.post(
            &format!("/api/v1/domains/{d2id}/cloudflare/take-over"),
            json!({"hostname": "taken.kbtest.net"}),
        )
        .await,
        200,
    );
    let taken = wait_for("the take-over", || async {
        m.records_named("taken.kbtest.net")
            .into_iter()
            .find(|r| r["content"] == "203.0.113.10")
    })
    .await;
    assert_eq!(taken["id"], foreign.as_str(), "the same record, rewritten");
    assert!(
        taken["comment"]
            .as_str()
            .unwrap()
            .starts_with("Managed by Kubeify")
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'domain.cloudflare.take_over'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    // Taking over a name not in conflict is refused.
    expect(
        &api.post(
            &format!("/api/v1/domains/{did}/cloudflare/take-over"),
            json!({"hostname": "app.kbtest.net"}),
        )
        .await,
        409,
    );

    // A zone whose token may only edit DNS: the record is made, the proxy
    // waits and says which permission is missing; Let's Encrypt there.
    let d3 = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.dnsonly.net"}),
        )
        .await,
        201,
    );
    let d3id = d3["id"].as_str().unwrap().to_owned();
    let v = wait_for("the limited zone", || async {
        let v = domain_view(&api, &d3id).await;
        (cf_name(&v, "shop.dnsonly.net")?["state"] == "waiting").then_some(v)
    })
    .await;
    let n = cf_name(&v, "shop.dnsonly.net").unwrap();
    assert!(
        n["detail"].as_str().unwrap().contains("Config Rules"),
        "{n}"
    );
    assert_eq!(n["certificate"], "acme");
    assert_eq!(n["proxied_live"], false);
    let r = m.records_named("shop.dnsonly.net");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["proxied"], false);
    let org_view = expect(
        &api.get(&format!("/api/v1/orgs/{org}/cloudflare/dns")).await,
        200,
    );
    let lz = org_view["zones"]
        .as_array()
        .unwrap()
        .iter()
        .find(|z| z["zone"] == "dnsonly.net")
        .unwrap();
    assert_eq!(lz["authenticated_origin_pulls"], "denied");
    assert_eq!(lz["ssl_rules"], "missing_permission");

    // Turning the proxy off: Kubeify waits for a publicly trusted
    // certificate first (one is ordered) and keeps the record proxied.
    let body = json!({"hostname": "app.kbtest.net", "cloudflare_proxy": "off"});
    let u = expect(&api.put(&format!("/api/v1/domains/{did}"), body).await, 200);
    assert_eq!(u["cloudflare_proxy"], "off");
    wait_for("the Let's Encrypt order", || async {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM certificates WHERE source = 'acme' AND 'app.kbtest.net' = ANY(domains)",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        (n > 0).then_some(())
    })
    .await;
    let v = wait_for("waiting to leave the proxy", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "app.kbtest.net")?["state"] == "waiting").then_some(v)
    })
    .await;
    let n = cf_name(&v, "app.kbtest.net").unwrap();
    assert_eq!(n["proxied"], false);
    assert_eq!(n["proxied_live"], true, "{n}");
    assert!(m.records_named("app.kbtest.net")[0]["proxied"] == true);
    // The edges stop requiring Cloudflare's client certificate at once.
    let d = document(&s, node).await;
    assert!(
        d.cloudflare
            .is_none_or(|c| !c.client_auth.contains(&"app.kbtest.net".to_owned()))
    );

    // Deleting the domain removes its record and its SSL rule entry.
    expect(
        &api.delete(&format!("/api/v1/domains/{did}"), None).await,
        204,
    );
    wait_for("the record's removal", || async {
        m.records_named("app.kbtest.net").is_empty().then_some(())
    })
    .await;
    wait_for("the rule's update", || async {
        let r = m.phase_rules(&zone, PHASE);
        r.iter()
            .all(|x| {
                !x["expression"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("app.kbtest.net")
            })
            .then_some(())
    })
    .await;
    assert!(
        m.phase_rules(&zone, PHASE)
            .iter()
            .any(|x| x["ref"] == "owner_rule")
    );
    // The unused Origin CA certificate is revoked once no server holds it.
    wait_for("the revocation", || async {
        deliver(&db).await;
        m.origin_certs()
            .iter()
            .find(|c| c["id"] == cf_id.as_str() && !c["revoked_at"].is_null())
            .map(|_| ())
    })
    .await;
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('cloudflare.dns.sync', 'cloudflare.dns.remove')",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(audits >= 3, "{audits}");
}

/// A connection with DNS management off creates nothing; turning it on
/// does. Deep names stay DNS only by default (Universal SSL), and the
/// instance names follow the instance connection.
#[tokio::test]
async fn management_switch_deep_names_and_instance_names() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("org-tok", None, &[(&zone, &ALL_PERMS)]);
    m.token("inst-tok", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_DNS_INTERVAL", "1s"),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1s"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let node = add_server(&db, "node-1", false).await;
    let cp = add_server(&db, "cp-1", true).await;
    for (srv, ip) in [(node, "203.0.113.10"), (cp, "203.0.113.20")] {
        expect(
            &api.put(
                &format!("/api/v1/servers/{srv}/routing"),
                json!({"public_address": ip}),
            )
            .await,
            200,
        );
    }
    let c = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "org-tok", "manage_dns": false}),
        )
        .await,
        201,
    );
    assert_eq!(c["manage_dns"], false);
    let cid = c["id"].as_str().unwrap().to_owned();
    let res = app(&api, &org, "web", node).await;
    let d = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "a.deep.kbtest.net", "cloudflare_proxy": "auto"}),
        )
        .await,
        201,
    );
    let did = d["id"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(m.records_named("a.deep.kbtest.net").is_empty());
    assert!(
        domain_view(&api, &did).await["cloudflare"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // On: the record appears, DNS only (Universal SSL covers one level).
    let c = expect(
        &api.patch(
            &format!("/api/v1/cloudflare-connections/{cid}"),
            json!({"manage_dns": true}),
        )
        .await,
        200,
    );
    assert_eq!(c["manage_dns"], true);
    let v = wait_for("the deep name", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "a.deep.kbtest.net")?["state"] == "ok").then_some(v)
    })
    .await;
    let n = cf_name(&v, "a.deep.kbtest.net").unwrap();
    assert_eq!(n["proxied"], false);
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("Advanced Certificate Manager")
    );
    assert_eq!(m.records_named("a.deep.kbtest.net")[0]["proxied"], false);
    // Not proxied: nothing proxied, so not behind Cloudflare.
    let o = expect(&api.get("/api/v1/instance/origin").await, 200);
    assert_eq!(o["behind_cloudflare"], false);

    // A connection that briefly lists no zones (a listing problem) never
    // deletes records: Kubeify forgets the name and adopts its own record
    // again (no duplicate) once the zone is back.
    let before = m.records_named("a.deep.kbtest.net");
    assert_eq!(before.len(), 1);
    let zones: Value =
        sqlx::query_scalar("SELECT zones FROM cloudflare_connections WHERE id = $1::uuid")
            .bind(&cid)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    sqlx::query("UPDATE cloudflare_connections SET zones = '[]' WHERE id = $1::uuid")
        .bind(&cid)
        .execute(&db.pool)
        .await
        .unwrap();
    wait_for("the name to be forgotten", || async {
        domain_view(&api, &did).await["cloudflare"]
            .as_array()
            .unwrap()
            .is_empty()
            .then_some(())
    })
    .await;
    assert_eq!(m.records_named("a.deep.kbtest.net"), before);
    sqlx::query("UPDATE cloudflare_connections SET zones = $2 WHERE id = $1::uuid")
        .bind(&cid)
        .bind(&zones)
        .execute(&db.pool)
        .await
        .unwrap();
    wait_for("the name to be managed again", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "a.deep.kbtest.net")?["state"] == "ok").then_some(())
    })
    .await;
    let after = m.records_named("a.deep.kbtest.net");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0]["id"], before[0]["id"]);

    // Only `auto`, `on` and `off`.
    let bad = api
        .put(
            &format!("/api/v1/domains/{did}"),
            json!({"hostname": "a.deep.kbtest.net", "cloudflare_proxy": "sometimes"}),
        )
        .await;
    assert_eq!(bad.0.as_u16(), 422, "{}", bad.1);

    // The instance's panel domain goes through the instance connection
    // only (the org's connection never manages instance names).
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"panel_domain": "panel.kbtest.net"}),
        )
        .await,
        200,
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(m.records_named("panel.kbtest.net").is_empty());
    expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst-tok"}),
        )
        .await,
        201,
    );
    let rec = wait_for("the panel record", || async {
        m.records_named("panel.kbtest.net").into_iter().next()
    })
    .await;
    assert_eq!(
        rec["content"], "203.0.113.20",
        "the control plane's address"
    );
    let inst = expect(&api.get("/api/v1/instance/cloudflare/dns").await, 200);
    assert_eq!(inst["panel"], "auto");
    assert!(
        inst["names"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["hostname"] == "panel.kbtest.net" && n["kind"] == "panel")
    );
    // The panel's proxy switched off: DNS only; audited.
    let inst = expect(
        &api.put("/api/v1/instance/cloudflare/dns", json!({"panel": "off"}))
            .await,
        200,
    );
    assert_eq!(inst["panel"], "off");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'instance.cloudflare_dns.update'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

/// While the instance has a single org, the instance's connection also
/// keeps that org's names; once a second org exists Kubeify forgets them
/// (the records stay) and both connection lists say the org should connect
/// its own token (n78).
#[tokio::test]
async fn single_org_names_through_the_instance_connection() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("inst-tok", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_DNS_INTERVAL", "1s"),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let node = add_server(&db, "node-1", false).await;
    expect(
        &api.put(
            &format!("/api/v1/servers/{node}/routing"),
            json!({"public_address": "203.0.113.10"}),
        )
        .await,
        200,
    );
    expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst-tok"}),
        )
        .await,
        201,
    );
    let res = app(&api, &org, "web", node).await;
    // A deep name stays DNS only (no SSL rule or certificate to wait for).
    let d = expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "a.deep.kbtest.net"}),
        )
        .await,
        201,
    );
    let did = d["id"].as_str().unwrap().to_owned();
    let v = wait_for("the org's name through the instance connection", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "a.deep.kbtest.net")?["state"] == "ok").then_some(v)
    })
    .await;
    assert!(cf_name(&v, "a.deep.kbtest.net").unwrap()["connection_id"].is_string());
    let before = m.records_named("a.deep.kbtest.net");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0]["content"], "203.0.113.10");
    let list = expect(
        &api.get("/api/v1/instance/cloudflare-connections").await,
        200,
    );
    assert!(
        list["org_names_unmanaged"].as_array().unwrap().is_empty(),
        "{list}"
    );

    // A second org: the name is forgotten, its record kept, and the lists
    // say so.
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    wait_for("the name to be forgotten", || async {
        domain_view(&api, &did).await["cloudflare"]
            .as_array()
            .unwrap()
            .is_empty()
            .then_some(())
    })
    .await;
    assert_eq!(m.records_named("a.deep.kbtest.net"), before);
    let list = expect(
        &api.get("/api/v1/instance/cloudflare-connections").await,
        200,
    );
    let notices = list["org_names_unmanaged"].as_array().unwrap();
    assert_eq!(notices.len(), 1, "{list}");
    assert_eq!(notices[0]["org_id"], org.as_str());
    assert_eq!(notices[0]["hostnames"], json!(["a.deep.kbtest.net"]));
    assert!(
        notices[0]["message"]
            .as_str()
            .unwrap()
            .contains("own Cloudflare token")
    );
    let own = expect(
        &api.get(&format!("/api/v1/orgs/{org}/cloudflare-connections"))
            .await,
        200,
    );
    assert_eq!(
        own["org_names_unmanaged"].as_array().unwrap().len(),
        1,
        "{own}"
    );
    // The org connects its own token: managed again, the same record
    // adopted (no duplicate), and the notice goes.
    m.token("org-tok", None, &[(&zone, &ALL_PERMS)]);
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "org-tok"}),
        )
        .await,
        201,
    );
    wait_for("the name managed by the org's connection", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "a.deep.kbtest.net")?["state"] == "ok").then_some(())
    })
    .await;
    let after = m.records_named("a.deep.kbtest.net");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0]["id"], before[0]["id"]);
    let own = expect(
        &api.get(&format!("/api/v1/orgs/{org}/cloudflare-connections"))
            .await,
        200,
    );
    assert!(own["org_names_unmanaged"].as_array().unwrap().is_empty());
    s.shutdown().await;
}
