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

    // Kubeify's SSL rule (this installation's, through this connection)
    // covers the name; the zone's AOP is on. No record yet: a name meant
    // to be proxied is only published once its origin is ready, already
    // proxied (Sol #5, Opus M1).
    let marker: String = sqlx::query_scalar("SELECT marker FROM cloudflare_instance")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let rule_ref = format!(
        "kubeify_ssl_{marker}_{}_0",
        &c["id"].as_str().unwrap().replace('-', "")[..8]
    );
    let rules = wait_for("the SSL rule", || async {
        let r = m.phase_rules(&zone, PHASE);
        r.iter().any(|x| x["ref"] == rule_ref.as_str()).then_some(r)
    })
    .await;
    let mine = rules
        .iter()
        .find(|x| x["ref"] == rule_ref.as_str())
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
    // Not published until the certificate reached the servers.
    let v = wait_for("waiting for the certificate", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "app.kbtest.net")?["state"] == "waiting").then_some(v)
    })
    .await;
    let n = cf_name(&v, "app.kbtest.net").unwrap();
    assert_eq!(n["proxied"], true);
    assert_eq!(n["certificate"], "origin_ca");
    assert_eq!(n["proxied_live"], false, "{n}");
    assert!(
        n["detail"].as_str().unwrap().contains("not published yet"),
        "{n}"
    );
    assert!(
        m.records_named("app.kbtest.net").is_empty(),
        "the servers' address is never published DNS only"
    );

    // Delivered: the record is created proxied, the edge requires
    // Kubeify's own client certificate for it, the instance counts as
    // behind Cloudflare.
    let proxied = wait_for("the proxy", || async {
        deliver(&db).await;
        m.records_named("app.kbtest.net").into_iter().next()
    })
    .await;
    assert_eq!(proxied["proxied"], true, "created proxied: {proxied}");
    assert_eq!(proxied["type"], "A");
    assert_eq!(proxied["content"], "203.0.113.10");
    assert_eq!(
        proxied["comment"],
        format!("Managed by Kubeify {marker} (app domain)")
    );
    let v = wait_for("the proxied state", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "app.kbtest.net")?["proxied_live"] == true).then_some(v)
    })
    .await;
    let n = cf_name(&v, "app.kbtest.net").unwrap();
    assert_eq!(n["state"], "ok", "{n}");
    assert_eq!(n["ssl_strict_rule"], true);
    // Opus M5: the zone presents Kubeify's own client certificate for the
    // name (per-hostname AOP); the edge trusts only its CA once deployed.
    let v = wait_for("Kubeify's own origin-pull certificate", || async {
        let v = domain_view(&api, &did).await;
        (cf_name(&v, "app.kbtest.net")?["origin_pull_certificate"] == "own").then_some(v)
    })
    .await;
    let n = cf_name(&v, "app.kbtest.net").unwrap();
    assert_eq!(n["authenticated_origin_pulls"], true);
    assert!(n["warning"].is_null(), "{n}");
    let assoc = m.aop_hosts();
    assert!(
        assoc
            .iter()
            .any(|a| a["hostname"] == "app.kbtest.net" && a["enabled"] == true),
        "{assoc:?}"
    );
    assert_eq!(assoc.len(), 1, "only Kubeify's names: {assoc:?}");
    let doc = wait_for("client auth in the document", || async {
        let d = document(&s, node).await;
        d.cloudflare.clone().filter(|c| {
            c.client_auth_groups
                .iter()
                .any(|g| g.hosts == ["app.kbtest.net"])
        })
    })
    .await;
    let group = doc
        .client_auth_groups
        .iter()
        .find(|g| g.hosts == ["app.kbtest.net"])
        .unwrap();
    let uploaded = m.aop_certs();
    assert_eq!(uploaded.len(), 1);
    assert!(group.ca.contains("BEGIN CERTIFICATE"));
    assert!(
        !group
            .ca
            .contains(kubeify_core::routing::origin::CLOUDFLARE_ORIGIN_PULL_CA.trim()),
        "Cloudflare's shared CA is no longer accepted once deployed"
    );
    assert!(!doc.client_auth.contains(&"app.kbtest.net".to_owned()));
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
    assert_eq!(n["conflicts"][0]["id"], foreign.as_str());
    expect(
        &api.post(
            &format!("/api/v1/domains/{did}/cloudflare/take-over"),
            json!({"hostname": "taken.kbtest.net"}),
        )
        .await,
        404,
    );
    // Records other than the ones shown: refused.
    expect(
        &api.post(
            &format!("/api/v1/domains/{d2id}/cloudflare/take-over"),
            json!({"hostname": "taken.kbtest.net", "record_ids": ["nope"]}),
        )
        .await,
        409,
    );
    expect(
        &api.post(
            &format!("/api/v1/domains/{d2id}/cloudflare/take-over"),
            json!({"hostname": "taken.kbtest.net", "record_ids": [foreign.as_str()]}),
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
            .starts_with(&format!("Managed by Kubeify {marker}"))
    );
    // One-shot (Sol #2, Opus L1): the approval is consumed; a record added
    // at the name later is a conflict again, never rewritten or deleted.
    wait_for("the approval to be consumed", || async {
        let ids: Value = sqlx::query_scalar(
            "SELECT take_over_ids FROM cloudflare_dns_names WHERE hostname = 'taken.kbtest.net'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        (ids == json!([])).then_some(())
    })
    .await;
    let later = m.add_record(&zone, "AAAA", "taken.kbtest.net", "2001:db8::99");
    sqlx::query(
        "UPDATE cloudflare_dns_names SET state = 'pending' WHERE hostname = 'taken.kbtest.net'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    wait_for("the new conflict", || async {
        let v = domain_view(&api, &d2id).await;
        (cf_name(&v, "taken.kbtest.net")?["state"] == "conflict").then_some(())
    })
    .await;
    assert!(
        m.records_named("taken.kbtest.net")
            .iter()
            .any(|r| r["id"] == later.as_str() && r["content"] == "2001:db8::99"),
        "left as it is"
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

    // A zone whose token may only edit DNS: nothing is published (its
    // proxy cannot be made safe: no SSL rule), the name says which
    // permission is missing; Let's Encrypt there.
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
    assert!(m.records_named("shop.dnsonly.net").is_empty());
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
    assert!(d.cloudflare.is_none_or(|c| {
        !c.client_auth.contains(&"app.kbtest.net".to_owned())
            && c.client_auth_groups
                .iter()
                .all(|g| !g.hosts.contains(&"app.kbtest.net".to_owned()))
    }));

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
    // Its origin-pull association goes too.
    wait_for("the association's removal", || async {
        m.aop_hosts()
            .iter()
            .all(|a| a["hostname"] != "app.kbtest.net")
            .then_some(())
    })
    .await;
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
    // deletes records: Kubeify releases the name (observed only) and
    // manages its own record again (no duplicate) once the zone is back.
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
    // A DNS-only name is only forgotten (nothing to keep in use for it).
    wait_for("the name to be let go", || async {
        let v = domain_view(&api, &did).await;
        v["cloudflare"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["state"] == "released")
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
        deliver(&db).await;
        m.records_named("panel.kbtest.net").into_iter().next()
    })
    .await;
    assert_eq!(rec["proxied"], true, "created proxied: {rec}");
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

    // A second org: the name is no longer managed (a DNS-only one is not
    // even observed), its record kept, and the lists say so.
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    wait_for("the name to be let go", || async {
        domain_view(&api, &did).await["cloudflare"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["state"] == "released")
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

/// Changes a record at the mock (as someone in Cloudflare's dashboard).
fn edit_record(m: &MockCloudflare, id: &str, f: impl FnOnce(&mut Value)) {
    let mut i = m.inner.lock().unwrap();
    f(i.records.get_mut(id).unwrap());
}

async fn marker(db: &TestDatabase) -> String {
    sqlx::query_scalar("SELECT marker FROM cloudflare_instance")
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn add_domain(api: &Api, res: &str, host: &str) -> String {
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": host}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn name_state(api: &Api, did: &str, host: &str) -> Option<Value> {
    cf_name(&domain_view(api, did).await, host).cloned()
}

/// Opus H1, M3; Sol #2, #10, #11: another installation's records and
/// rules are never this one's; records that already point where Kubeify
/// would are adopted without asking, keeping their proxy (never orange to
/// grey); the rest are taken over in bulk per zone (audited); Kubeify's SSL
/// rules stay after every other rule that sets the SSL mode; Authenticated
/// Origin Pulls turned off at Cloudflare are noticed on the next refresh.
#[tokio::test]
async fn installations_adoption_bulk_take_over_and_rule_order() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    // A proxied record made by hand that already points at the server.
    let hand = m.add_record(&zone, "A", "adopt.kbtest.net", "203.0.113.10");
    edit_record(&m, &hand, |r| r["proxied"] = json!(true));
    // Another installation's record and rule.
    let theirs = m.add_record(&zone, "A", "other.kbtest.net", "203.0.113.10");
    edit_record(&m, &theirs, |r| {
        r["comment"] = json!("Managed by Kubeify zzzzz99999 (app domain)");
    });
    let their_rule = json!({"ref": "kubeify_ssl_zzzzz99999_abcd1234_0",
        "expression": "(http.host in {\"other.kbtest.net\"})",
        "action": "set_config", "action_parameters": {"ssl": "strict"}});
    m.add_foreign_rule(&zone, PHASE, their_rule.clone());
    // A record marked before installation markers existed, pointing right.
    let legacy = m.add_record(&zone, "A", "legacy.kbtest.net", "203.0.113.10");
    edit_record(&m, &legacy, |r| {
        r["comment"] = json!("Managed by Kubeify (app domain)");
    });
    // Records pointing elsewhere.
    let b1 = m.add_record(&zone, "A", "bulk1.kbtest.net", "192.0.2.1");
    let b2 = m.add_record(&zone, "A", "bulk2.kbtest.net", "192.0.2.2");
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
    let mark = marker(&db).await;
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
    let cid = c["id"].as_str().unwrap().to_owned();
    let res = app(&api, &org, "web", node).await;
    let adopt = add_domain(&api, &res, "adopt.kbtest.net").await;
    let other = add_domain(&api, &res, "other.kbtest.net").await;
    let _leg = add_domain(&api, &res, "legacy.kbtest.net").await;
    let d1 = add_domain(&api, &res, "bulk1.kbtest.net").await;
    add_domain(&api, &res, "bulk2.kbtest.net").await;

    // Adopted at once, proxied all along, then marked as this
    // installation's.
    let n = wait_for("the adoption", || async {
        let n = name_state(&api, &adopt, "adopt.kbtest.net").await?;
        (n["proxied_live"] == true && n["state"] != "pending").then_some(n)
    })
    .await;
    assert_ne!(n["state"], "conflict", "{n}");
    for _ in 0..10 {
        deliver(&db).await;
        let r = m.records_named("adopt.kbtest.net");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0]["id"], hand.as_str());
        assert_eq!(r[0]["proxied"], true, "never turned grey: {r:?}");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let keep: bool = sqlx::query_scalar(
        "SELECT keep_proxied FROM cloudflare_dns_names WHERE hostname = 'adopt.kbtest.net'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(keep);
    wait_for("this installation's comment", || async {
        (m.records_named("adopt.kbtest.net")[0]["comment"]
            == format!("Managed by Kubeify {mark} (app domain)"))
        .then_some(())
    })
    .await;
    // The legacy mark points right: adopted too.
    wait_for("the legacy record's adoption", || async {
        let r = m.records_named("legacy.kbtest.net");
        (r.len() == 1
            && r[0]["id"] == legacy.as_str()
            && r[0]["comment"] == format!("Managed by Kubeify {mark} (app domain)"))
        .then_some(())
    })
    .await;
    // Another installation's record: a conflict, untouched.
    let n = wait_for("the other installation's conflict", || async {
        let n = name_state(&api, &other, "other.kbtest.net").await?;
        (n["state"] == "conflict").then_some(n)
    })
    .await;
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("another Kubeify installation"),
        "{n}"
    );
    let r = m.records_named("other.kbtest.net");
    assert_eq!(
        r[0]["comment"],
        "Managed by Kubeify zzzzz99999 (app domain)"
    );

    // Bulk take-over in the zone: the conflicts are listed first, then
    // exactly the listed names are taken over (audited).
    wait_for("the bulk conflicts", || async {
        let l = expect(
            &api.get(&format!("/api/v1/cloudflare-connections/{cid}/conflicts"))
                .await,
            200,
        );
        (l["names"].as_array().unwrap().len() == 3).then_some(())
    })
    .await;
    let left = expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/take-over"),
            json!({"zone": "kbtest.net", "hostnames": ["bulk1.kbtest.net", "bulk2.kbtest.net"]}),
        )
        .await,
        200,
    );
    let left: Vec<&str> = left["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["hostname"].as_str().unwrap())
        .collect();
    assert_eq!(left, ["other.kbtest.net"]);
    for (host, id) in [("bulk1.kbtest.net", &b1), ("bulk2.kbtest.net", &b2)] {
        wait_for("the bulk take-over", || async {
            let r = m.records_named(host);
            (r.len() == 1 && r[0]["id"] == id.as_str() && r[0]["content"] == "203.0.113.10")
                .then_some(())
        })
        .await;
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'cloudflare.dns.take_over_zone'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/take-over"),
            json!({"zone": "kbtest.net", "hostnames": ["bulk1.kbtest.net"]}),
        )
        .await,
        409,
    );
    let n = name_state(&api, &d1, "bulk1.kbtest.net").await.unwrap();
    assert_ne!(n["state"], "conflict");

    // Kubeify's SSL rule: this installation's ref; the other one's rule is
    // never touched.
    let prefix = format!("kubeify_ssl_{mark}_{}_", &cid.replace('-', "")[..8]);
    wait_for("the SSL rule", || async {
        m.phase_rules(&zone, PHASE)
            .iter()
            .any(|r| r["ref"].as_str().is_some_and(|x| x.starts_with(&prefix)))
            .then_some(())
    })
    .await;
    // Someone adds a rule that sets the SSL mode after Kubeify's: Kubeify
    // moves its own after it on the next refresh (only its position).
    m.add_foreign_rule(
        &zone,
        PHASE,
        json!({"ref": "late_rule", "expression": "(http.host eq \"x.kbtest.net\")",
               "action": "set_config", "action_parameters": {"ssl": "flexible"}}),
    );
    // Authenticated Origin Pulls switched off at Cloudflare.
    m.set_setting(&zone, "tls_client_auth", json!("off"));
    let before: Option<time::OffsetDateTime> = sqlx::query_scalar(
        "UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '1 hour'
         RETURNING refreshed_at",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    wait_for("Kubeify's rules last", || async {
        let r = m.phase_rules(&zone, PHASE);
        let last_other = r
            .iter()
            .rposition(|x| !x["ref"].as_str().unwrap_or_default().starts_with(&prefix))?;
        let first_mine = r
            .iter()
            .position(|x| x["ref"].as_str().unwrap_or_default().starts_with(&prefix))?;
        (first_mine > last_other).then_some(())
    })
    .await;
    wait_for("AOP turned on again", || async {
        (m.setting(&zone, "tls_client_auth") == json!("on")).then_some(())
    })
    .await;
    let after: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT refreshed_at FROM cloudflare_zone_state")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(after > before, "a real read moves refreshed_at");
    let rules = m.phase_rules(&zone, PHASE);
    let theirs_now = rules
        .iter()
        .find(|r| r["ref"] == "kubeify_ssl_zzzzz99999_abcd1234_0")
        .expect("the other installation's rule stays");
    assert_eq!(theirs_now["expression"], their_rule["expression"]);
    assert!(rules.iter().any(|r| r["ref"] == "late_rule"));
    s.shutdown().await;
}

/// Sol #1, Opus M5, L2: each name is written only with its own owner's
/// connection (another org's token on the same zone is never used, nor
/// its rules); a zone where Kubeify's own origin-pull certificate cannot
/// be uploaded uses Cloudflare's shared one and says what that means;
/// a connection that still keeps objects at Cloudflare is not removed
/// without saying so.
#[tokio::test]
async fn names_use_their_own_connection_and_deletion_says_what_stays() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok-a", None, &[(&zone, &ALL_PERMS)]);
    m.token("tok-b", None, &[(&zone, &[Perm::ZoneRead])]);
    m.refuse_aop();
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
    let org_a = org.to_string();
    let org_b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let node = add_server(&db, "node-1", false).await;
    expect(
        &api.put(
            &format!("/api/v1/servers/{node}/routing"),
            json!({"public_address": "203.0.113.10"}),
        )
        .await,
        200,
    );
    let ca = expect(
        &api.post(
            &format!("/api/v1/orgs/{org_a}/cloudflare-connections"),
            json!({"api_token": "tok-a"}),
        )
        .await,
        201,
    );
    let cb = expect(
        &api.post(
            &format!("/api/v1/orgs/{org_b}/cloudflare-connections"),
            json!({"api_token": "tok-b"}),
        )
        .await,
        201,
    );
    let res_a = app(&api, &org_a, "web", node).await;
    let res_b = app(&api, &org_b, "shop", node).await;
    let da = add_domain(&api, &res_a, "a.kbtest.net").await;
    let db_ = add_domain(&api, &res_b, "b.kbtest.net").await;
    let nb = wait_for("B's name without permission", || async {
        let n = name_state(&api, &db_, "b.kbtest.net").await?;
        (n["state"] == "missing_permission").then_some(n)
    })
    .await;
    assert_eq!(nb["connection_id"], cb["id"]);
    let na = wait_for("A's record", || async {
        deliver(&db).await;
        let n = name_state(&api, &da, "a.kbtest.net").await?;
        (n["proxied_live"] == true).then_some(n)
    })
    .await;
    assert_eq!(na["connection_id"], ca["id"]);
    assert!(m.records_named("b.kbtest.net").is_empty());
    for r in m.phase_rules(&zone, PHASE) {
        assert!(
            !r["expression"].as_str().unwrap().contains("b.kbtest.net"),
            "{r}"
        );
    }
    // Per-hostname AOP refused: Cloudflare's shared certificate, with a
    // warning on the name.
    let na = wait_for("the shared certificate", || async {
        let n = name_state(&api, &da, "a.kbtest.net").await?;
        (n["origin_pull_certificate"] == "shared").then_some(n)
    })
    .await;
    assert!(
        na["warning"].as_str().unwrap().contains("IP allowlists"),
        "{na}"
    );
    let doc = document(&s, node).await;
    assert!(
        doc.cloudflare
            .unwrap()
            .client_auth
            .contains(&"a.kbtest.net".to_owned())
    );
    // Removing A's connection while its record and rule are at
    // Cloudflare: refused with what stays, unless asked to leave them.
    let cid = ca["id"].as_str().unwrap();
    let name = ca["name"].as_str().unwrap();
    let r = api
        .delete(
            &format!("/api/v1/cloudflare-connections/{cid}"),
            Some(json!({"confirm": name})),
        )
        .await;
    assert_eq!(r.0.as_u16(), 409, "{}", r.1);
    assert_eq!(r.1["reason"], "cloudflare_objects");
    assert!(
        r.1["detail"].as_str().unwrap().contains("a.kbtest.net"),
        "{}",
        r.1
    );
    expect(
        &api.delete(
            &format!("/api/v1/cloudflare-connections/{cid}"),
            Some(json!({"confirm": name, "leave_at_cloudflare": true})),
        )
        .await,
        204,
    );
    let left: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'cloudflare_connection.delete'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(left.to_string().contains("a.kbtest.net"), "{left}");
    assert_eq!(m.records_named("a.kbtest.net").len(), 1, "left as it is");
    s.shutdown().await;
}

/// Sol #4, #8: with a single org, the instance's connection issues the
/// Origin CA certificate for the org's proxied name; when a second org
/// appears Kubeify stops changing the record but keeps observing it, and
/// the certificate stays in use (not revoked) while Cloudflare proxies the
/// name.
#[tokio::test]
async fn released_proxied_names_keep_their_origin_certificate() {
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
    let ic = expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst-tok"}),
        )
        .await,
        201,
    );
    let res = app(&api, &org, "web", node).await;
    let did = add_domain(&api, &res, "app.kbtest.net").await;
    // The Origin CA certificate comes through the instance connection.
    let (cert_id, cf_id): (uuid::Uuid, String) = wait_for("the Origin CA certificate", || async {
        sqlx::query_as(
            "SELECT id, cloudflare_cert_id FROM certificates
             WHERE source = 'origin_ca' AND 'app.kbtest.net' = ANY(domains)
               AND chain_pem IS NOT NULL AND dns_provider_id = $1::uuid",
        )
        .bind(ic["id"].as_str().unwrap())
        .fetch_optional(&db.pool)
        .await
        .unwrap()
    })
    .await;
    let rec = wait_for("the proxied record", || async {
        deliver(&db).await;
        m.records_named("app.kbtest.net")
            .into_iter()
            .find(|r| r["proxied"] == true)
    })
    .await;
    wait_for("the live proxy", || async {
        let n = name_state(&api, &did, "app.kbtest.net").await?;
        (n["proxied_live"] == true).then_some(())
    })
    .await;

    // A second org: released, still proxied, the certificate in use.
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let n = wait_for("the release", || async {
        let n = name_state(&api, &did, "app.kbtest.net").await?;
        (n["state"] == "released").then_some(n)
    })
    .await;
    assert_eq!(n["proxied_live"], true, "{n}");
    for _ in 0..8 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(m.records_named("app.kbtest.net"), vec![rec]);
    let still: Option<(Option<String>,)> =
        sqlx::query_as("SELECT cloudflare_cert_id FROM certificates WHERE id = $1")
            .bind(cert_id)
            .fetch_optional(&db.pool)
            .await
            .unwrap();
    assert!(still.is_some(), "the Origin CA certificate stays");
    assert!(
        m.origin_certs()
            .iter()
            .any(|c| c["id"] == cf_id.as_str() && c["revoked_at"].is_null()),
        "not revoked"
    );
    let selected: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cert_distributions WHERE $1 = ANY(certificate_ids))",
    )
    .bind(cert_id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(selected, "still served");
    s.shutdown().await;
}

/// Opus L2: an organization is not deleted while Kubeify still keeps
/// objects at Cloudflare for it (its connections' tokens go with it).
#[tokio::test]
async fn org_deletion_waits_for_cloudflare_cleanup() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let _dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let api = Api::new(&s, Some(&owner));
    let b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let bid = b["id"].as_str().unwrap().to_owned();
    let slug = b["slug"].as_str().unwrap().to_owned();
    let conn = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cloudflare_connections (id, org_id, name, token) VALUES ($1, $2::uuid, 'b', '\\x00')",
    )
    .bind(conn)
    .bind(&bid)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cloudflare_dns_names (hostname, kind, org_id, connection_id, zone_id, zone_name,
                                           proxied, state, records)
         VALUES ('x.kbtest.net', 'domain', $1::uuid, $2, 'z', 'kbtest.net', TRUE, 'ok',
                 '[{\"id\": \"r1\", \"type\": \"A\", \"content\": \"203.0.113.10\", \"proxied\": true}]')",
    )
    .bind(&bid)
    .bind(conn)
    .execute(&db.pool)
    .await
    .unwrap();
    let r = api
        .delete(
            &format!("/api/v1/orgs/{bid}"),
            Some(json!({"confirm": slug})),
        )
        .await;
    assert_eq!(r.0.as_u16(), 409, "{}", r.1);
    assert_eq!(r.1["reason"], "cloudflare_cleanup");
    sqlx::query("DELETE FROM cloudflare_dns_names")
        .execute(&db.pool)
        .await
        .unwrap();
    expect(
        &api.delete(
            &format!("/api/v1/orgs/{bid}"),
            Some(json!({"confirm": slug})),
        )
        .await,
        204,
    );
    s.shutdown().await;
}
