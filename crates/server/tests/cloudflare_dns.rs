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
        &c["id"].as_str().unwrap().replace('-', "")[24..]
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
    // Zone-wide AOP only once a live name relies on Cloudflare's shared
    // certificate (live test 2026-12-12): not for a name not published.
    assert_eq!(m.setting(&zone, "tls_client_auth"), json!("off"));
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
            json!({"hostname": "taken.kbtest.net", "record_ids": [foreign.as_str()]}),
        )
        .await,
        404,
    );
    // The records shown must be given (Sol R2-9).
    expect(
        &api.post(
            &format!("/api/v1/domains/{d2id}/cloudflare/take-over"),
            json!({"hostname": "taken.kbtest.net"}),
        )
        .await,
        422,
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
    // Rewritten once the name can go proxied (never the server's address
    // DNS only while it waits, live test 2026-12-12).
    let taken = wait_for("the take-over", || async {
        deliver(&db).await;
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
            json!({"hostname": "app.kbtest.net", "record_ids": ["x"]}),
        )
        .await,
        409,
    );

    // A zone whose token may only edit DNS: nothing is published (its
    // proxy cannot be made safe: no SSL rule, and the zone's mode is not
    // known to be Full (strict)), the name is blocked and says how to fix
    // it (Sol R2-8, Opus M-b: never published DNS only instead); Let's
    // Encrypt there.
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
        (cf_name(&v, "shop.dnsonly.net")?["state"] == "blocked").then_some(v)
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
    wait_for("the zone's missing permission", || async {
        let v = expect(
            &api.get(&format!("/api/v1/orgs/{org}/cloudflare/dns")).await,
            200,
        );
        v["zones"]
            .as_array()?
            .iter()
            .any(|z| z["zone"] == "dnsonly.net" && z["ssl_rules"] == "missing_permission")
            .then_some(())
    })
    .await;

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
    // deletes records, nor forgets or releases them (Sol R2-11: unknown is
    // not gone): the name stays as it was and is managed again (no
    // duplicate) once the zone is back.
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
    tokio::time::sleep(Duration::from_secs(3)).await;
    let v = domain_view(&api, &did).await;
    let n = cf_name(&v, "a.deep.kbtest.net").expect("still tracked");
    assert_eq!(n["state"], "ok", "{n}");
    assert_eq!(n["records"][0]["id"], before[0]["id"]);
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
            .contains("own token")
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
    // Sol R2-9: the records shown are part of the request; one name whose
    // records are not the ones listed refuses everything.
    expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/take-over"),
            json!({"zone": "kbtest.net", "names": [
                {"hostname": "bulk1.kbtest.net", "record_ids": [b1.as_str()]},
                {"hostname": "bulk2.kbtest.net", "record_ids": ["ext-gone"]},
            ]}),
        )
        .await,
        409,
    );
    let n = name_state(&api, &d1, "bulk1.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "conflict", "nothing taken over: {n}");
    let left = expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/take-over"),
            json!({"zone": "kbtest.net", "names": [
                {"hostname": "bulk1.kbtest.net", "record_ids": [b1.as_str()]},
                {"hostname": "bulk2.kbtest.net", "record_ids": [b2.as_str()]},
            ]}),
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
        // Rewritten once the name can go proxied (a taken-over record is
        // never given the server's address DNS only, live test 2026-12-12).
        wait_for("the bulk take-over", || async {
            deliver(&db).await;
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
            json!({"zone": "kbtest.net", "names": [
                {"hostname": "bulk1.kbtest.net", "record_ids": [b1.as_str()]},
            ]}),
        )
        .await,
        409,
    );
    let n = name_state(&api, &d1, "bulk1.kbtest.net").await.unwrap();
    assert_ne!(n["state"], "conflict");

    // Kubeify's SSL rule: this installation's ref; the other one's rule is
    // never touched.
    let prefix = format!("kubeify_ssl_{mark}_{}_", &cid.replace('-', "")[24..]);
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
    // The zone was read long ago, so the next pass reads it again. Marked
    // until the rules move: a pass already under way saves the time it
    // loaded, which would put the refresh off.
    let before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let read_long_ago = || async {
        sqlx::query("UPDATE cloudflare_zone_state SET refreshed_at = $1")
            .bind(before)
            .execute(&db.pool)
            .await
            .unwrap();
    };
    read_long_ago().await;
    wait_for("Kubeify's rules last", || async {
        let r = m.phase_rules(&zone, PHASE);
        let last_other = r
            .iter()
            .rposition(|x| !x["ref"].as_str().unwrap_or_default().starts_with(&prefix))?;
        let first_mine = r
            .iter()
            .position(|x| x["ref"].as_str().unwrap_or_default().starts_with(&prefix))?;
        if first_mine > last_other {
            return Some(());
        }
        read_long_ago().await;
        None
    })
    .await;
    // Switched off by someone else: Kubeify turns it on again only while
    // a live name relies on Cloudflare's shared certificate.
    // The pass saves what it read after it wrote the rules.
    wait_for("a real read moves refreshed_at", || async {
        let after: Option<time::OffsetDateTime> =
            sqlx::query_scalar("SELECT refreshed_at FROM cloudflare_zone_state")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        (after > Some(before)).then_some(())
    })
    .await;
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
        na["warning"]
            .as_str()
            .unwrap()
            .contains("Allowed IP addresses"),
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
    // Held before the server starts (its own leader would take it first).
    let _dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(&db, &[]).await;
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
    // Opus M-c: the refusal lists exactly what would stay at Cloudflare.
    assert!(
        r.1["detail"].as_str().unwrap().contains("x.kbtest.net"),
        "{}",
        r.1
    );
    assert_eq!(
        r.1["left_at_cloudflare"]["dns_records"][0]["record_ids"],
        json!(["r1"]),
        "{}",
        r.1
    );
    // When the cleanup cannot finish (the token was revoked, the zone is
    // gone), the owner may leave them there: forgotten, audited.
    expect(
        &api.delete(
            &format!("/api/v1/orgs/{bid}"),
            Some(json!({"confirm": slug, "leave_at_cloudflare": true})),
        )
        .await,
        204,
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cloudflare_dns_names WHERE hostname = 'x.kbtest.net'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    let audit: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'org.delete' ORDER BY occurred_at DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    // Every object left, with its Cloudflare ID.
    assert_eq!(
        audit["left_at_cloudflare"]["dns_records"],
        json!([{"hostname": "x.kbtest.net", "zone_id": "z", "record_ids": ["r1"]}]),
        "{audit}"
    );
    s.shutdown().await;
}

async fn count(db: &TestDatabase, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
}

/// Review round 2: Cloudflare's mixed-set proxy semantics (Sol R2-1),
/// adopted DNS-only records stay so (Opus L-a), pending zones publish
/// nothing (Sol R2-2), policy only with authority (Sol R2-3) and never
/// over someone else's origin-pull association (Opus L-b), blocked names
/// without a way to Full (strict) and the one-click fix (Sol R2-8, Opus
/// M-b), a disabled association enabled again (Sol S10), a failing
/// connection never forgets what it owns (Sol R2-11), and resetting the
/// installation's ownership (Opus L-e).
#[tokio::test]
async fn round2_proxy_semantics_authority_and_strict() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    let pend = m.zone("pend.net", "acc1", false);
    m.set_zone_status(&pend, "pending");
    let norules = m.zone("norules.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[
            (&zone, &ALL_PERMS),
            (&pend, &ALL_PERMS),
            (
                &norules,
                &[Perm::ZoneRead, Perm::Dns, Perm::Ssl, Perm::ZoneSettings],
            ),
        ],
    );
    // Mixed set pointing elsewhere: one orange, one grey (Cloudflare
    // proxies the whole name).
    let mixed_o = m.add_record(&zone, "A", "mixed.kbtest.net", "192.0.2.7");
    m.edit_record(&mixed_o, |r| r["proxied"] = json!(true));
    let mixed_g = m.add_record(&zone, "A", "mixed.kbtest.net", "192.0.2.8");
    // A DNS-only record already pointing at the server.
    let grey = m.add_record(&zone, "A", "greyadopt.kbtest.net", "203.0.113.10");
    // Someone else's live, proxied site.
    let live = m.add_record(&zone, "A", "live.kbtest.net", "198.51.100.5");
    m.edit_record(&live, |r| r["proxied"] = json!(true));
    // Someone else's origin-pull association on a name Kubeify will serve.
    let their_cert = m.add_foreign_aop(&zone, "aop.kbtest.net");
    // A name Cloudflare refuses to associate: that name only falls back.
    m.refuse_aop_host("mixed.kbtest.net");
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
    let cid = c["id"].as_str().unwrap().to_owned();
    let res = app(&api, &org, "web", node).await;
    let d_mixed = add_domain(&api, &res, "mixed.kbtest.net").await;
    let d_grey = add_domain(&api, &res, "greyadopt.kbtest.net").await;
    let d_live = add_domain(&api, &res, "live.kbtest.net").await;
    let d_aop = add_domain(&api, &res, "aop.kbtest.net").await;
    let d_app = add_domain(&api, &res, "app.kbtest.net").await;
    let d_pend = add_domain(&api, &res, "app.pend.net").await;
    let d_norules = add_domain(&api, &res, "app.norules.net").await;

    // Sol R2-1: the mixed set counts as proxied (Cloudflare's semantics).
    let n = wait_for("the mixed conflict", || async {
        let n = name_state(&api, &d_mixed, "mixed.kbtest.net").await?;
        (n["state"] == "conflict").then_some(n)
    })
    .await;
    assert_eq!(
        n["proxied_live"], true,
        "one orange record proxies the name: {n}"
    );
    // Taken over before any certificate reached the servers: the orange
    // record never turns grey (the servers' addresses never published),
    // and it is repointed only once the cutover is ready (its certificate
    // delivered, the strict rule and its origin-pull association in place;
    // second live test 2026-12-12).
    expect(
        &api.post(
            &format!("/api/v1/domains/{d_mixed}/cloudflare/take-over"),
            json!({"hostname": "mixed.kbtest.net", "record_ids": [mixed_o.as_str(), mixed_g.as_str()]}),
        )
        .await,
        200,
    );
    wait_for("the mixed take-over", || async {
        deliver(&db).await;
        let r = m.records_named("mixed.kbtest.net");
        assert!(
            r.iter().any(|x| x["proxied"] == true),
            "a proxied record stays proxied throughout: {r:?}"
        );
        (r.len() == 1 && r[0]["content"] == "203.0.113.10").then_some(())
    })
    .await;
    assert_eq!(m.records_named("mixed.kbtest.net")[0]["proxied"], true);

    // Opus L-a: adopted DNS-only stays DNS only, listed for the owner.
    let n = wait_for("the grey adoption", || async {
        let n = name_state(&api, &d_grey, "greyadopt.kbtest.net").await?;
        (n["adopted_dns_only"] == true && n["state"] == "ok").then_some(n)
    })
    .await;
    assert_eq!(n["proxied"], false, "{n}");
    let l = expect(
        &api.get(&format!("/api/v1/cloudflare-connections/{cid}/conflicts"))
            .await,
        200,
    );
    assert!(
        l["adopted"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["hostname"] == "greyadopt.kbtest.net"),
        "{l}"
    );

    // Sol R2-2: a pending zone publishes nothing and says why.
    let n = wait_for("the pending zone", || async {
        let n = name_state(&api, &d_pend, "app.pend.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert!(n["detail"].as_str().unwrap().contains("not active"), "{n}");
    wait_for("the zone's notification", || async {
        (count(
            &db,
            "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.zone_not_active'",
        )
        .await
            == 1)
            .then_some(())
    })
    .await;
    // Sol R2-8, Opus M-b: no Config Rules permission and the zone on
    // Full: blocked (never published DNS only), the owner notified once.
    m.set_setting(&norules, "ssl", json!("full"));
    let n = wait_for("the blocked name", || async {
        let n = name_state(&api, &d_norules, "app.norules.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert!(
        n["detail"].as_str().unwrap().contains("Config Rules"),
        "{n}"
    );
    wait_for("the notification", || async {
        (count(
            &db,
            "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.ssl_strict_blocked'",
        )
        .await
            == 1)
            .then_some(())
    })
    .await;

    // Everything else delivered: the names Kubeify may proxy go live.
    for host in ["app.kbtest.net", "aop.kbtest.net"] {
        wait_for("the proxy", || async {
            deliver(&db).await;
            m.records_named(host)
                .first()
                .filter(|r| r["proxied"] == true)
                .map(|_| ())
        })
        .await;
    }
    for _ in 0..5 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(m.records_named("app.pend.net").is_empty());
    assert!(m.records_named("app.norules.net").is_empty());
    let g = m.records_named("greyadopt.kbtest.net");
    assert_eq!(g.len(), 1);
    assert_eq!(g[0]["id"], grey.as_str());
    assert_eq!(g[0]["proxied"], false, "adopting never turns it orange");

    // Opus L-b, Sol H4: someone else's association is left alone, and since
    // Cloudflare presents that certificate for the name, its edges require
    // no client certificate for it (neither the shared nor Kubeify's CA:
    // either would refuse every request); the name shows a trust
    // conflict with the other certificate's ID; the zone's other names
    // keep Kubeify's own.
    let n = wait_for("the trust conflict", || async {
        let n = name_state(&api, &d_aop, "aop.kbtest.net").await?;
        (n["trust_conflict"].is_string() && n["origin_pull_certificate"] == "none").then_some(n)
    })
    .await;
    assert_eq!(
        n["foreign_origin_pull_certificate"],
        their_cert.as_str(),
        "{n}"
    );
    assert_eq!(n["authenticated_origin_pulls"], false, "{n}");
    let a = m
        .aop_hosts()
        .into_iter()
        .find(|a| a["hostname"] == "aop.kbtest.net")
        .unwrap();
    assert_eq!(a["cert_id"], their_cert.as_str(), "never overwritten");
    let doc = wait_for("the document without the foreign name", || async {
        let d = document(&s, node).await;
        d.cloudflare.clone().filter(|c| {
            c.client_auth_groups
                .iter()
                .any(|g| g.hosts.contains(&"app.kbtest.net".to_owned()))
        })
    })
    .await;
    assert!(
        !doc.client_auth.contains(&"aop.kbtest.net".to_owned())
            && !doc
                .client_auth_groups
                .iter()
                .any(|g| g.hosts.contains(&"aop.kbtest.net".to_owned())),
        "no client certificate required for the foreign name: {doc:?}"
    );
    wait_for("the trust conflict notification", || async {
        (count(
            &db,
            "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.policy_conflict'",
        )
        .await
            >= 1)
            .then_some(())
    })
    .await;
    // Taking it over is explicit and bound to the certificate shown.
    let r = api
        .post(
            &format!("/api/v1/domains/{d_aop}/cloudflare/origin-pull-take-over"),
            json!({"hostname": "aop.kbtest.net", "certificate_id": "ext-other"}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 409, "{}", r.1);
    assert_eq!(
        m.aop_hosts()
            .into_iter()
            .find(|a| a["hostname"] == "aop.kbtest.net")
            .unwrap()["cert_id"],
        their_cert.as_str()
    );
    expect(
        &api.post(
            &format!("/api/v1/domains/{d_aop}/cloudflare/origin-pull-take-over"),
            json!({"hostname": "aop.kbtest.net", "certificate_id": their_cert}),
        )
        .await,
        200,
    );
    wait_for("Kubeify's own association", || async {
        let a = m
            .aop_hosts()
            .into_iter()
            .find(|a| a["hostname"] == "aop.kbtest.net")?;
        (a["cert_id"] != their_cert.as_str()).then_some(())
    })
    .await;
    let n = wait_for("the trust conflict resolved", || async {
        let n = name_state(&api, &d_aop, "aop.kbtest.net").await?;
        (n["trust_conflict"].is_null() && n["origin_pull_certificate"] != "none").then_some(n)
    })
    .await;
    assert!(n["foreign_origin_pull_certificate"].is_null(), "{n}");
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE action = 'domain.cloudflare.origin_pull_take_over'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM cloudflare_dns_names WHERE aop_take_over IS NOT NULL"
        )
        .await,
        0,
        "one-shot"
    );
    wait_for("Kubeify's own for the other name", || async {
        let n = name_state(&api, &d_app, "app.kbtest.net").await?;
        (n["origin_pull_certificate"] == "own").then_some(())
    })
    .await;
    let n = wait_for("the refused name's fallback", || async {
        let n = name_state(&api, &d_mixed, "mixed.kbtest.net").await?;
        (n["origin_pull_certificate"] == "shared").then_some(n)
    })
    .await;
    assert_eq!(n["state"], "ok", "{n}");

    // Sol S10: Kubeify's own association disabled at Cloudflare is
    // enabled again on the next drift read.
    {
        let mut i = m.inner.lock().unwrap();
        for ((_, h), a) in &mut i.aop_hosts {
            if h == "app.kbtest.net" {
                a["enabled"] = json!(false);
            }
        }
    }
    wait_for("the association enabled again", || async {
        // (Again each time: a pass in flight writes its own read time.)
        sqlx::query("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '2 hours'")
            .execute(&db.pool)
            .await
            .unwrap();
        m.aop_hosts()
            .iter()
            .any(|a| a["hostname"] == "app.kbtest.net" && a["enabled"] == true)
            .then_some(())
    })
    .await;

    // Sol R2-3: the live site at a name in conflict never got Kubeify's
    // SSL rule or an origin-pull association.
    let n = name_state(&api, &d_live, "live.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "conflict");
    for r in m.phase_rules(&zone, PHASE) {
        assert!(
            !r["expression"]
                .as_str()
                .unwrap()
                .contains("live.kbtest.net"),
            "{r}"
        );
    }
    assert!(
        m.aop_hosts()
            .iter()
            .all(|a| a["hostname"] != "live.kbtest.net")
    );
    assert_eq!(m.records_named("live.kbtest.net")[0]["proxied"], true);

    // The adopted name switched to proxied by the owner.
    expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/proxy-adopted"),
            json!({"hostnames": ["greyadopt.kbtest.net"]}),
        )
        .await,
        200,
    );
    wait_for("the adopted name proxied", || async {
        deliver(&db).await;
        m.records_named("greyadopt.kbtest.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;

    // The zone becomes active: its name is published, proxied.
    m.set_zone_status(&pend, "active");
    wait_for("the activated zone's record", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET zone_status_at = now() - interval '1 hour'")
            .execute(&db.pool)
            .await
            .unwrap();
        // (The connection's own check listed it pending more recently.)
        sqlx::query("UPDATE cloudflare_connections SET last_check_at = now() - interval '2 hours'")
            .execute(&db.pool)
            .await
            .unwrap();
        deliver(&db).await;
        m.records_named("app.pend.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;

    // The one-click fix: the zone's own mode to Full (strict), confirmed
    // by its name, audited.
    let zones = expect(
        &api.get(&format!("/api/v1/orgs/{org}/cloudflare/dns")).await,
        200,
    );
    let nz = zones["zones"]
        .as_array()
        .unwrap()
        .iter()
        .find(|z| z["zone"] == "norules.net")
        .unwrap()
        .clone();
    assert_eq!(nz["strict_blocked"], true, "{nz}");
    let zid = nz["zone_id"].as_str().unwrap();
    expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/zones/{zid}/ssl-strict"),
            json!({"confirm": "nope"}),
        )
        .await,
        422,
    );
    assert_eq!(m.setting(&norules, "ssl"), json!("full"));
    let r = expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{cid}/zones/{zid}/ssl-strict"),
            json!({"confirm": "norules.net"}),
        )
        .await,
        200,
    );
    assert_eq!(r["ssl_mode"], "strict");
    assert_eq!(m.setting(&norules, "ssl"), json!("strict"));
    // Sol H8: alone it does not unblock while the token cannot read the
    // zone's Configuration Rules (one of them could override the mode).
    let did_norules = d_norules.clone();
    let n = wait_for("the unverifiable zone mode", || async {
        let n = name_state(&api, &did_norules, "app.norules.net").await?;
        n["detail"]
            .as_str()?
            .contains("cannot read its Configuration Rules")
            .then_some(n)
    })
    .await;
    assert_eq!(n["state"], "blocked", "{n}");
    for _ in 0..5 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(m.records_named("app.norules.net").is_empty());
    // With Config Rules Read the zone's mode is verified: published.
    m.edit_token("tok", |t| {
        t.perms
            .get_mut(&norules)
            .unwrap()
            .insert(Perm::ConfigRulesRead);
    });
    wait_for("the unblocked name", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '2 hours' WHERE zone_name = 'norules.net'")
            .execute(&db.pool)
            .await
            .unwrap();
        deliver(&db).await;
        m.records_named("app.norules.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE action = 'cloudflare.zone.ssl_strict'"
        )
        .await,
        1
    );

    // Sol R2-11: while the connection fails its check, a removed domain's
    // records and row stay (unknown, not gone); once it works again they
    // are removed.
    let origin_cert: uuid::Uuid = sqlx::query_scalar(
        "SELECT id FROM certificates WHERE source = 'origin_ca' AND 'app.kbtest.net' = ANY(domains)",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    m.fail_revocations(true);
    sqlx::query("UPDATE cloudflare_connections SET status = 'failed' WHERE id = $1::uuid")
        .bind(&cid)
        .execute(&db.pool)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    expect(
        &api.delete(&format!("/api/v1/domains/{d_app}"), None).await,
        204,
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(m.records_named("app.kbtest.net").len(), 1, "still there");
    let st: String = sqlx::query_scalar(
        "SELECT state FROM cloudflare_dns_names WHERE hostname = 'app.kbtest.net'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_ne!(st, "released", "a failing check is not a loss of authority");
    sqlx::query("UPDATE cloudflare_connections SET status = 'ok' WHERE id = $1::uuid")
        .bind(&cid)
        .execute(&db.pool)
        .await
        .unwrap();
    wait_for("the removal", || async {
        m.records_named("app.kbtest.net").is_empty().then_some(())
    })
    .await;
    // Sol R2-11: an Origin CA certificate whose revocation fails keeps its
    // row (tried again); revoked, it goes.
    for _ in 0..10 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM certificates WHERE id = $1")
        .bind(origin_cert)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(kept, 1, "a failed revocation keeps the certificate's row");
    assert!(
        m.calls()
            .iter()
            .any(|c| c.starts_with("DELETE /certificates/")),
        "the revocation was tried"
    );
    m.fail_revocations(false);
    wait_for("the revocation", || async {
        deliver(&db).await;
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM certificates WHERE id = $1")
            .bind(origin_cert)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        (n == 0).then_some(())
    })
    .await;

    // Opus L-e: a cloned database resets its ownership: a new marker,
    // nothing remembered; the records stay at Cloudflare.
    let before = marker(&db).await;
    expect(
        &api.post(
            "/api/v1/instance/cloudflare/reset-ownership",
            json!({"confirm": "nope"}),
        )
        .await,
        422,
    );
    let r = expect(
        &api.post(
            "/api/v1/instance/cloudflare/reset-ownership",
            json!({"confirm": "reset cloudflare ownership"}),
        )
        .await,
        200,
    );
    assert!(r["names"].as_u64().unwrap() > 0, "{r}");
    assert_ne!(marker(&db).await, before);
    assert!(!m.records_named("mixed.kbtest.net").is_empty());
    s.shutdown().await;
}

/// Sol R2-7: an explicit wildcard route's SSL rule (Cloudflare's wildcard
/// operator matches every depth: `*.kbtest.net` also matches
/// `api.team.apps.kbtest.net`) waits while names Kubeify does not manage
/// live under its base, until an admin accepts exactly those; the
/// route is published only after that and its certificate. Sol L5: the
/// instance's panel domain and generated names' base never take a
/// customer domain's name.
#[tokio::test]
async fn round2_wildcard_routes_and_customer_names() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.add_record(&zone, "A", "api.team.apps.kbtest.net", "192.0.2.44");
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
    let res = app(&api, &org, "web", node).await;
    let did = add_domain(&api, &res, "*.kbtest.net").await;
    let n = wait_for("the overlap", || async {
        let n = name_state(&api, &did, "*.kbtest.net").await?;
        (n["state"] == "blocked" && !n["wildcard_overlap"].as_array()?.is_empty()).then_some(n)
    })
    .await;
    assert_eq!(
        n["wildcard_overlap"],
        json!(["api.team.apps.kbtest.net"]),
        "{n}"
    );
    for _ in 0..5 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(m.records_named("*.kbtest.net").is_empty(), "not published");
    assert!(
        m.phase_rules(&zone, PHASE)
            .iter()
            .all(|r| !r["expression"].as_str().unwrap().contains("*.kbtest.net")),
        "no wildcard rule over someone else's names"
    );
    // Accepting other names than the ones shown: refused.
    expect(
        &api.post(
            &format!("/api/v1/domains/{did}/cloudflare/wildcard-rule"),
            json!({"hostname": "*.kbtest.net", "names": ["x.apps.kbtest.net"]}),
        )
        .await,
        409,
    );
    expect(
        &api.post(
            &format!("/api/v1/domains/{did}/cloudflare/wildcard-rule"),
            json!({"hostname": "*.kbtest.net", "names": ["api.team.apps.kbtest.net"]}),
        )
        .await,
        200,
    );
    wait_for("the wildcard rule", || async {
        m.phase_rules(&zone, PHASE)
            .iter()
            .any(|r| {
                r["expression"]
                    .as_str()
                    .unwrap()
                    .contains("wildcard \"*.kbtest.net\"")
            })
            .then_some(())
    })
    .await;
    wait_for("the wildcard record", || async {
        deliver(&db).await;
        m.records_named("*.kbtest.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE action = 'domain.cloudflare.wildcard_rule'"
        )
        .await,
        1
    );

    // Sol L5: a customer domain's name is not the panel domain's, nor the
    // generated names' base.
    sqlx::query(
        "INSERT INTO custom_hostnames (id, org_id, resource_id, connection_id, zone_id, hostname, state)
         VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4, 'store.customer-shop.com', 'active')",
    )
    .bind(&org)
    .bind(&res)
    .bind(c["id"].as_str().unwrap())
    .bind(&zone)
    .execute(&db.pool)
    .await
    .unwrap();
    for body in [
        json!({"panel_domain": "store.customer-shop.com"}),
        json!({"preview_base_domain": "store.customer-shop.com"}),
    ] {
        let r = api.put("/api/v1/instance/routing", body.clone()).await;
        assert_eq!(r.0.as_u16(), 409, "{body}: {}", r.1);
        assert!(
            r.1["detail"].as_str().unwrap().contains("customer domain"),
            "{}",
            r.1
        );
    }
    s.shutdown().await;
}

/// One managed DNS pass, run by the test (the leader role is held).
async fn dns_pass(s: &kubeify_server::RunningServer) {
    kubeify_server::cloudflare::dns::pass(s.state())
        .await
        .unwrap();
}

/// Whether Kubeify's SSL rules name `host`.
fn rule_names_host(m: &MockCloudflare, zone: &str, host: &str) -> bool {
    m.phase_rules(zone, PHASE).iter().any(|r| {
        r["ref"]
            .as_str()
            .is_some_and(|x| x.starts_with("kubeify_ssl_"))
            && r["expression"]
                .as_str()
                .unwrap()
                .contains(&format!("\"{host}\""))
    })
}

fn aop_cert_of(m: &MockCloudflare, host: &str) -> Option<String> {
    m.aop_hosts()
        .into_iter()
        .find(|a| a["hostname"] == host)
        .and_then(|a| a["cert_id"].as_str().map(str::to_owned))
}

/// Review round 3. Sol H3: a name gains Kubeify's SSL rule and origin-pull
/// association only on a listing of its records taken in the same pass —
/// a waiting name whose record someone else published meanwhile gets
/// neither. Opus N-1: a live name keeps both when a conflict appears there
/// (shown and notified, never dropped from a live site). Sol H9: a client
/// certificate whose delete fails stays recorded, and every other
/// certificate's CA stays trusted.
#[tokio::test]
async fn round3_policy_needs_a_fresh_listing_and_stays_on_live_names() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    // The zone's own mode is Flexible: Kubeify's per-host rule is what
    // keeps its names on Full (strict).
    m.set_setting(&zone, "ssl", json!("flexible"));
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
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
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "tok"}),
        )
        .await,
        201,
    );
    let res = app(&api, &org, "web", node).await;
    let d_app = add_domain(&api, &res, "app.kbtest.net").await;
    let d_race = add_domain(&api, &res, "race.kbtest.net").await;

    // First pass: nothing at either name, both wait unpublished (their
    // authority comes from this look; no policy yet).
    dns_pass(&s).await;
    for (d, h) in [(&d_app, "app.kbtest.net"), (&d_race, "race.kbtest.net")] {
        let n = name_state(&api, d, h).await.unwrap();
        assert!(
            matches!(n["state"].as_str(), Some("waiting" | "blocked")),
            "{n}"
        );
        assert!(!rule_names_host(&m, &zone, h));
    }
    // Sol H3: the zone owner publishes an orange record to another origin
    // at one of them before the next pass.
    let theirs = m.add_record(&zone, "A", "race.kbtest.net", "192.0.2.99");
    m.edit_record(&theirs, |r| r["proxied"] = json!(true));
    dns_pass(&s).await;
    assert!(
        rule_names_host(&m, &zone, "app.kbtest.net"),
        "a clear name gets the rule"
    );
    assert!(
        !rule_names_host(&m, &zone, "race.kbtest.net"),
        "no Full (strict) for a live site someone else publishes there"
    );
    assert!(
        aop_cert_of(&m, "race.kbtest.net").is_none(),
        "nor an association"
    );
    let n = name_state(&api, &d_race, "race.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "conflict", "{n}");
    // Later passes never add it either.
    dns_pass(&s).await;
    assert!(!rule_names_host(&m, &zone, "race.kbtest.net"));

    // The clear name goes live.
    wait_for("app live", || async {
        deliver(&db).await;
        dns_pass(&s).await;
        m.records_named("app.kbtest.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;
    let ours = wait_for("Kubeify's association", || async {
        dns_pass(&s).await;
        aop_cert_of(&m, "app.kbtest.net")
    })
    .await;

    // Sol H9: a stale client certificate of Kubeify's that Cloudflare
    // refuses to delete (still in use there) next to the active one.
    let stale = kubeify_server::cloudflare::aop::generate("stale00000", "kbtest.net").unwrap();
    {
        let mut i = m.inner.lock().unwrap();
        i.aop_certs.insert(
            "aopc-stale".into(),
            json!({"id": "aopc-stale", "zone_id": zone, "certificate": stale.leaf_pem, "status": "active"}),
        );
        i.aop_hosts.insert(
            (zone.clone(), "old.kbtest.net".into()),
            json!({"hostname": "old.kbtest.net", "cert_id": "aopc-stale", "enabled": true,
                   "status": "active", "zone_id": zone}),
        );
    }
    sqlx::query(
        "UPDATE cloudflare_zone_state SET aop_certs = aop_certs || jsonb_build_array(
             jsonb_build_object('id', 'aopc-stale', 'ca', $1::text, 'pem', $2::text, 'hosts', '[]'::jsonb))",
    )
    .bind(&stale.ca_pem)
    .bind(&stale.leaf_pem)
    .execute(&db.pool)
    .await
    .unwrap();
    dns_pass(&s).await;
    let (certs, ca): (Value, Option<String>) =
        sqlx::query_as("SELECT aop_certs, aop_ca FROM cloudflare_zone_state")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let ids: Vec<&str> = certs
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"aopc-stale"),
        "the failed delete keeps its ID: {certs}"
    );
    assert!(
        ids.contains(&ours.as_str()),
        "the active certificate stays: {certs}"
    );
    let ca = ca.unwrap_or_default();
    let active_ca = certs
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == ours.as_str())
        .and_then(|c| c["ca"].as_str())
        .unwrap()
        .to_owned();
    assert!(ca.contains(active_ca.trim()), "the active CA stays trusted");
    let doc = document(&s, node).await;
    assert!(
        doc.cloudflare.as_ref().is_some_and(|c| c
            .client_auth_groups
            .iter()
            .any(|g| g.hosts.contains(&"app.kbtest.net".to_owned()))),
        "the edge still requires Kubeify's certificate for the live name"
    );
    // Freed at Cloudflare: the next pass deletes it and forgets it.
    m.inner
        .lock()
        .unwrap()
        .aop_hosts
        .remove(&(zone.clone(), "old.kbtest.net".to_owned()));
    dns_pass(&s).await;
    let certs: Value = sqlx::query_scalar("SELECT aop_certs FROM cloudflare_zone_state")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        certs
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != "aopc-stale"),
        "{certs}"
    );
    assert!(!m.aop_certs().iter().any(|c| c["id"] == "aopc-stale"));

    // Opus N-1: someone adds an IPv6 record by hand at the live name. It
    // turns `conflict`, but keeps its rule and association.
    m.add_record(&zone, "AAAA", "app.kbtest.net", "2001:db8::99");
    sqlx::query("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 hour'")
        .execute(&db.pool)
        .await
        .unwrap();
    dns_pass(&s).await;
    dns_pass(&s).await;
    let n = name_state(&api, &d_app, "app.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "conflict", "{n}");
    assert_eq!(n["proxied_live"], true, "{n}");
    assert!(
        rule_names_host(&m, &zone, "app.kbtest.net"),
        "Full (strict) stays on the live name"
    );
    assert_eq!(
        aop_cert_of(&m, "app.kbtest.net").as_deref(),
        Some(ours.as_str())
    );
    assert_eq!(n["ssl_strict_rule"], true, "{n}");
    assert!(
        count(
            &db,
            "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.policy_conflict'"
        )
        .await
            >= 1
    );
}

/// Review round 3. Sol H2: the zone's `paused` flag is kept and read
/// with its status; an already-paused zone publishes nothing proxied, and
/// a zone that becomes paused turns its live names `blocked: zone paused`,
/// no longer protected (firewall evidence), with a notification. Sol H8:
/// the zone's own Full (strict) counts only with a fresh read of the rules
/// that could override it — unreadable without Config Rules permission
/// (blocked, even on a strict zone), `some` while another rule sets the
/// mode, published once none does (Config Rules *Read* is enough).
#[tokio::test]
async fn round3_paused_zones_and_unverifiable_strict() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    let paused = m.zone("paused.net", "acc1", false);
    m.set_zone_paused(&paused, true);
    let strict = m.zone("strict.net", "acc1", false);
    m.set_setting(&strict, "ssl", json!("strict"));
    // Someone else's rule that sets Flexible for the name.
    m.add_foreign_rule(
        &strict,
        PHASE,
        json!({"ref": "theirs", "expression": "(http.host eq \"app.strict.net\")",
               "action": "set_config", "action_parameters": {"ssl": "flexible"}, "enabled": true}),
    );
    let no_rules: &[Perm] = &[Perm::ZoneRead, Perm::Dns, Perm::Ssl, Perm::ZoneSettings];
    m.token(
        "tok",
        None,
        &[
            (&zone, &ALL_PERMS),
            (&paused, &ALL_PERMS),
            (&strict, no_rules),
        ],
    );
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
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "tok"}),
        )
        .await,
        201,
    );
    let res = app(&api, &org, "web", node).await;
    let d_app = add_domain(&api, &res, "app.kbtest.net").await;
    let d_paused = add_domain(&api, &res, "app.paused.net").await;
    let d_strict = add_domain(&api, &res, "app.strict.net").await;

    wait_for("app live", || async {
        deliver(&db).await;
        m.records_named("app.kbtest.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;
    // An already-paused zone: nothing published, the name says why.
    let n = wait_for("the paused zone's name", || async {
        let n = name_state(&api, &d_paused, "app.paused.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("Cloudflare is paused for this zone"),
        "{n}"
    );
    // Sol H8: a strict zone whose rules the token cannot read: blocked.
    let n = wait_for("the unverifiable strict zone", || async {
        let n = name_state(&api, &d_strict, "app.strict.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("cannot read its Configuration Rules"),
        "{n}"
    );
    for _ in 0..5 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(m.records_named("app.paused.net").is_empty());
    assert!(
        m.records_named("app.strict.net").is_empty(),
        "never published on an unverified Full (strict)"
    );
    let ov: String = sqlx::query_scalar(
        "SELECT ssl_overrides FROM cloudflare_zone_state WHERE zone_name = 'strict.net'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(ov, "unreadable");
    // With Config Rules Read: the other rule is seen, still blocked.
    m.edit_token("tok", |t| {
        t.perms
            .get_mut(&strict)
            .unwrap()
            .insert(Perm::ConfigRulesRead);
    });
    let n = wait_for("the override seen", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '2 hours' WHERE zone_name = 'strict.net'")
            .execute(&db.pool)
            .await
            .unwrap();
        let n = name_state(&api, &d_strict, "app.strict.net").await?;
        n["detail"]
            .as_str()?
            .contains("another Configuration Rule sets the SSL mode")
            .then_some(n)
    })
    .await;
    assert_eq!(n["state"], "blocked", "{n}");
    assert!(m.records_named("app.strict.net").is_empty());
    // Their rule goes: the zone's own Full (strict), verified, publishes it.
    {
        let mut i = m.inner.lock().unwrap();
        for rs in i.rulesets.values_mut() {
            if rs["zone_id"] == strict.as_str() {
                rs["rules"] = json!([]);
            }
        }
    }
    wait_for("the strict zone's name published", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '2 hours' WHERE zone_name = 'strict.net'")
            .execute(&db.pool)
            .await
            .unwrap();
        deliver(&db).await;
        m.records_named("app.strict.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;

    // Sol H2: the live name's zone gets paused.
    let protected = |db: &TestDatabase| {
        let pool = db.pool.clone();
        async move {
            let mut conn = pool.acquire().await.unwrap();
            kubeify_server::cloudflare::proxied::Proxied::load_all(&mut conn)
                .await
                .unwrap()
                .counts_proxied("app.kbtest.net")
        }
    };
    assert!(protected(&db).await, "live and protected before");
    m.set_zone_paused(&zone, true);
    let n = wait_for("zone paused", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET zone_status_at = now() - interval '10 minutes' WHERE zone_name = 'kbtest.net'")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE cloudflare_connections SET last_check_at = now() - interval '1 hour'")
            .execute(&db.pool)
            .await
            .unwrap();
        let n = name_state(&api, &d_app, "app.kbtest.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("Cloudflare is paused for this zone"),
        "{n}"
    );
    assert_eq!(n["proxied_live"], false, "{n}");
    assert!(!protected(&db).await, "a paused zone protects nothing");
    assert_eq!(
        m.records_named("app.kbtest.net")[0]["proxied"],
        true,
        "its records are left as they are"
    );
    wait_for("the paused notification", || async {
        (count(
            &db,
            "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.zone_not_active'",
        )
        .await
            >= 1)
            .then_some(())
    })
    .await;
    // Resumed: live again.
    m.set_zone_paused(&zone, false);
    wait_for("zone resumed", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET zone_status_at = now() - interval '10 minutes' WHERE zone_name = 'kbtest.net'")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE cloudflare_connections SET last_check_at = now() - interval '1 hour'")
            .execute(&db.pool)
            .await
            .unwrap();
        let n = name_state(&api, &d_app, "app.kbtest.net").await?;
        (n["state"] == "ok" && n["proxied_live"] == true).then_some(())
    })
    .await;
    assert!(protected(&db).await);
}

/// Review round 3, Sol H7 and Opus N-1: an explicit wildcard's overlap is
/// judged by the records at Cloudflare (a name Kubeify tracks as a
/// `conflict` has someone else's records and counts), a failed scan adds
/// no wildcard coverage even after approval, and once the rule is live,
/// names found under it later are reported (notified, listed for
/// approval), never a reason to drop it.
#[tokio::test]
async fn round3_wildcard_overlap_by_remote_ownership() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let graf = m.add_record(&zone, "A", "grafana.kbtest.net", "192.0.2.60");
    m.edit_record(&graf, |r| r["proxied"] = json!(true));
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
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "tok"}),
        )
        .await,
        201,
    );
    let res = app(&api, &org, "web", node).await;
    // Kubeify tracks grafana (a conflict: someone else's live site).
    let d_graf = add_domain(&api, &res, "grafana.kbtest.net").await;
    wait_for("the grafana conflict", || async {
        let n = name_state(&api, &d_graf, "grafana.kbtest.net").await?;
        (n["state"] == "conflict").then_some(())
    })
    .await;
    let did = add_domain(&api, &res, "*.kbtest.net").await;
    let n = wait_for("the overlap", || async {
        let n = name_state(&api, &did, "*.kbtest.net").await?;
        (n["state"] == "blocked" && !n["wildcard_overlap"].as_array()?.is_empty()).then_some(n)
    })
    .await;
    assert_eq!(n["wildcard_overlap"], json!(["grafana.kbtest.net"]), "{n}");
    let wildcard_rule = |m: &MockCloudflare| {
        m.phase_rules(&zone, PHASE).iter().any(|r| {
            r["expression"]
                .as_str()
                .unwrap()
                .contains("wildcard \"*.kbtest.net\"")
        })
    };
    assert!(!wildcard_rule(&m), "no rule over grafana's live site");
    // Approved while scans fail: still nothing (a fresh scan is needed).
    m.inner.lock().unwrap().fail_endswith = true;
    expect(
        &api.post(
            &format!("/api/v1/domains/{did}/cloudflare/wildcard-rule"),
            json!({"hostname": "*.kbtest.net", "names": ["grafana.kbtest.net"]}),
        )
        .await,
        200,
    );
    for _ in 0..10 {
        deliver(&db).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(
        !wildcard_rule(&m),
        "a failed scan adds no wildcard coverage"
    );
    m.inner.lock().unwrap().fail_endswith = false;
    wait_for("the wildcard rule", || async {
        wildcard_rule(&m).then_some(())
    })
    .await;
    wait_for("the wildcard live", || async {
        deliver(&db).await;
        m.records_named("*.kbtest.net")
            .first()
            .filter(|r| r["proxied"] == true)
            .map(|_| ())
    })
    .await;
    // Live: someone adds a site under it. Reported, the rule stays.
    m.add_record(&zone, "A", "new.kbtest.net", "192.0.2.61");
    let n = wait_for("the new overlap", || async {
        sqlx::query("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '2 hours'")
            .execute(&db.pool)
            .await
            .unwrap();
        let n = name_state(&api, &did, "*.kbtest.net").await?;
        n["wildcard_overlap"]
            .as_array()?
            .contains(&json!("new.kbtest.net"))
            .then_some(n)
    })
    .await;
    assert_ne!(n["state"], "blocked", "{n}");
    assert_eq!(n["proxied_live"], true, "{n}");
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(wildcard_rule(&m), "the live wildcard keeps Full (strict)");
    wait_for("the overlap notification", || async {
        (count(
            &db,
            "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.policy_conflict'",
        )
        .await
            >= 1)
            .then_some(())
    })
    .await;
}

/// Review round 3, Sol H10: the ownership reset is fenced against the
/// Cloudflare writers. While a pass runs it waits (and gives up with `409
/// operation_running`, nothing changed); while it runs, no pass starts,
/// and the next one works under the new marker.
#[tokio::test]
async fn round3_ownership_reset_is_fenced_against_passes() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let _dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let _saas = common::hold_role(&db, kubeify_server::cloudflare::saas::ROLE).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    let before = marker(&db).await;
    // A pass in progress (its fence held).
    let fence = kubeify_db::cloudflare_dns::WriterFence::acquire(&db.pool)
        .await
        .unwrap();
    let r = api
        .post(
            "/api/v1/instance/cloudflare/reset-ownership",
            json!({"confirm": "reset cloudflare ownership"}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 409, "{}", r.1);
    assert_eq!(r.1["reason"], "operation_running");
    assert_eq!(marker(&db).await, before, "nothing changed");
    fence.release().await;
    // A reset in progress: passes wait for it.
    let mut tx = db.pool.begin().await.unwrap();
    let reset = kubeify_db::cloudflare_dns::reset_ownership(&mut tx)
        .await
        .unwrap();
    assert!(reset.is_some());
    let state = s.state().clone();
    let dns = tokio::spawn(async move { kubeify_server::cloudflare::dns::pass(&state).await });
    let state = s.state().clone();
    let saas = tokio::spawn(async move { kubeify_server::cloudflare::saas::pass(&state).await });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !dns.is_finished() && !saas.is_finished(),
        "no pass under the old marker"
    );
    tx.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), dns)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), saas)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_ne!(marker(&db).await, before);
    // Nothing held: a reset goes through at once.
    expect(
        &api.post(
            "/api/v1/instance/cloudflare/reset-ownership",
            json!({"confirm": "reset cloudflare ownership"}),
        )
        .await,
        200,
    );
}

// ------------------------------------------------------- review round 4

/// One org with its own connection (`tok`), one server and an app; the DNS
/// leader role is held by the test (passes run with [`dns_pass`]).
struct R4 {
    m: MockCloudflare,
    zone: String,
    db: TestDatabase,
    s: kubeify_server::RunningServer,
    api: Api,
    org: String,
    node: ServerId,
    conn: String,
    res: String,
    _dns: common::HeldRole,
}

async fn r4(m: MockCloudflare, zone: String) -> R4 {
    controlled_leaders(m, zone, false).await.0
}

async fn controlled_leaders(
    m: MockCloudflare,
    zone: String,
    hold_certs: bool,
) -> (R4, Option<common::HeldRole>) {
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let certs = if hold_certs {
        Some(common::hold_role(&db, kubeify_server::certs::ROLE).await)
    } else {
        None
    };
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1s"),
            ("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0"),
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
    let conn = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "tok"}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = app(&api, &org, "web", node).await;
    (
        R4 {
            m,
            zone,
            db,
            s,
            api,
            org,
            node,
            conn,
            res,
            _dns: dns,
        },
        certs,
    )
}

impl R4 {
    async fn sql(&self, q: &'static str) {
        sqlx::query(q).execute(&self.db.pool).await.unwrap();
    }

    /// Waits until `host` is published proxied, driving the passes.
    async fn live(&self, host: &str) {
        wait_for("the name live", || async {
            deliver(&self.db).await;
            dns_pass(&self.s).await;
            self.m
                .records_named(host)
                .first()
                .filter(|r| r["proxied"] == true)
                .map(|_| ())
        })
        .await;
    }

    /// Re-checks the connection (its capabilities follow the token).
    async fn recheck(&self) {
        expect(
            &self
                .api
                .post(
                    &format!("/api/v1/cloudflare-connections/{}/check", self.conn),
                    json!({}),
                )
                .await,
            200,
        );
    }

    /// The next pass reads every association and rule again (drift).
    async fn drift_pass(&self) {
        self.sql("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '2 hours'")
            .await;
        self.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '2 hours'")
            .await;
        dns_pass(&self.s).await;
    }

    async fn aop_status(&self, host: &str) -> Option<String> {
        let hosts: Value =
            sqlx::query_scalar("SELECT aop_hosts FROM cloudflare_zone_state WHERE zone_id = $1")
                .bind(&self.zone)
                .fetch_one(&self.db.pool)
                .await
                .unwrap();
        hosts[host]["status"].as_str().map(str::to_owned)
    }
}

/// Whether the edges require a Cloudflare client certificate for `host`.
fn edge_requires(doc: &kubeify_core::routing::ServerRouting, host: &str) -> bool {
    doc.cloudflare.as_ref().is_some_and(|c| {
        c.client_auth.iter().any(|h| h == host)
            || c.client_auth_groups
                .iter()
                .any(|g| g.hosts.iter().any(|h| h == host))
    })
}

/// Review round 4, Sol H2: rewriting an already-orange name (here: its
/// server's address changes) is a protected write too. With the zone's
/// last observation expired and the refresh failing, nothing is written
/// and the record stays as it is; a cached zone entry without the pause
/// flag (stored before Kubeify read it) is no evidence either. Once the
/// zone reads active again, the rewrite goes through.
#[tokio::test]
async fn round4_orange_rewrites_need_a_fresh_active_zone() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "app.kbtest.net").await;
    fx.live("app.kbtest.net").await;
    let content = |fx: &R4| fx.m.records_named("app.kbtest.net")[0]["content"].clone();
    assert_eq!(content(&fx), "203.0.113.10");

    // The observation expires and the refresh fails.
    fx.m.inner.lock().unwrap().fail_zone_reads = true;
    fx.sql("UPDATE cloudflare_zone_state SET zone_status_at = now() - interval '1 hour'")
        .await;
    fx.sql("UPDATE cloudflare_connections SET last_check_at = now() - interval '2 hours'")
        .await;
    expect(
        &fx.api
            .put(
                &format!("/api/v1/servers/{}/routing", fx.node),
                json!({"public_address": "203.0.113.20"}),
            )
            .await,
        200,
    );
    dns_pass(&fx.s).await;
    dns_pass(&fx.s).await;
    assert_eq!(content(&fx), "203.0.113.10", "nothing written");
    assert_eq!(
        fx.m.records_named("app.kbtest.net").len(),
        1,
        "nothing added"
    );
    assert_eq!(fx.m.records_named("app.kbtest.net")[0]["proxied"], true);
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "waiting", "{n}");
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("before changing the records that send traffic through it"),
        "{n}"
    );
    assert_eq!(n["proxied_live"], true, "the live name stays live: {n}");

    // A connection check whose cached entry has no pause flag (written
    // before Kubeify read it) does not count as an observation.
    fx.sql(
        "UPDATE cloudflare_connections SET last_check_at = now(),
             zones = (SELECT jsonb_agg(z - 'paused') FROM jsonb_array_elements(zones) z)",
    )
    .await;
    fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
        .await;
    dns_pass(&fx.s).await;
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "waiting", "looked at again: {n}");
    assert_eq!(content(&fx), "203.0.113.10", "still nothing written");

    // The zone reads active again: the rewrite goes through (a waiting
    // name is looked at again after a few seconds).
    fx.m.inner.lock().unwrap().fail_zone_reads = false;
    fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
        .await;
    dns_pass(&fx.s).await;
    assert_eq!(content(&fx), "203.0.113.20");
    assert_eq!(fx.m.records_named("app.kbtest.net")[0]["proxied"], true);
    fx.s.shutdown().await;
}

/// Review round 4, Sol H3: a tracked `refused` association is not
/// coverage. A name whose association Cloudflare refused turns into a live
/// conflict (someone else's record appears there); when Cloudflare would
/// accept the association again, Kubeify still writes none (no fresh
/// authority). Once the name is Kubeify's alone again, the retry goes
/// through the same fresh listing as a first write and succeeds.
#[tokio::test]
async fn round4_refused_associations_need_fresh_authority() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.set_setting(&zone, "ssl", json!("flexible"));
    m.refuse_aop_host("app.kbtest.net");
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "app.kbtest.net").await;
    fx.live("app.kbtest.net").await;
    wait_for("the refused association", || async {
        dns_pass(&fx.s).await;
        (fx.aop_status("app.kbtest.net").await.as_deref() == Some("refused")).then_some(())
    })
    .await;
    assert!(aop_cert_of(&fx.m, "app.kbtest.net").is_none());

    // Someone else's record appears at the live name: a conflict.
    let theirs =
        fx.m.add_record(&fx.zone, "AAAA", "app.kbtest.net", "2001:db8::99");
    fx.drift_pass().await;
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "conflict", "{n}");
    assert_eq!(n["proxied_live"], true, "{n}");

    // Cloudflare would accept the association now; drift passes retry
    // refused ones, but not without fresh authority.
    fx.m.inner.lock().unwrap().aop_refused_hosts.clear();
    for _ in 0..3 {
        fx.drift_pass().await;
    }
    assert!(
        aop_cert_of(&fx.m, "app.kbtest.net").is_none(),
        "no association written on a live conflict"
    );
    assert!(
        !fx.m
            .aop_hosts()
            .iter()
            .any(|a| a["hostname"] == "app.kbtest.net"),
        "{:?}",
        fx.m.aop_hosts()
    );

    // Their record goes: the name is Kubeify's alone, and the retry (a
    // fresh listing first) associates it.
    fx.m.inner.lock().unwrap().records.remove(&theirs);
    wait_for("the association after the conflict", || async {
        fx.drift_pass().await;
        aop_cert_of(&fx.m, "app.kbtest.net")
    })
    .await;
    fx.s.shutdown().await;
}

/// Review round 4, Sol H4: without SSL and Certificates Edit, Kubeify still
/// reads the names' per-hostname associations (Read is enough). Someone
/// else's association found that way is a trust conflict: the edges stop
/// requiring a client certificate for the name (Cloudflare presents the
/// other certificate). A token that cannot read the associations at all
/// leaves them unknown: no client certificate required either, and the
/// name says "origin pull unverified" with the missing permission.
#[tokio::test]
async fn round4_associations_are_read_with_a_read_only_token() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "app.kbtest.net").await;
    fx.live("app.kbtest.net").await;
    let ours = wait_for("Kubeify's association", || async {
        dns_pass(&fx.s).await;
        aop_cert_of(&fx.m, "app.kbtest.net")
    })
    .await;
    wait_for("the edge requiring the client certificate", || async {
        fx.drift_pass().await;
        edge_requires(&document(&fx.s, fx.node).await, "app.kbtest.net").then_some(())
    })
    .await;

    // The token keeps only SSL and Certificates Read; someone associates
    // another certificate with the name meanwhile.
    let zone = fx.zone.clone();
    fx.m.edit_token("tok", |t| {
        let p = t.perms.get_mut(&zone).unwrap();
        p.remove(&Perm::Ssl);
        p.insert(Perm::SslRead);
    });
    fx.recheck().await;
    let theirs = fx.m.add_foreign_aop(&fx.zone, "app.kbtest.net");
    assert_ne!(theirs, ours);
    fx.drift_pass().await;
    assert_eq!(
        fx.aop_status("app.kbtest.net").await.as_deref(),
        Some("foreign")
    );
    assert!(
        !edge_requires(&document(&fx.s, fx.node).await, "app.kbtest.net"),
        "the foreign certificate is not refused"
    );
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["foreign_origin_pull_certificate"], theirs.as_str(), "{n}");
    assert!(n["trust_conflict"].is_string(), "{n}");
    assert_eq!(
        aop_cert_of(&fx.m, "app.kbtest.net").as_deref(),
        Some(theirs.as_str()),
        "nothing written without Edit"
    );

    // No SSL and Certificates permission at all: the association cannot
    // be read; unknown never breaks the site.
    fx.m.edit_token("tok", |t| {
        t.perms.get_mut(&zone).unwrap().remove(&Perm::SslRead);
    });
    fx.recheck().await;
    fx.drift_pass().await;
    assert_eq!(
        fx.aop_status("app.kbtest.net").await.as_deref(),
        Some("unverified")
    );
    assert!(!edge_requires(
        &document(&fx.s, fx.node).await,
        "app.kbtest.net"
    ));
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    let w = n["warning"].as_str().unwrap_or_default();
    assert!(
        w.contains("Kubeify can’t check Cloudflare’s client certificate")
            && w.contains("SSL and Certificates → Read"),
        "{n}"
    );
    fx.s.shutdown().await;
}

/// Review round 4, Sol H7: wildcard overlap ownership is per connection.
/// Organization A's name `api.team.kbtest.net` is Kubeify's (marked)
/// record held through A's connection; organization B's explicit wildcard
/// `*.kbtest.net` through B's connection would cover it too (Cloudflare's
/// wildcard matches any depth), so it is overlap needing approval: no
/// Full (strict) rule for the wildcard without it.
#[tokio::test]
async fn round4_wildcard_overlap_counts_other_connections_names() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.token("tok-b", None, &[(&zone, &ALL_PERMS)]);
    m.refuse_aop();
    let fx = r4(m, zone).await;
    let d_api = add_domain(&fx.api, &fx.res, "api.team.kbtest.net").await;
    let n = wait_for("A's record", || async {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &d_api, "api.team.kbtest.net").await?;
        (!n["records"].as_array()?.is_empty()).then_some(n)
    })
    .await;
    assert_eq!(n["connection_id"], fx.conn.as_str(), "{n}");
    let rec = &fx.m.records_named("api.team.kbtest.net")[0];
    assert!(
        rec["comment"]
            .as_str()
            .unwrap()
            .contains(&marker(&fx.db).await),
        "Kubeify's marked record: {rec}"
    );

    let org_b = expect(
        &fx.api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cb = expect(
        &fx.api
            .post(
                &format!("/api/v1/orgs/{org_b}/cloudflare-connections"),
                json!({"api_token": "tok-b"}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res_b = app(&fx.api, &org_b, "shop", fx.node).await;
    let did = add_domain(&fx.api, &res_b, "*.kbtest.net").await;
    let n = wait_for("the overlap", || async {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, "*.kbtest.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert_eq!(n["connection_id"], cb.as_str(), "{n}");
    assert_eq!(n["wildcard_overlap"], json!(["api.team.kbtest.net"]), "{n}");
    for _ in 0..3 {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
    }
    assert!(
        !fx.m
            .phase_rules(&fx.zone, PHASE)
            .iter()
            .any(|r| r["expression"]
                .as_str()
                .unwrap()
                .contains("wildcard \"*.kbtest.net\"")),
        "no rule over another owner's name without approval"
    );
    assert!(fx.m.records_named("*.kbtest.net").is_empty());
    let _ = &fx.org;
    fx.s.shutdown().await;
}

/// Review round 4, Opus N-1 (Sol): losing Config Rules Edit for a while
/// does not erase that a live name is covered. While the permission is
/// missing, a conflict appears at the live name; when Edit returns, the
/// name keeps its Full (strict) rule (Kubeify never removes it from a name
/// Cloudflare still proxies).
#[tokio::test]
async fn round4_strict_rules_outlive_a_lost_config_rules_permission() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.set_setting(&zone, "ssl", json!("flexible"));
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "app.kbtest.net").await;
    fx.live("app.kbtest.net").await;
    assert!(rule_names_host(&fx.m, &fx.zone, "app.kbtest.net"));

    // Config Rules Edit is lost.
    let zone = fx.zone.clone();
    fx.m.edit_token("tok", |t| {
        t.perms.get_mut(&zone).unwrap().remove(&Perm::ConfigRules);
    });
    fx.recheck().await;
    fx.drift_pass().await;
    let rules_state: String = sqlx::query_scalar("SELECT rules_state FROM cloudflare_zone_state")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    assert_eq!(rules_state, "missing_permission");
    // Someone else's record appears at the live name meanwhile.
    fx.m.add_record(&fx.zone, "AAAA", "app.kbtest.net", "2001:db8::99");
    fx.drift_pass().await;
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "conflict", "{n}");
    assert_eq!(n["proxied_live"], true, "{n}");

    // Edit returns: the live name keeps Full (strict).
    fx.m.edit_token("tok", |t| {
        t.perms.get_mut(&zone).unwrap().insert(Perm::ConfigRules);
    });
    fx.recheck().await;
    for _ in 0..3 {
        fx.drift_pass().await;
    }
    let rules_state: String = sqlx::query_scalar("SELECT rules_state FROM cloudflare_zone_state")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    assert_eq!(rules_state, "ok");
    assert!(
        rule_names_host(&fx.m, &fx.zone, "app.kbtest.net"),
        "the live name keeps Full (strict)"
    );
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["ssl_strict_rule"], true, "{n}");
    fx.s.shutdown().await;
}

// ======================================================= review round 5

/// Review round 5, Sol H2: Cloudflare's zone answer may omit the optional
/// `paused` field. Such an answer is no evidence that the zone is not
/// paused: with the last observation expired, a rewrite of an orange name
/// waits (nothing written) until an answer says so.
#[tokio::test]
async fn round5_a_zone_answer_without_paused_is_no_evidence() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "app.kbtest.net").await;
    fx.live("app.kbtest.net").await;
    let content = |fx: &R4| fx.m.records_named("app.kbtest.net")[0]["content"].clone();
    assert_eq!(content(&fx), "203.0.113.10");

    // The observation expires; Cloudflare's answers carry no pause flag.
    fx.m.inner.lock().unwrap().zone_without_paused = true;
    fx.sql("UPDATE cloudflare_zone_state SET zone_status_at = now() - interval '1 hour'")
        .await;
    fx.sql("UPDATE cloudflare_connections SET last_check_at = now() - interval '2 hours'")
        .await;
    expect(
        &fx.api
            .put(
                &format!("/api/v1/servers/{}/routing", fx.node),
                json!({"public_address": "203.0.113.20"}),
            )
            .await,
        200,
    );
    dns_pass(&fx.s).await;
    fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
        .await;
    dns_pass(&fx.s).await;
    assert_eq!(content(&fx), "203.0.113.10", "nothing written");
    let n = name_state(&fx.api, &did, "app.kbtest.net").await.unwrap();
    assert_eq!(n["state"], "waiting", "{n}");

    // An answer that says the zone is not paused: the rewrite goes through.
    fx.m.inner.lock().unwrap().zone_without_paused = false;
    fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
        .await;
    dns_pass(&fx.s).await;
    assert_eq!(content(&fx), "203.0.113.20");
    fx.s.shutdown().await;
}

/// Review round 5, Sol H2: zone evidence is checked against the time of
/// each write, not the start of the pass. The observation has a few
/// seconds left when the pass starts; the first rewrite takes longer than
/// that, so the second name's rewrite (later in the same pass) is skipped.
#[tokio::test]
async fn round5_zone_evidence_expiring_mid_pass_stops_later_writes() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    add_domain(&fx.api, &fx.res, "app1.kbtest.net").await;
    add_domain(&fx.api, &fx.res, "app2.kbtest.net").await;
    fx.live("app1.kbtest.net").await;
    fx.live("app2.kbtest.net").await;
    let content = |fx: &R4, h: &str| fx.m.records_named(h)[0]["content"].clone();

    // 8 s of evidence left; the first record write takes 12 s; no refresh
    // can renew it.
    {
        let mut i = fx.m.inner.lock().unwrap();
        i.fail_zone_reads = true;
        i.slow_record_writes = (1, Duration::from_secs(12));
    }
    fx.sql("UPDATE cloudflare_connections SET last_check_at = now() - interval '2 hours'")
        .await;
    fx.sql(
        "UPDATE cloudflare_zone_state
         SET zone_status_at = now() - interval '5 minutes' + interval '8 seconds'",
    )
    .await;
    expect(
        &fx.api
            .put(
                &format!("/api/v1/servers/{}/routing", fx.node),
                json!({"public_address": "203.0.113.20"}),
            )
            .await,
        200,
    );
    dns_pass(&fx.s).await;
    let new: Vec<&str> = ["app1.kbtest.net", "app2.kbtest.net"]
        .into_iter()
        .filter(|h| content(&fx, h) == "203.0.113.20")
        .collect();
    assert_eq!(
        new.len(),
        1,
        "only the write made while the evidence was fresh: {new:?}"
    );
    for h in ["app1.kbtest.net", "app2.kbtest.net"] {
        assert_eq!(fx.m.records_named(h).len(), 1);
        assert_eq!(fx.m.records_named(h)[0]["proxied"], true);
    }
    fx.s.shutdown().await;
}

/// Review round 5, Sol H4: without SSL and Certificates Edit, the wanted
/// names' associations are read at most 50 per pass. Reads rotate over
/// every name (one found without an association keeps its read time), so
/// names past the first 50 are read within a bounded number of passes, and
/// until a name has been read the edges require no client certificate for
/// it: here the last name carries someone else's association, which the
/// edges must never refuse.
#[tokio::test]
async fn round5_association_reads_rotate_over_every_wanted_host() {
    const N: usize = 55;
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.set_setting(&zone, "tls_client_auth", json!("on"));
    // Kubeify's own certificate is refused while the names go live, so no
    // association of Kubeify's exists anywhere.
    m.refuse_aop();
    let last = format!("h{:02}.kbtest.net", N - 1);
    let theirs = m.add_foreign_aop(&zone, &last);
    let fx = r4(m, zone).await;
    let hosts: Vec<String> = (0..N).map(|i| format!("h{i:02}.kbtest.net")).collect();
    for h in &hosts {
        add_domain(&fx.api, &fx.res, h).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    loop {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        if hosts.iter().all(|h| {
            fx.m.records_named(h)
                .first()
                .is_some_and(|r| r["proxied"] == true)
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the names never went live"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // The token keeps SSL and Certificates Read only.
    let zone = fx.zone.clone();
    fx.m.edit_token("tok", |t| {
        let p = t.perms.get_mut(&zone).unwrap();
        p.remove(&Perm::Ssl);
        p.insert(Perm::SslRead);
    });
    fx.m.inner.lock().unwrap().aop_refused = false;
    fx.recheck().await;
    let mut found = false;
    for _ in 0..4 {
        fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
            .await;
        dns_pass(&fx.s).await;
        let doc = document(&fx.s, fx.node).await;
        assert!(
            !edge_requires(&doc, &last),
            "the edge never refuses the other certificate of {last} (status {:?})",
            fx.aop_status(&last).await
        );
        if fx.aop_status(&last).await.as_deref() == Some("foreign") {
            found = true;
            break;
        }
    }
    assert!(found, "{last} read within a bounded number of passes");
    let doc = document(&fx.s, fx.node).await;
    assert!(
        edge_requires(&doc, "h00.kbtest.net"),
        "a name read without any association keeps the shared certificate"
    );
    let hosts_state: Value =
        sqlx::query_scalar("SELECT aop_hosts FROM cloudflare_zone_state WHERE zone_id = $1")
            .bind(&fx.zone)
            .fetch_one(&fx.db.pool)
            .await
            .unwrap();
    assert_eq!(hosts_state[&last]["foreign"], theirs.as_str());
    fx.s.shutdown().await;
}

const HANDOFF_HOST: &str = "handoff.kbtest.net";

async fn handoff_fixture() -> (R4, uuid::Uuid, String) {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    fx.live(HANDOFF_HOST).await;
    let (id, remote) = sqlx::query_as::<_, (uuid::Uuid, String)>(
        "SELECT id, cloudflare_cert_id FROM certificates WHERE source = 'origin_ca' AND name = $1",
    )
    .bind(HANDOFF_HOST)
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    (fx, id, remote)
}

fn revoked(m: &MockCloudflare, remote: &str) -> bool {
    m.origin_certs()
        .iter()
        .any(|c| c["id"] == remote && !c["revoked_at"].is_null())
}

#[tokio::test]
async fn origin_retirement_waits_for_the_replacement_revision() {
    let (fx, id, old) = handoff_fixture().await;
    fx.sql("UPDATE certificates SET renew_after = now() WHERE source = 'origin_ca'")
        .await;
    wait_for("replacement scheduled for delivery", || async {
        sqlx::query_scalar::<_, String>(
            "SELECT c.cloudflare_cert_id FROM certificates c JOIN cert_distributions d
             ON c.id = ANY(d.certificate_ids) WHERE c.id = $1 AND c.cloudflare_cert_id <> $2
             AND d.desired_revision > d.applied_revision",
        )
        .bind(id)
        .bind(&old)
        .fetch_optional(&fx.db.pool)
        .await
        .unwrap()
    })
    .await;
    assert!(
        !revoked(&fx.m, &old),
        "old certificate still served by the edge"
    );
    fx.m.fail_revocations(true);
    deliver(&fx.db).await;
    wait_for("first retirement attempt", || async {
        fx.m.calls()
            .contains(&format!("DELETE /certificates/{old}"))
            .then_some(())
    })
    .await;
    fx.m.fail_revocations(false);
    wait_for("retirement retried", || async {
        revoked(&fx.m, &old).then_some(())
    })
    .await;
    fx.s.shutdown().await;
}

#[tokio::test]
async fn origin_retirement_waits_for_confirmed_removal() {
    let (fx, _, old) = handoff_fixture().await;
    fx.sql("DELETE FROM tls_routed_hosts").await;
    for _ in 0..3 {
        kubeify_server::certs::reconcile::pass(fx.s.state())
            .await
            .unwrap();
    }
    assert!(
        !revoked(&fx.m, &old),
        "the desired set changed but the edge is offline"
    );
    deliver(&fx.db).await;
    wait_for("retirement after removal", || async {
        revoked(&fx.m, &old).then_some(())
    })
    .await;
    fx.s.shutdown().await;
}

#[tokio::test]
async fn origin_retirement_survives_manual_delete_and_provider_failure() {
    let (fx, id, old) = handoff_fixture().await;
    // A delete that raced renewal must leave the issuer's row intact.
    assert!(
        kubeify_db::certs::claim_issuance(&fx.db.pool, id, 1800, true)
            .await
            .unwrap()
    );
    expect(
        &fx.api
            .delete(
                &format!("/api/v1/certificates/{id}"),
                Some(json!({"confirm": HANDOFF_HOST})),
            )
            .await,
        409,
    );
    kubeify_db::certs::release_issuance(&fx.db.pool, id)
        .await
        .unwrap();
    fx.m.fail_revocations(true);
    expect(
        &fx.api
            .delete(
                &format!("/api/v1/certificates/{id}"),
                Some(json!({"confirm": HANDOFF_HOST})),
            )
            .await,
        204,
    );
    let mut db = fx.db.pool.acquire().await.unwrap();
    let left = kubeify_db::cloudflare_dns::connection_objects(&mut db, fx.conn.parse().unwrap())
        .await
        .unwrap();
    assert!(
        left.ids["origin_ca_certificates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["cloudflare_id"] == old),
        "missing cleanup ID: {left:?}"
    );
    let org = kubeify_core::OrgId::from_uuid(fx.org.parse().unwrap());
    let org_left = kubeify_db::cloudflare_dns::org_objects(&mut db, org)
        .await
        .unwrap();
    assert_eq!(
        org_left.ids["origin_ca_certificates"],
        left.ids["origin_ca_certificates"]
    );
    drop(db);
    wait_for("attempt to revoke deleted certificate", || async {
        deliver(&fx.db).await;
        fx.m.calls()
            .contains(&format!("DELETE /certificates/{old}"))
            .then_some(())
    })
    .await;
    fx.m.fail_revocations(false);
    wait_for("manual deletion retried", || async {
        revoked(&fx.m, &old).then_some(())
    })
    .await;
    fx.s.shutdown().await;
}

#[tokio::test]
async fn unpublished_name_replans_an_earlier_http_order() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[(&zone, &[Perm::ZoneRead, Perm::Dns, Perm::ConfigRules])],
    );
    let fx = r4(m, zone).await;
    add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    let challenge = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT challenge FROM certificates WHERE auto AND name = $1 AND source = 'acme'",
        )
        .bind(HANDOFF_HOST)
        .fetch_optional(&fx.db.pool)
        .await
        .unwrap()
    };
    // The certificates leader sees the route first. DNS has not run.
    let before = wait_for("automatic order", challenge).await;
    assert_eq!(before, "http-01");
    dns_pass(&fx.s).await;
    assert!(fx.m.records_named(HANDOFF_HOST).is_empty());
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
    assert_eq!(challenge().await.as_deref(), Some("dns-01"));
    fx.s.shutdown().await;
}

#[tokio::test]
async fn zone_evidence_expiring_within_one_record_set_stops_the_second_change() {
    let (fx, _, _) = handoff_fixture().await;
    let second = add_server(&fx.db, "node-2", false).await;
    fx.sql("UPDATE mesh_settings SET provider = 'wireguard', overlay_cidr = '10.90.0.0/24'")
        .await;
    for (node, mesh, public) in [
        (fx.node, "10.90.0.2", "203.0.113.20"),
        (second, "10.90.0.3", "203.0.113.21"),
    ] {
        sqlx::query(
            "UPDATE servers SET mesh = jsonb_build_object('overlay_ip', $2::text) WHERE id = $1",
        )
        .bind(node.as_uuid())
        .bind(mesh)
        .execute(&fx.db.pool)
        .await
        .unwrap();
        expect(
            &fx.api
                .put(
                    &format!("/api/v1/servers/{node}/routing"),
                    json!({"public_address": public}),
                )
                .await,
            200,
        );
    }
    {
        let mut i = fx.m.inner.lock().unwrap();
        i.fail_zone_reads = true;
        i.slow_record_writes = (1, Duration::from_secs(6));
    }
    fx.sql("UPDATE cloudflare_connections SET last_check_at = now() - interval '2 hours'")
        .await;
    fx.sql("UPDATE cloudflare_zone_state SET zone_status_at = now() - interval '5 minutes' + interval '4 seconds'").await;
    dns_pass(&fx.s).await;
    let records = fx.m.records_named(HANDOFF_HOST);
    assert_eq!(
        records.len(),
        1,
        "only the first operation had fresh evidence"
    );
    assert_eq!(records[0]["content"], "203.0.113.20");
    let row = kubeify_db::cloudflare_dns::get_name(&fx.db.pool, HANDOFF_HOST)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state, "waiting");
    assert_eq!(row.records[0]["content"], "203.0.113.20");
    fx.m.inner.lock().unwrap().fail_zone_reads = false;
    fx.drift_pass().await;
    assert_eq!(fx.m.records_named(HANDOFF_HOST).len(), 2);
    fx.s.shutdown().await;
}

#[tokio::test]
async fn first_origin_order_does_not_also_order_acme() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let (fx, _certs) = controlled_leaders(m, zone, true).await;
    add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    wait_for("routed host", || async {
        (count(
            &fx.db,
            "SELECT count(*) FROM tls_routed_hosts WHERE hostname = 'handoff.kbtest.net'",
        )
        .await
            > 0)
        .then_some(())
    })
    .await;
    dns_pass(&fx.s).await;
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
    let sources: Vec<String> = sqlx::query_scalar(
        "SELECT source FROM certificates WHERE auto AND name = $1 ORDER BY source",
    )
    .bind(HANDOFF_HOST)
    .fetch_all(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(sources, ["origin_ca"]);
    fx.s.shutdown().await;
}

#[tokio::test]
async fn origin_retirement_tracks_skipped_revisions_per_target_and_resets_pending_ids() {
    use kubeify_db::certs::{mark_applied, serving_origin_ids, set_desired};
    let db = TestDatabase::migrated().await.unwrap();
    let node = add_server(&db, "panel", true).await;
    let mut conn = db.pool.acquire().await.unwrap();
    let cert = uuid::Uuid::now_v7();
    for target in ["edge", "control_plane"] {
        set_desired(&mut conn, node, target, "first", &[cert], &["old".into()])
            .await
            .unwrap();
        mark_applied(&mut *conn, node, target, 1).await.unwrap();
        set_desired(&mut conn, node, target, "second", &[cert], &["new".into()])
            .await
            .unwrap();
        set_desired(&mut conn, node, target, "empty", &[], &[])
            .await
            .unwrap();
    }
    mark_applied(&mut *conn, node, "edge", 3).await.unwrap();
    let mut serving = serving_origin_ids(&mut *conn).await.unwrap();
    serving.sort();
    assert_eq!(serving, ["new", "old"]);
    mark_applied(&mut *conn, node, "control_plane", 2)
        .await
        .unwrap();
    assert_eq!(serving_origin_ids(&mut *conn).await.unwrap(), ["new"]);

    let mut tx = db.pool.begin().await.unwrap();
    sqlx::query("WITH c AS (
        INSERT INTO cloudflare_connections (id, name, token) VALUES (gen_random_uuid(), 'test', 'test')
        RETURNING id)
        INSERT INTO cloudflare_origin_revocations (cloudflare_id, connection_id, name)
        SELECT 'new', id, 'test' FROM c")
        .execute(&mut *tx).await.unwrap();
    let reset = kubeify_db::cloudflare_dns::reset_ownership(&mut tx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reset.certificates, 1);
    assert!(
        kubeify_db::certs::origin_revocations(&mut *tx)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(serving_origin_ids(&mut *tx).await.unwrap().is_empty());
}

/// Live test (2026-12-12): a foreign DNS-only `A 192.0.2.10` on a name
/// meant to be proxied, taken over while the name cannot go proxied yet
/// (the token cannot write Configuration Rules and the zone is Flexible),
/// was rewritten to the server's address, still DNS only — publishing the
/// origin. The taken-over record now stays exactly as it was (and becomes
/// Kubeify's); once the name can go proxied it is rewritten proxied.
#[tokio::test]
async fn taken_over_grey_record_is_not_rewritten_with_the_origin_while_held() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[(
            &zone,
            &[Perm::ZoneRead, Perm::Dns, Perm::Ssl, Perm::ZoneSettings],
        )],
    );
    let foreign = m.add_record(&zone, "A", "foreign.kbtest.net", "192.0.2.10");
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "foreign.kbtest.net").await;
    wait_for("the conflict", || async {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, "foreign.kbtest.net").await?;
        (n["state"] == "conflict").then_some(())
    })
    .await;
    expect(
        &fx.api
            .post(
                &format!("/api/v1/domains/{did}/cloudflare/take-over"),
                json!({"hostname": "foreign.kbtest.net", "record_ids": [foreign.as_str()]}),
            )
            .await,
        200,
    );
    let n = wait_for("the take-over to be consumed", || async {
        fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
            .await;
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, "foreign.kbtest.net").await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    for _ in 0..3 {
        fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
            .await;
        dns_pass(&fx.s).await;
    }
    let recs = fx.m.records_named("foreign.kbtest.net");
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["id"], foreign.as_str());
    assert_eq!(
        recs[0]["content"], "192.0.2.10",
        "the origin's address is never written DNS only: {n}"
    );
    assert_eq!(recs[0]["proxied"], false);
    assert!(
        n["detail"].as_str().unwrap().contains("stay in place"),
        "{n}"
    );
    let ids: Value = sqlx::query_scalar(
        "SELECT take_over_ids FROM cloudflare_dns_names WHERE hostname = 'foreign.kbtest.net'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(ids, json!([]), "the approval is consumed");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'cloudflare.dns.sync'
           AND metadata->'taken_over' @> $1::jsonb",
    )
    .bind(json!([{"id": foreign}]))
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1, "the take-over is audited");

    // The token can write Configuration Rules now: the record is
    // rewritten proxied (the same record).
    let zone = fx.zone.clone();
    fx.m.edit_token("tok", |t| {
        t.perms.get_mut(&zone).unwrap().insert(Perm::ConfigRules);
    });
    fx.recheck().await;
    fx.live("foreign.kbtest.net").await;
    let recs = fx.m.records_named("foreign.kbtest.net");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["id"], foreign.as_str());
    assert_eq!(recs[0]["content"], "203.0.113.10");
    fx.s.shutdown().await;
}

async fn zone_setting_audits(db: &TestDatabase, to: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'cloudflare.zone_setting.update'
           AND metadata->>'setting' = 'tls_client_auth' AND metadata->>'to' = $1",
    )
    .bind(to)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn settings_set_rows(db: &TestDatabase) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cloudflare_zone_settings_set")
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

/// Live test (2026-12-12): zone-wide `tls_client_auth` was turned on
/// (unaudited) for a name that stayed blocked and unpublished, and stayed
/// on after the last name went. Now it is turned on only while a live
/// proxied name relies on Cloudflare's shared certificate (here: its own
/// association is refused), audited and recorded; it is listed among what
/// the connection leaves at Cloudflare; once no name needs it Kubeify turns
/// it back off (audited). A setting the owner turned on is never turned
/// off.
#[tokio::test]
async fn zone_tls_client_auth_only_while_needed_and_only_kubeifys_turned_off() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[(
            &zone,
            &[Perm::ZoneRead, Perm::Dns, Perm::Ssl, Perm::ZoneSettings],
        )],
    );
    m.refuse_aop_host("app.kbtest.net");
    m.refuse_aop_host("two.kbtest.net");
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "app.kbtest.net").await;

    // Blocked (no Configuration Rules) and unpublished: nothing changes.
    wait_for("the name blocked", || async {
        deliver(&fx.db).await;
        fx.drift_pass().await;
        let n = name_state(&fx.api, &did, "app.kbtest.net").await?;
        (n["state"] == "blocked").then_some(())
    })
    .await;
    fx.drift_pass().await;
    assert_eq!(fx.m.setting(&fx.zone, "tls_client_auth"), json!("off"));
    assert_eq!(settings_set_rows(&fx.db).await, 0);
    assert_eq!(zone_setting_audits(&fx.db, "on").await, 0);

    // Published proxied, its own association refused: the shared
    // certificate is its fallback, so Kubeify turns the setting on.
    let zone = fx.zone.clone();
    fx.m.edit_token("tok", |t| {
        t.perms.get_mut(&zone).unwrap().insert(Perm::ConfigRules);
    });
    fx.recheck().await;
    fx.live("app.kbtest.net").await;
    wait_for("tls_client_auth on", || async {
        fx.drift_pass().await;
        (fx.m.setting(&fx.zone, "tls_client_auth") == json!("on")).then_some(())
    })
    .await;
    assert_eq!(settings_set_rows(&fx.db).await, 1);
    assert_eq!(zone_setting_audits(&fx.db, "on").await, 1);

    // Listed among what the connection leaves at Cloudflare.
    let c = expect(
        &fx.api
            .get(&format!("/api/v1/cloudflare-connections/{}", fx.conn))
            .await,
        200,
    );
    let r = fx
        .api
        .delete(
            &format!("/api/v1/cloudflare-connections/{}", fx.conn),
            Some(json!({"confirm": c["name"]})),
        )
        .await;
    assert_eq!(r.0.as_u16(), 409, "{}", r.1);
    assert_eq!(
        r.1["left_at_cloudflare"]["zone_settings"][0]["setting"], "tls_client_auth",
        "{}",
        r.1
    );
    assert!(
        r.1["detail"]
            .as_str()
            .unwrap()
            .contains("tls_client_auth in kbtest.net"),
        "{}",
        r.1
    );

    // The last name goes: Kubeify turns it back off (audited).
    expect(
        &fx.api.delete(&format!("/api/v1/domains/{did}"), None).await,
        204,
    );
    wait_for("tls_client_auth back off", || async {
        deliver(&fx.db).await;
        fx.drift_pass().await;
        (fx.m.setting(&fx.zone, "tls_client_auth") == json!("off")).then_some(())
    })
    .await;
    assert_eq!(settings_set_rows(&fx.db).await, 0);
    assert_eq!(zone_setting_audits(&fx.db, "off").await, 1);

    // The owner's own setting: never turned off.
    fx.m.set_setting(&fx.zone, "tls_client_auth", json!("on"));
    let d2 = add_domain(&fx.api, &fx.res, "two.kbtest.net").await;
    fx.live("two.kbtest.net").await;
    fx.drift_pass().await;
    assert_eq!(settings_set_rows(&fx.db).await, 0, "not Kubeify's");
    expect(
        &fx.api.delete(&format!("/api/v1/domains/{d2}"), None).await,
        204,
    );
    wait_for("the name gone", || async {
        deliver(&fx.db).await;
        fx.drift_pass().await;
        fx.m.records_named("two.kbtest.net")
            .is_empty()
            .then_some(())
    })
    .await;
    fx.drift_pass().await;
    fx.drift_pass().await;
    assert_eq!(fx.m.setting(&fx.zone, "tls_client_auth"), json!("on"));
    assert_eq!(zone_setting_audits(&fx.db, "off").await, 1);
    fx.s.shutdown().await;
}

/// Live test (2026-12-12): an order moved to DNS-01 while its name was
/// unpublished kept DNS-01 after the name was published DNS only, and its
/// `last_error` kept the old challenge's message. It goes back to HTTP-01
/// with the error cleared.
#[tokio::test]
async fn published_dns_only_name_replans_back_to_http() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[(&zone, &[Perm::ZoneRead, Perm::Dns, Perm::ConfigRules])],
    );
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    let row = || async {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT challenge, last_error FROM certificates WHERE auto AND name = $1 AND source = 'acme'",
        )
        .bind(HANDOFF_HOST)
        .fetch_optional(&fx.db.pool)
        .await
        .unwrap()
    };
    wait_for("automatic order", row).await;
    dns_pass(&fx.s).await;
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
    assert_eq!(row().await.unwrap().0, "dns-01");
    // The DNS-01 attempt failed meanwhile.
    fx.sql(
        "UPDATE certificates SET last_error = 'the TXT record did not appear', last_error_at = now(),
             next_attempt_at = now() + interval '1 hour' WHERE auto AND source = 'acme'",
    )
    .await;
    // The owner turns the proxy off: the name is published DNS only.
    expect(
        &fx.api
            .put(
                &format!("/api/v1/domains/{did}"),
                json!({"hostname": HANDOFF_HOST, "cloudflare_proxy": "off"}),
            )
            .await,
        200,
    );
    wait_for("published DNS only", || async {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        fx.m.records_named(HANDOFF_HOST)
            .first()
            .filter(|r| r["proxied"] == false)
            .map(|_| ())
    })
    .await;
    let r = wait_for("back to HTTP-01", || async {
        kubeify_server::certs::reconcile::pass(fx.s.state())
            .await
            .unwrap();
        row().await.filter(|r| r.0 == "http-01")
    })
    .await;
    // Cleared (a new HTTP-01 attempt may have failed since: not the old
    // challenge's message).
    assert_ne!(
        r.1.as_deref(),
        Some("the TXT record did not appear"),
        "the old challenge's error is cleared"
    );
    fx.s.shutdown().await;
}

/// Screen tour (2026-12-12): deleting an organization whose connection had
/// DNS management turned off answered 204 and its proxied, Kubeify-marked
/// record stayed at Cloudflare without being listed anywhere. Like a
/// connection's deletion, released names are listed in what stays (the
/// audit entry's `left_at_cloudflare.released_names`); they are the
/// owner's records now, never a reason to refuse.
#[tokio::test]
async fn org_deletion_lists_released_names() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    let _dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    let b = expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let bid = b["id"].as_str().unwrap().to_owned();
    let slug = b["slug"].as_str().unwrap().to_owned();
    let conn = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cloudflare_connections (id, org_id, name, token, manage_dns)
         VALUES ($1, $2::uuid, 'b', '\\x00', FALSE)",
    )
    .bind(conn)
    .bind(&bid)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cloudflare_dns_names (hostname, kind, org_id, connection_id, zone_id, zone_name,
                                           proxied, state, records, proxied_live)
         VALUES ('kept.kbtest.net', 'domain', $1::uuid, $2, 'z', 'kbtest.net', TRUE, 'released',
                 '[{\"id\": \"r9\", \"type\": \"A\", \"content\": \"203.0.113.10\", \"proxied\": true}]', TRUE)",
    )
    .bind(&bid)
    .bind(conn)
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
    let audit: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'org.delete' ORDER BY occurred_at DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        audit["left_at_cloudflare"]["released_names"],
        json!(["kept.kbtest.net"]),
        "{audit}"
    );
    s.shutdown().await;
}

/// Live test (2026-12-12, second run): a foreign *proxied* `A 192.0.2.10`
/// taken over on a name meant to be proxied was repointed at the server in
/// the take-over pass, before Kubeify's SSL Full (strict) rule covered the
/// name and before its own origin-pull association existed (the zone is
/// Flexible: Cloudflare served it over plain HTTP; zone-wide
/// `tls_client_auth` went on meanwhile). The taken-over record now stays
/// exactly as it was until the rule covers the name, its certificate
/// reached the servers and its own association is active; only then is it
/// repointed, and `tls_client_auth` is never turned on.
#[tokio::test]
async fn taken_over_proxied_record_waits_for_the_cutover_ordering() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.set_setting(&zone, "ssl", json!("flexible"));
    let foreign = m.add_record(&zone, "A", "foreign.kbtest.net", "192.0.2.10");
    edit_record(&m, &foreign, |r| r["proxied"] = json!(true));
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "foreign.kbtest.net").await;
    wait_for("the conflict", || async {
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, "foreign.kbtest.net").await?;
        (n["state"] == "conflict").then_some(())
    })
    .await;
    assert_eq!(
        zone_setting_audits(&fx.db, "on").await,
        0,
        "before the take-over"
    );
    expect(
        &fx.api
            .post(
                &format!("/api/v1/domains/{did}/cloudflare/take-over"),
                json!({"hostname": "foreign.kbtest.net", "record_ids": [foreign.as_str()]}),
            )
            .await,
        200,
    );
    // The take-over pass, with nothing ready yet (no rule, no
    // certificate delivered, no association): the record stays.
    dns_pass(&fx.s).await;
    let n = name_state(&fx.api, &did, "foreign.kbtest.net")
        .await
        .unwrap();
    let recs = fx.m.records_named("foreign.kbtest.net");
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["content"], "192.0.2.10", "not repointed yet: {n}");
    assert_eq!(recs[0]["proxied"], true);
    assert_ne!(n["state"], "ok", "{n}");
    assert!(
        n["detail"].as_str().unwrap().contains("stay in place"),
        "{n}"
    );
    // An automatic DNS-01 order can finish during the conflict. Its
    // public certificate must not preempt Origin CA at the orange cutover.
    fx.sql("INSERT INTO certificates(id,source,name,domains,sans,chain_pem,key_ciphertext,not_after,challenge)
        VALUES(gen_random_uuid(),'acme','foreign.kbtest.net',ARRAY['foreign.kbtest.net'],
        ARRAY['foreign.kbtest.net'],'chain','key',now()+interval '30 days','dns-01')").await;
    let held_passes = std::cell::Cell::new(0_u32);
    wait_for("the record repointed", || async {
        fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '1 minute'")
            .await;
        deliver(&fx.db).await;
        dns_pass(&fx.s).await;
        assert_eq!(
            fx.m.setting(&fx.zone, "tls_client_auth"),
            json!("off"),
            "zone-wide origin pulls never turned on"
        );
        assert_eq!(
            zone_setting_audits(&fx.db, "on").await,
            0,
            "not even for a moment (pass {})",
            held_passes.get()
        );
        let r = fx.m.records_named("foreign.kbtest.net");
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0]["id"], foreign.as_str());
        assert_eq!(r[0]["proxied"], true, "never grey");
        if r[0]["content"] == "192.0.2.10" {
            held_passes.set(held_passes.get() + 1);
            return None;
        }
        // Repointed: everything the cutover needs was in place first.
        assert_eq!(r[0]["content"], "203.0.113.10");
        assert!(
            rule_names_host(&fx.m, &fx.zone, "foreign.kbtest.net"),
            "the strict rule covers the name before it is repointed"
        );
        assert!(aop_cert_of(&fx.m, "foreign.kbtest.net").is_some());
        let a =
            fx.m.aop_hosts()
                .into_iter()
                .find(|a| a["hostname"] == "foreign.kbtest.net")
                .unwrap();
        assert_eq!(a["status"], "active", "own association active first: {a}");
        let ready: Option<bool> = sqlx::query_scalar(
            "SELECT bool_or(d.applied_revision >= d.desired_revision)
               FROM certificates c
               JOIN cert_distributions d ON c.id = ANY(d.certificate_ids)
              WHERE c.source = 'origin_ca' AND c.chain_pem IS NOT NULL
                AND 'foreign.kbtest.net' = ANY(c.domains)",
        )
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
        let ready = ready.unwrap_or(false);
        assert!(ready, "its Origin CA certificate reached the servers first");
        Some(())
    })
    .await;
    assert!(held_passes.get() > 0);
    let n = wait_for("the name ok", || async {
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, "foreign.kbtest.net").await?;
        (n["state"] == "ok").then_some(n)
    })
    .await;
    assert_eq!(n["proxied_live"], true, "{n}");
    assert_eq!(fx.m.setting(&fx.zone, "tls_client_auth"), json!("off"));
    assert_eq!(zone_setting_audits(&fx.db, "on").await, 0);
    fx.s.shutdown().await;
}

async fn audits(db: &TestDatabase, action: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT metadata FROM audit_log WHERE action = $1 AND actor_type = 'system'")
        .bind(action)
        .fetch_all(&db.pool)
        .await
        .unwrap()
}

/// Live test (2026-12-12, second run): Origin CA revocation
/// (irreversible), SSL rule changes and origin-pull certificate changes
/// left no audit entry. Every Cloudflare write Kubeify makes on its own is
/// audited (system), with the zone, Cloudflare's IDs and why.
#[tokio::test]
async fn every_cloudflare_write_is_audited() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, "audit.kbtest.net").await;
    fx.live("audit.kbtest.net").await;
    let remote: String = sqlx::query_scalar(
        "SELECT cloudflare_cert_id FROM certificates WHERE source = 'origin_ca' AND name = $1",
    )
    .bind("audit.kbtest.net")
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();

    let issued = audits(&fx.db, "cloudflare.origin_ca.issue").await;
    assert!(
        issued.iter().any(|a| a["cloudflare_id"] == remote.as_str()
            && a["hostnames"] == json!(["audit.kbtest.net"])
            && a["reason"].is_string()),
        "{issued:?}"
    );
    let rules = audits(&fx.db, "cloudflare.ssl_rules.sync").await;
    let added = rules
        .iter()
        .flat_map(|a| a["writes"].as_array().cloned().unwrap_or_default())
        .find(|w| {
            w["expression"]
                .as_str()
                .is_some_and(|e| e.contains("audit.kbtest.net"))
                || w["rules"].to_string().contains("audit.kbtest.net")
        });
    assert!(added.is_some(), "{rules:?}");
    assert!(
        rules
            .iter()
            .all(|a| a["zone_id"] == fx.zone.as_str() && a["reason"].is_string())
    );
    let pulls = audits(&fx.db, "cloudflare.origin_pull.sync").await;
    let ops: Vec<String> = pulls
        .iter()
        .flat_map(|a| a["writes"].as_array().cloned().unwrap_or_default())
        .map(|w| w["op"].as_str().unwrap().to_owned())
        .collect();
    assert!(ops.contains(&"upload_certificate".to_owned()), "{pulls:?}");
    assert!(ops.contains(&"associate".to_owned()), "{pulls:?}");

    // The name goes: its rule, association and certificate go, audited.
    expect(
        &fx.api.delete(&format!("/api/v1/domains/{did}"), None).await,
        204,
    );
    wait_for("the certificate revoked", || async {
        deliver(&fx.db).await;
        fx.drift_pass().await;
        revoked(&fx.m, &remote).then_some(())
    })
    .await;
    let revocations = audits(&fx.db, "cloudflare.origin_ca.revoke").await;
    assert!(
        revocations
            .iter()
            .any(|a| a["cloudflare_id"] == remote.as_str() && a["reason"].is_string()),
        "{revocations:?}"
    );
    wait_for("the rule and association removal audited", || async {
        deliver(&fx.db).await;
        fx.drift_pass().await;
        let writes: Vec<Value> = audits(&fx.db, "cloudflare.ssl_rules.sync")
            .await
            .into_iter()
            .chain(audits(&fx.db, "cloudflare.origin_pull.sync").await)
            .flat_map(|a| a["writes"].as_array().cloned().unwrap_or_default())
            .collect();
        let has = |op: &str| writes.iter().any(|w| w["op"] == op);
        (has("delete") && has("disassociate") && has("delete_certificate")).then_some(())
    })
    .await;
    fx.s.shutdown().await;
}

#[tokio::test]
async fn takeover_uses_dns_challenge_while_the_old_origin_still_serves_http() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token(
        "tok",
        None,
        &[(&zone, &[Perm::ZoneRead, Perm::Dns, Perm::ConfigRules])],
    );
    let foreign = m.add_record(&zone, "A", HANDOFF_HOST, "192.0.2.10");
    edit_record(&m, &foreign, |r| r["proxied"] = json!(true));
    let (fx, _certs) = controlled_leaders(m, zone, true).await;
    let did = add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    wait_for("conflict", || async {
        dns_pass(&fx.s).await;
        (name_state(&fx.api, &did, HANDOFF_HOST).await?["state"] == "conflict").then_some(())
    })
    .await;
    expect(
        &fx.api
            .post(
                &format!("/api/v1/domains/{did}/cloudflare/take-over"),
                json!({"hostname": HANDOFF_HOST, "record_ids": [foreign]}),
            )
            .await,
        200,
    );
    dns_pass(&fx.s).await;
    assert_eq!(fx.m.records_named(HANDOFF_HOST)[0]["content"], "192.0.2.10");
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
    let challenge: String = sqlx::query_scalar(
        "SELECT challenge FROM certificates WHERE auto AND name = $1 AND source = 'acme'",
    )
    .bind(HANDOFF_HOST)
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(challenge, "dns-01");
    fx.s.shutdown().await;
}

#[tokio::test]
async fn partial_dns_removal_audits_only_completed_deletes() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    fx.live(HANDOFF_HOST).await;
    let first = fx.m.records_named(HANDOFF_HOST)[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let second = "zz-second";
    {
        let mut i = fx.m.inner.lock().unwrap();
        let mut extra = i.records[&first].clone();
        extra["id"] = json!(second);
        extra["content"] = json!("203.0.113.11");
        i.records.insert(second.into(), extra);
        i.refuse_record_deletes.insert(second.into());
    }
    fx.sql("UPDATE cloudflare_dns_names SET records = records || '[{\"id\":\"zz-second\",\"type\":\"A\",\"content\":\"203.0.113.11\",\"proxied\":true}]'::jsonb").await;
    expect(
        &fx.api.delete(&format!("/api/v1/domains/{did}"), None).await,
        204,
    );
    dns_pass(&fx.s).await;
    assert_eq!(fx.m.records_named(HANDOFF_HOST).len(), 1);
    let removed = audits(&fx.db, "cloudflare.dns.remove").await;
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["records"][0]["id"], first);
    assert_eq!(removed[0]["records"].as_array().unwrap().len(), 1);
    assert_eq!(removed[0]["zone_id"], fx.zone);
    assert_eq!(removed[0]["connection_id"], fx.conn);
    fx.m.inner.lock().unwrap().refuse_record_deletes.clear();
    dns_pass(&fx.s).await;
    assert!(fx.m.records_named(HANDOFF_HOST).is_empty());
    let mut ids = audits(&fx.db, "cloudflare.dns.remove")
        .await
        .into_iter()
        .flat_map(|a| a["records"].as_array().unwrap().clone())
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    ids.sort();
    assert_eq!(ids, [first.clone(), second.to_owned()]);
    assert!(
        audits(&fx.db, "cloudflare.dns.sync")
            .await
            .iter()
            .any(|a| a["zone_id"] == fx.zone
                && a["connection_id"] == fx.conn
                && a["changes"][0]["id"] == first)
    );
    fx.s.shutdown().await;
}

/// Cloudflare retains the previous cert_id after removing an association.
/// Its hostname status is still active, but the certificate is deleted.
#[tokio::test]
async fn deleted_origin_pull_association_allows_reconnecting_the_same_name() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    m.inner.lock().unwrap().aop_hosts.insert(
        (zone.clone(), HANDOFF_HOST.into()),
        json!({"hostname":HANDOFF_HOST, "cert_id":"deleted-id", "enabled":null,
               "cert_status":"deleted", "status":"active", "zone_id":zone}),
    );
    let fx = r4(m, zone).await;
    let did = add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    fx.live(HANDOFF_HOST).await;
    let n = name_state(&fx.api, &did, HANDOFF_HOST).await.unwrap();
    assert!(n["trust_conflict"].is_null(), "{n}");
    assert_eq!(n["origin_pull_certificate"], "own");
    assert_ne!(
        aop_cert_of(&fx.m, HANDOFF_HOST).as_deref(),
        Some("deleted-id")
    );
    fx.s.shutdown().await;
}

/// A Full (strict) zone whose Configuration Rules the token cannot read
/// (no Config Rules permission): every name meant to be proxied there is
/// blocked until the owner fixes the token. The certificates leader is
/// held by the test.
async fn unverifiable_strict_fixture() -> (R4, Option<common::HeldRole>, String) {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("kbtest.net", "acc1", false);
    m.set_setting(&zone, "ssl", json!("strict"));
    m.token(
        "tok",
        None,
        &[(
            &zone,
            &[Perm::ZoneRead, Perm::Dns, Perm::Ssl, Perm::ZoneSettings],
        )],
    );
    let (fx, certs) = controlled_leaders(m, zone, true).await;
    let did = add_domain(&fx.api, &fx.res, HANDOFF_HOST).await;
    let n = wait_for("the name blocked", || async {
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, HANDOFF_HOST).await?;
        (n["state"] == "blocked").then_some(n)
    })
    .await;
    assert!(
        n["detail"]
            .as_str()
            .unwrap()
            .contains("cannot read its Configuration Rules"),
        "{n}"
    );
    (fx, certs, did)
}

async fn certs_pass(fx: &R4) {
    kubeify_server::certs::reconcile::pass(fx.s.state())
        .await
        .unwrap();
}

/// Production (1.4.1, 2026-12-13): on a Full (strict) zone whose
/// Configuration Rules the token cannot read, blocked names turned
/// `waiting` ("checking the zone's SSL mode at Cloudflare again") once the
/// zone's last read was older than `STRICT_FRESH` (15 minutes), and stayed
/// so until the next regular read (`ZONE_REFRESH_ACTIVE`, 30 minutes) —
/// nothing reads the zone for them sooner, only the owner can unblock
/// them. Every half hour the certificates leader ordered an Origin CA
/// certificate for each and revoked it once it was blocked again. A name
/// blocked for a reason a fresh read cannot change stays blocked, and no
/// certificate is ordered for it.
#[tokio::test]
async fn unverifiable_strict_block_survives_an_aging_zone_read() {
    let (fx, _certs, did) = unverifiable_strict_fixture().await;
    // 20 minutes on: the zone's read is older than STRICT_FRESH, its
    // regular read not due yet.
    fx.sql("UPDATE cloudflare_zone_state SET refreshed_at = now() - interval '20 minutes'")
        .await;
    for _ in 0..3 {
        fx.sql("UPDATE cloudflare_dns_names SET synced_at = now() - interval '2 minutes'")
            .await;
        dns_pass(&fx.s).await;
        let n = name_state(&fx.api, &did, HANDOFF_HOST).await.unwrap();
        assert_eq!(n["state"], "blocked", "{n}");
        assert!(
            n["detail"]
                .as_str()
                .unwrap()
                .contains("cannot read its Configuration Rules"),
            "{n}"
        );
        certs_pass(&fx).await;
    }
    assert_eq!(
        count(
            &fx.db,
            "SELECT count(*) FROM certificates WHERE source = 'origin_ca'"
        )
        .await,
        0,
        "no Origin CA certificate for a blocked name"
    );
    assert!(fx.m.origin_certs().is_empty());
    assert!(fx.m.records_named(HANDOFF_HOST).is_empty());
    // The regular read: still blocked.
    fx.drift_pass().await;
    let n = name_state(&fx.api, &did, HANDOFF_HOST).await.unwrap();
    assert_eq!(n["state"], "blocked", "{n}");
    fx.s.shutdown().await;
}
