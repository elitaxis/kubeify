//! Customer domains through Cloudflare for SaaS (decision n79) against a
//! mock Cloudflare API and a real Postgres, without Docker: switching them
//! on (zone setup: fallback origin Kubeify creates, manual steps reported),
//! adding and removing customer domains (records the customer adds, name
//! conflicts, caps), the routing documents (the app's routers match
//! customer names, no TLS names of their own), status polling with
//! notifications, an app's own token limited to one resource, and cleanup
//! at Cloudflare on removal, switch-off and resource deletion.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines)]

mod common;

use kubeify_core::ServerId;
use kubeify_core::routing::model::{CLOUDFLARE_ORIGIN_CAPABILITY, MESH_INGRESS_CAPABILITY};
use kubeify_db::testing::TestDatabase;
use kubeify_server::cloudflare::client::{Client, NewDnsRecord};
use kubeify_server::cloudflare::saas;
use serde_json::{Value, json};

use common::cloudflare::{ALL_PERMS, MockCloudflare, Perm};
use common::{Api, expect};

async fn add_server(db: &TestDatabase, name: &str) -> ServerId {
    let id = ServerId::generate();
    let caps = vec![
        MESH_INGRESS_CAPABILITY.to_owned(),
        CLOUDFLARE_ORIGIN_CAPABILITY.to_owned(),
    ];
    sqlx::query(
        "INSERT INTO servers (id, name, status, mesh, agent_capabilities, is_control_plane)
         VALUES ($1, $2, 'offline', '{}'::jsonb, $3, false)",
    )
    .bind(id.as_uuid())
    .bind(name)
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

fn customer_hosts(doc: &kubeify_core::routing::ServerRouting, host: &str) -> Vec<String> {
    doc.routes
        .iter()
        .find(|r| r.hostname == host)
        .map(|r| r.customer_hosts.clone())
        .unwrap_or_default()
}

fn kinds(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| p["kind"].as_str().unwrap().to_owned())
        .collect()
}

/// Bearer-token requests (an app's own token).
struct TokenApi {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl TokenApi {
    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

/// An API token of `user` limited to `resource` with `permissions`.
async fn resource_token(
    db: &TestDatabase,
    user: kubeify_core::UserId,
    resource: &str,
    permissions: &[&str],
) -> String {
    use kubeify_server::auth::tokens;
    let (token, hash) = tokens::generate(tokens::API_TOKEN).unwrap();
    let perms: Vec<String> = permissions.iter().map(|p| (*p).to_owned()).collect();
    kubeify_db::auth::insert_api_token(
        &db.pool,
        &kubeify_db::auth::NewApiToken {
            user_id: user,
            name: "shop",
            prefix: &tokens::display_prefix(token.expose()),
            token_hash: &hash,
            permissions: &perms,
            instance_permissions: &[],
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
            resource_id: Some(kubeify_core::ResourceId::from_uuid(
                resource.parse().unwrap(),
            )),
        },
    )
    .await
    .unwrap();
    token.expose().to_owned()
}

/// The end-to-end check's URL on the mock (`/probe/{host}`).
fn probe_url(base: &str) -> String {
    format!("{base}/probe/{{host}}")
}

async fn pass(s: &kubeify_server::RunningServer) {
    // Everything due now.
    sqlx::query("UPDATE custom_hostnames SET next_check_at = now() - interval '1 second'")
        .execute(&s.state().pool)
        .await
        .unwrap();
    saas::pass(s.state()).await.unwrap();
}

async fn count(db: &TestDatabase, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
}

async fn audited(db: &TestDatabase, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

/// The whole flow: switch on, add customer domains (UI and the app's own
/// token), route them, poll them, remove them, switch off, delete the app.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn customer_domains_end_to_end() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", true);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;
    // The app's own domain: a proxied record in the zone (Phase B creates
    // it; here the owner did).
    let cf = Client::new(&base, Some("tok"));
    cf.create_dns_record(
        &zone,
        &NewDnsRecord {
            record_type: "A".into(),
            name: "shop.example.com".into(),
            content: "192.0.2.10".into(),
            ttl: 1,
            proxied: Some(true),
            comment: None,
            tags: vec![],
        },
    )
    .await
    .unwrap();

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, saas::ROLE).await;
    // The managed DNS reconciler (n78) runs when the test says so.
    let _held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PER_RESOURCE", "3"),
            (
                "KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL",
                &probe_url(&base),
            ),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    // Probes that reach the origin go to this server's check route.
    m.set_origin(&format!("http://{}", s.local_addr()));
    let fallback = saas::fallback_name(
        &kubeify_db::cloudflare_dns::instance_marker(&s.state().pool)
            .await
            .unwrap(),
        "example.com",
    );
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let conn = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "tok"}),
        )
        .await,
        201,
    );
    let conn_id = conn["id"].as_str().unwrap().to_owned();
    let node = add_server(&db, "node-1").await;
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "taken.net"}),
        )
        .await,
        201,
    );
    let settings = format!("/api/v1/resources/{res}/custom-hostnames/settings");
    let coll = format!("/api/v1/resources/{res}/custom-hostnames");

    // Off: the candidates are the app's domains in the connection's zones.
    let v = expect(&api.get(&settings).await, 200);
    assert_eq!(v["enabled"], false);
    assert_eq!(v["status"], "off");
    let cands = v["candidates"].as_array().unwrap();
    assert_eq!(cands.len(), 1, "{v}");
    assert_eq!(cands[0]["origin_hostname"], "shop.example.com");
    assert_eq!(cands[0]["zone_name"], "example.com");
    assert_eq!(cands[0]["custom_hostnames"], "granted");
    // Adding before switching on is refused.
    expect(
        &api.post(&coll, json!({"hostname": "store.alice.net"}))
            .await,
        409,
    );
    // Input errors.
    let r = api
        .put(
            &settings,
            json!({"connection_id": conn_id, "origin_hostname": "taken.net"}),
        )
        .await;
    assert!(
        expect(&r, 422).to_string().contains("not_in_zone"),
        "{}",
        r.1
    );

    // Switch on: Kubeify sets up the fallback origin by itself — the
    // managed DNS reconciler (n78) creates its record (through this
    // connection), then the setup check sets it.
    let v = expect(
        &api.put(
            &settings,
            json!({"connection_id": conn_id, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    assert_eq!(v["enabled"], true);
    assert_eq!(v["cname_target"], "shop.example.com");
    // Nothing blocks, but no HTTPS request through Cloudflare reached the
    // app yet (no active customer domain).
    assert_eq!(v["status"], "unverified", "{v}");
    // Not behind Cloudflare yet: reported, not blocking; the fallback
    // origin's record is on its way.
    let k = kinds(&v["problems"]);
    assert!(k.contains(&"behind_cloudflare_off".to_owned()), "{v}");
    assert!(k.contains(&"fallback_pending".to_owned()), "{v}");
    assert!(m.inner.lock().unwrap().fallback.is_empty());
    kubeify_server::cloudflare::dns::pass(s.state())
        .await
        .unwrap();
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM cloudflare_dns_names WHERE kind = 'fallback' AND proxied_live"
        )
        .await,
        1
    );
    saas::pass(s.state()).await.unwrap();
    let v = expect(&api.get(&settings).await, 200);
    let k = kinds(&v["problems"]);
    // Set (Cloudflare may still be deploying it), no longer being created.
    assert!(!v["problems"].to_string().contains("is creating"), "{v}");
    // A proxied managed record: the instance is behind Cloudflare now.
    assert!(!k.contains(&"behind_cloudflare_off".to_owned()), "{v}");
    {
        let i = m.inner.lock().unwrap();
        assert_eq!(
            i.fallback.get(&zone).map(String::as_str),
            Some(fallback.as_str())
        );
        let rec = i
            .records
            .values()
            .find(|r| r["name"] == fallback.as_str())
            .unwrap();
        assert_eq!(rec["type"], "CNAME");
        assert_eq!(rec["content"], "shop.example.com");
        assert_eq!(rec["proxied"], true);
        assert!(
            rec["comment"]
                .as_str()
                .unwrap()
                .starts_with("Managed by Kubeify")
        );
    }
    assert_eq!(audited(&db, "custom_hostnames.enable").await, 1);

    // Add a customer domain.
    let h = expect(
        &api.post(&coll, json!({"hostname": "Store.Alice.NET"}))
            .await,
        201,
    );
    let hid = h["id"].as_str().unwrap().to_owned();
    assert_eq!(h["hostname"], "store.alice.net");
    assert_eq!(h["state"], "pending");
    assert_eq!(h["status"], "pending");
    assert_eq!(h["certificate_validation"], "http");
    let recs = h["records"].as_array().unwrap();
    assert_eq!(
        recs[0],
        json!({"type": "CNAME", "name": "store.alice.net", "value": "shop.example.com", "purpose": "routing", "required": true})
    );
    assert!(recs.iter().any(|r| r["purpose"] == "ownership"
        && r["name"] == "_cf-custom-hostname.store.alice.net"
        && r["required"] == false));
    // At Cloudflare: custom origin = the app's domain (its SNI), DV by HTTP.
    let at_cf = m.hostname("store.alice.net").unwrap();
    assert_eq!(at_cf["custom_origin_server"], "shop.example.com");
    assert!(at_cf["custom_origin_sni"].is_null());
    assert_eq!(at_cf["ssl"]["method"], "http");

    // Routing: the app's routers match the customer name; no TLS name.
    let doc = document(&s, node).await;
    assert_eq!(
        customer_hosts(&doc, "shop.example.com"),
        ["store.alice.net"]
    );
    assert!(customer_hosts(&doc, "taken.net").is_empty());
    assert!(!doc.tls_names().contains(&"store.alice.net".to_owned()));
    doc.validate().unwrap();

    // Refusals: duplicates, own zone, wildcards, names routed as domains,
    // and the reverse (a domain on a customer domain).
    expect(
        &api.post(&coll, json!({"hostname": "store.alice.net"}))
            .await,
        409,
    );
    let r = api.post(&coll, json!({"hostname": "x.example.com"})).await;
    assert!(expect(&r, 422).to_string().contains("own_zone"));
    let r = api.post(&coll, json!({"hostname": "*.alice.net"})).await;
    assert!(expect(&r, 422).to_string().contains("wildcard"));
    let r = api.post(&coll, json!({"hostname": "taken.net"})).await;
    assert!(
        expect(&r, 409)
            .to_string()
            .contains("already a regular domain")
    );
    let other = app(&api, &org, "other", node).await;
    let r = api
        .post(
            &format!("/api/v1/resources/{other}/domains"),
            json!({"hostname": "store.alice.net"}),
        )
        .await;
    assert!(expect(&r, 409).to_string().contains("customer domain"));
    // The origin domain cannot go while customer domains use it, nor the
    // connection.
    let doms = expect(
        &api.get(&format!("/api/v1/resources/{res}/domains")).await,
        200,
    );
    let shop_dom = doms["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["hostname"] == "shop.example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &api.delete(&format!("/api/v1/domains/{shop_dom}"), None)
            .await,
        409,
    );
    // Nor may its Cloudflare proxy be switched off (n78 on n79).
    let r = api
        .put(
            &format!("/api/v1/domains/{shop_dom}"),
            json!({"hostname": "shop.example.com", "cloudflare_proxy": "off"}),
        )
        .await;
    assert!(
        expect(&r, 409)
            .to_string()
            .contains("Customer domains point to"),
        "{}",
        r.1
    );
    expect(
        &api.delete(
            &format!("/api/v1/cloudflare-connections/{conn_id}"),
            Some(json!({"confirm": "Acme"})),
        )
        .await,
        409,
    );

    // The app's own token: this resource's customer domains only.
    let token = resource_token(&db, owner.id, &res, &["custom_hostname:manage"]).await;
    let t = TokenApi {
        base: format!("http://{}", s.local_addr()),
        token,
        http: reqwest::Client::new(),
    };
    let (st, list) = t.send(reqwest::Method::GET, &coll, None).await;
    assert_eq!(st, 200, "{list}");
    assert_eq!(list["cname_target"], "shop.example.com");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let (st, b) = t
        .send(
            reqwest::Method::POST,
            &coll,
            Some(json!({"hostname": "shop.bob.net", "certificate_validation": "txt"})),
        )
        .await;
    assert_eq!(st, 201, "{b}");
    let bob = b["id"].as_str().unwrap().to_owned();
    assert!(
        b["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["purpose"] == "certificate" && r["type"] == "TXT" && r["required"] == true)
    );
    // Nothing else: the switch, other resources, their domains, the org.
    for (method, path) in [
        (reqwest::Method::DELETE, settings.clone()),
        (
            reqwest::Method::GET,
            format!("/api/v1/resources/{other}/custom-hostnames"),
        ),
        (
            reqwest::Method::GET,
            format!("/api/v1/resources/{res}/domains"),
        ),
        (reqwest::Method::GET, format!("/api/v1/resources/{other}")),
        (reqwest::Method::GET, format!("/api/v1/orgs/{org}/projects")),
    ] {
        let (st, body) = t.send(method.clone(), &path, None).await;
        assert!(matches!(st, 403 | 404), "{method} {path}: {st} {body}");
    }
    // The cap (3 per resource here).
    expect(
        &api.post(&coll, json!({"hostname": "c.carol.net"})).await,
        201,
    );
    let r = api.post(&coll, json!({"hostname": "d.dave.net"})).await;
    assert!(expect(&r, 409).to_string().contains("reached its limit"));

    // Polling: Cloudflare validates, the certificate is issued.
    m.set_hostname_status("store.alice.net", "active", "active");
    pass(&s).await;
    let v = expect(
        &api.get(&format!("/api/v1/custom-hostnames/{hid}")).await,
        200,
    );
    assert_eq!(v["state"], "active", "{v}");
    assert_eq!(v["ssl_status"], "active");
    assert!(v["activated_at"].is_string());
    // Active: the customer domain is checked end to end (an HTTPS request
    // through Cloudflare reaches Kubeify's route: the zone's Full mode
    // works) and the setup is ready.
    saas::pass(s.state()).await.unwrap();
    saas::pass(s.state()).await.unwrap();
    let v = expect(&api.get(&settings).await, 200);
    assert_eq!(v["status"], "ready", "{v}");
    assert!(m.calls().contains(&"PROBE store.alice.net".to_owned()));
    let v = expect(
        &api.get(&format!("/api/v1/custom-hostnames/{hid}")).await,
        200,
    );
    assert_eq!(v["check"]["result"], "reached", "{v}");
    assert!(v["check"]["verified_at"].is_string());
    assert_eq!(v["ssl_exception"], "none");
    // Cloudflare gives up on another: a notification, once.
    m.set_hostname_status("shop.bob.net", "moved", "pending_validation");
    pass(&s).await;
    pass(&s).await;
    let v = expect(
        &api.get(&format!("/api/v1/custom-hostnames/{bob}")).await,
        200,
    );
    assert_eq!(v["state"], "failed");
    assert_eq!(
        count(&db, "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.custom_hostname_failed'").await,
        1
    );
    // A certificate problem on an active one.
    m.set_hostname_status("store.alice.net", "active", "validation_timed_out");
    pass(&s).await;
    assert_eq!(
        count(&db, "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.custom_hostname_certificate'").await,
        1
    );
    m.set_hostname_status("store.alice.net", "active", "active");
    let (st, v) = t
        .send(
            reqwest::Method::POST,
            &format!("/api/v1/custom-hostnames/{hid}/check"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "active");

    // Removal by the app's token: stops routing at once, gone at
    // Cloudflare after the sync.
    let (st, _) = t
        .send(
            reqwest::Method::DELETE,
            &format!("/api/v1/custom-hostnames/{bob}"),
            None,
        )
        .await;
    assert_eq!(st, 204);
    assert!(
        !customer_hosts(&document(&s, node).await, "shop.example.com")
            .contains(&"shop.bob.net".to_owned())
    );
    assert!(m.hostname("shop.bob.net").is_some());
    pass(&s).await;
    assert!(m.hostname("shop.bob.net").is_none());
    expect(
        &api.get(&format!("/api/v1/custom-hostnames/{bob}")).await,
        404,
    );

    // Switch off: every customer domain goes, then the zone's setup (the
    // fallback origin, then — reconciler — its record).
    expect(&api.delete(&settings, None).await, 204);
    assert!(customer_hosts(&document(&s, node).await, "shop.example.com").is_empty());
    pass(&s).await;
    kubeify_server::cloudflare::dns::pass(s.state())
        .await
        .unwrap();
    {
        let i = m.inner.lock().unwrap();
        assert!(i.custom_hostnames.is_empty());
        assert!(
            !i.fallback.contains_key(&zone),
            "Kubeify's fallback origin is removed"
        );
        assert!(!i.records.values().any(|r| r["name"] == fallback.as_str()));
    }
    assert_eq!(
        count(&db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        0
    );
    // Now the origin domain may go again (not here) and the connection is
    // free.

    // Deleting the app removes its customer domains at Cloudflare.
    expect(
        &api.put(
            &settings,
            json!({"connection_id": conn_id, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    expect(
        &api.post(&coll, json!({"hostname": "store.erin.net"})).await,
        201,
    );
    expect(
        &api.delete(
            &format!("/api/v1/resources/{res}"),
            Some(json!({"confirm": "shop"})),
        )
        .await,
        200,
    );
    pass(&s).await;
    pass(&s).await;
    assert!(m.hostname("store.erin.net").is_none());
    assert_eq!(count(&db, "SELECT count(*) FROM custom_hostnames").await, 0);
    assert_eq!(
        count(&db, "SELECT count(*) FROM customer_domain_settings").await,
        0
    );
    for action in [
        "custom_hostname.create",
        "custom_hostname.delete",
        "custom_hostnames.disable",
        "custom_hostname.failed",
    ] {
        assert!(audited(&db, action).await >= 1, "{action}");
    }
    s.shutdown().await;
}

/// What only the owner can do in Cloudflare is reported with a link;
/// a fallback origin someone else set is used and left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_reports_manual_steps() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", false);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, saas::ROLE).await;
    // The managed DNS reconciler (n78) runs when the test says so.
    let _held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            (
                "KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL",
                &probe_url(&base),
            ),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let conn_id = expect(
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
    let node = add_server(&db, "node-1").await;
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    let settings = format!("/api/v1/resources/{res}/custom-hostnames/settings");
    let body = json!({"connection_id": conn_id, "origin_hostname": "shop.example.com"});

    // Cloudflare for SaaS off: the dashboard link, nothing else touched.
    let v = expect(&api.put(&settings, body.clone()).await, 200);
    assert_eq!(v["status"], "action_required");
    let p = &v["problems"][0];
    assert_eq!(p["kind"], "saas_not_enabled", "{v}");
    assert_eq!(p["blocking"], true);
    assert_eq!(
        p["action_url"],
        "https://dash.cloudflare.com/acc1/example.com/ssl-tls/custom-hostnames"
    );
    assert!(m.inner.lock().unwrap().fallback.is_empty());
    // Cloudflare answers 403 code 1404 ("No quota has been allocated…"):
    // said as SaaS not being enabled, never as a missing permission (live
    // test 2026-12-12, second run).
    let what = p.to_string();
    assert!(!what.contains("lacks the permission"), "{what}");
    let c = expect(
        &api.get(&format!("/api/v1/cloudflare-connections/{conn_id}"))
            .await,
        200,
    );
    let cap = &c["zones"][0]["capabilities"]["custom_hostnames"];
    assert_eq!(cap["grant"], "unavailable", "{c}");
    let detail = cap["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("Cloudflare for SaaS isn't enabled on this zone"),
        "{detail}"
    );
    assert!(!detail.contains("lacks the permission"), "{detail}");

    // Enabled, but the origin has no record yet; a fallback origin exists
    // (set by the owner); SSL mode Flexible.
    m.enable_saas(&zone);
    m.inner
        .lock()
        .unwrap()
        .fallback
        .insert(zone.clone(), "proxy-fallback.example.com".into());
    m.set_setting(&zone, "ssl", json!("flexible"));
    let v = expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert_eq!(v["status"], "action_required");
    let k = kinds(&v["problems"]);
    assert!(k.contains(&"origin_record_missing".to_owned()), "{v}");
    assert!(k.contains(&"ssl_mode".to_owned()), "{v}");
    assert!(!k.iter().any(|k| k.starts_with("fallback")), "{v}");

    // A grey-cloud record: still not usable.
    let cf = Client::new(&base, Some("tok"));
    let rec = cf
        .create_dns_record(
            &zone,
            &NewDnsRecord {
                record_type: "A".into(),
                name: "shop.example.com".into(),
                content: "192.0.2.10".into(),
                ttl: 1,
                proxied: Some(false),
                comment: None,
                tags: vec![],
            },
        )
        .await
        .unwrap();
    let v = expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert!(
        kinds(&v["problems"]).contains(&"origin_not_proxied".to_owned()),
        "{v}"
    );
    cf.patch_dns_record(&zone, &rec.id, &json!({"proxied": true}))
        .await
        .unwrap();
    m.set_setting(&zone, "ssl", json!("strict"));
    let v = expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    // Nothing blocks; not verified end to end yet (no active customer
    // domain to send a request to).
    assert_eq!(v["status"], "unverified", "{v}");
    assert!(
        kinds(&v["problems"]).contains(&"tls_unverified".to_owned()),
        "{v}"
    );

    // Switching off leaves the owner's fallback origin alone.
    expect(&api.delete(&settings, None).await, 204);
    saas::pass(s.state()).await.unwrap();
    assert_eq!(
        m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&zone)
            .map(String::as_str),
        Some("proxy-fallback.example.com")
    );
    // A token without SSL and Certificates → Edit.
    m.token("dns-only", None, &[(&zone, &[Perm::ZoneRead, Perm::Dns])]);
    let c2 = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "dns-only", "name": "dns only"}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = expect(
        &api.put(
            &settings,
            json!({"connection_id": c2, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    assert_eq!(kinds(&v["problems"]), ["token_permission"], "{v}");
    s.shutdown().await;
}

// ======================================================= review round 1

/// A server with an org connection to `example.com` (every permission),
/// an app `shop` whose domain `shop.example.com` has a proxied record the
/// owner made, and customer domains switched on for it.
struct Fixture {
    m: MockCloudflare,
    zone: String,
    db: TestDatabase,
    s: kubeify_server::RunningServer,
    api: Api,
    owner: kubeify_db::tenancy::User,
    org: String,
    conn_id: String,
    node: ServerId,
    res: String,
    marker: String,
    _held: common::HeldRole,
    _held_dns: common::HeldRole,
}

impl Fixture {
    fn settings(&self) -> String {
        format!("/api/v1/resources/{}/custom-hostnames/settings", self.res)
    }

    fn coll(&self) -> String {
        format!("/api/v1/resources/{}/custom-hostnames", self.res)
    }

    /// Custom hostnames of that name at Cloudflare.
    fn at_cf(&self, host: &str) -> Vec<Value> {
        self.m
            .inner
            .lock()
            .unwrap()
            .custom_hostnames
            .values()
            .filter(|h| h["hostname"] == host)
            .cloned()
            .collect()
    }

    async fn rows(&self, host: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM custom_hostnames WHERE hostname = $1")
            .bind(host)
            .fetch_one(&self.db.pool)
            .await
            .unwrap()
    }
}

async fn fixture(env: &[(&str, &str)]) -> Fixture {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", true);
    m.token("tok", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;
    Client::new(&base, Some("tok"))
        .create_dns_record(
            &zone,
            &NewDnsRecord {
                record_type: "A".into(),
                name: "shop.example.com".into(),
                content: "192.0.2.10".into(),
                ttl: 1,
                proxied: Some(true),
                comment: None,
                tags: vec![],
            },
        )
        .await
        .unwrap();
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let held = common::hold_role(&db, saas::ROLE).await;
    let held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let probe = probe_url(&base);
    let mut vars: Vec<(&str, &str)> = vec![
        ("KUBEIFY_CLOUDFLARE_API_URL", &base),
        ("KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL", &probe),
        ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
    ];
    vars.extend_from_slice(env);
    let s = common::start(&db, &vars).await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let conn_id = expect(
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
    let node = add_server(&db, "node-1").await;
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    expect(
        &api.put(
            &format!("/api/v1/resources/{res}/custom-hostnames/settings"),
            json!({"connection_id": conn_id, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    let marker = kubeify_db::cloudflare_dns::instance_marker(&s.state().pool)
        .await
        .unwrap();
    Fixture {
        m,
        zone,
        db,
        s,
        api,
        owner,
        org,
        conn_id,
        node,
        res,
        marker,
        _held: held,
        _held_dns: held_dns,
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Sol S3, Opus L3, H5: a custom hostname Kubeify did not create — found
/// on a duplicate answer or while recovering a create without an answer —
/// is never adopted, changed or removed by itself; Kubeify owns one only by
/// the ID Cloudflare returned to its own create, and its own create whose
/// answer was lost is the owner's call ("This is ours" with the ID shown).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_custom_hostnames_kubeify_created_are_adopted() {
    let fx = fixture(&[]).await;
    let coll = fx.coll();

    // Someone else's, even with the same custom origin: refused, untouched,
    // nothing kept.
    let ext = fx.m.add_custom_hostname(
        &fx.zone,
        "taken.carol.net",
        "shop.example.com",
        "2020-01-01T00:00:00Z",
    );
    let r = fx
        .api
        .post(&coll, json!({"hostname": "taken.carol.net"}))
        .await;
    assert!(
        expect(&r, 409).to_string().contains("Someone else set up"),
        "{}",
        r.1
    );
    let still = fx.at_cf("taken.carol.net");
    assert_eq!(still.len(), 1);
    assert_eq!(still[0]["id"], ext.as_str());
    assert_eq!(fx.rows("taken.carol.net").await, 0);

    // Kubeify's own create whose answer was lost (no retry of a create):
    // kept, and "Check now" finds one under the name — Kubeify's or not,
    // it cannot tell (Sol H5): a conflict showing its ID and settings,
    // never adopted by matching; the owner says it is the app's.
    fx.m.inner.lock().unwrap().lose_create_answers = 1;
    let h = expect(
        &fx.api
            .post(&coll, json!({"hostname": "store.dave.net"}))
            .await,
        202,
    );
    let dave = h["id"].as_str().unwrap().to_owned();
    let h = expect(
        &fx.api
            .post(&format!("/api/v1/custom-hostnames/{dave}/check"), json!({}))
            .await,
        200,
    );
    assert_eq!(h["state"], "conflict", "{h}");
    let cand = &h["conflict"]["candidate"];
    assert_eq!(cand["custom_origin_server"], "shop.example.com", "{h}");
    assert_eq!(cand["certificate_validation"], "http", "{h}");
    assert_eq!(cand["id"], h["conflict"]["cloudflare_id"], "{h}");
    assert!(customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com").is_empty());
    let h = expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{dave}/conflict"),
                json!({"decision": "ours", "cloudflare_id": h["conflict"]["cloudflare_id"]}),
            )
            .await,
        200,
    );
    assert_eq!(h["status"], "pending", "{h}");
    assert_eq!(fx.at_cf("store.dave.net").len(), 1);
    assert_eq!(
        customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com"),
        ["store.dave.net"]
    );

    // Switching off removes Kubeify's, never the other one.
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    assert!(fx.at_cf("store.dave.net").is_empty());
    assert_eq!(fx.at_cf("taken.carol.net").len(), 1);
    fx.s.shutdown().await;
}

/// Sol S6, Opus L3, H5: a create without a clear answer keeps its row (not
/// routed); what the sync job finds under the name then is a `conflict`
/// for the owner (Kubeify owns only what Cloudflare's answer to its own
/// create named) — even when it has exactly Kubeify's settings and was
/// created right after Kubeify asked (another operator's create in that
/// window looks the same). Its removal leaves Cloudflare's object alone
/// until the owner says it is the app's; a removal racing a create still in
/// flight waits for it, then asks the owner too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unclear_creates_are_resolved_by_proof() {
    let fx = fixture(&[("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0")]).await;
    let coll = fx.coll();

    // No retry: the lost answer leaves the row pending, not routed.
    fx.m.inner.lock().unwrap().lose_create_answers = 1;
    let h = expect(
        &fx.api
            .post(&coll, json!({"hostname": "store.erin.net"}))
            .await,
        202,
    );
    let erin = h["id"].as_str().unwrap().to_owned();
    assert_eq!(h["state"], "pending");
    assert!(h["last_error"].is_string(), "{h}");
    assert!(customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com").is_empty());
    // The sync job finds one with Kubeify's very settings, created right
    // after it asked: still only the owner can say it is Kubeify's.
    pass(&fx.s).await;
    let v = expect(
        &fx.api
            .get(&format!("/api/v1/custom-hostnames/{erin}"))
            .await,
        200,
    );
    assert_eq!(v["state"], "conflict", "{v}");
    assert_eq!(v["conflict"]["reason"], "unproven", "{v}");
    assert!(customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com").is_empty());
    let v = expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{erin}/conflict"),
                json!({"decision": "ours", "cloudflare_id": v["conflict"]["cloudflare_id"]}),
            )
            .await,
        200,
    );
    assert_eq!(v["status"], "pending", "{v}");
    assert_eq!(fx.at_cf("store.erin.net").len(), 1);
    assert_eq!(
        customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com"),
        ["store.erin.net"]
    );

    // Another lost answer, but what Cloudflare has under the name is not
    // Kubeify's (made long before Kubeify asked): a conflict, left alone.
    fx.m.inner.lock().unwrap().lose_create_answers = 1;
    let h = expect(
        &fx.api
            .post(&coll, json!({"hostname": "store.frank.net"}))
            .await,
        202,
    );
    let frank = h["id"].as_str().unwrap().to_owned();
    {
        let mut i = fx.m.inner.lock().unwrap();
        for h in i.custom_hostnames.values_mut() {
            if h["hostname"] == "store.frank.net" {
                h["created_at"] = json!("2020-01-01T00:00:00Z");
            }
        }
    }
    pass(&fx.s).await;
    let v = expect(
        &fx.api
            .get(&format!("/api/v1/custom-hostnames/{frank}"))
            .await,
        200,
    );
    assert_eq!(v["state"], "conflict", "{v}");
    assert!(v["errors"].to_string().contains("cannot tell"), "{v}");
    assert_eq!(v["conflict"]["reason"], "unproven", "{v}");
    assert!(
        !customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com")
            .contains(&"store.frank.net".to_owned())
    );
    expect(
        &fx.api
            .delete(&format!("/api/v1/custom-hostnames/{frank}"), None)
            .await,
        204,
    );
    pass(&fx.s).await;
    // Removing a customer domain without Cloudflare's ID that finds one
    // there: left alone and shown to the owner, who says "Not ours".
    assert_eq!(fx.at_cf("store.frank.net").len(), 1, "never removed");
    let v = hostname_view(&fx, &frank).await;
    assert_eq!(v["state"], "deleting", "{v}");
    assert_eq!(v["cleanup"]["blocked"], "unproven", "{v}");
    assert_eq!(v["conflict"]["removal"], true, "{v}");
    expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{frank}/conflict"),
                json!({"decision": "not_ours"}),
            )
            .await,
        204,
    );
    assert_eq!(fx.rows("store.frank.net").await, 0);
    assert_eq!(fx.at_cf("store.frank.net").len(), 1, "never removed");

    // Removed while its create is still under way: the row waits (it is
    // the only record); what appears under the name then — Kubeify's
    // create, or someone else's with the same settings in that window
    // (Sol H5) — is removed only once the owner says it is the app's.
    sqlx::query(
        "INSERT INTO custom_hostnames (id, org_id, resource_id, connection_id, zone_id, hostname,
                                       state, create_requested_at, create_origin)
         VALUES (gen_random_uuid(), $1, $2, $3, $4, 'late.gina.net', 'deleting', now(),
                 'shop.example.com')",
    )
    .bind(fx.org.parse::<uuid::Uuid>().unwrap())
    .bind(fx.res.parse::<uuid::Uuid>().unwrap())
    .bind(fx.conn_id.parse::<uuid::Uuid>().unwrap())
    .bind(&fx.zone)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    pass(&fx.s).await;
    assert_eq!(
        fx.rows("late.gina.net").await,
        1,
        "kept while the create may land"
    );
    let gina_cf = fx.m.add_custom_hostname(
        &fx.zone,
        "late.gina.net",
        "shop.example.com",
        &now_rfc3339(),
    );
    pass(&fx.s).await;
    assert_eq!(fx.rows("late.gina.net").await, 1, "kept for the owner");
    assert_eq!(
        fx.at_cf("late.gina.net").len(),
        1,
        "not removed by matching"
    );
    let gina: String = sqlx::query_scalar(
        "SELECT id::text FROM custom_hostnames WHERE hostname = 'late.gina.net'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    let v = hostname_view(&fx, &gina).await;
    assert_eq!(v["cleanup"]["blocked"], "unproven", "{v}");
    assert_eq!(v["conflict"]["cloudflare_id"], gina_cf.as_str(), "{v}");
    expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{gina}/conflict"),
                json!({"decision": "ours", "cloudflare_id": "someone-else"}),
            )
            .await,
        409,
    );
    expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{gina}/conflict"),
                json!({"decision": "ours", "cloudflare_id": gina_cf}),
            )
            .await,
        200,
    );
    pass(&fx.s).await;
    assert_eq!(fx.rows("late.gina.net").await, 0);
    assert!(fx.at_cf("late.gina.net").is_empty());
    fx.s.shutdown().await;
}

/// Sol S6, Opus L2, L5: the rows of customer domains being removed keep
/// their connection and organization until Cloudflare confirmed; a
/// wildcard of another organization cannot cover a customer domain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleanup_records_outlive_connection_and_org_deletion_attempts() {
    let fx = fixture(&[]).await;
    expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.hank.net"}))
            .await,
        201,
    );
    // While a resource uses it: refused, naming the resource (screen tour
    // 2026-12-12: a bare count with a "Conflict:" prefix).
    let del = format!("/api/v1/cloudflare-connections/{}", fx.conn_id);
    let r = fx.api.delete(&del, Some(json!({"confirm": "Acme"}))).await;
    expect(&r, 409);
    assert_eq!(r.1["reason"], "customer_domains_in_use", "{}", r.1);
    assert_eq!(r.1["resources"][0]["id"], fx.res.as_str(), "{}", r.1);
    let name = r.1["resources"][0]["name"].as_str().unwrap().to_owned();
    let detail = r.1["detail"].as_str().unwrap();
    assert!(
        detail.contains(&name) && detail.starts_with("Customer domains use this connection"),
        "{detail}"
    );
    // Switched off: removal is queued; the connection stays until it ran.
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    let r = fx.api.delete(&del, Some(json!({"confirm": "Acme"}))).await;
    assert!(
        expect(&r, 409).to_string().contains("being removed"),
        "{}",
        r.1
    );
    assert_eq!(r.1["reason"], "customer_domains_remain", "{}", r.1);
    // Not even "disconnect anyway" leaves billed custom hostnames at
    // Cloudflare without a record (merge of n78's `leave_at_cloudflare`).
    let r = fx
        .api
        .delete(
            &del,
            Some(json!({"confirm": "Acme", "leave_at_cloudflare": true})),
        )
        .await;
    expect(&r, 409);
    assert_eq!(r.1["reason"], "customer_domains_remain", "{}", r.1);
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert!(fx.at_cf("store.hank.net").is_empty());
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        0
    );

    // A second organization with its own connection and customer domain.
    let bravo = expect(
        &fx.api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let bravo_id = bravo["id"].as_str().unwrap().to_owned();
    let bravo_slug = bravo["slug"].as_str().unwrap().to_owned();
    let bconn = expect(
        &fx.api
            .post(
                &format!("/api/v1/orgs/{bravo_id}/cloudflare-connections"),
                json!({"api_token": "tok", "name": "bravo"}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bres = app(&fx.api, &bravo_id, "store", fx.node).await;
    let pid: String = sqlx::query_scalar(
        "SELECT en.project_id::text FROM resources r JOIN environments en ON en.id = r.environment_id
         WHERE r.id = $1",
    )
    .bind(bres.parse::<uuid::Uuid>().unwrap())
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{bres}/domains"),
                json!({"hostname": "store.example.com"}),
            )
            .await,
        201,
    );
    expect(
        &fx.api
            .put(
                &format!("/api/v1/resources/{bres}/custom-hostnames/settings"),
                json!({"connection_id": bconn, "origin_hostname": "store.example.com"}),
            )
            .await,
        200,
    );
    expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{bres}/custom-hostnames"),
                json!({"hostname": "shop.ivy.net"}),
            )
            .await,
        201,
    );
    // Opus L5: Acme's wildcard would cover Bravo's customer domain.
    let r = fx
        .api
        .post(
            &format!("/api/v1/resources/{}/domains", fx.res),
            json!({"hostname": "*.ivy.net"}),
        )
        .await;
    assert!(
        expect(&r, 409).to_string().contains("customer domain"),
        "{}",
        r.1
    );

    // Bravo's project goes; the org cannot go before its customer domain
    // is removed at Cloudflare.
    expect(
        &fx.api
            .delete(
                &format!("/api/v1/projects/{pid}"),
                Some(json!({"confirm": "store"})),
            )
            .await,
        200,
    );
    let org_del = format!("/api/v1/orgs/{bravo_id}");
    let r = fx
        .api
        .delete(&org_del, Some(json!({"confirm": bravo_slug})))
        .await;
    expect(&r, 409);
    // One refusal for everything Kubeify still keeps at Cloudflare for
    // the org (n78's records, rules and certificates; n79's customer
    // domains), the detail naming which: a customer domain still being
    // removed is never left (`customer_domains_remain`).
    assert_eq!(r.1["reason"], "customer_domains_remain", "{}", r.1);
    assert!(
        r.1.to_string()
            .contains("customer domains still being removed (1)"),
        "{}",
        r.1
    );
    assert_eq!(fx.at_cf("shop.ivy.net").len(), 1);
    pass(&fx.s).await;
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert!(fx.at_cf("shop.ivy.net").is_empty());
    expect(
        &fx.api
            .delete(&org_del, Some(json!({"confirm": bravo_slug})))
            .await,
        204,
    );
    // And Acme's customer domains no longer hold its connection. Nothing of
    // n78's holds it either: the app's own domain is in conflict
    // (someone else's record at the name), so Kubeify never wrote its SSL
    // rule or origin-pull association there (review round 2, Sol R2-3:
    // authority before policy).
    assert!(
        fx.m.phase_rules(&fx.zone, "http_config_settings")
            .iter()
            .all(|r| !r["expression"]
                .as_str()
                .unwrap_or("")
                .contains("shop.example.com")),
        "no SSL rule over a name in conflict"
    );
    assert_eq!(
        count(
            &fx.db,
            "SELECT count(*) FROM cloudflare_dns_names WHERE hostname = 'shop.example.com' AND authority"
        )
        .await,
        0
    );
    expect(
        &fx.api.delete(&del, Some(json!({"confirm": "Acme"}))).await,
        204,
    );
    let _ = &fx.owner;
    fx.s.shutdown().await;
}

/// Makes every active customer domain's end-to-end check due now.
async fn probes_due(fx: &Fixture) {
    sqlx::query("UPDATE custom_hostnames SET probe_next_at = now() - interval '1 second' WHERE state = 'active'")
        .execute(&fx.db.pool)
        .await
        .unwrap();
}

/// Moves the first Cloudflare 526 of each run 11 minutes back (the second
/// one then counts).
async fn age_526(fx: &Fixture) {
    sqlx::query(
        "UPDATE custom_hostnames SET strict_526_at = strict_526_at - interval '11 minutes'
         WHERE strict_526_at IS NOT NULL",
    )
    .execute(&fx.db.pool)
    .await
    .unwrap();
}

async fn hostname_view(fx: &Fixture, id: &str) -> Value {
    expect(
        &fx.api.get(&format!("/api/v1/custom-hostnames/{id}")).await,
        200,
    )
}

/// Decision O of review round 2 (Opus M-a, Sol R2-10; was decision 10 of
/// round 1): a customer domain is verified only by Kubeify's own proof
/// through Cloudflare; Cloudflare's own structured 526 on two checks at
/// least 10 minutes apart gets this installation's `ssl: full` rule for
/// *that* customer domain only, through its connection — the zone's mode,
/// the owner's rules, another installation's rules and the other customer
/// domains untouched — once, with a notification; the owner can remove the
/// exception (not added again by itself); switching off removes the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_526_gets_a_scoped_ssl_full_rule() {
    let fx = fixture(&[]).await;
    fx.m.set_origin(&format!("http://{}", fx.s.local_addr()));
    fx.m.set_setting(&fx.zone, "ssl", json!("strict"));
    fx.m.inner.lock().unwrap().strict_checks_host = true;
    let owner_rule = json!({"ref": "owner_rule", "expression": "(http.host eq \"blog.example.com\")",
                            "action": "set_config", "action_parameters": {"ssl": "flexible"}, "enabled": true});
    let other_instance = json!({"ref": "kubeify_saas_full_deadbeef00_0", "expression": "(http.host in {\"other.net\"})",
                                "action": "set_config", "action_parameters": {"ssl": "full"}, "enabled": true});
    // The owner already sets Full for one customer domain: it works under
    // strict and never needs Kubeify's exception.
    let owner_full = json!({"ref": "owner_full", "expression": "(http.host in {\"store.kate.net\"})",
                            "action": "set_config", "action_parameters": {"ssl": "full"}, "enabled": true});
    fx.m.add_foreign_rule(&fx.zone, "http_config_settings", owner_rule);
    fx.m.add_foreign_rule(&fx.zone, "http_config_settings", other_instance);
    fx.m.add_foreign_rule(&fx.zone, "http_config_settings", owner_full);
    let conn8 = fx.conn_id.replace('-', "")[24..].to_owned();
    let ours = format!("kubeify_saas_full_{}_{conn8}_0", fx.marker);
    let rules = || fx.m.phase_rules(&fx.zone, "http_config_settings");
    let foreign_intact = |rs: &[Value]| {
        rs.iter().any(|r| {
            r["ref"] == "owner_rule"
                && r["expression"] == "(http.host eq \"blog.example.com\")"
                && r["action_parameters"]["ssl"] == "flexible"
        }) && rs.iter().any(|r| {
            r["ref"] == "kubeify_saas_full_deadbeef00_0"
                && r["expression"] == "(http.host in {\"other.net\"})"
        })
    };
    let notified = || async {
        count(&fx.db, "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.custom_hostnames_ssl_full'").await
    };

    let jack = expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.jack.net"}))
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let kate = expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.kate.net"}))
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = expect(&fx.api.get(&fx.settings()).await, 200);
    assert_eq!(v["status"], "unverified", "{v}");
    fx.m.set_hostname_status("store.jack.net", "active", "active");
    fx.m.set_hostname_status("store.kate.net", "active", "active");
    // Active: each is checked. Jack: Cloudflare's own 526, once — nothing
    // relaxed yet (a transient cause would heal). Kate: Kubeify's proof.
    pass(&fx.s).await;
    let j = hostname_view(&fx, &jack).await;
    assert_eq!(j["check"]["result"], "cloudflare_526", "{j}");
    assert_eq!(j["ssl_exception"], "none", "{j}");
    assert!(!rules().iter().any(|r| r["ref"] == ours.as_str()));
    let k = hostname_view(&fx, &kate).await;
    assert_eq!(k["check"]["result"], "reached", "{k}");
    assert_eq!(notified().await, 0);
    // Checked again within 10 minutes: still nothing.
    probes_due(&fx).await;
    pass(&fx.s).await;
    assert!(!rules().iter().any(|r| r["ref"] == ours.as_str()));
    // At least 10 minutes after the first: the exception, for Jack only.
    age_526(&fx).await;
    probes_due(&fx).await;
    pass(&fx.s).await;
    let j = hostname_view(&fx, &jack).await;
    assert_eq!(j["ssl_exception"], "on", "{j}");
    assert_eq!(hostname_view(&fx, &kate).await["ssl_exception"], "none");
    let rs = rules();
    let r = rs.iter().find(|r| r["ref"] == ours.as_str()).unwrap();
    assert_eq!(r["expression"], "(http.host in {\"store.jack.net\"})");
    assert_eq!(r["action_parameters"], json!({"ssl": "full"}));
    assert!(foreign_intact(&rs), "{rs:?}");
    assert_eq!(fx.m.setting(&fx.zone, "ssl"), json!("strict"));
    assert_eq!(notified().await, 1);
    assert_eq!(audited(&fx.db, "custom_hostname.ssl_exception").await, 1);
    // With the rule, Jack's next check reaches Kubeify: ready.
    probes_due(&fx).await;
    pass(&fx.s).await;
    pass(&fx.s).await;
    assert_eq!(
        hostname_view(&fx, &jack).await["check"]["result"],
        "reached"
    );
    let v = expect(&fx.api.get(&fx.settings()).await, 200);
    assert_eq!(v["status"], "ready", "{v}");
    let p = v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["kind"] == "ssl_full_rule")
        .cloned()
        .unwrap_or_else(|| panic!("{v}"));
    assert!(
        p["message"].as_str().unwrap().contains("store.jack.net"),
        "{p}"
    );
    assert!(
        !p["message"].as_str().unwrap().contains("store.kate.net"),
        "{p}"
    );

    // A later rule of the owner setting Full (strict) for Jack would decide
    // again (Configuration Rules: a later setting wins): Kubeify's rule
    // moves behind it — only its position changing; then nothing moves any
    // more (another installation's rules never move it).
    let late = json!({"ref": "owner_late", "expression": "(http.host in {\"store.jack.net\"})",
                      "action": "set_config", "action_parameters": {"ssl": "strict"}, "enabled": true});
    fx.m.add_foreign_rule(&fx.zone, "http_config_settings", late);
    // Jack's next check gets Cloudflare's 526 again with the exception
    // on: the rules are read again and moved.
    probes_due(&fx).await;
    pass(&fx.s).await;
    let rs = rules();
    let at = |prefix: &str| {
        rs.iter()
            .rposition(|r| r["ref"].as_str().is_some_and(|x| x.starts_with(prefix)))
    };
    let full_at = at(&ours).unwrap();
    assert!(full_at > at("owner_late").unwrap(), "{rs:?}");
    assert!(foreign_intact(&rs), "{rs:?}");
    let rule_writes = || {
        fx.m.calls()
            .iter()
            .filter(|c| (c.starts_with("PATCH") || c.starts_with("POST")) && c.contains("/rules"))
            .count()
    };
    let before = rule_writes();
    for _ in 0..2 {
        probes_due(&fx).await;
        pass(&fx.s).await;
    }
    assert_eq!(rule_writes(), before, "{:?}", fx.m.calls());

    // The owner removes Jack's exception: the rule goes, and it is not
    // added again by itself — Cloudflare's 526 is then reported.
    let v = expect(
        &fx.api
            .delete(
                &format!("/api/v1/custom-hostnames/{jack}/ssl-exception"),
                None,
            )
            .await,
        200,
    );
    assert_eq!(v["ssl_exception"], "declined", "{v}");
    pass(&fx.s).await;
    assert!(
        !rules().iter().any(|r| r["ref"] == ours.as_str()),
        "{:?}",
        rules()
    );
    for _ in 0..2 {
        age_526(&fx).await;
        probes_due(&fx).await;
        pass(&fx.s).await;
    }
    let j = hostname_view(&fx, &jack).await;
    assert_eq!(j["ssl_exception"], "declined", "{j}");
    assert_eq!(j["check"]["result"], "cloudflare_526", "{j}");
    assert!(!rules().iter().any(|r| r["ref"] == ours.as_str()));
    // Allowed again (domain:manage): back.
    expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{jack}/ssl-exception"),
                json!({}),
            )
            .await,
        200,
    );
    pass(&fx.s).await;
    assert!(rules().iter().any(|r| r["ref"] == ours.as_str()));

    // Off: Kubeify's rule goes, everything else stays.
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    pass(&fx.s).await;
    let rs = rules();
    assert!(!rs.iter().any(|r| r["ref"] == ours.as_str()), "{rs:?}");
    assert!(foreign_intact(&rs), "{rs:?}");
    assert_eq!(fx.m.setting(&fx.zone, "ssl"), json!("strict"));
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM custom_hostname_full_rules").await,
        0
    );
    assert!(
        !fx.m
            .calls()
            .iter()
            .any(|c| c.starts_with("PATCH") && c.ends_with("/settings/ssl"))
    );
    fx.s.shutdown().await;
}

/// Decision O: without Config Rules → Edit, the exception is a blocking
/// problem naming the permission; nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_526_without_rule_permission_is_reported() {
    let fx = fixture(&[]).await;
    fx.m.set_origin(&format!("http://{}", fx.s.local_addr()));
    fx.m.set_setting(&fx.zone, "ssl", json!("strict"));
    fx.m.inner.lock().unwrap().strict_checks_host = true;
    let zone = fx.zone.clone();
    fx.m.edit_token("tok", |t| {
        if let Some(p) = t.perms.get_mut(&zone) {
            p.remove(&Perm::ConfigRules);
        }
    });
    expect(
        &fx.api
            .post(
                &format!("/api/v1/cloudflare-connections/{}/check", fx.conn_id),
                json!({}),
            )
            .await,
        200,
    );
    expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.liam.net"}))
            .await,
        201,
    );
    fx.m.set_hostname_status("store.liam.net", "active", "active");
    pass(&fx.s).await;
    age_526(&fx).await;
    probes_due(&fx).await;
    pass(&fx.s).await;
    pass(&fx.s).await;
    let v = expect(&fx.api.get(&fx.settings()).await, 200);
    assert_eq!(v["status"], "action_required", "{v}");
    let p = v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["kind"] == "ssl_full_rule")
        .cloned()
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(p["blocking"], true);
    assert!(
        p["message"].as_str().unwrap().contains("Config Rules"),
        "{p}"
    );
    assert!(
        fx.m.phase_rules(&fx.zone, "http_config_settings")
            .is_empty(),
        "nothing written"
    );
    assert_eq!(fx.m.setting(&fx.zone, "ssl"), json!("strict"));
    fx.s.shutdown().await;
}

/// Decision O (Opus M-a, Sol R2-10): only Kubeify's own proof verifies a
/// customer domain (any other answer through Cloudflare — a cache, a WAF,
/// another origin — does not), and an application's own 526 is not
/// Cloudflare's: nothing is relaxed for it. The proof route answers only
/// customer domains Kubeify has, never cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_to_end_check_needs_kubeifys_proof() {
    let fx = fixture(&[]).await;
    let mumu = expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.mumu.net"}))
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    fx.m.set_hostname_status("store.mumu.net", "active", "active");
    // Cloudflare answers 200, but not with Kubeify's proof.
    pass(&fx.s).await;
    pass(&fx.s).await;
    let h = hostname_view(&fx, &mumu).await;
    assert_eq!(h["check"]["result"], "edge_error", "{h}");
    assert!(h["check"]["verified_at"].is_null(), "{h}");
    let v = expect(&fx.api.get(&fx.settings()).await, 200);
    assert_eq!(v["status"], "unverified", "{v}");
    // The app's own 526 (through Cloudflare, but not its structured
    // error): never the exception.
    fx.m.inner
        .lock()
        .unwrap()
        .app_526
        .insert("store.mumu.net".into());
    for _ in 0..3 {
        age_526(&fx).await;
        probes_due(&fx).await;
        pass(&fx.s).await;
    }
    let h = hostname_view(&fx, &mumu).await;
    assert_eq!(h["ssl_exception"], "none", "{h}");
    assert_eq!(h["check"]["result"], "edge_error", "{h}");
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM custom_hostname_full_rules").await,
        0
    );
    // Kubeify's route answers: verified.
    fx.m.inner.lock().unwrap().app_526.clear();
    fx.m.set_origin(&format!("http://{}", fx.s.local_addr()));
    probes_due(&fx).await;
    pass(&fx.s).await;
    pass(&fx.s).await;
    let h = hostname_view(&fx, &mumu).await;
    assert_eq!(h["check"]["result"], "reached", "{h}");
    let v = expect(&fx.api.get(&fx.settings()).await, 200);
    assert_eq!(v["status"], "ready", "{v}");
    // The proof route: only customer domains Kubeify has, never cached.
    let http = reqwest::Client::new();
    let url = format!(
        "http://{}/.well-known/kubeify-origin-check/00112233445566778899aabbccddeeff",
        fx.s.local_addr()
    );
    let r = http
        .get(&url)
        .header("host", "store.mumu.net")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let key = kubeify_db::custom_hostnames::probe_key(&fx.db.pool)
        .await
        .unwrap();
    assert_eq!(
        r.text().await.unwrap(),
        saas::origin_check_answer(&key, "store.mumu.net", "00112233445566778899aabbccddeeff")
    );
    let r = http
        .get(&url)
        .header("host", "unknown.example.org")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = http
        .get(format!(
            "http://{}/.well-known/kubeify-origin-check/nope",
            fx.s.local_addr()
        ))
        .header("host", "store.mumu.net")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    fx.s.shutdown().await;
}

/// Opus H1, Sol S3: the fallback origin of another Kubeify installation (its
/// own marker) or one naming this installation's label over a record Kubeify did
/// not create is someone else's: used, never removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_origins_of_others_are_left_alone() {
    let fx = fixture(&[]).await;
    let ours = saas::fallback_name(&fx.marker, "example.com");
    assert!(ours.starts_with("kubeify-saas-fallback-") && ours.contains(&fx.marker));
    // Switch off first (the fixture's switch-on set Kubeify's own).
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert!(!fx.m.inner.lock().unwrap().fallback.contains_key(&fx.zone));

    // Another instance's fallback origin.
    let other = "kubeify-saas-fallback-deadbeef00.example.com";
    fx.m.add_record(&fx.zone, "CNAME", other, "shop.example.com");
    fx.m.inner
        .lock()
        .unwrap()
        .fallback
        .insert(fx.zone.clone(), other.into());
    let body = json!({"connection_id": fx.conn_id, "origin_hostname": "shop.example.com"});
    let v = expect(&fx.api.put(&fx.settings(), body.clone()).await, 200);
    assert!(!v["problems"].to_string().contains("fallback"), "{v}");
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert!(
        fx.m.records_named(&ours).is_empty(),
        "no record of Kubeify's needed"
    );
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    assert_eq!(
        fx.m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&fx.zone)
            .map(String::as_str),
        Some(other)
    );

    // This instance's label, but the record there is the owner's.
    fx.m.add_record(&fx.zone, "CNAME", &ours, "shop.example.com");
    fx.m.inner
        .lock()
        .unwrap()
        .fallback
        .insert(fx.zone.clone(), ours.clone());
    expect(&fx.api.put(&fx.settings(), body).await, 200);
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert_eq!(
        fx.m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&fx.zone)
            .map(String::as_str),
        Some(ours.as_str())
    );
    assert_eq!(fx.m.records_named(&ours).len(), 1);
    fx.s.shutdown().await;
}

/// Decision 11: on a single-organization instance whose only connection is
/// the instance's, the organization's members (not instance admins) may
/// switch customer domains on through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_org_members_use_the_instance_connection() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", true);
    m.token("inst", None, &[(&zone, &ALL_PERMS)]);
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, saas::ROLE).await;
    let _held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let probe = probe_url(&base);
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL", &probe),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let conn = expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst"}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let node = add_server(&db, "node-1").await;
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    let maint = common::user(&db, "maint@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": maint.id,
               "role_id": kubeify_core::authz::BuiltinRole::Maintainer.id().to_string()}),
    )
    .await;
    let mapi = api.with_user_id(&maint.id.to_string());
    let settings = format!("/api/v1/resources/{res}/custom-hostnames/settings");
    let v = expect(&mapi.get(&settings).await, 200);
    let cands = v["candidates"].as_array().unwrap();
    assert_eq!(cands.len(), 1, "{v}");
    assert_eq!(cands[0]["connection_id"], conn.as_str());
    let v = expect(
        &mapi
            .put(
                &settings,
                json!({"connection_id": conn, "origin_hostname": "shop.example.com"}),
            )
            .await,
        200,
    );
    assert_eq!(v["enabled"], true, "{v}");
    let coll = format!("/api/v1/resources/{res}/custom-hostnames");
    expect(
        &mapi
            .post(&coll, json!({"hostname": "store.nina.net"}))
            .await,
        201,
    );
    // With a second organization, the instance's token is an admin's again
    // (Sol R2-5): no new customer domains through it — the existing one
    // keeps working and is still removed through it.
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let r = mapi
        .post(&coll, json!({"hostname": "store.otto.net"}))
        .await;
    expect(&r, 409);
    assert_eq!(r.1["reason"], "connection_not_eligible", "{}", r.1);
    assert!(m.hostname("store.otto.net").is_none());
    let v = expect(
        &mapi.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert!(
        kinds(&v["problems"]).contains(&"connection_not_eligible".to_owned()),
        "{v}"
    );
    assert!(m.hostname("store.nina.net").is_some());
    expect(&mapi.delete(&settings, None).await, 204);
    saas::pass(s.state()).await.unwrap();
    assert!(
        m.hostname("store.nina.net").is_none(),
        "cleanup keeps its authority"
    );
    let v = expect(&mapi.get(&settings).await, 200);
    assert!(v["candidates"].as_array().unwrap().is_empty(), "{v}");
    let r = mapi
        .put(
            &settings,
            json!({"connection_id": conn, "origin_hostname": "shop.example.com"}),
        )
        .await;
    expect(&r, 422);
    // An instance admin choosing it delegates it explicitly: allowed.
    let v = expect(
        &api.put(
            &settings,
            json!({"connection_id": conn, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    assert!(
        !kinds(&v["problems"]).contains(&"connection_not_eligible".to_owned()),
        "{v}"
    );
    expect(
        &mapi
            .post(&coll, json!({"hostname": "store.otto.net"}))
            .await,
        201,
    );
    s.shutdown().await;
}

// ======================================================= review round 2

/// Sol R2-4 / S6, decision M, H5: Kubeify looks the name up before it
/// asks; one there first is someone else's (refused, untouched). After an
/// unclear create anything found under the name is a conflict the owner
/// resolves ("This is ours" with the ID shown, or "Not ours"), audited.
/// One operation per customer domain at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ownership_by_pre_check_window_and_owner_choice() {
    let fx = fixture(&[("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0")]).await;
    let coll = fx.coll();
    // Created a minute before Kubeify asks, with Kubeify's very settings:
    // round 1 adopted it on a duplicate answer; now the pre-check finds it.
    let ext = fx.m.add_custom_hostname(
        &fx.zone,
        "early.olga.net",
        "shop.example.com",
        &(time::OffsetDateTime::now_utc() - time::Duration::minutes(1))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    );
    let posts = |m: &MockCloudflare| {
        m.calls()
            .iter()
            .filter(|c| c.starts_with("POST") && c.ends_with("/custom_hostnames"))
            .count()
    };
    let posts_before = posts(&fx.m);
    let r = fx
        .api
        .post(&coll, json!({"hostname": "early.olga.net"}))
        .await;
    assert!(
        expect(&r, 409).to_string().contains("Someone else set up"),
        "{}",
        r.1
    );
    assert_eq!(fx.at_cf("early.olga.net")[0]["id"], ext.as_str());
    assert_eq!(fx.rows("early.olga.net").await, 0);
    // No create was even sent for it.
    assert_eq!(posts_before, posts(&fx.m), "{:?}", fx.m.calls());

    // An unclear create; what Cloudflare then has lacks a setting Kubeify
    // sends (no proof): a conflict, shown with its ID.
    fx.m.inner.lock().unwrap().lose_create_answers = 1;
    let h = expect(
        &fx.api
            .post(&coll, json!({"hostname": "store.pia.net"}))
            .await,
        202,
    );
    let pia = h["id"].as_str().unwrap().to_owned();
    let cf_id = {
        let mut i = fx.m.inner.lock().unwrap();
        let h = i
            .custom_hostnames
            .values_mut()
            .find(|h| h["hostname"] == "store.pia.net")
            .unwrap();
        h["ssl"].as_object_mut().unwrap().remove("settings");
        h["id"].as_str().unwrap().to_owned()
    };
    pass(&fx.s).await;
    let v = hostname_view(&fx, &pia).await;
    assert_eq!(v["state"], "conflict", "{v}");
    assert_eq!(v["conflict"]["reason"], "unproven", "{v}");
    assert_eq!(v["conflict"]["cloudflare_id"], cf_id.as_str(), "{v}");
    assert!(
        !customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com")
            .contains(&"store.pia.net".to_owned())
    );
    // "This is ours" needs the ID shown.
    let res_url = format!("/api/v1/custom-hostnames/{pia}/conflict");
    expect(
        &fx.api.post(&res_url, json!({"decision": "ours"})).await,
        422,
    );
    expect(
        &fx.api
            .post(
                &res_url,
                json!({"decision": "ours", "cloudflare_id": "other"}),
            )
            .await,
        409,
    );
    let v = expect(
        &fx.api
            .post(
                &res_url,
                json!({"decision": "ours", "cloudflare_id": cf_id}),
            )
            .await,
        200,
    );
    assert_eq!(v["state"], "pending", "{v}");
    assert!(v["conflict"].is_null(), "{v}");
    assert_eq!(audited(&fx.db, "custom_hostname.adopt").await, 1);
    assert!(
        customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com")
            .contains(&"store.pia.net".to_owned())
    );

    // Another unclear create, found created long after the request's
    // answer (outside the window): a conflict; "Not ours" forgets it here,
    // Cloudflare's object untouched.
    fx.m.inner.lock().unwrap().lose_create_answers = 1;
    let h = expect(
        &fx.api
            .post(&coll, json!({"hostname": "store.quinn.net"}))
            .await,
        202,
    );
    let quinn = h["id"].as_str().unwrap().to_owned();
    {
        let mut i = fx.m.inner.lock().unwrap();
        for h in i.custom_hostnames.values_mut() {
            if h["hostname"] == "store.quinn.net" {
                h["created_at"] = json!(
                    (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap()
                );
            }
        }
    }
    pass(&fx.s).await;
    assert_eq!(hostname_view(&fx, &quinn).await["state"], "conflict");
    expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{quinn}/conflict"),
                json!({"decision": "not_ours"}),
            )
            .await,
        204,
    );
    assert_eq!(fx.rows("store.quinn.net").await, 0);
    assert_eq!(fx.at_cf("store.quinn.net").len(), 1, "never removed");
    assert_eq!(audited(&fx.db, "custom_hostname.forget").await, 1);

    // One operation at a time: while another holds a row's lease (the
    // API's create), the sync job neither polls nor creates it.
    fx.m.inner.lock().unwrap().lose_create_answers = 1;
    let h = expect(
        &fx.api
            .post(&coll, json!({"hostname": "store.rosa.net"}))
            .await,
        202,
    );
    let rosa = h["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE custom_hostnames SET op_token = gen_random_uuid(), op_until = now() + interval '1 minute'
         WHERE id = $1::uuid",
    )
    .bind(&rosa)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    let posts = || {
        fx.m.calls()
            .iter()
            .filter(|c| c.starts_with("POST") && c.ends_with("/custom_hostnames"))
            .count()
    };
    let before = posts();
    pass(&fx.s).await;
    assert_eq!(posts(), before);
    let v = hostname_view(&fx, &rosa).await;
    assert!(v["last_error"].is_string(), "not polled while held: {v}");
    assert!(
        !customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com")
            .contains(&"store.rosa.net".to_owned())
    );
    // Once the lease ends, the sync job looks: a conflict for the owner
    // (Sol H5: never adopted by matching).
    sqlx::query(
        "UPDATE custom_hostnames SET op_until = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(&rosa)
    .execute(&fx.db.pool)
    .await
    .unwrap();
    pass(&fx.s).await;
    let v = hostname_view(&fx, &rosa).await;
    assert_eq!(v["state"], "conflict", "{v}");
    assert_eq!(v["conflict"]["reason"], "unproven", "{v}");
    assert_eq!(fx.at_cf("store.rosa.net").len(), 1);
    fx.s.shutdown().await;
}

/// Decision M: a fallback origin is Kubeify's only when Kubeify recorded
/// setting it while none was set — never inferred from its name or the
/// records there; decision N: the zone's setup is written only through
/// the connection holding it, and `ssl: full` rules only through the
/// connection serving each customer domain's organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zone_setup_and_rules_stay_with_their_connection() {
    let fx = fixture(&[]).await;
    fx.m.set_origin(&format!("http://{}", fx.s.local_addr()));
    let ours = saas::fallback_name(&fx.marker, "example.com");
    // The fixture's switch-on: the reconciler's record, then the setting.
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    saas::pass(fx.s.state()).await.unwrap();
    assert_eq!(
        fx.m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&fx.zone)
            .map(String::as_str),
        Some(ours.as_str())
    );
    let set: bool = sqlx::query_scalar("SELECT fallback_set FROM cloudflare_saas_zones")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    assert!(set, "recorded as Kubeify's: it set it while none was set");
    // The owner replaces it, then puts Kubeify's name back by hand: no
    // longer Kubeify's (never inferred from the name).
    fx.m.inner
        .lock()
        .unwrap()
        .fallback
        .insert(fx.zone.clone(), "own.example.com".into());
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    fx.m.inner
        .lock()
        .unwrap()
        .fallback
        .insert(fx.zone.clone(), ours.clone());
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    let set: bool = sqlx::query_scalar("SELECT fallback_set FROM cloudflare_saas_zones")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    assert!(!set);

    // A second organization's connection to the same zone and its app.
    fx.m.token("tok-b", None, &[(&fx.zone, &ALL_PERMS)]);
    let bravo = expect(
        &fx.api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let bravo_id = bravo["id"].as_str().unwrap().to_owned();
    let bconn = expect(
        &fx.api
            .post(
                &format!("/api/v1/orgs/{bravo_id}/cloudflare-connections"),
                json!({"api_token": "tok-b", "name": "bravo", "manage_dns": false}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bres = app(&fx.api, &bravo_id, "store", fx.node).await;
    expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{bres}/domains"),
                json!({"hostname": "store.example.com"}),
            )
            .await,
        201,
    );
    fx.m.add_record(&fx.zone, "A", "store.example.com", "192.0.2.11");
    {
        let mut i = fx.m.inner.lock().unwrap();
        for r in i.records.values_mut() {
            if r["name"] == "store.example.com" {
                r["proxied"] = json!(true);
            }
        }
    }
    // Cloudflare's fallback origin gone: Bravo's setup check never sets
    // one through its connection — the zone's setup is Acme's.
    fx.m.inner.lock().unwrap().fallback.remove(&fx.zone);
    let before = fx.m.calls().len();
    expect(
        &fx.api
            .put(
                &format!("/api/v1/resources/{bres}/custom-hostnames/settings"),
                json!({"connection_id": bconn, "origin_hostname": "store.example.com"}),
            )
            .await,
        200,
    );
    assert!(
        !fx.m.calls()[before..]
            .iter()
            .any(|c| c.starts_with("PUT") && c.ends_with("/fallback_origin")),
        "{:?}",
        &fx.m.calls()[before..]
    );
    let holder: uuid::Uuid = sqlx::query_scalar("SELECT connection_id FROM cloudflare_saas_zones")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    assert_eq!(holder.to_string(), fx.conn_id);

    // Bravo's customer domain gets the exception: its rule goes through
    // Bravo's connection (its ref), never Acme's.
    fx.m.set_setting(&fx.zone, "ssl", json!("strict"));
    fx.m.inner.lock().unwrap().strict_checks_host = true;
    expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{bres}/custom-hostnames"),
                json!({"hostname": "shop.sam.net"}),
            )
            .await,
        201,
    );
    fx.m.set_hostname_status("shop.sam.net", "active", "active");
    pass(&fx.s).await;
    age_526(&fx).await;
    probes_due(&fx).await;
    pass(&fx.s).await;
    let rs = fx.m.phase_rules(&fx.zone, "http_config_settings");
    let bref = format!(
        "kubeify_saas_full_{}_{}_0",
        fx.marker,
        &bconn.replace('-', "")[24..]
    );
    let aref = format!(
        "kubeify_saas_full_{}_{}_",
        fx.marker,
        &fx.conn_id.replace('-', "")[24..]
    );
    let r = rs
        .iter()
        .find(|r| r["ref"] == bref.as_str())
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(r["expression"], "(http.host in {\"shop.sam.net\"})");
    assert!(
        !rs.iter()
            .any(|r| r["ref"].as_str().is_some_and(|x| x.starts_with(&aref))),
        "{rs:?}"
    );
    let rows: Vec<(uuid::Uuid,)> =
        sqlx::query_as("SELECT connection_id FROM custom_hostname_full_rules")
            .fetch_all(&fx.db.pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.to_string(), bconn);
    fx.s.shutdown().await;
}

/// Opus M-c, decision P: a removal that cannot succeed (the token refused,
/// the zone gone) keeps its record — never silently dropped — and then
/// lets the owner delete the connection or organization with
/// `leave_at_cloudflare`, listing what stays at Cloudflare in the audit
/// log; a removal that may still succeed never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stuck_cleanup_can_be_left_explicitly() {
    let fx = fixture(&[]).await;
    expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.tara.net"}))
            .await,
        201,
    );
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    let del = format!("/api/v1/cloudflare-connections/{}", fx.conn_id);
    // The token is revoked: the removal fails, the row stays.
    fx.m.edit_token("tok", |t| t.status = "disabled".into());
    pass(&fx.s).await;
    let (blocked, last_error): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT cleanup_blocked, last_error FROM custom_hostnames WHERE hostname = 'store.tara.net'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(blocked.as_deref(), Some("auth"), "{last_error:?}");
    assert_eq!(fx.at_cf("store.tara.net").len(), 1);
    // Without the explicit choice: refused, naming it and the way out.
    let r = fx.api.delete(&del, Some(json!({"confirm": "Acme"}))).await;
    expect(&r, 409);
    assert_eq!(r.1["reason"], "customer_domains_stuck", "{}", r.1);
    assert!(
        r.1["detail"]
            .as_str()
            .unwrap()
            .contains("store.tara.net (Cloudflare rejected the token)"),
        "{}",
        r.1
    );
    // Human text: no "Conflict:" prefix, no API flag (screen tour
    // 2026-12-12); the flag stays in the API docs and the structured list.
    let detail = r.1["detail"].as_str().unwrap();
    assert!(
        !detail.contains("leave_at_cloudflare") && !detail.to_lowercase().starts_with("conflict"),
        "{detail}"
    );
    assert!(detail.contains("delete anyway"), "{detail}");
    assert!(r.1["left_at_cloudflare"].is_object(), "{}", r.1);
    // One list of everything (both sides), which are stuck and why.
    let h = &r.1["left_at_cloudflare"]["custom_hostnames"][0];
    assert_eq!(h["hostname"], "store.tara.net", "{}", r.1);
    assert_eq!(h["stuck"], true, "{}", r.1);
    assert_eq!(h["blocked"], "auth", "{}", r.1);
    assert!(h["cloudflare_id"].is_string(), "{}", r.1);
    assert!(
        r.1["left_at_cloudflare"]["dns_records"].is_array(),
        "{}",
        r.1
    );
    // With it: deleted, and the audit entry lists what stays (n78's
    // objects too).
    expect(
        &fx.api
            .delete(
                &del,
                Some(json!({"confirm": "Acme", "leave_at_cloudflare": true})),
            )
            .await,
        204,
    );
    assert_eq!(fx.rows("store.tara.net").await, 0);
    assert_eq!(fx.at_cf("store.tara.net").len(), 1, "left at Cloudflare");
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'cloudflare_connection.delete'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert!(
        meta["left_at_cloudflare"]["custom_hostnames"]
            .to_string()
            .contains("store.tara.net"),
        "{meta}"
    );

    // An organization whose zone is gone from the account: its customer
    // domain's removal is stuck (`zone_gone`); deleting the org needs the
    // explicit choice, then leaves it, listed.
    let zone_b = fx.m.zone("bravo.org", "acc1", true);
    fx.m.token("tok-b", None, &[(&zone_b, &ALL_PERMS)]);
    let bravo = expect(
        &fx.api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let bravo_id = bravo["id"].as_str().unwrap().to_owned();
    let bravo_slug = bravo["slug"].as_str().unwrap().to_owned();
    let bconn = expect(
        &fx.api
            .post(
                &format!("/api/v1/orgs/{bravo_id}/cloudflare-connections"),
                json!({"api_token": "tok-b", "name": "bravo", "manage_dns": false}),
            )
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bres = app(&fx.api, &bravo_id, "store", fx.node).await;
    expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{bres}/domains"),
                json!({"hostname": "app.bravo.org"}),
            )
            .await,
        201,
    );
    expect(
        &fx.api
            .put(
                &format!("/api/v1/resources/{bres}/custom-hostnames/settings"),
                json!({"connection_id": bconn, "origin_hostname": "app.bravo.org"}),
            )
            .await,
        200,
    );
    expect(
        &fx.api
            .post(
                &format!("/api/v1/resources/{bres}/custom-hostnames"),
                json!({"hostname": "shop.uma.net"}),
            )
            .await,
        201,
    );
    let pid: String = sqlx::query_scalar(
        "SELECT en.project_id::text FROM resources r JOIN environments en ON en.id = r.environment_id
         WHERE r.id = $1",
    )
    .bind(bres.parse::<uuid::Uuid>().unwrap())
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    expect(
        &fx.api
            .delete(
                &format!("/api/v1/projects/{pid}"),
                Some(json!({"confirm": "store"})),
            )
            .await,
        200,
    );
    // A transient failure first: never stuck, never left.
    fx.m.inner.lock().unwrap().throttle = 50;
    pass(&fx.s).await;
    fx.m.inner.lock().unwrap().throttle = 0;
    let org_del = format!("/api/v1/orgs/{bravo_id}");
    let r = fx
        .api
        .delete(
            &org_del,
            Some(json!({"confirm": bravo_slug, "leave_at_cloudflare": true})),
        )
        .await;
    expect(&r, 409);
    assert_eq!(r.1["reason"], "customer_domains_remain", "{}", r.1);
    // The zone goes: stuck.
    fx.m.remove_zone(&zone_b);
    pass(&fx.s).await;
    pass(&fx.s).await;
    let blocked: Option<String> = sqlx::query_scalar(
        "SELECT cleanup_blocked FROM custom_hostnames WHERE hostname = 'shop.uma.net'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(blocked.as_deref(), Some("zone_gone"));
    let r = fx
        .api
        .delete(&org_del, Some(json!({"confirm": bravo_slug})))
        .await;
    expect(&r, 409);
    assert!(r.1.to_string().contains("shop.uma.net"), "{}", r.1);
    assert_eq!(r.1["reason"], "cloudflare_cleanup_stuck", "{}", r.1);
    // Human text: no "Conflict:" prefix, no API flag (screen tour
    // 2026-12-12); the flag stays in the API docs and the structured list.
    let detail = r.1["detail"].as_str().unwrap();
    assert!(
        !detail.contains("leave_at_cloudflare") && !detail.to_lowercase().starts_with("conflict"),
        "{detail}"
    );
    assert!(detail.contains("delete anyway"), "{detail}");
    assert!(r.1["left_at_cloudflare"].is_object(), "{}", r.1);
    expect(
        &fx.api
            .delete(
                &org_del,
                Some(json!({"confirm": bravo_slug, "leave_at_cloudflare": true})),
            )
            .await,
        204,
    );
    assert_eq!(fx.rows("shop.uma.net").await, 0);
    let meta: Value =
        sqlx::query_scalar("SELECT metadata FROM audit_log WHERE action = 'org.delete'")
            .fetch_one(&fx.db.pool)
            .await
            .unwrap();
    assert!(
        meta["left_at_cloudflare"]["custom_hostnames"]
            .to_string()
            .contains("shop.uma.net"),
        "{meta}"
    );
    assert!(
        meta["left_at_cloudflare"]["custom_hostnames"][0]["cloudflare_id"].is_string(),
        "{meta}"
    );
    fx.s.shutdown().await;
}

/// Opus L-e (G1) on the customer domains state machine (n79, G2): resetting
/// the Cloudflare ownership of a cloned database waits for a customer
/// domain operation in flight (its lease), then leaves every customer
/// domain in a state the sync job handles — Cloudflare's ID forgotten and
/// offered as a conflict to its owner, the create window, the end-to-end
/// check and the `ssl: full` exception forgotten, the lease cleared — drops
/// removals (their custom hostnames are the original installation's),
/// forgets the fallback origin's ownership and the `ssl: full` rule records.
/// Nothing at Cloudflare is changed or removed; the owner decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_ownership_hands_customer_domains_to_their_owner() {
    let fx = fixture(&[]).await;
    let lena = expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.lena.net"}))
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let max = expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.max.net"}))
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    fx.m.set_hostname_status("store.lena.net", "active", "active");
    pass(&fx.s).await;
    let v = hostname_view(&fx, &lena).await;
    assert_eq!(v["state"], "active", "{v}");
    let cf_id = fx.at_cf("store.lena.net")[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Lena has Kubeify's `ssl: full` exception, written as a rule.
    sqlx::query(
        "UPDATE custom_hostnames SET ssl_exception = 'on' WHERE hostname = 'store.lena.net'",
    )
    .execute(&fx.db.pool)
    .await
    .unwrap();
    pass(&fx.s).await;
    let conn8 = fx.conn_id.replace('-', "")[24..].to_owned();
    let old_ref = format!("kubeify_saas_full_{}_{conn8}_0", fx.marker);
    let has_old_rule = || {
        fx.m.phase_rules(&fx.zone, "http_config_settings")
            .iter()
            .any(|r| r["ref"] == old_ref.as_str())
    };
    assert!(has_old_rule());
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM custom_hostname_full_rules").await,
        1
    );
    sqlx::query("UPDATE cloudflare_saas_zones SET fallback_set = TRUE")
        .execute(&fx.db.pool)
        .await
        .unwrap();
    // Max is being removed (not yet at Cloudflare's end).
    expect(
        &fx.api
            .delete(&format!("/api/v1/custom-hostnames/{max}"), None)
            .await,
        204,
    );
    assert_eq!(fx.at_cf("store.max.net").len(), 1);

    // An operation holds Lena's lease: nothing changes.
    sqlx::query(
        "UPDATE custom_hostnames SET op_token = gen_random_uuid(), op_until = now() + interval '1 minute'
         WHERE hostname = 'store.lena.net'",
    )
    .execute(&fx.db.pool)
    .await
    .unwrap();
    let reset = json!({"confirm": "reset cloudflare ownership"});
    let r = fx
        .api
        .post("/api/v1/instance/cloudflare/reset-ownership", reset.clone())
        .await;
    expect(&r, 409);
    assert_eq!(r.1["reason"], "operation_running", "{}", r.1);
    assert_eq!(
        kubeify_db::cloudflare_dns::instance_marker(&fx.db.pool)
            .await
            .unwrap(),
        fx.marker
    );
    assert_eq!(hostname_view(&fx, &lena).await["state"], "active");
    // The lease ran out (its token still set): the reset goes ahead.
    sqlx::query(
        "UPDATE custom_hostnames SET op_until = now() - interval '1 second'
         WHERE hostname = 'store.lena.net'",
    )
    .execute(&fx.db.pool)
    .await
    .unwrap();
    let r = expect(
        &fx.api
            .post("/api/v1/instance/cloudflare/reset-ownership", reset)
            .await,
        200,
    );
    assert_eq!(r["custom_hostnames"], 1, "{r}");
    assert_eq!(r["custom_hostnames_dropped"], 1, "{r}");
    assert_eq!(r["full_rules"], 1, "{r}");
    assert_ne!(
        kubeify_db::cloudflare_dns::instance_marker(&fx.db.pool)
            .await
            .unwrap(),
        fx.marker
    );
    type Lena = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<uuid::Uuid>,
        String,
        Option<time::OffsetDateTime>,
    );
    let row: Lena = sqlx::query_as(
        "SELECT state, cf_id, conflict_reason, conflict_cf_id, op_token, ssl_exception,
                create_requested_at
         FROM custom_hostnames WHERE hostname = 'store.lena.net'",
    )
    .fetch_one(&fx.db.pool)
    .await
    .unwrap();
    assert_eq!(row.0, "conflict");
    assert_eq!(row.1, None, "Cloudflare's ID forgotten");
    assert_eq!(row.2.as_deref(), Some("existing"));
    assert_eq!(
        row.3.as_deref(),
        Some(cf_id.as_str()),
        "offered to the owner"
    );
    assert_eq!(row.4, None, "lease cleared");
    assert_eq!(row.5, "none", "exception forgotten");
    assert_eq!(row.6, None, "create window forgotten");
    assert_eq!(fx.rows("store.max.net").await, 0, "removal dropped");
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM custom_hostname_full_rules").await,
        0
    );
    assert_eq!(
        count(
            &fx.db,
            "SELECT count(*) FROM cloudflare_saas_zones WHERE fallback_set"
        )
        .await,
        0
    );
    // The sync job keeps the conflict (the custom hostname is still there)
    // and changes nothing at Cloudflare: the removal dropped and the rule
    // (now another installation's ref) stay.
    pass(&fx.s).await;
    pass(&fx.s).await;
    let v = hostname_view(&fx, &lena).await;
    assert_eq!(v["state"], "conflict", "{v}");
    assert_eq!(v["conflict"]["cloudflare_id"], cf_id.as_str(), "{v}");
    assert_eq!(fx.at_cf("store.max.net").len(), 1);
    assert_eq!(fx.at_cf("store.lena.net").len(), 1);
    assert!(has_old_rule());
    // The owner says it is this app's: adopted again.
    let v = expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{lena}/conflict"),
                json!({"decision": "ours", "cloudflare_id": cf_id}),
            )
            .await,
        200,
    );
    assert!(v["conflict"].is_null(), "{v}");
    pass(&fx.s).await;
    assert_eq!(hostname_view(&fx, &lena).await["state"], "active");
    assert_eq!(
        audited(&fx.db, "instance.cloudflare.reset_ownership").await,
        1
    );
    fx.s.shutdown().await;
}

/// Review round 2, decisions A and B (G1) on the fallback origin (G2):
/// in a zone that is not active at Cloudflare yet nothing is published, so
/// the fallback origin record never appears and the fallback origin is not
/// set; the setup names the reason. Once the zone is active, Kubeify's own
/// record (its authority) is published and set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_zone_gets_no_fallback_origin() {
    let fx = fixture(&[]).await;
    let ours = saas::fallback_name(&fx.marker, "example.com");
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert!(!fx.m.inner.lock().unwrap().fallback.contains_key(&fx.zone));
    fx.m.set_zone_status(&fx.zone, "pending");
    let conn = format!("/api/v1/cloudflare-connections/{}/check", fx.conn_id);
    expect(&fx.api.post(&conn, json!({})).await, 200);
    let body = json!({"connection_id": fx.conn_id, "origin_hostname": "shop.example.com"});
    expect(&fx.api.put(&fx.settings(), body).await, 200);
    for _ in 0..2 {
        kubeify_server::cloudflare::dns::pass(fx.s.state())
            .await
            .unwrap();
        pass(&fx.s).await;
    }
    let v = expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert!(fx.m.records_named(&ours).is_empty(), "nothing published");
    assert!(!fx.m.inner.lock().unwrap().fallback.contains_key(&fx.zone));
    assert!(v["problems"].to_string().contains("not active"), "{v}");
    // Active: published (Kubeify's own record) and set.
    fx.m.set_zone_status(&fx.zone, "active");
    expect(&fx.api.post(&conn, json!({})).await, 200);
    for _ in 0..3 {
        kubeify_server::cloudflare::dns::pass(fx.s.state())
            .await
            .unwrap();
        expect(
            &fx.api
                .post(&format!("{}/check", fx.settings()), json!({}))
                .await,
            200,
        );
    }
    assert_eq!(fx.m.records_named(&ours).len(), 1);
    assert_eq!(
        fx.m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&fx.zone)
            .map(String::as_str),
        Some(ours.as_str())
    );
    fx.s.shutdown().await;
}

// ======================================================= review round 3

/// Review round 3, Sol H5 (fallback origin) and H2: the fallback origin is
/// Kubeify's only after Cloudflare answered its own `PUT`, with the
/// identity Cloudflare returned; cleanup removes it only while it still
/// has that identity — one recreated since, or set by a request whose
/// answer was lost, is kept (with its record) and shown for review. No
/// fallback origin is set in a zone a fresh read shows paused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round3_fallback_origin_identity() {
    let fx = fixture(&[]).await;
    let ours = saas::fallback_name(&fx.marker, "example.com");
    let fallback = |fx: &Fixture| fx.m.inner.lock().unwrap().fallback.get(&fx.zone).cloned();
    let puts = |fx: &Fixture| {
        fx.m.calls()
            .iter()
            .filter(|c| c.starts_with("PUT") && c.ends_with("/fallback_origin"))
            .count()
    };
    // Sol H2: the zone is paused when the record is ready: nothing set.
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    fx.m.set_zone_paused(&fx.zone, true);
    let v = expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert!(fallback(&fx).is_none(), "nothing set in a paused zone");
    assert_eq!(puts(&fx), 0);
    assert!(v["problems"].to_string().contains("paused"), "{v}");
    fx.m.set_zone_paused(&fx.zone, false);

    // Set by Kubeify's own PUT: the identity Cloudflare answered.
    saas::pass(fx.s.state()).await.unwrap();
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert_eq!(fallback(&fx).as_deref(), Some(ours.as_str()));
    let (set, created): (bool, Option<time::OffsetDateTime>) =
        sqlx::query_as("SELECT fallback_set, fallback_created_at FROM cloudflare_saas_zones")
            .fetch_one(&fx.db.pool)
            .await
            .unwrap();
    assert!(set && created.is_some(), "recorded after the answer");
    // Someone removes it and sets it again (same origin, a new setting).
    fx.m.inner
        .lock()
        .unwrap()
        .fallback_created
        .insert(fx.zone.clone(), "2031-01-01T00:00:00Z".into());
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert_eq!(
        fallback(&fx).as_deref(),
        Some(ours.as_str()),
        "not the setting Kubeify made: never removed"
    );
    assert_eq!(fx.m.records_named(&ours).len(), 1, "its record stays too");
    let (rows, set): (i64, bool) =
        sqlx::query_as("SELECT count(*), bool_or(fallback_set) FROM cloudflare_saas_zones")
            .fetch_one(&fx.db.pool)
            .await
            .unwrap();
    assert_eq!((rows, set), (1, false), "kept for review, not Kubeify's");

    // A PUT whose answer is lost (it took effect), and Cloudflare's setting
    // carries no timestamps: not recorded as Kubeify's (nothing proves the
    // setting is the attempt's, review round 4); the setup says so; never
    // removed by Kubeify. (With timestamps, see
    // `round4_a_lost_fallback_answer_survives_switching_off`.)
    {
        let mut i = fx.m.inner.lock().unwrap();
        i.fallback.remove(&fx.zone);
        i.fallback_created.remove(&fx.zone);
        i.lose_fallback_answers = 20;
        i.fallback_without_times = true;
    }
    let body = json!({"connection_id": fx.conn_id, "origin_hostname": "shop.example.com"});
    expect(&fx.api.put(&fx.settings(), body).await, 200);
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert_eq!(
        fallback(&fx).as_deref(),
        Some(ours.as_str()),
        "it took effect"
    );
    fx.m.inner.lock().unwrap().lose_fallback_answers = 0;
    let v = expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert!(
        kinds(&v["problems"]).contains(&"fallback_unconfirmed".to_owned()),
        "{v}"
    );
    let set: bool = sqlx::query_scalar("SELECT fallback_set FROM cloudflare_saas_zones")
        .fetch_one(&fx.db.pool)
        .await
        .unwrap();
    assert!(!set);
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    kubeify_server::cloudflare::dns::pass(fx.s.state())
        .await
        .unwrap();
    assert_eq!(fallback(&fx).as_deref(), Some(ours.as_str()));
    assert_eq!(fx.m.records_named(&ours).len(), 1);
    fx.s.shutdown().await;
}

/// Review round 3, Sol H6: eligibility is checked at the write boundary.
/// Once a second organization ends the instance connection's single-org
/// rule, a setup still waiting for its fallback origin creates no zone
/// setup, publishes no fallback record and sets no fallback origin through
/// it. Opus R3 note: a removal whose connection's token cannot be opened
/// is recorded (`auth`), so it shows as stuck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round3_eligibility_at_the_write_boundary() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", true);
    m.token("inst", None, &[(&zone, &ALL_PERMS)]);
    m.add_record(&zone, "A", "shop.example.com", "192.0.2.10");
    {
        let mut i = m.inner.lock().unwrap();
        for r in i.records.values_mut() {
            r["proxied"] = json!(true);
        }
    }
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, saas::ROLE).await;
    let _held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let probe = probe_url(&base);
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL", &probe),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let conn = expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst", "manage_dns": false}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let node = add_server(&db, "node-1").await;
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    let maint = common::user(&db, "maint@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": maint.id,
               "role_id": kubeify_core::authz::BuiltinRole::Maintainer.id().to_string()}),
    )
    .await;
    let mapi = api.with_user_id(&maint.id.to_string());
    let settings = format!("/api/v1/resources/{res}/custom-hostnames/settings");
    expect(
        &mapi
            .put(
                &settings,
                json!({"connection_id": conn, "origin_hostname": "shop.example.com"}),
            )
            .await,
        200,
    );
    let coll = format!("/api/v1/resources/{res}/custom-hostnames");
    let nina = expect(
        &mapi
            .post(&coll, json!({"hostname": "store.nina.net"}))
            .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The setup waits for its fallback origin (its record is not published
    // yet) when a second organization appears.
    expect(
        &api.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    // The zone setup row is gone (as before a first check): not created
    // again through an ineligible connection.
    sqlx::query("DELETE FROM cloudflare_saas_zones")
        .execute(&db.pool)
        .await
        .unwrap();
    let v = expect(
        &mapi.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert!(
        kinds(&v["problems"]).contains(&"connection_not_eligible".to_owned()),
        "{v}"
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        0,
        "no zone setup created"
    );
    // With the zone row back (made while eligible), the fallback record is
    // not provisioned and no fallback origin is set either.
    sqlx::query(
        "INSERT INTO cloudflare_saas_zones (zone_id, connection_id, zone_name) VALUES ($1, $2::uuid, 'example.com')",
    )
    .bind(&zone)
    .bind(&conn)
    .execute(&db.pool)
    .await
    .unwrap();
    for _ in 0..2 {
        kubeify_server::cloudflare::dns::pass(s.state())
            .await
            .unwrap();
        expect(
            &mapi.post(&format!("{settings}/check"), json!({})).await,
            200,
        );
    }
    let marker = kubeify_db::cloudflare_dns::instance_marker(&s.state().pool)
        .await
        .unwrap();
    assert!(
        m.records_named(&saas::fallback_name(&marker, "example.com"))
            .is_empty(),
        "no fallback record through an ineligible connection"
    );
    assert!(
        !m.calls()
            .iter()
            .any(|c| c.starts_with("PUT") && c.ends_with("/fallback_origin"))
    );
    assert!(m.inner.lock().unwrap().fallback.is_empty());
    // Existing customer domains are still read and removed through it.
    assert!(m.hostname("store.nina.net").is_some());

    // Opus R3 note: a removal whose token cannot be opened is recorded.
    sqlx::query("UPDATE cloudflare_connections SET token = '\\x00'")
        .execute(&db.pool)
        .await
        .unwrap();
    let st = api
        .send(
            reqwest::Method::DELETE,
            &format!("/api/v1/custom-hostnames/{nina}"),
            None,
        )
        .await;
    assert_eq!(st.0, 204, "{}", st.1);
    // (Other steps of the pass fail on the token too; the removal ran.)
    let _ = saas::pass(s.state()).await;
    let (blocked, since): (Option<String>, Option<time::OffsetDateTime>) = sqlx::query_as(
        "SELECT cleanup_blocked, cleanup_failing_since FROM custom_hostnames WHERE hostname = 'store.nina.net'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(blocked.as_deref(), Some("auth"));
    assert!(since.is_some());
    s.shutdown().await;
}

/// Review round 3, Sol H5: someone creates the same custom hostname with
/// exactly Kubeify's settings between Kubeify's pre-check and its create;
/// Cloudflare answers Kubeify's create as a duplicate. That one is never
/// taken for Kubeify's (round 2 adopted it by its time and settings): a
/// conflict showing its ID and settings, nothing routed, and it is never
/// removed by Kubeify unless the owner says it is the app's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round3_a_competing_create_is_never_adopted() {
    let fx = fixture(&[("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0")]).await;
    fx.m.inner
        .lock()
        .unwrap()
        .race_creates
        .insert("store.uma.net".into());
    let h = expect(
        &fx.api
            .post(&fx.coll(), json!({"hostname": "store.uma.net"}))
            .await,
        202,
    );
    let uma = h["id"].as_str().unwrap().to_owned();
    assert_eq!(h["state"], "conflict", "{h}");
    assert_eq!(h["conflict"]["reason"], "unproven", "{h}");
    let theirs = fx.at_cf("store.uma.net");
    assert_eq!(theirs.len(), 1);
    assert_eq!(h["conflict"]["cloudflare_id"], theirs[0]["id"], "{h}");
    assert_eq!(
        h["conflict"]["candidate"]["custom_origin_server"], "shop.example.com",
        "{h}"
    );
    assert!(
        !customer_hosts(&document(&fx.s, fx.node).await, "shop.example.com")
            .contains(&"store.uma.net".to_owned())
    );
    pass(&fx.s).await;
    assert_eq!(hostname_view(&fx, &uma).await["state"], "conflict");
    // Removing it here never removes theirs.
    expect(
        &fx.api
            .delete(&format!("/api/v1/custom-hostnames/{uma}"), None)
            .await,
        204,
    );
    pass(&fx.s).await;
    assert_eq!(
        fx.at_cf("store.uma.net").len(),
        1,
        "never removed by matching"
    );
    let v = hostname_view(&fx, &uma).await;
    assert_eq!(v["cleanup"]["blocked"], "unproven", "{v}");
    expect(
        &fx.api
            .post(
                &format!("/api/v1/custom-hostnames/{uma}/conflict"),
                json!({"decision": "not_ours"}),
            )
            .await,
        204,
    );
    assert_eq!(fx.rows("store.uma.net").await, 0);
    assert_eq!(fx.at_cf("store.uma.net").len(), 1);
    fx.s.shutdown().await;
}

// ======================================================= review round 4

fn fallback_at_cf(fx: &Fixture) -> Option<String> {
    fx.m.inner.lock().unwrap().fallback.get(&fx.zone).cloned()
}

async fn dns_pass(s: &kubeify_server::RunningServer) {
    kubeify_server::cloudflare::dns::pass(s.state())
        .await
        .unwrap();
}

/// Review round 4 (Sol, new High; decision 4), round 5: the fallback
/// origin `PUT` takes effect but its answer is lost, and customer domains
/// are switched off before anything else reads the setting. The attempt was
/// stored before the `PUT`, so cleanup reads Cloudflare first: while that
/// read fails, the zone row and the fallback record stay (the setting
/// points at the record). Once it works, the same-label setting is still
/// ambiguous (no answer identified Kubeify's write; Sol r5): kept with its
/// record and listed for review, never removed by itself. The owner's
/// "This is ours — remove it" removes it (audited), then the row and the
/// record go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round4_a_lost_fallback_answer_survives_switching_off() {
    let fx = fixture(&[("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0")]).await;
    let ours = saas::fallback_name(&fx.marker, "example.com");
    dns_pass(&fx.s).await;
    assert_eq!(fx.m.records_named(&ours).len(), 1, "the fallback record");
    fx.m.inner.lock().unwrap().lose_fallback_answers = 1;
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert_eq!(
        fallback_at_cf(&fx).as_deref(),
        Some(ours.as_str()),
        "it took effect"
    );
    let (set, attempt): (bool, Option<String>) =
        sqlx::query_as("SELECT fallback_set, fallback_attempt FROM cloudflare_saas_zones")
            .fetch_one(&fx.db.pool)
            .await
            .unwrap();
    assert!(!set, "not Kubeify's without an answer");
    assert_eq!(
        attempt.as_deref(),
        Some(ours.as_str()),
        "the attempt is kept"
    );

    // Switched off before any other read, while Cloudflare cannot be read.
    fx.m.inner.lock().unwrap().fail_fallback_reads = true;
    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    pass(&fx.s).await;
    dns_pass(&fx.s).await;
    pass(&fx.s).await;
    dns_pass(&fx.s).await;
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        1,
        "the zone row stays while the attempt is unresolved"
    );
    assert_eq!(fx.m.records_named(&ours).len(), 1, "the record stays");
    assert_eq!(fallback_at_cf(&fx).as_deref(), Some(ours.as_str()));

    // Readable again: ambiguous, so kept (setting, row and record) and
    // listed for review.
    fx.m.inner.lock().unwrap().fail_fallback_reads = false;
    pass(&fx.s).await;
    dns_pass(&fx.s).await;
    pass(&fx.s).await;
    dns_pass(&fx.s).await;
    assert_eq!(
        fallback_at_cf(&fx).as_deref(),
        Some(ours.as_str()),
        "never removed without proof"
    );
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        1
    );
    assert_eq!(fx.m.records_named(&ours).len(), 1, "the record stays");
    let reviews = fallback_reviews(&fx).await;
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert_eq!(reviews[0]["fallback_origin"], ours.as_str());
    assert_eq!(reviews[0]["zone_name"], "example.com");

    // "This is ours — remove it": gone at Cloudflare, then the row and the
    // record.
    let r = fx
        .api
        .post(
            &fallback_review_url(&fx),
            json!({"decision": "ours", "fallback_origin": ours}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 204, "{}", r.1);
    assert_eq!(
        audited(&fx.db, "cloudflare.fallback_origin.remove").await,
        1
    );
    assert!(fallback_at_cf(&fx).is_none(), "Kubeify's setting removed");
    dns_pass(&fx.s).await;
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        0
    );
    assert!(fx.m.records_named(&ours).is_empty(), "its record removed");
    assert!(fallback_reviews(&fx).await.is_empty());
    fx.s.shutdown().await;
}

/// Review round 4, Sol H6: the fallback record is kept while the fallback
/// origin Kubeify set names it, but once the instance connection is no
/// longer eligible (a second organization), a record deleted at Cloudflare
/// is not created again through it; the setup shows a blocking problem.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round4_an_ineligible_connection_never_recreates_the_fallback_record() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", true);
    m.token("inst", None, &[(&zone, &ALL_PERMS)]);
    let shop = m.add_record(&zone, "A", "shop.example.com", "192.0.2.10");
    m.edit_record(&shop, |r| r["proxied"] = json!(true));
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, saas::ROLE).await;
    let _held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let probe = probe_url(&base);
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL", &probe),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    let conn = expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst", "manage_dns": false}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let node = add_server(&db, "node-1").await;
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    // Switched on by a maintainer (not an instance admin's delegation):
    // eligible only under the single-org rule.
    let maint = common::user(&db, "maint@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": maint.id,
               "role_id": kubeify_core::authz::BuiltinRole::Maintainer.id().to_string()}),
    )
    .await;
    let api = api.with_user_id(&maint.id.to_string());
    let settings = format!("/api/v1/resources/{res}/custom-hostnames/settings");
    expect(
        &api.put(
            &settings,
            json!({"connection_id": conn, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    let admin = Api::new(&s, Some(&owner));
    let marker = kubeify_db::cloudflare_dns::instance_marker(&s.state().pool)
        .await
        .unwrap();
    let ours = saas::fallback_name(&marker, "example.com");
    kubeify_server::cloudflare::dns::pass(s.state())
        .await
        .unwrap();
    expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert_eq!(
        m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&zone)
            .map(String::as_str),
        Some(ours.as_str()),
        "set while eligible"
    );
    let records = m.records_named(&ours);
    assert_eq!(records.len(), 1);

    // A second organization appears; then someone deletes the record.
    expect(
        &admin.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let id = records[0]["id"].as_str().unwrap().to_owned();
    m.inner.lock().unwrap().records.remove(&id);
    for _ in 0..3 {
        sqlx::query("UPDATE cloudflare_dns_names SET synced_at = now() - interval '2 hours'")
            .execute(&db.pool)
            .await
            .unwrap();
        kubeify_server::cloudflare::dns::pass(s.state())
            .await
            .unwrap();
    }
    assert!(
        m.records_named(&ours).is_empty(),
        "not created again through the ineligible instance connection"
    );
    let (state, kept): (String, i64) = sqlx::query_as(
        "SELECT state, (SELECT count(*) FROM cloudflare_saas_zones) FROM cloudflare_dns_names WHERE hostname = $1",
    )
    .bind(&ours)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(state, "blocked");
    assert_eq!(kept, 1, "the setup row stays");
    let v = expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    let problems = v["problems"].as_array().unwrap();
    assert!(
        problems
            .iter()
            .any(|p| p["kind"] == "fallback_record_missing" && p["blocking"] == true),
        "{v}"
    );
    assert!(
        kinds(&v["problems"]).contains(&"connection_not_eligible".to_owned()),
        "{v}"
    );
    s.shutdown().await;
}

/// Review round 4, Sol H10: the API's setup check ("Check now") sets the
/// fallback origin like the background pass, so it takes the same fence.
/// While an ownership reset is in progress it waits (nothing is sent to
/// Cloudflare), and afterwards it works under the new marker: nothing is
/// set under the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round4_the_api_setup_check_is_fenced_against_a_reset() {
    let fx = fixture(&[]).await;
    let old = saas::fallback_name(&fx.marker, "example.com");
    dns_pass(&fx.s).await;
    assert_eq!(fx.m.records_named(&old).len(), 1, "ready to be set");
    assert!(fallback_at_cf(&fx).is_none());

    let mut tx = fx.db.pool.begin().await.unwrap();
    let reset = kubeify_db::cloudflare_dns::reset_ownership(&mut tx)
        .await
        .unwrap();
    assert!(reset.is_some());
    let before = fx.m.calls().len();
    let api = fx.api.clone();
    let url = format!("{}/check", fx.settings());
    let check = tokio::spawn(async move { api.post(&url, json!({})).await });
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(!check.is_finished(), "the check waits for the reset");
    let during: Vec<String> = fx.m.calls()[before..].to_vec();
    assert!(
        !during
            .iter()
            .any(|c| c.contains("custom_hostnames") || c.contains("/zones/")),
        "nothing sent to Cloudflare during the reset: {during:?}"
    );
    tx.commit().await.unwrap();
    let r = tokio::time::timeout(std::time::Duration::from_secs(30), check)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.0.as_u16(), 200, "{}", r.1);
    let new = kubeify_db::cloudflare_dns::instance_marker(&fx.s.state().pool)
        .await
        .unwrap();
    assert_ne!(new, fx.marker);
    assert_ne!(
        fallback_at_cf(&fx).as_deref(),
        Some(old.as_str()),
        "nothing set under the old marker"
    );
    fx.s.shutdown().await;
}

// ======================================================= review round 5

/// Fallback origins kept for review in the fixture's organization.
async fn fallback_reviews(fx: &Fixture) -> Vec<Value> {
    let v = expect(
        &fx.api
            .get(&format!("/api/v1/orgs/{}/cloudflare/dns", fx.org))
            .await,
        200,
    );
    v["fallback_reviews"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn fallback_review_url(fx: &Fixture) -> String {
    format!(
        "/api/v1/cloudflare-connections/{}/zones/{}/fallback-origin",
        fx.conn_id, fx.zone
    )
}

/// Review round 5, Sol item 4: after a lost fallback `PUT` answer, a
/// Cloudflare operator removes the setting and sets the same label again
/// (newer than Kubeify's attempt). Switching customer domains off must not
/// delete the operator's setting or the record it uses: same-label
/// settings without a Kubeify answer are ambiguous. They are listed for
/// review; "Not ours — forget it" (audited) leaves both at Cloudflare and
/// Kubeify forgets them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round5_an_operator_recreated_fallback_is_never_removed() {
    let fx = fixture(&[("KUBEIFY_CLOUDFLARE_MAX_RETRIES", "0")]).await;
    let ours = saas::fallback_name(&fx.marker, "example.com");
    dns_pass(&fx.s).await;
    assert_eq!(fx.m.records_named(&ours).len(), 1, "the fallback record");
    fx.m.inner.lock().unwrap().lose_fallback_answers = 1;
    expect(
        &fx.api
            .post(&format!("{}/check", fx.settings()), json!({}))
            .await,
        200,
    );
    assert_eq!(fallback_at_cf(&fx).as_deref(), Some(ours.as_str()));

    // The operator removes the setting and sets the same label again.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    {
        let mut i = fx.m.inner.lock().unwrap();
        i.fallback.remove(&fx.zone);
        i.fallback_created.remove(&fx.zone);
        i.fallback.insert(fx.zone.clone(), ours.clone());
        i.fallback_created.insert(fx.zone.clone(), now_rfc3339());
    }

    expect(&fx.api.delete(&fx.settings(), None).await, 204);
    for _ in 0..2 {
        pass(&fx.s).await;
        dns_pass(&fx.s).await;
    }
    assert_eq!(
        fallback_at_cf(&fx).as_deref(),
        Some(ours.as_str()),
        "the operator's setting stays"
    );
    assert_eq!(fx.m.records_named(&ours).len(), 1, "its record stays");
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        1,
        "kept for review"
    );
    let reviews = fallback_reviews(&fx).await;
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    // Screens 02/04/05 (2026-12-12): the kept record is no error — it said
    // "no public address of a server is known" for a CNAME.
    let row = kubeify_db::cloudflare_dns::get_name(&fx.db.pool, &ours)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state, "ok", "{:?}", row.detail);
    assert!(
        row.detail
            .as_deref()
            .is_some_and(|d| d.contains("fallback origin")),
        "{:?}",
        row.detail
    );

    // A stale choice (another origin shown) is refused.
    let r = fx
        .api
        .post(
            &fallback_review_url(&fx),
            json!({"decision": "ours", "fallback_origin": "other.example.com"}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 409, "{}", r.1);
    assert_eq!(fallback_at_cf(&fx).as_deref(), Some(ours.as_str()));

    // "Not ours — forget it": Kubeify forgets the row and the record; both
    // stay at Cloudflare.
    let r = fx
        .api
        .post(
            &fallback_review_url(&fx),
            json!({"decision": "not_ours", "fallback_origin": ours}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 204, "{}", r.1);
    assert_eq!(
        audited(&fx.db, "cloudflare.fallback_origin.forget").await,
        1
    );
    for _ in 0..2 {
        pass(&fx.s).await;
        dns_pass(&fx.s).await;
    }
    assert_eq!(fallback_at_cf(&fx).as_deref(), Some(ours.as_str()));
    assert_eq!(fx.m.records_named(&ours).len(), 1, "left at Cloudflare");
    assert_eq!(
        count(&fx.db, "SELECT count(*) FROM cloudflare_saas_zones").await,
        0
    );
    assert!(fallback_reviews(&fx).await.is_empty());
    fx.s.shutdown().await;
}

/// Review round 5, Sol item 5: the fallback record has an address per
/// forwarding server. After a second organization appears (the instance
/// connection is no longer eligible), one of the two records is deleted at
/// Cloudflare: it is not created again (the other one stays), and the
/// setup shows the blocking problem.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round5_a_partly_missing_fallback_record_set_is_not_completed() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let zone = m.zone("example.com", "acc1", true);
    m.token("inst", None, &[(&zone, &ALL_PERMS)]);
    let shop = m.add_record(&zone, "A", "shop.example.com", "192.0.2.10");
    m.edit_record(&shop, |r| r["proxied"] = json!(true));
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let _held = common::hold_role(&db, saas::ROLE).await;
    let _held_dns = common::hold_role(&db, kubeify_server::cloudflare::dns::ROLE).await;
    let probe = probe_url(&base);
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CLOUDFLARE_CUSTOM_HOSTNAMES_PROBE_URL", &probe),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org = org.to_string();
    // Route from any server over a mesh: two forwarding servers, each with
    // a public address.
    sqlx::query("UPDATE mesh_settings SET provider = 'wireguard', overlay_cidr = '10.90.0.0/24'")
        .execute(&db.pool)
        .await
        .unwrap();
    let node = add_server(&db, "node-1").await;
    let node2 = add_server(&db, "node-2").await;
    for (n, mesh, public) in [
        (node, "10.90.0.2", "203.0.113.10"),
        (node2, "10.90.0.3", "203.0.113.11"),
    ] {
        sqlx::query(
            "UPDATE servers SET mesh = jsonb_build_object('overlay_ip', $2::text) WHERE id = $1",
        )
        .bind(n.as_uuid())
        .bind(mesh)
        .execute(&db.pool)
        .await
        .unwrap();
        expect(
            &api.put(
                &format!("/api/v1/servers/{n}/routing"),
                json!({"public_address": public}),
            )
            .await,
            200,
        );
    }
    let conn = expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "inst", "manage_dns": false}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = app(&api, &org, "shop", node).await;
    expect(
        &api.post(
            &format!("/api/v1/resources/{res}/domains"),
            json!({"hostname": "shop.example.com"}),
        )
        .await,
        201,
    );
    let maint = common::user(&db, "maint@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": maint.id,
               "role_id": kubeify_core::authz::BuiltinRole::Maintainer.id().to_string()}),
    )
    .await;
    let api = api.with_user_id(&maint.id.to_string());
    let settings = format!("/api/v1/resources/{res}/custom-hostnames/settings");
    expect(
        &api.put(
            &settings,
            json!({"connection_id": conn, "origin_hostname": "shop.example.com"}),
        )
        .await,
        200,
    );
    let admin = Api::new(&s, Some(&owner));
    let marker = kubeify_db::cloudflare_dns::instance_marker(&s.state().pool)
        .await
        .unwrap();
    let ours = saas::fallback_name(&marker, "example.com");
    kubeify_server::cloudflare::dns::pass(s.state())
        .await
        .unwrap();
    expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert_eq!(
        m.inner
            .lock()
            .unwrap()
            .fallback
            .get(&zone)
            .map(String::as_str),
        Some(ours.as_str()),
        "set while eligible"
    );
    let records = m.records_named(&ours);
    let mut contents: Vec<String> = records
        .iter()
        .map(|r| r["content"].as_str().unwrap().to_owned())
        .collect();
    contents.sort();
    assert_eq!(contents, ["203.0.113.10", "203.0.113.11"], "{records:?}");

    // A second organization appears; then someone deletes one record.
    expect(
        &admin.post("/api/v1/orgs", json!({"name": "Bravo"})).await,
        201,
    );
    let gone = records
        .iter()
        .find(|r| r["content"] == "203.0.113.11")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    m.inner.lock().unwrap().records.remove(&gone);
    for _ in 0..3 {
        sqlx::query("UPDATE cloudflare_dns_names SET synced_at = now() - interval '2 hours'")
            .execute(&db.pool)
            .await
            .unwrap();
        kubeify_server::cloudflare::dns::pass(s.state())
            .await
            .unwrap();
    }
    let left = m.records_named(&ours);
    assert_eq!(left.len(), 1, "not completed again: {left:?}");
    assert_eq!(left[0]["content"], "203.0.113.10", "the other one stays");
    let state: String =
        sqlx::query_scalar("SELECT state FROM cloudflare_dns_names WHERE hostname = $1")
            .bind(&ours)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(state, "blocked");
    let v = expect(
        &api.post(&format!("{settings}/check"), json!({})).await,
        200,
    );
    assert!(
        v["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["kind"] == "fallback_record_missing" && p["blocking"] == true),
        "{v}"
    );
    s.shutdown().await;
}

/// Review round 5, Sol item 7: an API setup check that gives up while an
/// ownership reset holds the writers' fence exclusively must not leave a
/// shared lock behind on a pooled connection once the reset commits: no
/// stray lock remains, and the next reset gets the fence at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round5_a_timed_out_setup_check_leaves_no_fence_behind() {
    let fx = fixture(&[]).await;
    dns_pass(&fx.s).await;
    let mut tx = fx.db.pool.begin().await.unwrap();
    assert!(
        kubeify_db::cloudflare_dns::reset_ownership(&mut tx)
            .await
            .unwrap()
            .is_some()
    );
    let api = fx.api.clone();
    let url = format!("{}/check", fx.settings());
    let check = tokio::spawn(async move { api.post(&url, json!({})).await });
    // The API's budget (20 s) runs out while the reset still holds the
    // fence.
    let r = tokio::time::timeout(std::time::Duration::from_secs(40), check)
        .await
        .expect("the check gives up within its budget")
        .unwrap();
    assert_eq!(r.0.as_u16(), 200, "{}", r.1);
    tx.commit().await.unwrap();

    let key = kubeify_db::lock::LockKey::CLOUDFLARE_WRITERS;
    let held = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_locks
             WHERE locktype = 'advisory' AND granted AND objsubid = 2
               AND classid::bigint = ($1::bigint & 4294967295)
               AND objid::bigint = ($2::bigint & 4294967295)",
        )
        .bind(i64::from(key.namespace))
        .bind(i64::from(key.id))
        .fetch_one(&fx.db.pool)
        .await
        .unwrap()
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while held().await > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a shared fence lock stayed behind after the check gave up"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let started = std::time::Instant::now();
    let mut tx = fx.db.pool.begin().await.unwrap();
    assert!(
        kubeify_db::cloudflare_dns::reset_ownership(&mut tx)
            .await
            .unwrap()
            .is_some(),
        "the next reset gets the fence"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    tx.commit().await.unwrap();
    fx.s.shutdown().await;
}
