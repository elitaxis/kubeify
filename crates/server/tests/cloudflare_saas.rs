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
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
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
    assert_eq!(v["status"], "ready", "{v}");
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
            Some("kubeify-saas-fallback.example.com")
        );
        let rec = i
            .records
            .values()
            .find(|r| r["name"] == "kubeify-saas-fallback.example.com")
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
    assert!(expect(&r, 409).to_string().contains("routed as a domain"));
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
        expect(&r, 409).to_string().contains("customer domains"),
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
    assert!(expect(&r, 409).to_string().contains("most allowed"));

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
        assert!(
            !i.records
                .values()
                .any(|r| r["name"] == "kubeify-saas-fallback.example.com")
        );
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
    assert_eq!(v["status"], "ready", "{v}");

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
