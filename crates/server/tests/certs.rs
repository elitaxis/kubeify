//! TLS certificates (Phase 5) against a real Postgres, without Docker:
//! uploads and their validation, write-only secrets, permissions, the ACME
//! settings, the reconciler ordering certificates for routed names, status
//! per host name, desired sets per Traefik and the HTTP-01 responder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use kubeify_core::authz::BuiltinRole;
use kubeify_core::{OrgId, ServerId};
use kubeify_db::testing::TestDatabase;
use kubeify_server::certs::{EdgeTarget, RoutedHost, set_routed_hosts};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use time::OffsetDateTime;

use common::{Api, expect};

/// (chain PEM leaf-first, key PEM) for `names`, valid `from..to` days.
fn chain(names: &[&str], from: i64, to: i64) -> (String, String) {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.distinguished_name
        .push(DnType::CommonName, "Upload Test Root");
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_issuer = Issuer::new(rp, &root_key);
    let int_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ip = CertificateParams::new(Vec::<String>::new()).unwrap();
    ip.distinguished_name
        .push(DnType::CommonName, "Upload Test CA");
    ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let int = ip.signed_by(&int_key, &root_issuer).unwrap();
    let int_issuer = Issuer::new(ip, &int_key);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut lp =
        CertificateParams::new(names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    let now = OffsetDateTime::now_utc();
    lp.not_before = now + time::Duration::days(from);
    lp.not_after = now + time::Duration::days(to);
    let leaf = lp.signed_by(&key, &int_issuer).unwrap();
    (leaf.pem() + &int.pem(), key.serialize_pem())
}

async fn member(api: &Api, org: &uuid::Uuid, user: uuid::Uuid, role: BuiltinRole) {
    common::add_member(
        api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": user, "role_id": role.id().to_string()}),
    )
    .await;
}

fn contains_str(v: &Value, needle: &str) -> bool {
    v.to_string().contains(needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_are_validated_and_keys_never_leave() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let base = format!("/api/v1/orgs/{org}/certificates");

    let (good, key) = chain(&["shop.example.com", "*.shop.example.com"], -1, 90);
    let key_body = key
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let r = expect(
        &api.post(
            &format!("{base}/upload"),
            json!({"name": "Shop", "chain_pem": good, "key_pem": key, "domains": ["shop.example.com", "api.shop.example.com"]}),
        )
        .await,
        201,
    );
    let id = r["certificate"]["id"].as_str().unwrap().to_owned();
    assert_eq!(r["certificate"]["state"], "valid");
    assert_eq!(r["certificate"]["source"], "custom");
    assert_eq!(r["certificate"]["issuer"], "Upload Test CA");
    assert_eq!(
        r["certificate"]["domains"],
        json!(["shop.example.com", "api.shop.example.com"])
    );
    assert!(r["warnings"].as_array().unwrap().is_empty());
    assert!(!contains_str(&r, &key_body), "key in the upload response");
    let list = expect(&api.get(&base).await, 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(!contains_str(&list, &key_body));
    let detail = expect(&api.get(&format!("/api/v1/certificates/{id}")).await, 200);
    assert!(
        detail["chain_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert!(!contains_str(&detail, &key_body), "key in the detail");
    assert!(!contains_str(&detail, "PRIVATE KEY"));
    // Stored encrypted: the database never holds the PEM key.
    let raw: Vec<u8> =
        sqlx::query_scalar("SELECT key_ciphertext FROM certificates WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("PRIVATE KEY"));

    // Mismatched key, expired, not yet valid, uncovered name.
    let (_, other_key) = chain(&["shop.example.com"], -1, 90);
    let e = expect(
        &api.post(
            &format!("{base}/upload"),
            json!({"name": "x", "chain_pem": good, "key_pem": other_key}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "key_mismatch");
    let (expired, ekey) = chain(&["shop.example.com"], -90, -1);
    let e = expect(
        &api.post(
            &format!("{base}/upload"),
            json!({"name": "x", "chain_pem": expired, "key_pem": ekey}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "certificate_not_valid_now");
    let e = expect(
        &api.post(
            &format!("{base}/upload"),
            json!({"name": "x", "chain_pem": good, "key_pem": key, "domains": ["other.example.com"]}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "domain_not_covered");
    assert_eq!(e["errors"][0]["field"], "domains");
    let e = expect(
        &api.post(
            &format!("{base}/upload"),
            json!({"name": "x", "chain_pem": "nope", "key_pem": key}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "certificate_invalid");
    // Expiring soon: accepted with a warning.
    let (soon, skey) = chain(&["soon.example.com"], -80, 10);
    let r = expect(
        &api.post(
            &format!("{base}/upload"),
            json!({"name": "Soon", "chain_pem": soon, "key_pem": skey}),
        )
        .await,
        201,
    );
    assert_eq!(r["warnings"].as_array().unwrap().len(), 1);
    assert_eq!(r["certificate"]["state"], "expiring");
    // Upload responses for an ACME certificate's names are fixed.
    let e = expect(
        &api.patch(
            &format!("/api/v1/certificates/{id}"),
            json!({"domains": ["nope.example.org"]}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "domain_not_covered");

    // Permissions: a viewer reads but cannot upload; another org's member
    // does not see it at all.
    let viewer = common::user(&db, "viewer@example.com").await;
    member(&api, &org, viewer.id.as_uuid(), BuiltinRole::Viewer).await;
    let v = Api::new(&s, Some(&viewer));
    expect(&v.get(&base).await, 200);
    let e = expect(
        &v.post(
            &format!("{base}/upload"),
            json!({"name": "x", "chain_pem": good, "key_pem": key}),
        )
        .await,
        403,
    );
    assert_eq!(e["code"], "permission_denied");
    expect(
        &v.post(&format!("/api/v1/certificates/{id}/renew"), json!({}))
            .await,
        403,
    );
    let stranger = common::user(&db, "stranger@example.com").await;
    let st = Api::new(&s, Some(&stranger));
    expect(&st.get(&format!("/api/v1/certificates/{id}")).await, 404);
    expect(&st.get(&base).await, 404);
    // Instance certificates are for instance admins only.
    expect(&v.get("/api/v1/instance/certificates").await, 403);

    // Delete needs the name typed.
    expect(
        &api.delete(
            &format!("/api/v1/certificates/{id}"),
            Some(json!({"confirm": "nope"})),
        )
        .await,
        422,
    );
    expect(
        &api.delete(
            &format!("/api/v1/certificates/{id}"),
            Some(json!({"confirm": "Shop"})),
        )
        .await,
        204,
    );
    // Audited.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'certificate.%' ORDER BY occurred_at",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(actions.contains(&"certificate.upload".to_owned()));
    assert!(actions.contains(&"certificate.delete".to_owned()));
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_providers_keep_credentials_write_only() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let base = format!("/api/v1/orgs/{org}/dns-providers");
    let kinds = expect(&api.get("/api/v1/dns-providers/kinds").await, 200);
    assert_eq!(kinds["items"].as_array().unwrap().len(), 3);

    let p = expect(
        &api.post(
            &base,
            json!({"name": "Cloudflare", "kind": "cloudflare", "zones": ["Example.com."],
                   "credentials": {"api_token": "cf-secret-token-123"}}),
        )
        .await,
        201,
    );
    let id = p["id"].as_str().unwrap().to_owned();
    assert_eq!(p["credentials_set"], json!(["api_token"]));
    assert_eq!(p["zones"], json!(["example.com"]));
    assert!(!contains_str(&p, "cf-secret-token-123"));
    let got = expect(&api.get(&format!("/api/v1/dns-providers/{id}")).await, 200);
    assert!(!contains_str(&got, "cf-secret-token-123"));
    assert_eq!(got["credentials_set"], json!(["api_token"]));
    let list = expect(&api.get(&base).await, 200);
    assert!(!contains_str(&list, "cf-secret-token-123"));
    // The audit log never sees the secret either.
    let audit: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(a) FROM audit_log a")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert!(
        audit
            .iter()
            .all(|a| !contains_str(a, "cf-secret-token-123"))
    );
    // Rename without credentials keeps them.
    let up = expect(
        &api.patch(
            &format!("/api/v1/dns-providers/{id}"),
            json!({"name": "CF"}),
        )
        .await,
        200,
    );
    assert_eq!(up["credentials_set"], json!(["api_token"]));
    // Duplicate names conflict.
    expect(
        &api.post(
            &base,
            json!({"name": "cf", "kind": "cloudflare", "credentials": {"api_token": "x"}}),
        )
        .await,
        409,
    );
    // Validation: missing secrets, unknown fields.
    let e = expect(
        &api.post(
            &base,
            json!({"name": "R53", "kind": "route53", "credentials": {"access_key_id": "AKIA"}}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["field"], "credentials");
    // SSRF: an org's RFC 2136 server may not be the host itself.
    let e = expect(
        &api.post(
            &base,
            json!({"name": "BIND", "kind": "rfc2136",
                   "config": {"server": "127.0.0.1:53", "tsig_key_name": "acme."},
                   "credentials": {"tsig_secret": "c2VjcmV0c2VjcmV0"}}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "address_not_allowed");
    // Instance admins may (instance-owned provider, local DNS server).
    expect(
        &api.post(
            "/api/v1/instance/dns-providers",
            json!({"name": "Local BIND", "kind": "rfc2136", "zones": ["lab.test"],
                   "config": {"server": "127.0.0.1:53", "tsig_key_name": "acme."},
                   "credentials": {"tsig_secret": "c2VjcmV0c2VjcmV0"}}),
        )
        .await,
        201,
    );
    // Maintainers cannot manage providers.
    let m = common::user(&db, "maint@example.com").await;
    member(&api, &org, m.id.as_uuid(), BuiltinRole::Maintainer).await;
    let ma = Api::new(&s, Some(&m));
    expect(&ma.get(&base).await, 403);
    expect(&ma.get(&format!("/api/v1/dns-providers/{id}")).await, 403);
    // Delete with confirmation.
    expect(
        &api.delete(
            &format!("/api/v1/dns-providers/{id}"),
            Some(json!({"confirm": "CF"})),
        )
        .await,
        204,
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_settings_are_admin_only_and_eab_is_write_only() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                "https://acme-staging-v02.api.letsencrypt.org/directory",
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let g = expect(&api.get("/api/v1/instance/acme").await, 200);
    assert_eq!(g["saved"], false);
    assert_eq!(
        g["directory_url"],
        "https://acme-staging-v02.api.letsencrypt.org/directory"
    );
    assert_eq!(g["presets"].as_array().unwrap().len(), 3);
    let e = expect(
        &api.put(
            "/api/v1/instance/acme",
            json!({"directory_url": "http://ca.example/dir"}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["field"], "directory_url");
    let p = expect(
        &api.put(
            "/api/v1/instance/acme",
            json!({"directory_url": "https://acme.zerossl.com/v2/DV90", "contact_email": "ops@example.com",
                   "eab_kid": "kid-1", "eab_hmac_key": "c2VjcmV0LWhtYWMta2V5LXZhbHVl",
                   "key_type": "rsa2048", "renew_before_days": 20, "auto_issue": false}),
        )
        .await,
        200,
    );
    assert_eq!(p["saved"], true);
    assert_eq!(p["eab_hmac_key_set"], true);
    assert_eq!(p["key_type"], "rsa2048");
    assert!(!contains_str(&p, "c2VjcmV0LWhtYWMta2V5LXZhbHVl"));
    // Omitted key keeps it; empty clears it.
    let p = expect(
        &api.put(
            "/api/v1/instance/acme",
            json!({"directory_url": "https://acme.zerossl.com/v2/DV90", "eab_kid": "kid-1"}),
        )
        .await,
        200,
    );
    assert_eq!(p["eab_hmac_key_set"], true);
    let p = expect(
        &api.put(
            "/api/v1/instance/acme",
            json!({"directory_url": "https://acme.zerossl.com/v2/DV90", "eab_hmac_key": ""}),
        )
        .await,
        200,
    );
    assert_eq!(p["eab_hmac_key_set"], false);
    let admin = common::user(&db, "admin@example.com").await;
    member(&api, &org, admin.id.as_uuid(), BuiltinRole::Admin).await;
    expect(
        &Api::new(&s, Some(&admin))
            .get("/api/v1/instance/acme")
            .await,
        403,
    );
    s.shutdown().await;
}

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

async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routed_names_get_certificates_status_and_desired_sets() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // An ACME directory nothing listens on: orders fail fast.
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "300ms"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                "https://127.0.0.1:9/dir",
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let org_id = OrgId::from_uuid(org);
    let server = add_server(&db, "web-1").await;
    let mut tx = db.pool.begin().await.unwrap();
    set_routed_hosts(
        &mut tx,
        server,
        EdgeTarget::Edge,
        &[
            RoutedHost {
                hostname: "App.Example.com".into(),
                org_id: Some(org_id),
                domain_id: None,
            },
            RoutedHost {
                hostname: "custom.example.com".into(),
                org_id: Some(org_id),
                domain_id: None,
            },
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // A custom certificate covers one name; the other gets an ACME order
    // that fails (unreachable CA) and reports why.
    let (c, k) = chain(&["custom.example.com"], -1, 60);
    let up = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates/upload"),
            json!({"name": "Custom", "chain_pem": c, "key_pem": k}),
        )
        .await,
        201,
    );
    let custom_id = up["certificate"]["id"].as_str().unwrap().to_owned();
    let status_url = format!(
        "/api/v1/orgs/{org}/certificates/status?hostnames=app.example.com,custom.example.com,unrouted.example.com"
    );
    wait_for("the failed order", Duration::from_secs(30), || async {
        let v = expect(&api.get(&status_url).await, 200);
        v["items"][0]["state"] == "failed"
    })
    .await;
    let v = expect(&api.get(&status_url).await, 200);
    let app = &v["items"][0];
    assert_eq!(app["hostname"], "app.example.com");
    assert!(app["reason"].as_str().unwrap().len() > 3, "{app}");
    assert!(app["next_attempt_at"].is_string());
    assert_eq!(app["deliveries"][0]["target"], "edge");
    let custom = &v["items"][1];
    assert_eq!(custom["state"], "valid");
    assert_eq!(custom["certificate"]["id"], custom_id.as_str());
    assert_eq!(custom["deliveries"][0]["applied"], false, "server offline");
    assert_eq!(v["items"][2]["state"], "none");
    // The automatic certificate is listed with its failure.
    let list = expect(
        &api.get(&format!("/api/v1/orgs/{org}/certificates")).await,
        200,
    );
    let auto = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["auto"] == true)
        .unwrap()
        .clone();
    assert_eq!(auto["domains"], json!(["app.example.com"]));
    assert_eq!(auto["challenge"], "http-01");
    assert_eq!(auto["state"], "failed");
    assert!(auto["failures"].as_i64().unwrap() >= 1);
    // Backoff: no second attempt right away.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let again = expect(
        &api.get(&format!(
            "/api/v1/certificates/{}",
            auto["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    assert_eq!(again["failures"], 1, "retried before the backoff elapsed");
    // The desired set of the server's edge holds the custom certificate.
    let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT unnest(certificate_ids) FROM cert_distributions WHERE server_id = $1 AND target = 'edge'",
    )
    .bind(server.as_uuid())
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(ids, vec![custom_id.parse::<uuid::Uuid>().unwrap()]);
    let rev: i64 =
        sqlx::query_scalar("SELECT desired_revision FROM cert_distributions WHERE server_id = $1")
            .bind(server.as_uuid())
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(rev >= 1);
    // Unrouting a name drops it from the set (revision moves on).
    let mut tx = db.pool.begin().await.unwrap();
    set_routed_hosts(&mut tx, server, EdgeTarget::Edge, &[])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    wait_for("the empty set", Duration::from_secs(10), || async {
        let n: i64 = sqlx::query_scalar(
            "SELECT cardinality(certificate_ids)::bigint FROM cert_distributions WHERE server_id = $1",
        )
        .bind(server.as_uuid())
        .fetch_one(&db.pool)
        .await
        .unwrap();
        n == 0
    })
    .await;
    // The unused automatic certificate (never issued) is removed.
    wait_for(
        "the unused order to go",
        Duration::from_secs(10),
        || async {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM certificates WHERE auto")
                .fetch_one(&db.pool)
                .await
                .unwrap();
            n == 0
        },
    )
    .await;
    s.shutdown().await;
}

/// The certificates in the desired set of `server`'s edge.
async fn edge_set(db: &TestDatabase, server: ServerId) -> Vec<uuid::Uuid> {
    sqlx::query_scalar(
        "SELECT unnest(certificate_ids) FROM cert_distributions WHERE server_id = $1 AND target = 'edge'",
    )
    .bind(server.as_uuid())
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// The ID of the only certificate for `host`, given material as if issued.
async fn issued(db: &TestDatabase, host: &str) -> uuid::Uuid {
    sqlx::query_scalar(
        "UPDATE certificates SET chain_pem = 'x', key_ciphertext = 'x', sans = domains,
                fingerprint_sha256 = md5(id::text), issue_state = 'idle', last_error = NULL,
                not_before = now(), not_after = now() + interval '80 days',
                renew_after = now() + interval '50 days'
         WHERE domains = ARRAY[$1] RETURNING id",
    )
    .bind(host)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

/// The page of names nothing is linked to has certificates too (n92).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_nothing_is_linked_to_keep_or_get_a_certificate() {
    use kubeify_db::certs as cdb;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "300ms"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                "https://127.0.0.1:9/dir",
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let (a, b) = (
        add_server(&db, "web-1").await,
        add_server(&db, "web-2").await,
    );
    let route = async |server: ServerId, hosts: &[&str]| {
        let hosts: Vec<RoutedHost> = hosts
            .iter()
            .map(|h| RoutedHost {
                hostname: (*h).to_owned(),
                org_id: Some(OrgId::from_uuid(org)),
                domain_id: None,
            })
            .collect();
        let mut tx = db.pool.begin().await.unwrap();
        set_routed_hosts(&mut tx, server, EdgeTarget::Edge, &hosts)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    let count = async |host: &str| {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM certificates WHERE domains = ARRAY[$1] AND issue_state = 'failed'",
        )
        .bind(host)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };

    // A name with a certificate stops being routed: the server keeps it.
    route(a, &["old.example.com"]).await;
    wait_for("the order", Duration::from_secs(30), || async {
        count("old.example.com").await == 1
    })
    .await;
    let old = issued(&db, "old.example.com").await;
    wait_for("the certificate", Duration::from_secs(10), || async {
        edge_set(&db, a).await == [old]
    })
    .await;
    route(a, &[]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(edge_set(&db, a).await, [old]);
    // Dedicated to another organization: its key goes.
    let dedicate = async |org: Option<uuid::Uuid>| {
        sqlx::query("UPDATE servers SET dedicated_org_id = $2 WHERE id = $1")
            .bind(a.as_uuid())
            .bind(org)
            .execute(&db.pool)
            .await
            .unwrap();
    };
    let other = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO orgs (id, name, slug) VALUES ($1, 'Other', 'other')")
        .bind(other)
        .execute(&db.pool)
        .await
        .unwrap();
    dedicate(Some(other)).await;
    wait_for("the key to go", Duration::from_secs(10), || async {
        edge_set(&db, a).await.is_empty()
    })
    .await;
    dedicate(None).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(edge_set(&db, a).await.is_empty(), "it does not come back");

    let mut conn = db.pool.acquire().await.unwrap();
    let edge = ["edge".to_owned()];
    let own = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let limits = cdb::UnlinkedLimits {
        per_server: 4,
        per_domain: 2,
        unverified: 3,
    };
    let known = async || {
        sqlx::query_scalar::<_, String>(
            "SELECT hostname FROM tls_unlinked_hosts WHERE server_id = $1 ORDER BY hostname",
        )
        .bind(b.as_uuid())
        .fetch_all(&db.pool)
        .await
        .unwrap()
    };
    // Names something is linked to on any server, wildcards included.
    route(a, &["*.shop.example.com", "app.example.com"]).await;
    let asked = own(&[
        "login.shop.example.com",
        "app.example.com",
        "a.b.shop.example.com",
    ]);
    let mut linked = cdb::linked_names(&mut *conn, &asked).await.unwrap();
    linked.sort();
    assert_eq!(linked, ["app.example.com", "login.shop.example.com"]);

    // The database keeps what a report may add bounded. The leader's own
    // checks would race with the rows, so this is one transaction.
    let mut tx = db.pool.begin().await.unwrap();
    let many = own(&["a.x.org", "b.x.org", "c.x.org", "a.y.org", "a.z.org"]);
    cdb::report_unlinked_hosts(&mut tx, b, &edge, &many, limits)
        .await
        .unwrap();
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT hostname FROM tls_unlinked_hosts WHERE server_id = $1 ORDER BY hostname",
    )
    .bind(b.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rows, ["a.x.org", "a.y.org", "b.x.org"]);
    // A failed check forgets the name; no answer does too, unless the name
    // was verified before.
    cdb::record_unlinked_check(&mut tx, b, "a.x.org", Some(false))
        .await
        .unwrap();
    cdb::record_unlinked_check(&mut tx, b, "a.y.org", None)
        .await
        .unwrap();
    cdb::record_unlinked_check(&mut tx, b, "b.x.org", Some(true))
        .await
        .unwrap();
    cdb::record_unlinked_check(&mut tx, b, "b.x.org", None)
        .await
        .unwrap();
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT hostname FROM tls_unlinked_hosts WHERE server_id = $1 AND verified_at IS NOT NULL",
    )
    .bind(b.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rows, ["b.x.org"]);
    cdb::record_unlinked_check(&mut tx, b, "b.x.org", Some(false))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(known().await.is_empty());

    // Attempts are counted, not certificates.
    for (host, domain, ok) in [
        ("a.x.org", "x.org", true),
        ("a.x.org", "x.org", true),
        ("b.x.org", "x.org", false),
        ("a.y.org", "y.org", true),
        ("a.z.org", "z.org", false),
    ] {
        let taken = cdb::take_unlinked_order(&mut conn, host, domain, 3, 2)
            .await
            .unwrap();
        assert_eq!(taken, ok, "{host}");
    }

    // A verified name whose DNS (checked again before the order) points
    // elsewhere is never ordered; one that points at the server is, quietly:
    // not in the instance's list, no activity entry for the failure.
    sqlx::query(
        "INSERT INTO server_routing (server_id, public_address) VALUES ($1, '127.0.0.1')
         ON CONFLICT (server_id) DO UPDATE SET public_address = '127.0.0.1'",
    )
    .bind(b.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    for host in ["moved.invalid", "localhost"] {
        sqlx::query(
            "INSERT INTO tls_unlinked_hosts (server_id, target, hostname, reported_at, verified_at)
             VALUES ($1, 'edge', $2, now(), now())",
        )
        .bind(b.as_uuid())
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    wait_for("the page's order", Duration::from_secs(30), || async {
        count("localhost").await == 1
    })
    .await;
    assert_eq!(count("moved.invalid").await, 0);
    let list = expect(&api.get("/api/v1/instance/certificates").await, 200);
    assert!(!contains_str(&list, "localhost"), "{list}");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'certificate.issue_failed' AND target_label = 'localhost'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 0);
    let page = issued(&db, "localhost").await;
    wait_for(
        "the page's certificate",
        Duration::from_secs(10),
        || async { edge_set(&db, b).await == [page] },
    )
    .await;
    // Linked there: the page's certificate serves until the name has its own.
    route(b, &["localhost"]).await;
    wait_for("the name's own order", Duration::from_secs(30), || async {
        count("localhost").await == 1
    })
    .await;
    assert_eq!(edge_set(&db, b).await, [page]);
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http01_responder_answers_live_tokens_only() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    // A certificate row to hang tokens on. A custom one: an ACME row would
    // get an issuance job that fails fast against the closed test CA and
    // whose cleanup deletes every challenge of the certificate (racing
    // the requests below).
    let cid = uuid::Uuid::now_v7();
    {
        let mut conn = db.pool.acquire().await.unwrap();
        kubeify_db::certs::insert_certificate(
            &mut conn,
            &kubeify_db::certs::NewCertificate {
                id: cid,
                org_id: Some(OrgId::from_uuid(org)),
                source: "custom",
                name: "tokens",
                domains: &["www.example.com".to_owned()],
                auto: false,
                challenge: None,
                dns_provider_id: None,
                key_type: "ecdsa_p256",
                created_by: None,
            },
        )
        .await
        .unwrap();
    }
    let jobs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE payload->>'certificate_id' = $1")
            .bind(cid.to_string())
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(jobs, 0, "no issuance job for the token's certificate");
    // Wildcards need DNS-01.
    let e = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates"),
            json!({"domains": ["*.example.com"], "challenge": "http-01"}),
        )
        .await,
        422,
    );
    assert_eq!(e["errors"][0]["code"], "wildcard_needs_dns01");
    let now = OffsetDateTime::now_utc();
    kubeify_db::certs::put_http_challenge(
        &db.pool,
        "tok_ABC-123",
        "tok_ABC-123.thumb",
        cid,
        "www.example.com",
        now + time::Duration::minutes(5),
    )
    .await
    .unwrap();
    kubeify_db::certs::put_http_challenge(
        &db.pool,
        "old",
        "old.thumb",
        cid,
        "www.example.com",
        now - time::Duration::minutes(1),
    )
    .await
    .unwrap();
    let http = reqwest::Client::new();
    let url = |t: &str| format!("http://{}/.well-known/acme-challenge/{t}", s.local_addr());
    let r = http.get(url("tok_ABC-123")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert_eq!(r.text().await.unwrap(), "tok_ABC-123.thumb");
    assert_eq!(http.get(url("old")).send().await.unwrap().status(), 404);
    assert_eq!(http.get(url("missing")).send().await.unwrap().status(), 404);
    assert_eq!(http.get(url("a.b")).send().await.unwrap().status(), 404);
    s.shutdown().await;
}

/// Many routed names while the CA hangs (accepts connections, never
/// answers): issuance jobs must not hold the connection pool while they
/// wait for the account registration, so the API stays responsive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hanging_ca_does_not_starve_the_pool() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let blackhole = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = blackhole.local_addr().unwrap().port();
    // Keep accepted sockets open without answering.
    let held = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let h = held.clone();
    std::thread::spawn(move || {
        for s in blackhole.incoming().flatten() {
            h.lock().unwrap().push(s);
        }
    });
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "300ms"),
            (
                "KUBEIFY_CERTS_ACME_DIRECTORY_URL",
                &format!("https://127.0.0.1:{port}/dir"),
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let server = add_server(&db, "busy-1").await;
    let hosts: Vec<RoutedHost> = (0..16)
        .map(|i| RoutedHost {
            hostname: format!("app{i}.example.com"),
            org_id: Some(OrgId::from_uuid(org)),
            domain_id: None,
        })
        .collect();
    let mut tx = db.pool.begin().await.unwrap();
    set_routed_hosts(&mut tx, server, EdgeTarget::Edge, &hosts)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // Orders start and block on the CA.
    wait_for("orders in flight", Duration::from_secs(15), || async {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM certificates WHERE issue_state = 'issuing'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        n >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for _ in 0..20 {
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            api.get(&format!("/api/v1/orgs/{org}/certificates")),
        )
        .await
        .expect("the API answered within 5 s");
        assert_eq!(r.0.as_u16(), 200, "{}", r.1);
    }
    drop(held);
    s.shutdown().await;
}

async fn wait_not_issuing(db: &TestDatabase, ids: &[String]) {
    wait_for("orders finished", Duration::from_secs(30), || async {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM certificates
             WHERE id::text = ANY($1) AND (issue_state = 'issuing' OR last_error IS NULL)",
        )
        .bind(ids)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        n == 0
    })
    .await;
}

/// Council P5 R1 (DS M3, GLM F2): "renew now" on a first order that keeps
/// failing (no material yet) has the cooldown too, and every certificate
/// gets at most three forced orders a day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forced_orders_have_a_cooldown_and_a_daily_cap() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let c = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates"),
            json!({"domains": ["renew.t3.net"]}),
        )
        .await,
        201,
    );
    let id = c["certificate"]["id"].as_str().unwrap().to_owned();
    wait_not_issuing(&db, std::slice::from_ref(&id)).await;
    let renew = || {
        let api = &api;
        let id = &id;
        async move {
            let (st, v) = api
                .post(&format!("/api/v1/certificates/{id}/renew"), json!({}))
                .await;
            (st.as_u16(), v)
        }
    };
    let pool = db.pool.clone();
    let age = |id: String| {
        let pool = pool.clone();
        async move {
            // As if every earlier request and attempt was two minutes ago.
            sqlx::query(
            "UPDATE certificates SET updated_at = now() - interval '2 minutes' WHERE id = $1::uuid",
        )
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
            sqlx::query(
            "UPDATE certificate_forced_renewals SET requested_at = requested_at - interval '2 minutes'
             WHERE certificate_id = $1::uuid",
        )
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
            // So the next wait sees this attempt end.
            sqlx::query("UPDATE certificates SET last_error = NULL WHERE id = $1::uuid")
                .bind(&id)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    // The failed first order just happened: the cooldown applies even
    // though there is no material.
    let (st, v) = renew().await;
    assert_eq!(st, 429, "{v}");
    for i in 0..3 {
        age(id.clone()).await;
        let (st, v) = renew().await;
        assert_eq!(st, 202, "forced order {i}: {v}");
        // Straight away again: cooldown, or a conflict while the order
        // just started is still running.
        let (st, v) = renew().await;
        assert!(st == 429 || st == 409, "{st}: {v}");
        wait_not_issuing(&db, std::slice::from_ref(&id)).await;
    }
    age(id.clone()).await;
    let (st, v) = renew().await;
    assert_eq!(st, 429, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("3 times"), "{v}");
    s.shutdown().await;
}

/// Council P5 R1 (DS M3): an organization's new orders take tokens from its
/// budget before the CA is contacted; the rest wait with a reason (never a
/// CA failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_orders_wait_for_the_org_budget() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            ("KUBEIFY_CERTS_ORG_ORDERS_BURST", "2"),
            ("KUBEIFY_CERTS_ORG_ORDERS_PER_HOUR", "1"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let mut ids = Vec::new();
    for i in 0..5 {
        let c = expect(
            &api.post(
                &format!("/api/v1/orgs/{org}/certificates"),
                json!({"domains": [format!("burst{i}.t3.net")]}),
            )
            .await,
            201,
        );
        ids.push(c["certificate"]["id"].as_str().unwrap().to_owned());
    }
    wait_not_issuing(&db, &ids).await;
    let rows: Vec<(i32, String)> = sqlx::query_as(
        "SELECT failures, last_error FROM certificates WHERE id::text = ANY($1) ORDER BY failures",
    )
    .bind(&ids)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let waiting = rows
        .iter()
        .filter(|(f, e)| *f == 0 && e.contains("new certificate requests per hour"))
        .count();
    let ordered = rows.iter().filter(|(f, _)| *f == 1).count();
    assert_eq!((ordered, waiting), (2, 3), "{rows:?}");
    // The jobs ran in the `acme` class with one job per org at once.
    let keys: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT fairness_key FROM jobs WHERE kind = 'cert.issue'")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(keys, vec![format!("acme:org:{org}")]);
    s.shutdown().await;
}

/// Council P5 R1 (DS L11): a first issuance that keeps failing notifies
/// once; instance admins can make Kubeify forget the ACME account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_first_orders_notify_and_the_account_can_be_forgotten() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h")]).await;
    let api = Api::new(&s, Some(&owner));
    let c = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/certificates"),
            json!({"domains": ["never.t3.net"]}),
        )
        .await,
        201,
    );
    let id = c["certificate"]["id"].as_str().unwrap().to_owned();
    wait_not_issuing(&db, std::slice::from_ref(&id)).await;
    let events = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM notification_events WHERE kind = 'certificate.issue_failed'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    assert_eq!(events().await, 0, "one failure does not notify");
    for _ in 0..3 {
        sqlx::query(
            "UPDATE certificates SET updated_at = now() - interval '2 minutes' WHERE id = $1::uuid",
        )
        .bind(&id)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM certificate_forced_renewals")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE certificates SET last_error = NULL WHERE id = $1::uuid")
            .bind(&id)
            .execute(&db.pool)
            .await
            .unwrap();
        expect(
            &api.post(&format!("/api/v1/certificates/{id}/renew"), json!({}))
                .await,
            202,
        );
        wait_not_issuing(&db, std::slice::from_ref(&id)).await;
    }
    let failures: i32 = sqlx::query_scalar("SELECT failures FROM certificates WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(failures, 4);
    assert_eq!(events().await, 1, "notified once, not on every failure");

    // Forget the ACME account (typed confirmation: the directory's host).
    sqlx::query(
        "INSERT INTO acme_accounts (id, directory_url, account_url, credentials)
         VALUES (gen_random_uuid(), 'https://127.0.0.1:9/directory', 'https://ca/acct/1', '\\x00')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let member = common::user(&db, "member@example.com").await;
    member_of(&api, &org, member.id.as_uuid()).await;
    expect(
        &Api::new(&s, Some(&member))
            .post(
                "/api/v1/instance/acme/account/forget",
                json!({"confirm": "127.0.0.1"}),
            )
            .await,
        403,
    );
    expect(
        &api.post(
            "/api/v1/instance/acme/account/forget",
            json!({"confirm": "letsencrypt.org"}),
        )
        .await,
        422,
    );
    let v = expect(
        &api.post(
            "/api/v1/instance/acme/account/forget",
            json!({"confirm": "127.0.0.1"}),
        )
        .await,
        200,
    );
    assert_eq!(v["account_url"], Value::Null);
    expect(
        &api.post(
            "/api/v1/instance/acme/account/forget",
            json!({"confirm": "127.0.0.1"}),
        )
        .await,
        409,
    );
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'acme_account.forget'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(audited, 1);
    s.shutdown().await;
}

async fn member_of(api: &Api, org: &uuid::Uuid, user: uuid::Uuid) {
    member(api, org, user, BuiltinRole::Admin).await;
}

/// Council P5 R1 (DS L10): DNS-01 records an order left behind (the process
/// died before cleaning up) are removed by the reconciler.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leftover_dns01_records_are_swept() {
    use axum::extract::Path as AxPath;
    use axum::routing::delete;
    let deleted = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let d = deleted.clone();
    let cf = axum::Router::new().route(
        "/zones/{zone}/dns_records/{id}",
        delete(move |AxPath((zone, id)): AxPath<(String, String)>| {
            let d = d.clone();
            async move {
                d.lock().unwrap().push(format!("{zone}/{id}"));
                // A provider that never answers (DS 5 #3).
                if zone == "slow" {
                    tokio::time::sleep(Duration::from_secs(600)).await;
                }
                axum::Json(json!({"success": true, "result": {"id": id}}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, cf).await.unwrap() });

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // The test sweeps itself: hold the `certs` leadership so the server's
    // reconciler does not run a pass in between.
    let held = tokio_util::sync::CancellationToken::new();
    let (mut leader, election) =
        kubeify_db::LeaderElection::new(&db.pool, kubeify_server::certs::ROLE, "test")
            .spawn(held.clone());
    leader.acquired().await.unwrap();
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            ("KUBEIFY_CLOUDFLARE_API_URL", &format!("http://{addr}")),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/dns-providers"),
            json!({"name": "CF", "kind": "cloudflare", "zones": ["t3.net"],
                   "credentials": {"api_token": "tok"}}),
        )
        .await,
        201,
    );
    let provider = p["id"].as_str().unwrap().to_owned();
    let insert = |age: &'static str, reference: &'static str| {
        let pool = db.pool.clone();
        let provider = provider.clone();
        async move {
            sqlx::query(
                "INSERT INTO acme_dns_records (id, provider_id, record, created_at)
                 VALUES (gen_random_uuid(), $1::uuid, $2, now() - $3::interval)",
            )
            .bind(&provider)
            .bind(json!({"fqdn": "_acme-challenge.x.t3.net", "value": "v",
                         "zone": "t3.net", "provider_ref": reference}))
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    insert("2 hours", "zone1/old").await;
    insert("1 minute", "zone1/fresh").await;
    let n = kubeify_server::certs::acme::sweep_dns_records(s.state())
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(*deleted.lock().unwrap(), vec!["zone1/old".to_owned()]);
    let left: Vec<serde_json::Value> = sqlx::query_scalar("SELECT record FROM acme_dns_records")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        left[0]["provider_ref"], "zone1/fresh",
        "a running order's record stays"
    );
    // A concurrent sweep never takes a claimed record.
    sqlx::query(
        "UPDATE acme_dns_records SET created_at = now() - interval '2 hours', claimed_at = now()",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let n = kubeify_server::certs::acme::sweep_dns_records(s.state())
        .await
        .unwrap();
    assert_eq!(n, 0);

    // Council R2 (DS 5 #3): a provider that hangs costs one sweep its
    // budget at most, and is not asked again in that sweep.
    sqlx::query("DELETE FROM acme_dns_records")
        .execute(&db.pool)
        .await
        .unwrap();
    deleted.lock().unwrap().clear();
    insert("2 hours", "slow/a").await;
    insert("3 hours", "slow/b").await;
    let started = std::time::Instant::now();
    let n =
        kubeify_server::certs::acme::sweep_dns_records_within(s.state(), Duration::from_secs(2))
            .await
            .unwrap();
    assert_eq!(n, 0);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        deleted.lock().unwrap().len(),
        1,
        "the failing provider is asked once"
    );
    s.shutdown().await;
    held.cancel();
    election.await.unwrap();
}

/// Council R2 (DS 5 #6, M5): an org's RFC 2136 server may not be any of
/// Kubeify's own networks — the mesh, the installer's internal and edge
/// Docker networks, a control-plane host's addresses — and the check
/// fails closed when those networks cannot be loaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc2136_servers_stay_off_kubeify_networks() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
            (
                "KUBEIFY_AGENT_MESH_AVOID_CIDRS",
                "10.213.0.0/24,10.214.0.0/24",
            ),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let base = format!("/api/v1/orgs/{org}/dns-providers");
    sqlx::query(
        "INSERT INTO mesh_settings (provider, overlay_cidr) VALUES ('wireguard', '10.99.0.0/16')
         ON CONFLICT (id) DO UPDATE SET overlay_cidr = EXCLUDED.overlay_cidr",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO servers (id, name, status, is_control_plane, facts)
         VALUES ($1, 'cp-2', 'online', TRUE, '{\"host_addresses\": [\"198.51.100.77\"]}'::jsonb)",
    )
    .bind(ServerId::generate().as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    let provider = |name: &str, server: &str| {
        json!({"name": name, "kind": "rfc2136",
               "config": {"server": server, "tsig_key_name": "acme."},
               "credentials": {"tsig_secret": "c2VjcmV0c2VjcmV0"}})
    };
    for (i, server) in [
        "10.99.3.4:53",     // the mesh
        "10.213.0.9:53",    // the installer's internal network
        "10.214.0.9:53",    // its edge network
        "198.51.100.77:53", // a control-plane host
    ]
    .into_iter()
    .enumerate()
    {
        let e = expect(
            &api.post(&base, provider(&format!("p{i}"), server)).await,
            422,
        );
        assert_eq!(
            e["errors"][0]["code"], "address_not_allowed",
            "{server}: {e}"
        );
    }
    // Fails closed: the private networks cannot be loaded.
    sqlx::query("ALTER TABLE mesh_settings RENAME TO mesh_settings_away")
        .execute(&db.pool)
        .await
        .unwrap();
    let (st, v) = api.post(&base, provider("down", "203.0.113.53:53")).await;
    sqlx::query("ALTER TABLE mesh_settings_away RENAME TO mesh_settings")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(st.as_u16(), 503, "{v}");
    s.shutdown().await;
}
