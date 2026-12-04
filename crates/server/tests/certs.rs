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
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"user_id": user, "role_id": role.id().to_string()}),
        )
        .await,
        201,
    );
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
