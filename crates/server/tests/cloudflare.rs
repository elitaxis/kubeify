//! Cloudflare connections (n76) against a mock Cloudflare API and a real
//! Postgres: the API client (every call later phases use, pagination,
//! 429 retries, error mapping, size cap), connecting tokens (user and
//! account tokens, refused tokens, permissions per zone, write-only
//! token), the DNS provider API's `cloudflare` entries, the migration of
//! Cloudflare DNS providers, DNS-01 through a connection, alerts, and
//! Cloudflare's address ranges.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use kubeify_core::OrgId;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use kubeify_server::cloudflare::client::{
    CfError, Client, DnsRecordFilter, MarkOwner, NewCustomHostname, NewCustomHostnameSsl,
    NewDnsRecord, NewOriginCertificate, RetryPolicy, Rule, TokenKind, owned_comment,
};
use kubeify_server::cloudflare::{check, connections, ranges};
use serde_json::{Value, json};
use std::time::Duration;

use common::cloudflare::{ALL_PERMS, MockCloudflare, Perm};
use common::{Api, expect};

const CSR: &str = "-----BEGIN CERTIFICATE REQUEST-----\nMOCK\n-----END CERTIFICATE REQUEST-----\n";

fn fast() -> RetryPolicy {
    RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(10),
    }
}

/// Every client call Kubeify's later phases use, against the mock.
#[tokio::test]
async fn client_covers_the_api_surface() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme").account("acc2", "Other");
    let z1 = m.zone("example.com", "acc1", true);
    let mut zones = vec![(z1.clone(), ALL_PERMS.to_vec())];
    // 120 more zones: three pages of 50.
    for i in 0..120 {
        zones.push((
            m.zone(&format!("z{i}.test"), "acc1", false),
            vec![Perm::ZoneRead],
        ));
    }
    let zrefs: Vec<(&str, &[Perm])> = zones
        .iter()
        .map(|(z, p)| (z.as_str(), p.as_slice()))
        .collect();
    m.token("user-tok", None, &zrefs);
    m.token("acct-tok", Some("acc2"), &[]);
    let base = m.serve().await;
    let c = Client::new(&base, Some("user-tok")).with_retry(fast());

    // Tokens.
    let t = c.verify_token(None).await.unwrap();
    assert_eq!(t.kind, TokenKind::User);
    assert_eq!(t.status.status, "active");
    let a = Client::new(&base, Some("acct-tok")).with_retry(fast());
    let t = a.verify_token(None).await.unwrap();
    assert_eq!(t.kind, TokenKind::Account);
    assert_eq!(t.account_id.as_deref(), Some("acc2"));
    let bad = Client::new(&base, Some("nope")).with_retry(fast());
    assert!(matches!(
        bad.verify_token(None).await,
        Err(CfError::Auth(_))
    ));
    assert!(format!("{bad:?}").contains("redacted"));

    // Accounts and zones (paginated).
    assert_eq!(c.accounts().await.unwrap()[0].id, "acc1");
    assert_eq!(c.zones(None).await.unwrap().len(), 121);
    let one = c.zones(Some("example.com")).await.unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].account.id, "acc1");
    assert_eq!(c.zone(&z1).await.unwrap().name, "example.com");

    // DNS records.
    let rec = NewDnsRecord {
        record_type: "A".into(),
        name: "app.example.com".into(),
        content: "192.0.2.10".into(),
        ttl: 1,
        proxied: Some(true),
        comment: Some(owned_comment("abcde12345", "app")),
        tags: vec![],
    };
    let r = c.create_dns_record(&z1, &rec).await.unwrap();
    assert_eq!(r.owner("abcde12345"), MarkOwner::Ours);
    assert_eq!(r.proxied, Some(true));
    let mut rec2 = rec.clone();
    rec2.content = "192.0.2.11".into();
    assert_eq!(
        c.update_dns_record(&z1, &r.id, &rec2)
            .await
            .unwrap()
            .content,
        "192.0.2.11"
    );
    let p = c
        .patch_dns_record(&z1, &r.id, &json!({"proxied": false}))
        .await
        .unwrap();
    assert_eq!(p.proxied, Some(false));
    let found = c
        .dns_records(
            &z1,
            &DnsRecordFilter {
                name: Some("app.example.com".into()),
                record_type: Some("A".into()),
                comment_startswith: Some("Managed by Kubeify".into()),
                name_endswith: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    let mut invalid = rec.clone();
    invalid.content = "not-an-ip".into();
    assert!(matches!(
        c.create_dns_record(&z1, &invalid).await,
        Err(CfError::Invalid { status: 400, .. })
    ));
    c.delete_dns_record(&z1, &r.id).await.unwrap();
    c.delete_dns_record(&z1, &r.id).await.unwrap(); // gone already: fine

    // Origin CA.
    let oc = c
        .create_origin_certificate(&NewOriginCertificate {
            csr: CSR.into(),
            hostnames: vec!["example.com".into(), "*.example.com".into()],
            request_type: "origin-ecc".into(),
            requested_validity: 5475,
        })
        .await
        .unwrap();
    assert!(oc.certificate.contains("BEGIN CERTIFICATE"));
    assert_eq!(c.origin_certificates(&z1).await.unwrap().len(), 1);
    assert_eq!(
        c.origin_certificate(&oc.id).await.unwrap().hostnames.len(),
        2
    );
    c.revoke_origin_certificate(&oc.id).await.unwrap();
    assert!(
        c.origin_certificate(&oc.id)
            .await
            .unwrap()
            .revoked_at
            .is_some()
    );
    let other_zone = c
        .create_origin_certificate(&NewOriginCertificate {
            csr: CSR.into(),
            hostnames: vec!["elsewhere.net".into()],
            request_type: "origin-ecc".into(),
            requested_validity: 7,
        })
        .await
        .unwrap_err();
    assert!(other_zone.errors().unwrap().has(1010), "{other_zone}");

    // Rulesets: no entry point yet, then one Kubeify rule beside the
    // owner's.
    assert!(
        c.phase_entrypoint(&z1, "http_config_settings")
            .await
            .unwrap()
            .is_none()
    );
    let owners = Rule {
        id: None,
        reference: Some("owner_rule".into()),
        expression: "http.host eq \"www.example.com\"".into(),
        description: Some("the owner's".into()),
        action: "set_config".into(),
        action_parameters: json!({"ssl": "full"}),
        enabled: Some(true),
    };
    let rs = c
        .put_phase_entrypoint(&z1, "http_config_settings", std::slice::from_ref(&owners))
        .await
        .unwrap();
    let ours = Rule {
        reference: Some("kubeify_ssl_app".into()),
        expression: "http.host eq \"app.example.com\"".into(),
        description: Some("Kubeify: Full (strict) for app.example.com".into()),
        action_parameters: json!({"ssl": "strict"}),
        ..owners.clone()
    };
    let rs = c.add_rule(&z1, &rs.id, &ours).await.unwrap();
    assert_eq!(rs.rules.len(), 2);
    let ours_ref = |r: &Rule| r.reference.as_deref() == Some("kubeify_ssl_app");
    let added = rs.rules.iter().find(|r| ours_ref(r)).unwrap().clone();
    let rid = added.id.clone().unwrap();
    let mut changed = ours.clone();
    changed.action_parameters = json!({"ssl": "full"});
    let rs = c.update_rule(&z1, &rs.id, &rid, &changed).await.unwrap();
    assert_eq!(
        rs.rules
            .iter()
            .find(|r| ours_ref(r))
            .unwrap()
            .action_parameters["ssl"],
        "full"
    );
    c.delete_rule(&z1, &rs.id, &rid).await.unwrap();
    let rs = c
        .phase_entrypoint(&z1, "http_config_settings")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rs.rules.len(), 1);
    assert!(!ours_ref(&rs.rules[0]));

    // Zone settings.
    assert_eq!(
        c.zone_setting(&z1, "tls_client_auth").await.unwrap().value,
        "off"
    );
    let s = c
        .set_zone_setting(&z1, "tls_client_auth", &json!("on"))
        .await
        .unwrap();
    assert_eq!(s.value, "on");

    // Custom hostnames and the fallback origin.
    assert!(c.fallback_origin(&z1).await.unwrap().is_none());
    c.set_fallback_origin(&z1, "fallback.example.com")
        .await
        .unwrap();
    assert_eq!(
        c.fallback_origin(&z1)
            .await
            .unwrap()
            .unwrap()
            .origin
            .as_deref(),
        Some("fallback.example.com")
    );
    let ch = c
        .create_custom_hostname(
            &z1,
            &NewCustomHostname {
                hostname: "store.alice.test".into(),
                ssl: NewCustomHostnameSsl {
                    method: "http".into(),
                    cert_type: "dv".into(),
                    settings: Value::Null,
                },
                custom_origin_server: Some("app.example.com".into()),
                custom_origin_sni: None,
                custom_metadata: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        ch.ssl.as_ref().unwrap().status.as_deref(),
        Some("pending_validation")
    );
    assert!(ch.ownership_verification.as_ref().unwrap().name.is_some());
    assert_eq!(
        c.custom_hostnames(&z1, Some("store.alice.test"))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        c.custom_hostname(&z1, &ch.id).await.unwrap().hostname,
        "store.alice.test"
    );
    c.patch_custom_hostname(
        &z1,
        &ch.id,
        &json!({"ssl": {"method": "txt", "type": "dv"}}),
    )
    .await
    .unwrap();
    c.delete_custom_hostname(&z1, &ch.id).await.unwrap();
    c.delete_fallback_origin(&z1).await.unwrap();

    // Errors: a zone the token lacks DNS on, an unknown object.
    let z2 = &zones[1].0;
    assert!(matches!(
        c.dns_records(z2, &DnsRecordFilter::default()).await,
        Err(CfError::Forbidden(_))
    ));
    assert!(matches!(
        c.custom_hostname(&z1, "missing").await,
        Err(CfError::NotFound(_))
    ));

    // 429: retried (Retry-After: 0), then given up.
    m.throttle(2);
    assert_eq!(c.zone(&z1).await.unwrap().id, z1);
    m.throttle(10);
    assert!(matches!(
        c.zone(&z1).await,
        Err(CfError::RateLimited { .. })
    ));
    m.throttle(0);

    // An answer over the cap is refused.
    assert!(matches!(
        c.raw(reqwest::Method::GET, "huge", &[], None).await,
        Err(CfError::TooLarge)
    ));

    // Probes stop at the deadline: what is left stays unknown.
    let entries: Vec<_> = c
        .zones(Some("example.com"))
        .await
        .unwrap()
        .iter()
        .map(check::ZoneEntry::from_zone)
        .collect();
    let (late, complete) =
        check::probe_zones(&c, entries.clone(), Some(tokio::time::Instant::now())).await;
    assert!(!complete);
    assert_eq!(
        late[0].grant(check::Capability::DnsRecords),
        check::Grant::Unknown
    );
    let (done, complete) = check::probe_zones(&c, entries, None).await;
    assert!(complete);
    assert_eq!(
        done[0].grant(check::Capability::DnsRecords),
        check::Grant::Granted
    );
    assert_eq!(
        done[0].grant(check::Capability::CustomHostnames),
        check::Grant::Granted
    );

    // /ips needs no token.
    m.set_ips(&["104.16.0.0/13"], &["2606:4700::/32"]);
    let ips = Client::new(&base, None).ips().await.unwrap();
    assert_eq!(ips.ipv4_cidrs, vec!["104.16.0.0/13"]);
}

async fn member(api: &Api, org: &uuid::Uuid, user: uuid::Uuid, role: BuiltinRole) {
    common::add_member(
        api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": user, "role_id": role.id().to_string()}),
    )
    .await;
}

/// Connecting tokens through the API: verified, checked per zone,
/// write-only, audited, permission-checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_tokens() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme Corp");
    let full = m.zone("acme.test", "acc1", true);
    let dns_only = m.zone("legacy.test", "acc1", false);
    m.token(
        "tok-full",
        None,
        &[
            (&full, &ALL_PERMS),
            (&dns_only, &[Perm::ZoneRead, Perm::Dns]),
        ],
    );
    m.token("tok-acct", Some("acc1"), &[(&full, &ALL_PERMS)]);
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CLOUDFLARE_API_URL", &base)]).await;
    let api = Api::new(&s, Some(&owner));
    let coll = format!("/api/v1/orgs/{org}/cloudflare-connections");

    // The pre-filled link.
    let t = expect(&api.get("/api/v1/cloudflare/token-template").await, 200);
    assert!(
        t["user_token_url"]
            .as_str()
            .unwrap()
            .starts_with("https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=")
    );
    assert!(
        t["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["label"] == "Zone → Config Rules → Edit" && p["prefilled"] == false)
    );

    // A refused token is an input error and stores nothing.
    let r = api.post(&coll, json!({"api_token": "wrong"})).await;
    let body = expect(&r, 422);
    assert!(body.to_string().contains("token_refused"), "{body}");
    assert_eq!(
        expect(&api.get(&coll).await, 200)["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // A user token: zones and capabilities per zone.
    let c = expect(
        &api.post(&coll, json!({"api_token": " tok-full "})).await,
        201,
    );
    assert_eq!(c["name"], "Acme Corp", "named after the only account");
    assert_eq!(c["status"], "limited", "{c}");
    assert_eq!(c["token_kind"], "user");
    let zones = c["zones"].as_array().unwrap();
    assert_eq!(zones.len(), 2);
    let acme = zones.iter().find(|z| z["name"] == "acme.test").unwrap();
    for cap in [
        "dns_records",
        "ssl_certificates",
        "config_rules",
        "zone_settings",
        "custom_hostnames",
    ] {
        assert_eq!(
            acme["capabilities"][cap]["grant"], "granted",
            "{cap}: {acme}"
        );
    }
    // A DNS-only token: SSL and Certificates is denied although Cloudflare
    // (and the mock) checks an Origin CA request's CSR before the
    // permission (live test 2026-12-12: the invalid-CSR probe alone said
    // "granted").
    let legacy = zones.iter().find(|z| z["name"] == "legacy.test").unwrap();
    assert_eq!(legacy["capabilities"]["dns_records"]["grant"], "granted");
    assert_eq!(
        legacy["capabilities"]["ssl_certificates"]["grant"],
        "denied"
    );
    assert_eq!(legacy["capabilities"]["config_rules"]["grant"], "denied");
    assert_eq!(legacy["capabilities"]["zone_settings"]["grant"], "denied");
    let caps = c["capabilities"].as_array().unwrap();
    let ssl = caps
        .iter()
        .find(|x| x["capability"] == "ssl_certificates")
        .unwrap();
    assert_eq!(ssl["status"], "partial");
    assert_eq!(ssl["missing_zones"][0]["zone"], "legacy.test");
    // The probes changed nothing at Cloudflare.
    {
        let i = m.inner.lock().unwrap();
        assert!(i.records.is_empty() && i.origin_certs.is_empty() && i.rulesets.is_empty());
        assert!(i.settings.is_empty() && i.custom_hostnames.is_empty());
    }
    // The token never comes back and is stored sealed.
    let id = c["id"].as_str().unwrap().to_owned();
    for v in [
        c.clone(),
        expect(&api.get(&coll).await, 200),
        expect(
            &api.get(&format!("/api/v1/cloudflare-connections/{id}"))
                .await,
            200,
        ),
    ] {
        assert!(!v.to_string().contains("tok-full"));
    }
    let raw: Vec<u8> =
        sqlx::query_scalar("SELECT token FROM cloudflare_connections WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("tok-full"));

    // The same token twice: refused.
    let r = api
        .post(&coll, json!({"api_token": "tok-full", "name": "Again"}))
        .await;
    expect(&r, 409);

    // An account token (its account found through /accounts).
    let a = expect(
        &api.post(
            &coll,
            json!({"api_token": "tok-acct", "name": "Account token"}),
        )
        .await,
        201,
    );
    assert_eq!(a["token_kind"], "account");
    assert_eq!(a["status"], "ok", "{a}");
    assert_eq!(a["accounts"][0]["id"], "acc1");
    let aid = a["id"].as_str().unwrap().to_owned();
    // A re-check uses the stored account.
    let a2 = expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{aid}/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(a2["status"], "ok");

    // Rename, replace the token (verified first), check.
    let one = format!("/api/v1/cloudflare-connections/{id}");
    let r = expect(&api.patch(&one, json!({"name": "Main"})).await, 200);
    assert_eq!(r["name"], "Main");
    expect(&api.patch(&one, json!({"api_token": "wrong"})).await, 422);
    expect(
        &api.patch(&one, json!({"api_token": "tok-acct"})).await,
        409,
    );

    // Permissions: an org member without provider:manage cannot see them;
    // a member of another org gets 404.
    let viewer = common::user(&db, "viewer@example.com").await;
    member(&api, &org, viewer.id.as_uuid(), BuiltinRole::Viewer).await;
    let vapi = Api::new(&s, Some(&viewer));
    expect(&vapi.get(&coll).await, 403);
    expect(&vapi.get(&one).await, 403);
    expect(
        &vapi.post(&coll, json!({"api_token": "tok-full"})).await,
        403,
    );
    expect(
        &vapi.get("/api/v1/instance/cloudflare-connections").await,
        403,
    );
    let stranger = common::user(&db, "stranger@example.com").await;
    expect(&Api::new(&s, Some(&stranger)).get(&one).await, 404);

    // Instance connections (instance admins).
    let inst = expect(
        &api.post(
            "/api/v1/instance/cloudflare-connections",
            json!({"api_token": "tok-full", "name": "Panel"}),
        )
        .await,
        201,
    );
    assert!(inst["org_id"].is_null());
    expect(
        &api.get(&format!(
            "/api/v1/cloudflare-connections/{}",
            inst["id"].as_str().unwrap()
        ))
        .await,
        200,
    );

    // Audited.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE target_type = 'cloudflare_connection' ORDER BY occurred_at",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    for a in [
        "cloudflare_connection.create",
        "cloudflare_connection.update",
        "cloudflare_connection.check",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a}: {actions:?}");
    }

    // A token Cloudflare later disables: the check says failed and one
    // notification goes out (not again on the next check).
    m.edit_token("tok-full", |t| t.status = "disabled".into());
    let f = expect(&api.post(&format!("{one}/check"), json!({})).await, 200);
    assert_eq!(f["status"], "failed", "{f}");
    expect(&api.post(&format!("{one}/check"), json!({})).await, 200);
    let failing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'cloudflare_connection.failing' AND target_id = $1",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(failing, 1);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.connection_failing'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);

    // A token expiring within 14 days: one warning.
    m.edit_token("tok-acct", |t| {
        t.expires_on = Some(
            (time::OffsetDateTime::now_utc() + time::Duration::days(5))
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
        );
    });
    let a3 = expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{aid}/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert!(a3["token_expires_at"].is_string());
    let expiring: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events WHERE kind = 'cloudflare.token_expiring'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(expiring, 1);

    // Delete (typed confirmation).
    expect(
        &api.delete(&one, Some(json!({"confirm": "nope"}))).await,
        422,
    );
    expect(
        &api.delete(&one, Some(json!({"confirm": "Main"}))).await,
        204,
    );
    expect(&api.get(&one).await, 404);
    s.shutdown().await;
}

/// The DNS provider API presents connections as `cloudflare` entries, and
/// creating a `cloudflare` provider creates a connection; DNS-01 uses the
/// connection that holds the zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_providers_bridge_and_dns01() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let z = m.zone("acme.test", "acc1", false);
    m.token("tok", None, &[(&z, &ALL_PERMS)]);
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(
        &db,
        &[
            ("KUBEIFY_CLOUDFLARE_API_URL", &base),
            ("KUBEIFY_CERTS_RECONCILE_INTERVAL", "1h"),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let providers = format!("/api/v1/orgs/{org}/dns-providers");

    let p = expect(
        &api.post(&providers, json!({"name": "CF", "kind": "cloudflare", "zones": ["ignored.test"], "credentials": {"api_token": "tok"}})).await,
        201,
    );
    assert_eq!(p["kind"], "cloudflare");
    assert_eq!(p["cloudflare_connection_id"], p["id"]);
    assert_eq!(
        p["zones"],
        json!(["acme.test"]),
        "zones come from Cloudflare"
    );
    let id = p["id"].as_str().unwrap().to_owned();
    expect(
        &api.get(&format!("/api/v1/cloudflare-connections/{id}"))
            .await,
        200,
    );
    let list = expect(&api.get(&providers).await, 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let one = format!("/api/v1/dns-providers/{id}");
    assert_eq!(expect(&api.get(&one).await, 200)["name"], "CF");
    let t = expect(&api.post(&format!("{one}/test"), json!({})).await, 200);
    assert_eq!(t["ok"], true, "{t}");
    assert!(t["message"].as_str().unwrap().contains("acme.test"));
    assert_eq!(
        expect(&api.patch(&one, json!({"name": "CF2"})).await, 200)["name"],
        "CF2"
    );
    expect(
        &api.post(
            &providers,
            json!({"name": "Bad", "kind": "cloudflare", "credentials": {"api_token": "x"}}),
        )
        .await,
        422,
    );

    // DNS-01 for a name in the zone: the connection, which puts the TXT
    // record in place and removes it.
    let mut conn = db.pool.acquire().await.unwrap();
    let cert = kubeify_db::certs::insert_certificate(
        &mut conn,
        &kubeify_db::certs::NewCertificate {
            id: uuid::Uuid::now_v7(),
            org_id: Some(OrgId::from_uuid(org)),
            source: "acme",
            name: "wild",
            domains: &["*.acme.test".to_owned()],
            auto: false,
            challenge: Some("dns-01"),
            dns_provider_id: None,
            key_type: "ecdsa_p256",
            created_by: None,
        },
    )
    .await
    .unwrap();
    let src = kubeify_server::certs::acme::provider_row_for(s.state(), &cert, "*.acme.test")
        .await
        .unwrap();
    assert_eq!(src.id().to_string(), id);
    let dns = kubeify_server::certs::acme::build_provider(s.state(), &src)
        .await
        .unwrap();
    let rec = dns
        .present("_acme-challenge.acme.test", "v1")
        .await
        .unwrap();
    assert_eq!(rec.zone, "acme.test");
    {
        let i = m.inner.lock().unwrap();
        let r = i.records.values().next().unwrap();
        assert_eq!(r["type"], "TXT");
        assert_eq!(r["content"], "\"v1\"");
        assert!(
            r["comment"]
                .as_str()
                .unwrap()
                .starts_with("Managed by Kubeify")
        );
    }
    dns.cleanup(&rec).await.unwrap();
    assert!(m.inner.lock().unwrap().records.is_empty());
    dns.cleanup(&rec).await.unwrap(); // Already gone, no new write.
    let changes: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE actor_type = 'system' AND action = 'cloudflare.dns.challenge' ORDER BY occurred_at",
    ).fetch_all(&db.pool).await.unwrap();
    assert_eq!(changes.len(), 2);
    for (change, op) in changes.iter().zip(["create", "delete"]) {
        assert_eq!(change["op"], op);
        assert_eq!(change["connection_id"], id);
        assert_eq!(change["zone_id"], z);
        assert_eq!(
            change["record_id"],
            rec.provider_ref.split_once('/').unwrap().1
        );
        assert_eq!(change["hostname"], rec.fqdn);
        assert!(!change.to_string().contains(&rec.value));
    }
    // A name outside every zone has no provider.
    let other =
        kubeify_server::certs::acme::provider_row_for(s.state(), &cert, "*.elsewhere.test").await;
    assert!(
        other.is_err(),
        "the only connection holds a zone, so it is not an open provider"
    );

    // Deleting the connection through the provider API clears the
    // certificates that named it.
    sqlx::query("UPDATE certificates SET dns_provider_id = $1::uuid WHERE id = $2")
        .bind(&id)
        .bind(cert.id)
        .execute(&db.pool)
        .await
        .unwrap();
    expect(
        &api.delete(&one, Some(json!({"confirm": "CF2"}))).await,
        204,
    );
    let left: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT dns_provider_id FROM certificates WHERE id = $1")
            .bind(cert.id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(left.is_none());
    s.shutdown().await;
}

/// Cloudflare DNS providers become connections (expand: copied, the old
/// row ignored; contract: removed), keep their sealed token until the
/// first successful check reseals it, and keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_providers_migrate_into_connections() {
    let m = MockCloudflare::new();
    m.account("acc1", "Acme");
    let z = m.zone("acme.test", "acc1", false);
    m.token("legacy-tok", None, &[(&z, &ALL_PERMS)]);
    let base = m.serve().await;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[("KUBEIFY_CLOUDFLARE_API_URL", &base)]).await;
    let api = Api::new(&s, Some(&owner));
    let org_id = OrgId::from_uuid(org);

    // A Cloudflare DNS provider as the previous release stored it.
    sqlx::query("ALTER TABLE dns_providers DROP CONSTRAINT dns_providers_kind_check")
        .execute(&db.pool)
        .await
        .unwrap();
    let legacy = |name: &'static str| {
        let state = s.state().clone();
        let pool = db.pool.clone();
        async move {
            let id = uuid::Uuid::now_v7();
            let ct = state
                .keyring
                .encrypt(
                    &kubeify_server::certs::acme::provider_context(Some(org_id), id),
                    br#"{"api_token":"legacy-tok"}"#,
                )
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO dns_providers (id, org_id, name, kind, zones, config, credentials)
                 VALUES ($1, $2, $3, 'cloudflare', '{acme.test}', '{}', $4)",
            )
            .bind(id)
            .bind(org)
            .bind(name)
            .bind(ct)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let first = legacy("Old CF").await;
    // The expand migration's copy.
    let expand = include_str!("../../db/migrations/20280201120000_cloudflare_connections.sql");
    let copy = &expand[expand.find("INSERT INTO cloudflare_connections").unwrap()..];
    sqlx::raw_sql(copy).execute(&db.pool).await.unwrap();
    // Both rows exist; the provider API lists it once, as a connection.
    let list = expect(
        &api.get(&format!("/api/v1/orgs/{org}/dns-providers")).await,
        200,
    );
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{list}");
    assert_eq!(items[0]["id"], first.to_string());
    assert_eq!(items[0]["cloudflare_connection_id"], first.to_string());
    let c = expect(
        &api.get(&format!("/api/v1/cloudflare-connections/{first}"))
            .await,
        200,
    );
    assert_eq!(c["status"], "unchecked");
    assert_eq!(c["migrated_from_dns_provider"], true);
    assert_eq!(c["zones"][0]["name"], "acme.test");

    // A provider a previous release created after the expand step, with a
    // name a connection now holds: the contract step copies and renames
    // it, then removes every Cloudflare provider row.
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/cloudflare-connections"),
            json!({"api_token": "legacy-tok", "name": "Clash"}),
        )
        .await,
        201,
    );
    let second = legacy("Clash").await;
    let contract =
        include_str!("../../db/migrations/20280201120001_cloudflare_dns_providers_contract.sql");
    sqlx::raw_sql(contract).execute(&db.pool).await.unwrap();
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM dns_providers WHERE kind = 'cloudflare'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
    let names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM cloudflare_connections ORDER BY created_at, id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&"Old CF".to_owned()));
    assert!(names.contains(&"Clash".to_owned()));
    assert!(names.iter().any(|n| n.starts_with("Clash (")), "{names:?}");
    let copied = kubeify_db::cloudflare::get_connection(&db.pool, second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(copied.token_format, "dns_provider");

    // The migrated token works; the first successful check reseals it.
    let checked = expect(
        &api.post(
            &format!("/api/v1/cloudflare-connections/{first}/check"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(checked["status"], "ok", "{checked}");
    assert_eq!(checked["migrated_from_dns_provider"], false);
    let row = kubeify_db::cloudflare::get_connection(&db.pool, first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.token_format, "token");
    assert_eq!(
        connections::token(s.state(), &row).await.unwrap().as_str(),
        "legacy-tok"
    );
    s.shutdown().await;
}

/// The `cloudflare` leader's ranges refresh: stored when valid, refused
/// when implausible, the built-in list until the first fetch. A changed
/// list reaches the instance through `NOTIFY kubeify_cloudflare_ips`:
/// its in-memory copy, the routing documents' Cloudflare section (origin
/// protection, n77) and the panel's `CF-Connecting-IP` trust follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ip_ranges_refresh() {
    let m = MockCloudflare::new();
    let base = m.serve().await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
    // Hold the role so the server's own leader does not refresh meanwhile.
    let held = tokio_util::sync::CancellationToken::new();
    let (mut leader, election) =
        kubeify_db::LeaderElection::new(&db.pool, kubeify_server::cloudflare::ROLE, "test")
            .spawn(held.clone());
    leader.acquired().await.unwrap();
    let s = common::start(&db, &[("KUBEIFY_CLOUDFLARE_API_URL", &base)]).await;
    let api = Api::new(&s, Some(&owner));

    let r = expect(&api.get("/api/v1/instance/cloudflare/ip-ranges").await, 200);
    assert_eq!(r["source"], "built_in");
    assert!(ranges::refresh_due(s.state()).await);
    // Cloudflare failing: the built-in list stays.
    assert!(ranges::refresh(s.state()).await.is_err());
    m.set_ips(&["0.0.0.0/0"], &["2606:4700::/32"]);
    assert!(
        ranges::refresh(s.state())
            .await
            .unwrap_err()
            .contains("implausibly wide")
    );
    assert_eq!(
        ranges::current(&db.pool).await.source,
        ranges::Source::BuiltIn
    );
    // Private or documentation space is never Cloudflare's (the same check
    // routing documents get).
    m.set_ips(&["198.51.100.0/24"], &["2606:4700::/32"]);
    assert!(
        ranges::refresh(s.state())
            .await
            .unwrap_err()
            .contains("special-use")
    );
    m.set_ips(&["104.16.0.0/13"], &["fd00::/16"]);
    assert!(ranges::refresh(s.state()).await.is_err());

    // Behind Cloudflare, with a server whose document carries the ranges.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"behind_cloudflare": true}),
        )
        .await,
        200,
    );
    let server = kubeify_core::ServerId::generate();
    sqlx::query(
        "INSERT INTO servers (id, name, status, mesh, agent_capabilities)
         VALUES ($1, 'node-1', 'offline', '{}'::jsonb, '{}')",
    )
    .bind(server.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    let doc_ranges = || async {
        let mut conn = s.state().pool.acquire().await.unwrap();
        kubeify_server::routing::document(s.state(), &mut conn, server)
            .await
            .unwrap()
            .spec
            .cloudflare
            .map(|c| c.ranges)
            .unwrap_or_default()
    };
    assert!(doc_ranges().await.contains(&"173.245.48.0/20".to_owned()));
    let visitor: std::net::IpAddr = "45.83.0.7".parse().unwrap();
    assert!(
        !s.state()
            .cloudflare_trust
            .ranges()
            .iter()
            .any(|n| n.contains(&visitor))
    );

    m.set_ips(&["45.83.0.0/22"], &["2a0b:4340::/32"]);
    assert!(ranges::refresh(s.state()).await.unwrap());
    assert!(!ranges::refresh(s.state()).await.unwrap(), "unchanged");
    let cur = ranges::current(&db.pool).await;
    assert_eq!(cur.source, ranges::Source::Fetched);
    assert!(cur.contains(&visitor));
    assert!(!cur.contains(&"104.16.0.1".parse().unwrap()));
    assert!(!ranges::refresh_due(s.state()).await);
    let r = expect(&api.get("/api/v1/instance/cloudflare/ip-ranges").await, 200);
    assert_eq!(r["source"], "fetched");
    assert_eq!(r["ipv4"], json!(["45.83.0.0/22"]));

    // The NOTIFY reached this instance: its copy, the panel's trust and the
    // documents follow.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !(s.state().cloudflare_ranges.get().contains(&visitor)
        && s.state()
            .cloudflare_trust
            .ranges()
            .iter()
            .any(|n| n.contains(&visitor)))
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stored change did not reach the instance"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        s.state().cloudflare_ranges.get().source,
        ranges::Source::Fetched
    );
    assert_eq!(doc_ranges().await, ["45.83.0.0/22", "2a0b:4340::/32"]);
    let v = expect(&api.get("/api/v1/instance/origin").await, 200);
    assert_eq!(v["ranges_source"], "fetched");
    assert_eq!(
        v["cloudflare_ranges"],
        json!(["45.83.0.0/22", "2a0b:4340::/32"])
    );
    held.cancel();
    let _ = election.await;
    s.shutdown().await;
}
