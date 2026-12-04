//! Mail providers (mock SMTP server, mock Resend API), mail through the job
//! queue, and envelope encryption (tamper detection, rotation).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::smtp::MockSmtp;
use common::{Api, expect, first_owner, start, user};
use kubeify_core::{SecretBytes, SecretString};
use kubeify_db::testing::TestDatabase;
use kubeify_server::mail::{
    MailError, MailProvider, Mailbox, OutgoingMail, ResendProvider, SmtpProvider, SmtpSecurity,
    SmtpSettings,
};
use kubeify_server::secrets::{
    CryptoError, KeyOwner, Keyring, LocalMasterKey, MasterKeyProvider, SecretContext,
};
use serde_json::{Value, json};

fn mail(to: &str) -> OutgoingMail {
    OutgoingMail {
        from: Mailbox {
            name: "Kubeify".into(),
            address: "noreply@kubeify.test".into(),
        },
        to: to.into(),
        subject: "Hello".into(),
        text: "plain body".into(),
        html: "<p>html body</p>".into(),
        idempotency_key: Some("msg-1".into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_provider_delivers_with_auth() {
    let smtp = MockSmtp::start().await;
    let provider = SmtpProvider::new(
        SmtpSettings {
            host: "127.0.0.1".into(),
            port: smtp.port,
            security: SmtpSecurity::None,
            username: Some("mailer".into()),
        },
        Some(SecretString::new("s3cret")),
    )
    .unwrap();
    provider.send(&mail("ada@example.com")).await.unwrap();
    let got = smtp.wait_for(1).await;
    assert_eq!(got[0].to, vec!["<ada@example.com>"]);
    assert!(got[0].from.contains("noreply@kubeify.test"));
    assert_eq!(got[0].auth.as_deref(), Some("|mailer|s3cret"));
    assert!(got[0].data.contains("Subject: Hello"));
    assert!(got[0].data.contains("plain body"));
    assert!(got[0].data.contains("multipart/alternative"));
    // Nothing listening: a transient (retryable) failure.
    let dead = SmtpProvider::new(
        SmtpSettings {
            host: "127.0.0.1".into(),
            port: 1,
            security: SmtpSecurity::None,
            username: None,
        },
        None,
    )
    .unwrap();
    assert!(matches!(
        dead.send(&mail("a@b.co")).await,
        Err(MailError::Transient(_))
    ));
}

#[derive(Clone, Default)]
struct ResendMock {
    calls: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
    status: Arc<Mutex<u16>>,
}

async fn resend_handler(
    State(mock): State<ResendMock>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    mock.calls.lock().unwrap().push((headers, body));
    let status = *mock.status.lock().unwrap();
    let code = StatusCode::from_u16(status).unwrap();
    if code.is_success() {
        (code, Json(json!({"id": "re_123"})))
    } else {
        (code, Json(json!({"name": "error", "message": "nope"})))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resend_provider_calls_the_api() {
    let mock = ResendMock::default();
    *mock.status.lock().unwrap() = 200;
    let app = axum::Router::new()
        .route("/emails", post(resend_handler))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let provider = ResendProvider::new(SecretString::new("re_key"), &base).unwrap();
    provider.send(&mail("ada@example.com")).await.unwrap();
    {
        let calls = mock.calls.lock().unwrap();
        let (headers, body) = &calls[0];
        assert_eq!(headers["authorization"], "Bearer re_key");
        assert_eq!(headers["idempotency-key"], "msg-1");
        assert_eq!(body["to"], json!(["ada@example.com"]));
        assert_eq!(body["from"], "\"Kubeify\" <noreply@kubeify.test>");
        assert_eq!(body["subject"], "Hello");
        assert_eq!(body["html"], "<p>html body</p>");
        assert_eq!(body["text"], "plain body");
    }
    *mock.status.lock().unwrap() = 429;
    assert!(matches!(
        provider.send(&mail("a@b.co")).await,
        Err(MailError::Transient(_))
    ));
    *mock.status.lock().unwrap() = 422;
    match provider.send(&mail("a@b.co")).await {
        Err(MailError::Permanent(m)) => assert!(m.contains("nope")),
        other => panic!("expected permanent error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_settings_test_send_and_queued_invites() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let o = Api::new(&s, Some(&owner));
    let smtp = MockSmtp::start().await;

    let empty = expect(&o.get("/api/v1/instance/mail").await, 200);
    assert_eq!(empty["configured"], false);
    expect(
        &o.post(
            "/api/v1/instance/mail/test",
            json!({"to": "ops@example.com"}),
        )
        .await,
        412,
    );

    // Plaintext SMTP only to local relays.
    expect(
        &o.put(
            "/api/v1/instance/mail",
            json!({"provider": "smtp", "from_address": "noreply@kubeify.test",
                   "smtp": {"host": "smtp.example.com", "security": "none"}}),
        )
        .await,
        422,
    );
    let saved = expect(
        &o.put(
            "/api/v1/instance/mail",
            json!({"provider": "smtp", "from_address": "noreply@kubeify.test", "from_name": "Kubeify Test",
                   "smtp": {"host": "127.0.0.1", "port": smtp.port, "security": "none",
                            "username": "mailer", "password": "hunter2-smtp"}}),
        )
        .await,
        200,
    );
    assert_eq!(saved["smtp"]["password_set"], true);
    assert!(!saved.to_string().contains("hunter2"));
    let got = expect(&o.get("/api/v1/instance/mail").await, 200);
    assert!(!got.to_string().contains("hunter2"));

    // Stored encrypted, never in plaintext; the audit diff has no secret.
    let secret: Vec<u8> = sqlx::query_scalar("SELECT secret FROM mail_settings")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&secret).contains("hunter2"));
    assert_eq!(secret[0], 1, "ciphertext format v1");
    let audit = expect(
        &o.get("/api/v1/instance/audit?action=instance.mail_update")
            .await,
        200,
    );
    assert!(!audit.to_string().contains("hunter2"));
    assert_eq!(audit["items"][0]["metadata"]["rekeyed"], true);

    // Updating without a password keeps the stored one.
    expect(
        &o.put(
            "/api/v1/instance/mail",
            json!({"provider": "smtp", "from_address": "noreply@kubeify.test",
                   "smtp": {"host": "127.0.0.1", "port": smtp.port, "security": "none", "username": "mailer"}}),
        )
        .await,
        200,
    );

    // Test send (synchronous).
    expect(
        &o.post("/api/v1/instance/mail/test", json!({"to": "bad"}))
            .await,
        422,
    );
    let sent = expect(
        &o.post(
            "/api/v1/instance/mail/test",
            json!({"to": "ops@example.com"}),
        )
        .await,
        200,
    );
    assert_eq!(sent["status"], "sent");
    let msgs = smtp.wait_for(1).await;
    assert_eq!(msgs[0].auth.as_deref(), Some("|mailer|hunter2-smtp"));
    assert!(msgs[0].data.contains("Kubeify test email"));

    // Non-admins can't touch mail settings.
    let normal = user(&db, "normal@example.com").await;
    expect(
        &Api::new(&s, Some(&normal))
            .get("/api/v1/instance/mail")
            .await,
        403,
    );

    // An invite is emailed through the durable job queue.
    let inv = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/invites"),
            json!({"email": "invitee@example.com", "role_id": kubeify_core::authz::BuiltinRole::Viewer.id()}),
        )
        .await,
        201,
    );
    assert_eq!(inv["email_queued"], true);
    let msgs = smtp.wait_for(2).await;
    let invite_mail = &msgs[1];
    assert_eq!(invite_mail.to, vec!["<invitee@example.com>"]);
    assert!(invite_mail.data.contains("invited you to Acme Inc"));
    // The job payload never holds the message (or the token) in plaintext.
    let token = inv["token"].as_str().unwrap();
    let payloads: Vec<Value> =
        sqlx::query_scalar("SELECT payload FROM jobs WHERE kind = 'mail.send'")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(payloads.len(), 1);
    assert!(!payloads[0].to_string().contains(token));
    assert!(!payloads[0].to_string().contains("invitee@example.com"));

    // Removing the provider disables mail again.
    expect(&o.delete("/api/v1/instance/mail", None).await, 204);
    expect(
        &o.post(
            "/api/v1/instance/mail/test",
            json!({"to": "ops@example.com"}),
        )
        .await,
        412,
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_without_master_key_refuses_secret_storage() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start(&db, &[("KUBEIFY_SECRETS_MASTER_KEY", "")]).await;
    let (owner, _org) = first_owner(&db).await;
    let r = expect(
        &Api::new(&s, Some(&owner))
            .put(
                "/api/v1/instance/mail",
                json!({"provider": "resend", "from_address": "a@kubeify.test", "resend": {"api_key": "k"}}),
            )
            .await,
        503,
    );
    assert!(r["detail"].as_str().unwrap().contains("master_key_file"));
    s.shutdown().await;
}

fn mk(byte: u8) -> Arc<dyn MasterKeyProvider> {
    Arc::new(LocalMasterKey::new(SecretBytes::new(vec![byte; 32])).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envelope_encryption_binding_tamper_and_rotation() {
    let db = TestDatabase::migrated().await.unwrap();
    let ring = Keyring::new(db.pool.clone(), Some(mk(1)), vec![]);
    let org_a = kubeify_db::tenancy::create_org(&db.pool, "a", "A", false)
        .await
        .unwrap()
        .id;
    let org_b = kubeify_db::tenancy::create_org(&db.pool, "b", "B", false)
        .await
        .unwrap()
        .id;

    let inst = SecretContext::instance("test.secret");
    let ct = ring.encrypt(&inst, b"top secret").await.unwrap();
    assert_eq!(
        ring.decrypt(&inst, &ct).await.unwrap().expose(),
        b"top secret"
    );
    assert!(!String::from_utf8_lossy(&ct).contains("top secret"));

    // Bound to owner, purpose and object.
    let a = SecretContext::org(org_a, "env").for_object("row-1");
    let ct_a = ring.encrypt(&a, b"a-secret").await.unwrap();
    for wrong in [
        SecretContext::org(org_b, "env").for_object("row-1"),
        SecretContext::org(org_a, "registry").for_object("row-1"),
        SecretContext::org(org_a, "env").for_object("row-2"),
        SecretContext::instance("env"),
    ] {
        assert!(ring.decrypt(&wrong, &ct_a).await.is_err(), "{wrong:?}");
    }
    // Any bit flip is detected.
    for i in 0..ct_a.len() {
        let mut t = ct_a.clone();
        t[i] ^= 0x80;
        assert!(ring.decrypt(&a, &t).await.is_err(), "flip at byte {i}");
    }
    assert!(matches!(
        ring.decrypt(&a, &ct_a[..10]).await,
        Err(CryptoError::Format)
    ));

    // Data-key rotation: new data uses the new version, old data still decrypts.
    let v2 = ring.rotate_data_key(KeyOwner::Org(org_a)).await.unwrap();
    assert_eq!(v2.version, 2);
    let ct_a2 = ring.encrypt(&a, b"newer").await.unwrap();
    assert_ne!(ct_a2[1..17], ct_a[1..17], "different data key id in header");
    assert_eq!(ring.decrypt(&a, &ct_a).await.unwrap().expose(), b"a-secret");
    assert_eq!(ring.decrypt(&a, &ct_a2).await.unwrap().expose(), b"newer");

    // A fresh process with the right key verifies fine; a wrong key fails fast.
    assert_eq!(
        Keyring::new(db.pool.clone(), Some(mk(1)), vec![])
            .verify_and_rewrap()
            .await
            .unwrap()
            .rewrapped,
        0
    );
    let wrong = Keyring::new(db.pool.clone(), Some(mk(9)), vec![]);
    assert!(matches!(
        wrong.verify_and_rewrap().await,
        Err(CryptoError::MasterKeyMissing { .. })
    ));
    let none = Keyring::new(db.pool.clone(), None, vec![]);
    assert!(matches!(
        none.verify_and_rewrap().await,
        Err(CryptoError::NotConfigured)
    ));
    assert!(matches!(
        none.encrypt(&inst, b"x").await,
        Err(CryptoError::NotConfigured)
    ));

    // Master-key rotation: new key + previous key → every DEK re-wrapped...
    let rotating = Keyring::new(db.pool.clone(), Some(mk(2)), vec![mk(1)]);
    let report = rotating.verify_and_rewrap().await.unwrap();
    assert_eq!(report.data_keys, 3, "instance v1, org A v1 and v2");
    assert_eq!(report.rewrapped, 3);
    // ...after which the old key is no longer needed.
    let rotated = Keyring::new(db.pool.clone(), Some(mk(2)), vec![]);
    assert_eq!(rotated.verify_and_rewrap().await.unwrap().rewrapped, 0);
    assert_eq!(
        rotated.decrypt(&inst, &ct).await.unwrap().expose(),
        b"top secret"
    );
    assert_eq!(
        rotated.decrypt(&a, &ct_a).await.unwrap().expose(),
        b"a-secret"
    );
    let old_only = Keyring::new(db.pool.clone(), Some(mk(1)), vec![]);
    assert!(old_only.decrypt(&inst, &ct).await.is_err());

    // Deleting an org crypto-shreds its secrets.
    kubeify_db::tenancy::delete_org(&db.pool, org_a)
        .await
        .unwrap();
    let fresh = Keyring::new(db.pool.clone(), Some(mk(2)), vec![]);
    assert!(matches!(
        fresh.decrypt(&a, &ct_a).await,
        Err(CryptoError::UnknownKey(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_use_creates_one_data_key() {
    let db = TestDatabase::migrated().await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let ring = Keyring::new(db.pool.clone(), Some(mk(3)), vec![]);
        tasks.push(tokio::spawn(async move {
            ring.encrypt(&SecretContext::instance("race"), b"x")
                .await
                .unwrap()
        }));
    }
    let mut ids = std::collections::HashSet::new();
    for t in tasks {
        ids.insert(t.await.unwrap()[1..17].to_vec());
    }
    assert_eq!(ids.len(), 1, "all instances share one active key");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleted_org_keys_are_evicted_from_memory() {
    let db = TestDatabase::migrated().await.unwrap();
    let ring = Keyring::new(db.pool.clone(), Some(mk(1)), vec![]);
    let org = kubeify_db::tenancy::create_org(&db.pool, "gone", "Gone", false)
        .await
        .unwrap()
        .id;
    let other = kubeify_db::tenancy::create_org(&db.pool, "kept", "Kept", false)
        .await
        .unwrap()
        .id;
    let ctx = SecretContext::org(org, "env");
    let kept = SecretContext::org(other, "env");
    let ct = ring.encrypt(&ctx, b"bye").await.unwrap();
    let ct_kept = ring.encrypt(&kept, b"stay").await.unwrap();
    // The org (and with it its data keys) is deleted.
    kubeify_db::tenancy::delete_org(&db.pool, org)
        .await
        .unwrap();
    // Still decryptable from the in-memory cache until evicted...
    assert!(ring.decrypt(&ctx, &ct).await.is_ok());
    ring.forget_owner(KeyOwner::Org(org));
    // ...then crypto-shredded for real.
    assert!(matches!(
        ring.decrypt(&ctx, &ct).await,
        Err(CryptoError::UnknownKey(_))
    ));
    // Other owners are untouched.
    assert_eq!(
        ring.decrypt(&kept, &ct_kept).await.unwrap().expose(),
        b"stay"
    );
}

/// Final council (DeepSeek F2): with several control-plane instances, an
/// org deleted (or a data key rotated) on one instance is evicted from
/// every other instance's in-memory keyring too (`kubeify_keys` NOTIFY,
/// sent in the deleting transaction), not only from the deleting one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_keys_are_evicted_on_every_instance() {
    async fn eventually(what: &str, f: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while !f() {
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = first_owner(&db).await;
    let key = common::master_key();
    let s1 = common::start_with_key(&db, &key, &[]).await;
    let s2 = common::start_with_key(&db, &key, &[]).await;
    let a1 = Api::new(&s1, Some(&owner));
    let mut orgs = Vec::new();
    let mut slugs = Vec::new();
    for name in ["Gone", "Rotated"] {
        let o = expect(&a1.post("/api/v1/orgs", json!({"name": name})).await, 201);
        orgs.push(kubeify_core::OrgId::from_uuid(
            o["id"].as_str().unwrap().parse().unwrap(),
        ));
        slugs.push(o["slug"].as_str().unwrap().to_owned());
    }
    let (gone, rotated) = (orgs[0], orgs[1]);
    let ring2 = s2.state().keyring.clone();
    // The listener clears the cache when it connects: start after that.
    eventually("instance 2's eviction listener", || {
        ring2.eviction_listening()
    })
    .await;
    let ctx = SecretContext::org(gone, "env");
    let rctx = SecretContext::org(rotated, "env");
    let ct = ring2.encrypt(&ctx, b"bye").await.unwrap();
    let rct = ring2.encrypt(&rctx, b"stay").await.unwrap();
    assert_eq!(ring2.cached_keys(KeyOwner::Org(gone)), 1);
    assert_eq!(ring2.cached_keys(KeyOwner::Org(rotated)), 1);

    // Rotation on instance 1: instance 2 drops that org's cached key only.
    s1.state()
        .keyring
        .rotate_data_key(KeyOwner::Org(rotated))
        .await
        .unwrap();
    eventually("instance 2 evicts the rotated org's key", || {
        ring2.cached_keys(KeyOwner::Org(rotated)) == 0
    })
    .await;
    assert_eq!(ring2.cached_keys(KeyOwner::Org(gone)), 1);
    // Old versions still decrypt (reloaded from the database).
    assert_eq!(ring2.decrypt(&rctx, &rct).await.unwrap().expose(), b"stay");

    // Org deletion through instance 1's API: instance 2 forgets the key and
    // can no longer decrypt (the rows are gone too).
    let (st, body) = a1
        .delete(
            &format!("/api/v1/orgs/{gone}"),
            Some(json!({"confirm": slugs[0]})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    eventually("instance 2 evicts the deleted org's key", || {
        ring2.cached_keys(KeyOwner::Org(gone)) == 0
    })
    .await;
    assert!(matches!(
        ring2.decrypt(&ctx, &ct).await,
        Err(CryptoError::UnknownKey(_))
    ));
    s1.shutdown().await;
    s2.shutdown().await;
}
