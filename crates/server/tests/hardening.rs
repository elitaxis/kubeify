//! Regression tests for the Phase 1 review findings: audit export under
//! compression, API tokens and account recovery, re-authentication before
//! linking an identity or creating a token, provider-managed memberships,
//! org visibility for instance admins, the default org, mail throttling
//! and immutable role keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::auth::{Browser, CSRF_COOKIE, MockIdp, SESSION_COOKIE, SoftPasskey, totp_code};
use common::smtp::MockSmtp;
use kubeify_core::UserId;
use kubeify_core::authz::{BuiltinRole, Scope};
use kubeify_db::tenancy::{self, NewUser};
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SETUP_TOKEN: &str =
    "kubeify_setup_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz";
const OWNER_EMAIL: &str = "owner@example.com";
const OWNER_PASSWORD: &str = "correct horse battery staple";

struct Env {
    server: RunningServer,
    config: kubeify_server::config::Config,
    _dir: tempfile::TempDir,
}

impl Env {
    fn browser(&self) -> Browser {
        Browser::new(self.server.local_addr())
    }
}

async fn start(db: &TestDatabase) -> Env {
    common::init_tracing();
    let dir = tempfile::tempdir().unwrap();
    let hash_file = dir.path().join("setup-token-hash");
    std::fs::write(
        &hash_file,
        hex::encode(Sha256::digest(SETUP_TOKEN.as_bytes())),
    )
    .unwrap();
    let hash_path = hash_file.to_str().unwrap().to_owned();
    let key = common::master_key();
    let env: std::collections::BTreeMap<String, String> = [
        ("KUBEIFY_DATABASE_URL", db.url.as_str()),
        ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "10"),
        ("KUBEIFY_DATABASE_CONNECT_TIMEOUT", "20s"),
        ("KUBEIFY_SERVER_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_SERVER_SHUTDOWN_TIMEOUT", "5s"),
        ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "https://kubeify.test"),
        ("KUBEIFY_SERVER_RATE_LIMIT_ENABLED", "false"),
        ("KUBEIFY_SECRETS_MASTER_KEY", key.as_str()),
        ("KUBEIFY_AGENT_ENROLL_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_AGENT_CONTROL_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_LEADER_RETRY_INTERVAL", "100ms"),
        ("KUBEIFY_LEADER_CHECK_INTERVAL", "100ms"),
        ("KUBEIFY_JOBS_SHUTDOWN_GRACE", "200ms"),
        ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1h"),
        ("KUBEIFY_AUTH_ARGON2_MEMORY_KIB", "8192"),
        ("KUBEIFY_AUTH_ARGON2_ITERATIONS", "1"),
        ("KUBEIFY_AUTH_NOTIFY_NEW_SIGN_IN", "false"),
        ("KUBEIFY_SETUP_TOKEN_HASH_FILE", hash_path.as_str()),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    let loaded = kubeify_server::config::load_from(None, &env).expect("config");
    let server =
        kubeify_server::Server::start(loaded.config.clone(), kubeify_core::InstanceId::generate())
            .await
            .expect("server start");
    Env {
        server,
        config: loaded.config,
        _dir: dir,
    }
}

/// Completes setup; returns the signed-in owner (an instance admin) and
/// the default org's ID.
async fn setup_owner(env: &Env) -> (Browser, String) {
    let b = env.browser();
    b.post(
        "/api/v1/setup",
        json!({
            "token": SETUP_TOKEN,
            "email": OWNER_EMAIL,
            "password": OWNER_PASSWORD,
            "display_name": "Owner",
            "org_name": "Acme Inc",
        }),
    )
    .await
    .expect(201);
    let org = b.get("/api/v1/orgs").await.expect(200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    (b, org)
}

async fn login(b: &Browser, email: &str, password: &str) {
    let r = b
        .post(
            "/api/v1/auth/login",
            json!({"email": email, "password": password}),
        )
        .await
        .expect(200);
    assert_eq!(r["status"], "signed_in", "{r}");
}

/// A signed-in user with a password (set through an `admin reset` link)
/// and, optionally, a role at org scope.
async fn member(
    env: &Env,
    db: &TestDatabase,
    email: &str,
    org: Option<(&str, BuiltinRole)>,
) -> (Browser, UserId) {
    let user = tenancy::create_user(
        &db.pool,
        &NewUser {
            email: email.to_owned(),
            display_name: "Member".to_owned(),
            instance_admin: false,
            email_verified: true,
        },
    )
    .await
    .unwrap();
    if let Some((org, role)) = org {
        tenancy::create_membership(
            &db.pool,
            user.id,
            &Scope::Org {
                org_id: org.parse().unwrap(),
            },
            role.id(),
            None,
        )
        .await
        .unwrap();
    }
    let password = "member passphrase 1234";
    set_password(env, db, email, password).await;
    let b = env.browser();
    login(&b, email, password).await;
    (b, user.id)
}

async fn set_password(env: &Env, db: &TestDatabase, email: &str, password: &str) {
    let out = kubeify_server::auth::recovery::admin_reset(
        &db.pool,
        &env.config,
        &kubeify_server::auth::recovery::ResetOptions {
            email: email.to_owned(),
            keep_sessions: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    env.browser()
        .post(
            "/api/v1/auth/password/reset",
            json!({"token": out.reset_token, "password": password}),
        )
        .await
        .expect(200);
}

/// Makes every session look like it signed in an hour ago (stale).
async fn age_sessions(db: &TestDatabase) {
    sqlx::query("UPDATE sessions SET created_at = now() - interval '1 hour'")
        .execute(&db.pool)
        .await
        .unwrap();
}

async fn audit_rows(db: &TestDatabase, action: &str) -> Vec<Value> {
    sqlx::query_scalar::<_, Value>(
        "SELECT metadata FROM audit_log WHERE action = $1 ORDER BY occurred_at, id",
    )
    .bind(action)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

async fn create_token(b: &Browser, body: Value) -> String {
    b.post("/api/v1/me/tokens", body).await.expect(201)["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn token_body(name: &str) -> Value {
    json!({"name": name, "permissions": ["org:read"], "expires_in_days": 7})
}

// ------------------------------------------------------ audit export (#1)

/// The export stream ends cleanly when the compression layer polls it
/// again after its last chunk (it used to panic and cut the response).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_export_streams_completely_under_compression() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, org) = setup_owner(&env).await;
    let cookies = format!(
        "{SESSION_COOKIE}={}; {CSRF_COOKIE}={}",
        owner.cookie(SESSION_COOKIE).unwrap(),
        owner.cookie(CSRF_COOKIE).unwrap()
    );
    for (path, ctype) in [
        (
            format!("/api/v1/orgs/{org}/audit/export?format=csv"),
            "text/csv",
        ),
        (
            format!("/api/v1/orgs/{org}/audit/export?format=ndjson"),
            "application/x-ndjson",
        ),
        (
            "/api/v1/instance/audit/export?format=ndjson".to_owned(),
            "application/x-ndjson",
        ),
    ] {
        // Compressed: the whole body arrives as a complete gzip stream.
        let resp = owner
            .http
            .get(format!("{}{path}", owner.base))
            .header(http::header::COOKIE, &cookies)
            .header(http::header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{path}");
        assert_eq!(
            resp.headers()[http::header::CONTENT_ENCODING],
            "gzip",
            "{path}"
        );
        assert!(
            resp.headers()[http::header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with(ctype)
        );
        let body = resp.bytes().await.expect("complete compressed body");
        assert!(body.len() > 18, "{path}: {} bytes", body.len());
        assert_eq!(&body[..2], &[0x1f, 0x8b], "{path}: gzip magic");

        // Uncompressed: the content itself.
        let text = owner
            .http
            .get(format!("{}{path}", owner.base))
            .header(http::header::COOKIE, &cookies)
            .header(http::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if ctype == "text/csv" {
            let mut lines = text.lines();
            assert!(lines.next().unwrap().starts_with("id,occurred_at,"));
            assert!(text.contains("org.create"), "{text}");
        } else {
            for line in text.lines() {
                let v: Value = serde_json::from_str(line).unwrap();
                assert!(v["action"].is_string());
            }
            assert!(text.lines().count() >= 1);
        }
    }
    env.server.shutdown().await;
}

// ------------------------------------------------- tokens + recovery (#2)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_reset_and_admin_reset_revoke_api_tokens() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;

    // Password reset (emailed link or `admin reset` link).
    let token = create_token(&owner, token_body("ci")).await;
    let api = owner.with_bearer(&token);
    api.get("/api/v1/orgs").await.expect(200);
    let out = kubeify_server::auth::recovery::admin_reset(
        &db.pool,
        &env.config,
        &kubeify_server::auth::recovery::ResetOptions {
            email: OWNER_EMAIL.to_owned(),
            keep_sessions: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // `admin reset` itself revokes them.
    assert_eq!(out.tokens_revoked, 1);
    assert_eq!(
        api.get("/api/v1/orgs").await.expect(401)["reason"],
        "invalid_token"
    );
    let admin = audit_rows(&db, "auth.admin_reset").await;
    assert_eq!(admin[0]["tokens_revoked"], 1, "{admin:?}");
    assert_eq!(admin[0]["sessions_revoked"], 0, "count is not redacted");

    // A reset through the link revokes tokens created in between.
    let token = create_token(&owner, token_body("ci-2")).await;
    let expired = create_token(&owner, token_body("old")).await;
    sqlx::query(
        "UPDATE api_tokens SET expires_at = now() - interval '1 minute' WHERE name = 'old'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    env.browser()
        .post(
            "/api/v1/auth/password/reset",
            json!({"token": out.reset_token, "password": "a recovered passphrase"}),
        )
        .await
        .expect(200);
    owner
        .with_bearer(&token)
        .get("/api/v1/orgs")
        .await
        .expect(401);
    owner
        .with_bearer(&expired)
        .get("/api/v1/orgs")
        .await
        .expect(401);
    let reset = audit_rows(&db, "auth.password_reset").await;
    assert_eq!(
        reset[0]["tokens_revoked"], 1,
        "only live tokens are counted"
    );
    assert_eq!(reset[0]["sessions_revoked"], 1);
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_out_everywhere_can_also_revoke_api_tokens() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let token = create_token(&owner, token_body("ci")).await;

    // Default: sessions only.
    let r = owner
        .post("/api/v1/me/sessions/revoke-all", json!({}))
        .await
        .expect(200);
    assert_eq!(r["tokens_revoked"], 0);
    owner
        .with_bearer(&token)
        .get("/api/v1/orgs")
        .await
        .expect(200);

    // Explicitly with tokens.
    let r = owner
        .post(
            "/api/v1/me/sessions/revoke-all",
            json!({"revoke_tokens": true}),
        )
        .await
        .expect(200);
    assert_eq!(r["tokens_revoked"], 1);
    owner
        .with_bearer(&token)
        .get("/api/v1/orgs")
        .await
        .expect(401);
    owner.get("/api/v1/me").await.expect(200);
    let rows = audit_rows(&db, "auth.sessions_revoke_all").await;
    assert_eq!(rows[1]["tokens_revoked"], 1, "{rows:?}");
    env.server.shutdown().await;
}

/// Creating a token needs recent re-authentication, and a token can only
/// carry permissions its user holds (#2, #6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_token_creation_needs_reauthentication_and_held_permissions() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (_owner, org) = setup_owner(&env).await;
    let (viewer, _) = member(
        &env,
        &db,
        "viewer@example.com",
        Some((&org, BuiltinRole::Viewer)),
    )
    .await;

    // Fresh sign-in: no proof needed.
    create_token(&viewer, token_body("fresh")).await;
    // Stale session: refused without proof, accepted with the password.
    age_sessions(&db).await;
    let r = viewer.post("/api/v1/me/tokens", token_body("stale")).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_required");
    let mut body = token_body("stale");
    body["current_password"] = json!("wrong password here");
    let r = viewer.post("/api/v1/me/tokens", body.clone()).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");
    body["current_password"] = json!("member passphrase 1234");
    viewer
        .post("/api/v1/me/tokens", body.clone())
        .await
        .expect(201);

    // The dashboard offers only what the user holds somewhere.
    let held = viewer.get("/api/v1/me/permissions").await.expect(200)["held_anywhere"].clone();
    assert!(held.as_array().unwrap().contains(&json!("org:read")));
    assert!(!held.as_array().unwrap().contains(&json!("project:create")));
    // No escalation: a Viewer cannot mint a token with project:create.
    body["name"] = json!("escalate");
    body["permissions"] = json!(["org:read", "project:create"]);
    let r = viewer.post("/api/v1/me/tokens", body.clone()).await;
    let errs = r.expect(422)["errors"].clone();
    assert_eq!(errs[0]["field"], "permissions/1", "{errs}");
    assert_eq!(errs[0]["code"], "permission_not_held");
    // Nothing was created.
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM api_tokens ORDER BY name")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(names, ["fresh", "stale"]);
    env.server.shutdown().await;
}

// ------------------------------------------------------ SSO linking (#3)

async fn create_provider(owner: &Browser, idp: &MockIdp, group_roles: Value) -> String {
    owner
        .post(
            "/api/v1/instance/auth/providers",
            json!({
                "kind": "oidc",
                "slug": "sso",
                "name": "Company SSO",
                "client_id": "kubeify-client",
                "client_secret": "s3cret-value",
                "settings": {
                    "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
                    "group_roles": group_roles,
                },
            }),
        )
        .await
        .expect(201)["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn claims(sub: &str, email: &str, groups: &[&str]) -> Value {
    json!({"sub": sub, "email": email, "email_verified": true, "name": "Ada", "groups": groups})
}

async fn oauth_round(b: &Browser, idp: &MockIdp, body: Value, claims: Value) -> String {
    let start = b
        .post("/api/v1/auth/oauth/sso/start", body)
        .await
        .expect(200);
    let (code, state) = idp.authorize(start["authorize_url"].as_str().unwrap(), claims);
    b.get(&format!(
        "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
    ))
    .await
    .location()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linking_an_identity_needs_reauthentication_and_rotates_the_session() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let smtp = MockSmtp::start().await;
    owner
        .put(
            "/api/v1/instance/mail",
            json!({
                "provider": "smtp",
                "from_address": "noreply@kubeify.test",
                "smtp": {"host": "127.0.0.1", "port": smtp.port, "security": "none"},
            }),
        )
        .await
        .expect(200);
    let idp = MockIdp::start("kubeify-client").await;
    create_provider(&owner, &idp, json!([])).await;

    // A stale session (e.g. a stolen cookie) cannot start linking.
    age_sessions(&db).await;
    let link = json!({"mode": "link", "return_to": "/account/security"});
    let r = owner
        .post("/api/v1/auth/oauth/sso/start", link.clone())
        .await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_required");
    let mut proof = link.clone();
    proof["current_password"] = json!("not the password");
    let r = owner
        .post("/api/v1/auth/oauth/sso/start", proof.clone())
        .await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");

    // Only the session that started the flow can finish it.
    proof["current_password"] = json!(OWNER_PASSWORD);
    let start = owner
        .post("/api/v1/auth/oauth/sso/start", proof.clone())
        .await
        .expect(200);
    let (code, state) = idp.authorize(
        start["authorize_url"].as_str().unwrap(),
        claims("s-owner", "owner@corp.example", &[]),
    );
    let other = env.browser();
    login(&other, OWNER_EMAIL, OWNER_PASSWORD).await;
    // The binding cookie of the starting browser, a different session.
    other.set_cookie(
        common::auth::OAUTH_COOKIE,
        &owner.cookie(common::auth::OAUTH_COOKIE).unwrap(),
    );
    let r = other
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
        ))
        .await;
    assert_eq!(r.location(), "/account/security?error=oauth_invalid_state");
    assert!(
        owner
            .get("/api/v1/me/identities")
            .await
            .expect(200)
            .as_array()
            .unwrap()
            .is_empty()
    );

    // With proof, from the same session: linked, session rotated, mailed.
    let before = owner.cookie(SESSION_COOKIE).unwrap();
    let mails_before = smtp.received().len();
    let back = oauth_round(
        &owner,
        &idp,
        proof,
        claims("s-owner", "owner@corp.example", &[]),
    )
    .await;
    assert_eq!(back, "/account/security?linked=sso");
    let after = owner.cookie(SESSION_COOKIE).unwrap();
    assert_ne!(before, after, "session token rotated");
    let old = env.browser();
    old.set_cookie(SESSION_COOKIE, &before);
    old.get("/api/v1/me").await.expect(401);
    owner.get("/api/v1/me").await.expect(200);
    assert_eq!(
        owner
            .get("/api/v1/me/identities")
            .await
            .expect(200)
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mails = smtp.wait_for(mails_before + 1).await;
    assert!(
        mails[mails_before..].iter().any(|m| m
            .data
            .contains("Your Kubeify account has a new way to sign in")
            && m.data.contains("Company SSO")),
        "{mails:?}"
    );
    assert_eq!(audit_rows(&db, "auth.identity_link").await.len(), 1);
    env.server.shutdown().await;
}

// ------------------------------------- provider-managed memberships (#4)

async fn membership_of(db: &TestDatabase, email: &str) -> Option<(String, Option<uuid::Uuid>)> {
    sqlx::query_as::<_, (String, Option<uuid::Uuid>)>(
        "SELECT r.key, m.managed_by_provider FROM memberships m
         JOIN users u ON u.id = m.user_id JOIN roles r ON r.id = m.role_id
         WHERE u.email = $1",
    )
    .bind(email)
    .fetch_optional(&db.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_managed_memberships_follow_the_provider() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    owner
        .patch(
            "/api/v1/instance/settings",
            json!({"registration_mode": "open"}),
        )
        .await
        .expect(200);
    let idp = MockIdp::start("kubeify-client").await;
    let rules = json!([
        {"group": "devs", "role": "maintainer"},
        {"group": "ops", "role": "admin"},
    ]);
    let provider = create_provider(&owner, &idp, rules).await;
    let path = format!("/api/v1/instance/auth/providers/{provider}");
    let sign_in = |groups: &'static [&'static str]| {
        let b = env.browser();
        let idp = &idp;
        async move {
            let back = oauth_round(
                &b,
                idp,
                json!({}),
                claims("s-ada", "ada@example.com", groups),
            )
            .await;
            assert_eq!(back, "/");
        }
    };

    // ops → admin.
    sign_in(&["ops", "devs"]).await;
    let (role, managed) = membership_of(&db, "ada@example.com").await.unwrap();
    assert_eq!(role, "admin");
    assert_eq!(managed.unwrap().to_string(), provider);

    // Removing the ops rule downgrades to what the stored groups still
    // justify (devs → maintainer) at once, without a sign-in.
    owner
        .patch(
            &path,
            json!({"settings": {
                "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
                "group_roles": [{"group": "devs", "role": "maintainer"}],
            }}),
        )
        .await
        .expect(200);
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "maintainer"
    );
    // Removing every rule removes it.
    owner
        .patch(
            &path,
            json!({"settings": {
                "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
            }}),
        )
        .await
        .expect(200);
    assert!(membership_of(&db, "ada@example.com").await.is_none());

    // Regained at the next sign-in once a rule applies again.
    owner
        .patch(
            &path,
            json!({"settings": {
                "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
                "group_roles": [{"group": "devs", "role": "deployer"}],
            }}),
        )
        .await
        .expect(200);
    sign_in(&["devs"]).await;
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "deployer"
    );

    // Disabling the provider removes it.
    owner
        .patch(&path, json!({"enabled": false}))
        .await
        .expect(200);
    assert!(membership_of(&db, "ada@example.com").await.is_none());
    owner
        .patch(&path, json!({"enabled": true}))
        .await
        .expect(200);
    sign_in(&["devs"]).await;
    assert!(membership_of(&db, "ada@example.com").await.is_some());

    // A membership changed by hand is no longer managed and survives.
    let (_, bob) = member(&env, &db, "bob@example.com", None).await;
    sqlx::query("INSERT INTO memberships (id, user_id, org_id, role_id) SELECT gen_random_uuid(), $1, id, $2 FROM orgs WHERE is_default")
        .bind(bob.as_uuid())
        .bind(BuiltinRole::Viewer.id().as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();

    // Deleting the provider removes what it manages (not turned manual).
    owner
        .delete(&path, Some(json!({"confirm": "sso"})))
        .await
        .expect(204);
    assert!(membership_of(&db, "ada@example.com").await.is_none());
    assert_eq!(
        membership_of(&db, "bob@example.com").await.unwrap(),
        ("viewer".to_owned(), None)
    );
    let removed = audit_rows(&db, "member.sync_remove").await;
    let reasons: Vec<&str> = removed
        .iter()
        .map(|m| m["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["mapping_changed", "provider_disabled", "provider_deleted"]
    );
    let changed = audit_rows(&db, "member.sync_role_change").await;
    assert_eq!(changed[0]["role"], "maintainer");
    assert_eq!(
        audit_rows(&db, "instance.auth_provider_delete").await[0]["memberships_removed"],
        1
    );
    env.server.shutdown().await;
}

// ------------------------------------------------ orgs + default org (#5, #7)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instance_admins_list_only_their_orgs_and_the_directory_separately() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, org) = setup_owner(&env).await;
    // An org the instance admin is not a member of.
    let other = tenancy::create_org(&db.pool, "globex", "Globex", false)
        .await
        .unwrap();
    let mine = owner.get("/api/v1/orgs").await.expect(200);
    let ids: Vec<&str> = mine["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [org.as_str()]);
    owner
        .get(&format!("/api/v1/orgs/{}", other.id))
        .await
        .expect(404);
    let all = owner.get("/api/v1/instance/orgs").await.expect(200);
    let slugs: Vec<&str> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs.len(), 2);
    assert!(slugs.contains(&"globex"));

    let (viewer, _) = member(
        &env,
        &db,
        "viewer@example.com",
        Some((&org, BuiltinRole::Viewer)),
    )
    .await;
    viewer.get("/api/v1/instance/orgs").await.expect(403);
    assert_eq!(
        viewer.get("/api/v1/orgs").await.expect(200)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_org_needs_a_successor_before_deletion() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, default) = setup_owner(&env).await;
    let second = owner
        .post("/api/v1/orgs", json!({"name": "Second"}))
        .await
        .expect(201);
    let second_id = second["id"].as_str().unwrap().to_owned();

    let r = owner
        .delete(
            &format!("/api/v1/orgs/{default}"),
            Some(json!({"confirm": "acme-inc"})),
        )
        .await;
    let body = r.expect(409);
    assert_eq!(body["reason"], "default_org", "{body}");
    let r = owner
        .delete(
            &format!("/api/v1/orgs/{default}"),
            Some(json!({"confirm": "acme-inc", "new_default_org_id": default})),
        )
        .await;
    assert_eq!(r.expect(422)["errors"][0]["code"], "same_org");

    // An org owner who is not an instance admin cannot pick the successor.
    let (plain, _) = member(
        &env,
        &db,
        "co-owner@example.com",
        Some((&default, BuiltinRole::Owner)),
    )
    .await;
    plain
        .delete(
            &format!("/api/v1/orgs/{default}"),
            Some(json!({"confirm": "acme-inc", "new_default_org_id": second_id})),
        )
        .await
        .expect(403);

    // The instance admin can switch the default explicitly ...
    let r = owner
        .put("/api/v1/instance/default-org", json!({"org_id": second_id}))
        .await
        .expect(200);
    assert_eq!(r["is_default"], true);
    plain
        .put("/api/v1/instance/default-org", json!({"org_id": default}))
        .await
        .expect(403);
    owner
        .put("/api/v1/instance/default-org", json!({"org_id": default}))
        .await
        .expect(200);
    // ... or in the deletion itself.
    owner
        .delete(
            &format!("/api/v1/orgs/{default}"),
            Some(json!({"confirm": "acme-inc", "new_default_org_id": second_id})),
        )
        .await
        .expect(204);
    let all = owner.get("/api/v1/instance/orgs").await.expect(200);
    assert_eq!(all["items"][0]["id"], second_id.as_str());
    assert_eq!(all["items"][0]["is_default"], true);
    // Both explicit changes and the one made by the deletion.
    assert_eq!(
        audit_rows(&db, "instance.default_org_change").await.len(),
        3
    );
    env.server.shutdown().await;
}

// ------------------------------------------------- mail throttling (#8)

/// Waits until every queued account mail job (`auth.account_mail`) ran.
async fn account_mails_done(db: &TestDatabase) {
    for _ in 0..300 {
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE kind = 'auth.account_mail'
               AND state IN ('queued', 'running')",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        if pending == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("account mail jobs did not finish");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_and_verification_mails_are_throttled() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    // Requests that queue no mail (mail not set up yet) use up nothing of
    // the address's quota.
    for _ in 0..3 {
        env.browser()
            .post(
                "/api/v1/auth/password/forgot",
                json!({"email": OWNER_EMAIL}),
            )
            .await
            .expect(202);
    }
    account_mails_done(&db).await;
    let account: Vec<i32> =
        sqlx::query_scalar("SELECT failures FROM auth_throttle WHERE key LIKE 'send:reset:%'")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert!(account.iter().all(|n| *n == 0), "{account:?}");
    let smtp = MockSmtp::start().await;
    owner
        .put(
            "/api/v1/instance/mail",
            json!({
                "provider": "smtp",
                "from_address": "noreply@kubeify.test",
                "smtp": {"host": "127.0.0.1", "port": smtp.port, "security": "none"},
            }),
        )
        .await
        .expect(200);
    tenancy::create_user(
        &db.pool,
        &NewUser {
            email: "unverified@example.com".to_owned(),
            display_name: "U".to_owned(),
            instance_admin: false,
            email_verified: false,
        },
    )
    .await
    .unwrap();
    let anon = env.browser();
    sqlx::query("DELETE FROM auth_throttle WHERE key LIKE 'send:ip:%'")
        .execute(&db.pool)
        .await
        .unwrap();
    for _ in 0..8 {
        let r = anon
            .post(
                "/api/v1/auth/password/forgot",
                json!({"email": OWNER_EMAIL}),
            )
            .await
            .expect(202);
        assert_eq!(r["status"], "sent_if_applicable");
        anon.post(
            "/api/v1/auth/email/resend",
            json!({"email": "unverified@example.com"}),
        )
        .await
        .expect(202);
    }
    // The requests queued the work; the jobs look the accounts up.
    account_mails_done(&db).await;
    let requested = audit_rows(&db, "auth.password_reset_requested").await;
    // 3 before mail was set up (nothing sent), then 5 of the 8.
    assert_eq!(requested.len(), 8, "{requested:?}");
    assert_eq!(requested.iter().filter(|r| r["mailed"] == true).count(), 5);
    let verification_tokens: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM user_tokens t JOIN users u ON u.id = t.user_id
         WHERE u.email = 'unverified@example.com'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(verification_tokens, 5);

    // Per network: unknown addresses count too, and answer the same.
    for i in 0..30 {
        anon.post(
            "/api/v1/auth/password/forgot",
            json!({"email": format!("nobody{i}@example.com")}),
        )
        .await
        .expect(202);
    }
    let network: i32 =
        sqlx::query_scalar("SELECT failures FROM auth_throttle WHERE key LIKE 'send:ip:%'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(network, 30);
    env.server.shutdown().await;
}

// -------------------------------------------------- role keys (#12)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_role_keys_are_immutable() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, org) = setup_owner(&env).await;
    let role = owner
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": "Release managers", "permissions": ["org:read", "project:read"]}),
        )
        .await
        .expect(201);
    assert_eq!(role["key"], "release-managers");
    let path = format!("/api/v1/roles/{}", role["id"].as_str().unwrap());
    // Renaming keeps the key.
    let renamed = owner
        .put(
            &path,
            json!({"name": "Shipping crew", "permissions": ["org:read"]}),
        )
        .await
        .expect(200);
    assert_eq!(renamed["key"], "release-managers");
    assert_eq!(renamed["name"], "Shipping crew");
    // Repeating it is fine; changing it is refused.
    owner
        .put(
            &path,
            json!({"name": "Shipping crew", "key": "release-managers", "permissions": ["org:read"]}),
        )
        .await
        .expect(200);
    let r = owner
        .put(
            &path,
            json!({"name": "Shipping crew", "key": "shipping-crew", "permissions": ["org:read"]}),
        )
        .await;
    let errs = r.expect(422)["errors"].clone();
    assert_eq!(errs[0]["field"], "key");
    assert_eq!(errs[0]["code"], "key_immutable");
    env.server.shutdown().await;
}

// ============================================== review round 2 (Phase 1)

/// Makes every identity look like it was recorded before groups were
/// tracked (the state right after upgrading): groups unknown.
async fn forget_groups(db: &TestDatabase) {
    sqlx::query("UPDATE user_identities SET groups = '{}', groups_synced_at = NULL")
        .execute(&db.pool)
        .await
        .unwrap();
}

fn sso_settings(idp: &MockIdp, rules: Value) -> Value {
    json!({
        "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
        "group_roles": rules,
    })
}

async fn open_registration(owner: &Browser) {
    owner
        .patch(
            "/api/v1/instance/settings",
            json!({"registration_mode": "open"}),
        )
        .await
        .expect(200);
}

/// Waits until the mock provider has received `n` token requests.
async fn wait_for_token_requests(idp: &MockIdp, n: usize) {
    for _ in 0..200 {
        if idp.token_requests.load(std::sync::atomic::Ordering::SeqCst) >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the sign-in never reached the provider's token endpoint");
}

/// A benign provider change (or a mapping change the stored groups cannot
/// judge) never takes away a managed membership whose groups are unknown;
/// the next sign-in re-evaluates it, and disabling still removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_memberships_with_unknown_groups_survive_provider_changes() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    let rules = json!([
        {"group": "devs", "role": "maintainer"},
        {"group": "ops", "role": "admin"},
    ]);
    let provider = create_provider(&owner, &idp, rules).await;
    let path = format!("/api/v1/instance/auth/providers/{provider}");
    let ada = claims("s-ada", "ada@example.com", &["ops", "devs"]);
    assert_eq!(
        oauth_round(&env.browser(), &idp, json!({}), ada.clone()).await,
        "/"
    );
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "admin"
    );
    forget_groups(&db).await;

    // A name-only change reconciles nothing.
    owner
        .patch(&path, json!({"name": "Company SSO (EU)"}))
        .await
        .expect(200);
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "admin"
    );
    // A mapping change cannot judge unknown groups: kept for now.
    owner
        .patch(
            &path,
            json!({"settings": sso_settings(&idp, json!([{"group": "devs", "role": "maintainer"}]))}),
        )
        .await
        .expect(200);
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "admin"
    );
    let updates = audit_rows(&db, "instance.auth_provider_update").await;
    assert_eq!(updates.len(), 2);
    assert!(
        updates.iter().all(|u| u["memberships_synced"] == 0),
        "{updates:?}"
    );
    assert!(audit_rows(&db, "member.sync_remove").await.is_empty());
    assert!(audit_rows(&db, "member.sync_role_change").await.is_empty());

    // The next sign-in applies the current mapping (ops → admin is gone).
    oauth_round(&env.browser(), &idp, json!({}), ada.clone()).await;
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "maintainer"
    );

    // Unreadable stored settings are an error, never "no rules".
    let good: Value = sqlx::query_scalar("SELECT settings FROM auth_providers WHERE slug = 'sso'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE auth_providers SET settings = '{\"group_roles\": 5}'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        owner
            .patch(&path, json!({"enabled": false}))
            .await
            .expect(409)["reason"],
        "settings_unreadable"
    );
    assert_eq!(
        membership_of(&db, "ada@example.com").await.unwrap().0,
        "maintainer"
    );
    sqlx::query("UPDATE auth_providers SET settings = $1")
        .bind(&good)
        .execute(&db.pool)
        .await
        .unwrap();

    // Disabling removes it, groups known or not.
    forget_groups(&db).await;
    owner
        .patch(&path, json!({"enabled": false}))
        .await
        .expect(200);
    assert!(membership_of(&db, "ada@example.com").await.is_none());
    let removed = audit_rows(&db, "member.sync_remove").await;
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["reason"], "provider_disabled");
    env.server.shutdown().await;
}

/// A rule removed while the user was at the provider is not applied when
/// the sign-in completes (the mapping is re-read in its transaction).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mapping_removed_during_sign_in_is_not_applied() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    let provider = create_provider(&owner, &idp, json!([{"group": "ops", "role": "admin"}])).await;

    let b = env.browser();
    let start = b
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(200);
    let (code, state) = idp.authorize(
        start["authorize_url"].as_str().unwrap(),
        claims("s-ada", "ada@example.com", &["ops"]),
    );
    // The callback loads the provider, then waits at the token endpoint.
    let gate = idp.token_gate.write().await;
    let callback = tokio::spawn({
        let b = b.clone();
        async move {
            b.get(&format!(
                "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
            ))
            .await
            .location()
        }
    });
    wait_for_token_requests(&idp, 1).await;
    owner
        .patch(
            &format!("/api/v1/instance/auth/providers/{provider}"),
            json!({"settings": sso_settings(&idp, json!([]))}),
        )
        .await
        .expect(200);
    drop(gate);
    assert_eq!(callback.await.unwrap(), "/");
    assert!(membership_of(&db, "ada@example.com").await.is_none());
    assert!(audit_rows(&db, "member.sync_add").await.is_empty());
    env.server.shutdown().await;
}

/// Deleting a provider by any route leaves none of its memberships behind
/// (the foreign key cascades; the API removes and audits them first).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_provider_never_leaves_managed_memberships() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    create_provider(
        &owner,
        &idp,
        json!([{"group": "devs", "role": "maintainer"}]),
    )
    .await;
    oauth_round(
        &env.browser(),
        &idp,
        json!({}),
        claims("s-ada", "ada@example.com", &["devs"]),
    )
    .await;
    assert!(
        membership_of(&db, "ada@example.com")
            .await
            .unwrap()
            .1
            .is_some()
    );
    sqlx::query("DELETE FROM auth_providers")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(membership_of(&db, "ada@example.com").await.is_none());
    env.server.shutdown().await;
}

/// Deleting the default org with a successor records the default-org
/// change and reconciles group mappings like `PUT /instance/default-org`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_default_org_audits_and_reconciles_the_change() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, default) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    create_provider(&owner, &idp, json!([{"group": "devs", "role": "viewer"}])).await;
    oauth_round(
        &env.browser(),
        &idp,
        json!({}),
        claims("s-ada", "ada@example.com", &["devs"]),
    )
    .await;
    assert!(membership_of(&db, "ada@example.com").await.is_some());
    let second = owner
        .post("/api/v1/orgs", json!({"name": "Second"}))
        .await
        .expect(201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    owner
        .delete(
            &format!("/api/v1/orgs/{default}"),
            Some(json!({"confirm": "acme-inc", "new_default_org_id": second})),
        )
        .await
        .expect(204);
    let changes: Vec<Value> = sqlx::query_scalar(
        "SELECT changes FROM audit_log WHERE action = 'instance.default_org_change'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0]["default_org_id"]["after"],
        second.as_str(),
        "{changes:?}"
    );
    let removed = audit_rows(&db, "member.sync_remove").await;
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0]["reason"], "default_org_changed");
    env.server.shutdown().await;
}

/// `new_default_org_id` only applies to (and only then needs
/// `instance:orgs` for) the default org.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_is_only_for_the_default_org() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, default) = setup_owner(&env).await;
    let second = owner
        .post("/api/v1/orgs", json!({"name": "Second"}))
        .await
        .expect(201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // An owner of the second org who is not an instance admin.
    let (plain, _) = member(
        &env,
        &db,
        "co-owner@example.com",
        Some((&second, BuiltinRole::Owner)),
    )
    .await;
    let path = format!("/api/v1/orgs/{second}");
    let r = plain
        .delete(
            &path,
            Some(json!({"confirm": "second", "new_default_org_id": default})),
        )
        .await;
    let errs = r.expect(422)["errors"].clone();
    assert_eq!(errs[0]["field"], "new_default_org_id", "{errs}");
    assert_eq!(errs[0]["code"], "not_default_org");
    plain
        .delete(&path, Some(json!({"confirm": "second"})))
        .await
        .expect(204);
    // The last org: refused with a reason the dashboard can show.
    let r = owner
        .delete(
            &format!("/api/v1/orgs/{default}"),
            Some(json!({"confirm": "acme-inc"})),
        )
        .await;
    assert_eq!(r.expect(409)["reason"], "only_org");
    env.server.shutdown().await;
}

/// Two default-org changes racing: the loser gets `409`, not `500`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_default_org_changes_conflict() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let mut ids = Vec::new();
    for name in ["Second", "Third"] {
        ids.push(
            owner
                .post("/api/v1/orgs", json!({"name": name}))
                .await
                .expect(201)["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    // Another change, not yet committed: Second becomes the default.
    let mut other = db.pool.begin().await.unwrap();
    sqlx::query("UPDATE orgs SET is_default = FALSE WHERE is_default")
        .execute(&mut *other)
        .await
        .unwrap();
    sqlx::query("UPDATE orgs SET is_default = TRUE WHERE id = $1")
        .bind(ids[0].parse::<uuid::Uuid>().unwrap())
        .execute(&mut *other)
        .await
        .unwrap();
    let put = tokio::spawn({
        let owner = owner.clone();
        let third = ids[1].clone();
        async move {
            owner
                .put("/api/v1/instance/default-org", json!({"org_id": third}))
                .await
        }
    });
    // Let the request queue behind the uncommitted change, then commit it.
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE NOT granted")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        if waiting > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    other.commit().await.unwrap();
    let r = put.await.unwrap();
    r.expect(409);
    env.server.shutdown().await;
}

/// `held_anywhere` through an API token is limited to the token's scopes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_anywhere_respects_token_scopes() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let full = owner.get("/api/v1/me/permissions").await.expect(200)["held_anywhere"].clone();
    assert!(full.as_array().unwrap().len() > 1);
    let token = create_token(&owner, token_body("narrow")).await;
    let narrow = owner
        .with_bearer(&token)
        .get("/api/v1/me/permissions")
        .await
        .expect(200);
    assert_eq!(narrow["held_anywhere"], json!(["org:read"]), "{narrow}");
    env.server.shutdown().await;
}

/// Linking an identity: refused when the provider's verified email is
/// another account's, and when the account was disabled mid-flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linking_refuses_other_accounts_and_disabled_users() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, org) = setup_owner(&env).await;
    let idp = MockIdp::start("kubeify-client").await;
    create_provider(&owner, &idp, json!([])).await;
    let (ada, _) = member(
        &env,
        &db,
        "ada@example.com",
        Some((&org, BuiltinRole::Viewer)),
    )
    .await;
    let link = json!({"mode": "link", "return_to": "/account/security"});

    // The provider says this is the owner's address.
    let back = oauth_round(&ada, &idp, link.clone(), claims("s-x", OWNER_EMAIL, &[])).await;
    assert_eq!(
        back,
        "/account/security?error=identity_belongs_to_other_account"
    );
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM user_identities")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(linked, 0);

    // Disabled while at the provider.
    let start = ada
        .post("/api/v1/auth/oauth/sso/start", link)
        .await
        .expect(200);
    let (code, state) = idp.authorize(
        start["authorize_url"].as_str().unwrap(),
        claims("s-ada", "ada@corp.example", &[]),
    );
    let gate = idp.token_gate.write().await;
    let callback = tokio::spawn({
        let ada = ada.clone();
        async move {
            ada.get(&format!(
                "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
            ))
            .await
            .location()
        }
    });
    wait_for_token_requests(&idp, 2).await;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE email = 'ada@example.com'")
        .execute(&db.pool)
        .await
        .unwrap();
    drop(gate);
    assert_eq!(
        callback.await.unwrap(),
        "/account/security?error=account_disabled"
    );
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM user_identities")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(linked, 0);
    env.server.shutdown().await;
}

/// Rotating a session that was revoked meanwhile fails (and clears the
/// cookies) instead of handing out a token for a dead session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotating_a_revoked_session_fails_and_clears_cookies() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let token = owner.cookie(SESSION_COOKIE).unwrap();
    let row: (
        uuid::Uuid,
        uuid::Uuid,
        time::OffsetDateTime,
        time::OffsetDateTime,
    ) = sqlx::query_as(
        "SELECT id, user_id, created_at, expires_at FROM sessions WHERE token_hash = $1",
    )
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(row.0)
        .execute(&db.pool)
        .await
        .unwrap();
    let ctx = kubeify_server::auth::session::SessionContext {
        id: kubeify_core::SessionId::from_uuid(row.0),
        user_id: UserId::from_uuid(row.1),
        created_at: row.2,
        expires_at: row.3,
        csrf_token: String::new(),
        two_factor_setup_required: false,
    };
    let mut conn = db.pool.acquire().await.unwrap();
    let err = kubeify_server::auth::session::rotate(env.server.state(), &mut conn, &ctx)
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 401);
    let response = axum::response::IntoResponse::into_response(err);
    let cleared: Vec<&str> = response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        cleared
            .iter()
            .any(|c| c.starts_with(&format!("{SESSION_COOKIE}=;")) && c.contains("Max-Age=0")),
        "{cleared:?}"
    );
    env.server.shutdown().await;
}

/// An account without a password or authenticator app confirms sensitive
/// changes with a passkey (bound to the session, single use).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passkey_only_accounts_reauthenticate_with_a_passkey() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let mut key = SoftPasskey::new("https://kubeify.test", "kubeify.test");
    let opts = owner
        .post("/api/v1/me/passkeys/options", json!({}))
        .await
        .expect(200);
    let credential = key.register(&opts["options"]);
    owner
        .post(
            "/api/v1/me/passkeys",
            json!({"challenge_token": opts["challenge_token"], "name": "Laptop", "credential": credential}),
        )
        .await
        .expect(201);
    sqlx::query("DELETE FROM user_passwords")
        .execute(&db.pool)
        .await
        .unwrap();
    age_sessions(&db).await;
    let r = owner.post("/api/v1/me/tokens", token_body("stale")).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_required");

    let step_up = |b: &Browser| {
        let b = b.clone();
        async move {
            b.post("/api/v1/me/reauth/passkey", json!({}))
                .await
                .expect(200)
        }
    };
    let ch = step_up(&owner).await;
    let assertion = key.assert(&ch["options"], false);
    let mut body = token_body("with-passkey");
    body["passkey"] = json!({"challenge_token": ch["challenge_token"], "credential": assertion});
    owner
        .post("/api/v1/me/tokens", body.clone())
        .await
        .expect(201);
    // Single use.
    body["name"] = json!("replayed");
    let r = owner.post("/api/v1/me/tokens", body).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");
    // Bound to the session that started it.
    let other = env.browser();
    let ch = step_up(&owner).await;
    let assertion = key.assert(&ch["options"], false);
    let start = other
        .post("/api/v1/auth/passkey/options", json!({}))
        .await
        .expect(200);
    let signin = key.assert(&start["options"], false);
    other
        .post(
            "/api/v1/auth/passkey/verify",
            json!({"challenge_token": start["challenge_token"], "credential": signin}),
        )
        .await
        .expect(200);
    sqlx::query("UPDATE sessions SET created_at = now() - interval '1 hour'")
        .execute(&db.pool)
        .await
        .unwrap();
    let mut body = token_body("other-session");
    body["passkey"] = json!({"challenge_token": ch["challenge_token"], "credential": assertion});
    let r = other.post("/api/v1/me/tokens", body).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");
    // A tampered assertion is refused.
    let ch = step_up(&owner).await;
    let bad = key.assert(&ch["options"], true);
    let mut body = token_body("tampered");
    body["passkey"] = json!({"challenge_token": ch["challenge_token"], "credential": bad});
    let r = owner.post("/api/v1/me/tokens", body).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM api_tokens ORDER BY name")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(names, ["with-passkey"]);
    env.server.shutdown().await;
}

// ------------------------------------------- Phase 1 council round 3

/// Unlinking an identity removes (audited) the memberships that
/// provider's group mapping gave the user, in the same transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlinking_an_identity_removes_its_managed_memberships() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    create_provider(
        &owner,
        &idp,
        json!([{"group": "devs", "role": "maintainer"}]),
    )
    .await;
    let ada = env.browser();
    let back = oauth_round(
        &ada,
        &idp,
        json!({}),
        claims("s-ada", "ada@example.com", &["devs"]),
    )
    .await;
    assert_eq!(back, "/");
    let (role, managed) = membership_of(&db, "ada@example.com").await.unwrap();
    assert_eq!(role, "maintainer");
    assert!(managed.is_some());
    // Another way to sign in, so the identity is not the last one (the
    // reset signs out every session: sign in with it).
    set_password(&env, &db, "ada@example.com", "ada passphrase 123456").await;
    login(&ada, "ada@example.com", "ada passphrase 123456").await;
    let identities = ada.get("/api/v1/me/identities").await.expect(200);
    let id = identities[0]["id"].as_str().unwrap().to_owned();
    ada.delete(&format!("/api/v1/me/identities/{id}"), None)
        .await
        .expect(204);
    assert!(membership_of(&db, "ada@example.com").await.is_none());
    let removed = audit_rows(&db, "member.sync_remove").await;
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0]["reason"], "identity_unlinked");
    assert_eq!(removed[0]["provider"], "sso");
    let unlinked = audit_rows(&db, "auth.identity_unlink").await;
    assert_eq!(unlinked[0]["memberships_removed"], 1, "{unlinked:?}");
    env.server.shutdown().await;
}

/// A provider disabled while the user is at it issues no session: the
/// callback re-checks it in the transaction that would issue one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_disabled_during_sign_in_issues_no_session() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    let provider = create_provider(&owner, &idp, json!([])).await;

    let b = env.browser();
    let start = b
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(200);
    let (code, state) = idp.authorize(
        start["authorize_url"].as_str().unwrap(),
        claims("s-ada", "ada@example.com", &[]),
    );
    // The callback checks the provider, then waits at the token endpoint.
    let gate = idp.token_gate.write().await;
    let callback = tokio::spawn({
        let b = b.clone();
        async move {
            b.get(&format!(
                "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
            ))
            .await
        }
    });
    wait_for_token_requests(&idp, 1).await;
    owner
        .patch(
            &format!("/api/v1/instance/auth/providers/{provider}"),
            json!({"enabled": false}),
        )
        .await
        .expect(200);
    drop(gate);
    let r = callback.await.unwrap();
    assert_eq!(r.location(), "/login?error=provider_unavailable");
    assert!(
        !r.set_cookies()
            .iter()
            .any(|c| c.starts_with(&format!("{SESSION_COOKIE}=")) && !c.contains("Max-Age=0")),
        "{:?}",
        r.set_cookies()
    );
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE email = $1")
        .bind("ada@example.com")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        users, 0,
        "no account is created through a disabled provider"
    );
    let session = b.get("/api/v1/auth/session").await.expect(200);
    assert_ne!(session["status"], "signed_in", "{session}");
    env.server.shutdown().await;
}

/// The same when the provider sign-in still needs a second factor: a
/// provider disabled before the code is entered issues no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_disabled_before_the_second_factor_issues_no_session() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    open_registration(&owner).await;
    let idp = MockIdp::start("kubeify-client").await;
    let provider = create_provider(&owner, &idp, json!([])).await;
    let ada = env.browser();
    let ada_claims = || claims("s-ada", "ada@example.com", &[]);
    assert_eq!(oauth_round(&ada, &idp, json!({}), ada_claims()).await, "/");
    let secret = ada.post("/api/v1/me/totp", json!({})).await.expect(200)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    ada.post(
        "/api/v1/me/totp/confirm",
        json!({"code": totp_code(&secret, 0)}),
    )
    .await
    .expect(200);

    let b = env.browser();
    let back = oauth_round(&b, &idp, json!({}), ada_claims()).await;
    let token = back
        .strip_prefix("/login/mfa#mfa_token=")
        .and_then(|rest| rest.split('&').next())
        .unwrap_or_else(|| panic!("no second-factor step: {back}"))
        .to_owned();
    owner
        .patch(
            &format!("/api/v1/instance/auth/providers/{provider}"),
            json!({"enabled": false}),
        )
        .await
        .expect(200);
    let r = b
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": token, "method": "totp", "code": totp_code(&secret, 1)}),
        )
        .await;
    assert_eq!(r.expect(401)["reason"], "provider_unavailable");
    let session = b.get("/api/v1/auth/session").await.expect(200);
    assert_ne!(session["status"], "signed_in", "{session}");
    env.server.shutdown().await;
}

/// A provider whose stored settings cannot be read is listed (flagged,
/// without secrets) instead of breaking the list, and can be deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn providers_with_unreadable_settings_are_listed_and_deletable() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, _) = setup_owner(&env).await;
    let idp = MockIdp::start("kubeify-client").await;
    let broken = create_provider(&owner, &idp, json!([])).await;
    owner
        .post(
            "/api/v1/instance/auth/providers",
            json!({
                "kind": "github", "slug": "gh", "client_id": "gh-client",
                "client_secret": "gh-secret", "settings": {},
            }),
        )
        .await
        .expect(201);
    sqlx::query(
        "UPDATE auth_providers SET settings = '{\"written_by_a_newer_release\": true}' WHERE id = $1",
    )
    .bind(broken.parse::<uuid::Uuid>().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();

    let list = owner
        .get("/api/v1/instance/auth/providers")
        .await
        .expect(200);
    let items = list.as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    let by_slug = |slug: &str| items.iter().find(|p| p["slug"] == slug).unwrap().clone();
    assert_eq!(by_slug("sso")["settings_unreadable"], true);
    assert_eq!(by_slug("gh")["settings_unreadable"], false);
    let text = list.to_string();
    assert!(!text.contains("s3cret-value") && !text.contains("written_by_a_newer_release"));
    let path = format!("/api/v1/instance/auth/providers/{broken}");
    assert_eq!(
        owner.get(&path).await.expect(200)["settings_unreadable"],
        true
    );
    // Acting on the settings still fails closed, with a reason.
    assert_eq!(
        owner
            .patch(&path, json!({"name": "Renamed"}))
            .await
            .expect(409)["reason"],
        "settings_unreadable"
    );
    // Not offered on the sign-in page (enabled, but unusable).
    let options = env
        .browser()
        .get("/api/v1/auth/providers")
        .await
        .expect(200);
    let offered: Vec<&str> = options["providers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["slug"].as_str())
        .collect();
    assert!(
        !offered.contains(&"sso") && offered.contains(&"gh"),
        "{options}"
    );
    // An unknown kind (a newer release's provider) is flagged the same
    // way instead of failing the list, and can be deleted.
    let gh = by_slug("gh")["id"].as_str().unwrap().to_owned();
    // (A newer release's schema allows the kind.)
    sqlx::query("ALTER TABLE auth_providers DROP CONSTRAINT auth_providers_kind_check")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE auth_providers SET kind = 'from_the_future' WHERE id = $1")
        .bind(gh.parse::<uuid::Uuid>().unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let list = owner
        .get("/api/v1/instance/auth/providers")
        .await
        .expect(200);
    let future = list
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["slug"] == "gh")
        .unwrap();
    assert_eq!(future["settings_unreadable"], true, "{list}");
    assert!(future["kind"].is_null(), "{list}");
    let gh_path = format!("/api/v1/instance/auth/providers/{gh}");
    assert_eq!(
        owner
            .patch(&gh_path, json!({"name": "x"}))
            .await
            .expect(409)["reason"],
        "settings_unreadable"
    );
    owner
        .delete(&gh_path, Some(json!({"confirm": "gh"})))
        .await
        .expect(204);
    owner
        .delete(&path, Some(json!({"confirm": "sso"})))
        .await
        .expect(204);
    let list = owner
        .get("/api/v1/instance/auth/providers")
        .await
        .expect(200);
    assert_eq!(list.as_array().unwrap().len(), 0, "{list}");
    env.server.shutdown().await;
}

async fn new_org(owner: &Browser, name: &str) -> (String, String) {
    let org = owner
        .post("/api/v1/orgs", json!({"name": name}))
        .await
        .expect(201);
    (
        org["id"].as_str().unwrap().to_owned(),
        org["slug"].as_str().unwrap().to_owned(),
    )
}

async fn wait_for_waiters(db: &TestDatabase, locktype: Option<&str>) -> bool {
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE NOT granted AND ($1::text IS NULL OR locktype = $1)",
        )
        .bind(locktype)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        if waiting > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    false
}

async fn default_orgs(db: &TestDatabase) -> Vec<uuid::Uuid> {
    sqlx::query_scalar("SELECT id FROM orgs WHERE is_default")
        .fetch_all(&db.pool)
        .await
        .unwrap()
}

/// Deleting the default org with a successor and promoting another org
/// at the same time: serialized by the default-org lock (taken before any
/// org row), so neither can hold one org row while waiting for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_org_deletion_and_promotion_are_serialized() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (owner, default) = setup_owner(&env).await;
    let (second, _) = new_org(&owner, "Second").await;

    // Hold the successor's row so the deletion stops after taking the
    // default-org lock and the deleted org's row.
    let mut blocker = db.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM orgs WHERE id = $1 FOR UPDATE")
        .bind(second.parse::<uuid::Uuid>().unwrap())
        .execute(&mut *blocker)
        .await
        .unwrap();
    let delete = tokio::spawn({
        let owner = owner.clone();
        let (default, second) = (default.clone(), second.clone());
        async move {
            owner
                .delete(
                    &format!("/api/v1/orgs/{default}"),
                    Some(json!({"confirm": "acme-inc", "new_default_org_id": second})),
                )
                .await
        }
    });
    assert!(wait_for_waiters(&db, None).await);
    let promote = tokio::spawn({
        let owner = owner.clone();
        let second = second.clone();
        async move {
            owner
                .put("/api/v1/instance/default-org", json!({"org_id": second}))
                .await
        }
    });
    // The promotion queues on the default-org lock, not on an org row.
    assert!(
        wait_for_waiters(&db, Some("advisory")).await,
        "the promotion did not wait for the default-org lock"
    );
    blocker.commit().await.unwrap();
    delete.await.unwrap().expect(204);
    promote.await.unwrap().expect(200);
    assert_eq!(
        default_orgs(&db).await,
        [second.parse::<uuid::Uuid>().unwrap()]
    );

    // Unsynchronized races of the same two changes: never a deadlock
    // (which would surface as a server error).
    for round in 0..5 {
        let (old, old_slug) = new_org(&owner, &format!("Old {round}")).await;
        let (next, _) = new_org(&owner, &format!("Next {round}")).await;
        owner
            .put("/api/v1/instance/default-org", json!({"org_id": old}))
            .await
            .expect(200);
        let delete_path = format!("/api/v1/orgs/{old}");
        let (a, b) = tokio::join!(
            owner.delete(
                &delete_path,
                Some(json!({"confirm": old_slug, "new_default_org_id": next})),
            ),
            owner.put("/api/v1/instance/default-org", json!({"org_id": next})),
        );
        assert!(!a.status.is_server_error(), "delete: {}", a.body);
        assert!(!b.status.is_server_error(), "promote: {}", b.body);
        assert_eq!(default_orgs(&db).await.len(), 1);
    }
    env.server.shutdown().await;
}
