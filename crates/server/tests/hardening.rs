//! Regression tests for the Phase 1 review findings: audit export under
//! compression, API tokens and account recovery, re-authentication before
//! linking an identity or creating a token, provider-managed memberships,
//! org visibility for instance admins, the default org, mail throttling
//! and immutable role keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::auth::{Browser, CSRF_COOKIE, MockIdp, SESSION_COOKIE};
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
        mails[mails_before..]
            .iter()
            .any(|m| m.data.contains("A new sign-in method was added")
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
    assert_eq!(
        audit_rows(&db, "instance.default_org_change").await.len(),
        2
    );
    env.server.shutdown().await;
}

// ------------------------------------------------- mail throttling (#8)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_and_verification_mails_are_throttled() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db).await;
    let (_owner, _) = setup_owner(&env).await;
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
    assert_eq!(
        audit_rows(&db, "auth.password_reset_requested").await.len(),
        5
    );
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
