//! Authentication integration tests against a real Postgres: first-admin
//! setup, password sign-in and lockout, TOTP (with replay protection),
//! recovery codes, passkeys (software authenticator), OIDC and GitHub
//! sign-in against an in-process mock provider, account linking rules,
//! sessions + CSRF + revoke, API tokens, the registration policy,
//! password reset and `admin reset`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;

use common::auth::{
    Browser, CSRF_COOKIE, MockIdp, OAUTH_COOKIE, SESSION_COOKIE, SoftPasskey, token_in_mail,
    totp_code,
};
use common::smtp::MockSmtp;
use kubeify_db::testing::TestDatabase;
use kubeify_server::{RunningServer, Server, config};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PUBLIC_URL: &str = "https://kubeify.test";
const SETUP_TOKEN: &str =
    "kubeify_setup_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz";
const OWNER_EMAIL: &str = "owner@example.com";
const OWNER_PASSWORD: &str = "correct horse battery staple";

struct Env {
    server: RunningServer,
    config: config::Config,
    _dir: tempfile::TempDir,
}

impl Env {
    fn browser(&self) -> Browser {
        Browser::new(self.server.local_addr())
    }
}

async fn start(db: &TestDatabase, overrides: &[(&str, &str)]) -> Env {
    common::init_tracing();
    let dir = tempfile::tempdir().unwrap();
    let hash_file = dir.path().join("setup-token-hash");
    std::fs::write(
        &hash_file,
        hex::encode(Sha256::digest(SETUP_TOKEN.as_bytes())),
    )
    .unwrap();
    let key = common::master_key();
    let hash_path = hash_file.to_str().unwrap().to_owned();
    let mut env: BTreeMap<String, String> = [
        ("KUBEIFY_DATABASE_URL", db.url.as_str()),
        ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "10"),
        ("KUBEIFY_DATABASE_CONNECT_TIMEOUT", "20s"),
        ("KUBEIFY_SERVER_LISTEN", "127.0.0.1:0"),
        ("KUBEIFY_SERVER_SHUTDOWN_TIMEOUT", "5s"),
        ("KUBEIFY_SERVER_PUBLIC_BASE_URL", PUBLIC_URL),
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
        ("KUBEIFY_SETUP_TOKEN_HASH_FILE", hash_path.as_str()),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (k, v) in overrides {
        if v.is_empty() {
            env.remove(*k);
        } else {
            env.insert((*k).to_owned(), (*v).to_owned());
        }
    }
    let loaded = config::load_from(None, &env).expect("config");
    let server = Server::start(loaded.config.clone(), kubeify_core::InstanceId::generate())
        .await
        .expect("server start");
    Env {
        server,
        config: loaded.config,
        _dir: dir,
    }
}

/// Completes setup and returns the signed-in owner's browser.
async fn setup_owner(env: &Env) -> Browser {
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
    b
}

async fn login(b: &Browser, email: &str, password: &str) -> common::auth::Reply {
    b.post(
        "/api/v1/auth/login",
        json!({"email": email, "password": password}),
    )
    .await
}

async fn audit_actions(db: &TestDatabase) -> Vec<(String, String)> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT action, actor_type FROM audit_log ORDER BY occurred_at, id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

async fn configure_mail(owner: &Browser, smtp: &MockSmtp) {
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
}

async fn set_registration(owner: &Browser, mode: &str, domains: &[&str]) {
    let mut body = json!({"registration_mode": mode});
    if !domains.is_empty() {
        body["registration_domains"] = json!(domains);
    }
    owner
        .patch("/api/v1/instance/settings", body)
        .await
        .expect(200);
}

// ------------------------------------------------------------------ setup

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_creates_the_owner_once() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let b = env.browser();
    let s = b.get("/api/v1/setup").await.expect(200);
    assert_eq!(s["status"], "available");
    let opts = b.get("/api/v1/auth/providers").await.expect(200);
    assert_eq!(opts["setup_available"], true);
    assert_eq!(opts["password"], true);
    // Passkeys work on a domain name.
    assert_eq!(opts["passkeys"], true);

    let body = |token: &str| {
        json!({"token": token, "email": OWNER_EMAIL, "password": OWNER_PASSWORD,
               "display_name": "Owner", "org_name": "Acme Inc"})
    };
    let wrong = b.post("/api/v1/setup", body("kubeify_setup_wrong")).await;
    assert_eq!(wrong.expect(401)["reason"], "invalid_setup_token");
    let weak = b
        .post(
            "/api/v1/setup",
            json!({"token": SETUP_TOKEN, "email": OWNER_EMAIL, "password": "short",
                   "display_name": "Owner", "org_name": "Acme Inc"}),
        )
        .await;
    assert_eq!(weak.expect(422)["errors"][0]["code"], "password_too_short");

    let ok = b.post("/api/v1/setup", body(SETUP_TOKEN)).await;
    let signed_in = ok.expect(201);
    assert_eq!(signed_in["status"], "signed_in");
    assert_eq!(signed_in["user"]["instance_admin"], true);
    let cookies = ok.set_cookies();
    let session_cookie = cookies
        .iter()
        .find(|c| c.starts_with(SESSION_COOKIE))
        .unwrap();
    for flag in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(session_cookie.contains(flag), "{session_cookie}");
    }
    let csrf_cookie = cookies.iter().find(|c| c.starts_with(CSRF_COOKIE)).unwrap();
    assert!(!csrf_cookie.contains("HttpOnly") && csrf_cookie.contains("Secure"));
    assert_eq!(
        b.cookie(CSRF_COOKIE).unwrap(),
        signed_in["csrf_token"].as_str().unwrap()
    );

    let session = b.get("/api/v1/auth/session").await.expect(200);
    assert_eq!(session["authenticated"], true);
    assert_eq!(session["user"]["email"], OWNER_EMAIL);
    let orgs = b.get("/api/v1/orgs").await.expect(200);
    assert_eq!(orgs["items"].as_array().unwrap().len(), 1);
    assert_eq!(orgs["items"][0]["name"], "Acme Inc");

    // Permanently disabled, even with the right token.
    let again = env.browser().post("/api/v1/setup", body(SETUP_TOKEN)).await;
    assert_eq!(again.expect(409)["reason"], "setup_completed");
    assert_eq!(
        b.get("/api/v1/setup").await.expect(200)["status"],
        "completed"
    );
    let actions = audit_actions(&db).await;
    for a in [
        "org.create",
        "member.add",
        "auth.setup_complete",
        "auth.sign_in",
        "auth.sign_in_failed",
    ] {
        assert!(
            actions.iter().any(|(x, _)| x == a),
            "missing {a}: {actions:?}"
        );
    }
    assert!(
        actions
            .iter()
            .any(|(x, t)| x == "auth.sign_in_failed" && t == "anonymous")
    );
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_is_disabled_once_an_owner_exists_and_needs_a_token() {
    let db = TestDatabase::migrated().await.unwrap();
    // An owner created out of band (e.g. by a restore): the token file is irrelevant.
    common::first_owner(&db).await;
    let env = start(&db, &[]).await;
    let b = env.browser();
    assert_eq!(
        b.get("/api/v1/setup").await.expect(200)["status"],
        "completed"
    );
    b.post(
        "/api/v1/setup",
        json!({"token": SETUP_TOKEN, "email": "x@example.com", "password": OWNER_PASSWORD,
               "display_name": "X", "org_name": "X"}),
    )
    .await
    .expect(409);
    env.server.shutdown().await;

    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[("KUBEIFY_SETUP_TOKEN_HASH_FILE", "")]).await;
    let b = env.browser();
    assert_eq!(
        b.get("/api/v1/setup").await.expect(200)["status"],
        "no_token"
    );
    let r = b
        .post(
            "/api/v1/setup",
            json!({"token": SETUP_TOKEN, "email": "x@example.com", "password": OWNER_PASSWORD,
                   "display_name": "X", "org_name": "X"}),
        )
        .await;
    assert_eq!(r.expect(412)["reason"], "setup_token_missing");
    env.server.shutdown().await;
}

// ------------------------------------------------------ password + lockout

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_sign_in_lockout_and_alerts() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[("KUBEIFY_AUTH_LOCKOUT_THRESHOLD", "3")]).await;
    let owner = setup_owner(&env).await;
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;

    let anon = env.browser();
    let wrong = login(&anon, OWNER_EMAIL, "wrong password here").await;
    let unknown = login(&anon, "nobody@example.com", "wrong password here").await;
    // Identical answers: nothing reveals whether the account exists.
    assert_eq!(wrong.expect(401)["reason"], "invalid_credentials");
    assert_eq!(wrong.body["detail"], unknown.expect(401)["detail"]);

    let ok = login(&anon, OWNER_EMAIL, OWNER_PASSWORD).await;
    assert_eq!(ok.expect(200)["status"], "signed_in");
    assert!(anon.cookie(SESSION_COOKIE).is_some());

    // Lockout after 3 failures, even for the right password.
    let victim = env.browser();
    for _ in 0..3 {
        login(&victim, OWNER_EMAIL, "wrong password here")
            .await
            .expect(401);
    }
    let locked = login(&victim, OWNER_EMAIL, OWNER_PASSWORD).await;
    assert_eq!(locked.expect(429)["reason"], "locked");
    assert!(locked.headers.get("retry-after").is_some());
    // Unknown accounts lock the same way.
    for _ in 0..3 {
        login(&victim, "ghost@example.com", "wrong password here")
            .await
            .expect(401);
    }
    assert_eq!(
        login(&victim, "ghost@example.com", "x").await.expect(429)["reason"],
        "locked"
    );

    let actions = audit_actions(&db).await;
    assert!(
        actions
            .iter()
            .any(|(a, _)| a == "auth.brute_force_detected")
    );
    // The account owner (also the instance admin) got one alert for their account.
    let mails = smtp.wait_for(1).await;
    assert!(
        mails
            .iter()
            .any(|m| m.data.contains("Repeated failed sign-ins")),
        "no brute-force alert: {mails:?}"
    );

    // An admin reset clears the lock.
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
    assert!(
        out.reset_url
            .unwrap()
            .starts_with("https://kubeify.test/reset-password#token=kbr_")
    );
    assert_eq!(
        login(&victim, OWNER_EMAIL, OWNER_PASSWORD)
            .await
            .expect(200)["status"],
        "signed_in"
    );
    env.server.shutdown().await;
}

// -------------------------------------------------------------------- TOTP

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_second_factor_with_replay_protection_and_recovery_codes() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[("KUBEIFY_AUTH_LOCKOUT_THRESHOLD", "100")]).await;
    let owner = setup_owner(&env).await;

    let enroll = owner.post("/api/v1/me/totp", json!({})).await.expect(200);
    let secret = enroll["secret"].as_str().unwrap().to_owned();
    assert!(
        enroll["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Kubeify:owner%40example.com?secret=")
    );
    // The secret is stored encrypted.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret FROM totp_credentials")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains(&secret));

    owner
        .post("/api/v1/me/totp/confirm", json!({"code": "000000x"}))
        .await
        .expect(422);
    let old_session = owner.cookie(SESSION_COOKIE).unwrap();
    let enroll_code = totp_code(&secret, 0);
    let confirm = owner
        .post("/api/v1/me/totp/confirm", json!({"code": enroll_code}))
        .await
        .expect(200);
    let codes: Vec<String> = confirm["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    // The session token rotated: the old cookie is dead, the new one works.
    assert_ne!(owner.cookie(SESSION_COOKIE).unwrap(), old_session);
    let stale = owner.fresh();
    stale.set_cookie(SESSION_COOKIE, &old_session);
    assert_eq!(
        stale.get("/api/v1/auth/session").await.expect(200)["authenticated"],
        false
    );
    assert_eq!(
        owner.get("/api/v1/me").await.expect(200)["two_factor"]["totp"],
        true
    );

    // Password then TOTP.
    let b = env.browser();
    let first = login(&b, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200);
    assert_eq!(first["status"], "mfa_required");
    assert_eq!(first["methods"], json!(["totp", "recovery_code"]));
    assert!(b.cookie(SESSION_COOKIE).is_none());
    let mfa_token = first["mfa_token"].as_str().unwrap().to_owned();
    // The code used for enrollment (current step) cannot be replayed.
    let replay = b
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": mfa_token, "method": "totp", "code": enroll_code}),
        )
        .await;
    assert_eq!(replay.expect(401)["reason"], "invalid_code");
    let next = totp_code(&secret, 1);
    let ok = b
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": mfa_token, "method": "totp", "code": next}),
        )
        .await
        .expect(200);
    assert_eq!(ok["status"], "signed_in");
    // The mfa_token is single use, and the step can't be reused elsewhere.
    let again = env.browser();
    let t2 = login(&again, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200)["mfa_token"].clone();
    again
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": t2, "method": "totp", "code": next}),
        )
        .await
        .expect(401);
    // Recovery code: works once.
    again
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": t2, "method": "recovery_code", "code": codes[0].to_uppercase()}),
        )
        .await
        .expect(200);
    let third = env.browser();
    let t3 = login(&third, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200)["mfa_token"].clone();
    third
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": t3, "method": "recovery_code", "code": codes[0]}),
        )
        .await
        .expect(401);
    // Five wrong attempts end the attempt.
    for _ in 0..4 {
        third
            .post(
                "/api/v1/auth/login/mfa",
                json!({"mfa_token": t3, "method": "totp", "code": "000000"}),
            )
            .await
            .expect(401);
    }
    let dead = third
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": t3, "method": "recovery_code", "code": codes[1]}),
        )
        .await;
    assert_eq!(dead.expect(401)["reason"], "challenge_invalid");

    // Disabling TOTP needs re-authentication (the owner's session is fresh,
    // but a wrong password is still refused).
    let bad = owner
        .delete(
            "/api/v1/me/totp",
            Some(json!({"current_password": "not my password"})),
        )
        .await;
    assert_eq!(bad.expect(403)["reason"], "reauthentication_failed");
    owner
        .delete(
            "/api/v1/me/totp",
            Some(json!({"current_password": OWNER_PASSWORD})),
        )
        .await
        .expect(200);
    assert_eq!(
        login(&env.browser(), OWNER_EMAIL, OWNER_PASSWORD)
            .await
            .expect(200)["status"],
        "signed_in"
    );
    let actions = audit_actions(&db).await;
    for a in [
        "auth.totp_enable",
        "auth.totp_disable",
        "auth.recovery_code_used",
        "auth.sign_in_failed",
    ] {
        assert!(actions.iter().any(|(x, _)| x == a), "missing {a}");
    }
    env.server.shutdown().await;
}

// ---------------------------------------------------------------- passkeys

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passkey_registration_sign_in_and_second_factor() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let mut key = SoftPasskey::new(PUBLIC_URL, "kubeify.test");

    let opts = owner
        .post("/api/v1/me/passkeys/options", json!({}))
        .await
        .expect(200);
    assert_eq!(opts["options"]["publicKey"]["rp"]["id"], "kubeify.test");
    assert_eq!(
        opts["options"]["publicKey"]["authenticatorSelection"]["residentKey"],
        "preferred"
    );
    let credential = key.register(&opts["options"]);
    let reg = owner
        .post(
            "/api/v1/me/passkeys",
            json!({"challenge_token": opts["challenge_token"], "name": "Laptop", "credential": credential}),
        )
        .await
        .expect(201);
    assert_eq!(reg["passkey"]["name"], "Laptop");
    // The ceremony is single use.
    owner
        .post(
            "/api/v1/me/passkeys",
            json!({"challenge_token": opts["challenge_token"], "name": "Again", "credential": credential}),
        )
        .await
        .expect(401);
    let list = owner.get("/api/v1/me/passkeys").await.expect(200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    let passkey_id = list[0]["id"].as_str().unwrap().to_owned();

    // Passkey-only sign-in (discoverable).
    let b = env.browser();
    let start = b
        .post("/api/v1/auth/passkey/options", json!({}))
        .await
        .expect(200);
    let assertion = key.assert(&start["options"], false);
    let signed = b
        .post(
            "/api/v1/auth/passkey/verify",
            json!({"challenge_token": start["challenge_token"], "credential": assertion}),
        )
        .await
        .expect(200);
    assert_eq!(signed["status"], "signed_in");
    assert_eq!(signed["user"]["email"], OWNER_EMAIL);
    let sessions = b.get("/api/v1/me/sessions").await.expect(200);
    let current = sessions
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == true)
        .unwrap();
    assert_eq!(current["auth_methods"], json!(["passkey"]));

    // A tampered signature is rejected.
    let c = env.browser();
    let start = c
        .post("/api/v1/auth/passkey/options", json!({}))
        .await
        .expect(200);
    let bad = key.assert(&start["options"], true);
    let r = c
        .post(
            "/api/v1/auth/passkey/verify",
            json!({"challenge_token": start["challenge_token"], "credential": bad}),
        )
        .await;
    assert_eq!(r.expect(401)["reason"], "invalid_passkey");

    // Password first, passkey as the second factor.
    let d = env.browser();
    let first = login(&d, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200);
    assert_eq!(first["status"], "mfa_required");
    assert!(
        first["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("passkey"))
    );
    let opts = d
        .post(
            "/api/v1/auth/login/mfa/passkey",
            json!({"mfa_token": first["mfa_token"]}),
        )
        .await
        .expect(200);
    let assertion = key.assert(&opts["options"], false);
    d.post(
        "/api/v1/auth/login/mfa",
        json!({"mfa_token": first["mfa_token"], "method": "passkey", "credential": assertion}),
    )
    .await
    .expect(200);

    // Rename, then remove (fresh session: no re-authentication needed).
    owner
        .patch(
            &format!("/api/v1/me/passkeys/{passkey_id}"),
            json!({"name": "Work laptop"}),
        )
        .await
        .expect(200);
    owner
        .delete(
            &format!("/api/v1/me/passkeys/{passkey_id}"),
            Some(json!({})),
        )
        .await
        .expect(200);
    assert_eq!(
        login(&env.browser(), OWNER_EMAIL, OWNER_PASSWORD)
            .await
            .expect(200)["status"],
        "signed_in"
    );
    let actions = audit_actions(&db).await;
    for a in [
        "auth.passkey_add",
        "auth.passkey_rename",
        "auth.passkey_remove",
    ] {
        assert!(actions.iter().any(|(x, _)| x == a), "missing {a}");
    }
    env.server.shutdown().await;
}

// ------------------------------------------------------------- OIDC/OAuth

async fn oauth_round(
    b: &Browser,
    idp: &MockIdp,
    slug: &str,
    body: Value,
    claims: Value,
) -> common::auth::Reply {
    let start = b
        .post(&format!("/api/v1/auth/oauth/{slug}/start"), body)
        .await
        .expect(200);
    let url = start["authorize_url"].as_str().unwrap();
    let (code, state) = idp.authorize(url, claims);
    b.get(&format!(
        "/api/v1/auth/oauth/{slug}/callback?code={code}&state={state}"
    ))
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oidc_sign_in_linking_rules_and_group_mapping() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let idp = MockIdp::start("kubeify-client").await;

    let created = owner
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
                    "group_roles": [
                        {"group": "devs", "role": "maintainer"},
                        {"group": "ops", "role": "admin"}
                    ],
                },
            }),
        )
        .await;
    let provider = created.expect(201);
    assert_eq!(
        provider["redirect_uri"],
        "https://kubeify.test/api/v1/auth/oauth/sso/callback"
    );
    assert_eq!(provider["client_secret_set"], true);
    assert!(!created.body.to_string().contains("s3cret-value"));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT client_secret FROM auth_providers")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains("s3cret-value"));
    let opts = env
        .browser()
        .get("/api/v1/auth/providers")
        .await
        .expect(200);
    assert_eq!(opts["providers"][0]["slug"], "sso");

    let claims = |sub: &str, email: &str, verified: bool, groups: &[&str]| json!({"sub": sub, "email": email, "email_verified": verified, "name": "Ada L", "groups": groups});

    // Registration is disabled by default: no new accounts.
    let b = env.browser();
    let r = oauth_round(
        &b,
        &idp,
        "sso",
        json!({}),
        claims("s-ada", "ada@example.com", true, &[]),
    )
    .await;
    assert_eq!(r.status, 303);
    assert_eq!(r.location(), "/login?error=registration_closed");
    assert!(b.cookie(SESSION_COOKIE).is_none());

    set_registration(&owner, "open", &[]).await;
    // Unverified emails never create accounts.
    let r = oauth_round(
        &b,
        &idp,
        "sso",
        json!({}),
        claims("s-ada", "ada@example.com", false, &[]),
    )
    .await;
    assert_eq!(r.location(), "/login?error=email_not_verified");
    // Verified: a new account, signed in, with the groups' role (groups come from userinfo).
    let r = oauth_round(
        &b,
        &idp,
        "sso",
        json!({"return_to": "/projects"}),
        claims("s-ada", "ada@example.com", true, &["devs"]),
    )
    .await;
    assert_eq!(r.status, 303, "{:?}", r.body);
    assert_eq!(r.location(), "/projects");
    assert!(b.cookie(SESSION_COOKIE).is_some());
    assert!(b.cookie(OAUTH_COOKIE).is_none(), "binding cookie cleared");
    let me = b.get("/api/v1/me").await.expect(200);
    assert_eq!(me["user"]["email"], "ada@example.com");
    assert_eq!(me["user"]["email_verified"], true);
    let org_id = owner.get("/api/v1/orgs").await.expect(200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let perms = b
        .get(&format!("/api/v1/me/permissions?org_id={org_id}"))
        .await
        .expect(200);
    assert!(
        perms["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("env:write"))
    );
    assert!(
        !perms["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("member:manage"))
    );
    // Same identity again: signed in; groups changed to ops → admin.
    let b2 = env.browser();
    oauth_round(
        &b2,
        &idp,
        "sso",
        json!({}),
        claims("s-ada", "ada@example.com", true, &["ops"]),
    )
    .await;
    let perms = b2
        .get(&format!("/api/v1/me/permissions?org_id={org_id}"))
        .await
        .expect(200);
    assert!(
        perms["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("member:manage"))
    );
    // Leaving every mapped group removes the managed membership.
    let b3 = env.browser();
    oauth_round(
        &b3,
        &idp,
        "sso",
        json!({}),
        claims("s-ada", "ada@example.com", true, &[]),
    )
    .await;
    assert_eq!(b3.get(&format!("/api/v1/orgs/{org_id}")).await.status, 404);

    // A verified email matching an existing *unverified* account never links.
    let owner_unverified = oauth_round(
        &env.browser(),
        &idp,
        "sso",
        json!({}),
        claims("s-mallory", OWNER_EMAIL, true, &["ops"]),
    )
    .await;
    assert_eq!(owner_unverified.location(), "/login?error=account_exists");
    // Once the local email is verified, a provider-verified email links automatically.
    sqlx::query("UPDATE users SET email_verified_at = now() WHERE email = $1")
        .bind(OWNER_EMAIL)
        .execute(&db.pool)
        .await
        .unwrap();
    let c = env.browser();
    let r = oauth_round(
        &c,
        &idp,
        "sso",
        json!({}),
        claims("s-owner", OWNER_EMAIL, true, &[]),
    )
    .await;
    assert_eq!(r.location(), "/");
    assert_eq!(
        c.get("/api/v1/me").await.expect(200)["user"]["email"],
        OWNER_EMAIL
    );
    // The owner's manual Owner membership is not touched by the mapping.
    assert_eq!(c.get(&format!("/api/v1/orgs/{org_id}")).await.status, 200);

    // Link mode from a session links an identity whatever its email says.
    let r = oauth_round(
        &owner,
        &idp,
        "sso",
        json!({"mode": "link", "return_to": "/account/security"}),
        claims("s-owner-2", "other@elsewhere.example", false, &[]),
    )
    .await;
    // s-owner is already linked to the owner for this provider (one identity per provider).
    assert_eq!(r.location(), "/account/security?error=identity_in_use");
    let ids = owner.get("/api/v1/me/identities").await.expect(200);
    assert_eq!(ids.as_array().unwrap().len(), 1);
    // Linking an identity that belongs to someone else is refused.
    let r = oauth_round(
        &owner,
        &idp,
        "sso",
        json!({"mode": "link", "return_to": "/account/security"}),
        claims("s-ada", "ada@example.com", true, &[]),
    )
    .await;
    assert_eq!(r.location(), "/account/security?error=identity_in_use");
    // Link mode needs a session.
    env.browser()
        .post("/api/v1/auth/oauth/sso/start", json!({"mode": "link"}))
        .await
        .expect(401);

    // State is single use and bound to the browser.
    let d = env.browser();
    let start = d
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(200);
    let (code, state) = idp.authorize(
        start["authorize_url"].as_str().unwrap(),
        claims("s-ada", "ada@example.com", true, &[]),
    );
    let other_browser = env.browser();
    let r = other_browser
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
        ))
        .await;
    assert_eq!(r.location(), "/login?error=oauth_invalid_state");
    let r = d
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
        ))
        .await;
    assert_eq!(
        r.location(),
        "/login?error=oauth_invalid_state",
        "state was consumed"
    );
    // A wrong nonce in the ID token fails verification.
    let e = env.browser();
    let start = e
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(200);
    let (code, state) = idp.authorize_with(
        start["authorize_url"].as_str().unwrap(),
        claims("s-ada", "ada@example.com", true, &[]),
        Some("not-the-nonce".into()),
    );
    let r = e
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?code={code}&state={state}"
        ))
        .await;
    assert_eq!(r.location(), "/login?error=oauth_failed");
    // The provider reports an error (user cancelled).
    let f = env.browser();
    let start = f
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(200);
    let (_, state) = idp.authorize(
        start["authorize_url"].as_str().unwrap(),
        claims("x", "x@example.com", true, &[]),
    );
    let r = f
        .get(&format!(
            "/api/v1/auth/oauth/sso/callback?error=access_denied&state={state}"
        ))
        .await;
    assert_eq!(r.location(), "/login?error=oauth_denied");

    // Unlink (the owner still has a password).
    let ident = ids[0]["id"].as_str().unwrap();
    owner
        .delete(&format!("/api/v1/me/identities/{ident}"), None)
        .await
        .expect(204);

    // Disabling the provider hides it and stops flows.
    let pid = provider["id"].as_str().unwrap();
    owner
        .patch(
            &format!("/api/v1/instance/auth/providers/{pid}"),
            json!({"enabled": false}),
        )
        .await
        .expect(200);
    env.browser()
        .post("/api/v1/auth/oauth/sso/start", json!({}))
        .await
        .expect(404);
    owner
        .delete(
            &format!("/api/v1/instance/auth/providers/{pid}"),
            Some(json!({"confirm": "wrong"})),
        )
        .await
        .expect(422);
    owner
        .delete(
            &format!("/api/v1/instance/auth/providers/{pid}"),
            Some(json!({"confirm": "sso"})),
        )
        .await
        .expect(204);
    let actions = audit_actions(&db).await;
    for a in [
        "instance.auth_provider_create",
        "instance.auth_provider_update",
        "instance.auth_provider_delete",
        "auth.sign_up",
        "auth.identity_link",
        "auth.identity_unlink",
        "member.sync_add",
        "member.sync_role_change",
        "member.sync_remove",
    ] {
        assert!(actions.iter().any(|(x, _)| x == a), "missing {a}");
    }
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_oauth_sign_up_with_verified_email() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    set_registration(&owner, "email_domain", &["example.org"]).await;
    let idp = MockIdp::start("gh-client").await;
    owner
        .post(
            "/api/v1/instance/auth/providers",
            json!({"kind": "github", "client_id": "gh-client", "client_secret": "gh-secret",
                   "settings": {"base_url": idp.base}}),
        )
        .await
        .expect(201);
    // Only an unverified email at the provider: refused.
    *idp.github_emails.lock().unwrap() =
        json!([{"email": "octo@example.org", "primary": true, "verified": false}]);
    let b = env.browser();
    let user = json!({"id": 4242, "login": "octo", "name": "Octo Cat"});
    let r = oauth_round(&b, &idp, "github", json!({}), user.clone()).await;
    assert_eq!(r.location(), "/login?error=email_not_verified");
    // Verified, in an allowed domain: signed up and in.
    *idp.github_emails.lock().unwrap() = json!([
        {"email": "octo@other.example", "primary": false, "verified": true},
        {"email": "octo@example.org", "primary": true, "verified": true}
    ]);
    let r = oauth_round(&b, &idp, "github", json!({}), user.clone()).await;
    assert_eq!(r.location(), "/");
    let me = b.get("/api/v1/me").await.expect(200);
    assert_eq!(me["user"]["email"], "octo@example.org");
    assert_eq!(me["user"]["display_name"], "Octo Cat");
    assert_eq!(me["has_password"], false);
    // Its only sign-in method cannot be unlinked.
    let ids = b.get("/api/v1/me/identities").await.expect(200);
    let r = b
        .delete(
            &format!("/api/v1/me/identities/{}", ids[0]["id"].as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(r.expect(409)["reason"], "last_sign_in_method");

    // Two factors (the identity and a passkey) removed at the same time:
    // both pass the early check, but the re-check under the user's lock
    // lets only one through, so a way to sign in always remains.
    let user_id: uuid::Uuid = me["user"]["id"].as_str().unwrap().parse().unwrap();
    let passkey_id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, credential, name) \
         VALUES ($1, $2, '\\x01020304', '{}', 'Laptop')",
    )
    .bind(passkey_id)
    .bind(user_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let mut blocker = db.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let ident = ids[0]["id"].as_str().unwrap().to_owned();
    let unlink_path = format!("/api/v1/me/identities/{ident}");
    let passkey_path = format!("/api/v1/me/passkeys/{passkey_id}");
    let unlink = b.delete(&unlink_path, None);
    let remove = b.delete(&passkey_path, Some(json!({})));
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        blocker.commit().await.unwrap();
    };
    let (u, p, ()) = tokio::join!(unlink, remove, release);
    let statuses = [u.status.as_u16(), p.status.as_u16()];
    assert!(
        statuses.contains(&409) && statuses.iter().any(|s| *s == 200 || *s == 204),
        "{statuses:?}"
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM passkeys WHERE user_id = $1) \
              + (SELECT count(*) FROM user_identities WHERE user_id = $1)",
    )
    .bind(user_id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(left, 1, "one way to sign in remains");
    env.server.shutdown().await;
}

// ------------------------------------------------------- sessions + CSRF

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_csrf_and_remote_revoke() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;

    // Unsafe requests with the session cookie need the CSRF header.
    let mut no_csrf = owner.clone();
    no_csrf.csrf = false;
    let r = no_csrf
        .post(
            "/api/v1/me/tokens",
            json!({"name": "x", "permissions": ["org:read"], "expires_in_days": 1}),
        )
        .await;
    assert_eq!(r.expect(403)["reason"], "csrf");
    let mut wrong = owner.clone();
    wrong.csrf = false;
    let r = wrong
        .send(
            http::Method::PATCH,
            "/api/v1/me",
            Some(json!({"display_name": "New"})),
        )
        .await;
    assert_eq!(r.expect(403)["reason"], "csrf");
    owner
        .patch("/api/v1/me", json!({"display_name": "The Owner"}))
        .await
        .expect(200);
    // Cross-origin writes are refused, even unauthenticated ones (login CSRF).
    let mut evil = env.browser();
    evil.origin = Some("https://evil.example".into());
    let r = login(&evil, OWNER_EMAIL, OWNER_PASSWORD).await;
    assert_eq!(r.expect(403)["reason"], "cross_origin");
    let mut same = env.browser();
    same.origin = Some(PUBLIC_URL.into());
    login(&same, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200);

    // Two more sessions; list and revoke one remotely.
    let laptop = env.browser();
    login(&laptop, OWNER_EMAIL, OWNER_PASSWORD)
        .await
        .expect(200);
    let list = owner.get("/api/v1/me/sessions").await.expect(200);
    assert_eq!(list.as_array().unwrap().len(), 3);
    let mine = list
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["current"] == true)
        .count();
    assert_eq!(mine, 1);
    let laptop_session = laptop.get("/api/v1/auth/session").await.expect(200)["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        list[0]["user_agent"]
            .as_str()
            .unwrap()
            .contains("kubeify-auth-tests")
    );
    owner
        .delete(&format!("/api/v1/me/sessions/{laptop_session}"), None)
        .await
        .expect(204);
    assert_eq!(
        laptop.get("/api/v1/auth/session").await.expect(200)["authenticated"],
        false
    );
    laptop.get("/api/v1/orgs").await.expect(401);

    // Sign out everywhere else.
    let r = owner
        .post("/api/v1/me/sessions/revoke-all", json!({}))
        .await
        .expect(200);
    assert_eq!(r["revoked"], 1);
    same.get("/api/v1/orgs").await.expect(401);
    owner.get("/api/v1/orgs").await.expect(200);

    // Logout clears cookies and kills the session server-side.
    let token = owner.cookie(SESSION_COOKIE).unwrap();
    let out = owner.post("/api/v1/auth/logout", json!({})).await;
    assert_eq!(out.status, 204);
    assert!(owner.cookie(SESSION_COOKIE).is_none());
    let replay = env.browser();
    replay.set_cookie(SESSION_COOKIE, &token);
    replay.get("/api/v1/orgs").await.expect(401);

    // Absolute expiry is enforced.
    let b = env.browser();
    login(&b, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200);
    sqlx::query(
        "UPDATE sessions SET expires_at = now() - interval '1 second' WHERE revoked_at IS NULL",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    b.get("/api/v1/orgs").await.expect(401);
    let actions = audit_actions(&db).await;
    for a in [
        "auth.session_revoke",
        "auth.sessions_revoke_all",
        "auth.sign_out",
    ] {
        assert!(actions.iter().any(|(x, _)| x == a), "missing {a}");
    }
    env.server.shutdown().await;
}

// -------------------------------------------------------------- API tokens

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_tokens_are_scoped_hashed_and_revocable() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    let org_id = owner.get("/api/v1/orgs").await.expect(200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let bad = owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "ci", "permissions": ["nope:nope"], "expires_in_days": 400}),
        )
        .await;
    let errs = bad.expect(422)["errors"].clone();
    let fields: Vec<&str> = errs
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert!(fields.contains(&"permissions/0") && fields.contains(&"expires_in_days"));
    let created = owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "ci", "permissions": ["org:read", "project:read"],
                   "instance_permissions": ["instance:audit"], "expires_in_days": 30}),
        )
        .await
        .expect(201);
    let token = created["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("kbt_"));
    assert!(token.starts_with(created["prefix"].as_str().unwrap()));
    let hashes: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM api_tokens")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(hashes[0], Sha256::digest(token.as_bytes()).to_vec());
    let listed = owner.get("/api/v1/me/tokens").await.expect(200);
    assert!(!listed.to_string().contains(&token));
    assert_eq!(listed[0]["status"], "active");

    // The token acts as its user, restricted to its scopes.
    let api = owner.with_bearer(&token);
    let perms = api
        .get(&format!("/api/v1/me/permissions?org_id={org_id}"))
        .await
        .expect(200);
    assert_eq!(perms["permissions"], json!(["org:read", "project:read"]));
    assert_eq!(perms["instance_permissions"], json!(["instance:audit"]));
    api.get("/api/v1/orgs").await.expect(200);
    api.post(
        &format!("/api/v1/orgs/{org_id}/projects"),
        json!({"name": "Nope"}),
    )
    .await
    .expect(403);
    api.get("/api/v1/instance/audit").await.expect(200);
    api.get("/api/v1/instance/settings").await.expect(403);
    // Tokens cannot manage credentials or other tokens.
    let r = api.get("/api/v1/me/tokens").await;
    assert_eq!(r.expect(403)["reason"], "session_required");
    // No CSRF needed for bearer requests (not ambient credentials).
    let last_used: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT last_used_at FROM api_tokens")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(last_used.is_some());
    // The user was told.
    let mails = smtp.wait_for(1).await;
    assert!(
        mails
            .iter()
            .any(|m| m.data.contains("New API token for your Kubeify account"))
    );

    // Garbage, revoked and expired tokens are 401 invalid_token.
    let r = owner.with_bearer("kbt_garbage").get("/api/v1/orgs").await;
    assert_eq!(r.expect(401)["reason"], "invalid_token");
    let id = created["id"].as_str().unwrap();
    owner
        .delete(&format!("/api/v1/me/tokens/{id}"), None)
        .await
        .expect(204);
    assert_eq!(
        api.get("/api/v1/orgs").await.expect(401)["reason"],
        "invalid_token"
    );
    let second = owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "short", "permissions": ["org:read"], "expires_in_days": 1}),
        )
        .await
        .expect(201);
    sqlx::query(
        "UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE name = 'short'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    owner
        .with_bearer(second["token"].as_str().unwrap())
        .get("/api/v1/orgs")
        .await
        .expect(401);
    assert_eq!(
        owner.get("/api/v1/me/tokens").await.expect(200)[0]["status"],
        "expired"
    );

    // Instance permissions only for instance admins.
    sqlx::query("UPDATE users SET instance_admin = false")
        .execute(&db.pool)
        .await
        .unwrap();
    let r = owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "x", "instance_permissions": ["instance:audit"], "expires_in_days": 1}),
        )
        .await;
    assert_eq!(r.expect(422)["errors"][0]["code"], "not_instance_admin");
    let actions = audit_actions(&db).await;
    assert!(
        actions
            .iter()
            .any(|(a, t)| a == "api_token.create" && t == "user")
    );
    assert!(actions.iter().any(|(a, _)| a == "api_token.revoke"));
    env.server.shutdown().await;
}

// -------------------------------------------------- registration + reset

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_up_respects_the_registration_policy_and_verification() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let signup = |email: &str, invite: Option<&str>| {
        let mut body = json!({"email": email, "password": "another fine password", "display_name": "New User"});
        if let Some(i) = invite {
            body["invite_token"] = json!(i);
        }
        body
    };
    // Disabled by default.
    let r = env
        .browser()
        .post("/api/v1/auth/signup", signup("a@example.com", None))
        .await;
    assert_eq!(r.expect(403)["reason"], "registration_closed");
    // Invites.
    let org_id = owner.get("/api/v1/orgs").await.expect(200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let invite = owner
        .post(
            &format!("/api/v1/orgs/{org_id}/invites"),
            json!({"email": "invited@example.com", "role_id": kubeify_core::authz::BuiltinRole::Viewer.id().to_string()}),
        )
        .await
        .expect(201);
    let invite_token = invite["token"].as_str().unwrap().to_owned();
    let invited = env.browser();
    // The invite is bound to its email.
    let r = invited
        .post(
            "/api/v1/auth/signup",
            signup("someone-else@example.com", Some(&invite_token)),
        )
        .await;
    assert_eq!(r.expect(403)["reason"], "registration_closed");
    // A valid invite allows an account for the invited address even while
    // public registration is disabled (the default). Sign-up never signs
    // in: the answer is the same for new and existing addresses.
    let r = invited
        .post(
            "/api/v1/auth/signup",
            signup("invited@example.com", Some(&invite_token)),
        )
        .await;
    assert_eq!(r.expect(202)["status"], "sign_in");
    assert!(invited.cookie(SESSION_COOKIE).is_none());
    assert_eq!(
        login(&invited, "invited@example.com", "another fine password")
            .await
            .expect(200)["status"],
        "signed_in"
    );
    invited
        .get(&format!("/api/v1/orgs/{org_id}"))
        .await
        .expect(200);
    // The invite was used up.
    let r = env
        .browser()
        .post(
            "/api/v1/auth/signup",
            signup("invited2@example.com", Some(&invite_token)),
        )
        .await;
    assert_eq!(r.expect(403)["reason"], "registration_closed");
    set_registration(&owner, "invite_only", &[]).await;
    let r = env
        .browser()
        .post("/api/v1/auth/signup", signup("x@example.com", None))
        .await;
    assert_eq!(r.expect(403)["reason"], "registration_closed");

    // Email-domain mode without mail: refused (can't verify the address).
    set_registration(&owner, "email_domain", &["example.net"]).await;
    let r = env
        .browser()
        .post("/api/v1/auth/signup", signup("x@example.com", None))
        .await;
    assert_eq!(r.expect(403)["reason"], "registration_closed");
    let r = env
        .browser()
        .post("/api/v1/auth/signup", signup("x@example.net", None))
        .await;
    assert_eq!(r.expect(412)["reason"], "mail_not_configured");

    // With mail: 202, verification email, no sign-in until verified.
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    let n = env.browser();
    let r = n
        .post("/api/v1/auth/signup", signup("new@example.net", None))
        .await;
    assert_eq!(r.expect(202)["status"], "verification_required");
    assert!(n.cookie(SESSION_COOKIE).is_none());
    // Same answer for an existing email.
    let r = n
        .post("/api/v1/auth/signup", signup("new@example.net", None))
        .await;
    assert_eq!(r.expect(202)["status"], "verification_required");
    let r = login(&n, "new@example.net", "another fine password").await;
    assert_eq!(r.expect(412)["reason"], "email_not_verified");
    let mails = smtp.wait_for(1).await;
    let verify = mails
        .iter()
        .find_map(|m| token_in_mail(&m.data, "kbv_"))
        .unwrap();
    n.post("/api/v1/auth/email/verify", json!({"token": verify}))
        .await
        .expect(200);
    let r = n
        .post("/api/v1/auth/email/verify", json!({"token": verify}))
        .await;
    assert_eq!(r.expect(412)["reason"], "token_invalid");
    login(&n, "new@example.net", "another fine password")
        .await
        .expect(200);

    // Forgot password → emailed single-use link → reset → old sessions gone.
    let before = smtp.received().len();
    env.browser()
        .post(
            "/api/v1/auth/password/forgot",
            json!({"email": "new@example.net"}),
        )
        .await
        .expect(202);
    env.browser()
        .post(
            "/api/v1/auth/password/forgot",
            json!({"email": "nobody@example.net"}),
        )
        .await
        .expect(202);
    let mails = smtp.wait_for(before + 1).await;
    let reset = mails[before..]
        .iter()
        .find_map(|m| token_in_mail(&m.data, "kbr_"))
        .unwrap();
    let r = env
        .browser()
        .post(
            "/api/v1/auth/password/reset",
            json!({"token": reset, "password": "short"}),
        )
        .await;
    r.expect(422);
    env.browser()
        .post(
            "/api/v1/auth/password/reset",
            json!({"token": reset, "password": "a brand new passphrase"}),
        )
        .await
        .expect(200);
    n.get("/api/v1/me").await.expect(401);
    login(&n, "new@example.net", "a brand new passphrase")
        .await
        .expect(200);
    let r = env
        .browser()
        .post(
            "/api/v1/auth/password/reset",
            json!({"token": reset, "password": "yet another passphrase"}),
        )
        .await;
    assert_eq!(r.expect(412)["reason"], "token_invalid");

    // Change password (needs the current one) signs out other sessions.
    let other = env.browser();
    login(&other, "new@example.net", "a brand new passphrase")
        .await
        .expect(200);
    n.post(
        "/api/v1/me/password",
        json!({"new_password": "the third passphrase"}),
    )
    .await
    .expect(422);
    let r = n
        .post(
            "/api/v1/me/password",
            json!({"current_password": "a brand new passphrase", "new_password": "the third passphrase"}),
        )
        .await
        .expect(200);
    assert_eq!(
        r["csrf_token"].as_str().unwrap(),
        n.cookie(CSRF_COOKIE).unwrap()
    );
    other.get("/api/v1/me").await.expect(401);
    n.get("/api/v1/me").await.expect(200);
    let actions = audit_actions(&db).await;
    for a in [
        "auth.sign_up",
        "invite.accept",
        "auth.email_verified",
        "auth.password_reset_requested",
        "auth.password_reset",
        "auth.password_change",
    ] {
        assert!(actions.iter().any(|(x, _)| x == a), "missing {a}");
    }
    env.server.shutdown().await;
}

// -------------------------------------------------------------- recovery

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_reset_recovers_a_locked_out_owner() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let enroll = owner.post("/api/v1/me/totp", json!({})).await.expect(200);
    owner
        .post(
            "/api/v1/me/totp/confirm",
            json!({"code": totp_code(enroll["secret"].as_str().unwrap(), 0)}),
        )
        .await
        .expect(200);
    // Lost the authenticator and turned password sign-in off by mistake.
    sqlx::query("UPDATE auth_settings SET password_enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();

    let out = kubeify_server::auth::recovery::admin_reset(
        &db.pool,
        &env.config,
        &kubeify_server::auth::recovery::ResetOptions {
            email: OWNER_EMAIL.to_owned(),
            disable_two_factor: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(out.two_factor_disabled);
    assert!(out.password_sign_in_enabled);
    assert_eq!(out.sessions_revoked, 1);
    owner.get("/api/v1/orgs").await.expect(401);

    let b = env.browser();
    b.post(
        "/api/v1/auth/password/reset",
        json!({"token": out.reset_token, "password": "recovered passphrase ok"}),
    )
    .await
    .expect(200);
    let r = login(&b, OWNER_EMAIL, "recovered passphrase ok")
        .await
        .expect(200);
    assert_eq!(r["status"], "signed_in", "2FA was removed");
    let unknown = kubeify_server::auth::recovery::admin_reset(
        &db.pool,
        &env.config,
        &kubeify_server::auth::recovery::ResetOptions {
            email: "nobody@example.com".to_owned(),
            ..Default::default()
        },
    )
    .await;
    assert!(unknown.is_err());
    let admins = kubeify_server::auth::recovery::list_admins(&db.pool)
        .await
        .unwrap();
    assert_eq!(admins[0].email, OWNER_EMAIL);
    let actions = audit_actions(&db).await;
    assert!(
        actions
            .iter()
            .any(|(a, t)| a == "auth.admin_reset" && t == "system")
    );
    env.server.shutdown().await;
}

// ------------------------------------------------------- mandatory 2FA

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mandatory_two_factor_gates_the_api_until_enrolled() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let r = owner
        .patch("/api/v1/instance/auth", json!({"password_enabled": false}))
        .await;
    assert_eq!(r.expect(409)["reason"], "would_lock_out");
    owner
        .patch("/api/v1/instance/auth", json!({"require_two_factor": true}))
        .await
        .expect(200);
    let r = owner.get("/api/v1/orgs").await;
    assert_eq!(r.expect(403)["reason"], "two_factor_setup_required");
    let s = owner.get("/api/v1/auth/session").await.expect(200);
    assert_eq!(s["two_factor_setup_required"], true);
    let enroll = owner.post("/api/v1/me/totp", json!({})).await.expect(200);
    owner
        .post(
            "/api/v1/me/totp/confirm",
            json!({"code": totp_code(enroll["secret"].as_str().unwrap(), 0)}),
        )
        .await
        .expect(200);
    owner.get("/api/v1/orgs").await.expect(200);
    // The last second factor cannot be removed while 2FA is mandatory.
    let r = owner
        .delete(
            "/api/v1/me/totp",
            Some(json!({"current_password": OWNER_PASSWORD})),
        )
        .await;
    assert_eq!(r.expect(409)["reason"], "two_factor_required");
    let settings = owner.get("/api/v1/instance/auth").await.expect(200);
    assert_eq!(settings["webauthn_rp_id"], "kubeify.test");
    env.server.shutdown().await;
}

// ------------------------------------------------------------ rate limits

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_routes_have_a_stricter_rate_limit() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(
        &db,
        &[
            ("KUBEIFY_SERVER_RATE_LIMIT_ENABLED", "true"),
            ("KUBEIFY_AUTH_RATE_LIMIT_PER_MINUTE", "2"),
            ("KUBEIFY_AUTH_RATE_LIMIT_BURST", "2"),
        ],
    )
    .await;
    let b = env.browser();
    for _ in 0..2 {
        login(&b, "a@example.com", "wrong password here")
            .await
            .expect(401);
    }
    let limited = login(&b, "a@example.com", "wrong password here").await;
    assert_eq!(limited.expect(429)["code"], "rate_limited");
    assert!(limited.headers.get("retry-after").is_some());
    // Other routes keep the general limit.
    b.get("/api/v1/auth/session").await.expect(200);
    b.get("/api/v1/version").await.expect(200);
    env.server.shutdown().await;
}

// ------------------------------------------------- security review fixes

async fn enroll_totp(owner: &Browser) -> String {
    let enroll = owner.post("/api/v1/me/totp", json!({})).await.expect(200);
    let secret = enroll["secret"].as_str().unwrap().to_owned();
    owner
        .post(
            "/api/v1/me/totp/confirm",
            json!({"code": totp_code(&secret, 0)}),
        )
        .await
        .expect(200);
    secret
}

async fn throttle_failures(db: &TestDatabase, key_prefix: &str) -> Vec<i32> {
    sqlx::query_scalar("SELECT failures FROM auth_throttle WHERE key LIKE $1 || '%'")
        .bind(key_prefix)
        .fetch_all(&db.pool)
        .await
        .unwrap()
}

/// A correct password must not reset the failures that wrong second
/// factors added: alternating password + wrong codes locks the account and
/// raises the brute-force alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_success_does_not_reset_second_factor_failures() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[("KUBEIFY_AUTH_LOCKOUT_THRESHOLD", "3")]).await;
    let owner = setup_owner(&env).await;
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    let secret = enroll_totp(&owner).await;

    let attacker = env.browser();
    for _ in 0..3 {
        let first = login(&attacker, OWNER_EMAIL, OWNER_PASSWORD)
            .await
            .expect(200);
        assert_eq!(first["status"], "mfa_required");
        attacker
            .post(
                "/api/v1/auth/login/mfa",
                json!({"mfa_token": first["mfa_token"], "method": "totp", "code": "000000"}),
            )
            .await
            .expect(401);
    }
    // Locked, even with the right password.
    let locked = login(&attacker, OWNER_EMAIL, OWNER_PASSWORD).await;
    assert_eq!(locked.expect(429)["reason"], "locked");
    let actions = audit_actions(&db).await;
    assert!(
        actions
            .iter()
            .any(|(a, _)| a == "auth.brute_force_detected"),
        "{actions:?}"
    );
    // (after the "new sign-in method" notice of the enrollment)
    let mails = smtp.wait_for(2).await;
    assert!(
        mails
            .iter()
            .any(|m| m.data.contains("Repeated failed sign-ins")),
        "no alert: {mails:?}"
    );
    // The separate second-factor counter holds too: even with the account
    // counter cleared (as a password reset does), the code step stays
    // locked, whatever the code.
    assert_eq!(throttle_failures(&db, "mfa:").await, [3]);
    sqlx::query("DELETE FROM auth_throttle WHERE key LIKE 'acct:%'")
        .execute(&db.pool)
        .await
        .unwrap();
    let first = login(&attacker, OWNER_EMAIL, OWNER_PASSWORD)
        .await
        .expect(200);
    let r = attacker
        .post(
            "/api/v1/auth/login/mfa",
            json!({"mfa_token": first["mfa_token"], "method": "totp", "code": totp_code(&secret, 1)}),
        )
        .await;
    assert_eq!(r.expect(429)["reason"], "locked");

    // An admin reset clears both; a full sign-in then clears the counters.
    kubeify_server::auth::recovery::admin_reset(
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
    let b = env.browser();
    let first = login(&b, OWNER_EMAIL, OWNER_PASSWORD).await.expect(200);
    b.post(
        "/api/v1/auth/login/mfa",
        json!({"mfa_token": first["mfa_token"], "method": "totp", "code": "000000"}),
    )
    .await
    .expect(401);
    b.post(
        "/api/v1/auth/login/mfa",
        json!({"mfa_token": first["mfa_token"], "method": "totp", "code": totp_code(&secret, 1)}),
    )
    .await
    .expect(200);
    assert!(throttle_failures(&db, "acct:").await.is_empty());
    assert!(throttle_failures(&db, "mfa:").await.is_empty());
    env.server.shutdown().await;
}

/// Concurrent guesses cannot all pass the lockout check before any of them
/// is recorded: attempts are reserved before the password is verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_guesses_are_limited_by_the_lockout() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(
        &db,
        &[
            ("KUBEIFY_AUTH_LOCKOUT_THRESHOLD", "3"),
            ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "30"),
        ],
    )
    .await;
    setup_owner(&env).await;
    let b = env.browser();
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let b = b.clone();
            tokio::spawn(async move {
                login(&b, OWNER_EMAIL, "wrong password here")
                    .await
                    .status
                    .as_u16()
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    let verified = statuses.iter().filter(|s| **s == 401).count();
    let locked = statuses.iter().filter(|s| **s == 429).count();
    assert_eq!(verified + locked, 16, "{statuses:?}");
    assert!(
        verified <= 3,
        "{verified} guesses were checked: {statuses:?}"
    );
    assert_eq!(
        login(&b, OWNER_EMAIL, OWNER_PASSWORD).await.expect(429)["reason"],
        "locked"
    );
    env.server.shutdown().await;
}

async fn create_oidc_provider(
    owner: &Browser,
    idp: &MockIdp,
    slug: &str,
    settings: Value,
) -> Value {
    let mut settings = settings;
    settings["issuer_url"] = json!(format!("{}/.well-known/openid-configuration", idp.base));
    owner
        .post(
            "/api/v1/instance/auth/providers",
            json!({
                "kind": "oidc",
                "slug": slug,
                "name": slug,
                "client_id": "kubeify-client",
                "client_secret": "s3cret-value",
                "settings": settings,
            }),
        )
        .await
        .expect(201)
}

/// A provider sign-in clears the lockout of the account that signed in,
/// never of the address the provider claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_sign_in_does_not_clear_another_accounts_lockout() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[("KUBEIFY_AUTH_LOCKOUT_THRESHOLD", "3")]).await;
    let owner = setup_owner(&env).await;
    let idp = MockIdp::start("kubeify-client").await;
    create_oidc_provider(&owner, &idp, "sso", json!({})).await;
    set_registration(&owner, "open", &[]).await;
    let claims = |sub: &str, email: &str| json!({"sub": sub, "email": email, "email_verified": true, "name": "Mallory"});
    // The attacker's own account, through their identity.
    let r = oauth_round(
        &env.browser(),
        &idp,
        "sso",
        json!({}),
        claims("s-mallory", "mallory@example.com"),
    )
    .await;
    assert_eq!(r.location(), "/");
    // The victim is locked out after password guessing.
    let anon = env.browser();
    for _ in 0..3 {
        login(&anon, OWNER_EMAIL, "wrong password here")
            .await
            .expect(401);
    }
    login(&anon, OWNER_EMAIL, OWNER_PASSWORD).await.expect(429);
    // The attacker's identity now claims the victim's address: it still
    // signs in the attacker's account, and must not unlock the victim.
    let m = env.browser();
    let r = oauth_round(&m, &idp, "sso", json!({}), claims("s-mallory", OWNER_EMAIL)).await;
    assert_eq!(r.location(), "/");
    assert_eq!(
        m.get("/api/v1/me").await.expect(200)["user"]["email"],
        "mallory@example.com"
    );
    assert_eq!(
        login(&anon, OWNER_EMAIL, OWNER_PASSWORD).await.expect(429)["reason"],
        "locked"
    );
    env.server.shutdown().await;
}

/// `assume_email_verified` providers may create accounts but never link to
/// an existing one, and group mappings cannot grant Owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assumed_verified_providers_never_take_over_accounts() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let idp = MockIdp::start("kubeify-client").await;
    // Owner group mappings are refused.
    let r = owner
        .post(
            "/api/v1/instance/auth/providers",
            json!({
                "kind": "oidc", "slug": "corp", "name": "Corp", "client_id": "kubeify-client",
                "client_secret": "s3cret-value",
                "settings": {
                    "issuer_url": format!("{}/.well-known/openid-configuration", idp.base),
                    "assume_email_verified": true,
                    "group_roles": [{"group": "root", "role": "owner"}],
                },
            }),
        )
        .await;
    let body = r.expect(422);
    assert!(
        body.to_string().contains("settings/group_roles/0/role"),
        "{body}"
    );
    create_oidc_provider(
        &owner,
        &idp,
        "corp",
        json!({"assume_email_verified": true, "group_roles": [{"group": "root", "role": "admin"}]}),
    )
    .await;
    set_registration(&owner, "open", &[]).await;
    sqlx::query("UPDATE users SET email_verified_at = now() WHERE email = $1")
        .bind(OWNER_EMAIL)
        .execute(&db.pool)
        .await
        .unwrap();
    // The IdP (controlled by whoever runs it) asserts the owner's address:
    // no automatic link, whatever groups it claims.
    let b = env.browser();
    let r = oauth_round(
        &b,
        &idp,
        "corp",
        json!({}),
        json!({"sub": "s-evil", "email": OWNER_EMAIL, "groups": ["root"]}),
    )
    .await;
    assert_eq!(r.location(), "/login?error=account_exists");
    assert!(b.cookie(SESSION_COOKIE).is_none());
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM user_identities")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(linked, 0);
    // New accounts are still fine.
    let c = env.browser();
    let r = oauth_round(
        &c,
        &idp,
        "corp",
        json!({}),
        json!({"sub": "s-new", "email": "new@example.com", "groups": ["root"]}),
    )
    .await;
    assert_eq!(r.location(), "/");
    assert_eq!(
        c.get("/api/v1/me").await.expect(200)["user"]["email"],
        "new@example.com"
    );
    // The owner can still link the identity deliberately from a session.
    let r = oauth_round(
        &owner,
        &idp,
        "corp",
        json!({"mode": "link", "return_to": "/account/security"}),
        json!({"sub": "s-owner", "email": OWNER_EMAIL}),
    )
    .await;
    assert_eq!(r.location(), "/account/security?linked=corp");
    env.server.shutdown().await;
}

async fn age_sessions(db: &TestDatabase) {
    sqlx::query("UPDATE sessions SET created_at = now() - interval '1 hour'")
        .execute(&db.pool)
        .await
        .unwrap();
}

/// Adding a sign-in factor needs recent re-authentication and mails a
/// security notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adding_a_sign_in_factor_needs_reauthentication() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    // A session that signed in an hour ago (e.g. a stolen cookie).
    age_sessions(&db).await;
    let r = owner.post("/api/v1/me/totp", json!({})).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_required");
    let r = owner
        .post(
            "/api/v1/me/totp",
            json!({"current_password": "not my password"}),
        )
        .await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");
    let r = owner.post("/api/v1/me/passkeys/options", json!({})).await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_required");

    let enroll = owner
        .post(
            "/api/v1/me/totp",
            json!({"current_password": OWNER_PASSWORD}),
        )
        .await
        .expect(200);
    let secret = enroll["secret"].as_str().unwrap().to_owned();
    owner
        .post(
            "/api/v1/me/totp/confirm",
            json!({"code": totp_code(&secret, 0)}),
        )
        .await
        .expect(200);
    let mails = smtp.wait_for(1).await;
    assert!(
        mails.iter().any(|m| m
            .data
            .contains("Your Kubeify account has a new way to sign in")),
        "no notice: {mails:?}"
    );

    // Passkeys: re-authenticate (here with an authenticator code), register,
    // get a notice.
    age_sessions(&db).await;
    let opts = owner
        .post(
            "/api/v1/me/passkeys/options",
            json!({"totp_code": totp_code(&secret, 1)}),
        )
        .await
        .expect(200);
    let mut key = SoftPasskey::new(PUBLIC_URL, "kubeify.test");
    let credential = key.register(&opts["options"]);
    let before = smtp.received().len();
    owner
        .post(
            "/api/v1/me/passkeys",
            json!({"challenge_token": opts["challenge_token"], "name": "Laptop", "credential": credential}),
        )
        .await
        .expect(201);
    let mails = smtp.wait_for(before + 1).await;
    assert!(
        mails[before..].iter().any(|m| m
            .data
            .contains("Your Kubeify account has a new way to sign in")),
        "no notice: {mails:?}"
    );
    env.server.shutdown().await;
}

/// Sign-up answers the same for new and existing addresses in every mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_up_does_not_reveal_existing_accounts() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let signup = |email: &str| json!({"email": email, "password": "another fine password", "display_name": "X"});
    let compare = |a: &common::auth::Reply, b: &common::auth::Reply| {
        assert_eq!(a.status, b.status);
        assert_eq!(a.body, b.body);
        assert!(a.set_cookies().is_empty() && b.set_cookies().is_empty());
    };
    // Open, no mail: refused for every address (an unverified account
    // could squat someone else's address), before the address is looked
    // up.
    set_registration(&owner, "open", &[]).await;
    let new = env
        .browser()
        .post("/api/v1/auth/signup", signup("fresh@example.com"))
        .await;
    let existing = env
        .browser()
        .post("/api/v1/auth/signup", signup(OWNER_EMAIL))
        .await;
    assert_eq!(new.status, 412);
    assert_eq!(new.body["reason"], "mail_not_configured");
    assert_eq!(existing.status, 412);
    assert_eq!(existing.body["reason"], "mail_not_configured");
    login(&env.browser(), "fresh@example.com", "another fine password")
        .await
        .expect(401);
    // With mail: verification for both.
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    let new = env
        .browser()
        .post("/api/v1/auth/signup", signup("fresh2@example.com"))
        .await;
    let existing = env
        .browser()
        .post("/api/v1/auth/signup", signup(OWNER_EMAIL))
        .await;
    assert_eq!(new.body["status"], "verification_required");
    compare(&new, &existing);
    // Email-domain mode.
    set_registration(&owner, "email_domain", &["example.com"]).await;
    let new = env
        .browser()
        .post("/api/v1/auth/signup", signup("fresh3@example.com"))
        .await;
    let existing = env
        .browser()
        .post("/api/v1/auth/signup", signup(OWNER_EMAIL))
        .await;
    compare(&new, &existing);
    env.server.shutdown().await;
}

/// Mandatory 2FA also stops API tokens of users who have not enrolled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mandatory_two_factor_blocks_api_tokens_until_enrolled() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let created = owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "ci", "permissions": ["org:read"], "expires_in_days": 30}),
        )
        .await
        .expect(201);
    let api = owner.with_bearer(created["token"].as_str().unwrap());
    api.get("/api/v1/orgs").await.expect(200);
    owner
        .patch("/api/v1/instance/auth", json!({"require_two_factor": true}))
        .await
        .expect(200);
    let r = api.get("/api/v1/orgs").await;
    assert_eq!(r.expect(403)["reason"], "two_factor_setup_required");
    enroll_totp(&owner).await;
    api.get("/api/v1/orgs").await.expect(200);
    env.server.shutdown().await;
}

/// Setup completion is persisted: it never becomes available again, even
/// if every org disappears (e.g. after a delete race).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_never_reopens_once_completed() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    setup_owner(&env).await;
    sqlx::query("DELETE FROM orgs")
        .execute(&db.pool)
        .await
        .unwrap();
    let owners: i64 = sqlx::query_scalar("SELECT count(*) FROM memberships")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(owners, 0);
    let b = env.browser();
    assert_eq!(
        b.get("/api/v1/setup").await.expect(200)["status"],
        "completed"
    );
    let r = b
        .post(
            "/api/v1/setup",
            json!({"token": SETUP_TOKEN, "email": "x@example.com", "password": OWNER_PASSWORD,
                   "display_name": "X", "org_name": "X"}),
        )
        .await;
    assert_eq!(r.expect(409)["reason"], "setup_completed");
    env.server.shutdown().await;
}

/// Leaving an org is a browser-session action, not an API-token one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_an_org_needs_a_browser_session() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let org_id = owner.get("/api/v1/orgs").await.expect(200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The member joins with an invite (sign-up with its token).
    let invite = owner
        .post(
            &format!("/api/v1/orgs/{org_id}/invites"),
            json!({"email": "member@example.com", "role_id": kubeify_core::authz::BuiltinRole::Viewer.id().to_string(), "send_email": false}),
        )
        .await
        .expect(201);
    let member = env.browser();
    member
        .post(
            "/api/v1/auth/signup",
            json!({"email": "member@example.com", "password": "another fine password", "display_name": "M",
                   "invite_token": invite["token"]}),
        )
        .await
        .expect(202);
    login(&member, "member@example.com", "another fine password")
        .await
        .expect(200);
    let members = member
        .get(&format!("/api/v1/orgs/{org_id}/members"))
        .await
        .expect(200);
    let membership = members["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user"]["email"] == "member@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let token = member
        .post(
            "/api/v1/me/tokens",
            json!({"name": "ci", "permissions": ["org:read", "member:read"], "expires_in_days": 1}),
        )
        .await
        .expect(201);
    let api = member.with_bearer(token["token"].as_str().unwrap());
    let r = api
        .delete(&format!("/api/v1/memberships/{membership}"), None)
        .await;
    assert_eq!(r.expect(403)["reason"], "session_required");
    member
        .delete(&format!("/api/v1/memberships/{membership}"), None)
        .await
        .expect(204);
    env.server.shutdown().await;
}

/// Phase 10 security review A #1: adding an existing user by email no
/// longer grants anything by itself. On an instance where someone holds an
/// unverified account for `alice@acme.example`, an Owner adding that
/// address as Admin only creates an invite; the account gets no role, and
/// cannot accept it from the account page until the address is verified.
/// Declining works; the verified owner of the address can accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adding_an_existing_user_needs_consent_and_a_verified_address() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let orgs = owner.get("/api/v1/orgs").await.expect(200);
    let org_a = orgs["items"][0]["id"].as_str().unwrap().to_owned();
    let admin_role = kubeify_core::authz::BuiltinRole::Admin.id().to_string();

    // Open registration without mail can no longer mint usable,
    // unverified accounts.
    set_registration(&owner, "open", &[]).await;
    let r = env
        .browser()
        .post(
            "/api/v1/auth/signup",
            json!({"email": "alice@acme.example", "password": "squatter password!", "display_name": "Alice"}),
        )
        .await;
    assert_eq!(r.expect(412)["reason"], "mail_not_configured");

    // An unverified account that can sign in (as earlier releases issued:
    // here through an invite to another org, which does not verify the
    // address).
    let org_b = owner
        .post("/api/v1/orgs", json!({"name": "Side Org"}))
        .await
        .expect(201)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let side = owner
        .post(
            &format!("/api/v1/orgs/{org_b}/invites"),
            json!({"email": "alice@acme.example", "role_id": kubeify_core::authz::BuiltinRole::Viewer.id().to_string(), "send_email": false}),
        )
        .await
        .expect(201);
    let squatter = env.browser();
    squatter
        .post(
            "/api/v1/auth/signup",
            json!({"email": "alice@acme.example", "password": "squatter password!", "display_name": "Alice",
                   "invite_token": side["token"]}),
        )
        .await
        .expect(202);
    let me = login(&squatter, "alice@acme.example", "squatter password!")
        .await
        .expect(200);
    assert_eq!(me["user"]["email_verified"], false, "{me}");

    // The Owner adds "alice@acme.example" as Admin: only an invite.
    let added = owner
        .post(
            &format!("/api/v1/orgs/{org_a}/members"),
            json!({"email": "alice@acme.example", "role_id": admin_role}),
        )
        .await
        .expect(202);
    let invite_id = added["invite"]["id"].as_str().unwrap().to_owned();
    // An unknown address gets the same answer (no account enumeration).
    let unknown = owner
        .post(
            &format!("/api/v1/orgs/{org_a}/members"),
            json!({"email": "nobody@acme.example", "role_id": admin_role}),
        )
        .await
        .expect(202);
    assert_eq!(unknown["invite"]["status"], "pending");
    // No role, no org, no permissions.
    squatter
        .get(&format!("/api/v1/orgs/{org_a}"))
        .await
        .expect(404);
    let perms = squatter.get("/api/v1/me/permissions").await.expect(200);
    for p in ["member:manage", "env:read_secret", "host_shell:open"] {
        assert!(!perms.to_string().contains(p), "{p} in {perms}");
    }
    // Listed under the account, but not acceptable while unverified.
    let mine = squatter.get("/api/v1/me/invites").await.expect(200);
    assert_eq!(mine["email_verified"], false);
    assert!(
        mine["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == invite_id.as_str() && i["role"]["key"] == "admin")
    );
    let r = squatter
        .post(&format!("/api/v1/me/invites/{invite_id}/accept"), json!({}))
        .await;
    assert_eq!(r.expect(412)["reason"], "email_not_verified");
    squatter
        .get(&format!("/api/v1/orgs/{org_a}"))
        .await
        .expect(404);
    // Someone else's invite is not visible.
    let r = owner
        .post(&format!("/api/v1/me/invites/{invite_id}/accept"), json!({}))
        .await;
    r.expect(404);

    // With mail, the real owner of the address verifies, then accepts.
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    let before = smtp.received().len();
    squatter
        .post("/api/v1/me/email/verification", json!({}))
        .await
        .expect(202);
    let mails = smtp.wait_for(before + 1).await;
    let verify = mails[before..]
        .iter()
        .find_map(|m| token_in_mail(&m.data, "kbv_"))
        .unwrap();
    squatter
        .post("/api/v1/auth/email/verify", json!({"token": verify}))
        .await
        .expect(200);
    // Declining one invite, accepting the other.
    let second = owner
        .post(
            &format!("/api/v1/orgs/{org_b}/members"),
            json!({"email": "alice@acme.example", "role_id": admin_role}),
        )
        .await
        .expect(202);
    let second_id = second["invite"]["id"].as_str().unwrap().to_owned();
    squatter
        .post(
            &format!("/api/v1/me/invites/{second_id}/decline"),
            json!({}),
        )
        .await
        .expect(204);
    let r = squatter
        .post(&format!("/api/v1/me/invites/{second_id}/accept"), json!({}))
        .await;
    assert_eq!(r.expect(412)["reason"], "invite_invalid");
    let accepted = squatter
        .post(&format!("/api/v1/me/invites/{invite_id}/accept"), json!({}))
        .await
        .expect(200);
    assert_eq!(accepted["org_id"], org_a.as_str());
    squatter
        .get(&format!("/api/v1/orgs/{org_a}"))
        .await
        .expect(200);
    let mine = squatter.get("/api/v1/me/invites").await.expect(200);
    assert!(mine["items"].as_array().unwrap().is_empty(), "{mine}");
    let actions = audit_actions(&db).await;
    for a in ["invite.accept", "invite.decline"] {
        assert!(actions.iter().any(|(x, _)| x == a), "missing {a}");
    }
    env.server.shutdown().await;
}

/// Phase 10 security review A #3: an invite never outlives its inviter's
/// rights. Removing or downgrading the inviter revokes their pending
/// invites they could no longer grant; one sent by someone who lost the
/// rights some other way (here: a custom role edited) is refused at
/// acceptance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_do_not_outlive_the_inviters_rights() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = start(&db, &[]).await;
    let owner = setup_owner(&env).await;
    let org = owner.get("/api/v1/orgs").await.expect(200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let role = |r: kubeify_core::authz::BuiltinRole| r.id().to_string();
    use kubeify_core::authz::BuiltinRole::{Admin, Viewer};
    let smtp = MockSmtp::start().await;
    configure_mail(&owner, &smtp).await;
    // Two admins join (invite → sign-up with the token).
    let join = |email: &'static str, r: String| {
        let owner = &owner;
        let env = &env;
        let org = org.clone();
        async move {
            let inv = owner
                .post(
                    &format!("/api/v1/orgs/{org}/invites"),
                    json!({"email": email, "role_id": r, "send_email": false}),
                )
                .await
                .expect(201);
            let b = env.browser();
            b.post(
                "/api/v1/auth/signup",
                json!({"email": email, "password": "another fine password", "display_name": "X",
                       "invite_token": inv["token"]}),
            )
            .await
            .expect(202);
            login(&b, email, "another fine password").await.expect(200);
            b
        }
    };
    let eve = join("eve@example.com", role(Admin)).await;
    let mallory = join("mallory@example.com", role(Admin)).await;
    let eve_membership = |b: &Browser| {
        let b = b.clone();
        let org = org.clone();
        async move {
            b.get(&format!("/api/v1/orgs/{org}/members"))
                .await
                .expect(200)["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["user"]["email"] == "eve@example.com")
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    // Eve invites two people as Admin, then is removed.
    let pending: Vec<Value> = {
        let mut v = Vec::new();
        for email in ["friend1@example.com", "friend2@example.com"] {
            v.push(
                eve.post(
                    &format!("/api/v1/orgs/{org}/invites"),
                    json!({"email": email, "role_id": role(Admin), "send_email": false}),
                )
                .await
                .expect(201),
            );
        }
        v
    };
    let m = eve_membership(&owner).await;
    owner
        .delete(&format!("/api/v1/memberships/{m}"), None)
        .await
        .expect(204);
    let listed = owner
        .get(&format!("/api/v1/orgs/{org}/invites?all=true"))
        .await
        .expect(200);
    for p in &pending {
        let st = listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == p["invite"]["id"])
            .unwrap()["status"]
            .clone();
        assert_eq!(st, "revoked", "{listed}");
    }
    // The link no longer works either.
    let b = env.browser();
    let r = b
        .post(
            "/api/v1/auth/signup",
            json!({"email": "friend1@example.com", "password": "another fine password", "display_name": "F",
                   "invite_token": pending[0]["token"]}),
        )
        .await;
    assert_eq!(r.expect(403)["reason"], "registration_closed");

    // Mallory invites someone as Admin and is downgraded to Viewer: the
    // invite goes.
    let m_inv = mallory
        .post(
            &format!("/api/v1/orgs/{org}/invites"),
            json!({"email": "friend3@example.com", "role_id": role(Admin), "send_email": false}),
        )
        .await
        .expect(201);
    let mm = owner
        .get(&format!("/api/v1/orgs/{org}/members"))
        .await
        .expect(200)["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user"]["email"] == "mallory@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    owner
        .patch(
            &format!("/api/v1/memberships/{mm}"),
            json!({"role_id": role(Viewer)}),
        )
        .await
        .expect(200);
    let listed = owner
        .get(&format!("/api/v1/orgs/{org}/invites?all=true"))
        .await
        .expect(200);
    let st = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == m_inv["invite"]["id"])
        .unwrap()["status"]
        .clone();
    assert_eq!(st, "revoked");

    // Acceptance re-checks the inviter: an invite whose inviter lost the
    // rights without a membership change (row edited here, as a custom
    // role edit or a disabled account would) is refused with a reason.
    let o_inv = owner
        .post(
            &format!("/api/v1/orgs/{org}/invites"),
            json!({"email": "friend4@example.com", "role_id": role(Admin), "send_email": false}),
        )
        .await
        .expect(201);
    let mallory_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE email = 'mallory@example.com'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    sqlx::query("UPDATE invites SET created_by = $1 WHERE id = $2")
        .bind(mallory_id)
        .bind(uuid::Uuid::parse_str(o_inv["invite"]["id"].as_str().unwrap()).unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    let b = env.browser();
    let r = b
        .post(
            "/api/v1/auth/signup",
            json!({"email": "friend4@example.com", "password": "another fine password", "display_name": "F",
                   "invite_token": o_inv["token"]}),
        )
        .await;
    assert_eq!(r.expect(412)["reason"], "inviter_lacks_rights");
    let actions = audit_actions(&db).await;
    assert!(actions.iter().filter(|(a, _)| a == "invite.revoke").count() >= 3);
    env.server.shutdown().await;
}
