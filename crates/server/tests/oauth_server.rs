//! Kubeify as the OAuth server of its MCP endpoint, against a real
//! Postgres: discovery, registration, consent, the code flow with PKCE,
//! refresh rotation and reuse, audience, revocation and housekeeping.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;

use common::auth::{Browser, Reply, b64u};
use http::{Method, header};
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const BASE: &str = "https://kubeify.test";
const SETUP_TOKEN: &str =
    "kubeify_setup_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz";
const OWNER_PASSWORD: &str = "correct horse battery staple";
const REDIRECT: &str = "http://127.0.0.1:4711/callback";
const VERIFIER: &str = "a-code-verifier-of-at-least-43-characters-0123456789";

struct Env {
    server: RunningServer,
    db: TestDatabase,
    owner: Browser,
    _dir: tempfile::TempDir,
}

impl Env {
    /// A server with its owner signed in (a fresh session).
    async fn start() -> Self {
        let db = TestDatabase::migrated().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let hash_file = dir.path().join("setup-token-hash");
        std::fs::write(
            &hash_file,
            hex::encode(Sha256::digest(SETUP_TOKEN.as_bytes())),
        )
        .unwrap();
        let server = common::start(
            &db,
            &[
                ("KUBEIFY_SETUP_TOKEN_HASH_FILE", hash_file.to_str().unwrap()),
                ("KUBEIFY_AUTH_ARGON2_MEMORY_KIB", "8192"),
                ("KUBEIFY_AUTH_ARGON2_ITERATIONS", "1"),
            ],
        )
        .await;
        let owner = Browser::new(server.local_addr());
        owner
            .post(
                "/api/v1/setup",
                json!({
                    "token": SETUP_TOKEN,
                    "email": "owner@example.com",
                    "password": OWNER_PASSWORD,
                    "display_name": "Owner",
                    "org_name": "Acme Inc",
                }),
            )
            .await
            .expect(201);
        Self {
            server,
            db,
            owner,
            _dir: dir,
        }
    }

    /// Sends a raw body as an app would (no cookies).
    async fn raw(&self, path: &str, content_type: &str, body: String) -> Reply {
        let response = self
            .owner
            .http
            .post(format!("{}{path}", self.owner.base))
            .header(header::CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        Reply {
            status,
            headers,
            body: serde_json::from_str(&text).unwrap_or(Value::String(text)),
        }
    }

    async fn form(&self, path: &str, params: &[(&str, &str)]) -> Reply {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        self.raw(path, "application/x-www-form-urlencoded", body)
            .await
    }

    async fn register(&self) -> String {
        let r = self
            .owner
            .fresh()
            .post(
                "/api/oauth/register",
                json!({
                    "client_name": "Test App",
                    // Another port: loopback ports do not count.
                    "redirect_uris": ["http://127.0.0.1/callback"],
                    "token_endpoint_auth_method": "none",
                }),
            )
            .await;
        r.expect(201)["client_id"].as_str().unwrap().to_owned()
    }

    /// Approves `request` and returns the parameters of the redirect.
    async fn approve(&self, request: &Value) -> HashMap<String, String> {
        let r = self
            .owner
            .post("/api/v1/oauth/authorize", approval(request))
            .await
            .expect(200);
        redirect_params(&r)
    }

    /// Registers an app, approves it and redeems its code.
    async fn connect(&self) -> Connected {
        let client_id = self.register().await;
        let code = self.approve(&request(&client_id)).await["code"].clone();
        let tokens = self.redeem(&client_id, &code).await.expect(200);
        Connected {
            client_id,
            code,
            access: tokens["access_token"].as_str().unwrap().to_owned(),
            refresh: tokens["refresh_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn redeem(&self, client_id: &str, code: &str) -> Reply {
        self.form(
            "/api/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
                ("resource", "https://kubeify.test/api/mcp"),
            ],
        )
        .await
    }

    async fn refresh(&self, client_id: &str, token: &str) -> Reply {
        self.form(
            "/api/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", client_id),
                ("refresh_token", token),
            ],
        )
        .await
    }

    /// Calls the MCP endpoint with a bearer token.
    async fn mcp(&self, token: &str) -> Reply {
        self.owner
            .with_bearer(token)
            .post(
                "/api/mcp",
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            )
            .await
    }

    async fn sql(&self, statement: &'static str) {
        sqlx::query(statement).execute(&self.db.pool).await.unwrap();
    }

    /// The first (newest) entry of `/me/tokens`.
    async fn newest_token(&self) -> Value {
        self.owner.get("/api/v1/me/tokens").await.expect(200)[0].clone()
    }

    async fn revocation_reasons(&self) -> Vec<Value> {
        sqlx::query_scalar::<_, Value>(
            "SELECT metadata->'reason' FROM audit_log
             WHERE action = 'api_token.revoke' AND metadata ? 'reason' ORDER BY occurred_at, id",
        )
        .fetch_all(&self.db.pool)
        .await
        .unwrap()
    }
}

struct Connected {
    client_id: String,
    code: String,
    access: String,
    refresh: String,
}

fn request(client_id: &str) -> Value {
    json!({
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "code_challenge": b64u(&Sha256::digest(VERIFIER.as_bytes())),
        "code_challenge_method": "S256",
        "scope": "project:read future:thing instance:audit",
        "state": "s t&te",
        "resource": "https://kubeify.test/api/mcp",
    })
}

fn approval(request: &Value) -> Value {
    json!({
        "request": request,
        "permissions": ["org:read", "project:read"],
        "instance_permissions": [],
        "expires_in_days": 30,
    })
}

fn redirect_params(reply: &Value) -> HashMap<String, String> {
    let url = url::Url::parse(reply["redirect_url"].as_str().unwrap()).unwrap();
    assert!(url.as_str().starts_with(REDIRECT), "{url}");
    url.query_pairs().into_owned().collect()
}

#[track_caller]
fn expect_oauth_error(r: &Reply, status: u16, error: &str) {
    let body = r.expect(status);
    assert_eq!(body["error"], error, "{body}");
    assert!(body["error_description"].is_string());
    assert!(
        r.headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json"),
        "not problem+json"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_documents_lead_from_the_endpoint_to_the_server() {
    let env = Env::start().await;
    let anonymous = env.owner.fresh();
    // The 401 names the resource metadata.
    let r = anonymous
        .post(
            "/api/mcp",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await;
    r.expect(401);
    assert_eq!(
        r.headers[header::WWW_AUTHENTICATE],
        "Bearer resource_metadata=\"https://kubeify.test/.well-known/oauth-protected-resource/api/mcp\""
    );
    for path in [
        "/.well-known/oauth-protected-resource/api/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        assert_eq!(
            anonymous.get(path).await.expect(200),
            json!({
                "resource": "https://kubeify.test/api/mcp",
                "authorization_servers": [BASE],
                "bearer_methods_supported": ["header"],
                "resource_name": "Kubeify",
            })
        );
    }
    let server = anonymous
        .get("/.well-known/oauth-authorization-server")
        .await
        .expect(200);
    assert_eq!(server["issuer"], BASE);
    assert_eq!(
        server["authorization_endpoint"],
        "https://kubeify.test/oauth/authorize"
    );
    assert_eq!(
        server["token_endpoint"],
        "https://kubeify.test/api/oauth/token"
    );
    assert_eq!(
        server["registration_endpoint"],
        "https://kubeify.test/api/oauth/register"
    );
    assert_eq!(
        server["revocation_endpoint"],
        "https://kubeify.test/api/oauth/revoke"
    );
    assert_eq!(server["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        server["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    assert_eq!(server["client_id_metadata_document_supported"], true);
    assert_eq!(
        server["authorization_response_iss_parameter_supported"],
        true
    );
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_connects_uses_and_loses_access() {
    let env = Env::start().await;
    let client_id = env.register().await;
    let request = request(&client_id);

    // The consent page.
    let view = env
        .owner
        .post("/api/v1/oauth/authorize/check", request.clone())
        .await
        .expect(200);
    assert_eq!(
        view,
        json!({
            "client_name": "Test App",
            "client_host": null,
            "redirect_host": "127.0.0.1",
            "redirect_loopback": true,
            "requested_permissions": ["project:read"],
            "requested_instance_permissions": ["instance:audit"],
        })
    );
    let denied = env
        .owner
        .post("/api/v1/oauth/authorize/deny", request.clone())
        .await
        .expect(200);
    let denied = redirect_params(&denied);
    assert_eq!(denied["error"], "access_denied");
    assert_eq!(denied["state"], "s t&te");
    assert_eq!(denied["iss"], BASE);
    assert!(!denied.contains_key("code"));

    let approved = env.approve(&request).await;
    assert_eq!(approved["state"], "s t&te");
    assert_eq!(approved["iss"], BASE);
    let r = env.redeem(&client_id, &approved["code"]).await;
    let tokens = r.expect(200);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "org:read project:read");
    let expires_in = tokens["expires_in"].as_i64().unwrap();
    assert!((3500..=3600).contains(&expires_in), "{expires_in}");
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    assert!(access.starts_with("kba_") && refresh.starts_with("kbf_"));

    // Only hashes are stored.
    let hashes: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM oauth_tokens")
        .fetch_all(&env.db.pool)
        .await
        .unwrap();
    assert_eq!(hashes.len(), 2);
    assert!(hashes.contains(&Sha256::digest(access.as_bytes()).to_vec()));

    // The access token works at the MCP endpoint and nowhere else.
    env.mcp(access).await.expect(200);
    let r = env.owner.with_bearer(access).get("/api/v1/orgs").await;
    assert_eq!(r.expect(401)["reason"], "invalid_token");
    // A refresh token is no access token; the session cookie is nothing.
    env.mcp(refresh).await.expect(401);
    let r = env
        .owner
        .post(
            "/api/mcp",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await;
    r.expect(401);
    // An ordinary API token works too.
    let api_token = env
        .owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "ci", "permissions": ["org:read"], "expires_in_days": 1}),
        )
        .await
        .expect(201);
    assert_eq!(api_token["connected_app"], Value::Null);
    env.mcp(api_token["token"].as_str().unwrap())
        .await
        .expect(200);

    // Listed as a connected app; revoking it there ends everything.
    let listed = env.owner.get("/api/v1/me/tokens").await.expect(200);
    let app = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|t| !t["connected_app"].is_null())
        .unwrap();
    assert_eq!(app["name"], "Test App");
    assert_eq!(app["prefix"], "oauth");
    assert_eq!(app["status"], "active");
    assert_eq!(app["permissions"], json!(["org:read", "project:read"]));
    assert_eq!(app["connected_app"]["client_id"], client_id.as_str());
    assert_eq!(app["connected_app"]["redirect_host"], "127.0.0.1");
    assert!(!app["last_used_at"].is_null());
    env.owner
        .delete(
            &format!("/api/v1/me/tokens/{}", app["id"].as_str().unwrap()),
            None,
        )
        .await
        .expect(204);
    let r = env.mcp(access).await;
    r.expect(401);
    assert!(
        r.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
    expect_oauth_error(
        &env.refresh(&client_id, refresh).await,
        400,
        "invalid_grant",
    );
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codes_are_bound_to_the_client_redirect_and_verifier() {
    let env = Env::start().await;
    let client_id = env.register().await;
    let code = env.approve(&request(&client_id)).await["code"].clone();
    let good = [
        ("grant_type", "authorization_code"),
        ("client_id", client_id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];
    let other_verifier = "x".repeat(50);
    for (name, value, error) in [
        ("code_verifier", other_verifier.as_str(), "invalid_grant"),
        ("code_verifier", "", "invalid_request"),
        ("client_id", "kbd_other", "invalid_grant"),
        ("client_id", "", "invalid_request"),
        (
            "redirect_uri",
            "http://127.0.0.1:9999/callback",
            "invalid_grant",
        ),
        ("code", "kbo_nope", "invalid_grant"),
        ("grant_type", "password", "unsupported_grant_type"),
    ] {
        let params: Vec<(&str, &str)> = good
            .iter()
            .map(|(k, v)| (*k, if *k == name { value } else { *v }))
            .collect();
        let r = env.form("/api/oauth/token", &params).await;
        expect_oauth_error(&r, 400, error);
    }
    let mut elsewhere = good.to_vec();
    elsewhere.push(("resource", "https://other.example/api/mcp"));
    let r = env.form("/api/oauth/token", &elsewhere).await;
    expect_oauth_error(&r, 400, "invalid_target");

    // Malformed requests are OAuth errors too.
    let mut twice = good.to_vec();
    twice.push(("client_id", client_id.as_str()));
    let r = env.form("/api/oauth/token", &twice).await;
    expect_oauth_error(&r, 400, "invalid_request");
    let r = env
        .raw("/api/oauth/token", "application/json", "{}".to_owned())
        .await;
    expect_oauth_error(&r, 400, "invalid_request");
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(good)
        .finish();
    let r = env.form(&format!("/api/oauth/token?{query}"), &[]).await;
    expect_oauth_error(&r, 400, "invalid_request");

    // None of that used the code up.
    env.form("/api/oauth/token", &good).await.expect(200);
    assert!(env.revocation_reasons().await.is_empty());
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_can_ask_for_a_permission_it_lacks() {
    let env = Env::start().await;
    let app = env.connect().await;
    let orgs = env.owner.get("/api/v1/orgs").await.expect(200);
    let org = orgs["items"][0]["id"].as_str().unwrap();
    let create = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
        "name": "write_operation",
        "arguments": {"operation_id": "createProject", "path": {"org_id": org},
                      "body": {"name": "x"}},
    }});
    // The owner may create projects; the app was given `project:read`.
    let r = env
        .owner
        .with_bearer(&app.access)
        .post("/api/mcp", create.clone())
        .await;
    let body = r.expect(403);
    assert_eq!(body["id"], 7);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("project:create")
    );
    let challenge = r.headers[http::header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(challenge.contains("error=\"insufficient_scope\""));
    assert!(challenge.contains("scope=\"org:read project:read project:create\""));

    // Many clients only refresh their token and try again. That changes
    // nothing, and a second challenge would end their connection: the model
    // is told what the user can do instead.
    let tokens = env.refresh(&app.client_id, &app.refresh).await.expect(200);
    let r = env
        .owner
        .with_bearer(tokens["access_token"].as_str().unwrap())
        .post("/api/mcp", create.clone())
        .await;
    let result = &r.expect(200)["result"];
    assert_eq!(result["isError"], true);
    let advice = result["content"][1]["text"].as_str().unwrap();
    assert!(advice.contains("project:create") && advice.contains("connect it again"));

    // Another connection is asked as before.
    let other = env.connect().await;
    env.owner
        .with_bearer(&other.access)
        .post("/api/mcp", create)
        .await
        .expect(403);
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn using_a_code_twice_ends_the_grant() {
    let env = Env::start().await;
    let app = env.connect().await;
    env.mcp(&app.access).await.expect(200);
    // Somebody who saw only the code cannot disconnect the app.
    let r = env
        .form(
            "/api/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &app.client_id),
                ("code", &app.code),
                ("code_verifier", &"x".repeat(50)),
            ],
        )
        .await;
    expect_oauth_error(&r, 400, "invalid_grant");
    env.mcp(&app.access).await.expect(200);

    let r = env.redeem(&app.client_id, &app.code).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    env.mcp(&app.access).await.expect(401);
    let r = env.refresh(&app.client_id, &app.refresh).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    assert_eq!(env.newest_token().await["status"], "revoked");
    assert_eq!(env.revocation_reasons().await, [json!("code_reused")]);

    // Two at once: never two sets of working tokens.
    let code = env.approve(&request(&app.client_id)).await["code"].clone();
    let (a, b) = tokio::join!(
        env.redeem(&app.client_id, &code),
        env.redeem(&app.client_id, &code)
    );
    let issued = [&a, &b].iter().filter(|r| r.status == 200).count();
    assert_eq!(issued, 1, "{} {}", a.body, b.body);
    assert_eq!(env.newest_token().await["status"], "revoked");

    // An expired code is refused.
    let code = env.approve(&request(&app.client_id)).await["code"].clone();
    env.sql("UPDATE oauth_grants SET code_expires_at = now() - interval '1 second'")
        .await;
    let r = env.redeem(&app.client_id, &code).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_tokens_rotate_and_late_reuse_ends_the_grant() {
    let env = Env::start().await;
    let app = env.connect().await;
    let r = env.refresh("kbd_other", &app.refresh).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    let second = env.refresh(&app.client_id, &app.refresh).await.expect(200);
    let second_refresh = second["refresh_token"].as_str().unwrap();
    assert_ne!(second_refresh, app.refresh);
    env.mcp(second["access_token"].as_str().unwrap())
        .await
        .expect(200);
    // A parallel process of the same app, moments later.
    let third = env.refresh(&app.client_id, &app.refresh).await.expect(200);
    let third_access = third["access_token"].as_str().unwrap();
    env.mcp(third_access).await.expect(200);

    env.sql("UPDATE oauth_tokens SET used_at = used_at - interval '1 minute'")
        .await;
    let r = env.refresh(&app.client_id, &app.refresh).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    env.mcp(third_access).await.expect(401);
    let r = env.refresh(&app.client_id, second_refresh).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    assert_eq!(
        env.revocation_reasons().await,
        [json!("refresh_token_reused")]
    );
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_tokens_are_for_this_server_and_end_with_time() {
    let env = Env::start().await;
    let app = env.connect().await;
    // Issued for an address this Kubeify no longer has.
    env.sql("UPDATE oauth_grants SET resource = 'https://old.example/api/mcp'")
        .await;
    env.mcp(&app.access).await.expect(401);
    let r = env.refresh(&app.client_id, &app.refresh).await;
    expect_oauth_error(&r, 400, "invalid_grant");
    env.sql("UPDATE oauth_grants SET resource = 'https://kubeify.test/api/mcp'")
        .await;
    env.mcp(&app.access).await.expect(200);

    // Mandatory two-factor holds for connected apps.
    env.sql("UPDATE auth_settings SET require_two_factor = true")
        .await;
    let r = env.mcp(&app.access).await;
    assert_eq!(r.expect(403)["reason"], "two_factor_setup_required");
    env.sql("UPDATE auth_settings SET require_two_factor = false")
        .await;

    env.sql(
        "UPDATE oauth_tokens SET expires_at = now() - interval '1 second' WHERE kind = 'access'",
    )
    .await;
    env.mcp(&app.access).await.expect(401);
    let renewed = env.refresh(&app.client_id, &app.refresh).await.expect(200);
    env.mcp(renewed["access_token"].as_str().unwrap())
        .await
        .expect(200);
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apps_can_disconnect_themselves() {
    let env = Env::start().await;
    let app = env.connect().await;
    // Unknown tokens are no error; another client's are.
    env.form("/api/oauth/revoke", &[("token", "kbf_unknown")])
        .await
        .expect(200);
    let r = env
        .form(
            "/api/oauth/revoke",
            &[("token", &app.refresh), ("client_id", "kbd_other")],
        )
        .await;
    expect_oauth_error(&r, 400, "invalid_grant");
    env.mcp(&app.access).await.expect(200);
    env.form(
        "/api/oauth/revoke",
        &[("token", &app.refresh), ("client_id", &app.client_id)],
    )
    .await
    .expect(200);
    env.mcp(&app.access).await.expect(401);
    assert_eq!(env.revocation_reasons().await, [json!("revoked_by_app")]);
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_requests_never_produce_a_redirect() {
    let env = Env::start().await;
    let client_id = env.register().await;
    let good = request(&client_id);
    for (field, value) in [
        ("client_id", json!("unknown")),
        ("client_id", json!("kbd_damaged")),
        ("client_id", json!("http://app.example/client.json")),
        // Refused by the guard against requests into private networks.
        ("client_id", json!("https://127.0.0.1/client.json")),
        ("client_id", json!("https://169.254.169.254/latest")),
        ("redirect_uri", json!("https://evil.example/")),
        ("redirect_uri", json!("http://127.0.0.1:4711/other")),
        ("redirect_uri", json!("javascript:alert(1)")),
        ("response_type", json!("token")),
        ("code_challenge_method", json!("plain")),
        ("code_challenge", json!("short")),
        ("resource", json!("https://other.example/api/mcp")),
        ("resource", json!("https://kubeify.test")),
        ("state", json!("s".repeat(3000))),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        for (path, body) in [
            ("/api/v1/oauth/authorize/check", bad.clone()),
            ("/api/v1/oauth/authorize/deny", bad.clone()),
            ("/api/v1/oauth/authorize", approval(&bad)),
        ] {
            let r = env.owner.post(path, body).await;
            let problem = r.expect(422);
            assert_eq!(problem["reason"], "invalid_oauth_request", "{problem}");
            assert!(problem["detail"].as_str().is_some_and(|d| !d.is_empty()));
            assert_eq!(problem["redirect_url"], Value::Null);
            assert_eq!(r.location(), "");
        }
    }
    assert_eq!(
        env.owner.get("/api/v1/me/tokens").await.expect(200),
        json!([])
    );
    // Registration refuses what could never be used.
    for (body, error) in [
        (json!({"redirect_uris": []}), "invalid_redirect_uri"),
        (json!({}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": ["http://evil.example/"]}),
            "invalid_redirect_uri",
        ),
        (json!("text"), "invalid_client_metadata"),
        (
            json!({"redirect_uris": [format!("https://a.example/{}", "x".repeat(1000)),
                                     format!("https://b.example/{}", "x".repeat(1000))]}),
            "invalid_client_metadata",
        ),
    ] {
        let r = env.owner.fresh().post("/api/oauth/register", body).await;
        expect_oauth_error(&r, 400, error);
    }
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approving_needs_a_session_proof_and_held_permissions() {
    let env = Env::start().await;
    let client_id = env.register().await;
    let good = approval(&request(&client_id));

    env.owner
        .fresh()
        .post("/api/v1/oauth/authorize", good.clone())
        .await
        .expect(401);
    let token = env
        .owner
        .post(
            "/api/v1/me/tokens",
            json!({"name": "ci", "permissions": ["org:read"], "expires_in_days": 1}),
        )
        .await
        .expect(201)["token"]
        .as_str()
        .unwrap()
        .to_owned();
    for path in [
        "/api/v1/oauth/authorize",
        "/api/v1/oauth/authorize/check",
        "/api/v1/oauth/authorize/deny",
    ] {
        let body = if path.ends_with("authorize") {
            good.clone()
        } else {
            request(&client_id)
        };
        let r = env.owner.with_bearer(&token).post(path, body).await;
        assert_eq!(r.expect(403)["reason"], "session_required", "{path}");
    }

    // Like creating an API token: recent sign-in or proof.
    env.sql("UPDATE sessions SET created_at = now() - interval '1 hour'")
        .await;
    let r = env
        .owner
        .post("/api/v1/oauth/authorize", good.clone())
        .await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_required");
    let mut proven = good.clone();
    proven["current_password"] = json!("not the password at all");
    let r = env
        .owner
        .post("/api/v1/oauth/authorize", proven.clone())
        .await;
    assert_eq!(r.expect(403)["reason"], "reauthentication_failed");
    proven["current_password"] = json!(OWNER_PASSWORD);
    env.owner
        .post("/api/v1/oauth/authorize", proven.clone())
        .await
        .expect(200);

    // No escalation.
    sqlx::query("UPDATE memberships SET role_id = $1")
        .bind(BuiltinRole::Viewer.id())
        .execute(&env.db.pool)
        .await
        .unwrap();
    env.sql("UPDATE users SET instance_admin = false").await;
    let refused = |field: &'static str, value: Value| {
        let mut body = proven.clone();
        body[field] = value;
        let owner = env.owner.clone();
        async move {
            owner
                .post("/api/v1/oauth/authorize", body)
                .await
                .expect(422)["errors"][0]["code"]
                .clone()
        }
    };
    assert_eq!(
        refused("permissions", json!(["project:delete"])).await,
        "permission_not_held"
    );
    assert_eq!(
        refused("permissions", json!(["nope:nope"])).await,
        "unknown_permission"
    );
    assert_eq!(
        refused("instance_permissions", json!(["instance:audit"])).await,
        "not_instance_admin"
    );
    assert_eq!(refused("permissions", json!([])).await, "required");
    assert_eq!(refused("expires_in_days", json!(0)).await, "out_of_range");
    assert_eq!(refused("expires_in_days", json!(366)).await, "out_of_range");
    env.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn housekeeping_ends_unfinished_grants_and_keeps_reuse_detection() {
    let env = Env::start().await;
    let app = env.connect().await;
    let renewed = env.refresh(&app.client_id, &app.refresh).await.expect(200);
    let count = |sql: &'static str| {
        let pool = env.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    env.sql(
        "UPDATE oauth_tokens SET expires_at = now() - interval '1 second'
         WHERE kind = 'access' AND created_at = (SELECT min(created_at) FROM oauth_tokens)",
    )
    .await;

    // An app that never redeemed its code.
    env.approve(&request(&app.client_id)).await;
    assert_eq!(env.newest_token().await["status"], "active");
    env.sql(
        "UPDATE oauth_grants SET code_expires_at = now() - interval '5 minutes'
         WHERE code_used_at IS NULL",
    )
    .await;
    assert_eq!(env.newest_token().await["status"], "expired");

    let purged = kubeify_db::auth::purge_expired(&env.db.pool)
        .await
        .unwrap()
        .oauth;
    assert_eq!((purged.grants, purged.tokens), (1, 1));
    assert_eq!(env.newest_token().await["status"], "revoked");
    // The used refresh token is still known, and still ends the grant.
    assert_eq!(
        count("SELECT count(*) FROM oauth_tokens WHERE used_at IS NOT NULL").await,
        1
    );
    env.mcp(renewed["access_token"].as_str().unwrap())
        .await
        .expect(200);
    env.sql("UPDATE oauth_tokens SET used_at = used_at - interval '1 minute'")
        .await;
    env.refresh(&app.client_id, &app.refresh).await.expect(400);
    env.mcp(renewed["access_token"].as_str().unwrap())
        .await
        .expect(401);

    kubeify_db::auth::purge_expired(&env.db.pool).await.unwrap();
    assert_eq!(count("SELECT count(*) FROM oauth_tokens").await, 0);
    env.server.shutdown().await;
}

/// Only `POST`; and nothing here is reachable with another method.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_endpoints_take_post_only() {
    let env = Env::start().await;
    for path in [
        "/api/oauth/register",
        "/api/oauth/token",
        "/api/oauth/revoke",
    ] {
        env.owner
            .fresh()
            .send(Method::GET, path, None)
            .await
            .expect(405);
    }
    env.server.shutdown().await;
}
