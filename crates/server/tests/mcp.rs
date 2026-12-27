//! The MCP endpoint (`POST /api/mcp`) against a real server on Postgres,
//! with API tokens: credentials, both protocol eras, reads and audited
//! writes, refusals as tool results, and what must stay out of reach.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::auth::SESSION_COOKIE;
use common::{TEST_USER_HEADER, first_owner, start};
use kubeify_core::UserId;
use kubeify_db::auth as db_auth;
use kubeify_db::testing::TestDatabase;
use kubeify_server::RunningServer;
use kubeify_server::auth::tokens;
use reqwest::Method;
use serde_json::{Value, json};
use uuid::Uuid;

const MODERN: &str = "2026-07-28";
const USER_AGENT: &str = "mcp-tests/1.0";

/// An API token of `user` with these permissions; its ID and secret.
async fn token(db: &TestDatabase, user: UserId, permissions: &[&str]) -> (Uuid, String) {
    let (secret, hash) = tokens::generate(tokens::API_TOKEN).unwrap();
    let permissions: Vec<String> = permissions.iter().map(|p| (*p).to_owned()).collect();
    let row = db_auth::insert_api_token(
        &db.pool,
        &db_auth::NewApiToken {
            user_id: user,
            name: "assistant",
            prefix: "kbt_test",
            token_hash: &hash,
            permissions: &permissions,
            instance_permissions: &[],
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::DAY,
            resource_id: None,
        },
    )
    .await
    .unwrap();
    (row.id.as_uuid(), secret.expose().to_owned())
}

/// A server with one org and a client whose token may read everything
/// tested here and create projects, but not delete them.
struct Ctx {
    db: TestDatabase,
    _server: RunningServer,
    url: String,
    http: reqwest::Client,
    owner: UserId,
    org: Uuid,
    token_id: Uuid,
    token: String,
}

async fn setup() -> Ctx {
    let db = TestDatabase::migrated().await.unwrap();
    let server = start(&db, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let (token_id, token) = token(
        &db,
        owner.id,
        &["org:read", "project:read", "project:create"],
    )
    .await;
    Ctx {
        url: format!("http://{}/api/mcp", server.local_addr()),
        db,
        _server: server,
        http: reqwest::Client::new(),
        owner: owner.id,
        org,
        token_id,
        token,
    }
}

impl Ctx {
    fn request(&self, method: Method) -> reqwest::RequestBuilder {
        self.http
            .request(method, &self.url)
            .header("user-agent", USER_AGENT)
            .header("accept", "application/json, text/event-stream")
    }

    /// A legacy request with the token: status and body.
    async fn legacy(&self, method: &str, params: Value) -> (u16, Value) {
        let response = self
            .request(Method::POST)
            .bearer_auth(&self.token)
            .header("mcp-protocol-version", "2025-11-25")
            .header("x-request-id", "mcp-req-1")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap())
    }

    /// A modern request with the token and every header it needs.
    async fn modern(&self, method: &str, mut params: Value) -> (u16, Value) {
        let mut request = self
            .request(Method::POST)
            .bearer_auth(&self.token)
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", method);
        if let Some(name) = params["name"].as_str() {
            request = request.header("mcp-name", name);
        }
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        let response = request
            .json(&json!({"jsonrpc": "2.0", "id": "a", "method": method, "params": params}))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap())
    }

    /// Calls a tool: whether it was refused, and its text (parsed if JSON).
    async fn tool(&self, name: &str, arguments: Value) -> (bool, Value) {
        let (status, body) = self
            .legacy("tools/call", json!({"name": name, "arguments": arguments}))
            .await;
        assert_eq!(status, 200, "{body}");
        let result = &body["result"];
        assert_eq!(result["content"][0]["type"], "text", "{body}");
        let text = result["content"][0]["text"].as_str().unwrap().to_owned();
        (
            result["isError"].as_bool().unwrap(),
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    async fn projects(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM projects WHERE deleted_at IS NULL")
            .fetch_one(&self.db.pool)
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_bearer_tokens_are_accepted() {
    let c = setup().await;
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});

    // No credential: where to get one. The body is not looked at first.
    let r = c
        .request(Method::POST)
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let challenge = r.headers()["www-authenticate"].to_str().unwrap().to_owned();
    assert!(challenge.starts_with("Bearer "), "{challenge}");
    assert!(
        challenge.contains("/.well-known/oauth-protected-resource/api/mcp"),
        "{challenge}"
    );
    let r = c
        .request(Method::POST)
        .bearer_auth("kbt_garbage")
        .json(&ping)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let challenge = r.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.contains("invalid_token"), "{challenge}");

    // A session cookie that works for the REST API does not work here, nor
    // does the test identity.
    let (secret, hash) = tokens::generate(tokens::SESSION).unwrap();
    let later = time::OffsetDateTime::now_utc() + time::Duration::DAY;
    db_auth::create_session(
        &c.db.pool,
        &db_auth::NewSession {
            user_id: c.owner,
            token_hash: &hash,
            auth_methods: &["password".to_owned()],
            ip: None,
            user_agent: None,
            idle_expires_at: later,
            expires_at: later,
        },
    )
    .await
    .unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", secret.expose());
    let rest = c
        .http
        .get(c.url.replace("/api/mcp", "/api/v1/orgs"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(rest.status(), 200);
    let r = c
        .request(Method::POST)
        .header("cookie", &cookie)
        .header(TEST_USER_HEADER, c.owner.to_string())
        .json(&ping)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // A foreign web page, even with a token.
    let r = c
        .request(Method::POST)
        .bearer_auth(&c.token)
        .header("origin", "https://evil.example")
        .json(&ping)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // POST only.
    for method in [Method::GET, Method::DELETE] {
        let r = c
            .request(method)
            .bearer_auth(&c.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 405);
        assert_eq!(r.headers()["allow"], "POST");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_protocol_eras_are_served() {
    let c = setup().await;

    // Modern.
    let (status, body) = c.modern("server/discover", json!({})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], "a");
    let result = &body["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["supportedVersions"][0], MODERN);
    assert!(result["capabilities"]["tools"].is_object());
    assert!(result["ttlMs"].is_u64() && result["cacheScope"].is_string());
    let server = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
    assert_eq!(server["name"], "kubeify");
    let (status, body) = c.modern("tools/list", json!({})).await;
    assert_eq!(status, 200);
    assert!(body["result"]["tools"].as_array().unwrap().len() > 20);
    assert!(body["result"]["ttlMs"].is_u64());
    let (status, body) = c.modern("tools/call", json!({"name": "list_orgs"})).await;
    assert_eq!(status, 200);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(body["result"]["resultType"], "complete");

    // Its errors reach the client as they are, not as problem documents.
    let (status, body) = c.modern("resources/list", json!({})).await;
    assert_eq!((status, &body["error"]["code"]), (404, &json!(-32601)));
    let r = c
        .request(Method::POST)
        .bearer_auth(&c.token)
        .header("mcp-protocol-version", "1900-01-01")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], -32022);
    assert_eq!(body["error"]["data"]["supported"][0], MODERN);

    // Legacy: handshake, notification, ping, tools.
    let (status, body) = c
        .legacy(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(body["result"]["serverInfo"]["name"], "kubeify");
    assert!(body["result"]["instructions"].is_string());
    let r = c
        .request(Method::POST)
        .bearer_auth(&c.token)
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);
    assert!(r.headers().get("mcp-session-id").is_none());
    assert!(r.text().await.unwrap().is_empty());
    let (status, body) = c.legacy("ping", json!({})).await;
    assert_eq!((status, &body["result"]), (200, &json!({})));
    let (status, body) = c.legacy("tools/list", json!({})).await;
    assert_eq!(status, 200);
    assert!(body["result"].get("ttlMs").is_none());
    let (status, body) = c.legacy("prompts/list", json!({})).await;
    assert_eq!((status, &body["error"]["code"]), (200, &json!(-32601)));
    let (_, body) = c.legacy("tools/call", json!({"name": "nope"})).await;
    assert_eq!(body["error"]["code"], -32602);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_act_as_the_token() {
    let c = setup().await;
    let (refused, orgs) = c.tool("list_orgs", json!({})).await;
    assert!(!refused);
    assert_eq!(orgs["items"][0]["id"], c.org.to_string());

    // A write, recorded as the token's.
    let (refused, project) = c
        .tool(
            "write_operation",
            json!({"operation_id": "createProject", "path": {"org_id": c.org},
                   "body": {"name": "From MCP", "environments": ["production"]}}),
        )
        .await;
    assert!(!refused, "{project}");
    let project = &project["project"];
    let project_id = project["id"].as_str().unwrap();
    let audited: (Option<Uuid>, Option<Uuid>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT actor_token_id, actor_user_id, user_agent, request_id
         FROM audit_log WHERE action = 'project.create' AND target_id = $1",
    )
    .bind(project_id)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(
        audited,
        (
            Some(c.token_id),
            Some(c.owner.as_uuid()),
            Some(USER_AGENT.to_owned()),
            Some("mcp-req-1".to_owned())
        )
    );
    let (refused, list) = c.tool("list_projects", json!({"org_id": c.org})).await;
    assert!(!refused);
    assert_eq!(list["items"][0]["id"], project_id);

    // The owner may delete it; this token may not. The model learns why.
    let slug = project["slug"].as_str().unwrap();
    let (refused, problem) = c
        .tool(
            "delete_operation",
            json!({"operation_id": "deleteProject", "path": {"project_id": project_id},
                   "body": {"confirm": slug}}),
        )
        .await;
    assert!(refused);
    assert_eq!(problem["status"], 403, "{problem}");
    assert_eq!(problem["code"], "permission_denied");
    assert_eq!(problem["reason"], "token_scope");
    assert_eq!(problem["permission"], "project:delete");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("project:delete")
    );
    assert_eq!(c.projects().await, 1);

    // Invalid input names the field.
    let (refused, problem) = c
        .tool(
            "write_operation",
            json!({"operation_id": "createProject", "path": {"org_id": c.org},
                   "body": {"name": ""}}),
        )
        .await;
    assert!(refused);
    assert_eq!(problem["status"], 422, "{problem}");
    assert!(problem["errors"][0]["field"].is_string());

    // A revoked token stops working at once.
    sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE id = $1")
        .bind(c.token_id)
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(c.legacy("ping", json!({})).await.0, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_out_of_reach_stays_out_of_reach() {
    let c = setup().await;

    // Account security, through any tool.
    for (tool, operation, body) in [
        ("read_operation", "listApiTokens", None),
        (
            "write_operation",
            "createApiToken",
            Some(json!({"name": "x", "permissions": ["org:read"], "expires_in_days": 1})),
        ),
        ("write_operation", "approveOauthRequest", Some(json!({}))),
        ("read_operation", "openHostShell", None),
        // Needs no permission, so "View only" must not reach it.
        (
            "write_operation",
            "setMyNotificationSettings",
            Some(json!({"email_events": [], "muted_projects": []})),
        ),
    ] {
        let mut arguments = json!({"operation_id": operation});
        if let Some(body) = body {
            arguments["body"] = body;
        }
        let (refused, why) = c.tool(tool, arguments).await;
        assert!(refused, "{operation}");
        assert!(
            why.as_str().unwrap().contains("not available here"),
            "{why}"
        );
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens")
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // The read tool never changes anything.
    let (refused, why) = c
        .tool(
            "read_operation",
            json!({"operation_id": "createProject", "path": {"org_id": c.org}}),
        )
        .await;
    assert!(refused);
    assert!(why.as_str().unwrap().contains("`write_operation`"), "{why}");
    assert_eq!(c.projects().await, 0);

    // A path value cannot name another route.
    for id in [
        "../me/tokens",
        "..%2Fme%2Ftokens",
        "x/../../me/tokens",
        "%2e%2e",
        "x?y=1",
        "x#",
    ] {
        let (refused, problem) = c.tool("list_projects", json!({"org_id": id})).await;
        assert!(refused, "{id}");
        assert_eq!(problem["status"], 422, "{id}: {problem}");
        assert_eq!(problem["errors"][0]["field"], "path", "{id}: {problem}");
    }
    for id in ["", ".", ".."] {
        let (refused, why) = c.tool("list_projects", json!({"org_id": id})).await;
        assert!(refused, "{id:?}");
        assert!(why.as_str().unwrap().contains("`org_id`"), "{why}");
    }
}
