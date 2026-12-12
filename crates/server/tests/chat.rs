//! AI chat against a local Chat Completions server and real Postgres sessions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::routing::post;
use axum::{Json, Router};
use common::auth::{Browser, CSRF_COOKIE, SESSION_COOKIE};
use http::{HeaderMap, StatusCode};
use kubeify_core::authz::{BuiltinRole, Scope};
use kubeify_core::{EnvironmentId, OrgId, ProjectId, UserId};
use kubeify_db::testing::TestDatabase;
use kubeify_db::{auth, tenancy};
use kubeify_server::RunningServer;
use kubeify_server::auth::{cookies, tokens};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

const SETTINGS: &str = "/api/v1/account/ai";

async fn browser(db: &TestDatabase, server: &RunningServer, user: UserId) -> Browser {
    let b = Browser::new(server.local_addr());
    let (token, hash) = tokens::generate(tokens::SESSION).unwrap();
    let expires_at = OffsetDateTime::now_utc() + time::Duration::HOUR;
    auth::create_session(
        &db.pool,
        &auth::NewSession {
            user_id: user,
            token_hash: &hash,
            auth_methods: &["password".into()],
            ip: None,
            user_agent: None,
            idle_expires_at: expires_at,
            expires_at,
        },
    )
    .await
    .unwrap();
    b.set_cookie(SESSION_COOKIE, token.expose());
    b.set_cookie(CSRF_COOKIE, &cookies::csrf_token(token.expose()));
    b
}

fn call(name: &str, args: Value) -> Value {
    json!({"tool_calls":[{"id":"abc","type":"function","function":{"name":name,"arguments":args.to_string()}}]})
}

async fn mock(headers: HeaderMap, Json(body): Json<Value>) -> Result<Json<Value>, StatusCode> {
    assert_eq!(headers["authorization"], "Bearer provider-only");
    assert!(!headers.contains_key("cookie"));
    assert!(!headers.contains_key("x-csrf-token"));
    assert_eq!(body["model"], "local-llm");
    let messages = body["messages"].as_array().unwrap();
    let last = messages.last().unwrap();
    let text = last["content"].as_str().unwrap();
    if text.starts_with("no tools") && body.get("tools").is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let message = if last["role"] == "tool" {
        json!({"content":text})
    } else if text == "no tools malicious" {
        call("list_resources", json!({}))
    } else if text == "inventory" {
        assert!(!body.to_string().contains("production-only"));
        call("list_resources", json!({}))
    } else if text == "servers" {
        call("list_servers", json!({}))
    } else if let Some(id) = text.strip_prefix("deploy ") {
        call(
            "propose_action",
            json!({"resource_id":id,"operation":"deploy"}),
        )
    } else if text == "bad reply" {
        return Ok(Json(json!({"choices":[]})));
    } else {
        json!({"content":format!("{} messages. provider-only",messages.len())})
    };
    Ok(Json(json!({"choices":[{"message":message}]})))
}

#[tokio::test]
async fn chat_permissions_persistence_and_provider_isolation() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let provider = tokio::spawn(async move {
        let app = Router::new().route("/v1/chat/completions", post(mock));
        axum::serve(listener, app).await.unwrap();
    });
    let server = common::start(&db, &[("KUBEIFY_SERVER_TRUSTED_AI_BASE_URL", &endpoint)]).await;
    let admin = browser(&db, &server, owner.id).await;
    let viewer = common::user(&db, "viewer@example.com").await;
    let other = browser(&db, &server, viewer.id).await;
    let path = format!("/api/v1/orgs/{org}/chats");
    let settings = json!({"provider":"openai_compatible","model":"local-llm","base_url":endpoint,"api_key":"provider-only"});
    let mut without_csrf = admin.clone();
    without_csrf.csrf = false;
    without_csrf
        .put(SETTINGS, settings.clone())
        .await
        .expect(403);
    let saved = admin.put(SETTINGS, settings.clone()).await.expect(200);
    assert_eq!(saved["has_api_key"], true);
    assert!(!saved.to_string().contains("provider-only"));
    let key = kubeify_db::chat::settings(&db.pool, owner.id)
        .await
        .unwrap()
        .unwrap()
        .api_key
        .unwrap();
    assert!(!String::from_utf8_lossy(&key).contains("provider-only"));
    assert_eq!(other.get(SETTINGS).await.expect(200)["has_api_key"], false);
    let original = admin
        .post(&path, json!({"content":"question"}))
        .await
        .expect(200);
    let id = original["chat"]["id"].as_str().unwrap();
    let url = format!("{path}/{id}");
    assert_eq!(original["messages"][1]["content"], "2 messages. [redacted]");
    other.get(&url).await.expect(404);
    other.get(&path).await.expect(404);
    let org_id = OrgId::from_uuid(org);
    let membership = tenancy::create_membership(
        &db.pool,
        viewer.id,
        &Scope::Org { org_id },
        BuiltinRole::Viewer.id(),
        Some(owner.id),
    )
    .await
    .unwrap();
    assert_eq!(
        other.get(&path).await.expect(200)["chats"][0]["mine"],
        false
    );
    assert_eq!(
        other.get(&url).await.expect(200)["messages"],
        original["messages"]
    );
    other
        .post(&path, json!({"content":"not allowed","chat_id":id}))
        .await
        .expect(403);
    let updated = admin
        .post(&path, json!({"content":"continue","chat_id":id}))
        .await
        .expect(200);
    assert_eq!(updated["messages"][3]["content"], "4 messages. [redacted]");
    admin
        .post(&path, json!({"content":"bad reply","chat_id":id}))
        .await
        .expect(503);
    assert_eq!(admin.get(&url).await.expect(200), updated);

    // A compatible text-only model gets one retry without tools. A
    // scripted tool call on that retry cannot access Kubeify data.
    admin
        .post(&path, json!({"content":"no tools"}))
        .await
        .expect(200);
    admin
        .post(&path, json!({"content":"no tools malicious"}))
        .await
        .expect(503);
    let second = admin
        .post("/api/v1/orgs", json!({"name":"Second"}))
        .await
        .expect(201);
    let second_path = format!("/api/v1/orgs/{}/chats", second["id"].as_str().unwrap());
    admin.get(&format!("{second_path}/{id}")).await.expect(404);

    // Give a viewer access to two environments, then narrow the grant.
    let project = admin
        .post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name":"Shop","environments":["production","staging"]}),
        )
        .await
        .expect(201);
    let project_id: ProjectId = serde_json::from_value(project["project"]["id"].clone()).unwrap();
    let mut resources = Vec::new();
    for (i, name) in ["production-only", "staging-only"].iter().enumerate() {
        let env = project["environments"][i]["id"].as_str().unwrap();
        let resource = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
             VALUES ($1, $2, $3, $4::uuid, 'app', $5, $5, '{}'::jsonb)",
        )
        .bind(resource)
        .bind(org)
        .bind(project_id.as_uuid())
        .bind(env)
        .bind(name)
        .execute(&db.pool)
        .await
        .unwrap();
        resources.push(resource);
    }
    let deploy = json!({"content":format!("deploy {}", resources[0])});
    let cross_org = admin.post(&second_path, deploy.clone()).await.expect(200);
    assert!(cross_org["messages"][1]["action"].is_null());
    let proposal = admin.post(&path, deploy.clone()).await.expect(200);
    assert_eq!(
        proposal["messages"][1]["action"]["resource_name"],
        "production-only"
    );
    let deployments: i64 = sqlx::query_scalar("SELECT count(*) FROM deployments")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(deployments, 0);
    other.put(SETTINGS, settings.clone()).await.expect(200);
    let denied = other.post(&path, deploy).await.expect(200);
    assert!(denied["messages"][1]["action"].is_null());
    assert!(
        denied["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("unavailable")
    );
    let all = other
        .post(&path, json!({"content":"inventory"}))
        .await
        .expect(200);
    assert!(
        all["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("production-only")
    );
    let all_id = all["chat"]["id"].as_str().unwrap();
    let servers = other
        .post(&path, json!({"content":"servers"}))
        .await
        .expect(200);
    let servers_id = servers["chat"]["id"].as_str().unwrap();
    assert!(
        servers["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("servers")
    );
    let environment_id: EnvironmentId =
        serde_json::from_value(project["environments"][1]["id"].clone()).unwrap();
    tenancy::create_membership(
        &db.pool,
        viewer.id,
        &Scope::Environment {
            org_id,
            project_id,
            environment_id,
        },
        BuiltinRole::Viewer.id(),
        Some(owner.id),
    )
    .await
    .unwrap();
    tenancy::delete_membership(&db.pool, membership)
        .await
        .unwrap();
    other.get(&format!("{path}/{all_id}")).await.expect(404);
    other.get(&format!("{path}/{servers_id}")).await.expect(404);
    other
        .post(&path, json!({"content":"continue","chat_id":all_id}))
        .await
        .expect(404);
    assert!(
        !other
            .get(&path)
            .await
            .expect(200)
            .to_string()
            .contains(all_id)
    );
    let limited = other
        .post(&path, json!({"content":"inventory"}))
        .await
        .expect(200);
    let content = limited["messages"][1]["content"].as_str().unwrap();
    assert!(content.contains("staging-only"), "{content}");
    assert!(!content.contains("production-only"));
    let denied = other
        .post(&path, json!({"content":"servers"}))
        .await
        .expect(200);
    assert!(
        denied["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("unavailable")
    );

    let changed = admin
        .put(SETTINGS, json!({"provider":"openrouter","model":"test"}))
        .await
        .expect(200);
    assert_eq!(changed["has_api_key"], false);
    admin
        .post(&path, json!({"content":"requires key"}))
        .await
        .expect(422);
    admin.put(SETTINGS, settings.clone()).await.expect(200);
    let mut update =
        json!({"provider":"openai_compatible","base_url":endpoint,"model":"another-model"});
    assert_eq!(
        admin.put(SETTINGS, update.clone()).await.expect(200)["has_api_key"],
        true
    );
    update["clear_api_key"] = json!(true);
    assert_eq!(
        admin.put(SETTINGS, update).await.expect(200)["has_api_key"],
        false
    );
    admin.put(SETTINGS, settings).await.expect(200);
    let changed = admin.put(SETTINGS,
        json!({"provider":"openai_compatible","model":"test","base_url":"https://example.org/v1"})
    ).await.expect(200);
    assert_eq!(changed["has_api_key"], false);
    provider.abort();
    server.shutdown().await;
}
