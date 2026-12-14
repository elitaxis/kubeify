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

type Seen = std::sync::Arc<std::sync::Mutex<Vec<Value>>>;

/// A scripted model for tools, limits and reasoning. The last user message
/// picks the script; every request body is recorded.
async fn scripted(
    axum::extract::State(seen): axum::extract::State<Seen>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    seen.lock().unwrap().push(body.clone());
    let messages = body["messages"].as_array().unwrap();
    let user = messages.iter().rev().find(|m| m["role"] == "user").unwrap()["content"]
        .as_str()
        .unwrap()
        .to_owned();
    let last = messages.last().unwrap();
    let tools_after_user = messages
        .iter()
        .rev()
        .take_while(|m| m["role"] != "user")
        .filter(|m| m["role"] == "tool")
        .count();
    let effort = body.get("reasoning_effort").cloned();
    if user.starts_with("no reasoning") && effort.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (word, arg) = user.split_once(' ').unwrap_or((user.as_str(), ""));
    let message = if user == "slow" {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        json!({"content":"done"})
    } else if user == "loop" {
        // Never stops calling tools, even when told not to.
        call("list_projects", json!({}))
    } else if last["role"] == "tool" {
        let results: Vec<&str> = messages
            .iter()
            .filter(|m| m["role"] == "tool")
            .map(|m| m["content"].as_str().unwrap())
            .collect();
        json!({"content": format!("Answer from {} results: {}", results.len(), results.join(" | ")),
               "reasoning": "I looked at the tool results."})
    } else if word == "many" {
        let calls: Vec<Value> = (0..12)
            .map(|i| json!({"id":format!("c{i}"),"type":"function","function":{"name":"list_projects","arguments":""}}))
            .collect();
        json!({"content":"","tool_calls":calls})
    } else if word == "tool" && tools_after_user == 0 {
        let (name, args) = arg.split_once(' ').unwrap_or((arg, "{}"));
        call(name, serde_json::from_str(args).unwrap())
    } else {
        json!({"content": format!("effort={}", effort.map_or("none".into(), |e| e.to_string())),
               "reasoning_content": if user == "think" { "Step one. Step two." } else { "" }})
    };
    Ok(Json(json!({"choices":[{"message":message}]})))
}

fn tools_of(reply: &Value) -> Vec<Value> {
    reply["messages"].as_array().unwrap().last().unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn chat_tools_scopes_thinking_and_limits() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let seen: Seen = Seen::default();
    let recorded = seen.clone();
    let provider = tokio::spawn(async move {
        let app = Router::new()
            .route("/v1/chat/completions", post(scripted))
            .with_state(recorded);
        axum::serve(listener, app).await.unwrap();
    });
    let server = common::start(&db, &[("KUBEIFY_SERVER_TRUSTED_AI_BASE_URL", &endpoint)]).await;
    let admin = browser(&db, &server, owner.id).await;
    let path = format!("/api/v1/orgs/{org}/chats");
    let settings = json!({"provider":"openai_compatible","model":"local-llm","base_url":endpoint,"api_key":"provider-only"});

    // Chat routes need a browser session: no caller, then an API token.
    let anonymous = Browser::new(server.local_addr());
    anonymous.get(&path).await.expect(401);
    anonymous.get(SETTINGS).await.expect(401);
    let created = admin
        .post(
            "/api/v1/me/tokens",
            json!({"name":"chat","permissions":["org:read","member:read","resource:read"],"expires_in_days":1}),
        )
        .await
        .expect(201);
    let bearer = anonymous.with_bearer(created["token"].as_str().unwrap());
    assert_eq!(
        bearer.get(&path).await.expect(403)["reason"],
        "session_required"
    );
    bearer
        .post(&path, json!({"content":"hello"}))
        .await
        .expect(403);
    bearer.get(SETTINGS).await.expect(403);

    // Thinking: saved with the settings, kept when omitted, sent as
    // reasoning_effort, dropped once when refused, and reasoning stored.
    let mut with_thinking = settings.clone();
    with_thinking["thinking"] = json!("high");
    assert_eq!(
        admin.put(SETTINGS, with_thinking).await.expect(200)["thinking"],
        "high"
    );
    let kept = admin
        .put(
            SETTINGS,
            json!({"provider":"openai_compatible","model":"local-llm","base_url":endpoint}),
        )
        .await
        .expect(200);
    assert_eq!(kept["thinking"], "high");
    assert_eq!(kept["has_api_key"], true);
    let think = admin
        .post(&path, json!({"content":"think"}))
        .await
        .expect(200);
    assert_eq!(think["messages"][1]["content"], "effort=\"high\"");
    assert_eq!(think["messages"][1]["thinking"], "Step one. Step two.");
    let refused = admin
        .post(&path, json!({"content":"no reasoning please"}))
        .await
        .expect(200);
    assert_eq!(refused["messages"][1]["content"], "effort=none");
    {
        let bodies = seen.lock().unwrap();
        let n = bodies.len();
        assert_eq!(bodies[n - 2]["reasoning_effort"], "high");
        assert!(bodies[n - 1].get("reasoning_effort").is_none());
        assert!(bodies[n - 1].get("tools").is_some());
    }
    let mut off = settings.clone();
    off["thinking"] = json!("off");
    admin.put(SETTINGS, off).await.expect(200);
    let plain = admin
        .post(&path, json!({"content":"plain"}))
        .await
        .expect(200);
    assert_eq!(plain["messages"][1]["content"], "effort=none");
    assert!(plain["messages"][1]["thinking"].is_null());

    // A project with one resource whose spec holds values tools must never show.
    let project = admin
        .post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name":"Shop","environments":["production"]}),
        )
        .await
        .expect(201);
    let project_id: ProjectId = serde_json::from_value(project["project"]["id"].clone()).unwrap();
    let env = project["environments"][0]["id"].as_str().unwrap();
    let resource = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2, $3, $4::uuid, 'app', 'api', 'api', $5)",
    )
    .bind(resource)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(env)
    .bind(json!({
        "source": {"type":"image","image":"ghcr.io/acme/api:1.4"},
        "command": ["serve", "--password=hunter2-command"],
        "labels": {"token":"hunter2-label"}
    }))
    .execute(&db.pool)
    .await
    .unwrap();

    // Tools answer with the caller's access and are traced without secrets.
    let detail = admin
        .post(
            &path,
            json!({"content":format!("tool get_resource {}", json!({"resource_id":resource}))}),
        )
        .await
        .expect(200);
    let trace = tools_of(&detail);
    assert_eq!(trace.len(), 1, "{detail}");
    assert_eq!(trace[0]["name"], "get_resource");
    assert_eq!(trace[0]["status"], "ok");
    assert!(
        trace[0]["result"]
            .as_str()
            .unwrap()
            .contains("ghcr.io/acme/api:1.4")
    );
    assert!(trace[0]["duration_ms"].is_u64());
    assert_eq!(
        serde_json::from_str::<Value>(trace[0]["arguments"].as_str().unwrap()).unwrap()["resource_id"],
        json!(resource)
    );
    let everything = format!("{detail}{:?}", seen.lock().unwrap());
    assert!(
        !everything.contains("hunter2"),
        "a secret reached the trace or the model"
    );
    assert!(!detail.to_string().contains("provider-only"));
    for (tool, args) in [
        ("list_projects", json!({})),
        ("list_resources", json!({"project":"shop"})),
        ("list_deployments", json!({"resource_id":resource})),
        (
            "get_resource_logs",
            json!({"resource_id":resource,"lines":5}),
        ),
        ("list_domains", json!({"resource_id":resource})),
        ("list_backups", json!({})),
        ("list_attention", json!({})),
        ("list_servers", json!({})),
    ] {
        let reply = admin
            .post(&path, json!({"content":format!("tool {tool} {args}")}))
            .await
            .expect(200);
        let trace = tools_of(&reply);
        assert_eq!(trace[0]["status"], "ok", "{tool}: {reply}");
    }
    // Untrusted arguments: unknown fields, bad IDs and other orgs' IDs are refused.
    for args in [
        json!({"resource_id":resource,"extra":1}),
        json!({"resource_id":"not-a-uuid"}),
        json!({"resource_id":Uuid::now_v7()}),
    ] {
        let reply = admin
            .post(
                &path,
                json!({"content":format!("tool get_resource {args}")}),
            )
            .await
            .expect(200);
        assert_eq!(tools_of(&reply)[0]["status"], "refused", "{args}");
    }

    // A reader without log access: logs refused, and the owner's transcript
    // that used logs (log:read) stays hidden from them but not from a viewer.
    let logs = admin
        .post(
            &path,
            json!({"content":format!("tool get_resource_logs {}", json!({"resource_id":resource}))}),
        )
        .await
        .expect(200);
    let logs_chat = logs["chat"]["id"].as_str().unwrap().to_owned();
    let resource_chat = detail["chat"]["id"].as_str().unwrap().to_owned();
    let role = admin
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name":"No logs","permissions":["org:read","member:read","project:read","resource:read"]}),
        )
        .await
        .expect(201);
    let reader = common::user(&db, "reader@example.com").await;
    tenancy::create_membership(
        &db.pool,
        reader.id,
        &Scope::Org {
            org_id: OrgId::from_uuid(org),
        },
        serde_json::from_value(role["id"].clone()).unwrap(),
        Some(owner.id),
    )
    .await
    .unwrap();
    let reader = browser(&db, &server, reader.id).await;
    reader
        .get(&format!("{path}/{resource_chat}"))
        .await
        .expect(200);
    reader.get(&format!("{path}/{logs_chat}")).await.expect(404);
    assert!(
        !reader
            .get(&path)
            .await
            .expect(200)
            .to_string()
            .contains(&logs_chat)
    );
    let viewer = common::user(&db, "viewer2@example.com").await;
    tenancy::create_membership(
        &db.pool,
        viewer.id,
        &Scope::Org {
            org_id: OrgId::from_uuid(org),
        },
        BuiltinRole::Viewer.id(),
        Some(owner.id),
    )
    .await
    .unwrap();
    let viewer = browser(&db, &server, viewer.id).await;
    viewer.get(&format!("{path}/{logs_chat}")).await.expect(200);
    reader.put(SETTINGS, settings.clone()).await.expect(200);
    let denied = reader
        .post(
            &path,
            json!({"content":format!("tool get_resource_logs {}", json!({"resource_id":resource}))}),
        )
        .await
        .expect(200);
    let trace = tools_of(&denied);
    assert_eq!(trace[0]["status"], "refused");
    assert!(!trace[0]["result"].as_str().unwrap().contains("api"));
    // No server pool access: the server tools are not offered and refuse.
    let servers = reader
        .post(&path, json!({"content":"tool get_server {\"server_id\":\"00000000-0000-0000-0000-000000000000\"}"}))
        .await
        .expect(200);
    assert_eq!(tools_of(&servers)[0]["status"], "refused");
    let offered = seen.lock().unwrap().last().unwrap()["tools"].to_string();
    assert!(!offered.contains("list_servers"));

    // Limits degrade instead of failing: 8 calls per step, 8 steps per reply.
    let many = admin
        .post(&path, json!({"content":"many"}))
        .await
        .expect(200);
    let trace = tools_of(&many);
    assert_eq!(trace.len(), 12);
    assert_eq!(trace.iter().filter(|t| t["status"] == "ok").count(), 8);
    assert!(trace[11]["result"].as_str().unwrap().contains("Skipped"));
    assert!(
        many["messages"][1]["content"]
            .as_str()
            .unwrap()
            .starts_with("Answer from 12 results")
    );
    assert_eq!(
        many["messages"][1]["thinking"],
        "I looked at the tool results."
    );
    let before = seen.lock().unwrap().len();
    let looping = admin
        .post(&path, json!({"content":"loop"}))
        .await
        .expect(200);
    assert!(
        looping["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("tool limit")
    );
    assert_eq!(tools_of(&looping).len(), 7);
    {
        let bodies = seen.lock().unwrap();
        assert_eq!(bodies.len() - before, 8);
        assert_eq!(bodies.last().unwrap()["tool_choice"], "none");
    }

    // One reply at a time per user, then a rate limit.
    let a = admin.post(&path, json!({"content":"slow"}));
    let b = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        admin.post(&path, json!({"content":"slow"})).await
    };
    let (a, b) = tokio::join!(a, b);
    a.expect(200);
    b.expect(409);
    let mut limited = 0;
    for _ in 0..35 {
        if viewer.post(&path, json!({"content":"plain"})).await.status
            == StatusCode::TOO_MANY_REQUESTS
        {
            limited += 1;
        }
    }
    assert!(limited >= 1, "no rate limit after 35 quick sends");

    // Oversized input is refused before any provider call.
    admin
        .post(&path, json!({"content":"x".repeat(8001)}))
        .await
        .expect(422);
    provider.abort();
    server.shutdown().await;
}
