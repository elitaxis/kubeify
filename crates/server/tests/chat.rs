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

/// Fired by the scripted model while it is about to refuse `revoke-retry`.
static RETRY_REFUSING: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// A scripted model for tools, limits and reasoning. The last user message
/// picks the script; every request body is recorded.
async fn scripted(
    axum::extract::State(seen): axum::extract::State<Seen>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    seen.lock().unwrap().push(body.clone());
    // The provider key this request carried, for models that leak it.
    let key = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned();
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
    let fresh = tools_after_user == 0 && last["role"] == "user";
    let calls = |name: &str, args: Value, n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| json!({"id":format!("c{i}"),"type":"function","function":{"name":name,"arguments":args.to_string()}}))
            .collect()
    };
    let message = if user == "fail-late" && last["role"] == "tool" {
        // A provider error after tools ran is reported, not retried without them.
        return Err(StatusCode::BAD_REQUEST);
    } else if word == "batch" && fresh {
        let (deployment, resource) = arg.split_once(' ').unwrap();
        let mut both = calls(
            "get_deployment_log",
            json!({"deployment_id": deployment}),
            1,
        );
        both.extend(calls(
            "get_resource_logs",
            json!({"resource_id": resource}),
            1,
        ));
        both[1]["id"] = json!("c1");
        json!({"content":"","tool_calls":both})
    } else if word == "calls40" && fresh {
        json!({"content":"","tool_calls":calls("list_projects", json!({}), 40)})
    } else if word == "big" && fresh {
        json!({"content":"","tool_calls":calls("list_resources", json!({}), 8)})
    } else if word == "leak" && fresh {
        json!({"content":"","reasoning_content":format!("The key is {key}."),
               "tool_calls":calls("list_resources", {
                   let mut args = serde_json::Map::new();
                   args.insert("name".into(), json!(key));
                   args.insert(key.clone(), json!(1));
                   Value::Object(args)
               }, 1)})
    } else if word == "nul" && fresh {
        json!({"content":"ok\u{0}done","reasoning_content":"thin\u{0}king",
               "tool_calls":calls("list_projects", json!({"x\u{0}": "y\u{0}"}), 1)})
    } else if word == "nul" && last["role"] == "tool" {
        json!({"content":"fi\u{0}nal","reasoning_content":"mo\u{0}re"})
    } else if word == "leak" && last["role"] == "tool" {
        json!({"content":format!("Done {key}"),"reasoning_content":format!("Again {key}")})
    } else if word == "revoke-retry" && fresh && effort.is_some() {
        // Refuse the reasoning effort slowly, so access can change before the retry.
        RETRY_REFUSING.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        return Err(StatusCode::BAD_REQUEST);
    } else if user == "fail-late" && fresh {
        call("list_projects", json!({}))
    } else if user == "slow" {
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
        let mut joined = results.join(" | ");
        joined.truncate(joined.floor_char_boundary(20_000));
        json!({"content": format!("Answer from {} results: {joined}", results.len()),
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
    // The composer's switch changes only the level.
    const THINKING: &str = "/api/v1/account/ai/thinking";
    let mut no_csrf = admin.clone();
    no_csrf.csrf = false;
    no_csrf
        .put(THINKING, json!({"thinking":"low"}))
        .await
        .expect(403);
    bearer
        .put(THINKING, json!({"thinking":"low"}))
        .await
        .expect(403);
    admin
        .put(THINKING, json!({"thinking":"low","model":"other"}))
        .await
        .expect(422);
    let low = admin
        .put(THINKING, json!({"thinking":"low"}))
        .await
        .expect(200);
    assert_eq!(low["thinking"], "low");
    assert_eq!(low["model"], "local-llm");
    assert_eq!(low["has_api_key"], true);
    let newcomer = common::user(&db, "newcomer@example.com").await;
    browser(&db, &server, newcomer.id)
        .await
        .put(THINKING, json!({"thinking":"high"}))
        .await
        .expect(422);
    admin
        .put(THINKING, json!({"thinking":"high"}))
        .await
        .expect(200);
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
            .contains("couldn’t finish this search in one reply")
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

/// The tool messages of the request that continued after `calls` tool calls.
fn tool_messages(body: &Value) -> Vec<String> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| m["content"].as_str().unwrap().to_owned())
        .collect()
}

async fn role(
    admin: &Browser,
    org: Uuid,
    name: &str,
    permissions: &[&str],
) -> kubeify_core::RoleId {
    let role = admin
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name": name, "permissions": permissions}),
        )
        .await
        .expect(201);
    serde_json::from_value(role["id"].clone()).unwrap()
}

#[tokio::test]
async fn chat_scope_edges_secrets_and_budgets() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let org_id = OrgId::from_uuid(org);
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
    admin.put(SETTINGS, settings.clone()).await.expect(200);
    let ask = |b: &Browser, text: String| {
        let b = b.clone();
        let path = path.clone();
        async move { b.post(&path, json!({ "content": text })).await }
    };

    // A server with full host facts and labels, and an app on it whose
    // placement labels and probe query must never reach the model.
    let server_id = Uuid::now_v7();
    let facts = json!({
        "hostname":"fra-1","agent_version":"1.4.4",
        "os":{"id":"debian","version":"13","pretty_name":"Debian GNU/Linux 13","kernel":"6.12.0-test","arch":"x86_64","cgroup_version":2},
        "cpu_model":"EPYC","cpu_cores":4,"memory_total_bytes":8,"memory_available_bytes":4,
        "disk_total_bytes":80,"disk_available_bytes":20,"uptime_seconds":99,
        "docker":{"state":"running","version":"29.1.2","api_version":"1.51","storage_driver":"overlay2","root_dir":"/var/lib/docker",
                  "containers_running":3,"containers_total":4,"images":9,"containerd_version":"2.1","error":""},
        "time_sync":"synchronized","time_sync_service":"chrony"
    });
    sqlx::query(
        "INSERT INTO servers (id, name, status, labels, facts, facts_at, last_seen_at)
         VALUES ($1, 'fra-1', 'online', '{\"owner\":\"sentinel-server-label\"}', $2, now(), now())",
    )
    .bind(server_id)
    .bind(&facts)
    .execute(&db.pool)
    .await
    .unwrap();
    let project = admin
        .post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name":"Shop","environments":["production","staging"]}),
        )
        .await
        .expect(201);
    let project_id: ProjectId = serde_json::from_value(project["project"]["id"].clone()).unwrap();
    let production: EnvironmentId =
        serde_json::from_value(project["environments"][0]["id"].clone()).unwrap();
    let resource = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, placement, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'api', 'api', $5, $6, $7)",
    )
    .bind(resource)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(json!({
        "source": {"type":"image","image":"ghcr.io/acme/api:1"},
        "health_check": {"probe": {"type":"http","path":"/healthz?token=sentinel-query#frag","port":8080}}
    }))
    .bind(json!({"labels": {"zone": "sentinel-placement"}}))
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger, source_kind, status, dir, finished_at)
         VALUES ($1, $2, $3, $4, $5, 'api', 'manual', 'volume', 'failed', 'b', now())",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(resource)
    .execute(&db.pool)
    .await
    .unwrap();

    // Secrets and free text stay out of results, traces and provider requests.
    let detail = ask(
        &admin,
        format!("tool get_resource {}", json!({"resource_id":resource})),
    )
    .await
    .expect(200);
    let trace = tools_of(&detail);
    assert_eq!(trace[0]["status"], "ok", "{detail}");
    assert!(trace[0]["result"].as_str().unwrap().contains("/healthz"));
    // Placed on the server too: an app in a project deleted since (the
    // dashboard hides it), and a domain whose Cloudflare proxy is off.
    let old = admin
        .post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name":"Old","environments":["production"]}),
        )
        .await
        .expect(201);
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3::uuid, $4::uuid, 'app', 'ghost-app', 'ghost-app', '{}', $5)",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .bind(old["project"]["id"].as_str().unwrap())
    .bind(old["environments"][0]["id"].as_str().unwrap())
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE projects SET deleted_at = now(), purge_after = now() + interval '7 days' WHERE id = $1::uuid",
    )
    .bind(old["project"]["id"].as_str().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO domains (id, org_id, project_id, environment_id, resource_id, hostname, target_port, kind, cloudflare_proxied)
         VALUES ($1, $2, $3, $4, $5, 'shop.example.com', 8080, 'custom', false)",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(resource)
    .execute(&db.pool)
    .await
    .unwrap();
    let host = ask(
        &admin,
        format!("tool get_server {}", json!({"server_id":server_id})),
    )
    .await
    .expect(200);
    let result = tools_of(&host)[0]["result"].as_str().unwrap().to_owned();
    assert!(!result.contains("ghost-app"), "{result}");
    assert!(result.contains("\"api\""), "{result}");
    // No scan has found anything to update: nothing is pending.
    assert!(result.contains("\"pending\": 0"), "{result}");
    let domains = ask(&admin, "tool list_domains {}".into()).await.expect(200);
    let listed = tools_of(&domains)[0]["result"].as_str().unwrap().to_owned();
    assert!(listed.contains("\"cloudflare_proxy\": \"off\""), "{listed}");
    for fact in [
        "\"cpu_cores\": 4",
        "6.12.0-test",
        "29.1.2",
        "Debian GNU/Linux 13",
    ] {
        assert!(result.contains(fact), "{fact}: {result}");
    }
    let unknown = ask(&admin, "tool <img_src=x> {}".into()).await.expect(200);
    assert_eq!(tools_of(&unknown)[0]["name"], "unknown_tool");
    assert_eq!(tools_of(&unknown)[0]["status"], "refused");
    let leak = ask(&admin, "leak".into()).await.expect(200);
    let everything = format!("{detail}{host}{unknown}{leak}{:?}", seen.lock().unwrap());
    assert!(
        !everything.contains("sentinel"),
        "a label or probe query leaked"
    );
    assert!(!leak.to_string().contains("provider-only"), "{leak}");
    assert!(
        leak["messages"][1]["thinking"]
            .as_str()
            .unwrap()
            .contains("[redacted]")
    );
    assert!(
        tools_of(&leak)[0]["arguments"]
            .as_str()
            .unwrap()
            .contains("[redacted]")
    );

    // Real IDs from another organization are refused by every tool.
    let second = admin
        .post("/api/v1/orgs", json!({"name":"Second"}))
        .await
        .expect(201);
    let second_org = second["id"].as_str().unwrap();
    let foreign_project = admin
        .post(
            &format!("/api/v1/orgs/{second_org}/projects"),
            json!({"name":"Other","environments":["production"]}),
        )
        .await
        .expect(201);
    let foreign = Uuid::now_v7();
    let foreign_deployment = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2::uuid, $3::uuid, $4::uuid, 'app', 'secret-app', 'secret-app', '{}')",
    )
    .bind(foreign)
    .bind(second_org)
    .bind(foreign_project["project"]["id"].as_str().unwrap())
    .bind(foreign_project["environments"][0]["id"].as_str().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state)
         SELECT $1, org_id, project_id, environment_id, id, $2, 1, 'deploy', 'failed' FROM resources WHERE id = $3",
    )
    .bind(foreign_deployment)
    .bind(server_id)
    .bind(foreign)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO deployment_logs (deployment_id, seq, stream, line) VALUES ($1, 1, 'stdout', 'foreign-log-line')")
        .bind(foreign_deployment)
        .execute(&db.pool)
        .await
        .unwrap();
    for (tool, args) in [
        ("get_resource", json!({"resource_id":foreign})),
        ("list_deployments", json!({"resource_id":foreign})),
        ("get_resource_logs", json!({"resource_id":foreign})),
        (
            "get_deployment_log",
            json!({"deployment_id":foreign_deployment}),
        ),
    ] {
        let reply = ask(&admin, format!("tool {tool} {args}")).await.expect(200);
        let trace = tools_of(&reply);
        assert_eq!(trace[0]["status"], "refused", "{tool}: {reply}");
        assert!(
            !reply.to_string().contains("secret-app")
                && !reply.to_string().contains("foreign-log-line")
        );
    }
    // Another org's deployment and a made-up ID get the same answer.
    let mut answers = Vec::new();
    for id in [foreign_deployment, Uuid::now_v7()] {
        let reply = ask(
            &admin,
            format!("tool get_deployment_log {}", json!({"deployment_id":id})),
        )
        .await
        .expect(200);
        answers.push(tools_of(&reply)[0]["result"].clone());
    }
    assert_eq!(answers[0], answers[1]);

    // What each transcript needs follows it: backups, logs (with
    // visibility) and environment access.
    let backups = ask(&admin, "tool list_attention {}".into())
        .await
        .expect(200);
    assert!(
        tools_of(&backups)[0]["result"]
            .as_str()
            .unwrap()
            .contains("backup_failed"),
        "{backups}"
    );
    let backups_chat = backups["chat"]["id"].as_str().unwrap().to_owned();
    let logs = ask(
        &admin,
        format!("tool get_resource_logs {}", json!({"resource_id":resource})),
    )
    .await
    .expect(200);
    assert_eq!(tools_of(&logs)[0]["status"], "ok");
    let logs_chat = logs["chat"]["id"].as_str().unwrap().to_owned();
    let projects = ask(&admin, "tool list_projects {}".into())
        .await
        .expect(200);
    let projects_chat = projects["chat"]["id"].as_str().unwrap().to_owned();
    let detail_chat = detail["chat"]["id"].as_str().unwrap().to_owned();

    let member = |email: &'static str| {
        let db = &db;
        async move { common::user(db, email).await }
    };
    let grant = |user: UserId, scope: Scope, role: kubeify_core::RoleId| {
        let pool = db.pool.clone();
        async move {
            tenancy::create_membership(&pool, user, &scope, role, Some(owner.id))
                .await
                .unwrap()
        }
    };
    let org_scope = Scope::Org { org_id };
    let no_backups = role(
        &admin,
        org,
        "No backups",
        &[
            "org:read",
            "member:read",
            "project:read",
            "resource:read",
            "log:read",
        ],
    )
    .await;
    let u = member("no-backups@example.com").await;
    grant(u.id, org_scope, no_backups).await;
    let no_backups = browser(&db, &server, u.id).await;
    no_backups
        .get(&format!("{path}/{detail_chat}"))
        .await
        .expect(200);
    no_backups
        .get(&format!("{path}/{logs_chat}"))
        .await
        .expect(200);
    no_backups
        .get(&format!("{path}/{backups_chat}"))
        .await
        .expect(404);

    let logs_only = role(&admin, org, "Logs only", &["member:read", "log:read"]).await;
    let u = member("logs-only@example.com").await;
    grant(u.id, org_scope, logs_only).await;
    let logs_only = browser(&db, &server, u.id).await;
    logs_only
        .get(&format!("{path}/{logs_chat}"))
        .await
        .expect(404);

    let browse = role(&admin, org, "Browse", &["org:read", "member:read"]).await;
    let u = member("production-only@example.com").await;
    grant(u.id, org_scope, browse).await;
    grant(
        u.id,
        Scope::Environment {
            org_id,
            project_id,
            environment_id: production,
        },
        BuiltinRole::Viewer.id(),
    )
    .await;
    let production_only = browser(&db, &server, u.id).await;
    production_only
        .get(&format!("{path}/{detail_chat}"))
        .await
        .expect(200);
    production_only
        .get(&format!("{path}/{projects_chat}"))
        .await
        .expect(404);

    // Access revoked while a batch of tool calls runs: the next call sees
    // it, and nothing more goes to the provider or is stored. The first
    // call is held inside its log query by a table lock while access changes.
    let deployment = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state)
         SELECT $1, org_id, project_id, environment_id, id, $2, 1, 'deploy', 'failed' FROM resources WHERE id = $3",
    )
    .bind(deployment)
    .bind(server_id)
    .bind(resource)
    .execute(&db.pool)
    .await
    .unwrap();
    let with_logs = role(
        &admin,
        org,
        "With logs",
        &[
            "org:read",
            "member:read",
            "project:read",
            "resource:read",
            "log:read",
        ],
    )
    .await;
    let without_logs = role(
        &admin,
        org,
        "Without logs",
        &["org:read", "member:read", "project:read", "resource:read"],
    )
    .await;
    let u = member("logger@example.com").await;
    let membership = grant(u.id, org_scope, with_logs).await;
    let logger = browser(&db, &server, u.id).await;
    logger.put(SETTINGS, settings.clone()).await.expect(200);
    let before = seen.lock().unwrap().len();
    let mut lock = db.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE deployment_logs IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let sending = tokio::spawn(ask(&logger, format!("batch {deployment} {resource}")));
    let blocked = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            assert!(
                !sending.is_finished(),
                "the send ended before its log query blocked"
            );
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                 AND wait_event_type = 'Lock' AND query ILIKE '%deployment_logs%'",
            )
            .fetch_one(&db.pool)
            .await
            .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        blocked.is_ok(),
        "the log query never blocked on the table lock"
    );
    tenancy::delete_membership(&db.pool, membership)
        .await
        .unwrap();
    grant(u.id, org_scope, without_logs).await;
    lock.rollback().await.unwrap();
    sending.await.unwrap().expect(403);
    assert_eq!(
        seen.lock().unwrap().len() - before,
        1,
        "tool results reached the provider"
    );
    let chats = logger.get(&path).await.expect(200)["chats"].clone();
    assert!(
        !chats.as_array().unwrap().iter().any(|c| c["mine"] == true),
        "{chats}"
    );

    // Budgets: at most 16 call envelopes per answer, 96 KiB of results.
    let forty = ask(&admin, "calls40".into()).await.expect(200);
    assert_eq!(tools_of(&forty).len(), 16);
    {
        let bodies = seen.lock().unwrap();
        let follow_up = bodies.last().unwrap();
        assert_eq!(tool_messages(follow_up).len(), 16);
        let echoed = follow_up["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|m| m["role"] == "assistant")
            .unwrap();
        assert_eq!(echoed["tool_calls"].as_array().unwrap().len(), 16);
    }
    for i in 0..120 {
        let name = format!("worker-with-a-rather-long-descriptive-name-{i:03}");
        sqlx::query(
            "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
             VALUES ($1, $2, $3, $4, 'app', $5, $5, '{}')",
        )
        .bind(Uuid::now_v7())
        .bind(org)
        .bind(project_id.as_uuid())
        .bind(production.as_uuid())
        .bind(&name)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let big = ask(&admin, "big".into()).await.expect(200);
    assert_eq!(tools_of(&big).len(), 8);
    {
        let bodies = seen.lock().unwrap();
        let sent = tool_messages(bodies.last().unwrap());
        let total: usize = sent.iter().map(String::len).sum();
        assert!(total <= 96 * 1024, "{total} bytes of tool output");
        assert!(
            sent.iter().any(|m| m.contains("budget")),
            "no call hit the budget"
        );
    }
    let trace_bytes: usize = tools_of(&big)
        .iter()
        .map(|t| t["result"].as_str().unwrap().len() + t["arguments"].as_str().unwrap().len())
        .sum();
    assert!(trace_bytes <= 64 * 1024, "{trace_bytes} bytes of trace");

    // After tools ran, a provider error is an error (no retry without tools).
    let before = seen.lock().unwrap().len();
    ask(&admin, "fail-late".into()).await.expect(503);
    assert_eq!(seen.lock().unwrap().len() - before, 2);

    provider.abort();
    server.shutdown().await;
}

/// `ReadScope` as releases up to 1.4.4 read and write it, with their check.
#[derive(serde::Serialize, serde::Deserialize)]
struct OldScope {
    resources: std::collections::HashSet<kubeify_core::authz::Target>,
    servers: bool,
}

fn old_allowed(scope: &OldScope, actor: &kubeify_core::authz::Actor, org: OrgId) -> bool {
    use kubeify_core::authz::{self, Permission};
    actor.is_member_of(org)
        && (!scope.servers || authz::authorize_pool_read(actor).is_ok())
        && scope.resources.iter().all(|target| {
            target.org_id() == org
                && authz::visible(actor, target)
                && authz::authorize(actor, Permission::ResourceRead, target).is_ok()
        })
}

async fn actor_of(db: &TestDatabase, user: UserId) -> kubeify_core::authz::Actor {
    let (admin, grants) = tenancy::live_principal(&db.pool, user, None, None)
        .await
        .unwrap()
        .unwrap();
    kubeify_core::authz::Actor::new(
        kubeify_core::authz::Identity::User { user_id: user },
        admin,
        grants,
    )
}

async fn stored_scope(db: &TestDatabase, chat: &str) -> Value {
    sqlx::query_scalar("SELECT read_scope FROM ai_chats WHERE id = $1::uuid")
        .bind(chat)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn chat_mixed_versions_logs_backups_and_retries() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let org_id = OrgId::from_uuid(org);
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
    admin.put(SETTINGS, settings.clone()).await.expect(200);
    let ask = |b: &Browser, text: String| {
        let b = b.clone();
        let path = path.clone();
        async move { b.post(&path, json!({ "content": text })).await }
    };
    let grant = |user: UserId, scope: Scope, role: kubeify_core::RoleId| {
        let pool = db.pool.clone();
        async move {
            tenancy::create_membership(&pool, user, &scope, role, Some(owner.id))
                .await
                .unwrap()
        }
    };

    let server_id = Uuid::now_v7();
    sqlx::query("INSERT INTO servers (id, name, status) VALUES ($1, 'fra-1', 'online')")
        .bind(server_id)
        .execute(&db.pool)
        .await
        .unwrap();
    let project = admin
        .post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name":"Shop","environments":["production"]}),
        )
        .await
        .expect(201);
    let project_id: ProjectId = serde_json::from_value(project["project"]["id"].clone()).unwrap();
    let production: EnvironmentId =
        serde_json::from_value(project["environments"][0]["id"].clone()).unwrap();
    let mut ids = Vec::new();
    for (name, kind) in [
        ("api", "app"),
        ("orders", "database"),
        ("events", "database"),
    ] {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
             VALUES ($1, $2, $3, $4, $5, $6, $6, '{}', $7)",
        )
        .bind(id)
        .bind(org)
        .bind(project_id.as_uuid())
        .bind(production.as_uuid())
        .bind(kind)
        .bind(name)
        .bind(server_id)
        .execute(&db.pool)
        .await
        .unwrap();
        ids.push(id);
    }
    let (api, orders, events) = (ids[0], ids[1], ids[2]);

    // 1. Mixed versions. A pool reader (server:read in another org) with
    // no log access in this one: 1.4.4's own check refuses the sealed
    // log transcript, and so does this release, also after an old writer.
    let logs = ask(
        &admin,
        format!("tool get_resource_logs {}", json!({"resource_id":api})),
    )
    .await
    .expect(200);
    let logs_chat = logs["chat"]["id"].as_str().unwrap().to_owned();
    let detail = ask(
        &admin,
        format!("tool get_resource {}", json!({"resource_id":api})),
    )
    .await
    .expect(200);
    let detail_chat = detail["chat"]["id"].as_str().unwrap().to_owned();
    let browse = admin
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name":"Browse","permissions":["org:read","member:read"]}),
        )
        .await
        .expect(201);
    let browse: kubeify_core::RoleId = serde_json::from_value(browse["id"].clone()).unwrap();
    let second = admin
        .post("/api/v1/orgs", json!({"name":"Second"}))
        .await
        .expect(201);
    let second_org = OrgId::from_uuid(second["id"].as_str().unwrap().parse().unwrap());
    let pool_reader = common::user(&db, "pool-reader@example.com").await;
    grant(pool_reader.id, Scope::Org { org_id }, browse).await;
    grant(
        pool_reader.id,
        Scope::Org { org_id: second_org },
        BuiltinRole::Viewer.id(),
    )
    .await;
    let viewer = common::user(&db, "viewer3@example.com").await;
    grant(viewer.id, Scope::Org { org_id }, BuiltinRole::Viewer.id()).await;
    let reader_actor = actor_of(&db, pool_reader.id).await;
    assert!(kubeify_core::authz::authorize_pool_read(&reader_actor).is_ok());
    let sealed: OldScope = serde_json::from_value(stored_scope(&db, &logs_chat).await).unwrap();
    assert!(
        !old_allowed(&sealed, &reader_actor, org_id),
        "1.4.4 would show the logs"
    );
    assert!(!old_allowed(
        &sealed,
        &actor_of(&db, owner.id).await,
        org_id
    ));
    let plain: OldScope = serde_json::from_value(stored_scope(&db, &detail_chat).await).unwrap();
    assert!(old_allowed(&plain, &actor_of(&db, viewer.id).await, org_id));
    let pool_reader = browser(&db, &server, pool_reader.id).await;
    let viewer = browser(&db, &server, viewer.id).await;
    pool_reader
        .get(&format!("{path}/{logs_chat}"))
        .await
        .expect(404);
    assert!(
        !pool_reader
            .get(&path)
            .await
            .expect(200)
            .to_string()
            .contains(&logs_chat)
    );
    viewer.get(&format!("{path}/{logs_chat}")).await.expect(200);
    // An old writer's round trip (which 1.4.4 cannot even reach for a
    // sealed scope) leaves it unreadable for everyone, list included.
    for (chat, scope) in [(&logs_chat, &sealed), (&detail_chat, &plain)] {
        sqlx::query("UPDATE ai_chats SET read_scope = $2 WHERE id = $1::uuid")
            .bind(chat)
            .bind(serde_json::to_value(scope).unwrap())
            .execute(&db.pool)
            .await
            .unwrap();
    }
    admin.get(&format!("{path}/{logs_chat}")).await.expect(404);
    viewer.get(&format!("{path}/{logs_chat}")).await.expect(404);
    assert!(
        !admin
            .get(&path)
            .await
            .expect(200)
            .to_string()
            .contains(&logs_chat)
    );
    // A resources-only chat written back by 1.4.4 is not over-locked.
    viewer
        .get(&format!("{path}/{detail_chat}"))
        .await
        .expect(200);
    assert!(
        viewer
            .get(&path)
            .await
            .expect(200)
            .to_string()
            .contains(&detail_chat)
    );

    // An empty domain list still says the resource exists: it is recorded.
    let no_domains = ask(
        &admin,
        format!("tool list_domains {}", json!({"resource_id":events})),
    )
    .await
    .expect(200);
    assert_eq!(tools_of(&no_domains)[0]["status"], "ok", "{no_domains}");
    let no_domains_chat = no_domains["chat"]["id"].as_str().unwrap().to_owned();
    let watcher = common::user(&db, "watcher@example.com").await;
    let watching = grant(watcher.id, Scope::Org { org_id }, BuiltinRole::Viewer.id()).await;
    let watcher_id = watcher.id;
    let watcher = browser(&db, &server, watcher.id).await;
    watcher
        .get(&format!("{path}/{no_domains_chat}"))
        .await
        .expect(200);
    tenancy::delete_membership(&db.pool, watching)
        .await
        .unwrap();
    grant(watcher_id, Scope::Org { org_id }, browse).await;
    watcher
        .get(&format!("{path}/{no_domains_chat}"))
        .await
        .expect(404);
    assert!(
        !watcher
            .get(&path)
            .await
            .expect(200)
            .to_string()
            .contains(&no_domains_chat)
    );

    // A backup reader who cannot see projects: backups and attention answer
    // without the items they could not record (no false "access changed").
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger, source_kind, status, dir, finished_at)
         VALUES ($1, $2, $3, $4, $5, 'api', 'manual', 'volume', 'failed', 'f', now())",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(api)
    .execute(&db.pool)
    .await
    .unwrap();
    let backup_role = admin
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name":"Backup reader","permissions":["org:read","member:read","backup:read"]}),
        )
        .await
        .expect(201);
    let backup_reader = common::user(&db, "backup-reader@example.com").await;
    grant(
        backup_reader.id,
        Scope::Org { org_id },
        serde_json::from_value(backup_role["id"].clone()).unwrap(),
    )
    .await;
    let backup_reader = browser(&db, &server, backup_reader.id).await;
    backup_reader
        .put(SETTINGS, settings.clone())
        .await
        .expect(200);
    for tool in ["list_backups", "list_attention"] {
        let reply = ask(&backup_reader, format!("tool {tool} {{}}"))
            .await
            .expect(200);
        let trace = tools_of(&reply);
        assert_eq!(trace[0]["status"], "ok", "{tool}: {reply}");
        let result: Value = serde_json::from_str(trace[0]["result"].as_str().unwrap()).unwrap();
        if tool == "list_backups" {
            assert_eq!(result["schedules"], json!([]), "{result}");
            assert_eq!(result["recent_backups"], json!([]), "{result}");
        } else {
            assert_eq!(result["items"], json!([]), "{result}");
        }
    }

    // 2 and 4. A visible log-only reader gets lines, not deployment
    // metadata; the tail keeps the newest (escaped) lines and says so.
    let deployment = Uuid::now_v7();
    let short = Uuid::now_v7();
    for (id, n, number) in [(deployment, 12_000, 7), (short, 3, 8)] {
        sqlx::query(
            "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state)
             SELECT $1, org_id, project_id, environment_id, id, $2, $4, 'deploy', 'failed' FROM resources WHERE id = $3",
        )
        .bind(id)
        .bind(server_id)
        .bind(api)
        .bind(number)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployment_logs (deployment_id, seq, stream, line)
             SELECT $1, i, 'stdout',
                    CASE WHEN i = $2 THEN '{\"level\":\"error\",\"msg\":\"FINAL-ERROR-LINE\"}'
                         ELSE '{\"level\":\"info\",\"msg\":\"' || repeat('\"', 60) || '\",\"n\":' || i || '}' END
             FROM generate_series(1, $2) AS i",
        )
        .bind(id)
        .bind(n)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let log_role = admin
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name":"Log reader","permissions":["member:read","project:read","log:read"]}),
        )
        .await
        .expect(201);
    let log_reader = common::user(&db, "log-reader@example.com").await;
    grant(
        log_reader.id,
        Scope::Org { org_id },
        serde_json::from_value(log_role["id"].clone()).unwrap(),
    )
    .await;
    let log_reader = browser(&db, &server, log_reader.id).await;
    log_reader.put(SETTINGS, settings.clone()).await.expect(200);
    let tail = ask(
        &log_reader,
        format!(
            "tool get_deployment_log {}",
            json!({"deployment_id":deployment,"lines":200})
        ),
    )
    .await
    .expect(200);
    let trace = tools_of(&tail);
    assert_eq!(trace[0]["status"], "ok", "{tail}");
    let result: Value = serde_json::from_str(trace[0]["result"].as_str().unwrap()).unwrap();
    assert!(
        result.get("number").is_none() && result.get("state").is_none(),
        "{result}"
    );
    assert_eq!(result["truncated"], true);
    assert!(
        result["log"]
            .as_str()
            .unwrap()
            .ends_with("FINAL-ERROR-LINE\"}")
    );
    let sent = tool_messages(seen.lock().unwrap().last().unwrap());
    let to_model: Value = serde_json::from_str(&sent[0]).expect("valid JSON for the model");
    assert!(
        to_model["log"]
            .as_str()
            .unwrap()
            .contains("FINAL-ERROR-LINE")
    );
    assert!(sent[0].len() <= 16 * 1024);
    let whole = ask(
        &log_reader,
        format!(
            "tool get_deployment_log {}",
            json!({"deployment_id":short,"lines":200})
        ),
    )
    .await
    .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&whole)[0]["result"].as_str().unwrap()).unwrap();
    assert_eq!(result["truncated"], false, "{result}");
    assert_eq!(result["log"].as_str().unwrap().lines().count(), 3);

    // 3. A key with quotes and a backslash is redacted in every stored field.
    let odd_key = "esc\"aped\\key-0123";
    let mut odd = settings.clone();
    odd["api_key"] = json!(odd_key);
    let keyholder = common::user(&db, "keyholder@example.com").await;
    grant(
        keyholder.id,
        Scope::Org { org_id },
        BuiltinRole::Viewer.id(),
    )
    .await;
    let keyholder = browser(&db, &server, keyholder.id).await;
    keyholder.put(SETTINGS, odd).await.expect(200);
    let leak = ask(&keyholder, "leak".into()).await.expect(200);
    let text = leak.to_string();
    let escaped = serde_json::to_string(odd_key).unwrap();
    assert!(!text.contains(&escaped[1..escaped.len() - 1]), "{text}");
    for field in [
        leak["messages"][1]["content"].as_str().unwrap(),
        leak["messages"][1]["thinking"].as_str().unwrap(),
        tools_of(&leak)[0]["arguments"].as_str().unwrap(),
        tools_of(&leak)[0]["result"].as_str().unwrap(),
    ] {
        assert!(
            !field.contains(odd_key) && !field.contains("esc"),
            "{field}"
        );
    }
    assert!(
        tools_of(&leak)[0]["arguments"]
            .as_str()
            .unwrap()
            .contains("[redacted]")
    );

    // 5. One resource's backups come from its own pages, not the org's newest.
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger, source_kind, engine, status, dir, created_at, finished_at)
         VALUES ($1, $2, $3, $4, $5, 'orders', 'manual', 'database', 'postgres', 'succeeded', 'old', now() - interval '30 days', now() - interval '30 days')",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(orders)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger, source_kind, engine, status, dir, created_at, finished_at)
         SELECT gen_random_uuid(), $1, $2, $3, $4, 'events', 'manual', 'database', 'postgres', 'succeeded', 'n' || i, now() - i * interval '1 minute', now()
         FROM generate_series(1, 120) AS i",
    )
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(events)
    .execute(&db.pool)
    .await
    .unwrap();
    let backups = ask(
        &admin,
        format!("tool list_backups {}", json!({"resource_id":orders})),
    )
    .await
    .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&backups)[0]["result"].as_str().unwrap()).unwrap();
    let recent = result["recent_backups"].as_array().unwrap();
    assert_eq!(recent.len(), 1, "{result}");
    assert_eq!(recent[0]["resource_name"], "orders");
    let other_org = ask(
        &admin,
        format!(
            "tool list_backups {}",
            json!({"resource_id":Uuid::now_v7()})
        ),
    )
    .await
    .expect(200);
    assert_eq!(tools_of(&other_org)[0]["status"], "refused");

    // Item: org backup history follows the cursor past runs this reader
    // cannot see (60 newer ones in a hidden project) to the readable ones.
    let hidden = admin
        .post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name":"Hidden","environments":["production"]}),
        )
        .await
        .expect(201);
    let hidden_db = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2, $3::uuid, $4::uuid, 'database', 'hidden-db', 'hidden-db', '{}')",
    )
    .bind(hidden_db)
    .bind(org)
    .bind(hidden["project"]["id"].as_str().unwrap())
    .bind(hidden["environments"][0]["id"].as_str().unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger, source_kind, engine, status, dir, created_at, finished_at)
         SELECT gen_random_uuid(), $1, $2::uuid, $3::uuid, $4, 'hidden-db', 'manual', 'database', 'postgres', 'succeeded', 'h' || i, now() + i * interval '1 second', now()
         FROM generate_series(1, 60) AS i",
    )
    .bind(org)
    .bind(hidden["project"]["id"].as_str().unwrap())
    .bind(hidden["environments"][0]["id"].as_str().unwrap())
    .bind(hidden_db)
    .execute(&db.pool)
    .await
    .unwrap();
    let shop_reader = common::user(&db, "shop-reader@example.com").await;
    grant(shop_reader.id, Scope::Org { org_id }, browse).await;
    grant(
        shop_reader.id,
        Scope::Environment {
            org_id,
            project_id,
            environment_id: production,
        },
        BuiltinRole::Viewer.id(),
    )
    .await;
    let shop_reader = browser(&db, &server, shop_reader.id).await;
    shop_reader
        .put(SETTINGS, settings.clone())
        .await
        .expect(200);
    let history = ask(&shop_reader, "tool list_backups {}".into())
        .await
        .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&history)[0]["result"].as_str().unwrap()).unwrap();
    let names: Vec<&str> = result["recent_backups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["resource_name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 20, "{result}");
    assert!(
        !names.contains(&"hidden-db") && names.contains(&"events"),
        "{names:?}"
    );
    // Far more than 20 readable runs exist: the answer says it is not all.
    assert_eq!(result["truncated"], true);

    // Exactly 21 runs of one resource: 20 returned, and truncated.
    let many = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2, $3, $4, 'database', 'many-runs', 'many-runs', '{}')",
    )
    .bind(many)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, trigger, source_kind, engine, status, dir, created_at, finished_at)
         SELECT gen_random_uuid(), $1, $2, $3, $4, 'many-runs', 'manual', 'database', 'postgres', 'succeeded', 'm' || i, now() - make_interval(days => 60 + i), now()
         FROM generate_series(1, 21) AS i",
    )
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(many)
    .execute(&db.pool)
    .await
    .unwrap();
    let runs = ask(
        &admin,
        format!("tool list_backups {}", json!({"resource_id":many})),
    )
    .await
    .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&runs)[0]["result"].as_str().unwrap()).unwrap();
    assert_eq!(
        result["recent_backups"].as_array().unwrap().len(),
        20,
        "{result}"
    );
    assert_eq!(result["truncated"], true, "{result}");

    // Item: a refusal after authorization (an invalid level, a cron's
    // backups) still records what the answer revealed.
    let cron = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec)
         VALUES ($1, $2, $3, $4, 'cron', 'nightly', 'nightly', '{}')",
    )
    .bind(cron)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    let bad_level = ask(
        &admin,
        format!(
            "tool get_resource_logs {}",
            json!({"resource_id":api,"level":"bogus"})
        ),
    )
    .await
    .expect(200);
    let cron_backups = ask(
        &admin,
        format!("tool list_backups {}", json!({"resource_id":cron})),
    )
    .await
    .expect(200);
    for reply in [&bad_level, &cron_backups] {
        assert_eq!(tools_of(reply)[0]["status"], "refused", "{reply}");
    }
    let onlooker = common::user(&db, "onlooker@example.com").await;
    let looking = grant(onlooker.id, Scope::Org { org_id }, BuiltinRole::Viewer.id()).await;
    let onlooker_id = onlooker.id;
    let onlooker = browser(&db, &server, onlooker.id).await;
    let refusal_chats: Vec<String> = [&bad_level, &cron_backups]
        .iter()
        .map(|r| r["chat"]["id"].as_str().unwrap().to_owned())
        .collect();
    for chat in &refusal_chats {
        onlooker.get(&format!("{path}/{chat}")).await.expect(200);
    }
    tenancy::delete_membership(&db.pool, looking).await.unwrap();
    grant(onlooker_id, Scope::Org { org_id }, browse).await;
    for chat in &refusal_chats {
        onlooker.get(&format!("{path}/{chat}")).await.expect(404);
    }

    // Item: build and compose secrets printed in logs never reach the
    // model or the trace, also in lines stored before the scrubber knew them.
    let mut bundle = kubeify_server::deploy::snapshot::SecretBundle::default();
    bundle
        .build_env
        .insert("NPM_TOKEN".into(), "build-secret-zz9-npm".into());
    bundle.build_secret.push("NPM_TOKEN".into());
    let mut service = kubeify_server::deploy::snapshot::ServiceEnv::default();
    service
        .env
        .insert("DB_PASSWORD".into(), "compose-secret-zz9-db".into());
    service.secret_env.push("DB_PASSWORD".into());
    bundle.services.insert("web".into(), service);
    let sealed_bundle = kubeify_server::deploy::snapshot::seal_bundle(
        &server.state().keyring,
        org_id,
        kubeify_core::ResourceId::from_uuid(api),
        &bundle,
    )
    .await
    .unwrap();
    let release = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state, secrets_ciphertext)
         SELECT $1, org_id, project_id, environment_id, id, $2, 9, 'deploy', 'succeeded', $3 FROM resources WHERE id = $4",
    )
    .bind(release)
    .bind(server_id)
    .bind(&sealed_bundle)
    .bind(api)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2")
        .bind(release)
        .bind(api)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO deployment_logs (deployment_id, seq, stream, line) VALUES
         ($1, 1, 'stdout', 'npm token build-secret-zz9-npm'),
         ($1, 2, 'stdout', 'db password compose-secret-zz9-db')",
    )
    .bind(release)
    .execute(&db.pool)
    .await
    .unwrap();
    let mut conn = db.pool.acquire().await.unwrap();
    // Today's partition, and yesterday's for lines written just after midnight.
    let today = time::OffsetDateTime::now_utc().date();
    for day in [today, today.previous_day().unwrap()] {
        kubeify_db::ops::ensure_log_partition(&mut conn, day)
            .await
            .unwrap();
    }
    drop(conn);
    sqlx::query(
        "INSERT INTO log_lines (at, resource_id, server_id, container, replica, deployment_id, stream, line)
         VALUES (now(), $1, $2, 'api-0', 0, $3, 1, 'connecting with compose-secret-zz9-db'),
                (now(), $1, $2, 'api-0', 0, $3, 2, 'auth build-secret-zz9-npm')",
    )
    .bind(api)
    .bind(server_id)
    .bind(release)
    .execute(&db.pool)
    .await
    .unwrap();
    let before = seen.lock().unwrap().len();
    let mut replies = Vec::new();
    for args in [
        format!(
            "tool get_deployment_log {}",
            json!({"deployment_id":release})
        ),
        format!("tool get_resource_logs {}", json!({"resource_id":api})),
    ] {
        let reply = ask(&admin, args).await.expect(200);
        assert_eq!(tools_of(&reply)[0]["status"], "ok", "{reply}");
        assert!(
            tools_of(&reply)[0]["result"]
                .as_str()
                .unwrap()
                .contains("[redacted]"),
            "{reply}"
        );
        replies.push(reply);
    }
    let sent = format!("{:?}", &seen.lock().unwrap()[before..]);
    let stored = format!("{replies:?}");
    for text in [&sent, &stored] {
        assert!(!text.contains("zz9"), "a build or compose secret leaked");
    }

    // Item: lines from more releases than one call masks, and from a
    // release whose snapshot cannot be opened, never go out unmasked.
    let multi = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'multi', 'multi', '{}', $5)",
    )
    .bind(multi)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let mut last_release = Uuid::nil();
    for i in 1..=9 {
        let mut bundle = kubeify_server::deploy::snapshot::SecretBundle::default();
        bundle
            .env
            .insert("TOKEN".into(), format!("nine-secret-{i}-xq"));
        bundle.secret_env.push("TOKEN".into());
        let sealed = kubeify_server::deploy::snapshot::seal_bundle(
            &server.state().keyring,
            org_id,
            kubeify_core::ResourceId::from_uuid(multi),
            &bundle,
        )
        .await
        .unwrap();
        last_release = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state, secrets_ciphertext)
             SELECT $1, org_id, project_id, environment_id, id, $2, $3, 'deploy', 'succeeded', $4 FROM resources WHERE id = $5",
        )
        .bind(last_release)
        .bind(server_id)
        .bind(i)
        .bind(&sealed)
        .bind(multi)
        .execute(&db.pool)
        .await
        .unwrap();
        // An old line, stored before the scrubber knew this secret.
        sqlx::query(
            "INSERT INTO log_lines (at, resource_id, server_id, container, replica, deployment_id, stream, line)
             VALUES (now() - make_interval(mins => 20 - $1), $2, $3, 'multi-0', 0, $4, 1, 'token nine-secret-' || $1 || '-xq')",
        )
        .bind(i)
        .bind(multi)
        .bind(server_id)
        .bind(last_release)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2")
        .bind(last_release)
        .bind(multi)
        .execute(&db.pool)
        .await
        .unwrap();
    let before = seen.lock().unwrap().len();
    let nine = ask(
        &admin,
        format!("tool get_resource_logs {}", json!({"resource_id":multi})),
    )
    .await
    .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&nine)[0]["result"].as_str().unwrap()).unwrap();
    assert_eq!(result["truncated"], true, "{result}");
    assert_eq!(result["omitted_lines"], 1, "{result}");
    assert_eq!(
        result["log"]
            .as_str()
            .unwrap()
            .matches("[redacted]")
            .count(),
        8
    );
    let nine_chat = nine["chat"]["id"].as_str().unwrap().to_owned();
    let stored = admin.get(&format!("{path}/{nine_chat}")).await.expect(200);
    let sent = format!("{:?}", &seen.lock().unwrap()[before..]);
    for text in [&sent, &stored.to_string()] {
        assert!(!text.contains("-xq"), "a release secret went out unmasked");
    }

    // A model-chosen search runs on masked text: a piece of a secret finds
    // nothing, visible text still matches.
    for (search, hits) in [("nine-secret", 0), ("TOKEN", 8)] {
        let found = ask(
            &admin,
            format!(
                "tool get_resource_logs {}",
                json!({"resource_id":multi,"search":search})
            ),
        )
        .await
        .expect(200);
        let result: Value =
            serde_json::from_str(tools_of(&found)[0]["result"].as_str().unwrap()).unwrap();
        let log = result["log"].as_str().unwrap();
        assert_eq!(
            log.lines().filter(|l| !l.is_empty()).count(),
            hits,
            "{search}: {result}"
        );
        assert!(!found.to_string().contains("-xq"));
    }

    // A search that fills `lines` with matches left in the page says so.
    let one = ask(
        &admin,
        format!(
            "tool get_resource_logs {}",
            json!({"resource_id":multi,"search":"token","lines":1})
        ),
    )
    .await
    .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&one)[0]["result"].as_str().unwrap()).unwrap();
    assert_eq!(
        result["log"].as_str().unwrap().lines().count(),
        1,
        "{result}"
    );
    assert_eq!(result["truncated"], true, "{result}");

    // A secret file printed a line at a time: short lines are masked too.
    let files = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'files', 'files', '{}', $5)",
    )
    .bind(files)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let mut bundle = kubeify_server::deploy::snapshot::SecretBundle::default();
    bundle
        .files
        .push(kubeify_server::deploy::snapshot::BundleFile {
            path: "/run/secrets/codes".into(),
            content: b"q7z9k1\nm4w8p2\n".to_vec(),
            mode: 0o400,
            uid: 0,
            gid: 0,
            secret: true,
        });
    let sealed = kubeify_server::deploy::snapshot::seal_bundle(
        &server.state().keyring,
        org_id,
        kubeify_core::ResourceId::from_uuid(files),
        &bundle,
    )
    .await
    .unwrap();
    let files_release = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state, secrets_ciphertext)
         SELECT $1, org_id, project_id, environment_id, id, $2, 1, 'deploy', 'succeeded', $3 FROM resources WHERE id = $4",
    )
    .bind(files_release)
    .bind(server_id)
    .bind(&sealed)
    .bind(files)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2")
        .bind(files_release)
        .bind(files)
        .execute(&db.pool)
        .await
        .unwrap();
    for (seq, line) in [(1, "q7z9k1"), (2, "m4w8p2")] {
        sqlx::query(
            "INSERT INTO log_lines (at, resource_id, server_id, container, replica, deployment_id, stream, line)
             VALUES (now(), $1, $2, 'files-0', 0, $3, 1, $4)",
        )
        .bind(files)
        .bind(server_id)
        .bind(files_release)
        .bind(line)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployment_logs (deployment_id, seq, stream, line) VALUES ($1, $2, 'stdout', $3)",
        )
        .bind(files_release)
        .bind(seq)
        .bind(line)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let before = seen.lock().unwrap().len();
    let mut stored = String::new();
    for args in [
        format!("tool get_resource_logs {}", json!({"resource_id":files})),
        format!(
            "tool get_deployment_log {}",
            json!({"deployment_id":files_release})
        ),
    ] {
        let reply = ask(&admin, args).await.expect(200);
        assert_eq!(tools_of(&reply)[0]["status"], "ok", "{reply}");
        let chat = reply["chat"]["id"].as_str().unwrap().to_owned();
        stored.push_str(
            &admin
                .get(&format!("{path}/{chat}"))
                .await
                .expect(200)
                .to_string(),
        );
    }
    let sent = format!("{:?}", &seen.lock().unwrap()[before..]);
    for text in [&sent, &stored] {
        assert!(
            !text.contains("q7z9k1") && !text.contains("m4w8p2"),
            "a short line of a secret file went out"
        );
    }

    // A compose build seals its snapshot again (with interpolated service
    // secrets) under the same release: the cached earlier set is not used.
    let stack = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'stack', 'stack', '{}', $5)",
    )
    .bind(stack)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let seal = |bundle: kubeify_server::deploy::snapshot::SecretBundle| {
        let keyring = server.state().keyring.clone();
        async move {
            kubeify_server::deploy::snapshot::seal_bundle(
                &keyring,
                org_id,
                kubeify_core::ResourceId::from_uuid(stack),
                &bundle,
            )
            .await
            .unwrap()
        }
    };
    // Before the build: two 3-byte parts, each too short to mask.
    let mut early = kubeify_server::deploy::snapshot::SecretBundle::default();
    for (k, v) in [("A_PART", "q1w"), ("B_PART", "e2r")] {
        early.env.insert(k.into(), v.into());
        early.secret_env.push(k.into());
    }
    let stack_release = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state, secrets_ciphertext)
         SELECT $1, org_id, project_id, environment_id, id, $2, 1, 'deploy', 'building', $3 FROM resources WHERE id = $4",
    )
    .bind(stack_release)
    .bind(server_id)
    .bind(seal(early.clone()).await)
    .bind(stack)
    .execute(&db.pool)
    .await
    .unwrap();
    let release_id = kubeify_core::DeploymentId::from_uuid(stack_release);
    let keyring = server.state().keyring.clone();
    // Warm the cache (as reading the log during the build does).
    let warm = kubeify_server::ops::logs::release_secrets(&db.pool, &keyring, release_id).await;
    assert!(!warm.values().iter().any(|s| s == "q1we2r"));
    // A second batch for the same snapshot reuses the prepared set (its
    // automaton is not built again).
    let again = kubeify_server::ops::logs::release_secrets(&db.pool, &keyring, release_id).await;
    assert!(std::sync::Arc::ptr_eq(&warm, &again));
    let mut built = early.clone();
    let mut service = kubeify_server::deploy::snapshot::ServiceEnv::default();
    service.env.insert("TOKEN".into(), "q1we2r".into());
    service.secret_env.push("TOKEN".into());
    built.services.insert("web".into(), service);
    sqlx::query(
        "UPDATE deployments SET secrets_ciphertext = $1, state = 'succeeded' WHERE id = $2",
    )
    .bind(seal(built).await)
    .bind(stack_release)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2")
        .bind(stack_release)
        .bind(stack)
        .execute(&db.pool)
        .await
        .unwrap();
    // What ingestion scrubs with now.
    let fresh = kubeify_server::ops::logs::release_secrets(&db.pool, &keyring, release_id).await;
    assert!(!std::sync::Arc::ptr_eq(&warm, &fresh));
    assert_eq!(
        kubeify_core::ops::logs::scrub("token q1we2r", &fresh),
        "token [redacted]"
    );
    sqlx::query("INSERT INTO deployment_logs (deployment_id, seq, stream, line) VALUES ($1, 1, 'stdout', 'token q1we2r')")
        .bind(stack_release)
        .execute(&db.pool)
        .await
        .unwrap();
    let before = seen.lock().unwrap().len();
    let reply = ask(
        &admin,
        format!(
            "tool get_deployment_log {}",
            json!({"deployment_id":stack_release})
        ),
    )
    .await
    .expect(200);
    assert_eq!(tools_of(&reply)[0]["status"], "ok", "{reply}");
    let chat = reply["chat"]["id"].as_str().unwrap().to_owned();
    let stored = admin
        .get(&format!("{path}/{chat}"))
        .await
        .expect(200)
        .to_string();
    let sent = format!("{:?}", &seen.lock().unwrap()[before..]);
    for text in [&sent, &stored] {
        assert!(
            !text.contains("q1we2r"),
            "the resealed compose secret went out"
        );
    }

    // A tool that takes no arguments refuses an invented one.
    let invented = ask(&admin, "tool list_projects {\"filter\":\"shop\"}".into())
        .await
        .expect(200);
    assert_eq!(tools_of(&invented)[0]["status"], "refused", "{invented}");

    // Build settings as stored: the build server, and the Dockerfile builder
    // an omitted one means.
    let built_app = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'built', 'built', $5, $6)",
    )
    .bind(built_app)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(json!({
        "source": {"type":"git","url":"https://github.com/acme/api.git"},
        "build": {"server_id": server_id, "cache_mb": 512}
    }))
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    let detail = ask(
        &admin,
        format!("tool get_resource {}", json!({"resource_id":built_app})),
    )
    .await
    .expect(200);
    let result: Value =
        serde_json::from_str(tools_of(&detail)[0]["result"].as_str().unwrap()).unwrap();
    assert_eq!(result["source"]["builder"], "dockerfile", "{result}");
    assert_eq!(result["build"]["server_id"], json!(server_id), "{result}");
    assert_eq!(result["build"]["cache_mb"], 512, "{result}");

    // Lines without a release (none of Kubeify's containers lack one) are
    // left out: an old line could hold a rotated secret, and with no
    // current release nothing would mask it.
    let orphan = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'orphan', 'orphan', '{}', $5)",
    )
    .bind(orphan)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    for (resource, line) in [
        (orphan, "orphan rotated-secret-nq"),
        (multi, "old rotated-secret-nq"),
    ] {
        sqlx::query(
            "INSERT INTO log_lines (at, resource_id, server_id, container, replica, deployment_id, stream, line)
             VALUES (now(), $1, $2, 'c-0', 0, NULL, 1, $3)",
        )
        .bind(resource)
        .bind(server_id)
        .bind(line)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let before = seen.lock().unwrap().len();
    let mut stored = String::new();
    for resource in [orphan, multi] {
        let reply = ask(
            &admin,
            format!("tool get_resource_logs {}", json!({"resource_id":resource})),
        )
        .await
        .expect(200);
        let result: Value =
            serde_json::from_str(tools_of(&reply)[0]["result"].as_str().unwrap()).unwrap();
        assert!(result["omitted_lines"].as_u64().unwrap() >= 1, "{result}");
        assert_eq!(result["truncated"], true);
        let chat = reply["chat"]["id"].as_str().unwrap().to_owned();
        stored.push_str(
            &admin
                .get(&format!("{path}/{chat}"))
                .await
                .expect(200)
                .to_string(),
        );
    }
    let sent = format!("{:?}", &seen.lock().unwrap()[before..]);
    for text in [&sent, &stored] {
        assert!(
            !text.contains("rotated-secret"),
            "a line without a release went out"
        );
    }

    let broken = Uuid::now_v7();
    let broken_release = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, spec, server_id)
         VALUES ($1, $2, $3, $4, 'app', 'broken', 'broken', '{}', $5)",
    )
    .bind(broken)
    .bind(org)
    .bind(project_id.as_uuid())
    .bind(production.as_uuid())
    .bind(server_id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state, secrets_ciphertext)
         SELECT $1, org_id, project_id, environment_id, id, $2, 1, 'deploy', 'succeeded', '\\x00deadbeef'::bytea FROM resources WHERE id = $3",
    )
    .bind(broken_release)
    .bind(server_id)
    .bind(broken)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE resources SET current_deployment_id = $1 WHERE id = $2")
        .bind(broken_release)
        .bind(broken)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO log_lines (at, resource_id, server_id, container, replica, deployment_id, stream, line)
         VALUES (now(), $1, $2, 'broken-0', 0, $3, 1, 'unmaskable-line-zq')",
    )
    .bind(broken)
    .bind(server_id)
    .bind(broken_release)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO deployment_logs (deployment_id, seq, stream, line) VALUES ($1, 1, 'stdout', 'unmaskable-line-zq')")
        .bind(broken_release)
        .execute(&db.pool)
        .await
        .unwrap();
    let before = seen.lock().unwrap().len();
    let mut chats = Vec::new();
    for args in [
        format!("tool get_resource_logs {}", json!({"resource_id":broken})),
        format!(
            "tool get_deployment_log {}",
            json!({"deployment_id":broken_release})
        ),
    ] {
        let reply = ask(&admin, args).await.expect(200);
        assert_eq!(tools_of(&reply)[0]["status"], "refused", "{reply}");
        chats.push(reply["chat"]["id"].as_str().unwrap().to_owned());
    }
    let mut stored = String::new();
    for chat in &chats {
        stored.push_str(
            &admin
                .get(&format!("{path}/{chat}"))
                .await
                .expect(200)
                .to_string(),
        );
    }
    let sent = format!("{:?}", &seen.lock().unwrap()[before..]);
    for text in [&sent, &stored] {
        assert!(
            !text.contains("unmaskable-line"),
            "an unmaskable line went out"
        );
    }

    // Item: NUL in provider text (reply, reasoning, tool arguments) is
    // dropped, not a failed insert.
    let nul = ask(&admin, "nul".into()).await.expect(200);
    let nul_chat = nul["chat"]["id"].as_str().unwrap().to_owned();
    let stored = admin.get(&format!("{path}/{nul_chat}")).await.expect(200);
    assert_eq!(stored["messages"][1]["content"], "final");
    assert_eq!(stored["messages"][1]["thinking"], "thinking\n\nmore");
    assert!(
        !tools_of(&stored)[0]["arguments"]
            .as_str()
            .unwrap()
            .contains('\0')
    );

    // 6. A refused request is retried only after access is checked again.
    let retry_role = admin
        .post(
            &format!("/api/v1/orgs/{org}/roles"),
            json!({"name":"Retry","permissions":["org:read","member:read","project:read","resource:read"]}),
        )
        .await
        .expect(201);
    let retrier = common::user(&db, "retrier@example.com").await;
    let membership = grant(
        retrier.id,
        Scope::Org { org_id },
        serde_json::from_value(retry_role["id"].clone()).unwrap(),
    )
    .await;
    let retrier = browser(&db, &server, retrier.id).await;
    let mut thinking = settings.clone();
    thinking["thinking"] = json!("high");
    retrier.put(SETTINGS, thinking).await.expect(200);
    let before = seen.lock().unwrap().len();
    let sending = tokio::spawn(ask(&retrier, "revoke-retry".into()));
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        RETRY_REFUSING.notified(),
    )
    .await
    .expect("the provider never saw the first attempt");
    tenancy::delete_membership(&db.pool, membership)
        .await
        .unwrap();
    let refused = sending.await.unwrap();
    assert!(
        refused.status == StatusCode::FORBIDDEN || refused.status == StatusCode::UNAUTHORIZED,
        "{:?}",
        refused.status
    );
    assert_eq!(seen.lock().unwrap().len() - before, 1, "the retry went out");

    provider.abort();
    server.shutdown().await;
}
