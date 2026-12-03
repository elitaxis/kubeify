//! The GitHub App integration against a real kubeify-server and Postgres,
//! with an **in-process mock of the GitHub REST API** (no github.com is
//! ever contacted): the manifest flow (code conversion), app JWTs and
//! installation tokens, repository listings, signed webhooks (bad
//! signatures, replays), push auto-deploys through the shared deploy entry
//! point (origin and pinned commit), commit statuses, pull request
//! previews (environment copy, secrets withheld from forks, comments,
//! teardown on close, limits, TTL) and delivery redelivery.
//!
//! Builds fail here on purpose (no build server is online), which
//! exercises the `failure` status path; `github_e2e.rs` covers a real
//! build and a `success` status with Docker.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
mod github_mock;

use std::path::Path;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::mesh::NoMesh;
use kubeify_db::testing::TestDatabase;
use kubeify_server::github::events::sign;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{Api, expect};
use github_mock::{Hook, Mock, TEST_PEM, WEBHOOK_SECRET, start_mock, wait_for};

const SHA1: &str = "1111111111111111111111111111111111111111";
const SHA2: &str = "2222222222222222222222222222222222222222";
const SHA3: &str = "3333333333333333333333333333333333333333";

async fn delivery_state(api: &Api, app: &str, delivery_id: &str) -> Option<(String, String)> {
    let l = expect(
        &api.get(&format!("/api/v1/github/apps/{app}/deliveries"))
            .await,
        200,
    );
    l["items"].as_array().unwrap().iter().find_map(|d| {
        (d["delivery_id"] == delivery_id).then(|| {
            (
                d["state"].as_str().unwrap().to_owned(),
                d["result"].as_str().unwrap().to_owned(),
            )
        })
    })
}

async fn processed(api: &Api, app: &str, delivery_id: &str) -> (String, String) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(r) = delivery_state(api, app, delivery_id)
            .await
            .filter(|(s, _)| s != "queued")
        {
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "delivery {delivery_id} not processed"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn paths(dir: &Path) -> Paths {
    Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    }
}

fn installation_payload() -> Value {
    json!({
        "action": "created",
        "installation": {"id": 77, "account": {"login": "acme", "type": "Organization"},
                         "repository_selection": "selected", "suspended_at": null},
        "repositories": [{"id": 501, "full_name": "acme/api", "private": true}],
        "sender": {"login": "octocat"}
    })
}

fn push_payload(branch: &str, sha: &str, message: &str) -> Value {
    json!({
        "ref": format!("refs/heads/{branch}"), "before": "0".repeat(40), "after": sha,
        "deleted": false, "installation": {"id": 77},
        "repository": {"id": 501, "full_name": "acme/api"},
        "head_commit": {"id": sha, "message": message},
        "sender": {"login": "octocat"}
    })
}

fn pr_payload(action: &str, number: i64, sha: &str, head_repo_id: i64, merged: bool) -> Value {
    json!({
        "action": action, "number": number, "installation": {"id": 77},
        "repository": {"id": 501, "full_name": "acme/api"},
        "pull_request": {"number": number, "title": "Change", "merged": merged,
            "head": {"sha": sha, "ref": "feature", "repo": {"id": head_repo_id}},
            "base": {"ref": "main", "repo": {"id": 501}}},
        "sender": {"login": "contributor"}
    })
}

async fn deployments(db: &TestDatabase, resource: &str) -> Vec<(String, Value)> {
    sqlx::query_as::<_, (String, Value)>(
        "SELECT trigger, config FROM deployments WHERE resource_id = $1 ORDER BY created_at",
    )
    .bind(Uuid::parse_str(resource).unwrap())
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// Server, mock, owner API, a registered app (manifest flow) with one
/// installation, a project and an enrolled (offline) server.
struct Ctx {
    db: TestDatabase,
    s: kubeify_server::server::RunningServer,
    api: Api,
    mock: Mock,
    hook: Hook,
    app: String,
    installation: String,
    org: Uuid,
    env: String,
    project: String,
    server_id: String,
    _dir: tempfile::TempDir,
}

async fn setup() -> Ctx {
    let (mock_url, mock) = start_mock("https://git.test", "https://git.test").await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let enroll = free_port();
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            (
                "KUBEIFY_AGENT_ENROLL_LISTEN",
                &format!("127.0.0.1:{enroll}"),
            ),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", &format!("127.0.0.1:{enroll}")),
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));

    // Manifest flow.
    let flow = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps/manifest"),
            json!({"organization": "acme", "web_url": "https://git.test", "api_url": mock_url}),
        )
        .await,
        201,
    );
    let app = flow["app"]["id"].as_str().unwrap().to_owned();
    assert_eq!(flow["app"]["state"], "pending");
    assert_eq!(
        flow["manifest"]["hook_attributes"]["url"],
        format!("https://kubeify.test/api/v1/github/webhooks/{app}")
    );
    assert!(
        flow["post_url"]
            .as_str()
            .unwrap()
            .starts_with("https://git.test/organizations/acme/settings/apps/new?state=")
    );
    let st = flow["state"].as_str().unwrap().to_owned();
    // A wrong state or code does not complete it.
    expect(
        &api.post(
            "/api/v1/github/apps/manifest/complete",
            json!({"state": "nope", "code": "good-code"}),
        )
        .await,
        404,
    );
    expect(
        &api.post(
            "/api/v1/github/apps/manifest/complete",
            json!({"state": st, "code": "bad-code"}),
        )
        .await,
        503,
    );
    let done = expect(
        &api.post(
            "/api/v1/github/apps/manifest/complete",
            json!({"state": st, "code": "good-code"}),
        )
        .await,
        200,
    );
    assert_eq!(done["state"], "active");
    assert_eq!(done["app_id"], 4242);
    assert_eq!(
        done["install_url"],
        "https://git.test/apps/kubeify-acme/installations/new"
    );
    // Credentials never come back.
    assert!(
        !done.to_string().contains("PRIVATE KEY") && !done.to_string().contains(WEBHOOK_SECRET)
    );
    // The state is single-use.
    expect(
        &api.post(
            "/api/v1/github/apps/manifest/complete",
            json!({"state": st, "code": "good-code"}),
        )
        .await,
        404,
    );

    let hook = Hook {
        url: api.url(&format!("/api/v1/github/webhooks/{app}")),
        http: reqwest::Client::new(),
    };
    // Installation: from the webhook, repositories from a listing.
    let (code, _, d) = hook.send("installation", &installation_payload()).await;
    assert_eq!(code, 202);
    let (st, res) = processed(&api, &app, &d).await;
    assert_eq!(st, "processed", "{res}");
    let insts = expect(
        &api.get(&format!("/api/v1/orgs/{org}/github/installations"))
            .await,
        200,
    );
    let installation = insts["items"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(insts["items"][0]["account_login"], "acme");
    let repos = expect(
        &api.get(&format!(
            "/api/v1/github/installations/{installation}/repositories"
        ))
        .await,
        200,
    );
    assert_eq!(repos["items"][0]["full_name"], "acme/api");

    // A project and an (offline) server to place resources on.
    let p = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Shop", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let project = p["project"]["id"].as_str().unwrap().to_owned();
    let env = p["environments"][0]["id"].as_str().unwrap().to_owned();
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let enrolled = kubeify_agent::enroll::enroll(&paths(dir.path()), &token, None, &NoMesh, false)
        .await
        .unwrap();
    Ctx {
        db,
        s,
        api,
        mock,
        hook,
        app,
        installation,
        org,
        env,
        project,
        server_id: enrolled.server_id,
        _dir: dir,
    }
}

fn github_app_body(
    name: &str,
    installation: &str,
    server: &str,
    repository: &str,
    git_ref: &str,
) -> Value {
    json!({"name": name, "kind": "app", "placement": {"server_id": server},
           "spec": {"source": {"type": "dockerfile",
                               "repository": {"type": "github", "installation_id": installation,
                                              "repository": repository, "ref": git_ref}},
                    "ports": [{"container_port": 8080, "publish": {}}]}})
}

// ------------------------------------------------------------------ tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn webhooks_sources_and_push_deploys() {
    let c = setup().await;
    let (api, hook, app, org) = (&c.api, &c.hook, &c.app, c.org);

    // Signatures: missing, wrong, and a valid ping.
    let body = serde_json::to_vec(&push_payload("main", SHA1, "x")).unwrap();
    let (s, v) = hook.send_raw("push", "d-1", &body, None).await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(v["reason"], "webhook_signature_invalid");
    let (s, _) = hook
        .send_raw("push", "d-1", &body, Some(&sign(b"wrong-secret", &body)))
        .await;
    assert_eq!(s, 401);
    let mut tampered = body.clone();
    tampered[5] ^= 1;
    let (s, _) = hook
        .send_raw(
            "push",
            "d-1",
            &tampered,
            Some(&sign(WEBHOOK_SECRET.as_bytes(), &body)),
        )
        .await;
    assert_eq!(s, 401);
    let (s, v) = hook
        .send_raw(
            "ping",
            "d-ping",
            b"{}",
            Some(&sign(WEBHOOK_SECRET.as_bytes(), b"{}")),
        )
        .await;
    assert_eq!((s, v["result"].as_str()), (200, Some("pong")));
    // Unknown app: 404.
    let other = Hook {
        url: api.url(&format!("/api/v1/github/webhooks/{}", Uuid::new_v4())),
        http: reqwest::Client::new(),
    };
    assert_eq!(other.send("push", &json!({})).await.0, 404);
    // Bad headers after a good signature: 422.
    let (s, _) = hook
        .send_raw(
            "push",
            "bad id!",
            &body,
            Some(&sign(WEBHOOK_SECRET.as_bytes(), &body)),
        )
        .await;
    assert_eq!(s, 422);

    // Sources: the installation must reach the repository; Kubeify fills
    // the repository ID and the clone URL.
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            github_app_body("web", &c.installation, &c.server_id, "ACME/Api", "main"),
        )
        .await,
        201,
    );
    let rid = r["id"].as_str().unwrap().to_owned();
    let repo = &r["spec"]["source"]["repository"];
    assert_eq!(repo["repository"], "acme/api");
    assert_eq!(repo["repository_id"], 501);
    assert_eq!(repo["url"], "https://git.test/acme/api.git");
    assert_eq!(repo["auto_deploy"], true);
    let bad = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            github_app_body(
                "other",
                &c.installation,
                &c.server_id,
                "acme/missing",
                "main",
            ),
        )
        .await,
        422,
    );
    assert!(
        bad.to_string().contains("github_repository_not_found"),
        "{bad}"
    );
    let bad = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            github_app_body(
                "other",
                &Uuid::new_v4().to_string(),
                &c.server_id,
                "acme/api",
                "main",
            ),
        )
        .await,
        422,
    );
    assert!(
        bad.to_string().contains("github_installation_not_found"),
        "{bad}"
    );
    // A caller-supplied clone URL is replaced.
    let mut body = github_app_body("evil", &c.installation, &c.server_id, "acme/api", "main");
    body["spec"]["source"]["repository"]["url"] = json!("https://evil.example/x.git");
    let evil = expect(
        &api.post(&format!("/api/v1/environments/{}/resources", c.env), body)
            .await,
        201,
    );
    assert_eq!(
        evil["spec"]["source"]["repository"]["url"],
        "https://git.test/acme/api.git"
    );
    expect(
        &api.delete(
            &format!("/api/v1/resources/{}", evil["id"].as_str().unwrap()),
            Some(json!({"confirm": "evil"})),
        )
        .await,
        200,
    );

    // A push to another branch, and a push asking to skip: no deploy.
    let (s, _, d) = hook
        .send("push", &push_payload("develop", SHA1, "feat"))
        .await;
    assert_eq!(s, 202);
    assert_eq!(processed(api, app, &d).await.0, "ignored");
    let (_, _, d) = hook
        .send("push", &push_payload("main", SHA1, "docs [skip deploy]"))
        .await;
    let (st, res) = processed(api, app, &d).await;
    assert_eq!(st, "ignored");
    assert!(res.contains("skipped"), "{res}");
    assert!(deployments(&c.db, &rid).await.is_empty());

    // A push to main deploys through the shared entry point, pinned to
    // the pushed commit, with the origin recorded.
    let payload = push_payload("main", SHA2, "feat: ship it");
    let body = serde_json::to_vec(&payload).unwrap();
    let sig = sign(WEBHOOK_SECRET.as_bytes(), &body);
    let (s, _) = hook
        .send_raw("push", "delivery-main-2", &body, Some(&sig))
        .await;
    assert_eq!(s, 202);
    // A replay of the same delivery is acknowledged and ignored.
    let (s, v) = hook
        .send_raw("push", "delivery-main-2", &body, Some(&sig))
        .await;
    assert_eq!((s, v["result"].as_str()), (200, Some("duplicate")));
    let (st, res) = processed(api, app, "delivery-main-2").await;
    assert_eq!(st, "processed", "{res}");
    let ds = deployments(&c.db, &rid).await;
    assert_eq!(ds.len(), 1, "{ds:?}");
    assert_eq!(ds[0].0, "deploy");
    assert_eq!(ds[0].1["commit"], SHA2);
    assert_eq!(ds[0].1["origin"]["kind"], "push");
    assert_eq!(ds[0].1["origin"]["repository"], "acme/api");
    assert_eq!(ds[0].1["origin"]["branch"], "main");
    assert_eq!(ds[0].1["origin"]["actor"], "octocat");
    let label: String =
        sqlx::query_scalar("SELECT requested_label FROM deployments WHERE resource_id = $1")
            .bind(Uuid::parse_str(&rid).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(label, "github:octocat");

    // Commit statuses: pending first, then failure (no build server is
    // online), with the dashboard link and the resource's context.
    let mock = c.mock.clone();
    wait_for("failure status", Duration::from_secs(60), || async {
        mock.seen
            .lock()
            .unwrap()
            .statuses
            .iter()
            .any(|(_, sha, b)| sha == SHA2 && b["state"] == "failure")
    })
    .await;
    {
        let seen = c.mock.seen.lock().unwrap();
        let mine: Vec<&(String, String, Value)> = seen
            .statuses
            .iter()
            .filter(|(_, sha, _)| sha == SHA2)
            .collect();
        // `pending` is posted unless the deploy already failed by then.
        assert_eq!(mine[0].0, "acme/api");
        assert!(["pending", "failure"].contains(&mine[0].2["state"].as_str().unwrap()));
        assert!(
            mine.iter()
                .all(|(_, _, b)| b["context"] == "kubeify/shop/production/web")
        );
        assert!(mine.iter().all(|(_, _, b)| {
            b["target_url"]
                .as_str()
                .unwrap()
                .starts_with(&format!("https://kubeify.test/resources/{rid}/"))
        }));
        assert_eq!(seen.bad_auth, 0);
    }

    // Redelivery processes the delivery again without a second deploy of
    // the same commit.
    let list = expect(
        &api.get(&format!("/api/v1/github/apps/{app}/deliveries"))
            .await,
        200,
    );
    let row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["delivery_id"] == "delivery-main-2")
        .unwrap()
        .clone();
    assert!(row.get("payload").is_none());
    let one = expect(
        &api.get(&format!(
            "/api/v1/github/deliveries/{}",
            row["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    assert_eq!(one["payload"]["after"], SHA2);
    expect(
        &api.post(
            &format!(
                "/api/v1/github/deliveries/{}/redeliver",
                row["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await,
        202,
    );
    wait_for("redelivery processed", Duration::from_secs(30), || async {
        delivery_state(api, app, "delivery-main-2")
            .await
            .is_some_and(|(s, _)| s == "processed")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(deployments(&c.db, &rid).await.len(), 1);

    // Turning auto deploy off stops push deploys.
    let mut spec = r["spec"].clone();
    spec["source"]["repository"]["auto_deploy"] = json!(false);
    expect(
        &api.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );
    let (_, _, d) = hook.send("push", &push_payload("main", SHA3, "more")).await;
    assert_eq!(processed(api, app, &d).await.0, "ignored");

    // Members without provider:manage cannot register apps or read
    // deliveries; the audit log records the registration.
    let viewer = common::user(&c.db, "viewer@example.com").await;
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/members"),
            json!({"user_id": viewer.id, "role_id": kubeify_core::authz::BuiltinRole::Viewer.id()}),
        )
        .await,
        201,
    );
    let v_api = Api::new(&c.s, Some(&viewer));
    expect(
        &v_api
            .post(
                &format!("/api/v1/orgs/{org}/github/apps/manifest"),
                json!({}),
            )
            .await,
        403,
    );
    expect(
        &v_api
            .get(&format!("/api/v1/github/apps/{app}/deliveries"))
            .await,
        403,
    );
    expect(
        &v_api.get(&format!("/api/v1/orgs/{org}/github/apps")).await,
        200,
    );
    let audit = expect(
        &api.get(&format!("/api/v1/orgs/{org}/audit?limit=200"))
            .await,
        200,
    );
    let actions = audit.to_string();
    for a in [
        "github_app.manifest_start",
        "github_app.register",
        "github_delivery.redeliver",
        "deployment.deploy",
    ] {
        assert!(actions.contains(a), "{a} not audited");
    }

    // Removing the app needs its slug typed.
    expect(
        &api.delete(
            &format!("/api/v1/github/apps/{app}"),
            Some(json!({"confirm": "nope"})),
        )
        .await,
        422,
    );
    expect(
        &api.delete(
            &format!("/api/v1/github/apps/{app}"),
            Some(json!({"confirm": "kubeify-acme"})),
        )
        .await,
        204,
    );
    assert_eq!(
        hook.send("push", &push_payload("main", SHA3, "x")).await.0,
        404
    );
}

async fn env_by_slug(api: &Api, project: &str, slug: &str) -> Option<Value> {
    let l = expect(
        &api.get(&format!("/api/v1/projects/{project}/environments"))
            .await,
        200,
    );
    l["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["slug"] == slug)
        .cloned()
}

async fn secret_value(api: &Api, resource: &str, name: &str) -> String {
    let vars = expect(
        &api.get(&format!("/api/v1/resources/{resource}/variables"))
            .await,
        200,
    );
    let id = vars["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &api.post(&format!("/api/v1/variables/{id}/reveal"), json!({}))
            .await,
        200,
    )["value"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn pull_request_previews() {
    let c = setup().await;
    let (api, hook, app) = (&c.api, &c.hook, &c.app);
    let r = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            github_app_body("web", &c.installation, &c.server_id, "acme/api", "main"),
        )
        .await,
        201,
    );
    let template_rid = r["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/resources/{template_rid}/variables"),
            json!({"name": "API_KEY", "value": "s3cret-value", "secret": true}),
        )
        .await,
        201,
    );
    expect(
        &api.post(
            &format!("/api/v1/resources/{template_rid}/variables"),
            json!({"name": "MODE", "value": "preview"}),
        )
        .await,
        201,
    );

    // Previews off: nothing happens.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 7, SHA1, 501, false))
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(res.contains("no environment previews"), "{res}");

    // Settings validation and permissions.
    expect(
        &api.put(
            &format!("/api/v1/environments/{}/github/preview-settings", c.env),
            json!({"enabled": true, "max_previews": 0}),
        )
        .await,
        422,
    );
    let s = expect(
        &api.put(
            &format!("/api/v1/environments/{}/github/preview-settings", c.env),
            json!({"enabled": true, "include_secrets": true, "fork_previews": true, "max_previews": 2, "ttl_hours": 24}),
        )
        .await,
        200,
    );
    assert_eq!(s["max_previews"], 2);

    // Same-repository pull request: a preview environment with the
    // template's resources, the PR ref, the secret copied, a deploy pinned
    // to the head commit, and one PR comment.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 7, SHA1, 501, false))
        .await;
    let (st, res) = processed(api, app, &d).await;
    assert_eq!(st, "processed", "{res}");
    assert!(res.contains("preview created"), "{res}");
    let penv = env_by_slug(api, &c.project, "pr-7-production")
        .await
        .expect("preview env");
    let penv_id = penv["id"].as_str().unwrap().to_owned();
    let res_list = expect(
        &api.get(&format!("/api/v1/environments/{penv_id}/resources"))
            .await,
        200,
    );
    let prid = res_list["items"][0]["id"].as_str().unwrap().to_owned();
    let prepo = &res_list["items"][0]["spec"]["source"]["repository"];
    assert_eq!(prepo["ref"], "refs/pull/7/head");
    assert_eq!(prepo["auto_deploy"], false);
    assert_eq!(secret_value(api, &prid, "API_KEY").await, "s3cret-value");
    let ds = deployments(&c.db, &prid).await;
    assert_eq!(ds.len(), 1);
    assert_eq!(ds[0].1["commit"], SHA1);
    assert_eq!(ds[0].1["origin"]["kind"], "pull_request");
    assert_eq!(ds[0].1["origin"]["pull_request"], 7);
    let mock = c.mock.clone();
    wait_for("preview comment", Duration::from_secs(30), || async {
        mock.seen
            .lock()
            .unwrap()
            .comments
            .iter()
            .any(|(_, n, _)| *n == 7)
    })
    .await;
    {
        let seen = c.mock.seen.lock().unwrap();
        let (repo, _, body) = seen.comments.iter().find(|(_, n, _)| *n == 7).unwrap();
        assert_eq!(repo, "acme/api");
        assert!(
            body.contains("Kubeify preview") && body.contains("`web`"),
            "{body}"
        );
        assert!(body.contains("Secret values were copied"), "{body}");
    }
    let previews = expect(
        &api.get(&format!("/api/v1/environments/{}/github/previews", c.env))
            .await,
        200,
    );
    assert_eq!(previews["items"][0]["state"], "active");
    assert_eq!(previews["items"][0]["pull_request"], 7);

    // New commits: the same environment, a new deploy, the comment is
    // edited (never a second comment for #7).
    let (_, _, d) = hook
        .send(
            "pull_request",
            &pr_payload("synchronize", 7, SHA2, 501, false),
        )
        .await;
    assert!(processed(api, app, &d).await.1.contains("preview updated"));
    let ds = deployments(&c.db, &prid).await;
    assert_eq!(ds.len(), 2);
    assert_eq!(ds[1].1["commit"], SHA2);
    let mock = c.mock.clone();
    wait_for("comment edited", Duration::from_secs(30), || async {
        mock.seen
            .lock()
            .unwrap()
            .comment_edits
            .iter()
            .any(|(_, b)| b.contains("2222222"))
    })
    .await;
    assert_eq!(
        c.mock
            .seen
            .lock()
            .unwrap()
            .comments
            .iter()
            .filter(|(_, n, _)| *n == 7)
            .count(),
        1
    );

    // A fork: the preview exists but its secrets are withheld, and the
    // template's deploy controls (forks not allowed by default) refuse the
    // deploy.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 8, SHA3, 999, false))
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(res.contains("secrets withheld"), "{res}");
    let fenv = env_by_slug(api, &c.project, "pr-8-production")
        .await
        .expect("fork preview env");
    let fres = expect(
        &api.get(&format!(
            "/api/v1/environments/{}/resources",
            fenv["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    let frid = fres["items"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(secret_value(api, &frid, "API_KEY").await, "");
    assert_eq!(secret_value(api, &frid, "MODE").await, "preview");
    assert!(res.contains("source_not_allowed"), "{res}");

    // The limit (2 active previews) skips a third pull request.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 9, SHA3, 501, false))
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(res.contains("limit of 2"), "{res}");
    assert!(
        env_by_slug(api, &c.project, "pr-9-production")
            .await
            .is_none()
    );

    // Forks off: skipped with a note in the comment.
    expect(
        &api.put(
            &format!("/api/v1/environments/{}/github/preview-settings", c.env),
            json!({"enabled": true, "include_secrets": true, "fork_previews": false, "max_previews": 5}),
        )
        .await,
        200,
    );
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 10, SHA3, 999, false))
        .await;
    assert!(
        processed(api, app, &d)
            .await
            .1
            .contains("forks are not previewed")
    );
    let mock = c.mock.clone();
    wait_for("skip comment", Duration::from_secs(30), || async {
        mock.seen
            .lock()
            .unwrap()
            .comments
            .iter()
            .any(|(_, n, b)| *n == 10 && b.contains("not created"))
    })
    .await;

    // Close (merged): the environment and its resources go away and the
    // comment says so.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("closed", 7, SHA2, 501, true))
        .await;
    assert!(processed(api, app, &d).await.1.contains("removed (merged)"));
    assert!(
        env_by_slug(api, &c.project, "pr-7-production")
            .await
            .is_none()
    );
    let teardown: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE kind = 'resource.teardown' AND payload->>'resource_id' = $1",
    )
    .bind(&prid)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(teardown, 1);
    let ports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM port_allocations WHERE resource_id = $1")
            .bind(Uuid::parse_str(&prid).unwrap())
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(ports, 0);
    let mock = c.mock.clone();
    wait_for("closed comment", Duration::from_secs(30), || async {
        mock.seen
            .lock()
            .unwrap()
            .comment_edits
            .iter()
            .any(|(_, b)| b.contains("removed (pull request merged)"))
    })
    .await;

    // TTL: an idle preview expires at housekeeping.
    sqlx::query("UPDATE github_previews SET last_event_at = now() - interval '4 days' WHERE pull_request = 8")
        .execute(&c.db.pool)
        .await
        .unwrap();
    kubeify_server::github::report::housekeeping(c.s.state())
        .await
        .unwrap();
    assert!(
        env_by_slug(api, &c.project, "pr-8-production")
            .await
            .is_none()
    );
    let previews = expect(
        &api.get(&format!("/api/v1/environments/{}/github/previews", c.env))
            .await,
        200,
    );
    let p8 = previews["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pull_request"] == 8)
        .unwrap();
    assert_eq!(p8["state"], "expired");

    // A preview environment cannot become a template.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("reopened", 7, SHA2, 501, false))
        .await;
    processed(api, app, &d).await;
    let penv = env_by_slug(api, &c.project, "pr-7-production")
        .await
        .expect("reopened");
    expect(
        &api.put(
            &format!(
                "/api/v1/environments/{}/github/preview-settings",
                penv["id"].as_str().unwrap()
            ),
            json!({"enabled": true}),
        )
        .await,
        409,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_and_installation_sync() {
    let (mock_url, mock) = start_mock("https://git.test", "https://git.test").await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let api = Api::new(&s, Some(&owner));
    // A bad key is refused locally; a good one is checked against GitHub.
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": "nope", "webhook_secret": WEBHOOK_SECRET, "api_url": mock_url}),
        )
        .await,
        422,
    );
    // Plain HTTP is only for loopback test mocks.
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": TEST_PEM, "webhook_secret": WEBHOOK_SECRET,
                   "api_url": "http://10.1.2.3:8080"}),
        )
        .await,
        422,
    );
    // Link-local (metadata) API hosts are refused by the SSRF guard.
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": TEST_PEM, "webhook_secret": WEBHOOK_SECRET,
                   "api_url": "https://169.254.169.254"}),
        )
        .await,
        503,
    );
    let a = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": TEST_PEM, "webhook_secret": WEBHOOK_SECRET,
                   "web_url": "https://git.test", "api_url": mock_url}),
        )
        .await,
        201,
    );
    let app = a["id"].as_str().unwrap();
    assert_eq!(a["slug"], "kubeify-acme");
    // Registering the same app twice conflicts.
    expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": TEST_PEM, "webhook_secret": WEBHOOK_SECRET,
                   "web_url": "https://git.test", "api_url": mock_url}),
        )
        .await,
        409,
    );
    let insts = expect(
        &api.post(
            &format!("/api/v1/github/apps/{app}/installations/sync"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(insts["items"][0]["installation_id"], 77);
    let inst = insts["items"][0]["id"].as_str().unwrap();
    let repos = expect(
        &api.get(&format!("/api/v1/github/installations/{inst}/repositories"))
            .await,
        200,
    );
    assert_eq!(repos["items"][0]["full_name"], "acme/api");
    // Rotating the webhook secret: the old one stops verifying.
    expect(
        &api.put(
            &format!("/api/v1/github/apps/{app}/credentials"),
            json!({"webhook_secret": "a-brand-new-webhook-secret"}),
        )
        .await,
        200,
    );
    let hook = Hook {
        url: api.url(&format!("/api/v1/github/webhooks/{app}")),
        http: reqwest::Client::new(),
    };
    assert_eq!(
        hook.send("installation", &installation_payload()).await.0,
        401
    );
    let body = serde_json::to_vec(&installation_payload()).unwrap();
    let (code, _) = hook
        .send_raw(
            "installation",
            "d-rot",
            &body,
            Some(&sign(b"a-brand-new-webhook-secret", &body)),
        )
        .await;
    assert_eq!(code, 202);
    assert_eq!(mock.seen.lock().unwrap().bad_auth, 0);
}
