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
            "delivery {delivery_id} not processed: {:?}",
            delivery_state(api, app, delivery_id).await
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
            // Teardown jobs wait for the (never running) agent: enough
            // workers that webhook jobs never queue behind them.
            ("KUBEIFY_JOBS_CONCURRENCY", "16"),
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

/// The preview environment slug of pull request `n` of `acme/api` (501)
/// with the `production` template.
fn pslug(n: i64) -> String {
    kubeify_server::github::preview::preview_slug(n, "production", 501)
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
    let penv = env_by_slug(api, &c.project, &pslug(7))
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
    let fenv = env_by_slug(api, &c.project, &pslug(8))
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
    assert!(env_by_slug(api, &c.project, &pslug(9)).await.is_none());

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
    assert!(env_by_slug(api, &c.project, &pslug(7)).await.is_none());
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
    assert!(env_by_slug(api, &c.project, &pslug(8)).await.is_none());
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
    let penv = env_by_slug(api, &c.project, &pslug(7))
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

/// Waits until no deployment of the resource is in flight (builds fail
/// here: no build server is online).
async fn settled(db: &TestDatabase, resource: &str) {
    let rid = Uuid::parse_str(resource).unwrap();
    wait_for("deployments to end", Duration::from_secs(60), || async {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM deployments WHERE resource_id = $1
              AND state NOT IN ('succeeded', 'failed', 'cancelled')",
        )
        .bind(rid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        n == 0
    })
    .await;
}

/// A push of an already deployed commit (force-push back) deploys again;
/// a signed body replayed under a new delivery ID, an event older than 90
/// days and an oversized body are refused; bodies above `server.body_limit`
/// up to 25 MB are accepted; statuses use repository-scoped tokens; while
/// a deployment runs only the latest event of a branch waits, and an older
/// one arriving late never deploys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn pushes_replays_and_waiting_deploys() {
    use kubeify_server::github::trigger::{self, Event, Started};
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
    let rid = r["id"].as_str().unwrap().to_owned();
    for sha in [SHA1, SHA2, SHA1] {
        let (_, _, d) = hook.send("push", &push_payload("main", sha, "x")).await;
        let (st, res) = processed(api, app, &d).await;
        assert_eq!(st, "processed", "{res}");
        settled(&c.db, &rid).await;
    }
    let commits: Vec<Value> = deployments(&c.db, &rid)
        .await
        .into_iter()
        .map(|(_, cfg)| cfg["commit"].clone())
        .collect();
    assert_eq!(commits, vec![json!(SHA1), json!(SHA2), json!(SHA1)]);
    // The origin carries the app's web URL (GitHub Enterprise aware).
    let (_, cfg) = deployments(&c.db, &rid).await.pop().unwrap();
    assert_eq!(cfg["origin"]["web_url"], "https://git.test");
    let d: Uuid = sqlx::query_scalar(
        "SELECT id FROM deployments WHERE resource_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(&rid).unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    let view = expect(&api.get(&format!("/api/v1/deployments/{d}")).await, 200);
    assert_eq!(view["deployment"]["origin"]["kind"], "push", "{view}");

    // Replays: the same signed body under another delivery ID.
    let body = serde_json::to_vec(&push_payload("main", SHA3, "replayed")).unwrap();
    let sig = sign(WEBHOOK_SECRET.as_bytes(), &body);
    let (s, _) = hook
        .send_raw("push", "first-delivery", &body, Some(&sig))
        .await;
    assert_eq!(s, 202);
    let (s, v) = hook
        .send_raw("push", "second-delivery", &body, Some(&sig))
        .await;
    assert_eq!((s, v["result"].as_str()), (200, Some("duplicate")), "{v}");
    processed(api, app, "first-delivery").await;
    settled(&c.db, &rid).await;
    // Events GitHub dates older than 90 days are not fresh deliveries.
    let mut old = push_payload("main", SHA3, "old");
    old["repository"]["pushed_at"] =
        json!(time::OffsetDateTime::now_utc().unix_timestamp() - 100 * 86_400);
    let (s, v, _) = hook.send("push", &old).await;
    assert_eq!(s, 422, "{v}");
    assert_eq!(v["errors"][0]["code"], "delivery_stale");
    // Bodies: above the router's 2 MiB but within 25 MB are read; above
    // 25 MB is 413.
    let mut big = push_payload("feature", SHA3, "big");
    big["padding"] = json!("x".repeat(3 * 1024 * 1024));
    let (s, v, _) = hook.send("push", &big).await;
    assert_eq!(s, 202, "{v}");
    let huge = vec![b' '; 26 * 1024 * 1024];
    let (s, _) = hook
        .send_raw(
            "push",
            "huge",
            &huge,
            Some(&sign(WEBHOOK_SECRET.as_bytes(), &huge)),
        )
        .await;
    assert_eq!(s, 413);

    // Commit statuses are posted with tokens for that one repository.
    let mock = c.mock.clone();
    wait_for("statuses", Duration::from_secs(60), || async {
        !mock.seen.lock().unwrap().statuses.is_empty()
    })
    .await;
    {
        let seen = c.mock.seen.lock().unwrap();
        assert!(
            seen.token_requests
                .iter()
                .any(|t| t["repositories"] == json!(["api"])
                    && t["permissions"] == json!({"statuses": "write"})),
            "{:?}",
            seen.token_requests
        );
    }
    let statuses = expect(
        &api.get(&format!("/api/v1/deployments/{d}/commit-statuses"))
            .await,
        200,
    );
    assert_eq!(statuses["items"][0]["sha"], SHA1, "{statuses}");
    assert_eq!(
        statuses["items"][0]["commit_url"],
        format!("https://git.test/acme/api/commit/{SHA1}")
    );

    // Waiting deploys: an image resource whose deployment never ends here
    // (its agent does not run).
    let busy = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            json!({"name": "busy", "kind": "app", "placement": {"server_id": c.server_id},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"}}}),
        )
        .await,
        201,
    );
    let bid = busy["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(&format!("/api/v1/resources/{bid}/deploy"), json!({}))
            .await,
        202,
    );
    let resource = kubeify_core::ResourceId::from_uuid(Uuid::parse_str(&bid).unwrap());
    let installation = Uuid::parse_str(&c.installation).unwrap();
    let origin = |sha: &str| kubeify_core::deploy::DeployOrigin {
        kind: kubeify_core::deploy::OriginKind::Push,
        provider: "github".into(),
        repository: "acme/api".into(),
        repository_id: Some(501),
        branch: "main".into(),
        commit: sha.into(),
        ..kubeify_core::deploy::DeployOrigin::default()
    };
    let now = time::OffsetDateTime::now_utc();
    let ev = |id: &str, secs: i64| Event {
        delivery_id: id.into(),
        received_at: now - time::Duration::seconds(secs),
    };
    let st = c.s.state();
    assert_eq!(
        trigger::deploy(st, resource, installation, origin(SHA1), &ev("w1", 10))
            .await
            .unwrap(),
        Started::Waiting
    );
    assert_eq!(
        trigger::deploy(st, resource, installation, origin(SHA2), &ev("w2", 5))
            .await
            .unwrap(),
        Started::Waiting
    );
    // Delivered late, but older than the waiting one: never deploys.
    assert_eq!(
        trigger::deploy(st, resource, installation, origin(SHA3), &ev("w3", 20))
            .await
            .unwrap(),
        Started::Superseded
    );
    let (commit, state): (String, String) = sqlx::query_as(
        "SELECT origin->>'commit', state FROM github_pending_deploys WHERE resource_id = $1",
    )
    .bind(Uuid::parse_str(&bid).unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!((commit.as_str(), state.as_str()), (SHA2, "pending"));
    let jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE kind = 'github.deploy_later' AND payload->>'resource_id' = $1",
    )
    .bind(&bid)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(jobs, 1, "one waiting job per branch");
    // The running deployment ends: the latest event deploys, once.
    sqlx::query(
        "UPDATE deployments SET state = 'failed', finished_at = now()
          WHERE resource_id = $1 AND state NOT IN ('succeeded', 'failed', 'cancelled')",
    )
    .bind(Uuid::parse_str(&bid).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let db = &c.db;
    wait_for("the waiting deploy", Duration::from_secs(90), || async {
        deployments(db, &bid)
            .await
            .iter()
            .any(|(_, cfg)| cfg["commit"] == SHA2)
    })
    .await;
    let commits: Vec<Value> = deployments(&c.db, &bid)
        .await
        .into_iter()
        .map(|(_, cfg)| cfg["commit"].clone())
        .collect();
    assert_eq!(commits, vec![Value::Null, json!(SHA2)], "{commits:?}");
    wait_for("the waiting row done", Duration::from_secs(30), || async {
        let s: String =
            sqlx::query_scalar("SELECT state FROM github_pending_deploys WHERE resource_id = $1")
                .bind(Uuid::parse_str(&bid).unwrap())
                .fetch_one(&db.pool)
                .await
                .unwrap();
        s == "done"
    })
    .await;
}

/// Previews respect quotas (skipped, with the reason in the comment), are
/// removed on close straight from their rows (even with previews turned
/// off), with their installation or app, with their template, and by the
/// leader's sweep when nothing tracks them any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn previews_follow_quotas_and_their_owners() {
    let c = setup().await;
    let (api, hook, app) = (&c.api, &c.hook, &c.app);
    expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            github_app_body("web", &c.installation, &c.server_id, "acme/api", "main"),
        )
        .await,
        201,
    );
    let settings = format!("/api/v1/environments/{}/github/preview-settings", c.env);
    expect(
        &api.put(&settings, json!({"enabled": true, "max_previews": 10}))
            .await,
        200,
    );
    let open = |n: i64| async move {
        let (_, _, d) = hook
            .send("pull_request", &pr_payload("opened", n, SHA1, 501, false))
            .await;
        processed(api, app, &d).await
    };
    let project = c.project.as_str();
    let live = |n: i64| async move { env_by_slug(api, project, &pslug(n)).await.is_some() };

    // A project quota the copy would exceed: the preview is skipped.
    let quota = format!("/api/v1/projects/{}/quota", c.project);
    expect(&api.put(&quota, json!({"max_resources": 1})).await, 200);
    let (st, res) = open(20).await;
    assert_eq!(st, "processed");
    assert!(res.contains("quotas"), "{res}");
    assert!(!live(20).await);
    let previews = expect(
        &api.get(&format!("/api/v1/environments/{}/github/previews", c.env))
            .await,
        200,
    );
    let p20 = previews["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pull_request"] == 20)
        .unwrap()
        .clone();
    assert_eq!(p20["state"], "skipped");
    assert_eq!(p20["pull_request_url"], "https://git.test/acme/api/pull/20");
    expect(&api.put(&quota, json!({})).await, 200);

    // Closed while previews are off: still removed.
    open(21).await;
    assert!(live(21).await);
    expect(&api.put(&settings, json!({"enabled": false})).await, 200);
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("closed", 21, SHA1, 501, false))
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(res.contains("removed"), "{res}");
    assert!(!live(21).await);
    expect(&api.put(&settings, json!({"enabled": true})).await, 200);

    // Nothing tracks it any more: the sweep removes it.
    open(22).await;
    assert!(live(22).await);
    sqlx::query("DELETE FROM github_previews WHERE pull_request = 22")
        .execute(&c.db.pool)
        .await
        .unwrap();
    kubeify_server::github::report::housekeeping(c.s.state())
        .await
        .unwrap();
    assert!(!live(22).await);

    // Uninstalled on GitHub: its previews go first.
    open(23).await;
    assert!(live(23).await);
    let mut uninstall = installation_payload();
    uninstall["action"] = json!("deleted");
    let (_, _, d) = hook.send("installation", &uninstall).await;
    let (_, res) = processed(api, app, &d).await;
    assert!(res.contains("1 preview(s) removed"), "{res}");
    assert!(!live(23).await);

    // Installed again; the app removed from Kubeify: previews go first.
    let (_, _, d) = hook.send("installation", &installation_payload()).await;
    processed(api, app, &d).await;
    let insts = expect(
        &api.get(&format!("/api/v1/orgs/{}/github/installations", c.org))
            .await,
        200,
    );
    let inst = insts["items"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(insts["items"][0]["repository_count"], 1, "{insts}");
    assert_eq!(insts["items"][0]["account_url"], "https://git.test/acme");
    // The template's resource points at the old installation: a second
    // template environment builds from the new one.
    let p = expect(
        &api.post(
            &format!("/api/v1/projects/{}/environments", c.project),
            json!({"name": "Staging", "slug": "staging"}),
        )
        .await,
        201,
    );
    let staging = p["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/environments/{staging}/resources"),
            github_app_body("web", &inst, &c.server_id, "acme/api", "main"),
        )
        .await,
        201,
    );
    expect(
        &api.put(
            &format!("/api/v1/environments/{staging}/github/preview-settings"),
            json!({"enabled": true}),
        )
        .await,
        200,
    );
    let staged = |n: i64| async move {
        env_by_slug(
            api,
            project,
            &kubeify_server::github::preview::preview_slug(n, "staging", 501),
        )
        .await
        .is_some()
    };
    open(24).await;
    assert!(staged(24).await);
    // The template environment deleted: its previews go with it.
    expect(
        &api.delete(
            &format!("/api/v1/environments/{staging}"),
            Some(json!({"confirm": "staging"})),
        )
        .await,
        200,
    );
    assert!(!staged(24).await);
    expect(
        &api.post(
            &format!("/api/v1/environments/{staging}/restore"),
            json!({}),
        )
        .await,
        200,
    );
    open(25).await;
    assert!(staged(25).await);
    expect(
        &api.delete(
            &format!("/api/v1/github/apps/{app}"),
            Some(json!({"confirm": "kubeify-acme"})),
        )
        .await,
        204,
    );
    assert!(!staged(25).await);
}

/// The env of a resource's latest deployment (sealed bundle opened).
async fn deployed_env(c: &Ctx, resource: &str) -> std::collections::BTreeMap<String, String> {
    let (org, ct): (Uuid, Vec<u8>) = sqlx::query_as(
        "SELECT org_id, secrets_ciphertext FROM deployments WHERE resource_id = $1
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(resource).unwrap())
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    kubeify_server::deploy::snapshot::open_bundle(
        &c.s.state().keyring,
        kubeify_core::OrgId::from_uuid(org),
        kubeify_core::ResourceId::from_uuid(Uuid::parse_str(resource).unwrap()),
        &ct,
    )
    .await
    .unwrap()
    .env
    .clone()
}

/// Inside a preview environment, `${{ RESOURCE.NAME }}` references to its
/// own (copied) resources resolve although the copies have no author and
/// the event no person; a fork's preview still gets no secret values.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_references_resolve_within_the_preview() {
    let c = setup().await;
    let (api, hook, app) = (&c.api, &c.hook, &c.app);
    let web = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            github_app_body("web", &c.installation, &c.server_id, "acme/api", "main"),
        )
        .await,
        201,
    );
    let web_id = web["id"].as_str().unwrap();
    for (name, value, secret) in [("API_KEY", "s3cret-value", true), ("PORT", "8080", false)] {
        expect(
            &api.post(
                &format!("/api/v1/resources/{web_id}/variables"),
                json!({"name": name, "value": value, "secret": secret}),
            )
            .await,
            201,
        );
    }
    let worker = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            json!({"name": "worker", "kind": "app", "placement": {"server_id": c.server_id},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"}}}),
        )
        .await,
        201,
    );
    let worker_id = worker["id"].as_str().unwrap();
    for (name, value) in [
        ("WEB_PORT", "${{ web.PORT }}"),
        ("WEB_KEY", "${{ web.API_KEY }}"),
    ] {
        expect(
            &api.post(
                &format!("/api/v1/resources/{worker_id}/variables"),
                json!({"name": name, "value": value}),
            )
            .await,
            201,
        );
    }
    expect(
        &api.put(
            &format!("/api/v1/environments/{}/github/preview-settings", c.env),
            json!({"enabled": true, "include_secrets": true, "fork_previews": true}),
        )
        .await,
        200,
    );
    let worker_in = |n: i64| {
        let (api, project) = (api, c.project.clone());
        async move {
            let env = env_by_slug(api, &project, &pslug(n))
                .await
                .expect("preview");
            let l = expect(
                &api.get(&format!(
                    "/api/v1/environments/{}/resources",
                    env["id"].as_str().unwrap()
                ))
                .await,
                200,
            );
            l["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["slug"] == "worker")
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    // Same repository: the copy deploys with the references resolved.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 31, SHA1, 501, false))
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(!res.contains("worker:"), "worker refused: {res}");
    let w = worker_in(31).await;
    let env = deployed_env(&c, &w).await;
    assert_eq!(env["WEB_PORT"], "8080");
    assert_eq!(env["WEB_KEY"], "s3cret-value");
    // A fork: deploys too, but the secret it references was never copied.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 32, SHA2, 999, false))
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(!res.contains("worker:"), "worker refused: {res}");
    let w = worker_in(32).await;
    let env = deployed_env(&c, &w).await;
    assert_eq!(env["WEB_PORT"], "8080");
    assert_eq!(env["WEB_KEY"], "");
}
