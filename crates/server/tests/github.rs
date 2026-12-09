//! The GitHub App integration against a real kubeify-server and Postgres,
//! with an **in-process mock of the GitHub REST API** (no github.com is
//! ever contacted): the manifest flow (code conversion), app JWTs and
//! installation tokens, repository listings, signed webhooks (bad
//! signatures, replays), push auto-deploys through the shared deploy entry
//! point (origin and pinned commit), commit statuses, pull request
//! previews (environment copy, secrets withheld from forks, comments,
//! teardown on close, limits, TTL) and delivery redelivery.
//!
//! Builds fail here on purpose (the only server never connects, so nothing
//! can build), which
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

use common::ports::free_port;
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
    setup_with(&[]).await
}

async fn setup_with(extra: &[(&str, &str)]) -> Ctx {
    let (mock_url, mock) = start_mock("https://git.test", "https://git.test").await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let enroll = free_port();
    let enroll_addr = format!("127.0.0.1:{enroll}");
    let mut env = vec![
        ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll_addr.as_str()),
        ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll_addr.as_str()),
        // Teardown jobs wait for the (never running) agent: enough
        // workers that webhook jobs never queue behind them.
        ("KUBEIFY_JOBS_CONCURRENCY", "16"),
    ];
    env.extend_from_slice(extra);
    let s = common::start_with_key(&db, &common::master_key(), &env).await;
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

/// The client address the slow-delivery test sends as (through a trusted
/// proxy, 127.0.0.1): the read slots are per address and process-wide, so
/// stalling 127.0.0.1's own would hold up every other test's deliveries.
const SLOW_CLIENT: &str = "198.51.100.7";

/// Starts a webhook delivery from [`SLOW_CLIENT`] whose body never
/// finishes (`Content-Length` promises more than is sent). Returns the
/// open connection.
async fn stalled_delivery(url: &str) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt as _;
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let mut s = tokio::net::TcpStream::connect(host).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {host}\r\ncontent-type: application/json\r\n\
         x-forwarded-for: {SLOW_CLIENT}\r\n\
         x-github-event: push\r\nx-github-delivery: {}\r\n\
         x-hub-signature-256: sha256=00\r\ncontent-length: 1000\r\n\r\n{{",
        Uuid::new_v4()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    s
}

/// Security review (low): slow senders cannot hold the webhook's read
/// slots. One address reads at most two deliveries at a time (further
/// ones wait for a slot, and are refused after the slot wait), other
/// addresses are not held up, and a body must arrive within the read
/// deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_webhook_deliveries_are_bounded() {
    use kubeify_server::github::webhook::READ_DEADLINE;
    use tokio::io::AsyncReadExt as _;
    let c = setup_with(&[("KUBEIFY_SERVER_RATE_LIMIT_TRUSTED_PROXIES", "127.0.0.1")]).await;
    let slow = Hook {
        url: c.hook.url.clone(),
        http: reqwest::Client::builder()
            .default_headers(
                [(
                    "x-forwarded-for".parse().unwrap(),
                    SLOW_CLIENT.parse().unwrap(),
                )]
                .into_iter()
                .collect(),
            )
            .build()
            .unwrap(),
    };
    let stalled_at = std::time::Instant::now();
    let mut a = stalled_delivery(&c.hook.url).await;
    let mut b = stalled_delivery(&c.hook.url).await;
    // Both hold a read slot.
    tokio::time::sleep(Duration::from_millis(800)).await;
    // Other addresses are not held up, and a burst from one address waits
    // its turn instead of being refused.
    let t = std::time::Instant::now();
    let ping = json!({});
    let burst = futures::future::join_all((0..6).map(|_| c.hook.send("ping", &ping))).await;
    for (st, v, _) in burst {
        assert_eq!(st, 200, "{v}");
    }
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // A third delivery from the stalled address waits for a slot, and is
    // refused when none frees up in time.
    let t = std::time::Instant::now();
    let (st, v, _) = slow.send("push", &push_payload("main", SHA1, "x")).await;
    assert_eq!(st, 429, "{v}");
    assert!(t.elapsed() >= Duration::from_secs(8), "{:?}", t.elapsed());
    // The deadline ends both reads with 408.
    for conn in [&mut a, &mut b] {
        let mut buf = vec![0_u8; 512];
        let n = tokio::time::timeout(READ_DEADLINE + Duration::from_secs(10), conn.read(&mut buf))
            .await
            .expect("the server answers within the read deadline")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    }
    assert!(stalled_at.elapsed() < READ_DEADLINE + Duration::from_secs(5));
    drop((a, b));
    // The slots are free again.
    let (st, v, _) = slow.send("ping", &json!({})).await;
    assert_eq!(st, 200, "{v}");
    c.s.shutdown().await;
}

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

    // Commit statuses: pending first, then failure (nothing can build: the
    // app's server never connects), with the dashboard link and the resource's context.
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
    common::add_member(
        api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": viewer.id, "role_id": kubeify_core::authz::BuiltinRole::Viewer.id()}),
    )
    .await;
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
/// Repositories record GitHub's `pushed_at` (listing sync and push
/// webhooks) and list latest push first on request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repositories_record_pushed_at() {
    let c = setup().await;
    let (api, inst) = (&c.api, &c.installation);
    // Synced before GitHub reported any push time: unknown.
    let repos = expect(
        &api.get(&format!("/api/v1/github/installations/{inst}/repositories"))
            .await,
        200,
    );
    assert_eq!(repos["items"][0]["pushed_at"], Value::Null, "{repos}");
    {
        let mut r = c.mock.repos.lock().unwrap();
        r[0]["pushed_at"] = json!("2026-11-01T10:00:00Z");
        r.push(
            json!({"id": 502, "full_name": "acme/web", "private": false, "default_branch": "main",
            "clone_url": "https://git.test/acme/web.git", "html_url": "https://git.test/acme/web",
            "archived": false, "pushed_at": "2026-12-01T09:30:00Z"}),
        );
        r.push(
            json!({"id": 503, "full_name": "acme/aaa-never", "private": false,
            "default_branch": "main", "clone_url": "https://git.test/acme/aaa-never.git",
            "html_url": "https://git.test/acme/aaa-never", "archived": false, "pushed_at": null}),
        );
    }
    expect(
        &api.post(
            &format!("/api/v1/github/installations/{inst}/repositories/sync"),
            json!({}),
        )
        .await,
        200,
    );
    let names = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["full_name"].as_str().unwrap().to_owned())
            .collect()
    };
    let by_name = expect(
        &api.get(&format!("/api/v1/github/installations/{inst}/repositories"))
            .await,
        200,
    );
    assert_eq!(names(&by_name), ["acme/aaa-never", "acme/api", "acme/web"]);
    let pushed = expect(
        &api.get(&format!(
            "/api/v1/github/installations/{inst}/repositories?sort=pushed"
        ))
        .await,
        200,
    );
    assert_eq!(
        names(&pushed),
        ["acme/web", "acme/api", "acme/aaa-never"],
        "{pushed}"
    );
    assert_eq!(pushed["items"][0]["pushed_at"], "2026-12-01T09:30:00Z");
    assert_eq!(pushed["items"][1]["pushed_at"], "2026-11-01T10:00:00Z");
    assert_eq!(pushed["items"][2]["pushed_at"], Value::Null);
    expect(
        &api.get(&format!(
            "/api/v1/github/installations/{inst}/repositories?sort=size"
        ))
        .await,
        422,
    );

    // A push webhook (Unix seconds, as GitHub sends them there) moves
    // acme/api to the top; an older time never goes backwards. (Relative
    // to now: GitHub's 90-day replay window refuses older events.)
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut payload = push_payload("develop", SHA1, "feat");
    payload["repository"]["pushed_at"] = json!(now - 3_600);
    let (s, ack, d) = c.hook.send("push", &payload).await;
    assert_eq!(s, 202, "{ack}");
    processed(api, &c.app, &d).await;
    let pushed = expect(
        &api.get(&format!(
            "/api/v1/github/installations/{inst}/repositories?sort=pushed"
        ))
        .await,
        200,
    );
    assert_eq!(names(&pushed)[0], "acme/api", "{pushed}");
    let at = pushed["items"][0]["pushed_at"].as_str().unwrap().to_owned();
    // (Within GitHub's 90-day replay window, older than the last push.)
    payload["repository"]["pushed_at"] = json!(now - 7_200);
    let (s, ack, d) = c.hook.send("push", &payload).await;
    assert_eq!(s, 202, "{ack}");
    processed(api, &c.app, &d).await;
    let again = expect(
        &api.get(&format!(
            "/api/v1/github/installations/{inst}/repositories?sort=pushed"
        ))
        .await,
        200,
    );
    assert_eq!(again["items"][0]["pushed_at"], at.as_str());

    // A listing fetched before that push (GitHub still reports the old
    // time) synced after the webhook keeps the newer time.
    expect(
        &api.post(
            &format!("/api/v1/github/installations/{inst}/repositories/sync"),
            json!({}),
        )
        .await,
        200,
    );
    let synced = expect(
        &api.get(&format!(
            "/api/v1/github/installations/{inst}/repositories?sort=pushed"
        ))
        .await,
        200,
    );
    assert_eq!(names(&synced)[0], "acme/api", "{synced}");
    assert_eq!(synced["items"][0]["pushed_at"], at.as_str(), "{synced}");
    // A newer time from a listing still moves it forward.
    c.mock.repos.lock().unwrap()[0]["pushed_at"] = json!(
        (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    );
    expect(
        &api.post(
            &format!("/api/v1/github/installations/{inst}/repositories/sync"),
            json!({}),
        )
        .await,
        200,
    );
    let later = expect(
        &api.get(&format!(
            "/api/v1/github/installations/{inst}/repositories?sort=pushed"
        ))
        .await,
        200,
    );
    assert_ne!(later["items"][0]["pushed_at"], at.as_str(), "{later}");
}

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
    // A base for preview names.
    expect(
        &api.put(
            "/api/v1/instance/routing",
            json!({"preview_base_domain": "previews.gh-test.net"}),
        )
        .await,
        200,
    );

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
    // Its preview name comes from the routing leader woken by the new
    // preview, well before the leader's 60 s backstop (and without a
    // successful deploy).
    let domains_url = format!("/api/v1/resources/{prid}/domains");
    wait_for("preview domain", Duration::from_secs(20), || async {
        let l = expect(&api.get(&domains_url).await, 200);
        l["domains"]
            .as_array()
            .is_some_and(|a| a.iter().any(|d| d["kind"] == "preview"))
    })
    .await;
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
    // P4 R1: turning fork previews off closes the fork's live preview.
    assert!(env_by_slug(api, &c.project, &pslug(8)).await.is_none());
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 10, SHA3, 999, false))
        .await;
    assert!(
        processed(api, app, &d)
            .await
            .1
            .contains("forks are not previewed")
    );
    // The freed slot: the skipped same-repository pull request gets its
    // preview with its next commit.
    let (_, _, d) = hook
        .send(
            "pull_request",
            &pr_payload("synchronize", 9, SHA3, 501, false),
        )
        .await;
    let (_, res) = processed(api, app, &d).await;
    assert!(res.contains("preview created"), "{res}");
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
    sqlx::query("UPDATE github_previews SET last_event_at = now() - interval '4 days' WHERE pull_request = 9")
        .execute(&c.db.pool)
        .await
        .unwrap();
    kubeify_server::github::report::housekeeping(c.s.state())
        .await
        .unwrap();
    assert!(env_by_slug(api, &c.project, &pslug(9)).await.is_none());
    let previews = expect(
        &api.get(&format!("/api/v1/environments/{}/github/previews", c.env))
            .await,
        200,
    );
    let item = |n: i64| {
        previews["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pull_request"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(item(9)["state"], "expired");
    assert_eq!(item(8)["state"], "closed");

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
/// here: the app's server never connects).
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

/// Phase 4 council fixes: comment claims, secrets withdrawn when the
/// template stops allowing them, late notes never reopen a preview, slug
/// collisions skip, failed copies retry, late terminal statuses sync, and
/// large payloads are not kept after processing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn preview_and_reporting_council_fixes() {
    use kubeify_db::github as gdb;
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
    // A copy that does not build from the pull request.
    let cache = expect(
        &api.post(
            &format!("/api/v1/environments/{}/resources", c.env),
            json!({"name": "cache", "kind": "app", "placement": {"server_id": c.server_id},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"},
                            "files": [{"path": "/etc/cache/key.pem", "secret": true},
                                      {"path": "/etc/cache/plain.txt"}]},
                   "files": [{"path": "/etc/cache/key.pem", "content": "file-s3cret-KEY"},
                             {"path": "/etc/cache/plain.txt", "content": "plain"}]}),
        )
        .await,
        201,
    );
    let cache_id = cache["id"].as_str().unwrap().to_owned();
    expect(
        &api.post(
            &format!("/api/v1/resources/{cache_id}/variables"),
            json!({"name": "TOKEN", "value": "t0ken-value", "secret": true}),
        )
        .await,
        201,
    );
    let settings = format!("/api/v1/environments/{}/github/preview-settings", c.env);
    expect(
        &api.put(
            &settings,
            json!({"enabled": true, "include_secrets": true, "max_previews": 10}),
        )
        .await,
        200,
    );
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 21, SHA1, 501, false))
        .await;
    let (st, res) = processed(api, app, &d).await;
    assert_eq!(st, "processed", "{res}");
    let penv = env_by_slug(api, &c.project, &pslug(21)).await.unwrap();
    let penv_id = penv["id"].as_str().unwrap().to_owned();
    let list = expect(
        &api.get(&format!("/api/v1/environments/{penv_id}/resources"))
            .await,
        200,
    );
    let copy = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["slug"] == "cache")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(secret_value(api, &copy, "TOKEN").await, "t0ken-value");
    let file = |resource: String, path: &'static str| async move {
        expect(
            &api.post(
                &format!("/api/v1/resources/{resource}/files/reveal"),
                json!({"path": path}),
            )
            .await,
            200,
        )["content"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        file(copy.clone(), "/etc/cache/key.pem").await,
        "file-s3cret-KEY"
    );

    // F7: the copy's first deploy failed; the next update retries it (once
    // per head commit).
    assert_eq!(deployments(&c.db, &copy).await.len(), 1);
    sqlx::query(
        "UPDATE deployments SET state = 'failed', finished_at = now() WHERE resource_id = $1::uuid",
    )
    .bind(&copy)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let (_, _, d) = hook
        .send(
            "pull_request",
            &pr_payload("synchronize", 21, SHA2, 501, false),
        )
        .await;
    processed(api, app, &d).await;
    assert_eq!(deployments(&c.db, &copy).await.len(), 2);

    // F1: comment work is claimed with one statement (a second claim
    // within two minutes gets nothing).
    let pid: Uuid = sqlx::query_scalar("SELECT id FROM github_previews WHERE pull_request = 21")
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE github_previews SET comment_claimed_until = NULL WHERE id = $1")
        .bind(pid)
        .execute(&c.db.pool)
        .await
        .unwrap();
    assert!(
        gdb::claim_preview_comment(&c.db.pool, pid)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        gdb::claim_preview_comment(&c.db.pool, pid)
            .await
            .unwrap()
            .is_none()
    );
    // N3: the holder extends its claim before calling GitHub; a stale
    // holder (whose claim lapsed and was taken over) cannot.
    let held = gdb::preview_comment_claim(&c.db.pool, pid)
        .await
        .unwrap()
        .unwrap();
    let renewed = gdb::refresh_preview_comment_claim(&c.db.pool, pid, held)
        .await
        .unwrap()
        .unwrap();
    assert!(renewed >= held);
    assert!(
        gdb::refresh_preview_comment_claim(&c.db.pool, pid, held)
            .await
            .unwrap()
            .is_none()
            || renewed == held,
        "the old claim value no longer refreshes"
    );
    sqlx::query(
        "UPDATE github_previews SET comment_claimed_until = now() - interval '1 second' WHERE id = $1",
    )
    .bind(pid)
    .execute(&c.db.pool)
    .await
    .unwrap();
    let lapsed = gdb::refresh_preview_comment_claim(&c.db.pool, pid, renewed)
        .await
        .unwrap();
    assert!(lapsed.is_none(), "a lapsed claim is not extended");
    assert!(
        gdb::claim_preview_comment(&c.db.pool, pid)
            .await
            .unwrap()
            .is_some(),
        "another worker takes it over"
    );
    gdb::release_preview_comment(&c.db.pool, pid).await.unwrap();

    // F2: secret copying turned off: the copied values are blanked (names
    // stay; plain values stay). Council R2 (DS P4 N2): by the settings
    // change itself, before any housekeeping pass, so a pull request event
    // right after it never deploys them.
    expect(
        &api.put(
            &settings,
            json!({"enabled": true, "include_secrets": false, "max_previews": 10}),
        )
        .await,
        200,
    );
    assert_eq!(secret_value(api, &copy, "TOKEN").await, "");
    assert_eq!(file(copy.clone(), "/etc/cache/key.pem").await, "");
    kubeify_server::github::report::housekeeping(c.s.state())
        .await
        .unwrap();
    assert_eq!(secret_value(api, &copy, "TOKEN").await, "");
    // Copied secret files too (the next deploy would mount them): the
    // path stays, the content is gone; plain files stay.
    assert_eq!(file(copy.clone(), "/etc/cache/key.pem").await, "");
    let copy_id = Uuid::parse_str(&copy).unwrap();
    let paths: Vec<(String, bool)> = sqlx::query_as(
        "SELECT path, secret FROM resource_files WHERE resource_id = $1 ORDER BY path",
    )
    .bind(copy_id)
    .fetch_all(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(
        paths,
        [
            ("/etc/cache/key.pem".to_owned(), true),
            ("/etc/cache/plain.txt".to_owned(), false)
        ]
    );
    let plain: Vec<u8> = sqlx::query_scalar(
        "SELECT content FROM resource_files WHERE resource_id = $1 AND path = '/etc/cache/plain.txt'",
    )
    .bind(copy_id)
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(plain, b"plain");
    let (inc, state): (bool, String) =
        sqlx::query_as("SELECT secrets_included, state FROM github_previews WHERE id = $1")
            .bind(pid)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert!(!inc);
    assert_eq!(state, "active");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'github.preview.secrets_withdrawn'",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'github.preview.secrets_withdrawn'",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(meta["files"], 1, "{meta}");
    // The template's own secrets are untouched.
    assert_eq!(secret_value(api, &cache_id, "TOKEN").await, "t0ken-value");
    assert_eq!(
        file(cache_id.clone(), "/etc/cache/key.pem").await,
        "file-s3cret-KEY"
    );

    // F4: a late note never brings a closed preview back.
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("closed", 21, SHA2, 501, false))
        .await;
    processed(api, app, &d).await;
    assert!(
        !gdb::set_active_preview_note(&c.db.pool, pid, "late")
            .await
            .unwrap()
    );
    let state: String = sqlx::query_scalar("SELECT state FROM github_previews WHERE id = $1")
        .bind(pid)
        .fetch_one(&c.db.pool)
        .await
        .unwrap();
    assert_eq!(state, "closed");

    // F6: an environment already holding the preview's slug (one made
    // before `pr-` was reserved — the API refuses it now): skipped with a
    // note, not a failed delivery.
    let refused = expect(
        &api.post(
            &format!("/api/v1/projects/{}/environments", c.project),
            json!({"name": "Squatter", "slug": pslug(22)}),
        )
        .await,
        422,
    );
    assert_eq!(refused["errors"][0]["code"], "name_reserved", "{refused}");
    sqlx::query(
        "INSERT INTO environments (id, org_id, project_id, slug, name)
         SELECT gen_random_uuid(), org_id, id, $2, 'Squatter' FROM projects WHERE id = $1",
    )
    .bind(Uuid::parse_str(&c.project).unwrap())
    .bind(pslug(22))
    .execute(&c.db.pool)
    .await
    .unwrap();
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("opened", 22, SHA1, 501, false))
        .await;
    let (st, res) = processed(api, app, &d).await;
    assert_eq!(st, "processed", "{res}");
    assert!(res.contains("already exists"), "{res}");

    // F3: a status still pending for a deployment that finished days
    // after the status was created is synced.
    let sid: Uuid = sqlx::query_scalar(
        "SELECT s.id FROM github_commit_statuses s WHERE s.deployment_id IS NOT NULL LIMIT 1",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap_or_else(|_| panic!("a tracked status"));
    sqlx::query(
        "UPDATE github_commit_statuses SET created_at = now() - interval '3 days', desired_state = 'pending' WHERE id = $1",
    )
    .bind(sid)
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE deployments SET state = 'failed', finished_at = now()
         WHERE id = (SELECT deployment_id FROM github_commit_statuses WHERE id = $1)",
    )
    .bind(sid)
    .execute(&c.db.pool)
    .await
    .unwrap();
    gdb::sync_status_states(&c.db.pool).await.unwrap();
    let desired: String =
        sqlx::query_scalar("SELECT desired_state FROM github_commit_statuses WHERE id = $1")
            .bind(sid)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(desired, "failure");

    // F9: a large payload is processed, then only a marker is kept.
    let mut big = push_payload("other-branch", SHA3, "big");
    big["padding"] = json!("x".repeat(1_200_000));
    let (_, _, d) = hook.send("push", &big).await;
    processed(api, app, &d).await;
    let stored: Value =
        sqlx::query_scalar("SELECT payload FROM github_deliveries WHERE delivery_id = $1")
            .bind(&d)
            .fetch_one(&c.db.pool)
            .await
            .unwrap();
    assert_eq!(
        stored["truncated"],
        true,
        "{}",
        &stored.to_string()[..200.min(stored.to_string().len())]
    );
    assert!(stored["bytes"].as_i64().unwrap() > 1_200_000);
    assert_eq!(stored["sha256"].as_str().unwrap().len(), 64);
}

/// P4 council R1: preview settings changes and installation suspension
/// revoke previews; a pull request closed while suspended still tears its
/// previews down; waiting deploys go with the installation; environment
/// views carry the preview marker; user environments cannot take the
/// reserved `pr-` prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn previews_are_revoked_by_settings_and_suspension() {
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
    let settings = format!("/api/v1/environments/{}/github/preview-settings", c.env);
    expect(
        &api.put(
            &settings,
            json!({"enabled": true, "fork_previews": true, "max_previews": 10, "ttl_hours": 24}),
        )
        .await,
        200,
    );
    let previews = || async {
        expect(
            &api.get(&format!("/api/v1/environments/{}/github/previews", c.env))
                .await,
            200,
        )["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["pull_request"].as_i64().unwrap(),
                    p["state"].as_str().unwrap().to_owned(),
                )
            })
            .collect::<std::collections::BTreeMap<i64, String>>()
    };
    let open = |n: i64, head_repo: i64| {
        let p = pr_payload("opened", n, SHA1, head_repo, false);
        async move {
            let (_, _, d) = hook.send("pull_request", &p).await;
            processed(api, app, &d).await
        }
    };
    let (st, res) = open(11, 501).await;
    assert!(res.contains("preview created"), "{st} {res}");
    let (st, res) = open(12, 999).await;
    assert!(res.contains("preview created"), "{st} {res}");
    let pv = previews().await;
    assert_eq!((pv[&11].as_str(), pv[&12].as_str()), ("active", "active"));

    // Environment views carry the marker (not a slug guess).
    let penv = env_by_slug(api, &c.project, &pslug(11)).await.unwrap();
    assert_eq!(penv["preview"], true, "{penv}");
    let template = expect(
        &api.get(&format!("/api/v1/environments/{}", c.env)).await,
        200,
    );
    assert_eq!(template["preview"], false);
    let one = expect(
        &api.get(&format!(
            "/api/v1/environments/{}",
            penv["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    assert_eq!(one["preview"], true);
    let detail = expect(
        &api.get(&format!("/api/v1/projects/{}", c.project)).await,
        200,
    );
    assert!(
        detail["environments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["preview"] == true)
    );
    // `pr-` is reserved for previews.
    let reserved = expect(
        &api.post(
            &format!("/api/v1/projects/{}/environments", c.project),
            json!({"name": "PR 5 staging"}),
        )
        .await,
        422,
    );
    assert_eq!(reserved["errors"][0]["code"], "name_reserved", "{reserved}");
    expect(
        &api.post(
            &format!("/api/v1/projects/{}/environments", c.project),
            json!({"name": "Staging", "slug": "pr-9-x"}),
        )
        .await,
        422,
    );
    expect(
        &api.patch(
            &format!("/api/v1/environments/{}", c.env),
            json!({"slug": "pr-1-prod"}),
        )
        .await,
        422,
    );

    // Fork previews turned off: the fork's preview is closed at once (its
    // environment removed); the same-repository one stays.
    expect(
        &api.put(
            &settings,
            json!({"enabled": true, "fork_previews": false, "max_previews": 10, "ttl_hours": 24}),
        )
        .await,
        200,
    );
    let pv = previews().await;
    assert_eq!((pv[&11].as_str(), pv[&12].as_str()), ("active", "closed"));
    assert!(env_by_slug(api, &c.project, &pslug(12)).await.is_none());
    // Previews turned off: every preview is closed.
    expect(
        &api.put(
            &settings,
            json!({"enabled": false, "max_previews": 10, "ttl_hours": 24}),
        )
        .await,
        200,
    );
    assert_eq!(previews().await[&11], "closed");
    assert!(env_by_slug(api, &c.project, &pslug(11)).await.is_none());

    // Suspension: previews closed, waiting deploys dropped.
    expect(
        &api.put(
            &settings,
            json!({"enabled": true, "max_previews": 10, "ttl_hours": 24}),
        )
        .await,
        200,
    );
    let (_, res) = open(13, 501).await;
    assert!(res.contains("preview created"), "{res}");
    let inst = Uuid::parse_str(&c.installation).unwrap();
    let waiting = |key: &'static str| {
        let (pool, rid) = (c.db.pool.clone(), Uuid::parse_str(&rid).unwrap());
        async move {
            sqlx::query(
                "INSERT INTO github_pending_deploys (resource_id, key, generation, org_id, installation_ref,
                     delivery_id, received_at, origin)
                 VALUES ($1, $2, gen_random_uuid(), $3, $4, 'd-test', now(), '{}'::jsonb)",
            )
            .bind(rid)
            .bind(key)
            .bind(c.org)
            .bind(inst)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let pending = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM github_pending_deploys WHERE installation_ref = $1 AND state = 'pending'",
        )
        .bind(inst)
        .fetch_one(&c.db.pool)
        .await
        .unwrap()
    };
    waiting("branch:main").await;
    assert_eq!(pending().await, 1);
    let mut suspend = installation_payload();
    suspend["action"] = json!("suspend");
    let (_, _, d) = hook.send("installation", &suspend).await;
    let (st, res) = processed(api, app, &d).await;
    assert_eq!(st, "processed", "{res}");
    assert!(
        res.contains("1 preview(s) removed") && res.contains("1 waiting deploy(s) dropped"),
        "{res}"
    );
    assert_eq!(previews().await[&13], "closed");
    assert_eq!(pending().await, 0);
    // While suspended: nothing new is previewed...
    let (st, res) = open(14, 501).await;
    assert_eq!(st, "ignored", "{res}");
    // ...but a closed pull request is still processed (teardown only).
    let (_, _, d) = hook
        .send("pull_request", &pr_payload("closed", 13, SHA1, 501, true))
        .await;
    let (st, res) = processed(api, app, &d).await;
    assert_eq!(st, "processed", "{res}");

    // Uninstalled: its waiting deploys go with it.
    let mut unsuspend = installation_payload();
    unsuspend["action"] = json!("unsuspend");
    let (_, _, d) = hook.send("installation", &unsuspend).await;
    processed(api, app, &d).await;
    waiting("branch:other").await;
    assert_eq!(pending().await, 1);
    let mut uninstall = installation_payload();
    uninstall["action"] = json!("deleted");
    let (_, _, d) = hook.send("installation", &uninstall).await;
    processed(api, app, &d).await;
    assert_eq!(pending().await, 0);
}
