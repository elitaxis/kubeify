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

#[path = "github/analytics.rs"]
mod analytics;
mod common;
mod github_mock;
#[path = "github/shared.rs"]
mod shared;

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
    // The URL the manifest registered is Kubeify's own: start-up may move
    // it when the public URL changes (n84).
    let (own,): (Option<String>,) =
        sqlx::query_as("SELECT own_url FROM github_app_webhook_sync WHERE app_id = $1::uuid")
            .bind(&app)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        own.as_deref(),
        flow["manifest"]["hook_attributes"]["url"].as_str()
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
async fn remediation_policy_controls_running_repositories() {
    use kubeify_db::vulnscan::remediation_targets;

    let c = setup().await;
    let path = format!(
        "/api/v1/github/installations/{}/vulnerability-remediation",
        c.installation
    );
    let disabled = json!({"default_enabled": false, "included": [], "excluded": []});
    let initial = expect(&c.api.get(&path).await, 200);
    assert!(initial["revision"].is_string());
    assert_eq!(initial["default_enabled"], false);
    let resource = expect(
        &c.api
            .post(
                &format!("/api/v1/environments/{}/resources", c.env),
                github_app_body("web", &c.installation, &c.server_id, "acme/api", "main"),
            )
            .await,
        201,
    );
    let pool = &c.db.pool;
    sqlx::query(
        "WITH release AS (
            INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id,
                                     server_id, number, trigger, state, finished_at, config)
            SELECT $1, org_id, project_id, environment_id, id, server_id,
                   1, 'deploy', 'succeeded', now(), $3
            FROM resources WHERE id = $2::uuid
            RETURNING id, resource_id
         )
         UPDATE resources r SET current_deployment_id = d.id, desired_state = 'running'
         FROM release d WHERE r.id = d.resource_id",
    )
    .bind(Uuid::now_v7())
    .bind(resource["id"].as_str().unwrap())
    .bind(json!({"source": resource["spec"]["source"]}))
    .execute(pool)
    .await
    .unwrap();

    let configured = vec![(Uuid::parse_str(&c.installation).unwrap(), 501)];
    assert_eq!(
        remediation_targets(pool, &configured).await.unwrap(),
        configured
    );
    let mut previous = initial.clone();
    for (mut policy, enabled) in [
        (
            json!({"default_enabled": true, "included": [], "excluded": [501]}),
            false,
        ),
        (
            json!({"default_enabled": true, "included": [], "excluded": []}),
            true,
        ),
        (
            json!({"default_enabled": false, "included": [501], "excluded": []}),
            true,
        ),
        (disabled, false),
    ] {
        policy["revision"] = previous["revision"].clone();
        let saved = expect(&c.api.put(&path, policy).await, 200);
        assert_eq!(expect(&c.api.get(&path).await, 200), saved);
        if previous == initial {
            // A second administrator's stale save cannot remove the exclusion.
            expect(&c.api.put(&path, initial.clone()).await, 409);
        }
        previous = saved;
        // A saved policy supersedes even a matching server configuration.
        let expected = if enabled { configured.as_slice() } else { &[] };
        assert_eq!(
            remediation_targets(pool, &configured).await.unwrap(),
            expected
        );
        assert_eq!(remediation_targets(pool, &[]).await.unwrap(), expected);
    }
    for invalid in [
        json!({"default_enabled": true, "included": [501], "excluded": [501]}),
        json!({"default_enabled": true, "included": [], "excluded": [987654]}),
    ] {
        expect(&c.api.put(&path, invalid).await, 422);
    }
    assert!(
        remediation_targets(pool, &configured)
            .await
            .unwrap()
            .is_empty()
    );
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
    assert!(res.contains("Skipped 1 app."), "{res}");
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
    assert!(res.contains("No environment makes previews"), "{res}");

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
    assert!(res.contains("secret values left out"), "{res}");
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
    assert!(
        res.contains("blocks deploys from pull requests made from forks"),
        "{res}"
    );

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
    assert!(
        processed(api, app, &d)
            .await
            .1
            .contains("was merged. Removed 1 preview.")
    );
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

/// The app's webhook URL at GitHub follows `server.public_base_url`
/// (n81): at start-up a Kubeify webhook URL under an old base is updated,
/// one Kubeify didn't set is left alone and reported, an admin can point
/// it at Kubeify anyway, and a failed update is recorded for the
/// dashboard's warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhook_url_follows_the_public_url() {
    let (mock_url, mock) = start_mock("https://git.test", "https://git.test").await;
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let key = common::master_key();
    let first = common::start_with_key(&db, &key, &[]).await;
    let api = Api::new(&first, Some(&owner));
    let a = expect(
        &api.post(
            &format!("/api/v1/orgs/{org}/github/apps"),
            json!({"app_id": 4242, "private_key": TEST_PEM, "webhook_secret": WEBHOOK_SECRET,
                   "web_url": "https://git.test", "api_url": mock_url}),
        )
        .await,
        201,
    );
    let app = a["id"].as_str().unwrap().to_owned();
    let old = format!("https://kubeify.test/api/v1/github/webhooks/{app}");
    let new = format!("https://cloud.kubeify.test/api/v1/github/webhooks/{app}");
    // GitHub delivers to Kubeify's URL: a check records it as Kubeify's
    // own (an imported app's URL is the owner's until then).
    mock.seen.lock().unwrap().hook_url = old.clone();
    let v = expect(
        &api.post(
            &format!("/api/v1/github/apps/{app}/webhook/sync"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(v["webhook_sync"]["outcome"], "ok", "{v}");
    assert!(mock.seen.lock().unwrap().hook_patches.is_empty());
    first.shutdown().await;

    // Restarted with another public URL: the old Kubeify URL is replaced.
    let moved = [(
        "KUBEIFY_SERVER_PUBLIC_BASE_URL",
        "https://cloud.kubeify.test",
    )];
    let second = common::start_with_key(&db, &key, &moved).await;
    let api = Api::new(&second, Some(&owner));
    let view = |api: Api| {
        let app = app.clone();
        async move { expect(&api.get(&format!("/api/v1/github/apps/{app}")).await, 200) }
    };
    wait_for(
        "the start-up webhook check",
        Duration::from_secs(30),
        || {
            let api = api.clone();
            async move { view(api).await["webhook_sync"]["outcome"] == "updated" }
        },
    )
    .await;
    let v = view(api.clone()).await;
    assert_eq!(v["webhook_url"], new);
    assert_eq!(v["webhook_sync"]["github_url"], old);
    assert_eq!(v["webhook_sync"]["expected_url"], new);
    assert_eq!(mock.seen.lock().unwrap().hook_url, new);
    assert_eq!(mock.seen.lock().unwrap().hook_patches, vec![new.clone()]);
    let (target, metadata): (String, Value) = sqlx::query_as(
        "SELECT target_id, metadata FROM audit_log WHERE action = 'github_app.webhook_url_update'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(target, app);
    assert_eq!(metadata["from"], old);
    assert_eq!(metadata["to"], new);
    second.shutdown().await;

    // A relay of the owner's that keeps Kubeify's path under another host
    // is not Kubeify's URL: left alone at start-up.
    let path_relay = format!("https://relay.example.com/api/v1/github/webhooks/{app}");
    mock.seen.lock().unwrap().hook_url = path_relay.clone();
    let relayed = common::start_with_key(&db, &key, &moved).await;
    let api = Api::new(&relayed, Some(&owner));
    wait_for(
        "the start-up webhook check",
        Duration::from_secs(30),
        || {
            let api = api.clone();
            async move { view(api).await["webhook_sync"]["outcome"] == "foreign" }
        },
    )
    .await;
    assert_eq!(mock.seen.lock().unwrap().hook_url, path_relay);
    assert_eq!(mock.seen.lock().unwrap().hook_patches.len(), 1);
    relayed.shutdown().await;

    // A URL Kubeify didn't set (a relay) is left alone at start-up.
    let relay = "https://relay.example.com/hooks/github";
    mock.seen.lock().unwrap().hook_url = relay.to_owned();
    let third = common::start_with_key(&db, &key, &moved).await;
    let api = Api::new(&third, Some(&owner));
    wait_for(
        "the start-up webhook check",
        Duration::from_secs(30),
        || {
            let api = api.clone();
            // "foreign" alone may still be the last server's check.
            async move { view(api).await["webhook_sync"]["github_url"] == relay }
        },
    )
    .await;
    let v = view(api.clone()).await;
    assert_eq!(v["webhook_sync"]["outcome"], "foreign");
    assert!(
        v["webhook_sync"]["message"]
            .as_str()
            .unwrap()
            .contains(relay)
    );
    assert_eq!(mock.seen.lock().unwrap().hook_url, relay);
    assert_eq!(mock.seen.lock().unwrap().hook_patches.len(), 1);

    // An admin points it at Kubeify anyway.
    let v = expect(
        &api.post(
            &format!("/api/v1/github/apps/{app}/webhook/sync"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(v["webhook_sync"]["outcome"], "updated");
    assert_eq!(v["webhook_sync"]["github_url"], relay);
    assert_eq!(mock.seen.lock().unwrap().hook_url, new);
    // Already right: nothing to change.
    let v = expect(
        &api.post(
            &format!("/api/v1/github/apps/{app}/webhook/sync"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(v["webhook_sync"]["outcome"], "ok");
    assert_eq!(mock.seen.lock().unwrap().hook_patches.len(), 2);

    // GitHub refuses the change: recorded, the list shows it for the warning.
    {
        let mut seen = mock.seen.lock().unwrap();
        seen.hook_url = old.clone();
        seen.fail_hook_patch = true;
    }
    let v = expect(
        &api.post(
            &format!("/api/v1/github/apps/{app}/webhook/sync"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(v["webhook_sync"]["outcome"], "failed");
    assert!(
        v["webhook_sync"]["message"]
            .as_str()
            .unwrap()
            .contains("couldn't change"),
        "{v}"
    );
    let list = expect(
        &api.get(&format!("/api/v1/orgs/{org}/github/apps")).await,
        200,
    );
    assert_eq!(list["items"][0]["webhook_sync"]["outcome"], "failed");
    assert_eq!(mock.seen.lock().unwrap().hook_url, old);

    // Only owners and admins (provider:manage) may change it.
    let member = common::user(&db, "maintainer@example.com").await;
    common::add_member(
        &api,
        &format!("/api/v1/orgs/{org}/members"),
        json!({"user_id": member.id, "role_id": kubeify_core::authz::BuiltinRole::Maintainer.id()}),
    )
    .await;
    let as_member = Api::new(&third, Some(&member));
    expect(
        &as_member
            .post(
                &format!("/api/v1/github/apps/{app}/webhook/sync"),
                json!({}),
            )
            .await,
        403,
    );
    third.shutdown().await;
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
    let s = hook.declare_body("huge", 26 * 1024 * 1024).await;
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
    assert!(res.contains("Removed 1 preview."), "{res}");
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
    assert!(res.contains("Removed 1 preview."), "{res}");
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
        res.contains("Removed 1 preview and cancelled 1 waiting deploy."),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_settings_require_server_and_repository_access() {
    use kubeify_core::authz::BuiltinRole;
    use kubeify_db::{github, tenancy};

    let c = setup().await;
    let api = &c.api;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    let repo = json!({"installation_id": c.installation, "repository_id": 501});
    let enable =
        json!({"enabled": true, "slots": 2, "cache_enabled": true, "repositories": [repo]});
    let defaults = expect(&api.get(&path).await, 200);
    assert_eq!(
        defaults,
        json!({"enabled": false, "slots": 1, "cache_enabled": false,
        "services_ready":false,"services_enabled":false,"shared_cache_enabled":false,"cleanup_pending":false, "docker_ready":false, "docker_cache_enabled": false, "allow_public": false, "last_error": null, "can_edit_repositories": true,
        "repositories": [], "hidden_repositories": 0, "active": 0})
    );

    for invalid in [
        json!({"enabled": true}),
        json!({"enabled": true, "slots": 0, "repositories": [repo]}),
        json!({"enabled": true, "slots": 9, "repositories": [repo]}),
        json!({"enabled": true, "repositories": [repo, repo]}),
        json!({"enabled": true, "repositories": [{"installation_id": c.installation, "repository_id": 999}]}),
    ] {
        expect(&api.put(&path, invalid).await, 422);
    }
    let app = Uuid::parse_str(&c.app).unwrap();
    github::set_installation_suspended(&c.db.pool, app, 77, true)
        .await
        .unwrap();
    expect(&api.put(&path, enable.clone()).await, 422);
    github::set_installation_suspended(&c.db.pool, app, 77, false)
        .await
        .unwrap();

    let dedicate = format!("/api/v1/servers/{}/dedication", c.server_id);
    let other = expect(
        &api.post("/api/v1/orgs", json!({"name": "Other"})).await,
        201,
    );
    expect(
        &api.put(&dedicate, json!({"org_id": other["id"]})).await,
        200,
    );
    expect(&api.put(&path, enable.clone()).await, 409);
    expect(&api.put(&dedicate, json!({"org_id": c.org})).await, 200);
    let user = common::user(&c.db, "server-admin@example.com").await;
    let admin = Api::new(&c.s, Some(&user));
    expect(&admin.get(&path).await, 403);
    expect(&admin.put(&path, enable.clone()).await, 403);
    tenancy::set_instance_admin(&c.db.pool, user.id, true)
        .await
        .unwrap();
    assert_eq!(expect(&api.get(&path).await, 200), defaults);

    let configured = expect(&api.put(&path, enable.clone()).await, 200);
    assert_eq!(configured["enabled"], true);
    assert_eq!(configured["slots"], 2);
    assert_eq!(configured["cache_enabled"], true);
    assert_eq!(configured["repositories"][0]["full_name"], "acme/api");
    assert_eq!(configured["repositories"][0]["private"], true);
    assert_eq!(configured["can_edit_repositories"], true);
    assert_eq!(expect(&api.get(&path).await, 200), configured);

    // A second installation of the same repository would deliver
    // duplicate workflow demand. Reject it even on a different server.
    let other_install = Uuid::now_v7();
    let other_server = Uuid::now_v7();
    sqlx::query("INSERT INTO github_installations (id,app_ref,org_id,installation_id,account_login,account_type)
                 SELECT $1,app_ref,org_id,78,account_login,account_type FROM github_installations WHERE id=$2")
        .bind(other_install).bind(Uuid::parse_str(&c.installation).unwrap()).execute(&c.db.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO github_repositories (installation_ref,repository_id,full_name,clone_url)
                 VALUES ($1,501,'acme/api','https://github.com/acme/api.git')",
    )
    .bind(other_install)
    .execute(&c.db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO servers (id,name) VALUES ($1,'other-runner')")
        .bind(other_server)
        .execute(&c.db.pool)
        .await
        .unwrap();
    expect(&api.put(&format!("/api/v1/servers/{other_server}/github-runners"),
        json!({"enabled":true,"repositories":[{"installation_id":other_install,"repository_id":501}]})).await,409);

    // An instance administrator gains no implicit access to private orgs.
    let hidden = expect(&admin.get(&path).await, 200);
    assert_eq!(hidden["hidden_repositories"], 1);
    assert_eq!(hidden["can_edit_repositories"], false);
    assert_eq!(hidden["repositories"], json!([]));
    expect(&admin.put(&path, enable.clone()).await, 403);
    common::add_member(
        api,
        &format!("/api/v1/orgs/{}/members", c.org),
        json!({"user_id": user.id, "role_id": BuiltinRole::Viewer.id()}),
    )
    .await;
    let viewer = expect(&admin.get(&path).await, 200);
    assert_eq!(viewer["repositories"], configured["repositories"]);
    assert_eq!(viewer["can_edit_repositories"], false);
    expect(
        &admin.post(&format!("{path}/clear-caches"), json!({})).await,
        403,
    );
    expect(&admin.put(&path, enable.clone()).await, 403);

    // Even after disable, the slot remains occupied and the old org's
    // job prevents rededicating this server until it drains.
    let lease = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO github_runner_leases
        (id, server_id, slot, org_id, installation_ref, repository_id, job_id)
        VALUES ($1, $2, 1, $3, $4, 501, 111)",
    )
    .bind(lease)
    .bind(Uuid::parse_str(&c.server_id).unwrap())
    .bind(c.org)
    .bind(Uuid::parse_str(&c.installation).unwrap())
    .execute(&c.db.pool)
    .await
    .unwrap();
    let disabled = expect(&admin.put(&path, json!({"enabled": false})).await, 200);
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["repositories"], json!([]));
    assert_eq!(disabled["active"], 1);
    expect(
        &api.put(&dedicate, json!({"org_id": other["id"]})).await,
        409,
    );
    sqlx::query("DELETE FROM github_runner_leases WHERE id = $1")
        .bind(lease)
        .execute(&c.db.pool)
        .await
        .unwrap();
    // The server is offline. Its grant is gone immediately, while the
    // request to delete the revoked cache must survive until reconnect.
    let mut pending = defaults.clone();
    pending["cleanup_pending"] = json!(true);
    assert_eq!(expect(&api.get(&path).await, 200), pending);

    expect(&api.put(&path, enable).await, 200);
    github::delete_installation(&c.db.pool, app, 77)
        .await
        .unwrap();
    assert_eq!(
        expect(&api.get(&path).await, 200)["repositories"],
        json!([])
    );
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'server.github_runners.update'",
    )
    .fetch_one(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(audits, 3);
    c.s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_settings_check_visibility_memory_and_clear_errors() {
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    let server = Uuid::parse_str(&c.server_id).unwrap();
    let mut enable = json!({"enabled": true, "slots": 2,
        "repositories": [{"installation_id": c.installation, "repository_id": 501}]});
    sqlx::query("UPDATE github_repositories SET private = FALSE WHERE installation_ref = $1 AND repository_id = 501")
        .bind(Uuid::parse_str(&c.installation).unwrap()).execute(&c.db.pool).await.unwrap();
    let refused = expect(&c.api.put(&path, enable.clone()).await, 422);
    assert_eq!(refused["errors"][0]["field"], "allow_public");
    enable["allow_public"] = json!(true);
    let set_memory = async |bytes: u64| {
        sqlx::query("UPDATE servers SET facts = $1 WHERE id = $2")
            .bind(json!({"memory_total_bytes": bytes}))
            .bind(server)
            .execute(&c.db.pool)
            .await
            .unwrap();
    };
    set_memory((8 << 30) - 1).await;
    let refused = expect(&c.api.put(&path, enable.clone()).await, 422);
    assert_eq!(refused["errors"][0]["field"], "slots");
    set_memory(8 << 30).await;
    let enabled = expect(&c.api.put(&path, enable).await, 200);
    assert_eq!(enabled["allow_public"], true);
    assert_eq!(enabled["repositories"][0]["private"], false);

    sqlx::query(
        "UPDATE github_runner_servers SET last_error = 'registration failed' WHERE server_id = $1",
    )
    .bind(server)
    .execute(&c.db.pool)
    .await
    .unwrap();
    assert_eq!(
        expect(&c.api.get(&path).await, 200)["last_error"],
        "registration failed"
    );
    // Even if RAM has since shrunk, the admin can disable the server.
    set_memory(1 << 30).await;
    let disabled = expect(&c.api.put(&path, json!({"enabled": false})).await, 200);
    assert_eq!(disabled["last_error"], Value::Null);
    assert_eq!(disabled["allow_public"], false);
    c.s.shutdown().await;
}

async fn workflow_job(c: &Ctx, id: i64, action: &str, label: &str) -> String {
    let body = json!({
        "action": action, "installation": {"id":77}, "repository":{"id":501,"full_name":"acme/api"},
        "workflow_job":{"id":id,"labels":[label],"status":action},
        "sender":{"id":id}
    });
    let (code, ack, delivery) = c.hook.send("workflow_job", &body).await;
    if code == 200 {
        assert_eq!(ack["result"], "ignored");
        assert!(ack["delivery_id"].is_null());
        return "ignored".to_owned();
    }
    assert_eq!(code, 202);
    processed(&c.api, &c.app, &delivery).await.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_balances_only_opted_in_slots_and_seals_registrations() {
    use kubeify_core::AgentCommandId;
    use kubeify_proto::agent::v1 as pb;
    use kubeify_server::agents::commands::sealed_context;
    use prost::Message;

    let c = setup().await;
    let pool = &c.db.pool;
    assert_eq!(workflow_job(&c, 1, "queued", "kubeify").await, "ignored");
    let first = Uuid::parse_str(&c.server_id).unwrap();
    let second = Uuid::now_v7();
    let old = Uuid::now_v7();
    for (id, name) in [(second, "second"), (old, "old-agent")] {
        sqlx::query("INSERT INTO servers(id, name) VALUES ($1, $2)")
            .bind(id)
            .bind(name)
            .execute(pool)
            .await
            .unwrap();
    }
    for id in [first, second, old] {
        let settings = json!({"enabled":true,"slots":1,"cache_enabled":id == first,
            "repositories":[{"installation_id":c.installation,"repository_id":501}]});
        expect(
            &c.api
                .put(&format!("/api/v1/servers/{id}/github-runners"), settings)
                .await,
            200,
        );
    }
    assert_eq!(
        workflow_job(&c, 2, "queued", "ubuntu-latest").await,
        "ignored"
    );
    // A stale event, a terminal event received first, and three live jobs.
    for (job, action) in [
        (900, "queued"),
        (901, "completed"),
        (901, "queued"),
        (10, "queued"),
        (11, "queued"),
        (12, "queued"),
    ] {
        assert_eq!(workflow_job(&c, job, action, "kubeify").await, "processed");
    }
    assert!(c.mock.seen.lock().unwrap().runners.is_empty());
    // Stand in for two connected agents and one previous release. Their
    // streams are absent so commands stay queued for inspection.
    sqlx::query(
        "UPDATE servers SET status='online', session_id=gen_random_uuid(),
                session_instance=$1, last_seen_at=now(),
                agent_capabilities=CASE WHEN id=$2 THEN '{}' ELSE '{github_runner}' END::text[]",
    )
    .bind(c.s.state().instance_id.as_uuid())
    .bind(old)
    .execute(pool)
    .await
    .unwrap();

    wait_for("both slots to be used", Duration::from_secs(35), || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM github_runner_leases WHERE command_id IS NOT NULL",
        )
        .fetch_one(pool)
        .await
        .unwrap()
            == 2
    })
    .await;
    let rows = sqlx::query_as::<_, (Uuid, Uuid, Vec<u8>, bool, i64)>(
        "SELECT c.server_id,c.id,c.payload,c.payload_sealed,l.job_id FROM agent_commands c
         JOIN github_runner_leases l ON l.command_id=c.id WHERE c.kind='github_runner'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].0, rows[1].0);
    // Simulate both claims before GitHub reports completion. Disabling a
    // server must drain its running job and cancel only undelivered work.
    sqlx::query(
        "UPDATE agent_commands SET state='running',started_at=now(),
                 holder_instance=$1 WHERE kind='github_runner' AND state='pending'",
    )
    .bind(c.s.state().instance_id.as_uuid())
    .execute(pool)
    .await
    .unwrap();
    for (server, command, payload, sealed, job) in &rows {
        assert!(*server == first || *server == second);
        assert!(*sealed && !payload.windows(8).any(|s| s == b"Y29uZmln"));
        let plain =
            c.s.state()
                .keyring
                .decrypt(
                    &sealed_context(AgentCommandId::from_uuid(*command)),
                    payload,
                )
                .await
                .unwrap();
        let Some(pb::command::Kind::GithubRunner(r)) =
            pb::Command::decode(plain.expose()).unwrap().kind
        else {
            panic!("expected a GitHub runner command");
        };
        assert_eq!(r.jit_config, "Y29uZmln");
        assert_eq!(r.org_id, c.org.to_string());
        assert_eq!(r.cache_key.is_empty(), *server != first);
        assert!(r.docker_cache_key.is_empty());
        assert!(r.runner_name.starts_with("kubeify-"));
        assert_eq!(
            workflow_job(&c, *job, "completed", "kubeify").await,
            "processed"
        );
    }
    {
        let seen = c.mock.seen.lock().unwrap();
        assert_eq!(seen.runners.len(), 2);
        assert_eq!(seen.runners[0]["labels"], json!(["kubeify"]));
        assert!(
            seen.token_requests
                .iter()
                .any(|t| t["repository_ids"] == json!([501])
                    && t["permissions"] == json!({"actions":"read","administration":"write"}))
        );
    }
    // Even with work waiting, the disabled host gets no new command.
    let path = format!("/api/v1/servers/{first}/github-runners");
    assert_eq!(
        expect(&c.api.put(&path, json!({"enabled":false})).await, 200)["active"],
        1
    );
    sqlx::query(
        "UPDATE agent_commands SET state='succeeded', finished_at=now() WHERE kind='github_runner'",
    )
    .execute(pool)
    .await
    .unwrap();
    wait_for(
        "queued job on remaining server",
        Duration::from_secs(30),
        || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM agent_commands WHERE kind='github_runner' AND server_id=$1",
            )
            .bind(second)
            .fetch_one(pool)
            .await
            .unwrap()
                == 2
        },
    )
    .await;
    assert_eq!(expect(&c.api.get(&path).await, 200)["active"], 0);
    assert_eq!(c.mock.seen.lock().unwrap().runners.len(), 3);
    c.mock.seen.lock().unwrap().fail_runner_delete = true;
    sqlx::query("UPDATE agent_commands SET state='failed', finished_at=now() WHERE kind='github_runner' AND state='pending'")
        .execute(pool).await.unwrap();
    wait_for(
        "unused registration cleanup",
        Duration::from_secs(20),
        || async { c.mock.seen.lock().unwrap().removed_runners == [3] },
    )
    .await;
    let attempts =
        sqlx::query_scalar::<_, i32>("SELECT attempts FROM github_runner_jobs WHERE queued")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(attempts, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i32>(
            "SELECT attempts FROM github_runner_registrations WHERE runner_id=3"
        )
        .fetch_one(pool)
        .await
        .unwrap(),
        1
    );
    sqlx::query("UPDATE github_runner_registrations SET retry_at=now() WHERE runner_id=3")
        .execute(pool)
        .await
        .unwrap();
    wait_for(
        "retry of failed deletion",
        Duration::from_secs(15),
        || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT NOT EXISTS (SELECT 1 FROM github_runner_registrations WHERE runner_id=3)",
            )
            .fetch_one(pool)
            .await
            .unwrap()
        },
    )
    .await;
    assert_eq!(c.mock.seen.lock().unwrap().removed_runners, [3, 3]);
    c.s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_runner_reservations_survive_races_and_expire_on_crash() {
    use kubeify_db::github_runner_jobs as jobs;
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    expect(
        &c.api
            .put(
                &path,
                json!({"enabled":true,"slots":2,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]}),
            )
            .await,
        200,
    );
    // Stop the background dispatcher, then race two control planes against
    // the same pool without ever contacting the external API.
    c.s.shutdown().await;
    let pool = &c.db.pool;
    let app = Uuid::parse_str(&c.app).unwrap();
    sqlx::query(
        "UPDATE servers SET status='online', session_id=gen_random_uuid(),
                 agent_capabilities='{github_runner}'",
    )
    .execute(pool)
    .await
    .unwrap();
    for _ in 0..2 {
        assert!(
            jobs::observe(pool, app, 77, 501, 7, false, false, true, None)
                .await
                .unwrap()
        );
    }
    let (a, b) = tokio::join!(jobs::reserve(pool), jobs::reserve(pool));
    let claims: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
    assert_eq!(claims.len(), 1);
    assert!(jobs::reserve(pool).await.unwrap().is_none());
    let lease = &claims[0];
    // Disabling while the JIT request is in flight prevents dispatch.
    sqlx::query("UPDATE github_runner_servers SET enabled=false")
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        jobs::lock_for_dispatch(&mut tx, lease, true).await.unwrap(),
        None
    );
    tx.rollback().await.unwrap();
    sqlx::query("UPDATE github_runner_leases SET created_at=now()-interval '3 minutes'")
        .execute(pool)
        .await
        .unwrap();
    jobs::reap(pool).await.unwrap();
    sqlx::query("UPDATE github_runner_servers SET enabled=true")
        .execute(pool)
        .await
        .unwrap();
    let retry = jobs::reserve(pool).await.unwrap().unwrap();
    assert_ne!(retry.id, lease.id);
    assert_eq!(retry.slot, lease.slot);
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        jobs::lock_for_dispatch(&mut tx, &retry, true)
            .await
            .unwrap(),
        Some(false)
    );
    tx.rollback().await.unwrap();
    // The repository turned public after syncing. Recheck the live
    // visibility at dispatch and never hand a public job a local cache.
    sqlx::query("UPDATE github_runner_servers SET cache_enabled=true")
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        jobs::lock_for_dispatch(&mut tx, &retry, false)
            .await
            .unwrap(),
        None
    );
    tx.rollback().await.unwrap();
    sqlx::query("UPDATE github_runner_servers SET allow_public=true")
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        jobs::lock_for_dispatch(&mut tx, &retry, false)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        jobs::lock_for_dispatch(&mut tx, &retry, true)
            .await
            .unwrap(),
        Some(true)
    );
    tx.rollback().await.unwrap();
    // GitHub gave this worker a different job. The original still needs
    // capacity. Redelivering the second queued event cannot revive it.
    jobs::observe(pool, app, 77, 501, 8, false, false, false, Some(retry.id))
        .await
        .unwrap();
    jobs::observe(pool, app, 77, 501, 8, false, false, true, None)
        .await
        .unwrap();
    let next = jobs::reserve(pool).await.unwrap().unwrap();
    assert_ne!(next.slot, retry.slot);
    assert_eq!(next.job_id, 7);
    assert!(jobs::reserve(pool).await.unwrap().is_none());

    // After a shrink the first slot is free, but the job finishing in
    // slot two still consumes all of the remaining capacity.
    sqlx::query("UPDATE github_runner_servers SET slots=1")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM github_runner_leases WHERE id=$1")
        .bind(retry.id)
        .execute(pool)
        .await
        .unwrap();
    jobs::observe(pool, app, 77, 501, 9, false, false, true, None)
        .await
        .unwrap();
    assert!(jobs::reserve(pool).await.unwrap().is_none());
    jobs::release(pool, &next, true, None).await.unwrap();
    let smaller = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!((smaller.job_id, smaller.slot), (9, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_docker_pool_requires_opt_in_capability_and_private_repo() {
    use kubeify_core::AgentCommandId;
    use kubeify_db::github_runner_jobs as jobs;
    use kubeify_proto::agent::v1 as pb;
    use kubeify_server::agents::commands::sealed_context;
    use prost::Message;
    let c = setup().await;
    let pool = &c.db.pool;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    let mut settings = json!({"enabled":true, "allow_public":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]});
    expect(&c.api.put(&path, settings.clone()).await, 200);
    assert_eq!(
        workflow_job(&c, 490, "queued", "kubeify-docker").await,
        "ignored"
    );
    settings["docker_cache_enabled"] = json!(true);
    let saved = expect(&c.api.put(&path, settings).await, 200);
    assert_eq!(saved["docker_cache_enabled"], true);
    assert_eq!(saved["cache_enabled"], false);
    sqlx::query("UPDATE github_repositories SET private=false WHERE repository_id=501")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        workflow_job(&c, 490, "queued", "kubeify-docker").await,
        "ignored"
    );
    sqlx::query("UPDATE github_repositories SET private=true WHERE repository_id=501")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        workflow_job(&c, 490, "queued", "kubeify-docker").await,
        "processed"
    );
    sqlx::query(
        "UPDATE servers SET status='online', session_id=gen_random_uuid(), session_instance=$1,
        last_seen_at=now(), agent_capabilities='{github_runner}'",
    )
    .bind(c.s.state().instance_id.as_uuid())
    .execute(pool)
    .await
    .unwrap();
    assert!(jobs::reserve(pool).await.unwrap().is_none());
    sqlx::query(
        "UPDATE servers SET agent_capabilities='{github_runner,github_runner_maintenance}'",
    )
    .execute(pool)
    .await
    .unwrap();
    wait_for("BuildKit check", Duration::from_secs(20), || async {
        sqlx::query_scalar::<_,bool>("SELECT EXISTS (SELECT 1 FROM github_runner_servers WHERE maintenance_command IS NOT NULL)")
            .fetch_one(pool).await.unwrap()
    }).await;
    assert!(c.mock.seen.lock().unwrap().runners.is_empty());
    assert_eq!(expect(&c.api.get(&path).await, 200)["docker_ready"], false);
    sqlx::query("UPDATE agent_commands SET state='succeeded',finished_at=now() WHERE kind='github_runner_maintenance'")
        .execute(pool).await.unwrap();
    wait_for("Docker runner", Duration::from_secs(30), || async {
        sqlx::query_scalar::<_,bool>("SELECT EXISTS (SELECT 1 FROM github_runner_leases WHERE docker_build AND command_id IS NOT NULL)")
            .fetch_one(pool).await.unwrap()
    }).await;
    let (command, payload) = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
        "SELECT id,payload FROM agent_commands WHERE kind='github_runner'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let plain =
        c.s.state()
            .keyring
            .decrypt(
                &sealed_context(AgentCommandId::from_uuid(command)),
                &payload,
            )
            .await
            .unwrap();
    let Some(pb::command::Kind::GithubRunner(r)) =
        pb::Command::decode(plain.expose()).unwrap().kind
    else {
        panic!("missing runner")
    };
    assert!(r.cache_key.is_empty());
    assert!(Uuid::parse_str(&r.docker_cache_key).is_ok());
    assert_eq!(
        c.mock.seen.lock().unwrap().runners[0]["labels"],
        json!(["kubeify-docker"])
    );
    c.s.shutdown().await;

    // Complete the build on slot 2. With both servers idle, prefer that
    // warm slot to the otherwise favored server that has never run a job.
    let warm = Uuid::parse_str(&c.server_id).unwrap();
    let other = Uuid::now_v7();
    let app = Uuid::parse_str(&c.app).unwrap();
    jobs::observe(pool, app, 77, 501, 490, true, false, false, None)
        .await
        .unwrap();
    sqlx::query("UPDATE github_runner_leases SET slot=2 WHERE command_id=$1")
        .bind(command)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE agent_commands SET state='succeeded',finished_at=now() WHERE id=$1")
        .bind(command)
        .execute(pool)
        .await
        .unwrap();
    jobs::reap(pool).await.unwrap();
    sqlx::query("INSERT INTO servers(id,name) VALUES ($1,'cold')")
        .bind(other)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE servers SET status='online',session_id=gen_random_uuid(),
            agent_capabilities='{github_runner,github_runner_maintenance,github_runner_buildkit}'",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO github_runner_servers (server_id,enabled,docker_cache_enabled) VALUES ($1,true,true)")
        .bind(other).execute(pool).await.unwrap();
    sqlx::query("UPDATE github_runner_servers SET slots=2")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO github_runner_repositories (server_id, installation_ref,repository_id)
            SELECT $1, installation_ref, repository_id FROM github_runner_repositories WHERE server_id=$2")
        .bind(other).bind(warm).execute(pool).await.unwrap();
    // The warm listener timed out while GitHub still had queued demand.
    // Its host stays healthy for other jobs, but this one must try a peer.
    for (job, error) in [
        (489_i64, "runner_idle"),
        (488, "agent_unavailable"),
        (487, "disconnect"),
    ] {
        jobs::observe(pool, app, 77, 501, job, true, false, true, None)
            .await
            .unwrap();
        let idle = jobs::reserve(pool).await.unwrap().unwrap();
        assert_eq!(idle.server_id.as_uuid(), warm);
        sqlx::query("UPDATE github_runner_leases SET command_id=$1 WHERE id=$2")
            .bind(command)
            .bind(idle.id)
            .execute(pool)
            .await
            .unwrap();
        if error == "disconnect" {
            sqlx::query("UPDATE agent_commands SET state='pending',finished_at=NULL,error_code=NULL WHERE id=$1")
                .bind(command).execute(pool).await.unwrap();
            sqlx::query("UPDATE servers SET status='offline',session_id=NULL WHERE id=$1")
                .bind(warm)
                .execute(pool)
                .await
                .unwrap();
            jobs::reap(pool).await.unwrap();
            assert_eq!(
                sqlx::query_scalar::<_, String>(
                    "SELECT error_code FROM agent_commands WHERE id=$1"
                )
                .bind(command)
                .fetch_one(pool)
                .await
                .unwrap(),
                "agent_unavailable"
            );
            // Reconnect before the terminal lease is collected.
            sqlx::query(
                "UPDATE servers SET status='online',session_id=gen_random_uuid() WHERE id=$1",
            )
            .bind(warm)
            .execute(pool)
            .await
            .unwrap();
        } else {
            sqlx::query("UPDATE agent_commands SET state='failed',finished_at=now(),error_code=$2 WHERE id=$1")
                .bind(command)
                .bind(error)
                .execute(pool)
                .await
                .unwrap();
        }
        jobs::reap(pool).await.unwrap();
        assert!(
            sqlx::query_scalar::<_, bool>(
                "SELECT startup_failed_until IS NULL AND last_error IS NULL
        FROM github_runner_servers WHERE server_id=$1"
            )
            .bind(warm)
            .fetch_one(pool)
            .await
            .unwrap()
        );
        assert!(jobs::reserve(pool).await.unwrap().is_none());
        sqlx::query("UPDATE github_runner_jobs SET retry_at=now() WHERE job_id=$1")
            .bind(job)
            .execute(pool)
            .await
            .unwrap();
        // Even a more recently assigned peer beats the host that just failed.
        sqlx::query("UPDATE github_runner_servers SET last_assigned_at=now() WHERE server_id=$1")
            .bind(other)
            .execute(pool)
            .await
            .unwrap();
        let rotated = jobs::reserve(pool).await.unwrap().unwrap();
        assert_eq!(rotated.server_id.as_uuid(), other);
        jobs::release(pool, &rotated, true, None).await.unwrap();
    }
    sqlx::query("UPDATE agent_commands SET error_code=NULL WHERE id=$1")
        .bind(command)
        .execute(pool)
        .await
        .unwrap();
    jobs::observe(pool, app, 77, 501, 491, true, false, true, None)
        .await
        .unwrap();
    let hot = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!(hot.server_id.as_uuid(), warm);
    assert_eq!(hot.slot, 2);
    // A change to public visibility invalidates even a warm reservation.
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        jobs::lock_for_dispatch(&mut tx, &hot, false).await.unwrap(),
        None
    );
    tx.rollback().await.unwrap();
    jobs::observe(pool, app, 77, 501, 492, true, false, true, None)
        .await
        .unwrap();
    let cold = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!(cold.server_id.as_uuid(), other);
    // A third job should prefer one occupied slot out of three over
    // one out of two, even though the smaller pool was assigned first.
    sqlx::query("UPDATE github_runner_servers SET slots=3 WHERE server_id=$1")
        .bind(other)
        .execute(pool)
        .await
        .unwrap();
    jobs::observe(pool, app, 77, 501, 493, true, false, true, None)
        .await
        .unwrap();
    let third = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!(third.server_id.as_uuid(), other);
    // Even with its warm cache on slot 2, a failed host cannot starve retries.
    sqlx::query("UPDATE github_runner_leases SET command_id=$1 WHERE id=$2")
        .bind(command)
        .bind(hot.id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE agent_commands SET state='failed' WHERE id=$1")
        .bind(command)
        .execute(pool)
        .await
        .unwrap();
    jobs::reap(pool).await.unwrap();
    sqlx::query("UPDATE github_runner_jobs SET retry_at=now()")
        .execute(pool)
        .await
        .unwrap();
    let retry = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!(retry.job_id, 491);
    assert_eq!(retry.server_id.as_uuid(), other);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_runner_revocation_disconnect_and_maintenance_are_serialized() {
    use kubeify_core::{AgentCommandId, ServerId};
    use kubeify_db::{github_runner_jobs as jobs, servers};
    use time::{Duration as Span, OffsetDateTime};
    let c = setup().await;
    let state = c.s.state().clone();
    let server = Uuid::parse_str(&c.server_id).unwrap();
    let pool = &c.db.pool;
    let path = format!("/api/v1/servers/{server}/github-runners");
    let settings = json!({"enabled":true,"slots":2,"cache_enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]});
    expect(&c.api.put(&path, settings).await, 200);
    for n in [71, 72] {
        assert_eq!(workflow_job(&c, n, "queued", "kubeify").await, "processed");
    }
    let session = Uuid::now_v7();
    sqlx::query(
        "UPDATE servers SET status='online',session_id=$1,session_instance=$2,last_seen_at=now(),
        agent_capabilities='{github_runner,github_runner_maintenance}' WHERE id=$3",
    )
    .bind(session)
    .bind(state.instance_id.as_uuid())
    .bind(server)
    .execute(pool)
    .await
    .unwrap();
    wait_for("two queued runners", Duration::from_secs(35), || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM github_runner_leases WHERE command_id IS NOT NULL",
        )
        .fetch_one(pool)
        .await
        .unwrap()
            == 2
    })
    .await;
    let commands =
        sqlx::query_scalar::<_, Uuid>("SELECT command_id FROM github_runner_leases ORDER BY slot")
            .fetch_all(pool)
            .await
            .unwrap();
    let active = AgentCommandId::from_uuid(commands[0]);
    assert!(
        servers::claim_command(pool, active, state.instance_id, session)
            .await
            .unwrap()
            .is_some()
    );
    expect(&c.api.put(&path, json!({"enabled":false})).await, 200);
    assert!(
        servers::claim_command(
            pool,
            AgentCommandId::from_uuid(commands[1]),
            state.instance_id,
            session
        )
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM agent_commands WHERE id=$1")
            .bind(commands[1])
            .fetch_one(pool)
            .await
            .unwrap(),
        "cancelled"
    );
    let clear = expect(
        &c.api.post(&format!("{path}/clear-caches"), json!({})).await,
        202,
    );
    assert_eq!(clear["cleanup_pending"], true);
    c.s.shutdown().await;
    // Server shutdown closes its pool. Drive the reconcilers manually
    // against the same database without racing their background timers.
    let state = kubeify_server::state::AppState::new(
        state.config.clone(),
        pool.clone(),
        state.metrics.clone(),
        state.events.clone(),
        state.instance_id,
        Default::default(),
        state.keyring.clone(),
        state.mail.clone(),
        None,
    );
    sqlx::query("UPDATE agent_commands SET started_at=now()-interval '5 minutes',detached_at=now()-interval '4 minutes',holder_instance=NULL WHERE id=$1")
        .bind(commands[0]).execute(pool).await.unwrap();
    let now = OffsetDateTime::now_utc();
    let expired = servers::expire_commands(pool, Span::ZERO, Span::seconds(90), now, Span::ZERO)
        .await
        .unwrap();
    assert!(!expired.contains(&active));
    jobs::reap(pool).await.unwrap();
    assert_eq!(
        kubeify_db::dedication::orgs_building_on_server(pool, ServerId::from_uuid(server))
            .await
            .unwrap()
            .len(),
        1
    );
    let mut conn = pool.acquire().await.unwrap();
    let (reattached, _) = servers::reattach_commands(
        &mut conn,
        ServerId::from_uuid(server),
        state.instance_id,
        Uuid::now_v7(),
        &[commands[0]],
    )
    .await
    .unwrap();
    assert_eq!(reattached.len(), 1);
    sqlx::query("INSERT INTO host_update_runs (id,server_id,group_key,kind,items,timing) VALUES (gen_random_uuid(),$1,'pool','reboot','[]','now')")
        .bind(server).execute(pool).await.unwrap();
    kubeify_server::hostmaint::scheduler::dispatch(&state, now)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM host_update_runs WHERE server_id=$1")
            .bind(server)
            .fetch_one(pool)
            .await
            .unwrap(),
        "queued"
    );
    sqlx::query("UPDATE agent_commands SET deadline=now()-interval '1 minute' WHERE id=$1")
        .bind(commands[0])
        .execute(pool)
        .await
        .unwrap();
    assert!(
        servers::expire_commands(pool, Span::ZERO, Span::ZERO, now, Span::ZERO)
            .await
            .unwrap()
            .contains(&active)
    );
    jobs::reap(pool).await.unwrap();
    kubeify_server::hostmaint::scheduler::dispatch(&state, now)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM host_update_runs WHERE server_id=$1")
            .bind(server)
            .fetch_one(pool)
            .await
            .unwrap(),
        "running"
    );
    sqlx::query("UPDATE host_update_runs SET state='succeeded'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE servers SET status='online',session_id=gen_random_uuid() WHERE id=$1")
        .bind(server)
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let m = kubeify_db::github_runners::maintenance_target(&mut tx)
        .await
        .unwrap()
        .unwrap();
    assert!(m.purge);
    assert!(!m.probe);
    assert_eq!(m.server_id.as_uuid(), server);
}

/// The stream can fail after delivery and before the first progress
/// message. The command must remain running even if the grant is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_runner_disconnect_before_first_progress_keeps_the_lease() {
    use kubeify_proto::agent::v1::{self as pb, envelope::Payload};
    use pb::agent_control_client::AgentControlClient;
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    expect(
        &c.api
            .put(
                &path,
                json!({"enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]}),
            )
            .await,
        200,
    );
    let identity = kubeify_agent::identity::Identity::load(&paths(c._dir.path())).unwrap();
    let addr = c.s.state().agents.as_ref().unwrap().control_addr();
    let channel = kubeify_agent::tls::connect(
        &addr.to_string(),
        kubeify_core::node::CONTROL_SERVER_NAME,
        kubeify_agent::tls::control_config(&identity).unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let mut client = AgentControlClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(kubeify_agent::commands::envelope(
        "",
        Payload::Hello(pb::Hello {
            agent: Some(kubeify_agent::agent_info()),
            protocol_version: kubeify_proto::PROTOCOL_VERSION,
            capabilities: vec!["github_runner".into(), "github_runner_maintenance".into()],
            ..Default::default()
        }),
    ))
    .await
    .unwrap();
    let mut inbound = client
        .session(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    inbound.message().await.unwrap().unwrap();
    assert_eq!(
        workflow_job(&c, 810, "queued", "kubeify").await,
        "processed"
    );
    let id = tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let frame = inbound.message().await.unwrap().unwrap();
            if let Some(Payload::Command(command)) = frame.payload
                && matches!(command.kind, Some(pb::command::Kind::GithubRunner(_)))
            {
                break Uuid::parse_str(&frame.request_id).unwrap();
            }
        }
    })
    .await
    .unwrap();
    drop(tx);
    drop(inbound);
    let pool = &c.db.pool;
    wait_for("runner detached before progress",Duration::from_secs(15),|| async {
        sqlx::query_scalar::<_,bool>("SELECT detached_at IS NOT NULL OR state <> 'running' FROM agent_commands WHERE id=$1")
            .bind(id).fetch_one(pool).await.unwrap()
    }).await;
    expect(&c.api.put(&path, json!({"enabled":false})).await, 200);
    kubeify_db::github_runner_jobs::reap(pool).await.unwrap();
    assert!(sqlx::query_scalar::<_,bool>("SELECT EXISTS (SELECT 1 FROM github_runner_leases l
        JOIN agent_commands c ON c.id=l.command_id WHERE c.id=$1 AND c.state='running' AND c.detached_at IS NOT NULL)")
        .bind(id).fetch_one(pool).await.unwrap());
    c.s.shutdown().await;

    // The server never reconnects. Keep its slot and guard, but let a
    // healthy server recheck the same queued job after the pickup window.
    use kubeify_db::github_runner_jobs as jobs;
    let spare = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO servers(id,name,status,session_id,agent_capabilities)
                VALUES ($1,'spare','online',gen_random_uuid(),'{github_runner}')",
    )
    .bind(spare)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO github_runner_servers (server_id,enabled) VALUES ($1,true)")
        .bind(spare)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO github_runner_repositories (server_id,installation_ref,repository_id)
                 VALUES ($1,$2,501)",
    )
    .bind(spare)
    .bind(Uuid::parse_str(&c.installation).unwrap())
    .execute(pool)
    .await
    .unwrap();
    assert!(jobs::reserve(pool).await.unwrap().is_none());
    sqlx::query("UPDATE agent_commands SET started_at=now()-interval '31 minutes' WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    jobs::reap(pool).await.unwrap();
    let replacement = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!(
        (replacement.server_id.as_uuid(), replacement.job_id),
        (spare, 810)
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT demand_expired AND NOT picked_up FROM github_runner_leases WHERE command_id=$1"
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_runner_probe_is_independent_of_regular_work_and_purge_fails_closed() {
    use kubeify_db::{github_runner_jobs as jobs, github_runners as settings};
    use kubeify_proto::agent::v1 as pb;
    use kubeify_server::agents::commands::{self, AgentCommand, DispatchOptions};
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    expect(
        &c.api
            .put(
                &path,
                json!({"enabled":true,"slots":2,"docker_cache_enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]}),
            )
            .await,
        200,
    );
    let app = Uuid::parse_str(&c.app).unwrap();
    let pool = &c.db.pool;
    c.s.shutdown().await;
    // A reconnect resets the session-specific BuildKit capability.
    sqlx::query(
        "UPDATE servers SET status='online',session_id=gen_random_uuid(),
        agent_capabilities='{github_runner,github_runner_maintenance}'",
    )
    .execute(pool)
    .await
    .unwrap();
    for id in [101, 102, 103] {
        jobs::observe(pool, app, 77, 501, id, false, false, true, None)
            .await
            .unwrap();
    }
    let first = jobs::reserve(pool).await.unwrap().unwrap();
    let mut tx = pool.begin().await.unwrap();
    let probe = settings::maintenance_target(&mut tx)
        .await
        .unwrap()
        .unwrap();
    assert!(probe.probe && !probe.purge);
    let (cmd, _) = commands::queue_in(
        &mut tx,
        first.server_id,
        &AgentCommand::GithubRunnerMaintenance(pb::GithubRunnerMaintenance {
            probe_buildkit: true,
            probe_services: false,
            keep: vec![],
        }),
        &DispatchOptions::default(),
    )
    .await
    .unwrap();
    settings::attach_maintenance(&mut tx, &probe, cmd.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let second = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!((first.slot, second.slot), (1, 2));
    sqlx::query("UPDATE agent_commands SET state='failed',error_code='buildkit_unavailable',finished_at=now() WHERE id=$1")
        .bind(cmd.id.as_uuid()).execute(pool).await.unwrap();
    settings::finish_maintenance(pool).await.unwrap();
    assert!(sqlx::query_scalar::<_,bool>("SELECT NOT cleanup_requested AND probe_failures=1 AND maintenance_after>now() FROM github_runner_servers").fetch_one(pool).await.unwrap());

    // Retrying a failed first slot should use slot two even on one host.
    jobs::release(pool, &first, false, None).await.unwrap();
    jobs::release(pool, &second, true, None).await.unwrap();
    sqlx::query("UPDATE github_runner_jobs SET retry_at=now()")
        .execute(pool)
        .await
        .unwrap();
    let retry = jobs::reserve(pool).await.unwrap().unwrap();
    assert_eq!((retry.job_id, retry.slot), (101, 2));
    jobs::release(pool, &retry, true, None).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    settings::clear_caches(&mut tx, first.server_id)
        .await
        .unwrap();
    let purge = settings::maintenance_target(&mut tx)
        .await
        .unwrap()
        .unwrap();
    assert!(purge.purge && !purge.probe);
    let (clear, _) = commands::queue_in(
        &mut tx,
        first.server_id,
        &AgentCommand::GithubRunnerMaintenance(pb::GithubRunnerMaintenance::default()),
        &DispatchOptions::default(),
    )
    .await
    .unwrap();
    settings::attach_maintenance(&mut tx, &purge, clear.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE agent_commands SET state='failed',error_code='volume_failed',finished_at=now() WHERE id=$1")
        .bind(clear.id.as_uuid()).execute(pool).await.unwrap();
    settings::finish_maintenance(pool).await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT purge_requested AND maintenance_after>now() FROM github_runner_servers"
        )
        .fetch_one(pool)
        .await
        .unwrap()
    );
    assert!(jobs::reserve(pool).await.unwrap().is_none());
    let mut tx = pool.begin().await.unwrap();
    assert!(
        kubeify_db::servers::mark_removed(&mut tx, first.server_id, None)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert!(
        !jobs::observe(pool, app, 77, 501, 104, false, false, true, None)
            .await
            .unwrap()
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT NOT EXISTS (SELECT 1 FROM github_runner_repositories)"
        )
        .fetch_one(pool)
        .await
        .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_runner_disabling_then_reenabling_offline_never_revives_a_cache() {
    use kubeify_db::github_runners as settings;
    let c = setup().await;
    let server = kubeify_core::ServerId::from_uuid(Uuid::parse_str(&c.server_id).unwrap());
    let path = format!("/api/v1/servers/{server}/github-runners");
    let mut enabled = json!({"enabled":true,"slots":2,"cache_enabled":true,"docker_cache_enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]});
    expect(&c.api.put(&path, enabled.clone()).await, 200);
    let mut conn = c.db.pool.acquire().await.unwrap();
    // Stand in for two previously occupied slots. Neither cleanup nor a
    // probe can run between settings changes while this server is offline.
    sqlx::query("INSERT INTO github_runner_caches (server_id,installation_ref,repository_id,slot,kind)
                 SELECT server_id,installation_ref,repository_id,slot,kind FROM github_runner_repositories
                 CROSS JOIN generate_series(1,2) AS slot CROSS JOIN unnest(ARRAY['package','layers']) AS kind")
        .execute(&mut *conn).await.unwrap();
    let keys = settings::retained_caches(&mut conn, server).await.unwrap();
    assert_eq!(keys.len(), 4);
    enabled["cache_enabled"] = json!(false);
    expect(&c.api.put(&path, enabled.clone()).await, 200);
    enabled["cache_enabled"] = json!(true);
    let saved = expect(&c.api.put(&path, enabled.clone()).await, 200);
    assert_eq!(saved["cleanup_pending"], true);
    let layers = settings::retained_caches(&mut conn, server).await.unwrap();
    assert_eq!(layers.len(), 2);
    assert!(
        layers
            .iter()
            .all(|k| k.starts_with("layers:") && keys.contains(k))
    );
    enabled["slots"] = json!(1);
    expect(&c.api.put(&path, enabled.clone()).await, 200);
    enabled["slots"] = json!(2);
    expect(&c.api.put(&path, enabled.clone()).await, 200);
    assert_eq!(
        settings::retained_caches(&mut conn, server)
            .await
            .unwrap()
            .len(),
        1
    );
    enabled["docker_cache_enabled"] = json!(false);
    expect(&c.api.put(&path, enabled.clone()).await, 200);
    enabled["docker_cache_enabled"] = json!(true);
    expect(&c.api.put(&path, enabled).await, 200);
    assert!(
        settings::retained_caches(&mut conn, server)
            .await
            .unwrap()
            .is_empty()
    );
    c.s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_runner_incomplete_job_lookup_preserves_queued_demand() {
    let c = setup().await;
    let path = format!("/api/v1/servers/{}/github-runners", c.server_id);
    expect(
        &c.api
            .put(
                &path,
                json!({"enabled":true,
        "repositories":[{"installation_id":c.installation,"repository_id":501}]}),
            )
            .await,
        200,
    );
    c.mock.seen.lock().unwrap().incomplete_job_once = true;
    assert_eq!(
        workflow_job(&c, 815, "queued", "kubeify").await,
        "processed"
    );
    let pool = &c.db.pool;
    sqlx::query(
        "UPDATE servers SET status='online',session_id=gen_random_uuid(),session_instance=$1,
                last_seen_at=now(),agent_capabilities='{github_runner}'",
    )
    .bind(c.s.state().instance_id.as_uuid())
    .execute(pool)
    .await
    .unwrap();
    wait_for("retry after an incomplete 200",Duration::from_secs(25),||async {
        sqlx::query_scalar::<_,bool>("SELECT queued AND attempts=1 AND retry_at>now() FROM github_runner_jobs WHERE job_id=815")
            .fetch_one(pool).await.unwrap()
    }).await;
    assert!(c.mock.seen.lock().unwrap().runners.is_empty());
    assert!(
        expect(&c.api.get(&path).await, 200)["last_error"]
            .as_str()
            .unwrap()
            .contains("incomplete job")
    );
    c.mock.repos.lock().unwrap()[0]["archived"] = Value::Null;
    sqlx::query("UPDATE github_runner_jobs SET retry_at=now() WHERE job_id=815")
        .execute(pool)
        .await
        .unwrap();
    wait_for("retry after incomplete repository data",Duration::from_secs(25),||async {
        sqlx::query_scalar::<_,bool>("SELECT queued AND attempts=2 AND retry_at>now() FROM github_runner_jobs WHERE job_id=815")
            .fetch_one(pool).await.unwrap()
    }).await;
    assert!(
        expect(&c.api.get(&path).await, 200)["last_error"]
            .as_str()
            .unwrap()
            .contains("incomplete repository")
    );
    assert!(c.mock.seen.lock().unwrap().runners.is_empty());
    c.mock.repos.lock().unwrap()[0]["archived"] = json!(false);
    sqlx::query("UPDATE github_runner_jobs SET retry_at=now() WHERE job_id=815")
        .execute(pool)
        .await
        .unwrap();
    wait_for("registration after a valid answer",Duration::from_secs(25),||async {
        sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM github_runner_leases WHERE job_id=815 AND command_id IS NOT NULL)")
            .fetch_one(pool).await.unwrap()
    }).await;
    assert_eq!(c.mock.seen.lock().unwrap().runners.len(), 1);
    c.s.shutdown().await;
}
