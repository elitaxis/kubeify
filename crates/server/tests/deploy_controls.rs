//! Deploy controls end to end (spec §4): a real kubeify-server (Postgres,
//! agent listeners), the real agent library over mTLS and the local Docker
//! Engine for the deploy that runs after approval.
//!
//! Covers: protected environment → request → a second user approves →
//! deploys; the requester cannot approve; rejection; supersede and cancel;
//! freeze refusal and override; allowed-source refusal; unpinned-digest
//! and run-as-root refusals (org policy and project override, loosening
//! needs the org); quota exceeded on scale and on create; usage; audit.
//!
//! Everything it creates carries the test's environment label and is
//! removed afterwards; the per-host `kubeify-edge`/`kubeify-probe` helpers
//! are removed only when this test started them. Images come from
//! `mirror.gcr.io`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::{AgentConfig, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_core::authz::BuiltinRole;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

const NGINX: &str = "mirror.gcr.io/library/nginx:1.29-alpine";

fn timing() -> Timing {
    Timing {
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(500),
        connect_timeout: Duration::from_secs(5),
        renew_check: Duration::from_secs(3600),
        suspended_backoff: Duration::from_millis(200),
    }
}

fn paths(dir: &Path) -> Paths {
    Paths {
        config_dir: dir.join("etc"),
        state_dir: dir.join("var"),
    }
}

async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn exists(container: &str) -> bool {
    !docker(&["ps", "-a", "-q", "--filter", &format!("name=^{container}$")]).is_empty()
}

/// Removes what the test created (by environment label), and the helpers
/// it started.
struct Cleanup {
    env: String,
    helpers: Vec<&'static str>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let label = format!("label=kubeify.environment={}", self.env);
        for c in docker(&["ps", "-a", "-q", "--filter", &label]).lines() {
            if !c.is_empty() {
                docker(&["rm", "-f", c]);
            }
        }
        for v in docker(&["volume", "ls", "-q", "--filter", &label]).lines() {
            if !v.is_empty() {
                docker(&["volume", "rm", "-f", v]);
            }
        }
        docker(&[
            "network",
            "rm",
            &format!("kubeify-env-{}", self.env.replace('-', "")),
        ]);
        for h in &self.helpers {
            docker(&["rm", "-f", h]);
        }
    }
}

async fn wait_deployment(api: &Api, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let d = expect(&api.get(&format!("/api/v1/deployments/{id}")).await, 200);
        let state = d["deployment"]["state"].as_str().unwrap().to_owned();
        if ["succeeded", "failed", "cancelled"].contains(&state.as_str()) {
            return d["deployment"].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deployment {id} stuck in {state}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn member(api: &Api, org: &str, user: uuid::Uuid, role: BuiltinRole, project: Option<&str>) {
    let mut body = json!({"user_id": user, "role_id": role.id().to_string()});
    if let Some(p) = project {
        body["project_id"] = json!(p);
    }
    common::add_member(api, &format!("/api/v1/orgs/{org}/members"), body).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn deploy_controls_end_to_end() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let helpers: Vec<&'static str> = ["kubeify-edge", "kubeify-probe"]
        .into_iter()
        .filter(|h| !exists(h))
        .collect();
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    // Declared before the server: drops after it, stops it, then sweeps.
    let janitor = common::docker::Janitor::org(org);
    let org = org.to_string();
    let (enroll, ctl) = (free_port(), free_port());
    let s = common::start_with_key(
        &db,
        &common::master_key(),
        &[
            (
                "KUBEIFY_AGENT_ENROLL_LISTEN",
                &format!("127.0.0.1:{enroll}"),
            ),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", &format!("127.0.0.1:{ctl}")),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", &format!("127.0.0.1:{enroll}")),
            (
                "KUBEIFY_AGENT_CONTROL_ENDPOINTS",
                &format!("127.0.0.1:{ctl}"),
            ),
            ("KUBEIFY_AGENT_HEARTBEAT_INTERVAL", "1s"),
            ("KUBEIFY_AGENT_METRICS_INTERVAL", "5s"),
            ("KUBEIFY_DEPLOY_STATUS_INTERVAL", "2s"),
            ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "1s"),
            ("KUBEIFY_JOBS_PRUNE_INTERVAL", "1s"),
        ],
    )
    .await;
    janitor.stop_on_drop(s.shutdown_token());
    let o = Api::new(&s, Some(&owner));

    // People: a deployer (deploy:create, no approval rights), an approver
    // (Maintainer), and a project-scoped admin.
    let deployer_u = common::user(&db, "deployer@example.com").await;
    let approver_u = common::user(&db, "approver@example.com").await;
    let padmin_u = common::user(&db, "padmin@example.com").await;
    member(
        &o,
        &org,
        deployer_u.id.as_uuid(),
        BuiltinRole::Deployer,
        None,
    )
    .await;
    member(
        &o,
        &org,
        approver_u.id.as_uuid(),
        BuiltinRole::Maintainer,
        None,
    )
    .await;
    let deployer = Api::new(&s, Some(&deployer_u));
    let approver = Api::new(&s, Some(&approver_u));
    let padmin = Api::new(&s, Some(&padmin_u));

    // A server: the in-process agent.
    let token = expect(&o.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server_id = enrolled.server_id.clone();
    assert!(!AgentConfig::load(&p).unwrap().docker_socket.is_empty());
    let stop = CancellationToken::new();
    let agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>> = tokio::spawn(
        control::run(p.clone(), Arc::new(NoMesh), None, timing(), stop.clone()),
    );
    wait_for(
        "server online with Docker",
        Duration::from_secs(60),
        || async {
            let v = expect(&o.get(&format!("/api/v1/servers/{server_id}")).await, 200);
            v["status"] == "online" && v["facts"]["docker"]["state"] == "running"
        },
    )
    .await;

    let project = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Controls", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let pid = project["project"]["id"].as_str().unwrap().to_owned();
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    member(
        &o,
        &org,
        padmin_u.id.as_uuid(),
        BuiltinRole::Admin,
        Some(&pid),
    )
    .await;
    let _cleanup = Cleanup {
        env: env.clone(),
        helpers,
    };
    let suffix: String = format!("{:x}", free_port()).chars().take(4).collect();

    // --- Protection settings --------------------------------------------------
    let protection = format!("/api/v1/environments/{env}/protection");
    expect(
        &deployer.put(&protection, json!({"protected": true})).await,
        403,
    );
    let bad = expect(
        &o.put(
            &protection,
            json!({"approver_role_id": BuiltinRole::Deployer.id().to_string()}),
        )
        .await,
        422,
    );
    assert_eq!(bad["errors"][0]["code"], "role_cannot_approve");
    let prot = expect(
        &o.put(
            &protection,
            json!({"protected": true, "required_approvals": 1,
                   "approver_role_id": BuiltinRole::Maintainer.id().to_string()}),
        )
        .await,
        200,
    );
    assert_eq!(prot["protected"], true);
    assert_eq!(prot["approver_role"]["key"], "maintainer");
    let view = expect(&deployer.get(&protection).await, 200);
    assert_eq!(view["request_ttl_seconds"], 86400);

    let app = expect(
        &o.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Api", "slug": format!("api{suffix}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": NGINX},
                            "limits": {"memory_mb": 64}}}),
        )
        .await,
        201,
    );
    let rid = app["id"].as_str().unwrap().to_owned();
    let deploy = format!("/api/v1/resources/{rid}/deploy");

    // --- Request → self-approval refused → second user approves → deploys ---
    let req = expect(
        &deployer
            .post(
                &deploy,
                json!({"reason": "ship 1.29", "idempotency_key": "k1"}),
            )
            .await,
        201,
    );
    let req_id = req["id"].as_str().unwrap().to_owned();
    assert_eq!(req["state"], "pending");
    assert_eq!(req["trigger"], "deploy");
    assert_eq!(req["reason"], "ship 1.29");
    assert_eq!(req["actions"]["can_decide"], false);
    assert_eq!(req["actions"]["cannot_decide_reason"], "self_approval");
    assert!(req["diff"].is_object(), "{req}");
    // Replaying the key returns the same request.
    let again = expect(
        &deployer
            .post(&deploy, json!({"idempotency_key": "k1"}))
            .await,
        201,
    );
    assert_eq!(again["id"], req_id.as_str());
    let self_ok = expect(
        &deployer
            .post(
                &format!("/api/v1/deployment-requests/{req_id}/approve"),
                json!({}),
            )
            .await,
        403,
    );
    assert_eq!(self_ok["reason"], "self_approval");
    // The approvals inbox (mobile): actionable for the approver only.
    let inbox = expect(
        &approver
            .get(&format!(
                "/api/v1/orgs/{org}/deployment-requests?actionable=true"
            ))
            .await,
        200,
    );
    assert!(
        inbox["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == req_id.as_str())
    );
    let none = expect(
        &deployer
            .get(&format!(
                "/api/v1/orgs/{org}/deployment-requests?actionable=true"
            ))
            .await,
        200,
    );
    assert!(none["items"].as_array().unwrap().is_empty(), "{none}");
    let approved = expect(
        &approver
            .post(
                &format!("/api/v1/deployment-requests/{req_id}/approve"),
                json!({"comment": "lgtm"}),
            )
            .await,
        200,
    );
    assert_eq!(approved["state"], "dispatched", "{approved}");
    assert_eq!(approved["approvals"], 1);
    assert_eq!(approved["decisions"][0]["comment"], "lgtm");
    let dep_id = approved["deployment_id"].as_str().unwrap().to_owned();
    let d = wait_deployment(&o, &dep_id).await;
    assert_eq!(d["state"], "succeeded", "{d}");
    // Deciding again is refused.
    let twice = expect(
        &approver
            .post(
                &format!("/api/v1/deployment-requests/{req_id}/approve"),
                json!({}),
            )
            .await,
        409,
    );
    assert_eq!(twice["reason"], "request_not_pending");
    // Replaying the key of a dispatched request returns its deployment
    // (never a second deploy, never "awaiting approval").
    let (st, replay) = deployer
        .post(&deploy, json!({"idempotency_key": "k1"}))
        .await;
    assert!(st.is_success(), "{st} {replay}");
    assert_eq!(replay["id"], dep_id.as_str(), "{replay}");

    // --- Reject ----------------------------------------------------------------
    let r2 = expect(
        &deployer
            .post(&deploy, json!({"idempotency_key": "k2"}))
            .await,
        201,
    );
    let r2_id = r2["id"].as_str().unwrap().to_owned();
    expect(
        &approver
            .post(
                &format!("/api/v1/deployment-requests/{r2_id}/reject"),
                json!({}),
            )
            .await,
        422,
    );
    let rejected = expect(
        &approver
            .post(
                &format!("/api/v1/deployment-requests/{r2_id}/reject"),
                json!({"comment": "not during the sale"}),
            )
            .await,
        200,
    );
    assert_eq!(rejected["state"], "rejected");
    assert_eq!(rejected["decision_reason"], "not during the sale");
    // Replaying a rejected request's key is a fresh attempt, not the dead
    // request reported as awaiting approval.
    let fresh = expect(
        &deployer
            .post(&deploy, json!({"idempotency_key": "k2"}))
            .await,
        201,
    );
    assert_ne!(fresh["id"], r2_id.as_str());
    assert_eq!(fresh["state"], "pending");
    // Concurrent replays of a dead request's key: one makes the new
    // request, the others answer with it (never a 409 or 5xx from the
    // key's unique index).
    let fresh_id = fresh["id"].as_str().unwrap().to_owned();
    expect(
        &approver
            .post(
                &format!("/api/v1/deployment-requests/{fresh_id}/reject"),
                json!({"comment": "again"}),
            )
            .await,
        200,
    );
    let replays = futures::future::join_all(
        (0..4).map(|_| deployer.post(&deploy, json!({"idempotency_key": "k2"}))),
    )
    .await;
    let mut ids = std::collections::HashSet::new();
    for (st, body) in &replays {
        assert!(st.is_success(), "{st} {body}");
        assert_eq!(body["state"], "pending", "{body}");
        ids.insert(body["id"].as_str().unwrap().to_owned());
    }
    assert_eq!(ids.len(), 1, "{replays:?}");
    assert!(!ids.contains(&fresh_id));

    // --- Supersede and cancel ----------------------------------------------------
    let a = expect(&deployer.post(&deploy, json!({})).await, 201);
    let b = expect(&deployer.post(&deploy, json!({})).await, 201);
    let a = expect(
        &o.get(&format!(
            "/api/v1/deployment-requests/{}",
            a["id"].as_str().unwrap()
        ))
        .await,
        200,
    );
    assert_eq!(a["state"], "superseded");
    assert_eq!(a["superseded_by"], b["id"]);
    let b_id = b["id"].as_str().unwrap();
    // A token of the requester that may only read, or only roll back, cannot
    // take a deploy request back.
    for permission in ["org:read", "deploy:rollback"] {
        let (secret, hash) =
            kubeify_server::auth::tokens::generate(kubeify_server::auth::tokens::API_TOKEN)
                .unwrap();
        kubeify_db::auth::insert_api_token(
            &db.pool,
            &kubeify_db::auth::NewApiToken {
                user_id: deployer_u.id,
                name: "reader",
                prefix: "kbt_test",
                token_hash: &hash,
                permissions: &["project:read", "resource:read", permission].map(str::to_owned),
                instance_permissions: &[],
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::DAY,
                resource_id: None,
            },
        )
        .await
        .unwrap();
        let refused = reqwest::Client::new()
            .post(format!(
                "http://{}/api/v1/deployment-requests/{b_id}/cancel",
                s.local_addr()
            ))
            .bearer_auth(secret.expose())
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status().as_u16(), 403, "{permission}");
    }
    // Another deployer-role user could not cancel; the requester can.
    let cancelled = expect(
        &deployer
            .post(
                &format!("/api/v1/deployment-requests/{b_id}/cancel"),
                json!({}),
            )
            .await,
        200,
    );
    assert_eq!(cancelled["state"], "cancelled");

    // --- Freeze windows ------------------------------------------------------------
    let now = time::OffsetDateTime::now_utc();
    let fmt = |t: time::OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let windows = format!("/api/v1/environments/{env}/freeze-windows");
    expect(
        &o.post(
            &windows,
            json!({"name": "x", "schedule": {"kind": "recurring", "timezone": "Mars/Base",
                   "weekdays": [], "start_time": "25:00", "duration_minutes": 0}}),
        )
        .await,
        422,
    );
    let w = expect(
        &o.post(
            &windows,
            json!({"name": "Holiday freeze", "reason": "peak traffic",
                   "schedule": {"kind": "one_off", "starts_at": fmt(now - time::Duration::hours(1)),
                                "ends_at": fmt(now + time::Duration::hours(2))}}),
        )
        .await,
        201,
    );
    assert_eq!(w["active"], true);
    let list = expect(&deployer.get(&windows).await, 200);
    assert_eq!(list["frozen"]["name"], "Holiday freeze");
    let frozen = expect(&deployer.post(&deploy, json!({})).await, 412);
    assert_eq!(frozen["reason"], "frozen");
    assert_eq!(frozen["freeze_window"]["name"], "Holiday freeze");
    assert!(frozen["frozen_until"].as_str().is_some(), "{frozen}");
    assert!(
        frozen["detail"]
            .as_str()
            .unwrap()
            .contains("Holiday freeze")
    );
    // Override: needs deploy:override_freeze and a reason.
    expect(
        &deployer
            .post(
                &deploy,
                json!({"override_freeze": true, "reason": "hotfix"}),
            )
            .await,
        403,
    );
    expect(
        &o.post(&deploy, json!({"override_freeze": true})).await,
        422,
    );
    let over = expect(
        &o.post(
            &deploy,
            json!({"override_freeze": true, "reason": "security hotfix"}),
        )
        .await,
        201,
    );
    assert_eq!(over["override_freeze"], true);
    expect(
        &o.post(
            &format!(
                "/api/v1/deployment-requests/{}/cancel",
                over["id"].as_str().unwrap()
            ),
            json!({"reason": "test"}),
        )
        .await,
        200,
    );
    // Restart operates the running release: not frozen, no approval.
    let restart = expect(
        &o.post(&format!("/api/v1/resources/{rid}/restart"), json!({}))
            .await,
        202,
    );
    let restarted = wait_deployment(&o, restart["id"].as_str().unwrap()).await;
    assert_eq!(restarted["state"], "succeeded", "{restarted}");
    expect(
        &o.delete(
            &format!("/api/v1/freeze-windows/{}", w["id"].as_str().unwrap()),
            None,
        )
        .await,
        204,
    );

    // --- Allowed sources -----------------------------------------------------------
    let sources = format!("/api/v1/environments/{env}/allowed-sources");
    expect(
        &o.put(
            &sources,
            json!({"restrict_images": true, "images": ["nginx@sha256:x"]}),
        )
        .await,
        422,
    );
    expect(
        &o.put(
            &sources,
            json!({"restrict_images": true, "images": ["ghcr.io/acme/*"]}),
        )
        .await,
        200,
    );
    let refused = expect(&deployer.post(&deploy, json!({})).await, 403);
    assert_eq!(refused["reason"], "source_not_allowed", "{refused}");
    assert_eq!(refused["source"]["kind"], "image");
    assert_eq!(refused["source"]["value"], "mirror.gcr.io/library/nginx");
    expect(
        &o.put(
            &sources,
            json!({"restrict_images": true, "images": ["mirror.gcr.io/library/*"]}),
        )
        .await,
        200,
    );
    let ok = expect(&deployer.post(&deploy, json!({})).await, 201);
    expect(
        &deployer
            .post(
                &format!(
                    "/api/v1/deployment-requests/{}/cancel",
                    ok["id"].as_str().unwrap()
                ),
                json!({}),
            )
            .await,
        200,
    );

    // --- Runtime policies ---------------------------------------------------------------
    let org_policy = format!("/api/v1/orgs/{org}/runtime-policy");
    let base = expect(&deployer.get(&org_policy).await, 200);
    assert_eq!(base["block_privileged"], true);
    assert_eq!(base["require_pinned_digest"], false);
    let mut strict = base.clone();
    strict["require_pinned_digest"] = json!(true);
    expect(&approver.put(&org_policy, strict.clone()).await, 403);
    expect(&o.put(&org_policy, strict).await, 200);
    let unpinned = expect(&deployer.post(&deploy, json!({})).await, 403);
    assert_eq!(unpinned["reason"], "policy_violation");
    assert_eq!(unpinned["rule"], "require_pinned_digest");
    expect(&o.put(&org_policy, base.clone()).await, 200);
    // Project override, stricter: run as root (no explicit user) refused.
    let project_policy = format!("/api/v1/projects/{pid}/runtime-policy");
    let pp = expect(
        &padmin
            .put(&project_policy, json!({"block_root_user": true}))
            .await,
        200,
    );
    assert_eq!(pp["effective"]["block_root_user"], true);
    let root = expect(&deployer.post(&deploy, json!({})).await, 403);
    assert_eq!(root["rule"], "block_root_user", "{root}");
    // Loosening an org rule needs settings:manage at the org.
    let loosen = json!({"block_root_user": true, "block_privileged": false});
    expect(&padmin.put(&project_policy, loosen.clone()).await, 403);
    let pp = expect(&o.put(&project_policy, loosen).await, 200);
    assert_eq!(pp["loosened"], json!(["block_privileged"]));
    expect(&o.put(&project_policy, json!({})).await, 200);

    // --- Quotas ------------------------------------------------------------------------
    let env_quota = format!("/api/v1/environments/{env}/quota");
    let q = expect(
        &o.put(
            &env_quota,
            json!({"max_replicas": 1, "max_memory_mb": 1024}),
        )
        .await,
        200,
    );
    assert_eq!(q["usage"]["replicas"], 1);
    assert_eq!(q["usage"]["memory_mb"], 64);
    let scale = expect(
        &o.post(
            &format!("/api/v1/resources/{rid}/scale"),
            json!({"replicas": 3}),
        )
        .await,
        403,
    );
    assert_eq!(scale["reason"], "quota_exceeded", "{scale}");
    assert_eq!(scale["quota"]["dimension"], "replicas");
    assert_eq!(scale["quota"]["limit"], 1);
    assert_eq!(scale["quota"]["used"], 3);
    let project_quota = format!("/api/v1/projects/{pid}/quota");
    expect(
        &o.put(&project_quota, json!({"max_resources": 1})).await,
        200,
    );
    let more = expect(
        &o.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Two", "slug": format!("two{suffix}"), "kind": "app",
                   "placement": {"server_id": server_id},
                   "spec": {"source": {"type": "image", "image": NGINX}}}),
        )
        .await,
        403,
    );
    assert_eq!(more["quota"]["dimension"], "resources");
    assert_eq!(more["quota"]["scope"], "project");
    let usage = expect(&deployer.get(&project_quota).await, 200);
    assert_eq!(usage["usage"]["resources"], 1);
    assert_eq!(usage["limits"]["max_resources"], 1);

    // --- Emergency rollback needs its permission ----------------------------------------
    let rb = expect(
        &deployer
            .post(
                &format!("/api/v1/resources/{rid}/rollback"),
                json!({"deployment_id": dep_id, "emergency": true, "reason": "outage"}),
            )
            .await,
        403,
    );
    assert_eq!(rb["code"], "permission_denied");

    // --- Audit trail ---------------------------------------------------------------------
    let audit = expect(
        &o.get(&format!(
            "/api/v1/orgs/{org}/audit?target_type=deployment_request&limit=100"
        ))
        .await,
        200,
    );
    let actions: Vec<String> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    for a in [
        "deployment_request.create",
        "deployment_request.approve",
        "deployment_request.approved",
        "deployment_request.reject",
        "deployment_request.supersede",
        "deployment_request.cancel",
    ] {
        assert!(
            actions.iter().any(|x| x == a),
            "{a} missing from {actions:?}"
        );
    }

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
}

/// A deploy that must not start a stopped resource (an image update's)
/// keeps that through approval: approved after the resource was stopped,
/// it is skipped (`stale`, `resource_stopped`, audited), never started.
#[tokio::test]
async fn an_approved_only_if_running_request_never_starts_a_stopped_resource() {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::ops::{self, Outcome, Request};

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let server = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO servers (id, name, status) VALUES ($1, 'app-1', 'offline')")
        .bind(server)
        .execute(&db.pool)
        .await
        .unwrap();
    let project = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Guarded", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &o.put(
            &format!("/api/v1/environments/{env}/protection"),
            json!({"protected": true, "required_approvals": 1}),
        )
        .await,
        200,
    );
    let rid = expect(
        &o.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Web", "slug": "web", "kind": "app",
                   "placement": {"server_id": server},
                   "spec": {"source": {"type": "image", "image": "mirror.gcr.io/library/nginx:1.29-alpine"}}}),
        )
        .await,
        201,
    )["id"]
        .as_str()
        .unwrap()
        .parse::<uuid::Uuid>()
        .unwrap();

    let state = s.state();
    let load = || async {
        let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
            .await
            .unwrap()
            .unwrap();
        let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
            .await
            .unwrap()
            .unwrap();
        let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
            .await
            .unwrap()
            .unwrap();
        (r, p, e)
    };
    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    let req = || Request {
        only_if_running: true,
        ..Request::new(Trigger::Deploy)
    };
    let (r, p, e) = load().await;
    let Outcome::AwaitingApproval { request, .. } =
        ops::start(state, &caller, &r, &p, &e, req()).await.unwrap()
    else {
        panic!("a protected environment asks for approval");
    };
    assert!(request.only_if_running);

    // Stopped while the request waits; approving it starts nothing.
    sqlx::query("UPDATE resources SET desired_state = 'stopped' WHERE id = $1")
        .bind(rid)
        .execute(&db.pool)
        .await
        .unwrap();
    let decided = expect(
        &o.post(
            &format!("/api/v1/deployment-requests/{}/approve", request.id),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(decided["state"], "stale", "{decided}");
    let (code, deployments, audited): (Option<String>, i64, i64) = sqlx::query_as(
        "SELECT (SELECT error_code FROM deployment_requests WHERE id = $1),
                (SELECT count(*) FROM deployments WHERE resource_id = $2),
                (SELECT count(*) FROM audit_log WHERE action = 'deployment_request.stale'
                   AND target_id = $1::text)",
    )
    .bind(request.id)
    .bind(rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(code.as_deref(), Some("resource_stopped"));
    assert_eq!(deployments, 0);
    assert_eq!(audited, 1);
    let desired: String = sqlx::query_scalar("SELECT desired_state FROM resources WHERE id = $1")
        .bind(rid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(desired, "stopped");

    // Requested while stopped: refused up front.
    let (r, p, e) = load().await;
    let err = ops::start(state, &caller, &r, &p, &e, req())
        .await
        .unwrap_err();
    assert_eq!(err.reason(), Some("resource_stopped"), "{err:?}");
}

/// An image update ships only the watched image change (Sol R2 #4): its
/// deployment (here through approval) is the running release's snapshot
/// with the watched service re-pinned. A second service whose saved,
/// undeployed settings moved from pinned digest A to B keeps A; a `build:`
/// service keeps the release's built image and nothing is built.
#[tokio::test]
async fn an_image_update_ships_only_the_watched_image() {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::image_updates::ImagePin;
    use kubeify_server::deploy::ops::{self, Outcome, Request};

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let server = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO servers (id, name, status) VALUES ($1, 'app-1', 'offline')")
        .bind(server)
        .execute(&db.pool)
        .await
        .unwrap();
    let project = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Watched", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expect(
        &o.put(
            &format!("/api/v1/environments/{env}/protection"),
            json!({"protected": true, "required_approvals": 1}),
        )
        .await,
        200,
    );
    let a = format!("mirror.gcr.io/library/busybox@sha256:{}", "a".repeat(64));
    let b = format!("mirror.gcr.io/library/busybox@sha256:{}", "b".repeat(64));
    let built = format!("registry.internal/org/api@sha256:{}", "c".repeat(64));
    let web_old = format!("docker.io/library/nginx:stable@sha256:{}", "d".repeat(64));
    let checked = format!("sha256:{}", "e".repeat(64));
    let stack = |side: &str| {
        format!("services:\n  web:\n    image: nginx:stable\n  side:\n    image: {side}\n")
    };
    let created = expect(
        &o.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Stack", "slug": "stack", "kind": "app",
                   "placement": {"server_id": server},
                   "spec": {"source": {"type": "compose", "inline": stack(&a)}}}),
        )
        .await,
        201,
    );
    let rid: uuid::Uuid = created["id"].as_str().unwrap().parse().unwrap();
    // The running release, as its deploy pinned it: `web` from its tag,
    // `side` pinned to A, `api` built from the repository.
    let release = uuid::Uuid::now_v7();
    let config = json!({
        "spec": created["spec"],
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "build": {"server_id": server, "images": [built]},
        "image_digest": web_old,
        "compose": {"file": "compose.yaml", "volumes": [], "services": [
            {"name": "web", "image": web_old, "requested_image": "nginx:stable", "built": false},
            {"name": "side", "image": a, "requested_image": a, "built": false},
            {"name": "api", "image": built, "requested_image": null, "built": true},
        ]},
    });
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image_digest, config,
                                  config_hash, secrets_ciphertext)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id, $3, 1, 'deploy',
                'succeeded', now(), $4, $5, 'release-hash', decode('00', 'hex')
         FROM resources r WHERE r.id = $2",
    )
    .bind(release)
    .bind(rid)
    .bind(server)
    .bind(&web_old)
    .bind(&config)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE resources SET current_deployment_id = $1, desired_state = 'running' WHERE id = $2",
    )
    .bind(release)
    .bind(rid)
    .execute(&db.pool)
    .await
    .unwrap();
    // Staged, not deployed: `side` moves from A to B.
    let mut spec = created["spec"].clone();
    spec["source"]["inline"] = json!(stack(&b));
    expect(
        &o.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": spec}))
            .await,
        200,
    );

    let state = s.state();
    let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
        .await
        .unwrap()
        .unwrap();
    let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
        .await
        .unwrap()
        .unwrap();
    let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
        .await
        .unwrap()
        .unwrap();
    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    let pin = |image: &str| ImagePin {
        service: Some("web".into()),
        image: image.into(),
        digest: checked.clone(),
    };
    let req = |image: &str| Request {
        only_if_running: true,
        image_pins: vec![pin(image)],
        ..Request::new(Trigger::Deploy)
    };
    // A tag the release does not run: skipped up front.
    let err = ops::start(state, &caller, &r, &p, &e, req("nginx:mainline"))
        .await
        .unwrap_err();
    assert_eq!(err.reason(), Some("configuration_changed"), "{err:?}");

    let Outcome::AwaitingApproval { request, .. } =
        ops::start(state, &caller, &r, &p, &e, req("nginx:stable"))
            .await
            .unwrap()
    else {
        panic!("a protected environment asks for approval");
    };
    let image = |c: &Value, n: &str| {
        c["compose"]["services"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == n)
            .unwrap()["image"]
            .clone()
    };
    let c = &request.config;
    assert_eq!(image(c, "side"), a.as_str(), "B must not ship: {c}");
    assert_eq!(image(c, "api"), built.as_str(), "{c}");
    assert_eq!(
        image(c, "web"),
        "nginx:stable",
        "pulled by the checked digest: {c}"
    );
    assert_eq!(c["image_update"]["base"], release.to_string(), "{c}");
    assert_eq!(c["build"], config["build"], "{c}");
    assert!(c.get("image_digest").is_none(), "{c}");
    assert!(!c.to_string().contains(&b), "{c}");
    assert_eq!(
        request.source_deployment_id.map(|d| d.as_uuid()),
        Some(release)
    );

    let decided = expect(
        &o.post(
            &format!("/api/v1/deployment-requests/{}/approve", request.id),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(decided["state"], "dispatched", "{decided}");
    let (stages, config): (Value, Value) = sqlx::query_as(
        "SELECT stages, config FROM deployments WHERE resource_id = $1 AND id <> $2",
    )
    .bind(rid)
    .bind(release)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    // Nothing is built: the release's built image is reused.
    let stage = |n: &str| {
        stages
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["stage"] == n)
            .unwrap()["state"]
            .clone()
    };
    assert_eq!(stage("build"), "skipped", "{stages}");
    assert_eq!(stage("push"), "skipped", "{stages}");
    assert_eq!(image(&config, "side"), a.as_str());
    // Started on approval, still under the kind older workers leave alone
    // (Sol R3 B1).
    let kind: String = sqlx::query_scalar(
        "SELECT j.kind FROM jobs j JOIN deployments d ON d.job_id = j.id
         WHERE d.resource_id = $1 AND d.id <> $2",
    )
    .bind(rid)
    .bind(release)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(kind, "deploy.image_update");
}

/// Sol R3 B1: an image update's job is `deploy.image_update`, a kind a
/// worker without its handler (the previous release's, whose `deploy.run`
/// pulls the tag) never claims.
#[tokio::test]
async fn an_image_update_job_is_not_claimed_by_an_older_worker() {
    use kubeify_core::DeploymentId;
    use kubeify_db::queue::{
        EnqueueOptions, Job as _, JobContext, JobQueue, JobRegistry, JobState, Worker, WorkerConfig,
    };
    use kubeify_server::deploy::{DeployJob, ImageUpdateDeployJob};

    let db = TestDatabase::migrated().await.unwrap();
    let queue = JobQueue::new(db.pool.clone());
    let id = queue
        .enqueue(
            &ImageUpdateDeployJob {
                deployment_id: DeploymentId::generate(),
            },
            EnqueueOptions::new(),
        )
        .await
        .unwrap()
        .id();
    let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The previous release registers `deploy.run`, nothing else of deploys.
    let mut older = JobRegistry::new();
    let r = ran.clone();
    older
        .register_fn(move |_: DeployJob, _: JobContext| {
            let r = r.clone();
            async move {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        })
        .unwrap();
    let mut cfg = WorkerConfig::new("older");
    cfg.poll_interval = Duration::from_millis(50);
    let worker = Worker::new(queue.clone(), older, cfg).unwrap().spawn();
    tokio::time::sleep(Duration::from_millis(800)).await;
    worker.shutdown().await;
    let job = queue.get(id).await.unwrap().unwrap();
    assert_eq!(job.kind, ImageUpdateDeployJob::KIND);
    assert_eq!(job.kind, "deploy.image_update");
    assert_eq!(job.state, JobState::Queued, "{job:?}");
    assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 0);

    // A worker of this release claims it.
    let claimed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut current = JobRegistry::new();
    let c = claimed.clone();
    current
        .register_fn(move |_: ImageUpdateDeployJob, _: JobContext| {
            let c = c.clone();
            async move {
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        })
        .unwrap();
    let mut cfg = WorkerConfig::new("current");
    cfg.poll_interval = Duration::from_millis(50);
    let worker = Worker::new(queue.clone(), current, cfg).unwrap().spawn();
    wait_for(
        "the image update job to run",
        Duration::from_secs(20),
        || {
            let c = claimed.clone();
            async move { c.load(std::sync::atomic::Ordering::SeqCst) == 1 }
        },
    )
    .await;
    worker.shutdown().await;
}

/// The release of a resource placed on an offline server, as a deploy left
/// it: `image` pulled by tag, `replicas` running. Returns its ID.
async fn insert_release(
    db: &TestDatabase,
    rid: uuid::Uuid,
    server: uuid::Uuid,
    number: i32,
    spec: &Value,
    replicas: i32,
) -> uuid::Uuid {
    let id = uuid::Uuid::now_v7();
    let digest = format!("docker.io/library/nginx:stable@sha256:{}", "d".repeat(64));
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image, image_digest, config,
                                  config_hash, secrets_ciphertext, replicas)
         SELECT $1, r.org_id, r.project_id, r.environment_id, r.id, $3, $4, 'deploy',
                'succeeded', now(), 'nginx:stable', $5, $6, 'release-hash', decode('00', 'hex'), $7
         FROM resources r WHERE r.id = $2",
    )
    .bind(id)
    .bind(rid)
    .bind(server)
    .bind(number)
    .bind(&digest)
    .bind(json!({"spec": spec, "image_digest": digest}))
    .bind(replicas)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE resources SET current_deployment_id = $1, desired_state = 'running' WHERE id = $2",
    )
    .bind(id)
    .bind(rid)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// A single-image resource on an offline server (`protected`: its
/// environment needs one approval). Returns (resource, server, spec).
async fn watched_image_resource(
    o: &Api,
    db: &TestDatabase,
    org: &str,
    protected: bool,
) -> (uuid::Uuid, uuid::Uuid, Value) {
    let server = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO servers (id, name, status) VALUES ($1, 'app-1', 'offline')")
        .bind(server)
        .execute(&db.pool)
        .await
        .unwrap();
    let project = expect(
        &o.post(
            &format!("/api/v1/orgs/{org}/projects"),
            json!({"name": "Watched", "environments": ["production"]}),
        )
        .await,
        201,
    );
    let env = project["environments"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    if protected {
        expect(
            &o.put(
                &format!("/api/v1/environments/{env}/protection"),
                json!({"protected": true, "required_approvals": 1}),
            )
            .await,
            200,
        );
    }
    let created = expect(
        &o.post(
            &format!("/api/v1/environments/{env}/resources"),
            json!({"name": "Web", "slug": "web", "kind": "app",
                   "placement": {"server_id": server},
                   "spec": {"source": {"type": "image", "image": "nginx:stable"}, "replicas": 2}}),
        )
        .await,
        201,
    );
    (
        created["id"].as_str().unwrap().parse().unwrap(),
        server,
        created["spec"].clone(),
    )
}

/// Sol R3 B3: a watch-triggered deploy runs the replicas running now (the
/// release's, after a completed scale the scale's), never a saved count
/// still waiting for a deploy; its job is `deploy.image_update` (B1).
#[tokio::test]
async fn an_image_update_keeps_the_applied_replicas() {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::image_updates::ImagePin;
    use kubeify_server::deploy::ops::{self, Outcome, Request};

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    let release = insert_release(&db, rid, server, 1, &spec, 2).await;
    // A completed scale to 3 (the saved spec follows a scale).
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image, image_digest, config,
                                  config_hash, secrets_ciphertext, replicas, release_id)
         SELECT gen_random_uuid(), d.org_id, d.project_id, d.environment_id, d.resource_id,
                d.server_id, 2, 'scale', 'succeeded', now(), d.image, d.image_digest, d.config,
                d.config_hash, d.secrets_ciphertext, 3, d.id
         FROM deployments d WHERE d.id = $1",
    )
    .bind(release)
    .execute(&db.pool)
    .await
    .unwrap();
    // A failed scale to 4 never ran.
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image, image_digest, config,
                                  config_hash, secrets_ciphertext, replicas, release_id)
         SELECT gen_random_uuid(), d.org_id, d.project_id, d.environment_id, d.resource_id,
                d.server_id, 3, 'scale', 'failed', now(), d.image, d.image_digest, d.config,
                d.config_hash, d.secrets_ciphertext, 4, d.id
         FROM deployments d WHERE d.id = $1",
    )
    .bind(release)
    .execute(&db.pool)
    .await
    .unwrap();
    // Staged, not deployed: 5 replicas.
    let mut staged = spec.clone();
    staged["replicas"] = json!(5);
    expect(
        &o.patch(&format!("/api/v1/resources/{rid}"), json!({"spec": staged}))
            .await,
        200,
    );
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled)
         SELECT id, org_id, true FROM resources WHERE id = $1",
    )
    .bind(rid)
    .execute(&db.pool)
    .await
    .unwrap();

    let state = s.state();
    let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.spec["replicas"], 5);
    let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
        .await
        .unwrap()
        .unwrap();
    let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
        .await
        .unwrap()
        .unwrap();
    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    let checked = format!("sha256:{}", "e".repeat(64));
    let req = Request {
        only_if_running: true,
        image_pins: vec![ImagePin {
            service: None,
            image: "nginx:stable".into(),
            digest: checked.clone(),
        }],
        image_update_key: Some(format!("={checked}")),
        ..Request::new(Trigger::Deploy)
    };
    let Outcome::Queued { deployment, .. } =
        ops::start(state, &caller, &r, &p, &e, req).await.unwrap()
    else {
        panic!("an unprotected environment deploys at once");
    };
    assert_eq!(deployment.replicas, 3, "{deployment:?}");
    assert_eq!(
        deployment.config["image_update"]["key"],
        format!("={checked}")
    );
    let kind: String = sqlx::query_scalar(
        "SELECT j.kind FROM jobs j JOIN deployments d ON d.job_id = j.id WHERE d.id = $1",
    )
    .bind(deployment.id.as_uuid())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(kind, "deploy.image_update");
}

/// Sol R3 F1: approval and execution use one base check. An image update
/// approved after a redeploy of the same snapshot (another release) is
/// stale at dispatch, not skipped later by its job; the watch forgets the
/// digest set so the next check starts it again (a new request, not the
/// stale one replayed).
#[tokio::test]
async fn an_image_update_skipped_before_it_ran_releases_its_digests() {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::image_updates::ImagePin;
    use kubeify_server::deploy::ops::{self, Outcome, Request};

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, spec) = watched_image_resource(&o, &db, &org.to_string(), true).await;
    let release = insert_release(&db, rid, server, 1, &spec, 2).await;
    let checked = format!("sha256:{}", "e".repeat(64));
    let key = format!("={checked}");
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled, last_result, last_triggered)
         SELECT id, org_id, true, 'update_found', $2 FROM resources WHERE id = $1",
    )
    .bind(rid)
    .bind(&key)
    .execute(&db.pool)
    .await
    .unwrap();

    let state = s.state();
    let load = || async {
        let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
            .await
            .unwrap()
            .unwrap();
        let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
            .await
            .unwrap()
            .unwrap();
        let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
            .await
            .unwrap()
            .unwrap();
        (r, p, e)
    };
    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    // As the watch starts it (its idempotency key derives from the set).
    let req = || Request {
        only_if_running: true,
        idempotency_key: Some(kubeify_server::deploy::image_updates::request_key(&key)),
        image_pins: vec![ImagePin {
            service: None,
            image: "nginx:stable".into(),
            digest: checked.clone(),
        }],
        image_update_key: Some(key.clone()),
        ..Request::new(Trigger::Deploy)
    };
    let (r, p, e) = load().await;
    let Outcome::AwaitingApproval { request, .. } =
        ops::start(state, &caller, &r, &p, &e, req()).await.unwrap()
    else {
        panic!("a protected environment asks for approval");
    };
    assert_eq!(request.config["image_update"]["key"], key.as_str());

    // A redeploy of the same snapshot while it waits: same config and
    // image, another release.
    let redeploy = insert_release(&db, rid, server, 2, &spec, 2).await;
    assert_ne!(redeploy, release);
    let decided = expect(
        &o.post(
            &format!("/api/v1/deployment-requests/{}/approve", request.id),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(decided["state"], "stale", "{decided}");
    let (code, deployments, triggered, result): (
        Option<String>,
        i64,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT (SELECT error_code FROM deployment_requests WHERE id = $1),
                (SELECT count(*) FROM deployments WHERE resource_id = $2 AND state <> 'succeeded'),
                (SELECT last_triggered FROM image_update_watches WHERE resource_id = $2),
                (SELECT last_result FROM image_update_watches WHERE resource_id = $2)",
    )
    .bind(request.id)
    .bind(rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(code.as_deref(), Some("configuration_changed"));
    assert_eq!(deployments, 0, "nothing was queued");
    assert_eq!(triggered, None, "the digest set is released");
    assert_eq!(result.as_deref(), Some("skipped"));
    let held: Option<String> =
        sqlx::query_scalar("SELECT idempotency_key FROM deployment_requests WHERE id = $1")
            .bind(request.id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(held, None, "the stale request frees its key");

    // The next check starts the same digests again, against the new
    // release: a new request.
    let (r, p, e) = load().await;
    let Outcome::AwaitingApproval {
        request: again,
        created,
    } = ops::start(state, &caller, &r, &p, &e, req()).await.unwrap()
    else {
        panic!("a protected environment asks for approval");
    };
    assert!(created);
    assert_ne!(again.id, request.id);
    assert_eq!(
        again.config["image_update"]["base"],
        redeploy.to_string(),
        "{}",
        again.config
    );
}

/// An image update's request in a protected environment, as the watch
/// starts it: (resource, server, release, spec, request ID, watch key).
async fn requested_image_update(
    s: &kubeify_server::server::RunningServer,
    o: &Api,
    db: &TestDatabase,
    org: &str,
) -> (
    uuid::Uuid,
    uuid::Uuid,
    uuid::Uuid,
    Value,
    uuid::Uuid,
    String,
) {
    let (rid, server, spec) = watched_image_resource(o, db, org, true).await;
    let release = insert_release(db, rid, server, 1, &spec, 2).await;
    let checked = format!("sha256:{}", "e".repeat(64));
    let key = format!("={checked}");
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled, last_result, last_triggered)
         SELECT id, org_id, true, 'update_found', $2 FROM resources WHERE id = $1",
    )
    .bind(rid)
    .bind(&key)
    .execute(&db.pool)
    .await
    .unwrap();
    let request = start_image_update(s, rid, &key).await;
    let kubeify_server::deploy::ops::Outcome::AwaitingApproval { request, .. } = request else {
        panic!("a protected environment asks for approval");
    };
    (rid, server, release, spec, request.id, key)
}

/// Starts the image update of `key` (`=sha256:eee…`) on `rid` as the watch
/// does.
async fn start_image_update(
    s: &kubeify_server::server::RunningServer,
    rid: uuid::Uuid,
    key: &str,
) -> kubeify_server::deploy::ops::Outcome {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::image_updates::{ImagePin, request_key};
    use kubeify_server::deploy::ops::{self, Request};

    let state = s.state();
    let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
        .await
        .unwrap()
        .unwrap();
    let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
        .await
        .unwrap()
        .unwrap();
    let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
        .await
        .unwrap()
        .unwrap();
    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    let req = Request {
        only_if_running: true,
        idempotency_key: Some(request_key(key)),
        image_pins: vec![ImagePin {
            service: None,
            image: "nginx:stable".into(),
            digest: key.trim_start_matches('=').to_owned(),
        }],
        image_update_key: Some(key.to_owned()),
        ..Request::new(Trigger::Deploy)
    };
    ops::start(state, &caller, &r, &p, &e, req).await.unwrap()
}

/// Sol R4 K1: an image update's request waits in states the previous
/// release's approval endpoint and dispatcher never match (its statements
/// at 213fe913, verbatim), so during a rolling upgrade an older instance
/// cannot approve it or start it through its `deploy.run` path, which
/// pulls the tag as it is then. The API still shows it as pending, and
/// this release approves it.
#[tokio::test]
async fn an_image_update_request_is_invisible_to_the_previous_release() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (_rid, _server, _release, _spec, id, _key) =
        requested_image_update(&s, &o, &db, &org.to_string()).await;
    let stored: String = sqlx::query_scalar("SELECT state FROM deployment_requests WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(stored, "pending_guarded");
    let shown = expect(
        &o.get(&format!("/api/v1/deployment-requests/{id}")).await,
        200,
    );
    assert_eq!(shown["state"], "pending", "{shown}");

    // The previous release, in a transaction rolled back afterwards.
    let mut tx = db.pool.begin().await.unwrap();
    // Its approve endpoint decides only `pending` requests (`check_open`:
    // `r.state != "pending"` refuses); its cancel and expiry move only
    // `pending` / `approved` ones.
    let old_state: String =
        sqlx::query_scalar("SELECT state FROM deployment_requests WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_ne!(old_state, "pending", "an older instance would approve it");
    let decided = sqlx::query(
        "UPDATE deployment_requests
         SET state = $2, decided_at = now(), decided_by = $3, decided_label = $4,
             decision_reason = $5, superseded_by = $6
         WHERE id = $1 AND state IN ('pending', 'approved')",
    )
    .bind(id)
    .bind("approved")
    .bind(None::<uuid::Uuid>)
    .bind("old")
    .bind(None::<String>)
    .bind(None::<uuid::Uuid>)
    .execute(&mut *tx)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(decided, 0, "an older instance would decide it");
    // Approved (by this release): its dispatcher neither lists nor starts
    // it, nor marks it.
    sqlx::query(
        "UPDATE deployment_requests SET state = 'approved_guarded', decided_at = now(),
                expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let expired: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM deployment_requests
         WHERE state IN ('pending', 'approved') AND expires_at <= now()
         ORDER BY expires_at LIMIT $1",
    )
    .bind(200_i64)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(!expired.contains(&id), "an older instance would expire it");
    sqlx::query(
        "UPDATE deployment_requests SET expires_at = now() + interval '1 hour' WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let waiting: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM deployment_requests
         WHERE state = 'approved' AND expires_at > now()
         ORDER BY decided_at NULLS FIRST, created_at LIMIT $1",
    )
    .bind(100_i64)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(!waiting.contains(&id), "an older dispatcher would start it");
    for (what, sql) in [
        (
            "mark_dispatched",
            "UPDATE deployment_requests
             SET state = 'dispatched', deployment_id = $2, error_code = NULL, error_message = NULL
             WHERE id = $1 AND state = 'approved'",
        ),
        (
            "note_dispatch",
            "UPDATE deployment_requests
             SET error_code = 'x', error_message = 'y',
                 state = CASE WHEN true THEN 'failed' ELSE state END
             WHERE id = $1 AND state = 'approved' AND $2::uuid IS NOT NULL",
        ),
    ] {
        let n = sqlx::query(sql)
            .bind(id)
            .bind(uuid::Uuid::now_v7())
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(n, 0, "an older dispatcher would {what} it");
    }
    tx.rollback().await.unwrap();

    // This release approves it (a second member; the system requested it).
    let decided = expect(
        &o.post(
            &format!("/api/v1/deployment-requests/{id}/approve"),
            json!({}),
        )
        .await,
        200,
    );
    assert!(
        decided["state"] == "dispatched" || decided["state"] == "approved",
        "{decided}"
    );
    let stored: String = sqlx::query_scalar("SELECT state FROM deployment_requests WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        stored == "dispatched" || stored == "approved_guarded",
        "{stored}"
    );
    let open = expect(
        &o.get(&format!(
            "/api/v1/orgs/{org}/deployment-requests?state=pending"
        ))
        .await,
        200,
    );
    assert!(
        !open.to_string().contains(&id.to_string()),
        "no longer pending: {open}"
    );
}

/// Sol R4 L1: a scale that completes while an image update waits for
/// approval keeps the release, but approving must not put the old count
/// back: the request goes stale (`replicas_changed`), nothing is queued,
/// the watch forgets the digest set, and the next check asks again with
/// the count running then.
#[tokio::test]
async fn an_image_update_approved_after_a_scale_does_not_undo_it() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, _server, release, _spec, id, key) =
        requested_image_update(&s, &o, &db, &org.to_string()).await;
    let replicas: i32 =
        sqlx::query_scalar("SELECT replicas FROM deployment_requests WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(replicas, 2);
    // A completed scale to 4 (a scale keeps the release).
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image, image_digest, config,
                                  config_hash, secrets_ciphertext, replicas, release_id)
         SELECT gen_random_uuid(), d.org_id, d.project_id, d.environment_id, d.resource_id,
                d.server_id, 2, 'scale', 'succeeded', now(), d.image, d.image_digest, d.config,
                d.config_hash, d.secrets_ciphertext, 4, d.id
         FROM deployments d WHERE d.id = $1",
    )
    .bind(release)
    .execute(&db.pool)
    .await
    .unwrap();
    let decided = expect(
        &o.post(
            &format!("/api/v1/deployment-requests/{id}/approve"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(decided["state"], "stale", "{decided}");
    assert_eq!(decided["blocked_code"], "replicas_changed", "{decided}");
    let (queued, triggered, result, held): (i64, Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM deployments WHERE resource_id = $2 AND state <> 'succeeded'),
                    (SELECT last_triggered FROM image_update_watches WHERE resource_id = $2),
                    (SELECT last_result FROM image_update_watches WHERE resource_id = $2),
                    (SELECT idempotency_key FROM deployment_requests WHERE id = $1)",
        )
        .bind(id)
        .bind(rid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(queued, 0, "no deploy of 2 replicas");
    assert_eq!(triggered, None, "the digest set is released");
    assert_eq!(result.as_deref(), Some("skipped"));
    assert_eq!(held, None, "the stale request frees its key");
    // The next check: a new request, with the 4 replicas running now.
    let kubeify_server::deploy::ops::Outcome::AwaitingApproval { request, created } =
        start_image_update(&s, rid, &key).await
    else {
        panic!("a protected environment asks for approval");
    };
    assert!(created);
    assert_ne!(request.id, id);
    assert_eq!(request.replicas, 4);
}

/// Sol R4 L2: the retry path. A deployment an earlier attempt ended as
/// skipped (`configuration_changed`) but whose digest set it never freed
/// (the attempt died in between, before the skip and the end shared a
/// transaction): the job's retry, finding the deployment finished, frees
/// it instead of exiting with the digest set stuck as rolled out.
#[tokio::test]
async fn a_retried_image_update_job_frees_a_skipped_digest_set() {
    use kubeify_core::DeploymentId;
    use kubeify_db::queue::EnqueueOptions;
    use kubeify_server::deploy::ImageUpdateDeployJob;
    use kubeify_server::deploy::image_updates::request_key;

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    let release = insert_release(&db, rid, server, 1, &spec, 2).await;
    let key = format!("={}", format_args!("sha256:{}", "e".repeat(64)));
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled, last_result, last_triggered)
         SELECT id, org_id, true, 'update_found', $2 FROM resources WHERE id = $1",
    )
    .bind(rid)
    .bind(&key)
    .execute(&db.pool)
    .await
    .unwrap();
    // What the crashed attempt left: the deployment ended, the key held.
    let skipped = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
                                  number, trigger, state, finished_at, image, config, config_hash,
                                  secrets_ciphertext, replicas, idempotency_key, error_code,
                                  error_message)
         SELECT $1, d.org_id, d.project_id, d.environment_id, d.resource_id, d.server_id, 2,
                'deploy', 'cancelled', now(), d.image,
                d.config || jsonb_build_object('image_update',
                    jsonb_build_object('base', d.id, 'key', $3::text, 'pins', '[]'::jsonb)),
                'x', d.secrets_ciphertext, 2, $4, 'configuration_changed', 'skipped: …'
         FROM deployments d WHERE d.id = $2",
    )
    .bind(skipped)
    .bind(release)
    .bind(&key)
    .bind(request_key(&key))
    .execute(&db.pool)
    .await
    .unwrap();
    s.state()
        .queue
        .enqueue(
            &ImageUpdateDeployJob {
                deployment_id: DeploymentId::from_uuid(skipped),
            },
            EnqueueOptions::new(),
        )
        .await
        .unwrap();
    wait_for(
        "the retry to free the digest set",
        Duration::from_secs(30),
        || {
            let pool = db.pool.clone();
            async move {
                let (triggered, held): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT (SELECT last_triggered FROM image_update_watches WHERE resource_id = $1),
                        (SELECT idempotency_key FROM deployments WHERE id = $2)",
            )
            .bind(rid)
            .bind(skipped)
            .fetch_one(&pool)
            .await
            .unwrap();
                triggered.is_none() && held.is_none()
            }
        },
    )
    .await;
}

/// Sol R4 K1, what the previous release still does: its housekeeping
/// takes a guarded request for a finished one and drops its sealed
/// secrets (its statement at 213fe913, verbatim). Approved afterwards, the
/// request fails (`invalid_snapshot`) without starting anything, and the
/// watch forgets the digest set, so the next check asks again.
#[tokio::test]
async fn an_image_update_request_pruned_by_the_previous_release_is_asked_again() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, _server, _release, _spec, id, key) =
        requested_image_update(&s, &o, &db, &org.to_string()).await;
    let pruned = sqlx::query(
        "UPDATE deployment_requests SET secrets_ciphertext = NULL
         WHERE secrets_ciphertext IS NOT NULL AND state NOT IN ('pending', 'approved')",
    )
    .execute(&db.pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(pruned, 1);
    let decided = expect(
        &o.post(
            &format!("/api/v1/deployment-requests/{id}/approve"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(decided["state"], "failed", "{decided}");
    assert_eq!(decided["blocked_code"], "invalid_snapshot", "{decided}");
    let (queued, triggered, result): (i64, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM deployments WHERE resource_id = $1 AND state <> 'succeeded'),
                (SELECT last_triggered FROM image_update_watches WHERE resource_id = $1),
                (SELECT last_result FROM image_update_watches WHERE resource_id = $1)",
    )
    .bind(rid)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(queued, 0);
    assert_eq!(triggered, None, "the digest set is released");
    assert_eq!(result.as_deref(), Some("skipped"));
    let kubeify_server::deploy::ops::Outcome::AwaitingApproval { request, created } =
        start_image_update(&s, rid, &key).await
    else {
        panic!("a protected environment asks for approval");
    };
    assert!(created);
    assert_ne!(request.id, id);
}

/// PR #26 follow-up: the watch records that a digest set was started in
/// the transaction that creates the deployment (or the approval request),
/// not afterwards. A crash between the two could otherwise lose the record
/// (the next check starts the set again) or, after a skip freed it in the
/// meantime, mark a set that never rolled out.
#[tokio::test]
async fn an_image_update_is_recorded_with_its_deployment() {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::image_updates::{ImagePin, request_key};
    use kubeify_server::deploy::ops::{self, Outcome, Request};

    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    for protected in [false, true] {
        let db = TestDatabase::migrated().await.unwrap();
        let (owner, org) = common::first_owner(&db).await;
        let s = common::start(&db, &[]).await;
        let o = Api::new(&s, Some(&owner));
        let state = s.state();
        let (rid, server, spec) =
            watched_image_resource(&o, &db, &org.to_string(), protected).await;
        insert_release(&db, rid, server, 1, &spec, 1).await;
        sqlx::query(
            "INSERT INTO image_update_watches (resource_id, org_id, enabled, last_result)
             SELECT id, org_id, true, 'up_to_date' FROM resources WHERE id = $1",
        )
        .bind(rid)
        .execute(&db.pool)
        .await
        .unwrap();
        let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
            .await
            .unwrap()
            .unwrap();
        let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
            .await
            .unwrap()
            .unwrap();
        let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
            .await
            .unwrap()
            .unwrap();
        let checked = format!("sha256:{}", "a".repeat(64));
        let key = format!("={checked}");
        let req = || Request {
            only_if_running: true,
            idempotency_key: Some(request_key(&key)),
            image_pins: vec![ImagePin {
                service: None,
                image: "nginx:stable".into(),
                digest: checked.clone(),
            }],
            image_update_key: Some(key.clone()),
            ..Request::new(Trigger::Deploy)
        };
        let outcome = ops::start(state, &caller, &r, &p, &e, req()).await.unwrap();
        let deployment = match &outcome {
            Outcome::Queued { deployment, .. } => {
                assert!(!protected);
                Some(deployment.id.as_uuid())
            }
            Outcome::AwaitingApproval { .. } => {
                assert!(protected);
                None
            }
        };
        // Recorded by `start` itself (nothing else ran).
        let (triggered, last_deployment): (Option<String>, Option<uuid::Uuid>) = sqlx::query_as(
            "SELECT last_triggered, last_deployment_id FROM image_update_watches
              WHERE resource_id = $1",
        )
        .bind(rid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(
            triggered.as_deref(),
            Some(key.as_str()),
            "protected={protected}"
        );
        assert_eq!(last_deployment, deployment, "protected={protected}");
        // Starting the same set again (a check that did not see the record)
        // answers with the same deployment or request: nothing new.
        let again = ops::start(state, &caller, &r, &p, &e, req()).await.unwrap();
        match (&outcome, &again) {
            (
                Outcome::Queued { deployment: a, .. },
                Outcome::Queued {
                    deployment: b,
                    created,
                },
            ) => {
                assert_eq!(a.id, b.id);
                assert!(!created);
            }
            (
                Outcome::AwaitingApproval { request: a, .. },
                Outcome::AwaitingApproval {
                    request: b,
                    created,
                },
            ) => {
                assert_eq!(a.id, b.id);
                assert!(!created);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Review follow-up: a restart or redeploy of a release an image update
/// made reuses its snapshot, which keeps the update's watch key. It must
/// not mark that digest set as being rolled out again (after a skip freed
/// it, the next check would otherwise not offer it).
#[tokio::test]
async fn reusing_an_image_update_release_does_not_mark_its_digest_set() {
    use kubeify_core::ResourceId;
    use kubeify_core::authz::Actor;
    use kubeify_core::deploy::Trigger;
    use kubeify_server::actor::{Caller, RequestMeta};
    use kubeify_server::deploy::ops::{self, Outcome, Request};

    let caller = Caller::new(
        Actor::system(),
        "system:image-updates",
        RequestMeta::default(),
    );
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let state = s.state();
    let (rid, server, spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    let release = insert_release(&db, rid, server, 1, &spec, 1).await;
    // The release an image update made: its snapshot keeps the key.
    let key = format!("=sha256:{}", "a".repeat(64));
    sqlx::query(
        "UPDATE deployments SET config = jsonb_set(config, '{image_update}', $2) WHERE id = $1",
    )
    .bind(release)
    .bind(json!({"key": key, "base": null, "pins": [{"service": null,
        "image": "nginx:stable", "digest": format!("sha256:{}", "a".repeat(64))}]}))
    .execute(&db.pool)
    .await
    .unwrap();
    // A skip freed the set since.
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled, last_result)
         SELECT id, org_id, true, 'skipped' FROM resources WHERE id = $1",
    )
    .bind(rid)
    .execute(&db.pool)
    .await
    .unwrap();
    let r = kubeify_db::deploy::get_resource(&state.pool, ResourceId::from_uuid(rid))
        .await
        .unwrap()
        .unwrap();
    let p = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
        .await
        .unwrap()
        .unwrap();
    let e = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
        .await
        .unwrap()
        .unwrap();
    for trigger in [Trigger::Restart, Trigger::Redeploy] {
        let outcome = ops::start(state, &caller, &r, &p, &e, Request::new(trigger))
            .await
            .unwrap();
        let Outcome::Queued { deployment, .. } = outcome else {
            panic!("{trigger:?}: {outcome:?}");
        };
        // Finished, so the next operation can start.
        sqlx::query(
            "UPDATE deployments SET state = 'succeeded', finished_at = now() WHERE id = $1",
        )
        .bind(deployment.id.as_uuid())
        .execute(&db.pool)
        .await
        .unwrap();
        let (triggered, result): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT last_triggered, last_result FROM image_update_watches WHERE resource_id = $1",
        )
        .bind(rid)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(triggered, None, "{trigger:?}");
        assert_eq!(result.as_deref(), Some("skipped"), "{trigger:?}");
    }
}

#[tokio::test]
async fn image_updates_can_be_saved_with_a_tag_before_deploy() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    let original = format!("/api/v1/resources/{rid}");
    let env = expect(&o.get(&original).await, 200)["environment_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/api/v1/environments/{env}/resources");
    let pinned = format!("ghcr.io/acme/api:stable@sha256:{}", "b".repeat(64));
    let mut body = json!({
        "name": "Worker", "kind": "service", "placement": {"server_id": server},
        "spec": {"source": {"type": "image", "image": pinned}},
        "image_updates": {"enabled": true, "interval_minutes": 15}
    });
    // Refusing an invalid watch rolls back creation too.
    expect(&o.post(&path, body.clone()).await, 422);
    body["spec"]["source"]["image"] = json!("nginx");
    let created = expect(&o.post(&path, body).await, 201);
    let worker = format!("/api/v1/resources/{}", created["id"].as_str().unwrap());
    let watch = format!("{worker}/image-updates");
    let v = expect(&o.get(&watch).await, 200);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["interval_minutes"], 15);
    assert_eq!(v["eligible"], false);
    assert!(v["next_check_at"].is_string());
    let pinned_spec = json!({"source": {"type": "image", "image": pinned}});
    expect(
        &o.patch(
            &worker,
            json!({"spec": pinned_spec, "image_updates": {"enabled": true}}),
        )
        .await,
        422,
    );
    assert_eq!(
        expect(&o.get(&worker).await, 200)["spec"]["source"]["image"],
        "nginx"
    );
    expect(
        &o.patch(
            &worker,
            json!({"spec": pinned_spec, "image_updates": {"enabled": false}}),
        )
        .await,
        200,
    );
    expect(&o.put(&watch, json!({"enabled": true})).await, 409);
    let v = expect(&o.get(&watch).await, 200);
    assert_eq!(v["enabled"], false);
    assert!(v["next_check_at"].is_null());
    // The new tag is staged. Only a deploy of this tag can make it eligible.
    insert_release(&db, rid, server, 1, &spec, 2).await;
    let mut patch = json!({"spec": {"source": {"type": "image", "image": "nginx:latest"}}, "image_updates": {"enabled": true, "interval_minutes": 4}});
    expect(&o.patch(&original, patch.clone()).await, 422);
    patch["image_updates"] = json!({"enabled": true});
    expect(&o.patch(&original, patch).await, 200);
    let v = expect(&o.get(&format!("{original}/image-updates")).await, 200);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["eligible"], false);
    assert_eq!(v["interval_minutes"], 60);
    expect(&o.patch(&worker, json!({"spec": {"source": {"type": "image", "image": "ghcr.io/acme/api:stable"}}, "image_updates": {"enabled": true}})).await, 200);
    assert_eq!(expect(&o.get(&watch).await, 200)["interval_minutes"], 15);
}

#[tokio::test]
async fn image_update_checks_the_private_index_and_only_deploys_a_change_once() {
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::response::IntoResponse;
    use kubeify_core::ResourceId;
    use kubeify_server::deploy::image_updates;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU8, Ordering};

    const INDEX: &str = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let image = format!(
        "localhost:{}/team/web",
        listener.local_addr().unwrap().port()
    );
    let mode = Arc::new(AtomicU8::new(0));
    let response = mode.clone();
    let route = axum::routing::any(move |headers: HeaderMap, method: Method| async move {
        if headers.get("authorization").and_then(|h| h.to_str().ok()) != Some("Basic dXNlcjpwYXNz")
        {
            return (
                StatusCode::UNAUTHORIZED,
                [("www-authenticate", "Basic realm=registry")],
            )
                .into_response();
        }
        assert!(
            headers["accept"]
                .to_str()
                .unwrap()
                .starts_with("application/vnd.oci.image.index.v1+json")
        );
        match response.load(Ordering::Relaxed) {
            0 => [(
                "docker-content-digest",
                format!("sha256:{}", "d".repeat(64)),
            )]
            .into_response(),
            _ if method == Method::HEAD => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            1 => (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7200")]).into_response(),
            _ => INDEX.into_response(),
        }
    });
    let app = axum::Router::new().route("/v2/team/web/manifests/latest", route);
    let registry = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, mut spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    spec["source"]["image"] = json!(image);
    let path = format!("/api/v1/resources/{rid}");
    expect(
        &o.patch(
            &path,
            json!({"spec": spec, "image_updates": {"enabled": true}}),
        )
        .await,
        200,
    );
    expect(
        &o.put(
            &format!("{path}/registry-credentials"),
            json!({"username":"user","password":"pass"}),
        )
        .await,
        200,
    );
    let release = insert_release(&db, rid, server, 1, &spec, 2).await;
    sqlx::query("UPDATE deployments SET image = $2 WHERE id = $1")
        .bind(release)
        .bind(&image)
        .execute(&db.pool)
        .await
        .unwrap();
    let check = format!("{path}/image-updates/check");
    let unchanged = expect(&o.post(&check, json!({})).await, 200);
    assert_eq!(unchanged["last_result"], "up_to_date", "{unchanged}");
    assert!(unchanged["last_deployment_id"].is_null());
    mode.store(1, Ordering::Relaxed);
    let limited = expect(&o.post(&check, json!({})).await, 200);
    assert_eq!(limited["last_result"], "error");
    // Replaying an identical enabled PATCH or changing the interval while
    // rate-limited must not reset the registry's Retry-After deferral.
    expect(
        &o.patch(
            &path,
            json!({"spec": spec, "image_updates": {"enabled": true}}),
        )
        .await,
        200,
    );
    expect(
        &o.put(
            &format!("{path}/image-updates"),
            json!({"enabled": true, "interval_minutes": 15}),
        )
        .await,
        200,
    );
    assert!(sqlx::query_scalar::<_, bool>("SELECT next_check_at > now() + interval '110 minutes' FROM image_update_watches WHERE resource_id=$1")
        .bind(rid).fetch_one(&db.pool).await.unwrap());
    mode.store(2, Ordering::Relaxed);
    // The scheduled path and Check now share a durable key, even after a failure.
    let id = ResourceId::from_uuid(rid);
    sqlx::query("UPDATE image_update_watches SET next_check_at = now() WHERE resource_id = $1")
        .bind(rid)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(image_updates::schedule(s.state()).await.unwrap(), 1);
    assert_eq!(image_updates::schedule(s.state()).await.unwrap(), 0);
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(INDEX)));
    wait_for(
        "scheduled image deployment",
        Duration::from_secs(15),
        || async {
            kubeify_db::image_updates::get(&db.pool, id)
                .await
                .unwrap()
                .is_some_and(|w| w.last_deployment_id.is_some() && w.latest[0]["digest"] == digest)
        },
    )
    .await;
    let v = expect(&o.get(&format!("{path}/image-updates")).await, 200);
    assert_eq!(v["images"][0]["latest_digest"], digest, "{v}");
    let deployment = v["last_deployment_id"]
        .as_str()
        .unwrap()
        .parse::<uuid::Uuid>()
        .unwrap();
    let config = sqlx::query_scalar::<_, Value>("SELECT config FROM deployments WHERE id=$1")
        .bind(deployment)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(config["image_update"]["pins"][0]["digest"], digest);
    sqlx::query("UPDATE deployments SET state='failed', finished_at=now() WHERE id=$1")
        .bind(deployment)
        .execute(&db.pool)
        .await
        .unwrap();
    let again = expect(&o.post(&check, json!({})).await, 200);
    assert_eq!(again["last_deployment_id"], v["last_deployment_id"]);
    assert!(
        again["last_message"]
            .as_str()
            .unwrap_or_default()
            .contains("An update for this version was already attempted"),
        "{again}"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deployments WHERE resource_id=$1")
            .bind(rid)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        2
    );
    registry.abort();
}

#[tokio::test]
async fn disabling_an_image_watch_during_a_check_prevents_deployment() {
    use axum::response::IntoResponse;
    use kubeify_core::ResourceId;
    use kubeify_server::deploy::image_updates;
    use tokio::sync::Notify;

    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let arrived_route = arrived.clone();
    let release_route = release.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let image = format!(
        "localhost:{}/team/web:latest",
        listener.local_addr().unwrap().port()
    );
    let new_digest = format!("sha256:{}", "e".repeat(64));
    let digest_route = new_digest.clone();
    let route = axum::routing::any(move || {
        let arrived = arrived_route.clone();
        let release = release_route.clone();
        let digest = digest_route.clone();
        async move {
            arrived.notify_one();
            release.notified().await;
            [("docker-content-digest", digest)].into_response()
        }
    });
    let app = axum::Router::new().route("/v2/team/web/manifests/latest", route);
    let registry = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, mut spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    spec["source"]["image"] = json!(image);
    let path = format!("/api/v1/resources/{rid}");
    expect(
        &o.patch(
            &path,
            json!({"spec": spec, "image_updates": {"enabled": true}}),
        )
        .await,
        200,
    );
    let release_id = insert_release(&db, rid, server, 1, &spec, 2).await;
    sqlx::query("UPDATE deployments SET image = $2 WHERE id = $1")
        .bind(release_id)
        .bind(&image)
        .execute(&db.pool)
        .await
        .unwrap();

    let state = s.state().clone();
    let id = ResourceId::from_uuid(rid);
    let check_task = tokio::spawn(async move { image_updates::check(&state, id, false).await });
    arrived.notified().await;

    expect(
        &o.put(&format!("{path}/image-updates"), json!({"enabled": false}))
            .await,
        200,
    );
    release.notify_one();
    check_task.await.unwrap().unwrap();

    let v = expect(&o.get(&format!("{path}/image-updates")).await, 200);
    assert_eq!(v["enabled"], false, "{v}");
    assert_eq!(v["last_result"], "update_found", "{v}");
    assert!(v["last_deployment_id"].is_null(), "{v}");
    assert_eq!(v["images"][0]["latest_digest"], new_digest, "{v}");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deployments WHERE resource_id=$1")
            .bind(rid)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        1
    );
    registry.abort();
}

#[tokio::test]
async fn enabling_an_image_watch_during_a_manual_check_does_not_deploy() {
    use axum::response::IntoResponse;
    use kubeify_core::ResourceId;
    use kubeify_server::deploy::image_updates;
    use tokio::sync::Notify;

    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let arrived_route = arrived.clone();
    let release_route = release.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let image = format!(
        "localhost:{}/team/web:latest",
        listener.local_addr().unwrap().port()
    );
    let new_digest = format!("sha256:{}", "f".repeat(64));
    let digest_route = new_digest.clone();
    let route = axum::routing::any(move || {
        let arrived = arrived_route.clone();
        let release = release_route.clone();
        let digest = digest_route.clone();
        async move {
            arrived.notify_one();
            release.notified().await;
            [("docker-content-digest", digest)].into_response()
        }
    });
    let app = axum::Router::new().route("/v2/team/web/manifests/latest", route);
    let registry = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, mut spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    spec["source"]["image"] = json!(image);
    let path = format!("/api/v1/resources/{rid}");
    expect(
        &o.patch(
            &path,
            json!({"spec": spec, "image_updates": {"enabled": false}}),
        )
        .await,
        200,
    );
    let release_id = insert_release(&db, rid, server, 1, &spec, 2).await;
    sqlx::query("UPDATE deployments SET image = $2 WHERE id = $1")
        .bind(release_id)
        .bind(&image)
        .execute(&db.pool)
        .await
        .unwrap();

    let state = s.state().clone();
    let id = ResourceId::from_uuid(rid);
    let check_task = tokio::spawn(async move { image_updates::check(&state, id, true).await });
    arrived.notified().await;

    expect(
        &o.put(&format!("{path}/image-updates"), json!({"enabled": true}))
            .await,
        200,
    );
    release.notify_one();
    check_task.await.unwrap().unwrap();

    let v = expect(&o.get(&format!("{path}/image-updates")).await, 200);
    assert_eq!(v["enabled"], true, "{v}");
    assert_eq!(v["last_result"], "update_found", "{v}");
    assert!(v["last_deployment_id"].is_null(), "{v}");
    assert_eq!(v["images"][0]["latest_digest"], new_digest, "{v}");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deployments WHERE resource_id=$1")
            .bind(rid)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        1
    );
    registry.abort();
}

#[tokio::test]
async fn manual_image_check_initialization_does_not_overwrite_concurrent_enable() {
    use kubeify_core::{OrgId, ResourceId};

    let db = TestDatabase::migrated().await.unwrap();
    let (owner, org) = common::first_owner(&db).await;
    let s = common::start(&db, &[]).await;
    let o = Api::new(&s, Some(&owner));
    let (rid, server, spec) = watched_image_resource(&o, &db, &org.to_string(), false).await;
    insert_release(&db, rid, server, 1, &spec, 2).await;
    let path = format!("/api/v1/resources/{rid}");

    // Enable with a custom interval, then simulate a racing manual check
    // initializing the watch row via ensure_disabled.
    expect(
        &o.put(
            &format!("{path}/image-updates"),
            json!({"enabled": true, "interval_minutes": 15}),
        )
        .await,
        200,
    );
    kubeify_db::image_updates::ensure_disabled(
        &db.pool,
        ResourceId::from_uuid(rid),
        OrgId::from_uuid(org),
        3600,
    )
    .await
    .unwrap();

    let v = expect(&o.get(&format!("{path}/image-updates")).await, 200);
    assert_eq!(v["enabled"], true, "{v}");
    assert_eq!(v["interval_minutes"], 15, "{v}");
}
