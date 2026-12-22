//! Automatic security updates (decision n70) end to end: a real control
//! plane and an in-process agent whose package manager is simulated (the
//! agent's `hostmaint-sim` test feature: nothing on this machine is
//! installed or rebooted). With the server's policy on and its maintenance
//! window open, the leader updates exactly the security packages, stages
//! the kernel without rebooting, leaves Docker alone, records the run as
//! automatic, and does not try the same set again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::hostmaint::sim::{self, SimState};
use kubeify_agent::mesh::NoMesh;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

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

fn sim_file(dir: &Path) -> std::path::PathBuf {
    paths(dir).state_dir.join("hostmaint").join("simulate.json")
}

fn pkg(s: &mut SimState, name: &str, installed: &str, candidate: Option<(&str, &str)>) {
    s.installed.insert(name.into(), installed.into());
    s.repo
        .entry(name.into())
        .or_default()
        .insert(installed.into());
    if let Some((c, suite)) = candidate {
        s.candidates.insert(name.into(), (c.into(), suite.into()));
        s.repo.entry(name.into()).or_default().insert(c.into());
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
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn runs(api: &Api, server: &str) -> Vec<Value> {
    expect(
        &api.get(&format!("/api/v1/servers/{server}/updates/runs?limit=20"))
            .await,
        200,
    )
    .as_array()
    .cloned()
    .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn security_updates_install_themselves_in_the_window() {
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _org) = common::first_owner(&db).await;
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
        ],
    )
    .await;
    let api = Api::new(&s, Some(&owner));
    let token = expect(&api.post("/api/v1/join-tokens", json!({})).await, 201)["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = tempfile::tempdir().unwrap();
    let p = paths(dir.path());
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let server = enrolled.server_id.clone();

    // A simulated Debian host: two security updates (one a kernel), one
    // ordinary update, and a Docker Engine update.
    std::fs::create_dir_all(sim_file(dir.path()).parent().unwrap()).unwrap();
    let mut st = SimState {
        manager: "apt".into(),
        ..SimState::default()
    };
    pkg(
        &mut st,
        "curl",
        "8.14.1-2",
        Some(("8.14.1-2+deb13u1", "trixie-security")),
    );
    pkg(
        &mut st,
        "base-files",
        "13.8",
        Some(("13.8+deb13u2", "stable")),
    );
    pkg(
        &mut st,
        "docker-ce",
        "5:29.0.0-1~debian.13~trixie",
        Some(("5:29.1.0-1~debian.13~trixie", "trixie")),
    );
    pkg(
        &mut st,
        "linux-image-amd64",
        "6.12.38-1",
        Some(("6.12.48-1", "trixie-security")),
    );
    sim::write_file(&sim_file(dir.path()), &st).unwrap();

    let stop = CancellationToken::new();
    let agent: tokio::task::JoinHandle<Result<Exit, kubeify_agent::AgentError>> = tokio::spawn(
        control::run(p.clone(), Arc::new(NoMesh), None, timing(), stop.clone()),
    );
    wait_for("server online", Duration::from_secs(60), || async {
        expect(&api.get(&format!("/api/v1/servers/{server}")).await, 200)["status"] == "online"
    })
    .await;
    expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/detect"),
            json!({}),
        )
        .await,
        200,
    );

    // Off by default: nothing happens even with an open window.
    let policy = expect(
        &api.get(&format!("/api/v1/servers/{server}/maintenance-policy"))
            .await,
        200,
    );
    assert_eq!(policy["effective"]["enabled"], false, "{policy}");
    assert_eq!(policy["effective"]["source"], "instance");

    // A window open now (every day, from ten minutes ago, three hours).
    let now = time::OffsetDateTime::now_utc() - time::Duration::minutes(10);
    expect(
        &api.post(
            &format!("/api/v1/servers/{server}/maintenance-windows"),
            json!({
                "weekdays": [1, 2, 3, 4, 5, 6, 7],
                "start_time": format!("{:02}:{:02}", now.hour(), now.minute()),
                "duration_minutes": 180,
                "timezone": "UTC",
            }),
        )
        .await,
        201,
    );
    let u = expect(
        &api.get(&format!("/api/v1/servers/{server}/updates")).await,
        200,
    );
    assert_eq!(u["security_updates"], 2, "{u}");
    assert_eq!(u["automatic"]["enabled"], false);
    assert_eq!(u["automatic"]["has_window"], true);

    // The instance policy stays off; this server opts in.
    let policy = expect(
        &api.put(
            &format!("/api/v1/servers/{server}/maintenance-policy"),
            json!({"auto_security_updates": true, "auto_security_include_docker": null}),
        )
        .await,
        200,
    );
    assert_eq!(policy["effective"]["enabled"], true);
    assert_eq!(policy["effective"]["include_docker"], false);
    assert_eq!(policy["effective"]["source"], "server");

    // The leader (every minute) queues an automatic run and it runs.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    let auto_run = loop {
        if let Some(r) = runs(&api, &server)
            .await
            .into_iter()
            .find(|r| r["plan"]["automatic"] == true)
        {
            break r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no automatic run was queued"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let id = auto_run["id"].as_str().unwrap().to_owned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let done = loop {
        let r = expect(
            &api.get(&format!("/api/v1/servers/{server}/updates/runs/{id}"))
                .await,
            200,
        );
        // Sol R3 B4: never in a state an older leader starts.
        let raw: String =
            sqlx::query_scalar("SELECT state FROM host_update_runs WHERE id = $1::uuid")
                .bind(&id)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert!(
            !["scheduled", "queued"].contains(&raw.as_str()),
            "an automatic run waits as queued_guarded, not {raw}"
        );
        if !["scheduled", "queued", "running"].contains(&r["state"].as_str().unwrap()) {
            break r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the automatic run did not finish: {r}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(done["state"], "succeeded", "{done}");
    assert_eq!(done["timing"], "window");
    assert!(done["requested_by"].is_null(), "nobody asked: {done}");
    let components: Vec<&str> = done["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["component"].as_str().unwrap())
        .collect();
    assert_eq!(components, ["os", "kernel"], "{done}");
    let os_packages: Vec<&str> = done["items"][0]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(os_packages, ["curl"], "security packages only");
    assert_eq!(done["plan"]["reboot_after"], true);
    assert_eq!(done["plan"]["restarts_docker"], false);

    let after = sim::read_file(&sim_file(dir.path())).unwrap();
    assert_eq!(after.installed["curl"], "8.14.1-2+deb13u1");
    assert_eq!(after.installed["linux-image-amd64"], "6.12.48-1");
    assert_eq!(
        after.installed["base-files"], "13.8",
        "not a security update"
    );
    assert_eq!(
        after.installed["docker-ce"], "5:29.0.0-1~debian.13~trixie",
        "Docker needs its own opt-in"
    );
    assert_eq!(after.reboots, 0, "nothing reboots automatically");

    // Audited and announced as automatic.
    let audit = expect(
        &api.get(&format!(
            "/api/v1/instance/audit?action=host_update.auto_request&target_id={server}&limit=10"
        ))
        .await,
        200,
    );
    let entries = audit["items"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{audit}");
    assert_eq!(entries[0]["metadata"]["security_updates"], 2);
    let u = expect(
        &api.get(&format!("/api/v1/servers/{server}/updates")).await,
        200,
    );
    assert_eq!(u["automatic"]["last_run_id"], id.as_str());
    assert_eq!(u["automatic"]["last_run_state"], "succeeded");
    assert_eq!(u["automatic"]["agent_supported"], true, "{u}");

    // Sol R2 #1: a job kind older control planes do not claim.
    let kind: String = sqlx::query_scalar(
        "SELECT j.kind FROM jobs j JOIN host_update_runs r ON r.job_id = j.id WHERE r.id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(kind, "host_update.guarded");
    // Sol R2 #2: the command carries the last check's decision: refuse a
    // runtime change (Docker not included), no first write after the
    // window's end.
    let window_end = time::OffsetDateTime::parse(
        done["window_end"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let log = done["log"].as_str().unwrap();
    let begins = format!(
        "No changes will start after the maintenance window ends at {}.",
        window_end
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    );
    assert!(log.contains(&begins), "{begins}: {log}");
    assert!(log.contains("Automatic updates exclude Docker"), "{log}");
    let steps = done["steps"].as_array().unwrap();
    assert!(
        steps
            .iter()
            .filter(|s| s["key"] != "baseline")
            .all(|s| s["data"]["wrote"] == true),
        "{done}"
    );

    // Nothing security-related is left: no second run, also after the
    // next tick.
    tokio::time::sleep(Duration::from_secs(70)).await;
    let autos = runs(&api, &server)
        .await
        .into_iter()
        .filter(|r| r["plan"]["automatic"] == true)
        .count();
    assert_eq!(autos, 1);

    // Sol R1 #1: a queued automatic run is checked again when dispatched.
    // A Docker item the policy does not include (any more): cancelled with
    // the reason, nothing runs.
    let window_from = now
        .replace_second(0)
        .unwrap()
        .replace_nanosecond(0)
        .unwrap();
    let id = queue_automatic_run(&db, &server, "docker", "docker-ce", window_from).await;
    let r = wait_cancelled(&api, &server, &id).await;
    assert_eq!(r["error_code"], "policy_changed", "{r}");
    assert!(
        r["error_message"]
            .as_str()
            .unwrap()
            .contains("Docker and containerd are no longer included"),
        "{r}"
    );
    assert!(
        r["steps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["state"] == "cancelled"),
        "{r}"
    );
    // Planned for a window that is over (last week's): cancelled too.
    let last_week = time::OffsetDateTime::now_utc() - time::Duration::days(7);
    let id2 = queue_automatic_run(&db, &server, "os", "curl", last_week).await;
    let r = wait_cancelled(&api, &server, &id2).await;
    assert_eq!(r["error_code"], "window_closed", "{r}");
    let after = sim::read_file(&sim_file(dir.path())).unwrap();
    assert_eq!(
        after.installed["docker-ce"], "5:29.0.0-1~debian.13~trixie",
        "the invalidated run changed nothing"
    );
    let audit = expect(
        &api.get(&format!(
            "/api/v1/instance/audit?action=host_update.invalidated&target_id={server}&limit=10"
        ))
        .await,
        200,
    );
    let entries = audit["items"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{audit}");
    assert!(
        entries.iter().all(|e| e["metadata"]["automatic"] == true),
        "{audit}"
    );

    // Sol R2 #2: a step marked running whose command was never sent (the
    // worker stopped in between) is not taken as a change that began: the
    // resumed run is checked again, and its window is over.
    let calls_before = sim::read_file(&sim_file(dir.path())).unwrap().calls.len();
    let id3 = queue_automatic_run(&db, &server, "os", "curl", last_week).await;
    sqlx::query(
        "UPDATE host_update_runs SET state = 'running', started_at = now(),
                steps = jsonb_set(steps, '{1,state}', '\"running\"')
         WHERE id = $1::uuid",
    )
    .bind(&id3)
    .execute(&db.pool)
    .await
    .unwrap();
    kubeify_db::queue::JobQueue::new(db.pool.clone())
        .enqueue(
            &kubeify_server::hostmaint::run::GuardedHostUpdateJob {
                run_id: id3.parse().unwrap(),
            },
            kubeify_db::queue::EnqueueOptions::new(),
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let r = loop {
        let r = expect(
            &api.get(&format!("/api/v1/servers/{server}/updates/runs/{id3}"))
                .await,
            200,
        );
        if r["state"] != "running" {
            break r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the resumed run did not end: {r}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_eq!(r["state"], "cancelled", "{r}");
    assert_eq!(r["error_code"], "window_closed", "{r}");
    let after = sim::read_file(&sim_file(dir.path())).unwrap();
    assert!(
        after.calls[calls_before..]
            .iter()
            .all(|c| !c.contains(" install ")),
        "nothing was resolved or installed: {:?}",
        &after.calls[calls_before..]
    );

    // Sol R2 #1: an agent without guarded updates gets no automatic run
    // (the Updates tab says to update it), a queued one is cancelled, and a
    // person's plan says what the older agent does not do.
    sqlx::query(
        "UPDATE servers SET agent_capabilities = array_remove(agent_capabilities, 'host_update_guarded')
         WHERE id = $1::uuid",
    )
    .bind(&server)
    .execute(&db.pool)
    .await
    .unwrap();
    let u = expect(
        &api.get(&format!("/api/v1/servers/{server}/updates")).await,
        200,
    );
    assert_eq!(u["automatic"]["agent_supported"], false, "{u}");
    let id4 = queue_automatic_run(&db, &server, "os", "curl", window_from).await;
    let r = wait_cancelled(&api, &server, &id4).await;
    assert_eq!(r["error_code"], "agent_outdated", "{r}");
    let plan = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/plan"),
            json!({"items": ["os"]}),
        )
        .await,
        200,
    );
    assert!(
        plan["plan"]["notes"].as_array().unwrap().iter().any(|n| n
            .as_str()
            .unwrap()
            .contains("Update the Kubeify agent first")),
        "{plan}"
    );

    // Sol R3 B4: the previous release's leader neither lists nor starts a
    // waiting automatic run, and cannot queue a second run beside it (its
    // own statements, verbatim, in a transaction that is rolled back).
    let mut tx = db.pool.begin().await.unwrap();
    let server_id: uuid::Uuid = server.parse().unwrap();
    let guarded = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO host_update_runs (id, server_id, group_key, kind, items, plan, timing, state)
         VALUES ($1, $2, 'pool', 'update', '[]', '{\"automatic\": true}', 'window', 'queued_guarded')",
    )
    .bind(guarded)
    .bind(server_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let legacy_waiting: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM host_update_runs WHERE state IN ('scheduled', 'queued') ORDER BY created_at, id",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(
        !legacy_waiting.contains(&guarded),
        "an older leader would list it"
    );
    let started = sqlx::query(
        "UPDATE host_update_runs SET state = 'running', job_id = $2, started_at = now()
         WHERE id = $1 AND state IN ('scheduled', 'queued') AND cancel_requested_at IS NULL",
    )
    .bind(guarded)
    .bind(uuid::Uuid::now_v7())
    .execute(&mut *tx)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(started, 0, "an older leader would start it");
    let second = sqlx::query(
        "INSERT INTO host_update_runs (id, server_id, group_key, kind, items, plan, timing, state,
             window_start, window_end, steps, requested_by)
         VALUES ($1, $2, 'pool', 'update', '[]', '{}', 'now', 'queued', NULL, NULL, '[]', NULL)
         ON CONFLICT DO NOTHING",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(server_id)
    .execute(&mut *tx)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(
        second, 0,
        "one unfinished run per server, queued_guarded included"
    );
    tx.rollback().await.unwrap();

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
}

/// Inserts a queued automatic run of one package (as the leader would have
/// planned it) for the window starting at `start`.
async fn queue_automatic_run(
    db: &TestDatabase,
    server: &str,
    component: &str,
    package: &str,
    start: time::OffsetDateTime,
) -> String {
    let server_id: uuid::Uuid = server.parse().unwrap();
    let id = uuid::Uuid::now_v7();
    let items = json!([{
        "component": component,
        "label": component,
        "packages": [{"name": package, "from": "1", "to": "2"}],
        "from": null,
        "to": null,
    }]);
    let plan = json!({
        "stop_order": [],
        "restarts_docker": component == "docker",
        "cluster_upgrade": null,
        "reboot_after": false,
        "reboots": false,
        "confirm_required": false,
        "notes": [],
        "automatic": true,
    });
    let steps = json!([
        {"key": "baseline", "title": "Record the current health", "state": "pending", "detail": "", "data": null},
        {"key": component, "title": "Update", "state": "pending", "detail": "", "data": null},
    ]);
    let mut tx = db.pool.begin().await.unwrap();
    assert!(
        kubeify_db::hostmaint::insert_run(
            &mut tx,
            &kubeify_db::hostmaint::NewRun {
                id,
                server_id,
                group_key: "pool",
                kind: "update",
                items: &items,
                plan: &plan,
                timing: "window",
                state: "queued_guarded",
                window_start: Some(start),
                window_end: Some(start + time::Duration::hours(3)),
                steps: &steps,
                requested_by: None,
            },
        )
        .await
        .unwrap(),
        "no other run is active"
    );
    tx.commit().await.unwrap();
    id.to_string()
}

async fn wait_cancelled(api: &Api, server: &str, id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(150);
    loop {
        let r = expect(
            &api.get(&format!("/api/v1/servers/{server}/updates/runs/{id}"))
                .await,
            200,
        );
        if r["state"] == "cancelled" {
            return r;
        }
        assert!(
            ["scheduled", "queued"].contains(&r["state"].as_str().unwrap()),
            "the run went ahead: {r}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "the run was not cancelled: {r}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
