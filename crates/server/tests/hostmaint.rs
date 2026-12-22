//! Host maintenance (Phase 8) end to end: a real control plane and an
//! in-process agent whose package manager is simulated
//! (`hostmaint/simulate.json`, the agent's `hostmaint-sim` test feature —
//! nothing on this machine is installed or rebooted), and the real Docker
//! Engine for the prune (only objects this test creates are selected).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr)]

mod common;

use std::path::Path;
use std::process::Command;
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
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    )
}

fn sim_file(dir: &Path) -> std::path::PathBuf {
    paths(dir).state_dir.join("hostmaint").join("simulate.json")
}

fn sim(dir: &Path) -> SimState {
    sim::read_file(&sim_file(dir)).unwrap()
}

/// Under the file's lock: the agent's simulated host saves after every
/// command, and a run's follow-up detection runs commands just as the test
/// edits the file; a plain read-modify-write here could be saved over.
fn sim_edit(dir: &Path, f: impl FnOnce(&mut SimState)) {
    sim::edit_file(&sim_file(dir), f).unwrap();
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

async fn wait_run(api: &Api, server: &str, run: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let r = expect(
            &api.get(&format!("/api/v1/servers/{server}/updates/runs/{run}"))
                .await,
            200,
        );
        let st = r["state"].as_str().unwrap().to_owned();
        if !["scheduled", "queued", "running"].contains(&st.as_str()) {
            if st != "succeeded" {
                eprintln!("run {run}: {}", serde_json::to_string_pretty(&r).unwrap());
            }
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "run {run} stuck in {st}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn audit_actions(api: &Api, action: &str, server: &str) -> usize {
    let v = expect(
        &api.get(&format!(
            "/api/v1/instance/audit?action={action}&target_id={server}&limit=100"
        ))
        .await,
        200,
    );
    v["items"].as_array().map_or(0, Vec::len)
}

/// Removes every Docker object this test created.
struct DockerCleanup(String);
impl Drop for DockerCleanup {
    fn drop(&mut self) {
        let (_, ids) = docker(&["ps", "-aq", "--filter", &format!("label=p8test={}", self.0)]);
        for c in ids.lines().filter(|l| !l.is_empty()) {
            docker(&["rm", "-f", c]);
        }
        let (_, imgs) = docker(&[
            "images",
            "-q",
            "--filter",
            &format!("label=p8test={}", self.0),
        ]);
        for i in imgs.lines().filter(|l| !l.is_empty()) {
            docker(&["rmi", "-f", i]);
        }
        let (_, vols) = docker(&[
            "volume",
            "ls",
            "-q",
            "--filter",
            &format!("label=p8test={}", self.0),
        ]);
        for v in vols.lines().filter(|l| !l.is_empty()) {
            docker(&["volume", "rm", "-f", v]);
        }
    }
}

/// A tiny image (one file, unique content) with labels.
fn import_image(dir: &Path, tag: &str, labels: &[&str]) -> String {
    let ctx = dir.join(format!("ctx-{}", tag.replace([':', '/'], "-")));
    std::fs::create_dir_all(&ctx).unwrap();
    std::fs::write(ctx.join("x"), format!("{tag}\n")).unwrap();
    let tar = dir.join(format!("{}.tar", tag.replace([':', '/'], "-")));
    let ok = Command::new("tar")
        .args([
            "-C",
            &ctx.to_string_lossy(),
            "-cf",
            &tar.to_string_lossy(),
            "x",
        ])
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let mut args = vec!["import".to_owned()];
    for l in labels {
        args.push("-c".into());
        args.push(format!("LABEL {l}"));
    }
    args.push(tar.to_string_lossy().into_owned());
    args.push(tag.to_owned());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (ok, id) = docker(&refs);
    assert!(ok, "docker import failed");
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn host_maintenance_end_to_end() {
    let have_docker = Command::new("docker")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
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

    // A simulated Debian host.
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
    pkg(&mut st, "containerd.io", "2.1.4-1~debian.13~trixie", None);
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
    let name = expect(&api.get(&format!("/api/v1/servers/{server}")).await, 200)["name"]
        .as_str()
        .unwrap()
        .to_owned();

    // ------------------------------------------------------ detection
    let u = expect(
        &api.get(&format!("/api/v1/servers/{server}/updates")).await,
        200,
    );
    // The scheduler detects a server that was never scanned on its next
    // pass, which may come first; until a detection ran nothing is listed.
    if u["scanned_at"].is_null() {
        assert!(u["items"].as_array().unwrap().is_empty(), "{u}");
    }
    let u = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/detect"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(u["package_manager"], "apt");
    let item = |u: &Value, c: &str| {
        u["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["component"] == c)
            .cloned()
            .unwrap_or(Value::Null)
    };
    let os = item(&u, "os");
    assert_eq!(os["security_updates"], 1, "{os}");
    assert_eq!(os["packages"].as_array().unwrap().len(), 2);
    let d = item(&u, "docker");
    assert_eq!(d["update_available"], true);
    assert_eq!(d["affects_workloads"], true);
    assert_eq!(d["current"], "5:29.0.0-1~debian.13~trixie");
    assert_eq!(d["latest"], "5:29.1.0-1~debian.13~trixie");
    assert!(
        d["changelog_url"]
            .as_str()
            .unwrap()
            .contains("release-notes/29")
    );
    assert_eq!(item(&u, "containerd")["update_available"], false);
    assert_eq!(item(&u, "kernel")["security_updates"], 1);
    assert_eq!(item(&u, "agent")["component"], "agent");
    assert!(item(&u, "wireguard").is_null());
    assert_eq!(audit_actions(&api, "update.available", &server).await, 1);
    // Detecting again with nothing new announces nothing new.
    expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/detect"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(audit_actions(&api, "update.available", &server).await, 1);

    // ------------------------------------------ plan and confirmation
    let plan = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/plan"),
            json!({"items": ["docker"]}),
        )
        .await,
        200,
    );
    assert_eq!(plan["plan"]["confirm_required"], true);
    assert_eq!(plan["plan"]["restarts_docker"], true);
    assert_eq!(plan["confirm_text"], name);
    let r = api
        .post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["docker"]}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 422, "{}", r.1);
    let r = api
        .post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["agent"]}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 422, "agent updates with Kubeify: {}", r.1);

    // ------------------------------------- one OS package, no confirm
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["os"], "os_packages": ["curl"]}),
        )
        .await,
        201,
    );
    assert_eq!(run["state"], "queued");
    let run = wait_run(&api, &server, run["id"].as_str().unwrap()).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    let sim1 = sim(dir.path());
    assert_eq!(sim1.installed["curl"], "8.14.1-2+deb13u1");
    assert_eq!(sim1.installed["base-files"], "13.8", "not selected");
    assert!(run["log"].as_str().unwrap().contains("curl"));
    let steps: Vec<&str> = run["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap())
        .collect();
    assert_eq!(steps, ["succeeded", "succeeded"]);
    assert!(sim1.calls.iter().all(|c| !c.contains("dist-upgrade")));
    // Council R4 (DS 7–8 N14): the apply reported that it started changing
    // the host, so the control plane waits for it past its timeout.
    let reported: Vec<bool> = sqlx::query_scalar(
        "SELECT write_started_at IS NOT NULL FROM agent_commands
         WHERE kind = 'host_update_apply' AND server_id = $1::uuid",
    )
    .bind(&server)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(reported, [true]);
    // Sol R2 #1/#2: a person's run started now is a guarded job; its apply
    // has no write deadline (no window) and does not refuse a runtime
    // change (it drains for one instead).
    {
        let run_id = run["id"].as_str().unwrap();
        let kind: String = sqlx::query_scalar(
            "SELECT j.kind FROM jobs j JOIN host_update_runs r ON r.job_id = j.id WHERE r.id = $1::uuid",
        )
        .bind(run_id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(kind, "host_update.guarded");
        let log = run["log"].as_str().unwrap();
        assert!(
            !log.contains("No changes will start after")
                && !log.contains("Automatic updates exclude Docker"),
            "{log}"
        );
        // The agent resolved first and installed exactly that, pinned.
        assert!(
            sim1.calls
                .iter()
                .any(|c| c.contains("apt-get -s") && c.contains("curl=8.14.1-2+deb13u1")),
            "{:?}",
            sim1.calls
        );
        assert!(
            sim1.calls.iter().any(|c| !c.contains(" -s ")
                && c.contains("--no-remove")
                && c.ends_with(" curl=8.14.1-2+deb13u1")),
            "{:?}",
            sim1.calls
        );
    }
    assert_eq!(audit_actions(&api, "update.succeeded", &server).await, 1);
    assert_eq!(audit_actions(&api, "host_update.request", &server).await, 1);

    // Even a same-minute rescan must not replay the original agent command.
    let refreshed = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/detect"),
            json!({}),
        )
        .await,
        200,
    );
    let remaining = item(&refreshed, "os");
    assert_eq!(remaining["security_updates"], 0, "{remaining}");
    assert_eq!(remaining["packages"].as_array().unwrap().len(), 1);
    assert_eq!(remaining["packages"][0]["name"], "base-files");

    // --------------------------------- Docker (typed confirmation)
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["docker"], "confirm": name}),
        )
        .await,
        201,
    );
    let run = wait_run(&api, &server, run["id"].as_str().unwrap()).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(
        sim(dir.path()).installed["docker-ce"],
        "5:29.1.0-1~debian.13~trixie"
    );

    // ------------------------------- a failing update is rolled back
    sim_edit(dir.path(), |s| s.fail_install = Some("base-files".into()));
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["os"]}),
        )
        .await,
        201,
    );
    let run = wait_run(&api, &server, run["id"].as_str().unwrap()).await;
    assert_eq!(run["state"], "rolled_back", "{run}");
    assert_eq!(sim(dir.path()).installed["base-files"], "13.8");
    assert_eq!(audit_actions(&api, "update.failed", &server).await, 1);
    // The updates are still available: announced again (GLM R1 low 14).
    wait_for(
        "update.available again",
        Duration::from_secs(60),
        || async { audit_actions(&api, "update.available", &server).await >= 2 },
    )
    .await;
    assert_eq!(
        run["items"][0]["to"],
        Value::Null,
        "OS items carry versions per package"
    );
    sim_edit(dir.path(), |s| s.fail_install = None);

    // ------------- no baseline (agent does not answer): nothing changes
    sim_edit(dir.path(), |s| {
        s.fail_health = Some("simulated: no answer".into());
    });
    let calls_before = sim(dir.path()).calls.len();
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["os"]}),
        )
        .await,
        201,
    );
    let run = wait_run(&api, &server, run["id"].as_str().unwrap()).await;
    assert_eq!(run["state"], "failed", "{run}");
    assert_eq!(run["error_code"], "baseline_unavailable", "{run}");
    assert!(
        run["error_message"]
            .as_str()
            .unwrap()
            .contains("Nothing changed."),
        "{run}"
    );
    let steps: Vec<&str> = run["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap())
        .collect();
    assert_eq!(steps, ["failed", "skipped"], "{run}");
    let after = sim(dir.path());
    assert_eq!(after.installed["base-files"], "13.8", "nothing installed");
    assert!(
        after.calls[calls_before..]
            .iter()
            .all(|c| !c.contains("install -y")),
        "no package command ran: {:?}",
        &after.calls[calls_before..]
    );
    sim_edit(dir.path(), |s| s.fail_health = None);

    // ------------------------------- the kernel is staged, no reboot
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["kernel"]}),
        )
        .await,
        201,
    );
    let run = wait_run(&api, &server, run["id"].as_str().unwrap()).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(run["plan"]["reboot_after"], true);
    assert_eq!(sim(dir.path()).installed["linux-image-amd64"], "6.12.48-1");
    assert_eq!(
        sim(dir.path()).reboots,
        0,
        "never rebooted without confirmation"
    );

    // ------------------------------------------ maintenance windows
    let r = api
        .post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["os"], "when": "window"}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 422, "no window yet: {}", r.1);
    let bad = api
        .post(
            &format!("/api/v1/servers/{server}/maintenance-windows"),
            json!({"weekdays": [7], "start_time": "02:00", "duration_minutes": 60, "timezone": "Mars/Base"}),
        )
        .await;
    assert_eq!(bad.0.as_u16(), 422);
    // Opens three hours from now (UTC), every day.
    let later = time::OffsetDateTime::now_utc() + time::Duration::hours(3);
    let start = format!("{:02}:{:02}", later.hour(), later.minute());
    let w = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/maintenance-windows"),
            json!({"weekdays": [1,2,3,4,5,6,7], "start_time": start, "duration_minutes": 60, "timezone": "UTC"}),
        )
        .await,
        201,
    );
    assert!(w["next_start"].is_string());
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["os"], "when": "window"}),
        )
        .await,
        201,
    );
    assert_eq!(run["state"], "scheduled");
    assert_eq!(run["window_start"], w["next_start"]);
    let dup = api
        .post(
            &format!("/api/v1/servers/{server}/updates/runs"),
            json!({"items": ["os"]}),
        )
        .await;
    assert_eq!(dup.0.as_u16(), 409);
    // Still waiting after a few scheduler ticks.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let id = run["id"].as_str().unwrap();
    let again = expect(
        &api.get(&format!("/api/v1/servers/{server}/updates/runs/{id}"))
            .await,
        200,
    );
    assert_eq!(again["state"], "scheduled");
    let c = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/updates/runs/{id}/cancel"),
            json!({}),
        )
        .await,
        200,
    );
    assert_eq!(c["state"], "cancelled");
    assert_eq!(sim(dir.path()).installed["base-files"], "13.8", "never ran");
    let wid = w["id"].as_str().unwrap();
    expect(
        &api.put(
            &format!("/api/v1/maintenance-windows/{wid}"),
            json!({"weekdays": [6, 7], "start_time": "03:30", "duration_minutes": 120, "timezone": "Europe/Berlin"}),
        )
        .await,
        200,
    );
    let r = api
        .delete(&format!("/api/v1/maintenance-windows/{wid}"), None)
        .await;
    assert_eq!(r.0.as_u16(), 204);

    // ------------------------------------------------------- reboot
    let rp = expect(
        &api.get(&format!("/api/v1/servers/{server}/reboot/plan"))
            .await,
        200,
    );
    assert_eq!(rp["plan"]["reboots"], true);
    let r = api
        .post(
            &format!("/api/v1/servers/{server}/reboot"),
            json!({"confirm": "nope"}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 422);
    assert_eq!(sim(dir.path()).reboots, 0);
    let boot_before = sim(dir.path()).boot_id;
    let run = expect(
        &api.post(
            &format!("/api/v1/servers/{server}/reboot"),
            json!({"confirm": name}),
        )
        .await,
        201,
    );
    let run = wait_run(&api, &server, run["id"].as_str().unwrap()).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    let after = sim(dir.path());
    assert_eq!(after.reboots, 1);
    assert_ne!(after.boot_id, boot_before);
    assert_eq!(
        audit_actions(&api, "server.reboot.request", &server).await,
        1
    );

    // ------------------------------------------------------- policy
    let pol = expect(&api.get("/api/v1/host-maintenance/policy").await, 200);
    assert_eq!(pol["concurrency"], 1);
    let r = api
        .put(
            "/api/v1/host-maintenance/policy",
            json!({"concurrency": 0, "detect_interval_minutes": 360, "disk_low_percent": 10}),
        )
        .await;
    assert_eq!(r.0.as_u16(), 422);
    expect(
        &api.put(
            "/api/v1/host-maintenance/policy",
            json!({"concurrency": 2, "detect_interval_minutes": 720, "disk_low_percent": 15}),
        )
        .await,
        200,
    );

    // ---------------------------------------------- prune (real Docker)
    if have_docker {
        let sfx: String = format!("{:x}", free_port())
            .chars()
            .take(4)
            .collect::<String>()
            + &format!("{:x}", std::process::id() % 0xffff);
        let _guard = DockerCleanup(sfx.clone());
        let lbl = format!("p8test={sfx}");
        let foreign = import_image(dir.path(), &format!("p8test-foreign:{sfx}"), &[&lbl]);
        let ours = import_image(
            dir.path(),
            &format!("p8test-kubeify:{sfx}"),
            &[&lbl, "kubeify.managed=true"],
        );
        let used = import_image(dir.path(), &format!("p8test-used:{sfx}"), &[&lbl]);
        let c_hook = format!("p8test-hook-{sfx}");
        let c_theirs = format!("p8test-theirs-{sfx}");
        for (c, extra) in [
            (
                &c_hook,
                vec![
                    "--label",
                    "kubeify.managed=true",
                    "--label",
                    "kubeify.role=hook",
                ],
            ),
            (&c_theirs, vec![]),
        ] {
            let mut args = vec!["create", "--name", c.as_str(), "--label", lbl.as_str()];
            args.extend(extra);
            args.extend([used.as_str(), "/x"]);
            assert!(docker(&args).0, "docker create {c}");
        }
        let vol = format!("p8test-vol-{sfx}");
        assert!(docker(&["volume", "create", "--label", &lbl, &vol]).0);

        let plan = expect(
            &api.post(
                &format!("/api/v1/servers/{server}/docker/prune/plan"),
                json!({}),
            )
            .await,
            200,
        );
        let cands = plan["candidates"].as_array().unwrap();
        let find = |id: &str| cands.iter().find(|c| c["id"] == id).cloned();
        let f = find(&foreign).expect("foreign image listed");
        assert_eq!(f["kubeify"], false);
        assert_eq!(f["default_selected"], false);
        let o = find(&ours).expect("Kubeify image listed");
        assert_eq!(o["default_selected"], true);
        assert!(
            find(&used).is_none(),
            "an image a container uses is never a candidate"
        );
        let (_, hook_id) = docker(&["inspect", "-f", "{{.Id}}", &c_hook]);
        let (_, theirs_id) = docker(&["inspect", "-f", "{{.Id}}", &c_theirs]);
        assert_eq!(find(&hook_id).unwrap()["default_selected"], true);
        assert_eq!(find(&theirs_id).unwrap()["default_selected"], false);
        let v = find(&vol).expect("unused volume listed");
        assert_eq!(
            v["default_selected"], false,
            "volumes are never pre-selected"
        );

        let plan_id = plan["id"].as_str().unwrap();
        let body = |cv: Option<&str>| {
            json!({
                "plan_id": plan_id,
                "ids": [foreign, ours, hook_id, theirs_id],
                "volumes": [vol],
                "confirm": name,
                "confirm_volumes": cv,
            })
        };
        let r = api
            .post(
                &format!("/api/v1/servers/{server}/docker/prune"),
                body(Some("yes")),
            )
            .await;
        assert_eq!(r.0.as_u16(), 422, "volumes need their own phrase: {}", r.1);
        let r = api
            .post(
                &format!("/api/v1/servers/{server}/docker/prune"),
                json!({"plan_id": plan_id, "ids": [foreign], "confirm": "wrong"}),
            )
            .await;
        assert_eq!(r.0.as_u16(), 422);
        let res = expect(
            &api.post(
                &format!("/api/v1/servers/{server}/docker/prune"),
                body(Some("delete 1 volume")),
            )
            .await,
            200,
        );
        let removed: Vec<String> = res["removed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect();
        for want in [&foreign, &ours, &hook_id, &theirs_id, &vol] {
            assert!(removed.contains(want), "{want} removed: {res}");
        }
        assert!(!docker(&["image", "inspect", &foreign]).0);
        assert!(!docker(&["volume", "inspect", &vol]).0);
        assert!(docker(&["image", "inspect", &used]).0, "not selected, kept");
        let r = api
            .post(
                &format!("/api/v1/servers/{server}/docker/prune"),
                body(Some("delete 1 volume")),
            )
            .await;
        assert_eq!(r.0.as_u16(), 409, "a plan runs once");
        assert_eq!(audit_actions(&api, "docker.prune", &server).await, 1);
    } else {
        eprintln!("docker CLI unavailable; skipping the prune part");
    }

    // Disk usage.
    let disk = expect(
        &api.get(&format!("/api/v1/servers/{server}/disk")).await,
        200,
    );
    assert!(disk["disk_total_bytes"].as_u64().unwrap() > 0);

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), agent).await;
    s.shutdown().await;
}
