//! Kubeify self-update (Phase 8) against real Postgres:
//!
//! - two control-plane instances on one database keep serving while a newer
//!   release's expand migration is applied, one is replaced, and the
//!   contract migration runs last;
//! - releases: upload of a signed manifest (wrong key and tampered bytes
//!   refused), the overview, the plan preview;
//! - a full update run (preflight → control-plane host → contract → agents
//!   in batches) and a rollback run;
//! - a failed health check after a host update → automatic rollback; a host
//!   that rolled itself back (readiness failed there);
//! - per-server agent versions and "update this agent".
//!
//! The control-plane host's agent (which runs `kubeify update` on the host)
//! and the other agents are simulated by a test [`AgentLink`]; the real
//! host side is covered by `deploy/test/remote-selfupdate.sh` on a server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{Api, expect, first_owner, start_with_key};
use kubeify_core::ServerId;
use kubeify_db::testing::TestDatabase;
use kubeify_proto::agent::v1 as pb;
use kubeify_release::manifest::{
    Artifact, Channel, DEP_POSTGRES, DEP_TRAEFIK, IMAGE_SERVER, IMAGE_WEB, ImageRef, Manifest,
    MigrationInfo, MigrationPhase, SCHEMA_VERSION,
};
use kubeify_server::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use kubeify_server::selfupdate::{self, AgentLink, Reply};
use kubeify_server::state::AppState;
use semver::Version;
use serde_json::{Value, json};
use time::OffsetDateTime;

/// The tests change process-wide hooks (test link, version): one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Key {
    pk: minisign::PublicKey,
    sk: minisign::SecretKey,
}

impl Key {
    fn new() -> Self {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        Self {
            pk: kp.pk,
            sk: kp.sk,
        }
    }

    fn sign(&self, m: &Manifest) -> (String, String) {
        let bytes = serde_json::to_vec_pretty(m).unwrap();
        let sig = minisign::sign(
            Some(&self.pk),
            &self.sk,
            &bytes[..],
            Some(&Manifest::trusted_comment(&m.version, m.channel)),
            None,
        )
        .unwrap()
        .into_string();
        (String::from_utf8(bytes).unwrap(), sig)
    }

    fn public_file(&self, dir: &std::path::Path) -> std::path::PathBuf {
        let p = dir.join("dev-trust.pub");
        std::fs::write(&p, self.pk.to_box().unwrap().to_string()).unwrap();
        p
    }
}

fn manifest(version: &str) -> Manifest {
    let version: Version = version.parse().unwrap();
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let img = |repo: &str, tag: &str, d: String| ImageRef {
        repository: repo.into(),
        tag: tag.into(),
        digest: d,
    };
    Manifest {
        schema: SCHEMA_VERSION,
        channel: Channel::for_version(&version),
        released_at: OffsetDateTime::now_utc(),
        min_compatible_version: "0.0.1".parse().unwrap(),
        git_commit: "abc".into(),
        binaries: BTreeMap::from([(
            "kubeify-agent".into(),
            BTreeMap::from([(
                "x86_64-unknown-linux-musl".into(),
                Artifact {
                    url: "https://example.com/a".into(),
                    sha256: "a".repeat(64),
                    size: 1,
                },
            )]),
        )]),
        images: BTreeMap::from([
            (
                IMAGE_SERVER.into(),
                img(
                    "ghcr.io/elitaxis/kubeify-server",
                    &version.to_string(),
                    digest('1'),
                ),
            ),
            (
                IMAGE_WEB.into(),
                img(
                    "ghcr.io/elitaxis/kubeify-web",
                    &version.to_string(),
                    digest('2'),
                ),
            ),
        ]),
        dependencies: BTreeMap::from([
            (
                DEP_POSTGRES.into(),
                img("docker.io/library/postgres", "16-alpine", digest('3')),
            ),
            (
                DEP_TRAEFIK.into(),
                img("docker.io/library/traefik", "v3.6", digest('4')),
            ),
        ]),
        migrations: vec![MigrationInfo {
            version: 30_000_101_000_001,
            description: "probe".into(),
            phase: MigrationPhase::Expand,
        }],
        release_notes_url: None,
        version,
    }
}

/// What the simulated agents do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostBehaviour {
    /// The host update succeeds and the new release comes up.
    Succeeds,
    /// The host reports success but no instance of the new release shows
    /// up (failed health): the control plane must roll back.
    NeverHealthy,
    /// The new release failed readiness on the host, which restored the
    /// previous release itself.
    RollsBackItself,
}

#[derive(Debug)]
struct FakeAgents {
    pool: sqlx::PgPool,
    instance: uuid::Uuid,
    behaviour: Mutex<HostBehaviour>,
    log: Mutex<Vec<String>>,
}

impl FakeAgents {
    fn sent(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    async fn set_agent(&self, server: ServerId, version: &str) {
        sqlx::query(
            "UPDATE servers SET agent_version = $2, status = 'online', last_seen_at = now(),
                    session_instance = $3 WHERE id = $1",
        )
        .bind(server.as_uuid())
        .bind(version)
        .bind(self.instance)
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

fn report(run_id: &str, state: &str, detail: &str) -> Reply {
    Reply {
        output: Some(CommandOutput::SelfUpdateHost(Box::new(
            pb::SelfUpdateHostReport {
                run_id: run_id.into(),
                state: state.into(),
                stage: "verify".into(),
                detail: detail.into(),
                log_tail: format!("==> {detail}"),
                unit_active: false,
                version: String::new(),
            },
        ))),
        error_code: None,
        error_message: None,
        state: "succeeded".into(),
    }
}

#[async_trait]
impl AgentLink for FakeAgents {
    async fn run(
        &self,
        _state: &AppState,
        server: ServerId,
        cmd: AgentCommand,
        _opts: DispatchOptions,
    ) -> Result<Reply, String> {
        let behaviour = *self.behaviour.lock().unwrap();
        match cmd {
            AgentCommand::SelfUpdateHost(c) => {
                let action = pb::self_update_host::Action::try_from(c.action).unwrap();
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("host {action:?} {} {}", c.run_id, c.version));
                if action == pb::self_update_host::Action::Update {
                    assert!(
                        !c.contract,
                        "the control plane runs the contract migrations"
                    );
                    assert!(!c.manifest.is_empty() && !c.signature.is_empty());
                    if behaviour == HostBehaviour::Succeeds {
                        // The swap: this process now plays the new release,
                        // the host's agent came back on it.
                        selfupdate::set_test_version(Some(c.version.parse().unwrap()));
                        self.set_agent(server, &c.version).await;
                    }
                } else {
                    // `kubeify rollback`: the previous release runs again.
                    let prev: Version = "0.0.1".parse().unwrap();
                    selfupdate::set_test_version(Some(prev.clone()));
                    sqlx::query(
                        "INSERT INTO control_plane_instances (id, hostname, version)
                         VALUES ($1, 'previous', $2)",
                    )
                    .bind(uuid::Uuid::now_v7())
                    .bind(prev.to_string())
                    .execute(&self.pool)
                    .await
                    .unwrap();
                    self.set_agent(server, &prev.to_string()).await;
                }
                Ok(report(&c.run_id, "starting", "started"))
            }
            AgentCommand::SelfUpdateHostStatus(c) => {
                self.set_agent_seen(server).await;
                let rollback = c.run_id.contains("-rb") || self.is_rollback_run(&c.run_id).await;
                Ok(match (behaviour, rollback) {
                    (_, true) => report(&c.run_id, "succeeded", "Kubeify 0.0.1 runs again"),
                    (HostBehaviour::RollsBackItself, false) => report(
                        &c.run_id,
                        "rolled_back",
                        "the new release did not pass readiness; Kubeify 0.0.1 runs again",
                    ),
                    _ => report(&c.run_id, "succeeded", "updated"),
                })
            }
            AgentCommand::SelfUpdateAgent(c) => {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("agent {} {}", server.as_uuid(), c.version));
                self.set_agent(server, &c.version).await;
                Ok(Reply {
                    output: Some(CommandOutput::SelfUpdateAgent(Box::new(
                        pb::SelfUpdateAgentResult {
                            previous_version: "0.0.1".into(),
                            version: c.version.clone(),
                            restarting: true,
                        },
                    ))),
                    error_code: None,
                    error_message: None,
                    state: "succeeded".into(),
                })
            }
            other => Err(format!("unexpected command {}", other.kind())),
        }
    }
}

impl FakeAgents {
    async fn set_agent_seen(&self, server: ServerId) {
        sqlx::query("UPDATE servers SET last_seen_at = now(), session_instance = $2 WHERE id = $1")
            .bind(server.as_uuid())
            .bind(self.instance)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    async fn is_rollback_run(&self, id: &str) -> bool {
        let Ok(id) = id.parse::<uuid::Uuid>() else {
            return false;
        };
        sqlx::query_scalar::<_, String>("SELECT kind FROM self_update_runs WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .unwrap()
            .is_some_and(|k| k == "rollback")
    }
}

async fn add_server(
    db: &TestDatabase,
    name: &str,
    cp: bool,
    version: &str,
    instance: uuid::Uuid,
) -> ServerId {
    let id = ServerId::generate();
    sqlx::query(
        "INSERT INTO servers (id, name, status, is_control_plane, hostname, agent_version,
                              last_seen_at, session_instance)
         VALUES ($1, $2, 'online', $3, $2, $4, now(), $5)",
    )
    .bind(id.as_uuid())
    .bind(name)
    .bind(cp)
    .bind(version)
    .bind(instance)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn wait_run(api: &Api, id: &str) -> Value {
    for _ in 0..600 {
        let run = expect(
            &api.get(&format!("/api/v1/instance/updates/runs/{id}"))
                .await,
            200,
        );
        if !matches!(run["state"].as_str(), Some("queued" | "running")) {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("run {id} did not finish");
}

fn step<'a>(run: &'a Value, prefix: &str) -> &'a Value {
    run["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"].as_str().unwrap().starts_with(prefix))
        .unwrap_or_else(|| panic!("no step {prefix}: {run}"))
}

struct Setup {
    _dir: tempfile::TempDir,
    db: TestDatabase,
    server: kubeify_server::server::RunningServer,
    api: Api,
    key: Key,
    fake: Arc<FakeAgents>,
}

async fn setup(behaviour: HostBehaviour) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let key = Key::new();
    let key_file = key.public_file(dir.path());
    let db = TestDatabase::migrated().await.unwrap();
    let server = start_with_key(
        &db,
        &common::master_key(),
        &[
            (
                "KUBEIFY_UPDATES_DEV_TRUST_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
            ("KUBEIFY_UPDATES_HEALTH_TIMEOUT", "2s"),
            ("KUBEIFY_UPDATES_AGENT_TIMEOUT", "5s"),
            // No discovery from tests (no network).
            ("KUBEIFY_UPDATES_ENABLED", "false"),
        ],
    )
    .await;
    let (owner, _) = first_owner(&db).await;
    let api = Api::new(&server, Some(&owner));
    let fake = Arc::new(FakeAgents {
        pool: db.pool.clone(),
        instance: server.state().instance_id.as_uuid(),
        behaviour: Mutex::new(behaviour),
        log: Mutex::new(Vec::new()),
    });
    selfupdate::set_test_link(Some(fake.clone()));
    // The control plane runs an older release.
    selfupdate::set_test_version(Some("0.0.1".parse().unwrap()));
    // No self-backup in these tests: do not require one.
    expect(
        &api.put(
            "/api/v1/instance/updates/settings",
            json!({
                "channel": "stable", "auto_update": false,
                "window": {"weekdays": [], "start": "03:00", "minutes": 120, "timezone": "UTC"},
                "require_backup": false, "backup_max_age_hours": 24,
                "agent_batch_size": 2, "agent_batch_pause_seconds": 0, "agent_failure_threshold": 0
            }),
        )
        .await,
        200,
    );
    Setup {
        _dir: dir,
        db,
        server,
        api,
        key,
        fake,
    }
}

fn teardown() {
    selfupdate::set_test_link(None);
    selfupdate::set_test_version(None);
}

#[tokio::test]
async fn releases_are_verified_and_planned() {
    let _g = SERIAL.lock().await;
    if kubeify_release::trust::embedded().kind == kubeify_release::trust::BuildKind::Release {
        return; // a release build trusts only the embedded key
    }
    let s = setup(HostBehaviour::Succeeds).await;
    let target = env!("CARGO_PKG_VERSION");
    let (m, sig) = s.key.sign(&manifest(target));

    // Wrong key, tampered bytes, garbage: refused.
    let other = Key::new();
    let (_, wrong_sig) = other.sign(&manifest(target));
    let r = s
        .api
        .post(
            "/api/v1/instance/updates/releases",
            json!({"manifest": m, "signature": wrong_sig}),
        )
        .await;
    assert_eq!(r.0, 422, "{r:?}");
    let tampered = m.replace("abc", "abd");
    let r = s
        .api
        .post(
            "/api/v1/instance/updates/releases",
            json!({"manifest": tampered, "signature": sig}),
        )
        .await;
    assert_eq!(r.0, 422, "{r:?}");

    // The real one.
    let o = expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": m, "signature": sig}),
            )
            .await,
        200,
    );
    assert_eq!(o["current_version"], "0.0.1");
    assert_eq!(o["available"]["version"], target);
    assert_eq!(o["build_kind"], "development");
    assert_eq!(o["rollback"]["available"], false);
    // "Update available" is recorded once.
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'self_update.available'")
            .fetch_one(&s.db.pool)
            .await
            .unwrap();
    assert_eq!(n, 1);

    // Plan preview: digests, migrations by phase, hosts, agent batches.
    let cp = add_server(&s.db, "cp-1", true, "0.0.1", s.fake.instance).await;
    let a = add_server(&s.db, "worker-a", false, "0.0.1", s.fake.instance).await;
    let b = add_server(&s.db, "worker-b", false, "0.0.1", s.fake.instance).await;
    let c = add_server(&s.db, "worker-c", false, "0.0.1", s.fake.instance).await;
    let p = expect(&s.api.get("/api/v1/instance/updates/plan").await, 200);
    assert_eq!(p["to_version"], target);
    assert!(p["blockers"].as_array().unwrap().is_empty(), "{p}");
    assert_eq!(p["images"].as_array().unwrap().len(), 4);
    assert_eq!(p["expand_migrations"][0]["version"], 30_000_101_000_001_i64);
    assert_eq!(p["control_plane"][0]["server_id"], cp.as_uuid().to_string());
    let batches = p["agents"]["batches"].as_array().unwrap();
    assert_eq!(batches.len(), 2, "canary, then 2: {p}");
    assert_eq!(batches[0][0]["server_id"], a.as_uuid().to_string());
    let _ = (b, c);

    // A downgrade is not offered and refused.
    let (old_m, old_sig) = s.key.sign(&manifest("0.0.1"));
    expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": old_m, "signature": old_sig}),
            )
            .await,
        200,
    );
    let r = s
        .api
        .post("/api/v1/instance/updates/runs", json!({"version": "0.0.1"}))
        .await;
    assert_eq!(r.0, 412, "{r:?}");

    // Settings validation.
    let r = s
        .api
        .put(
            "/api/v1/instance/updates/settings",
            json!({
                "channel": "nightly", "auto_update": true,
                "window": {"weekdays": [8], "start": "25:00", "minutes": 5, "timezone": "Nope/Nope"},
                "require_backup": true, "backup_max_age_hours": 0,
                "agent_batch_size": 0, "agent_batch_pause_seconds": 0, "agent_failure_threshold": 0
            }),
        )
        .await;
    assert_eq!(r.0, 422, "{r:?}");
    let fields: Vec<&str> = r.1["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    for f in [
        "channel",
        "window/weekdays",
        "window/start",
        "window/minutes",
        "window/timezone",
    ] {
        assert!(fields.contains(&f), "{f}: {fields:?}");
    }
    s.server.shutdown().await;
    teardown();
}

/// Council R1 (DS F3): `kubeify update` on a host and the dashboard's
/// runs never replace control-plane hosts at the same time, and a
/// multi-host control plane is never left without a healthy instance.
#[tokio::test]
async fn host_replacements_are_serialized_with_runs() {
    use kubeify_server::selfupdate::admin::{acquire_lease, release_lease};
    let _g = SERIAL.lock().await;
    if kubeify_release::trust::embedded().kind == kubeify_release::trust::BuildKind::Release {
        return;
    }
    let s = setup(HostBehaviour::Succeeds).await;
    let pool = &s.db.pool;
    let target = env!("CARGO_PKG_VERSION");
    let (m, sig) = s.key.sign(&manifest(target));
    expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": m, "signature": sig}),
            )
            .await,
        200,
    );
    add_server(&s.db, "cp-1", true, "0.0.1", s.fake.instance).await;

    // A single host with one live instance: the CLI takes the lease.
    let r = acquire_lease(pool, "cli:cp-1", false, None).await.unwrap();
    assert_eq!(r["acquired"], true, "{r}");
    // Another `kubeify update` is refused while it is held...
    let r = acquire_lease(pool, "cli:cp-2", false, None).await.unwrap();
    assert_eq!(r["acquired"], false, "{r}");
    assert!(r["reason"].as_str().unwrap().contains("cli:cp-1"), "{r}");
    // Council R2 (DS 7–8 N4): "Update this agent" waits too (the host
    // replacement swaps the agents itself).
    let old = add_server(&s.db, "worker-old", false, "0.0.0", s.fake.instance).await;
    let path = format!("/api/v1/servers/{}/agent-update", old.as_uuid());
    let v = expect(&s.api.get(&path).await, 200);
    assert_eq!(v["can_update"], false, "{v}");
    assert!(
        v["blocked_reason"].as_str().unwrap().contains("cli:cp-1"),
        "{v}"
    );
    let (st, v) = s.api.post(&path, json!({})).await;
    assert_eq!(st.as_u16(), 412, "{v}");
    // ...and so is a dashboard update run.
    let (st, v) = s
        .api
        .post("/api/v1/instance/updates/runs", json!({"version": target}))
        .await;
    assert_eq!(st.as_u16(), 409, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("kubeify update"),
        "{v}"
    );
    assert!(
        release_lease(pool, "cli:cp-1").await.unwrap()["released"]
            .as_bool()
            .unwrap()
    );

    // A second control-plane host but only this instance alive: replacing
    // a host would leave the API without a healthy instance.
    let cp2 = add_server(&s.db, "cp-2", true, "0.0.1", s.fake.instance).await;
    let r = acquire_lease(pool, "cli:cp-1", false, None).await.unwrap();
    assert_eq!(r["acquired"], false, "{r}");
    assert!(
        r["reason"]
            .as_str()
            .unwrap()
            .contains("no other healthy instance"),
        "{r}"
    );
    // --force needs a reason, and is audited.
    assert!(acquire_lease(pool, "cli:cp-1", true, None).await.is_err());
    let r = acquire_lease(pool, "cli:cp-1", true, Some("cp-2 is gone"))
        .await
        .unwrap();
    assert_eq!(r["acquired"], true, "{r}");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'self_update.cli_forced'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    release_lease(pool, "cli:cp-1").await.unwrap();
    // Back to one control-plane host.
    sqlx::query("UPDATE servers SET is_control_plane = false WHERE id = $1")
        .bind(cp2.as_uuid())
        .execute(pool)
        .await
        .unwrap();

    // While a run is active the CLI is refused.
    let run = expect(
        &s.api
            .post("/api/v1/instance/updates/runs", json!({"version": target}))
            .await,
        202,
    );
    let r = acquire_lease(pool, "cli:cp-1", false, None).await.unwrap();
    assert_eq!(r["acquired"], false, "{r}");
    assert!(
        r["reason"]
            .as_str()
            .unwrap()
            .contains("update run is in progress"),
        "{r}"
    );
    let _ = wait_run(&s.api, run["id"].as_str().unwrap()).await;
    s.server.shutdown().await;
    teardown();
}

/// Council R2 (DS 7–8 N1): a `succeeded` self-backup recorded before the
/// control plane checked manifest signatures (unverified) is not a
/// restorable pre-update point: the update preflight refuses it. Council
/// R3 (N7): neither is a pruned one or one whose destinations are gone.
#[tokio::test]
async fn an_unverified_self_backup_does_not_satisfy_the_preflight() {
    let _g = SERIAL.lock().await;
    if kubeify_release::trust::embedded().kind == kubeify_release::trust::BuildKind::Release {
        return;
    }
    let s = setup(HostBehaviour::Succeeds).await;
    let pool = &s.db.pool;
    let target = env!("CARGO_PKG_VERSION");
    let (m, sig) = s.key.sign(&manifest(target));
    expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": m, "signature": sig}),
            )
            .await,
        200,
    );
    let cp = add_server(&s.db, "cp-1", true, "0.0.1", s.fake.instance).await;
    expect(
        &s.api
            .put(
                "/api/v1/instance/updates/settings",
                json!({
                    "channel": "stable", "auto_update": false,
                    "window": {"weekdays": [], "start": "03:00", "minutes": 120, "timezone": "UTC"},
                    "require_backup": true, "backup_max_age_hours": 24,
                    "agent_batch_size": 2, "agent_batch_pause_seconds": 0, "agent_failure_threshold": 0
                }),
            )
            .await,
        200,
    );
    let destination = || async {
        let id = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO backup_destinations (id, org_id, name, kind, server_id, config_ciphertext)
             VALUES ($1, NULL, $2, 'local', $3, '\\x00')",
        )
        .bind(id)
        .bind(format!("disk-{id}"))
        .bind(cp.as_uuid())
        .execute(pool)
        .await
        .unwrap();
        id
    };
    // A `succeeded` row written completely to `dest`.
    let insert = |dest: uuid::Uuid, verified: bool| async move {
        let id = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO self_backups (id, status, trigger, finished_at, verified, destinations)
             VALUES ($1, 'succeeded', 'manual', now(), $2, $3)",
        )
        .bind(id)
        .bind(verified)
        .bind(json!([{"id": dest, "ok": true, "stored_bytes": 1}]))
        .execute(pool)
        .await
        .unwrap();
        id
    };
    let refused = || async {
        assert!(
            kubeify_db::self_backup::last_outcome(pool)
                .await
                .unwrap()
                .last_success_at
                .is_none()
        );
        let (st, v) = s
            .api
            .post("/api/v1/instance/updates/runs", json!({"version": target}))
            .await;
        assert_eq!(st.as_u16(), 412, "{v}");
        assert!(
            v["detail"]
                .as_str()
                .unwrap()
                .contains("no successful Kubeify self-backup"),
            "{v}"
        );
    };
    // A fresh `succeeded` row as a pre-signing release recorded it (the
    // migration backfills `verified = false`): refused when the run is
    // requested (and by the preflight itself).
    let dest = destination().await;
    let backup = insert(dest, false).await;
    refused().await;

    // Council R3 (DS 7–8 N7): verified, but deleted by an admin (pruned).
    sqlx::query("UPDATE self_backups SET verified = true WHERE id = $1")
        .bind(backup)
        .execute(pool)
        .await
        .unwrap();
    kubeify_db::self_backup::mark_pruned(pool, backup)
        .await
        .unwrap();
    refused().await;
    // Verified, but its only destination was deleted.
    insert(dest, true).await;
    sqlx::query("DELETE FROM backup_destinations WHERE id = $1")
        .bind(dest)
        .execute(pool)
        .await
        .unwrap();
    refused().await;

    // Verified (a signed run, or the backup a restore came from) and
    // stored on an existing destination: it counts.
    insert(destination().await, true).await;
    let last = kubeify_db::self_backup::last_outcome(pool).await.unwrap();
    assert!(last.last_success_at.is_some(), "{last:?}");
    let run = expect(
        &s.api
            .post("/api/v1/instance/updates/runs", json!({"version": target}))
            .await,
        202,
    );
    let run = wait_run(&s.api, run["id"].as_str().unwrap()).await;
    assert_eq!(step(&run, "preflight")["state"], "succeeded", "{run:#}");
    s.server.shutdown().await;
    teardown();
}

#[tokio::test]
async fn an_update_replaces_the_control_plane_then_rolls_agents_and_can_be_rolled_back() {
    let _g = SERIAL.lock().await;
    if kubeify_release::trust::embedded().kind == kubeify_release::trust::BuildKind::Release {
        return;
    }
    let s = setup(HostBehaviour::Succeeds).await;
    let target = env!("CARGO_PKG_VERSION");
    let (m, sig) = s.key.sign(&manifest(target));
    expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": m, "signature": sig}),
            )
            .await,
        200,
    );
    let cp = add_server(&s.db, "cp-1", true, "0.0.1", s.fake.instance).await;
    let w1 = add_server(&s.db, "worker-1", false, "0.0.1", s.fake.instance).await;
    let w2 = add_server(&s.db, "worker-2", false, "0.0.1", s.fake.instance).await;

    // The per-server agent view (host maintenance's Updates tab).
    let v = expect(
        &s.api
            .get(&format!("/api/v1/servers/{}/agent-update", w1.as_uuid()))
            .await,
        200,
    );
    assert_eq!(v["current_version"], "0.0.1");
    assert_eq!(
        v["target_version"], "0.0.1",
        "the control plane runs 0.0.1 still"
    );
    assert_eq!(v["update_available"], false);

    let started = s
        .api
        .post("/api/v1/instance/updates/runs", json!({"version": target}))
        .await;
    let run = expect(&started, 202);
    let id = run["id"].as_str().unwrap().to_owned();
    let run = wait_run(&s.api, &id).await;
    assert_eq!(run["state"], "succeeded", "{run:#}");
    for prefix in ["preflight", "control_plane:", "contract", "agents"] {
        assert_eq!(
            step(&run, prefix)["state"],
            "succeeded",
            "{prefix}: {run:#}"
        );
    }
    assert!(
        step(&run, "agents")["log"]
            .as_str()
            .unwrap()
            .contains("worker-1: updated")
    );
    let sent = s.fake.sent();
    assert_eq!(
        sent.iter().filter(|l| l.starts_with("host Update")).count(),
        1,
        "{sent:?}"
    );
    // The control-plane host's agent is updated with the stack, not again.
    assert!(
        !sent
            .iter()
            .any(|l| l.contains(&cp.as_uuid().to_string()) && l.starts_with("agent"))
    );
    assert!(
        sent.iter()
            .any(|l| l == &format!("agent {} {target}", w1.as_uuid()))
    );
    assert!(
        sent.iter()
            .any(|l| l == &format!("agent {} {target}", w2.as_uuid()))
    );
    let agents = expect(&s.api.get("/api/v1/instance/updates/agents").await, 200);
    assert!(
        agents
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["update_available"] == false),
        "{agents:#}"
    );

    // No contract migration ran (none pending): a rollback is still allowed.
    let o = expect(&s.api.get("/api/v1/instance/updates").await, 200);
    assert_eq!(o["current_version"], target);
    assert_eq!(o["rollback"]["available"], true, "{o:#}");
    assert_eq!(o["rollback"]["target_version"], "0.0.1");
    let rb = expect(
        &s.api
            .post("/api/v1/instance/updates/rollback", json!({}))
            .await,
        202,
    );
    let rb = wait_run(&s.api, rb["id"].as_str().unwrap()).await;
    assert_eq!(rb["state"], "succeeded", "{rb:#}");
    assert_eq!(rb["kind"], "rollback");
    assert!(s.fake.sent().iter().any(|l| l.starts_with("host Rollback")));

    // Audit trail.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'self_update.%' ORDER BY occurred_at",
    )
    .fetch_all(&s.db.pool)
    .await
    .unwrap();
    for a in [
        "self_update.update_started",
        "self_update.succeeded",
        "self_update.rollback_started",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a}: {actions:?}");
    }
    s.server.shutdown().await;
    teardown();
}

#[tokio::test]
async fn a_failed_health_check_rolls_the_control_plane_back() {
    let _g = SERIAL.lock().await;
    if kubeify_release::trust::embedded().kind == kubeify_release::trust::BuildKind::Release {
        return;
    }
    let s = setup(HostBehaviour::NeverHealthy).await;
    let (m, sig) = s.key.sign(&manifest("9.9.9"));
    expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": m, "signature": sig}),
            )
            .await,
        200,
    );
    add_server(&s.db, "cp-1", true, "0.0.1", s.fake.instance).await;
    add_server(&s.db, "worker-1", false, "0.0.1", s.fake.instance).await;
    let run = expect(
        &s.api
            .post("/api/v1/instance/updates/runs", json!({"version": "9.9.9"}))
            .await,
        202,
    );
    let id = run["id"].as_str().unwrap().to_owned();
    let run = wait_run(&s.api, &id).await;
    assert_eq!(run["state"], "rolled_back", "{run:#}");
    let cp = step(&run, "control_plane:");
    assert_eq!(cp["state"], "rolled_back", "{run:#}");
    assert!(
        run["error"]
            .as_str()
            .unwrap()
            .contains("health check timed out"),
        "{run:#}"
    );
    assert_eq!(step(&run, "contract")["state"], "skipped");
    assert_eq!(step(&run, "agents")["state"], "skipped");
    let sent = s.fake.sent();
    assert!(
        sent.iter()
            .any(|l| l.starts_with(&format!("host Rollback {id}-rb"))),
        "{sent:?}"
    );
    assert!(
        !sent.iter().any(|l| l.starts_with("agent")),
        "no agent was touched: {sent:?}"
    );
    // The cancel window closed with the first host; finished runs refuse.
    let r = s
        .api
        .post(
            &format!("/api/v1/instance/updates/runs/{id}/cancel"),
            json!({}),
        )
        .await;
    assert_eq!(r.0, 409);

    // A host that rolled itself back (the new release failed readiness
    // there) is not rolled back a second time.
    *s.fake.behaviour.lock().unwrap() = HostBehaviour::RollsBackItself;
    selfupdate::set_test_version(Some("0.0.1".parse().unwrap()));
    let (m, sig) = s.key.sign(&manifest("9.9.10"));
    expect(
        &s.api
            .post(
                "/api/v1/instance/updates/releases",
                json!({"manifest": m, "signature": sig}),
            )
            .await,
        200,
    );
    let run = expect(
        &s.api
            .post(
                "/api/v1/instance/updates/runs",
                json!({"version": "9.9.10"}),
            )
            .await,
        202,
    );
    let id2 = run["id"].as_str().unwrap().to_owned();
    let run = wait_run(&s.api, &id2).await;
    assert_eq!(run["state"], "rolled_back", "{run:#}");
    assert!(
        run["error"].as_str().unwrap().contains("readiness"),
        "{run:#}"
    );
    assert!(
        !s.fake
            .sent()
            .iter()
            .any(|l| l.starts_with(&format!("host Rollback {id2}")))
    );
    s.server.shutdown().await;
    teardown();
}

#[tokio::test]
async fn two_instances_keep_serving_through_expand_swap_and_contract() {
    let _g = SERIAL.lock().await;
    let db = TestDatabase::migrated().await.unwrap();
    let key = common::master_key();
    let old_a = start_with_key(&db, &key, &[("KUBEIFY_UPDATES_ENABLED", "false")]).await;
    let old_b = start_with_key(&db, &key, &[("KUBEIFY_UPDATES_ENABLED", "false")]).await;
    let ready = |s: &kubeify_server::server::RunningServer| {
        let url = format!("http://{}/api/v1/ready", s.local_addr());
        async move { reqwest::get(url).await.unwrap().status().as_u16() }
    };
    assert_eq!(ready(&old_a).await, 200);
    assert_eq!(ready(&old_b).await, 200);

    // The next release's expand migration, while both serve.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("30000101000001_probe.sql"),
        "CREATE TABLE p8_probe (id BIGSERIAL PRIMARY KEY, note TEXT);",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("30000101000002_probe_contract.sql"),
        "-- kubeify:phase=contract\nALTER TABLE p8_probe DROP COLUMN note;",
    )
    .unwrap();
    let mk = || async {
        let mut m = sqlx::migrate::Migrator::new(dir.path()).await.unwrap();
        m.set_locking(false);
        m.set_ignore_missing(true);
        m
    };
    let report = kubeify_db::migrate::run_with(
        &db.pool,
        Duration::from_secs(30),
        kubeify_db::migrate::restrict(mk().await, kubeify_db::MigrationScope::Expand),
    )
    .await
    .unwrap();
    assert_eq!(report.applied, [30_000_101_000_001]);
    assert_eq!(ready(&old_a).await, 200);
    assert_eq!(ready(&old_b).await, 200);
    // An old instance restarting mid-update starts fine on the expanded
    // schema (unknown applied migrations are tolerated).
    let restarted = start_with_key(&db, &key, &[("KUBEIFY_UPDATES_ENABLED", "false")]).await;
    assert_eq!(ready(&restarted).await, 200);

    // Swap one instance at a time: one keeps serving throughout.
    old_a.shutdown().await;
    assert_eq!(ready(&old_b).await, 200);
    let new_a = start_with_key(&db, &key, &[("KUBEIFY_UPDATES_ENABLED", "false")]).await;
    assert_eq!(ready(&new_a).await, 200);
    old_b.shutdown().await;
    assert_eq!(ready(&new_a).await, 200);

    // Contract last.
    let report = kubeify_db::migrate::run_with(
        &db.pool,
        Duration::from_secs(30),
        kubeify_db::migrate::restrict(mk().await, kubeify_db::MigrationScope::All),
    )
    .await
    .unwrap();
    assert_eq!(report.applied, [30_000_101_000_002]);
    assert_eq!(ready(&new_a).await, 200);
    assert_eq!(ready(&restarted).await, 200);
    new_a.shutdown().await;
    restarted.shutdown().await;
}
