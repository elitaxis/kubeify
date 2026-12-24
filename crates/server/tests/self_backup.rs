//! Kubeify self-backups (Phase 7, control-plane half) against real
//! Postgres: settings API and refusals, the scheduler's missed slots, host
//! takeover after a disaster recovery, and the full round trip
//! self-backup → wipe the database → restore → the data and every
//! encrypted secret are back (decrypted with the master key recovered
//! from the backup with the offline recovery key).
//!
//! The dump/upload pipeline normally runs on the control-plane host's
//! agent; here a test pipeline runs `pg_dump`/`pg_restore` from the
//! release's Postgres image (`docker run --network host`) and writes
//! through the real artifact layer to a local directory.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::{Api, expect, first_owner, start_with_key};
use kubeify_backup::artifact::{self, BackupWriter, ManifestMeta, NamedDestination};
use kubeify_backup::destination::Destination;
use kubeify_backup::destination::local::{Local, LocalConfig};
use kubeify_backup::recovery::{self, RecoveryPrivateKey};
use kubeify_core::selfbackup::{self as core_sb, Labels};
use kubeify_core::{Error, ServerId};
use kubeify_db::testing::TestDatabase;
use kubeify_server::secrets::{Keyring, LocalMasterKey, SecretContext};
use kubeify_server::selfbackup::{self, DestinationOutcome, Outcome, Pipeline, Plan};
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

const PG_IMAGE: &str = "mirror.gcr.io/library/postgres:16-alpine";

/// Docker is needed for `pg_dump`/`pg_restore` of the right major.
fn docker_available() -> bool {
    std::process::Command::new("docker")
        .arg("version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run_pg_tool(args: &[&str], stdin: Option<Vec<u8>>) -> Vec<u8> {
    use std::io::Write as _;
    let mut cmd = std::process::Command::new("docker");
    cmd.args(["run", "--rm", "-i", "--network", "host", PG_IMAGE]);
    cmd.args(args);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || {
        if let Some(b) = stdin {
            let _ = input.write_all(&b);
        }
    });
    let out = child.wait_with_output().unwrap();
    feeder.join().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// A pipeline that dumps with `pg_dump` here and writes through the
/// artifact layer to a local directory (what the agent does on the
/// control-plane host).
#[derive(Debug)]
struct LocalPipeline {
    db_url: String,
    dir: std::path::PathBuf,
    /// Behaves like an agent built before self-backups were signed: it
    /// ignores the signing key.
    unsigned: bool,
}

impl LocalPipeline {
    fn destination(&self) -> Local {
        Local::new(&LocalConfig {
            path: self.dir.to_string_lossy().into_owned(),
        })
        .unwrap()
    }
}

#[async_trait]
impl Pipeline for LocalPipeline {
    async fn run(&self, plan: Plan) -> Result<Outcome, Error> {
        let url = self.db_url.clone();
        let dump = tokio::task::spawn_blocking(move || {
            run_pg_tool(&["pg_dump", "-Fc", "--dbname", &url], None)
        })
        .await
        .unwrap();
        let dest: Arc<dyn Destination> = Arc::new(self.destination());
        let mut w = BackupWriter::new(
            plan.dir.clone(),
            ManifestMeta {
                format: artifact::FORMAT,
                backup_id: plan.backup_id,
                scope: core_sb::SCOPE.into(),
                created_at: plan.created_at,
                labels: plan.labels.clone(),
            },
            plan.cek,
            plan.key_wraps.clone(),
            plan.destinations
                .iter()
                .map(|id| NamedDestination {
                    id: id.to_string(),
                    destination: dest.clone(),
                })
                .collect(),
        );
        for (name, sealed) in &plan.recovery_sealed {
            w.insert_recovery_sealed(name, sealed);
        }
        if !self.unsigned {
            w.set_signer(plan.signing_key.clone());
        }
        w.write_artifact(
            core_sb::ARTIFACT_POSTGRES,
            core_sb::CONTENT_TYPE_PG_DUMP,
            dump.as_slice(),
        )
        .await
        .map_err(Error::internal)?;
        let report = w.finish().await.map_err(Error::internal)?;
        Ok(Outcome {
            destinations: report
                .outcomes
                .iter()
                .map(|o| DestinationOutcome {
                    id: o.id.parse().unwrap(),
                    ok: o.ok,
                    error: o.error.clone(),
                    stored_bytes: o.stored_bytes,
                })
                .collect(),
            plaintext_size: report.manifest.plaintext_size(),
            stored_size: report.manifest.stored_size(),
            manifest: Some(report.manifest.clone()),
        })
    }

    async fn delete(&self, _server: ServerId, _d: &[Uuid], dir: &str) -> Result<(), Error> {
        artifact::delete_backup(&self.destination(), dir)
            .await
            .map_err(Error::internal)
    }
}

/// An online control-plane host (the agent that would dump), connected to
/// the running instance like a real agent, so the agents leader's sweep
/// keeps it online (it marks servers without a live session offline).
async fn control_plane_server(db: &TestDatabase, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO servers (id, name, status, is_control_plane, hostname, last_seen_at,
                              session_instance, session_started_at)
         VALUES ($1, $2, 'online', TRUE, $2, now(),
                 (SELECT id FROM control_plane_instances ORDER BY heartbeat_at DESC LIMIT 1),
                 now())",
    )
    .bind(id)
    .bind(name)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

/// An instance-scoped destination row (the test pipeline ignores its
/// configuration).
async fn instance_destination(db: &TestDatabase, server: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_destinations (id, org_id, name, kind, server_id, config_ciphertext)
         VALUES ($1, NULL, 'local disk', 'local', $2, '\\x00')",
    )
    .bind(id)
    .bind(server)
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn wait_finished(api: &Api, id: &str) -> serde_json::Value {
    for _ in 0..300 {
        let b = expect(
            &api.get(&format!("/api/v1/instance/self-backups/{id}"))
                .await,
            200,
        );
        if !matches!(b["status"].as_str(), Some("queued" | "running")) {
            return b;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("self-backup {id} did not finish");
}

#[tokio::test]
async fn settings_api_validates_and_refuses() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = start_with_key(&db, &common::master_key(), &[]).await;
    let (owner, _) = first_owner(&db).await;
    let api = Api::new(&s, Some(&owner));
    let v = expect(&api.get("/api/v1/instance/self-backup").await, 200);
    assert_eq!(v["enabled"], false);
    assert_eq!(v["schedule"], "0 3 * * *");
    assert_eq!(v["recovery_key"]["set"], false);
    // Every problem, each with a code.
    let codes: Vec<&str> = v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"no_recovery_key"), "{v}");
    assert!(codes.contains(&"no_destination"), "{v}");
    assert!(
        v["problems"][0]["message"]
            .as_str()
            .unwrap()
            .contains("recovery key"),
        "{v}"
    );
    // Invalid cron / zone / retention.
    let bad = api
        .patch(
            "/api/v1/instance/self-backup",
            json!({"schedule": "61 * * * *", "timezone": "Mars/Base", "retention": {"keep_last": 0, "keep_daily": 0, "keep_weekly": 0, "keep_monthly": 2000}}),
        )
        .await;
    let p = expect(&bad, 422);
    let fields: Vec<&str> = p["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    for f in [
        "schedule",
        "timezone",
        "retention/keep_last",
        "retention/keep_monthly",
    ] {
        assert!(fields.contains(&f), "{f}: {p}");
    }
    // Unknown destination.
    let p = expect(
        &api.patch(
            "/api/v1/instance/self-backup",
            json!({"destination_ids": [Uuid::now_v7()]}),
        )
        .await,
        422,
    );
    assert_eq!(p["errors"][0]["code"], "unknown_destination");
    // Enabling computes the next slot.
    let v = expect(
        &api.patch(
            "/api/v1/instance/self-backup",
            json!({"enabled": true, "schedule": "30 2 * * *", "timezone": "Europe/Berlin"}),
        )
        .await,
        200,
    );
    assert!(v["next_run_at"].is_string(), "{v}");
    // A private key is refused as the public key.
    let k = RecoveryPrivateKey::generate().unwrap();
    expect(
        &api.put(
            "/api/v1/instance/self-backup/recovery-key",
            json!({"public_key": k.to_secret_string().as_str()}),
        )
        .await,
        422,
    );
    let v = expect(
        &api.put(
            "/api/v1/instance/self-backup/recovery-key",
            json!({"public_key": k.public().to_string()}),
        )
        .await,
        200,
    );
    assert_eq!(v["recovery_key"]["key_id"], k.public().key_id());
    // A manifest verify key is generated with it.
    assert!(
        v["recovery_key"]["manifest_verify_key"]
            .as_str()
            .unwrap()
            .starts_with("kubeify-sv1-"),
        "{v}"
    );
    // DS R1 F10: replacing it needs `rotate: true` (like the CLI's
    // --rotate); setting the same key again is harmless.
    let k2 = RecoveryPrivateKey::generate().unwrap();
    let p = expect(
        &api.put(
            "/api/v1/instance/self-backup/recovery-key",
            json!({"public_key": k2.public().to_string()}),
        )
        .await,
        409,
    );
    assert!(p["detail"].as_str().unwrap().contains("rotate"), "{p}");
    let v = expect(
        &api.put(
            "/api/v1/instance/self-backup/recovery-key",
            json!({"public_key": k2.public().to_string(), "rotate": true}),
        )
        .await,
        200,
    );
    assert_eq!(v["recovery_key"]["key_id"], k2.public().key_id());
    let rotated: serde_json::Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_log WHERE action = 'self_backup.recovery_key_set'
         ORDER BY occurred_at DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(rotated["previous_key_id"], k.public().key_id(), "{rotated}");
    // No destination yet: run-now is refused with the reason.
    let p = expect(
        &api.post("/api/v1/instance/self-backups", json!({})).await,
        412,
    );
    assert!(p["detail"].as_str().unwrap().contains("destination"), "{p}");
    // Non-admins see nothing.
    let other = common::user(&db, "dev@example.com").await;
    let dev = Api::new(&s, Some(&other));
    expect(&dev.get("/api/v1/instance/self-backup").await, 403);
    expect(&dev.get("/api/v1/instance/self-backups").await, 403);
    s.shutdown().await;
}

/// The whole disaster-recovery data path.
#[tokio::test]
async fn backup_wipe_restore_round_trip() {
    if !docker_available() {
        eprintln!("skipped: docker is not available for pg_dump/pg_restore");
        return;
    }
    let db = TestDatabase::migrated().await.unwrap();
    let key_text = common::master_key();
    let s = start_with_key(&db, &key_text, &[]).await;
    let (owner, org) = first_owner(&db).await;
    let api = Api::new(&s, Some(&owner));
    let state = s.state().clone();

    // Some encrypted state: an instance secret, an org secret and the CA.
    let inst_ct = state
        .keyring
        .encrypt_str(
            &SecretContext::instance("test.dr"),
            &kubeify_core::SecretString::new("instance-secret"),
        )
        .await
        .unwrap();
    let org_ct = state
        .keyring
        .encrypt_str(
            &SecretContext::org(kubeify_core::OrgId::from_uuid(org), "test.dr"),
            &kubeify_core::SecretString::new("org-secret"),
        )
        .await
        .unwrap();
    let (ca, _) =
        kubeify_server::ca::Authority::load_or_init(db.pool.clone(), state.keyring.clone())
            .await
            .unwrap();
    let root_fp = ca.root_fingerprint();

    // Recovery key, destination, a control-plane host.
    let recovery_key = RecoveryPrivateKey::generate().unwrap();
    let set = expect(
        &api.put(
            "/api/v1/instance/self-backup/recovery-key",
            json!({"public_key": recovery_key.public().to_string()}),
        )
        .await,
        200,
    );
    // What the operator keeps: the private key plus the verify key line.
    let verify_line = set["recovery_key"]["manifest_verify_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let recovery_key = RecoveryPrivateKey::parse_text(&format!(
        "{}\n{verify_line}\n",
        recovery_key.to_secret_string().as_str()
    ))
    .unwrap();
    let cp = control_plane_server(&db, "cp-old").await;
    let dest_id = instance_destination(&db, cp).await;
    expect(
        &api.patch(
            "/api/v1/instance/self-backup",
            json!({"destination_ids": [dest_id], "retention": {"keep_last": 5, "keep_daily": 0, "keep_weekly": 0, "keep_monthly": 0}}),
        )
        .await,
        200,
    );
    let dir = tempfile::tempdir().unwrap();

    // DS F1: an agent that ignores the signing key writes an unsigned
    // backup. It must fail (and be removed), never count as a success.
    selfbackup::set_test_pipeline(Some(Arc::new(LocalPipeline {
        db_url: db.url.clone(),
        dir: dir.path().join("backups"),
        unsigned: true,
    })));
    let created = expect(
        &api.post("/api/v1/instance/self-backups", json!({})).await,
        202,
    );
    let unsigned_id = created["id"].as_str().unwrap().to_owned();
    let done = wait_finished(&api, &unsigned_id).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert!(
        done["error"]
            .as_str()
            .unwrap()
            .contains("file list is unsigned"),
        "{done}"
    );
    let v = expect(&api.get("/api/v1/instance/self-backup").await, 200);
    assert!(v["last_success_at"].is_null(), "{v}");
    assert!(
        !dir.path()
            .join("backups")
            .join(core_sb::backup_dir(unsigned_id.parse().unwrap()))
            .join(artifact::MANIFEST)
            .exists(),
        "the unsigned backup's copy was removed"
    );

    let pipeline = Arc::new(LocalPipeline {
        db_url: db.url.clone(),
        dir: dir.path().join("backups"),
        unsigned: false,
    });
    selfbackup::set_test_pipeline(Some(pipeline.clone()));

    let users_before: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, email FROM users ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let orgs_before: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM orgs ORDER BY id")
        .fetch_all(&db.pool)
        .await
        .unwrap();

    // Take the backup through the API and the job queue.
    let created = expect(
        &api.post("/api/v1/instance/self-backups", json!({})).await,
        202,
    );
    let id = created["id"].as_str().unwrap().to_owned();
    let done = wait_finished(&api, &id).await;
    assert_eq!(done["status"], "succeeded", "{done}");
    assert!(done["stored_size"].as_i64().unwrap() > 0);
    assert_eq!(done["verified"], true, "{done}");
    assert_eq!(done["stored_copies"], 1, "{done}");
    assert_eq!(done["counts_for_update"], true, "{done}");
    let v = expect(&api.get("/api/v1/instance/self-backup").await, 200);
    assert!(v["last_success_at"].is_string(), "{v}");
    s.shutdown().await;
    selfbackup::set_test_pipeline(None);

    // The machine is lost: wipe the database.
    sqlx::query("DROP SCHEMA public CASCADE")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("CREATE SCHEMA public")
        .execute(&db.pool)
        .await
        .unwrap();

    // `kubeify restore`: list, unwrap with the recovery key, verify, load.
    let dest = pipeline.destination();
    let list = artifact::list_backups(&dest, core_sb::SCOPE_PATH)
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    let (bdir, manifest) = &list[0];
    let labels = Labels::from_map(&manifest.meta.labels).unwrap();
    assert_eq!(labels.kubeify_version, kubeify_server::build_info::VERSION);
    assert!(labels.schema_version >= 20_261_231_120_000);
    assert_eq!(labels.recovery_key_id, recovery_key.public().key_id());
    let backup_id = manifest.meta.backup_id;
    assert_eq!(backup_id.to_string(), id);
    // No plaintext master key anywhere in the stored objects.
    let raw_key = base64_decode(&key_text);
    for o in dest.list("").await.unwrap() {
        let mut r = dest.get(&o.key).await.unwrap();
        let mut bytes = Vec::new();
        r.read_to_end(&mut bytes).await.unwrap();
        assert!(
            !bytes
                .windows(raw_key.len())
                .any(|w| w == raw_key.as_slice()),
            "{} contains the master key",
            o.key
        );
        assert!(!String::from_utf8_lossy(&bytes).contains(&key_text));
    }
    // Signed by the control plane's key (M3).
    manifest
        .verify_signature(recovery_key.verify_key().unwrap())
        .unwrap();
    let wrap = manifest.key_wrap("recovery").unwrap();
    let cek = recovery::unwrap_cek(&recovery_key, backup_id, wrap).unwrap();
    artifact::verify_manifest(manifest, &cek).unwrap();
    // The instance wrap is there too (restores on a running instance).
    assert!(manifest.key_wrap("instance").is_some());
    let sealed = |name: &str| {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&manifest.recovery_sealed[name])
            .unwrap();
        recovery::open(&recovery_key, &core_sb::sealed_label(name, backup_id), &raw).unwrap()
    };
    let master = sealed(core_sb::SEALED_MASTER_KEY);
    assert_eq!(master.as_slice(), raw_key.as_slice());
    let _install = sealed(core_sb::SEALED_INSTALL);
    // A wrong recovery key opens nothing.
    let other = RecoveryPrivateKey::generate().unwrap();
    assert!(recovery::unwrap_cek(&other, backup_id, wrap).is_err());
    let entry = manifest
        .artifacts
        .iter()
        .find(|a| a.name == core_sb::ARTIFACT_POSTGRES)
        .unwrap();
    artifact::verify_stored(&dest, bdir, entry).await.unwrap();
    let mut r = artifact::open_artifact(&dest, bdir, entry, backup_id, &cek)
        .await
        .unwrap();
    let mut dump = Vec::new();
    r.read_to_end(&mut dump).await.unwrap();
    let url = db.url.clone();
    tokio::task::spawn_blocking(move || {
        run_pg_tool(
            &[
                "pg_restore",
                "--no-owner",
                "--no-acl",
                "--exit-on-error",
                "--single-transaction",
                "--dbname",
                &url,
            ],
            Some(dump),
        )
    })
    .await
    .unwrap();

    // Data equal.
    let users_after: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, email FROM users ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let orgs_after: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM orgs ORDER BY id")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(users_after, users_before);
    assert_eq!(orgs_after, orgs_before);

    // Secrets decrypt with the master key from the backup (fresh keyring,
    // no cache).
    let provider = LocalMasterKey::new(kubeify_core::SecretBytes::new(master.to_vec())).unwrap();
    let keyring = Keyring::new(db.pool.clone(), Some(Arc::new(provider)), Vec::new());
    assert_eq!(
        keyring
            .decrypt_str(&SecretContext::instance("test.dr"), &inst_ct)
            .await
            .unwrap()
            .expose(),
        "instance-secret"
    );
    assert_eq!(
        keyring
            .decrypt_str(
                &SecretContext::org(kubeify_core::OrgId::from_uuid(org), "test.dr"),
                &org_ct
            )
            .await
            .unwrap()
            .expose(),
        "org-secret"
    );
    let (ca2, created_new) = kubeify_server::ca::Authority::load_or_init(db.pool.clone(), keyring)
        .await
        .unwrap();
    assert!(
        !created_new.created_root,
        "the restored CA is used, not a new one"
    );
    assert_eq!(ca2.root_fingerprint(), root_fp);

    // Inside the dump the backup was still running; the fix-up marks it.
    selfbackup::restore::restore_fixup(&db.pool, backup_id, OffsetDateTime::now_utc())
        .await
        .unwrap();
    let row = kubeify_db::self_backup::get(&db.pool, backup_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, "succeeded");
    assert!(row.restored_at.is_some());
    // Its run left no outcome in the dump: it counts the configured
    // destinations it was written to (DS 7–8 N7).
    assert_eq!(row.stored_copies, 1);
    assert!(row.counts_for_update());
    // Idempotent.
    selfbackup::restore::restore_fixup(&db.pool, backup_id, OffsetDateTime::now_utc())
        .await
        .unwrap();

    // The restored instance starts (migrations are a no-op) with that key.
    let s2 = start_with_key(&db, &key_text, &[]).await;
    let api2 = Api::new(&s2, Some(&owner));
    let list = expect(&api2.get("/api/v1/instance/self-backups").await, 200);
    assert_eq!(list["items"][0]["id"], id);
    assert!(list["items"][0]["restored_at"].is_string());
    s2.shutdown().await;
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .unwrap()
}

#[tokio::test]
async fn scheduler_records_missed_slots_and_queues_due_ones() {
    let db = TestDatabase::migrated().await.unwrap();
    // The test runs the scheduler pass itself: hold its leader role, so the
    // server's own pass does not record these rows first.
    let _scheduler = common::hold_role(&db, selfbackup::ROLE).await;
    // No job workers: the queued job stays queued.
    let s = start_with_key(
        &db,
        &common::master_key(),
        &[("KUBEIFY_JOBS_ENABLED", "false")],
    )
    .await;
    let state = s.state().clone();
    sqlx::query(
        "UPDATE self_backup_settings SET enabled = TRUE, schedule = '0 * * * *',
             next_run_at = now() - interval '3 hours'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let now = OffsetDateTime::now_utc();
    // Three hourly slots were missed; the latest is more than an hour late.
    let queued = selfbackup::tick(&state, now).await.unwrap();
    let rows = kubeify_db::self_backup::list(&db.pool, 10, None)
        .await
        .unwrap();
    let missed: Vec<_> = rows.iter().filter(|r| r.status == "missed").collect();
    assert_eq!(missed.len(), 1, "{rows:?}");
    assert!(missed[0].missed_count >= 2);
    // Whether the newest slot was still on time depends on the minute;
    // either way the next slot is in the future.
    let s2 = kubeify_db::self_backup::settings(&db.pool).await.unwrap();
    assert!(s2.next_run_at.unwrap() > now);
    if let Some(id) = queued {
        let r = kubeify_db::self_backup::get(&db.pool, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.status, "queued");
        assert_eq!(r.trigger, "schedule");
    }
    // A second pass in the same instant does nothing.
    assert!(selfbackup::tick(&state, now).await.unwrap().is_none());
    // The missed slot is audited (for notifications).
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'self_backup.missed'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
    s.shutdown().await;
}

/// Council R1 (DS F6): a run whose job died is failed instead of blocking
/// every later backup, and a scheduled slot never overlaps a running one.
#[tokio::test]
async fn stuck_runs_are_failed_and_slots_never_overlap() {
    use kubeify_db::self_backup as sdb;
    let db = TestDatabase::migrated().await.unwrap();
    // The test runs the scheduler pass itself: hold its leader role, so the
    // server's own pass does not record these rows first.
    let _scheduler = common::hold_role(&db, selfbackup::ROLE).await;
    let s = start_with_key(
        &db,
        &common::master_key(),
        &[("KUBEIFY_JOBS_ENABLED", "false")],
    )
    .await;
    let state = s.state().clone();
    let new_row = |status: &'static str| sdb::NewSelfBackup {
        id: Uuid::now_v7(),
        status,
        trigger: "manual",
        scheduled_for: None,
        requested_by: None,
        missed_count: 0,
        error: "",
    };
    // Running, but its job is gone (the control plane died mid-run).
    let stuck = new_row("running");
    sdb::insert(&db.pool, &stuck).await.unwrap();
    sqlx::query(
        "UPDATE self_backups SET job_id = $2, created_at = now() - interval '5 minutes'
         WHERE id = $1",
    )
    .bind(stuck.id)
    .bind(Uuid::now_v7())
    .execute(&db.pool)
    .await
    .unwrap();
    assert!(
        selfbackup::tick(&state, OffsetDateTime::now_utc())
            .await
            .unwrap()
            .is_none()
    );
    let r = sdb::get(&db.pool, stuck.id).await.unwrap().unwrap();
    assert_eq!(r.status, "failed");
    assert!(r.error.contains("interrupted"), "{}", r.error);
    assert!(sdb::active(&db.pool).await.unwrap().is_none());

    // A live run (its job still queued) and a due slot: the slot is
    // recorded as missed, not queued next to it.
    let live = new_row("queued");
    sdb::insert(&db.pool, &live).await.unwrap();
    sqlx::query(
        "UPDATE self_backup_settings SET enabled = TRUE, schedule = '* * * * *',
             next_run_at = now() - interval '10 seconds'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    assert!(
        selfbackup::tick(&state, OffsetDateTime::now_utc())
            .await
            .unwrap()
            .is_none()
    );
    let rows = sdb::list(&db.pool, 10, None).await.unwrap();
    assert!(
        rows.iter().any(|r| r.status == "missed"
            && r.error
                .contains("The previous backup of Kubeify was still running.")),
        "{rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|r| matches!(r.status.as_str(), "queued" | "running"))
            .count(),
        1,
        "{rows:?}"
    );
    s.shutdown().await;
}

#[tokio::test]
async fn a_restored_host_takes_over_the_lost_one() {
    let db = TestDatabase::migrated().await.unwrap();
    let (_owner, org) = first_owner(&db).await;
    let old = control_plane_server(&db, "cp1").await;
    let new = control_plane_server(&db, "cp1-2").await;
    // A resource placed on the old host (chosen explicitly).
    let (project, env, res) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO projects (id, org_id, slug, name) VALUES ($1, $2, 'p', 'P')")
        .bind(project)
        .bind(org)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO environments (id, org_id, project_id, slug, name) VALUES ($1, $2, $3, 'prod', 'Prod')",
    )
    .bind(env)
    .bind(org)
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, server_id, placement, spec)
         VALUES ($1, $2, $3, $4, 'app', 'web', 'Web', $5, jsonb_build_object('server_id', $5::text), '{}'::jsonb)",
    )
    .bind(res)
    .bind(org)
    .bind(project)
    .bind(env)
    .bind(old)
    .execute(&db.pool)
    .await
    .unwrap();
    let a = selfbackup::restore::adopt_host(
        &db.pool,
        None,
        ServerId::from_uuid(old),
        ServerId::from_uuid(new),
    )
    .await
    .unwrap();
    assert!(a.retired);
    assert_eq!(a.name, "cp1", "the new host takes the old name");
    assert_eq!(a.resources, vec![res]);
    let (server, placement): (Uuid, serde_json::Value) =
        sqlx::query_as("SELECT server_id, placement FROM resources WHERE id = $1")
            .bind(res)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(server, new);
    assert_eq!(placement["server_id"], new.to_string());
    let (status, name): (String, String) =
        sqlx::query_as("SELECT status, name FROM servers WHERE id = $1")
            .bind(old)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), name.as_str()), ("removed", "cp1"));
    let name: String = sqlx::query_scalar("SELECT name FROM servers WHERE id = $1")
        .bind(new)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(name, "cp1");
    // Idempotent: nothing left to retire.
    let again = selfbackup::restore::adopt_host(
        &db.pool,
        None,
        ServerId::from_uuid(old),
        ServerId::from_uuid(new),
    )
    .await
    .unwrap();
    assert!(!again.retired);
    // Same host: nothing to do.
    let same = selfbackup::restore::adopt_host(
        &db.pool,
        None,
        ServerId::from_uuid(new),
        ServerId::from_uuid(new),
    )
    .await
    .unwrap();
    assert!(!same.retired);
}

/// Council R2 (DS 7–8 N5): the restore fix-up promotes only a row that
/// was in flight in the dump; a backup that had already ended keeps its
/// status (it only gets `restored_at`), so a failed run never starts to
/// count as a success.
#[tokio::test]
async fn restore_fixup_promotes_only_in_flight_rows() {
    use kubeify_db::self_backup as sdb;
    let db = TestDatabase::migrated().await.unwrap();
    let insert = |status: &'static str| {
        let row = sdb::NewSelfBackup {
            id: Uuid::now_v7(),
            status,
            trigger: "manual",
            scheduled_for: None,
            requested_by: None,
            missed_count: 0,
            error: "",
        };
        let pool = db.pool.clone();
        async move {
            sdb::insert(&pool, &row).await.unwrap();
            row.id
        }
    };
    // The destination the dumped run was writing to.
    let cp = control_plane_server(&db, "cp-fixup").await;
    let dest = instance_destination(&db, cp).await;
    sqlx::query("INSERT INTO self_backup_destinations (destination_id) VALUES ($1)")
        .bind(dest)
        .execute(&db.pool)
        .await
        .unwrap();
    let in_flight = insert("running").await;
    let failed = insert("failed").await;
    sqlx::query("UPDATE self_backups SET error = 'agent offline' WHERE id = $1")
        .bind(failed)
        .execute(&db.pool)
        .await
        .unwrap();

    selfbackup::restore::restore_fixup(&db.pool, failed, OffsetDateTime::now_utc())
        .await
        .unwrap();
    let row = sdb::get(&db.pool, failed).await.unwrap().unwrap();
    assert_eq!(row.status, "failed");
    assert_eq!(row.error, "agent offline");
    assert!(row.restored_at.is_some());
    // Restoring from another backup interrupted the in-flight one.
    assert_eq!(
        sdb::get(&db.pool, in_flight).await.unwrap().unwrap().status,
        "failed"
    );
    assert!(
        sdb::last_outcome(&db.pool)
            .await
            .unwrap()
            .last_success_at
            .is_none()
    );

    // The in-flight case: promoted, and verified (`kubeify restore`
    // checked its signature), so it counts as the newest success.
    let restored = insert("running").await;
    selfbackup::restore::restore_fixup(&db.pool, restored, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(
        sdb::get(&db.pool, restored).await.unwrap().unwrap().status,
        "succeeded"
    );
    assert!(
        sdb::last_outcome(&db.pool)
            .await
            .unwrap()
            .last_success_at
            .is_some()
    );
    // Council R3 (DS 7–8 N7): with every destination it was written to
    // deleted, it is no restorable point any more.
    sqlx::query("DELETE FROM backup_destinations WHERE id = $1")
        .bind(dest)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(
        sdb::last_outcome(&db.pool)
            .await
            .unwrap()
            .last_success_at
            .is_none()
    );
    assert!(
        !sdb::get(&db.pool, restored)
            .await
            .unwrap()
            .unwrap()
            .counts_for_update()
    );
}

/// Council R3 (DS 7–8 N7): a `succeeded`, verified self-backup counts as a
/// restorable pre-update point only while it is not pruned and a complete
/// copy is on a destination that still exists. Deleting it (pruned), or
/// deleting the only destination it was written to, takes it out of
/// `last_success_at` — the update preflight, plan, `update status` and the
/// settings view all read that — and the history marks it.
#[tokio::test]
async fn pruned_or_destinationless_self_backups_do_not_count() {
    use kubeify_db::self_backup as sdb;
    let db = TestDatabase::migrated().await.unwrap();
    let cp = control_plane_server(&db, "cp-n7").await;
    let kept = instance_destination(&db, cp).await;
    let other = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backup_destinations (id, org_id, name, kind, server_id, config_ciphertext)
         VALUES ($1, NULL, 'second disk', 'local', $2, '\\x00')",
    )
    .bind(other)
    .bind(cp)
    .execute(&db.pool)
    .await
    .unwrap();
    let insert = |dests: serde_json::Value| {
        let pool = db.pool.clone();
        async move {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO self_backups (id, status, trigger, finished_at, verified, destinations)
                 VALUES ($1, 'succeeded', 'manual', now(), TRUE, $2)",
            )
            .bind(id)
            .bind(dests)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let last = || {
        let pool = db.pool.clone();
        async move { sdb::last_outcome(&pool).await.unwrap().last_success_at }
    };
    let row = |id| {
        let pool = db.pool.clone();
        async move { sdb::get(&pool, id).await.unwrap().unwrap() }
    };

    // Written only to `other`; the failed copy on `kept` does not count.
    let only_other = insert(json!([
        {"id": other, "ok": true, "stored_bytes": 10},
        {"id": kept, "ok": false, "error": "timed out", "stored_bytes": 0}
    ]))
    .await;
    assert!(last().await.is_some());
    assert_eq!(row(only_other).await.stored_copies, 1);
    assert!(row(only_other).await.counts_for_update());
    // Its only destination is deleted: no restorable point is left.
    sqlx::query("DELETE FROM backup_destinations WHERE id = $1")
        .bind(other)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(last().await.is_none(), "destination-less row counted");
    let r = row(only_other).await;
    assert_eq!((r.stored_copies, r.counts_for_update()), (0, false));

    // A fresh one on `kept`, then pruned (an admin deleted it).
    let pruned = insert(json!([{"id": kept, "ok": true, "stored_bytes": 10}])).await;
    assert!(last().await.is_some());
    sdb::mark_pruned(&db.pool, pruned).await.unwrap();
    assert!(last().await.is_none(), "pruned row counted");
    let r = row(pruned).await;
    assert_eq!((r.stored_copies, r.counts_for_update()), (0, false));
    assert!(r.verified);

    // The history (API view) shows why a "succeeded" row does not count.
    let s = start_with_key(&db, &common::master_key(), &[]).await;
    let (owner, _) = common::first_owner(&db).await;
    let api = Api::new(&s, Some(&owner));
    let v = expect(
        &api.get(&format!("/api/v1/instance/self-backups/{only_other}"))
            .await,
        200,
    );
    assert_eq!(v["status"], "succeeded", "{v}");
    assert_eq!(v["verified"], true, "{v}");
    assert_eq!(v["stored_copies"], 0, "{v}");
    assert_eq!(v["counts_for_update"], false, "{v}");
    let v = expect(&api.get("/api/v1/instance/self-backup").await, 200);
    assert!(v["last_success_at"].is_null(), "{v}");
    s.shutdown().await;
}
