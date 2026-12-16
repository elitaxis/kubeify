//! Restore logic against fakes: a real self-backup (artifact layer,
//! recovery key) in a memory destination, a fake host and database.

use std::sync::{Arc, Mutex};

use kubeify_backup::artifact::{BackupWriter, ManifestMeta, NamedDestination};
use kubeify_backup::destination::MemoryDestination;
use kubeify_backup::recovery::{ManifestSigningKey, RecoveryPrivateKey, seal, wrap_cek};
use tokio::io::AsyncReadExt;

use super::*;

const DUMP: &[u8] = b"PGDMP fake custom-format dump with users, orgs and encrypted secrets";

fn labels(version: &str, schema: i64) -> Labels {
    Labels {
        kubeify_version: version.into(),
        schema_version: schema,
        instance_id: Uuid::now_v7(),
        master_key_id: "mk-0011223344556677".into(),
        recovery_key_id: String::new(),
        database: "bundled".into(),
        postgres_major: 16,
        source_host: "old-cp".into(),
    }
}

fn install() -> InstallSettings {
    InstallSettings {
        format: 1,
        version: "0.1.0".into(),
        prefix: "kubeify".into(),
        port: 8443,
        bind: "0.0.0.0".into(),
        host: "203.0.113.7".into(),
        download_url: "file:///srv/release".into(),
        mode: "docker".into(),
        mesh: "wireguard".into(),
        mesh_cidr: Some("10.213.128.0/17".into()),
        database: "bundled".into(),
        postgres_major: 16,
        local_agent: Some("0193a9b0-0000-7000-8000-000000000001".into()),
        ..InstallSettings::default()
    }
}

/// The operator's recovery key (with the verify key) and the control
/// plane's manifest signing key.
struct Keys {
    rk: RecoveryPrivateKey,
    sk: ManifestSigningKey,
}

impl std::ops::Deref for Keys {
    type Target = RecoveryPrivateKey;
    fn deref(&self) -> &RecoveryPrivateKey {
        &self.rk
    }
}

fn keys() -> Keys {
    let sk = ManifestSigningKey::generate().unwrap();
    Keys {
        rk: RecoveryPrivateKey::generate()
            .unwrap()
            .with_verify_key(sk.verify_key()),
        sk,
    }
}

/// Writes a self-backup like the control plane does; returns its ID.
async fn write_backup(
    dest: &MemoryDestination,
    key: &Keys,
    l: &Labels,
    master: &[u8; 32],
    at: OffsetDateTime,
) -> Uuid {
    write_backup_with(dest, key, Some(&key.sk), l, master, at).await
}

async fn write_backup_with(
    dest: &MemoryDestination,
    key: &Keys,
    signer: Option<&ManifestSigningKey>,
    l: &Labels,
    master: &[u8; 32],
    at: OffsetDateTime,
) -> Uuid {
    let id = Uuid::now_v7();
    let cek = Cek::generate().unwrap();
    let mut l = l.clone();
    l.recovery_key_id = key.public().key_id();
    let wraps = vec![wrap_cek(&key.public(), id, &cek).unwrap()];
    let mut w = BackupWriter::new(
        core_sb::backup_dir(id),
        ManifestMeta {
            format: 1,
            backup_id: id,
            scope: core_sb::SCOPE.into(),
            created_at: at,
            labels: l.to_map(),
        },
        cek,
        wraps,
        vec![NamedDestination {
            id: "d1".into(),
            destination: Arc::new(dest.clone()),
        }],
    );
    if let Some(sk) = signer {
        w.set_signer(sk.clone());
    }
    let pubk = key.public();
    w.insert_recovery_sealed(
        core_sb::SEALED_MASTER_KEY,
        &seal(
            &pubk,
            &core_sb::sealed_label(core_sb::SEALED_MASTER_KEY, id),
            master,
        )
        .unwrap(),
    );
    w.insert_recovery_sealed(
        core_sb::SEALED_INSTALL,
        &seal(
            &pubk,
            &core_sb::sealed_label(core_sb::SEALED_INSTALL, id),
            &serde_json::to_vec(&install()).unwrap(),
        )
        .unwrap(),
    );
    w.write_artifact(
        core_sb::ARTIFACT_POSTGRES,
        core_sb::CONTENT_TYPE_PG_DUMP,
        DUMP,
    )
    .await
    .unwrap();
    let r = w.finish().await.unwrap();
    assert!(r.outcomes.iter().all(|o| o.ok), "{:?}", r.outcomes);
    id
}

/// A recorded fix-up: backup, (previous host, new host).
type Fixup = (Uuid, Option<(String, String)>);

#[derive(Default)]
struct FakeHost {
    marker: Mutex<Option<Marker>>,
    existing: Mutex<Option<Existing>>,
    master: Mutex<Option<Vec<u8>>>,
    state: Mutex<Option<InstallState>>,
    log: Mutex<Vec<String>>,
    confirm: bool,
    typed_ok: bool,
    fail_install: Mutex<bool>,
    new_agent: String,
    fixups: Mutex<Vec<Fixup>>,
}

impl FakeHost {
    fn new() -> Self {
        Self {
            confirm: true,
            typed_ok: true,
            new_agent: "0193a9b0-0000-7000-8000-0000000000ff".into(),
            ..Self::default()
        }
    }
    fn steps(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn push(&self, s: &str) {
        self.log.lock().unwrap().push(s.to_owned());
    }
}

#[async_trait(?Send)]
impl Host for FakeHost {
    fn marker(&self) -> Result<Option<Marker>> {
        Ok(self.marker.lock().unwrap().clone())
    }
    fn save_marker(&self, m: &Marker) -> Result<()> {
        self.push(&format!("marker:{:?}", m.stage));
        *self.marker.lock().unwrap() = Some(m.clone());
        Ok(())
    }
    async fn existing(&self) -> Result<Option<Existing>> {
        Ok(self.existing.lock().unwrap().clone())
    }
    async fn remove_existing(&self, _e: &Existing) -> Result<()> {
        self.push("remove_existing");
        *self.existing.lock().unwrap() = None;
        *self.master.lock().unwrap() = None;
        Ok(())
    }
    fn master_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.master.lock().unwrap().clone().map(Zeroizing::new))
    }
    fn write_master_key(&self, key: &[u8]) -> Result<()> {
        self.push("write_master_key");
        *self.master.lock().unwrap() = Some(key.to_vec());
        Ok(())
    }
    fn write_state(&self, st: &InstallState) -> Result<()> {
        self.push("write_state");
        *self.state.lock().unwrap() = Some(st.clone());
        Ok(())
    }
    async fn install(&self, load: &dyn DatabaseLoad) -> Result<InstallState> {
        self.push("install:pull");
        load.load().await?;
        if *self.fail_install.lock().unwrap() {
            self.push("install:failed");
            return Err(Error::Invalid("step 9 failed".into()));
        }
        self.push("install:start");
        let mut st = self.state.lock().unwrap().clone().unwrap();
        st.local_agent = Some(self.new_agent.clone());
        Ok(st)
    }
    async fn fixup(
        &self,
        _prefix: &str,
        backup: Uuid,
        hosts: Option<(String, String)>,
    ) -> Result<serde_json::Value> {
        self.push("fixup");
        self.fixups.lock().unwrap().push((backup, hosts));
        Ok(serde_json::json!({"adopted": {"resources": []}}))
    }
    fn confirm(&self, _q: &str) -> Result<bool> {
        Ok(self.confirm)
    }
    fn typed(&self, _p: &str, _e: &str) -> Result<bool> {
        Ok(self.typed_ok)
    }
    fn say(&self, _l: &str) {}
}

#[derive(Default)]
struct FakeDb {
    loaded: Mutex<Vec<Vec<u8>>>,
}

#[async_trait]
impl DumpSink for FakeDb {
    async fn restore(&self, mut dump: ObjectReader) -> Result<()> {
        let mut v = Vec::new();
        dump.read_to_end(&mut v)
            .await
            .map_err(|e| Error::Invalid(e.to_string()))?;
        self.loaded.lock().unwrap().push(v);
        Ok(())
    }
}

fn binary(v: &str, schema: i64) -> Binary {
    Binary {
        version: v.parse().unwrap(),
        schema,
    }
}

fn opts() -> Options {
    Options {
        primary_ip: Some("198.51.100.9".into()),
        ..Options::default()
    }
}

#[tokio::test]
async fn restores_the_latest_backup_in_order() {
    let dest = MemoryDestination::default();
    let key = keys();
    let master = [7_u8; 32];
    let t0 = OffsetDateTime::now_utc();
    let old = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[1; 32],
        t0 - time::Duration::days(1),
    )
    .await;
    let new = write_backup(&dest, &key, &labels("0.1.0", 10), &master, t0).await;
    let host = FakeHost::new();
    let db = FakeDb::default();
    let r = restore(
        &host,
        &dest,
        "local /x",
        &key,
        &db,
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap();
    assert_eq!(r.backup_id, new);
    assert_ne!(r.backup_id, old);
    assert_eq!(r.compat, Compat::Same);
    assert_eq!(db.loaded.lock().unwrap().as_slice(), &[DUMP.to_vec()]);
    assert_eq!(host.master.lock().unwrap().as_deref(), Some(&master[..]));
    assert_eq!(
        host.steps(),
        vec![
            "write_master_key",
            "marker:Prepared",
            "write_state",
            "install:pull",
            "marker:DatabaseLoaded",
            "install:start",
            "marker:Installed",
            "fixup",
            "marker:Done",
        ]
    );
    // The new host takes over the lost one.
    assert_eq!(
        host.fixups.lock().unwrap()[0],
        (
            new,
            Some((
                "0193a9b0-0000-7000-8000-000000000001".into(),
                "0193a9b0-0000-7000-8000-0000000000ff".into()
            ))
        )
    );
    // The state is the backup's install, on this machine's address.
    let st = r.state.unwrap();
    assert_eq!(st.prefix, "kubeify");
    assert_eq!(st.host, "198.51.100.9");
    assert_eq!(st.dashboard_url, "https://198.51.100.9:8443");
    assert_eq!(st.status, Status::Installed);
    assert_eq!(st.mesh_cidr.as_deref(), Some("10.213.128.0/17"));
    assert!(st.tls.is_none() && st.firewall.is_none());

    // Running it again is a no-op.
    let again = restore(
        &host,
        &dest,
        "local /x",
        &key,
        &db,
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap();
    assert!(again.already_done);
    assert_eq!(db.loaded.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn picks_a_named_backup() {
    let dest = MemoryDestination::default();
    let key = keys();
    let t0 = OffsetDateTime::now_utc();
    let old = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[1; 32],
        t0 - time::Duration::days(1),
    )
    .await;
    write_backup(&dest, &key, &labels("0.1.0", 10), &[2; 32], t0).await;
    let host = FakeHost::new();
    let o = Options {
        backup: Some(old),
        ..opts()
    };
    let r = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 10),
    )
    .await
    .unwrap();
    assert_eq!(r.backup_id, old);
    let o = Options {
        backup: Some(Uuid::now_v7()),
        ..opts()
    };
    assert!(
        restore(
            &FakeHost::new(),
            &dest,
            "d",
            &key,
            &FakeDb::default(),
            &o,
            &binary("0.1.0", 10)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn resumes_after_a_failed_install_without_loading_twice() {
    let dest = MemoryDestination::default();
    let key = keys();
    let id = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[3; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let host = FakeHost::new();
    *host.fail_install.lock().unwrap() = true;
    let db = FakeDb::default();
    assert!(
        restore(&host, &dest, "d", &key, &db, &opts(), &binary("0.1.0", 10))
            .await
            .is_err()
    );
    assert_eq!(
        host.marker.lock().unwrap().as_ref().unwrap().stage,
        Stage::DatabaseLoaded
    );
    // The install state now exists, but it is this restore's: resume.
    *host.existing.lock().unwrap() = Some(Existing {
        what: vec!["install state".into()],
        prefix: "kubeify".into(),
        host: "198.51.100.9".into(),
    });
    *host.fail_install.lock().unwrap() = false;
    let r = restore(&host, &dest, "d", &key, &db, &opts(), &binary("0.1.0", 10))
        .await
        .unwrap();
    assert_eq!(r.backup_id, id);
    assert_eq!(
        db.loaded.lock().unwrap().len(),
        1,
        "the dump is loaded once"
    );
    assert!(!host.steps().contains(&"remove_existing".to_owned()));
}

#[tokio::test]
async fn refuses_an_existing_install_without_force_and_confirmation() {
    let dest = MemoryDestination::default();
    let key = keys();
    write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[4; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let existing = Existing {
        what: vec!["install state".into(), "database volume".into()],
        prefix: "kubeify".into(),
        host: "cp.example".into(),
    };
    let host = FakeHost::new();
    *host.existing.lock().unwrap() = Some(existing.clone());
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("--force"), "{e}");
    assert!(
        host.steps().is_empty(),
        "nothing changed: {:?}",
        host.steps()
    );

    let mut host = FakeHost::new();
    host.typed_ok = false;
    *host.existing.lock().unwrap() = Some(existing.clone());
    let o = Options {
        force: true,
        ..opts()
    };
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Error::Aborted(_)), "{e}");
    assert!(host.steps().is_empty());

    // The plan is declined: nothing removed.
    let mut host = FakeHost::new();
    host.confirm = false;
    *host.existing.lock().unwrap() = Some(existing.clone());
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Error::Aborted(_)), "{e}");
    assert!(host.steps().is_empty());

    let host = FakeHost::new();
    *host.existing.lock().unwrap() = Some(existing);
    *host.master.lock().unwrap() = Some(vec![9; 32]);
    restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 10),
    )
    .await
    .unwrap();
    // Removed only after verification and both confirmations, before
    // anything is written.
    assert_eq!(host.steps()[0], "remove_existing");
    assert_eq!(host.steps()[1], "write_master_key");
}

fn forced_over(existing: &Existing) -> (FakeHost, Options) {
    let host = FakeHost::new();
    *host.existing.lock().unwrap() = Some(existing.clone());
    *host.master.lock().unwrap() = Some(vec![9; 32]);
    (
        host,
        Options {
            force: true,
            ..opts()
        },
    )
}

/// H1: `--force` never removes the installation before the backup is
/// verified: a wrong key, a newer schema or a damaged object leave it.
#[tokio::test]
async fn force_removes_nothing_when_verification_fails() {
    let existing = Existing {
        what: vec!["install state".into()],
        prefix: "kubeify".into(),
        host: "cp.example".into(),
    };
    let key = keys();
    let dest = MemoryDestination::default();
    let id = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[4; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    // Wrong key.
    let (host, o) = forced_over(&existing);
    let e = restore(
        &host,
        &dest,
        "d",
        &keys(),
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(!host.steps().contains(&"remove_existing".to_owned()), "{e}");
    assert!(host.existing.lock().unwrap().is_some());
    assert!(host.steps().is_empty(), "{:?}", host.steps());
    // Newer schema than this binary.
    let (host, o) = forced_over(&existing);
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 9),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("schema"), "{e}");
    assert!(host.steps().is_empty(), "{:?}", host.steps());
    // A damaged object.
    let obj = format!(
        "{}/{}.kbk",
        core_sb::backup_dir(id),
        core_sb::ARTIFACT_POSTGRES
    );
    let mut raw = dest.raw(&obj).unwrap();
    raw[10] ^= 1;
    dest.set_raw(&obj, raw);
    let (host, o) = forced_over(&existing);
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &o,
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("damaged"), "{e}");
    assert!(host.steps().is_empty(), "{:?}", host.steps());
    assert!(host.existing.lock().unwrap().is_some());
}

/// DS R1 F8: an intact copy (stored checksums match) whose dump does not
/// decrypt with the backup's key is refused before `--force` removes
/// anything.
#[tokio::test]
async fn force_removes_nothing_when_the_dump_does_not_decrypt() {
    let existing = Existing {
        what: vec!["install state".into()],
        prefix: "kubeify".into(),
        host: "cp.example".into(),
    };
    let key = keys();
    let dest = MemoryDestination::default();
    let now = OffsetDateTime::now_utc();
    let a = write_backup(&dest, &key, &labels("0.1.0", 10), &[4; 32], now).await;
    let b = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[4; 32],
        now - time::Duration::hours(1),
    )
    .await;
    let obj = |id: Uuid| {
        format!(
            "{}/{}.kbk",
            core_sb::backup_dir(id),
            core_sb::ARTIFACT_POSTGRES
        )
    };
    // A's dump replaced with B's (sealed with B's key and ID); A's manifest
    // re-MAC'd and re-signed so every stored checksum matches.
    let other = dest.raw(&obj(b)).unwrap();
    dest.set_raw(&obj(a), other.clone());
    let dir = core_sb::backup_dir(a);
    let mut m = artifact::read_manifest(&dest, &dir).await.unwrap();
    let wrap = m
        .key_wraps
        .iter()
        .find(|w| w.kind == KeyWrap::RECOVERY)
        .unwrap()
        .clone();
    let cek = recovery::unwrap_cek(&key.rk, a, &wrap).unwrap();
    {
        let entry = m
            .artifacts
            .iter_mut()
            .find(|e| e.name == core_sb::ARTIFACT_POSTGRES)
            .unwrap();
        entry.stored_size = other.len() as u64;
        entry.stored_sha256 = {
            use sha2::Digest as _;
            hex::encode(sha2::Sha256::digest(&other))
        };
    }
    m.signature = None;
    m.seal(&cek).unwrap();
    m.sign(&key.sk).unwrap();
    dest.set_raw(
        &format!("{dir}/{}", artifact::MANIFEST),
        serde_json::to_vec(&m).unwrap(),
    );
    let (host, o) = forced_over(&existing);
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &Options {
            backup: Some(a),
            ..o
        },
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("does not decrypt"), "{e}");
    assert!(host.steps().is_empty(), "{:?}", host.steps());
    assert!(host.existing.lock().unwrap().is_some());
}

/// M3: a backup written by someone who knows only the recovery *public*
/// key (valid ECIES wrap, valid MAC, valid sealed payloads) is refused.
#[tokio::test]
async fn forged_backups_with_a_valid_wrap_are_refused() {
    let key = keys();
    let dest = MemoryDestination::default();
    // Unsigned.
    write_backup_with(
        &dest,
        &key,
        None,
        &labels("0.1.0", 10),
        &[1; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let host = FakeHost::new();
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("no manifest signature"), "{e}");
    assert!(host.steps().is_empty());
    // Signed by an attacker's own key.
    let dest = MemoryDestination::default();
    let evil = ManifestSigningKey::generate().unwrap();
    write_backup_with(
        &dest,
        &key,
        Some(&evil),
        &labels("0.1.0", 10),
        &[1; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let host = FakeHost::new();
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("signature"), "{e}");
    assert!(host.steps().is_empty());
    // A key text without the verify key cannot authenticate anything.
    let dest = MemoryDestination::default();
    write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[1; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let v1 = no_verify_key(&key.rk);
    let e = restore(
        &FakeHost::new(),
        &dest,
        "d",
        &v1,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("verify key"), "{e}");
}

/// The same X25519 key without the verify key (as a v1 text).
fn no_verify_key(k: &RecoveryPrivateKey) -> RecoveryPrivateKey {
    // Re-encode through a fresh v1 key with the same secret: the public
    // key must match.
    let text = k.to_string();
    use base64::Engine as _;
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_start_matches("KUBEIFY-RECOVERY-2-"))
        .unwrap();
    let secret = &body[..32];
    let mut b = secret.to_vec();
    use sha2::Digest as _;
    b.extend_from_slice(&sha2::Sha256::digest(secret)[..4]);
    let v1 = format!(
        "KUBEIFY-RECOVERY-1-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    );
    let back = RecoveryPrivateKey::parse(&v1).unwrap();
    assert_eq!(back.public(), k.public());
    assert!(back.verify_key().is_none());
    back
}

/// L2: without --backup, the newest backup that opens and verifies is
/// restored; newer broken ones are skipped (and reported).
#[tokio::test]
async fn falls_back_to_the_newest_verified_backup() {
    let key = keys();
    let dest = MemoryDestination::default();
    let t0 = OffsetDateTime::now_utc();
    let good = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[1; 32],
        t0 - time::Duration::hours(2),
    )
    .await;
    // Newer, sealed to another recovery key.
    write_backup(
        &dest,
        &keys(),
        &labels("0.1.0", 10),
        &[2; 32],
        t0 - time::Duration::hours(1),
    )
    .await;
    // Newest, damaged.
    let broken = write_backup(&dest, &key, &labels("0.1.0", 10), &[3; 32], t0).await;
    let obj = format!(
        "{}/{}.kbk",
        core_sb::backup_dir(broken),
        core_sb::ARTIFACT_POSTGRES
    );
    let mut raw = dest.raw(&obj).unwrap();
    raw[12] ^= 1;
    dest.set_raw(&obj, raw);
    let host = SayingHost::default();
    let r = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap();
    assert_eq!(r.backup_id, good);
    let said = host.said.lock().unwrap().join("\n");
    assert!(said.contains(&format!("skipped backup {broken}")), "{said}");
    assert_eq!(said.matches("skipped backup").count(), 2, "{said}");
    // --backup names one explicitly: no fallback.
    let o = Options {
        backup: Some(broken),
        ..opts()
    };
    assert!(
        restore(
            &FakeHost::new(),
            &dest,
            "d",
            &key,
            &FakeDb::default(),
            &o,
            &binary("0.1.0", 10)
        )
        .await
        .is_err()
    );
}

/// A host that records what it says (otherwise [`FakeHost`]).
#[derive(Default)]
struct SayingHost {
    inner: FakeHostWrap,
    said: Mutex<Vec<String>>,
}

struct FakeHostWrap(FakeHost);

impl Default for FakeHostWrap {
    fn default() -> Self {
        Self(FakeHost::new())
    }
}

#[async_trait(?Send)]
impl Host for SayingHost {
    fn marker(&self) -> Result<Option<Marker>> {
        self.inner.0.marker()
    }
    fn save_marker(&self, m: &Marker) -> Result<()> {
        self.inner.0.save_marker(m)
    }
    async fn existing(&self) -> Result<Option<Existing>> {
        self.inner.0.existing().await
    }
    async fn remove_existing(&self, e: &Existing) -> Result<()> {
        self.inner.0.remove_existing(e).await
    }
    fn master_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.inner.0.master_key()
    }
    fn write_master_key(&self, key: &[u8]) -> Result<()> {
        self.inner.0.write_master_key(key)
    }
    fn write_state(&self, st: &InstallState) -> Result<()> {
        self.inner.0.write_state(st)
    }
    async fn install(&self, load: &dyn DatabaseLoad) -> Result<InstallState> {
        self.inner.0.install(load).await
    }
    async fn fixup(
        &self,
        prefix: &str,
        backup: Uuid,
        hosts: Option<(String, String)>,
    ) -> Result<serde_json::Value> {
        self.inner.0.fixup(prefix, backup, hosts).await
    }
    fn confirm(&self, q: &str) -> Result<bool> {
        self.inner.0.confirm(q)
    }
    fn typed(&self, p: &str, e: &str) -> Result<bool> {
        self.inner.0.typed(p, e)
    }
    fn say(&self, l: &str) {
        self.said.lock().unwrap().push(l.to_owned());
    }
}

#[tokio::test]
async fn refuses_a_different_master_key_without_force() {
    let dest = MemoryDestination::default();
    let key = keys();
    write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[4; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let host = FakeHost::new();
    *host.master.lock().unwrap() = Some(vec![9; 32]);
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("master key"), "{e}");
}

#[tokio::test]
async fn refuses_newer_backups_and_wrong_keys() {
    let dest = MemoryDestination::default();
    let key = keys();
    write_backup(
        &dest,
        &key,
        &labels("0.2.0", 10),
        &[5; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let e = restore(
        &FakeHost::new(),
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("newer"), "{e}");

    let dest = MemoryDestination::default();
    write_backup(
        &dest,
        &key,
        &labels("0.1.0", 11),
        &[5; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let e = restore(
        &FakeHost::new(),
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("schema"), "{e}");
    // Same backup into a newer release: an upgrade.
    let r = restore(
        &FakeHost::new(),
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.3.0", 20),
    )
    .await
    .unwrap();
    assert_eq!(
        r.compat,
        Compat::Upgrade {
            from: "0.1.0".parse().unwrap()
        }
    );

    let other = keys();
    let host = FakeHost::new();
    let e = restore(
        &host,
        &dest,
        "d",
        &other,
        &FakeDb::default(),
        &opts(),
        &binary("0.3.0", 20),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("does not open"), "{e}");
    assert!(host.steps().is_empty());
}

#[tokio::test]
async fn tampering_is_detected_before_anything_changes() {
    let dest = MemoryDestination::default();
    let key = keys();
    let id = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[6; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let dir = core_sb::backup_dir(id);
    // A stored object is changed.
    let obj = format!("{dir}/{}.kbk", core_sb::ARTIFACT_POSTGRES);
    let mut raw = dest.raw(&obj).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    dest.set_raw(&obj, raw);
    let host = FakeHost::new();
    let e = restore(
        &host,
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("damaged"), "{e}");
    assert!(host.steps().is_empty());

    // The manifest's labels are changed (MAC).
    let dest = MemoryDestination::default();
    let id = write_backup(
        &dest,
        &key,
        &labels("0.1.0", 10),
        &[6; 32],
        OffsetDateTime::now_utc(),
    )
    .await;
    let mf = format!("{}/manifest.json", core_sb::backup_dir(id));
    let text = String::from_utf8(dest.raw(&mf).unwrap()).unwrap();
    dest.set_raw(&mf, text.replace("old-cp", "evil-cp").into_bytes());
    let e = restore(
        &FakeHost::new(),
        &dest,
        "d",
        &key,
        &FakeDb::default(),
        &opts(),
        &binary("0.1.0", 10),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("verification"), "{e}");
}

#[test]
fn compat_rules() {
    let l = labels("1.4.2", 100);
    assert_eq!(
        check_compat(&l, &binary("1.4.2", 100)).unwrap(),
        Compat::Same
    );
    assert!(matches!(
        check_compat(&l, &binary("1.5.0", 120)).unwrap(),
        Compat::Upgrade { .. }
    ));
    assert!(check_compat(&l, &binary("1.4.1", 100)).is_err());
    assert!(check_compat(&l, &binary("1.5.0", 99)).is_err());
    // A binary that does not know its schema only checks versions.
    assert!(check_compat(&l, &binary("1.4.2", 0)).is_ok());
    let mut bad = l;
    bad.kubeify_version = "nope".into();
    assert!(check_compat(&bad, &binary("1.4.2", 100)).is_err());
}

#[test]
fn restored_state_rules() {
    let l = labels("0.1.0", 10);
    let now = OffsetDateTime::now_utc();
    // An IP host moves to this machine's address; a name is kept.
    let st = restored_state(
        &install(),
        &l,
        &Overrides::default(),
        Some("192.0.2.1".into()),
        now,
    )
    .unwrap();
    assert_eq!(st.host, "192.0.2.1");
    let mut named = install();
    named.host = "kubeify.example".into();
    let st = restored_state(
        &named,
        &l,
        &Overrides::default(),
        Some("192.0.2.1".into()),
        now,
    )
    .unwrap();
    assert_eq!(st.host, "kubeify.example");
    let st = restored_state(
        &named,
        &l,
        &Overrides {
            host: Some("new.example".into()),
            port: Some(9443),
            registry: Some("mirror.local".into()),
            ..Overrides::default()
        },
        None,
        now,
    )
    .unwrap();
    assert_eq!(st.dashboard_url, "https://new.example:9443");
    assert_eq!(st.registry.as_deref(), Some("mirror.local"));
    // External databases need the URL.
    let mut ext = install();
    ext.database = "external".into();
    assert!(
        restored_state(
            &ext,
            &l,
            &Overrides::default(),
            Some("192.0.2.1".into()),
            now
        )
        .is_err()
    );
    let st = restored_state(
        &ext,
        &l,
        &Overrides {
            external_redacted: Some("postgres://k:***@db/k".into()),
            ..Overrides::default()
        },
        Some("192.0.2.1".into()),
        now,
    )
    .unwrap();
    assert!(matches!(st.database, DatabaseState::External { .. }));
    // Partial install settings fall back to defaults.
    let st = restored_state(
        &InstallSettings::default(),
        &l,
        &Overrides::default(),
        Some("192.0.2.1".into()),
        now,
    )
    .unwrap();
    assert_eq!(st.prefix, "kubeify");
    assert_eq!(st.port, crate::stack::DEFAULT_PORT);
    assert_eq!(st.public_url, None);
}

/// The public URL names the dashboard, not the lost machine: a restore
/// keeps it (passkeys are bound to its host), even onto another host
/// address. A broken record is refused, not silently dropped.
#[test]
fn restored_state_keeps_the_public_url() {
    let l = labels("0.1.0", 10);
    let now = OffsetDateTime::now_utc();
    let mut rec = install();
    rec.public_url = Some("https://Cloud.Example.com/".into());
    let st = restored_state(
        &rec,
        &l,
        &Overrides {
            host: Some("198.51.100.9".into()),
            ..Overrides::default()
        },
        None,
        now,
    )
    .unwrap();
    assert_eq!(st.dashboard_url, "https://198.51.100.9:8443");
    assert_eq!(st.public_url.as_deref(), Some("https://cloud.example.com"));
    let back = install_settings(&st, None);
    assert_eq!(
        back.public_url.as_deref(),
        Some("https://cloud.example.com")
    );
    rec.public_url = Some(String::new());
    let st = restored_state(&rec, &l, &Overrides::default(), None, now).unwrap();
    assert_eq!(st.public_url, None);
    rec.public_url = Some("http://cloud.example.com".into());
    assert!(restored_state(&rec, &l, &Overrides::default(), None, now).is_err());
}

#[test]
fn install_settings_roundtrip_through_state() {
    let l = labels("0.1.0", 10);
    let now = OffsetDateTime::now_utc();
    let st = restored_state(
        &install(),
        &l,
        &Overrides::default(),
        Some("203.0.113.7".into()),
        now,
    )
    .unwrap();
    let back = install_settings(&st, None);
    assert_eq!(back.prefix, "kubeify");
    assert_eq!(back.mesh, "wireguard");
    assert_eq!(back.mode, "docker");
    assert_eq!(back.mesh_cidr.as_deref(), Some("10.213.128.0/17"));
    assert_eq!(back.database, "bundled");
}

#[test]
fn marker_roundtrip() {
    let now = OffsetDateTime::now_utc();
    let m = Marker {
        backup_id: Uuid::now_v7(),
        source: "s3 https://x bucket/kb".into(),
        stage: Stage::DatabaseLoaded,
        previous_host: None,
        backup_version: "0.1.0".into(),
        started_at: now,
        updated_at: now,
    };
    let back: Marker = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
    assert_eq!(back.stage, Stage::DatabaseLoaded);
    assert!(Stage::Prepared < Stage::Done);
    assert!(unfinished_restore_message(&m).contains("kubeify restore"));
}

/// DS R1 F11: labels read from a destination are shown escaped.
#[test]
fn labels_are_shown_without_terminal_escapes() {
    assert_eq!(shown("cp-1.example"), "cp-1.example");
    let evil = "host\u{1b}]52;c;ZXZpbA==\u{7}\u{1b}[2J";
    let s = shown(evil);
    assert!(!s.chars().any(char::is_control), "{s:?}");
    assert!(s.contains("\\u{1b}"), "{s:?}");
    assert!(!shown("a\u{202e}b").contains('\u{202e}'));
    assert!(shown(&"x".repeat(500)).chars().count() <= 121);
}
