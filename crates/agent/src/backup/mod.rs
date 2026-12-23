//! Backups on the agent (Phase 7): the pipeline runs next to the data.
//!
//! ```text
//!  BackupRun      source (docker exec dump │ volume tar via helper) ──▶ kubeify_backup::BackupWriter
//!                   zstd → XChaCha20-Poly1305 frames → every destination at once → manifest
//!  BackupRestore  source destination ──▶ spool (ciphertext, 0600) ──▶ verify size + SHA-256
//!                   ──▶ verify decryption + plaintext SHA-256 ──▶ only then: target
//!                   (exec stdin │ volume via helper │ throwaway restore-test container)
//!  BackupPrune    delete backup directories (manifest first)
//!  BackupDestinationTest   write/read/delete probe, SFTP host key scan, optional listing
//!  BackupStoreConfigure    serve this server's mesh store (other agents' "mesh" destination)
//! ```
//!
//! Plaintext never touches the host disk: dumps stream from the container
//! into the encryptor, restores stream from the decryptor into the
//! container. Restores spool **ciphertext** (encrypted, 0600, removed
//! afterwards) so the backup is verified completely before anything is
//! changed.

pub mod docker_io;
pub mod kube_io;
pub mod source_cp;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kubeify_backup::artifact::{self, BackupWriter, Cek, KeyWrap, ManifestMeta, NamedDestination};
use kubeify_backup::destination::local::Local;
use kubeify_backup::destination::mesh::{MeshStore, MeshTls};
use kubeify_backup::destination::{
    self, Destination, DestinationConfig, ObjectReader, OpenContext,
};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use crate::config::Paths;
use crate::docker::{Report, RuntimeError, stage};

/// Directory (under the state directory) of the mesh store.
pub const STORE_DIR: &str = "backups";
/// Directory (under the state directory) of restore spools.
pub const SPOOL_DIR: &str = "backup-spool";
const STORE_CONFIG: &str = "backup-store.json";

/// Backup state of the agent.
#[derive(Debug)]
pub struct BackupAgent {
    paths: Paths,
    store: Mutex<Option<StoreHandle>>,
    /// Ends the store listener when the agent goes away.
    stop: CancellationToken,
}

#[derive(Debug)]
struct StoreHandle {
    listening: String,
    store: Arc<MeshStore>,
    stop: CancellationToken,
}

impl Drop for BackupAgent {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Persisted store configuration (token hashes only).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoreConfig {
    bind_address: String,
    port: u16,
    namespaces: HashMap<String, String>,
    /// Namespace → identity URIs it is served to (missing: any node).
    #[serde(default)]
    allowed: HashMap<String, Vec<String>>,
    /// Identity URIs of removed servers.
    #[serde(default)]
    revoked: Vec<String>,
}

impl StoreConfig {
    fn access(&self) -> kubeify_backup::destination::mesh::StoreAccess {
        kubeify_backup::destination::mesh::StoreAccess {
            tokens: self.namespaces.clone(),
            allowed: self
                .allowed
                .iter()
                .map(|(ns, uris)| (ns.clone(), uris.iter().cloned().collect()))
                .collect(),
            revoked: self.revoked.iter().cloned().collect(),
        }
    }
}

/// The node identity as the mesh store and clients use it.
fn mesh_tls_of(paths: &Paths) -> Option<MeshTls> {
    let id = crate::identity::Identity::load(paths).ok()?;
    Some(MeshTls {
        ca: id.ca.iter().map(|c| c.as_ref().to_vec()).collect(),
        chain: id.chain.iter().map(|c| c.as_ref().to_vec()).collect(),
        key: zeroize::Zeroizing::new(id.key_der.clone()),
    })
}

impl BackupAgent {
    /// Backup state using the agent's paths; resumes a configured store.
    #[must_use]
    pub fn new(paths: Paths) -> Arc<Self> {
        let me = Arc::new(Self {
            paths,
            store: Mutex::new(None),
            stop: CancellationToken::new(),
        });
        let path = me.paths.state_dir.join(STORE_CONFIG);
        if let Ok(raw) = std::fs::read(&path)
            && let Ok(cfg) = serde_json::from_slice::<StoreConfig>(&raw)
            && !cfg.bind_address.is_empty()
        {
            let m = me.clone();
            tokio::spawn(async move {
                if let Err(e) = m.apply_store(&cfg).await {
                    tracing::warn!(error = %e.message, "cannot resume the mesh backup store");
                }
            });
        }
        me
    }

    fn mesh_tls(&self) -> Option<MeshTls> {
        mesh_tls_of(&self.paths)
    }

    fn context(&self, allow_private: bool) -> OpenContext {
        OpenContext {
            allow_private_endpoints: allow_private,
            mesh_tls: self.mesh_tls(),
            read_only: false,
            // The agent runs on the host: `local_addresses` sees its own
            // addresses.
            refused_networks: Vec::new(),
        }
    }

    async fn open(
        &self,
        spec: &pb::BackupDestinationSpec,
    ) -> Result<Box<dyn Destination>, RuntimeError> {
        let cfg: DestinationConfig = serde_json::from_str(&spec.config_json).map_err(|_| {
            RuntimeError::new("invalid_command", "malformed destination configuration")
        })?;
        destination::open(&cfg, &self.context(spec.allow_private_endpoints))
            .await
            .map_err(|e| RuntimeError::new("destination_failed", e.to_string()))
    }

    async fn apply_store(&self, cfg: &StoreConfig) -> Result<pb::BackupStoreStatus, RuntimeError> {
        let addr = store_listen_address(cfg)?;
        // Same listener: only the namespaces change.
        {
            let cur = self
                .store
                .lock()
                .map_err(|_| RuntimeError::new("internal", "store state"))?;
            if let Some(h) = cur.as_ref()
                && h.listening == addr
            {
                h.store.set_access(cfg.access());
                return Ok(pb::BackupStoreStatus {
                    listening: addr,
                    namespaces: h.store.namespaces(),
                });
            }
        }
        // Stop the old listener.
        if let Ok(mut cur) = self.store.lock()
            && let Some(h) = cur.take()
        {
            h.stop.cancel();
        }
        if addr.is_empty() {
            return Ok(pb::BackupStoreStatus::default());
        }
        if self.mesh_tls().is_none() {
            return Err(RuntimeError::new(
                "identity_missing",
                "Kubeify couldn’t load this server’s identity.",
            ));
        }
        // The certificate is re-read as it is renewed (every ~14 days),
        // without restarting the listener.
        let paths = self.paths.clone();
        let server_tls =
            kubeify_backup::destination::mesh::server_tls_reloading(Arc::new(move || {
                mesh_tls_of(&paths)
            }))
            .map_err(|e| RuntimeError::new("store_failed", e.to_string()))?;
        let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| {
            RuntimeError::new("store_failed", format!("cannot listen on {addr}: {e}"))
        })?;
        let listening = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| addr.clone());
        let store = Arc::new(MeshStore::new(self.paths.state_dir.join(STORE_DIR)));
        store.set_access(cfg.access());
        let stop = self.stop.child_token();
        let s2 = stop.clone();
        tokio::spawn(
            store
                .clone()
                .serve(listener, Arc::new(server_tls), async move {
                    s2.cancelled().await
                }),
        );
        let status = pb::BackupStoreStatus {
            listening: listening.clone(),
            namespaces: store.namespaces(),
        };
        if let Ok(mut cur) = self.store.lock() {
            *cur = Some(StoreHandle {
                listening,
                store,
                stop,
            });
        }
        Ok(status)
    }

    /// `BackupStoreConfigure`.
    pub async fn configure_store(
        &self,
        c: &pb::BackupStoreConfigure,
    ) -> Result<pb::BackupStoreStatus, RuntimeError> {
        for ns in c.namespaces.keys() {
            if !kubeify_backup::destination::mesh::valid_namespace(ns) {
                return Err(RuntimeError::new("invalid_command", "namespace"));
            }
        }
        let cfg = StoreConfig {
            bind_address: c.bind_address.clone(),
            port: u16::try_from(c.port).unwrap_or(kubeify_backup::destination::mesh::DEFAULT_PORT),
            namespaces: c.namespaces.clone(),
            allowed: c
                .allowed
                .iter()
                .map(|(ns, ids)| (ns.clone(), ids.uris.clone()))
                .collect(),
            revoked: c.revoked.clone(),
        };
        let status = self.apply_store(&cfg).await?;
        let path = self.paths.state_dir.join(STORE_CONFIG);
        let raw = serde_json::to_vec(&cfg).unwrap_or_default();
        if let Err(e) = write_private(&path, &raw) {
            tracing::warn!(error = %e, "cannot persist the backup store configuration");
        }
        Ok(status)
    }

    /// `BackupRun`.
    pub async fn run(
        &self,
        docker: &bollard::Docker,
        cmd: &pb::BackupRun,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> Result<pb::BackupRunResult, RuntimeError> {
        let backup_id: uuid::Uuid = cmd
            .backup_id
            .parse()
            .map_err(|_| RuntimeError::new("invalid_command", "backup_id"))?;
        let cek = Cek::from_slice(&cmd.cek)
            .ok_or_else(|| RuntimeError::new("invalid_command", "content key"))?;
        let wraps: Vec<KeyWrap> = serde_json::from_str(&cmd.key_wraps_json)
            .map_err(|_| RuntimeError::new("invalid_command", "key wraps"))?;
        if !destination::valid_key(&cmd.dir) {
            return Err(RuntimeError::new("invalid_command", "backup directory"));
        }
        let created_at = cmd
            .created_at
            .as_ref()
            .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t.seconds).ok())
            .unwrap_or_else(time::OffsetDateTime::now_utc);

        stage(
            report,
            2,
            "destinations",
            "Connecting to backup destinations",
        );
        let mut opened = Vec::new();
        let mut open_failures = Vec::new();
        for spec in &cmd.destinations {
            match self.open(spec).await {
                Ok(d) => opened.push(NamedDestination {
                    id: spec.id.clone(),
                    destination: Arc::from(d),
                }),
                Err(e) => {
                    report.log(
                        pb::log_chunk::Stream::System,
                        &format!("Destination {}: {}", spec.id, e.message),
                    );
                    open_failures.push(pb::BackupDestinationOutcome {
                        id: spec.id.clone(),
                        ok: false,
                        error: e.message,
                        stored_bytes: 0,
                    });
                }
            }
        }
        if opened.is_empty() {
            return Err(RuntimeError::new(
                "backup_destinations_failed",
                format!(
                    "Kubeify couldn’t reach any backup destination. Details: {}",
                    open_failures
                        .iter()
                        .map(|o| format!("{}: {}", o.id, o.error))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            ));
        }
        let meta = ManifestMeta {
            format: artifact::FORMAT,
            backup_id,
            scope: cmd.scope.clone(),
            created_at,
            labels: cmd
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<_, _>>(),
        };
        let mut writer = BackupWriter::new(cmd.dir.clone(), meta, cek, wraps, opened);
        for (name, sealed) in &cmd.recovery_sealed {
            writer.insert_recovery_sealed(name, sealed);
        }
        // Self-backups are signed (disaster recovery checks the signature
        // with the verify key that came with the recovery key).
        if !cmd.manifest_signing_key.is_empty() {
            let key =
                kubeify_backup::recovery::ManifestSigningKey::from_slice(&cmd.manifest_signing_key)
                    .map_err(|_| RuntimeError::new("invalid_command", "manifest signing key"))?;
            writer.set_signer(key);
        } else if cmd.scope == kubeify_core::selfbackup::SCOPE {
            return Err(RuntimeError::new(
                "invalid_command",
                "Kubeify needs a signing key to protect the list of backup files.",
            ));
        }
        let total = cmd.artifacts.len().max(1);
        for (i, a) in cmd.artifacts.iter().enumerate() {
            let pct = 5 + u32::try_from(i * 85 / total).unwrap_or(0);
            stage(report, pct, "artifact", &a.name);
            let mut helper = None;
            let source: Result<ObjectReader, RuntimeError> = match &a.source {
                Some(pb::backup_artifact_source::Source::Exec(e)) => {
                    match docker_io::resolve_container(docker, &e.container, &e.resource_id).await {
                        Ok(c) => docker_io::exec_stdout(docker, &c, e.command.clone()).await,
                        Err(err) => Err(err),
                    }
                }
                Some(pb::backup_artifact_source::Source::Volume(v)) => {
                    match volume_source(docker, v).await {
                        Ok((h, r)) => {
                            helper = Some(h);
                            Ok(r)
                        }
                        Err(e) => Err(e),
                    }
                }
                Some(pb::backup_artifact_source::Source::KubeExec(k)) => {
                    match k.cluster.as_ref().map(kube_io::client) {
                        Some(Ok(client)) => {
                            kube_io::exec_stdout(
                                &client,
                                &k.namespace,
                                &k.pod,
                                &k.container,
                                k.command.clone(),
                            )
                            .await
                        }
                        Some(Err(e)) => Err(e),
                        None => Err(RuntimeError::new("invalid_command", "cluster endpoint")),
                    }
                }
                Some(pb::backup_artifact_source::Source::ControlPlaneDatabase(c)) => {
                    source_cp::control_plane_database_source(docker, c)
                        .await
                        .map(|(r, _)| r)
                        .map_err(|m| RuntimeError::new("backup_source_failed", m))
                }
                None => Err(RuntimeError::new("invalid_command", "artifact source")),
            };
            let source = match source {
                Ok(s) => s,
                Err(e) => {
                    writer.abort().await;
                    return Err(e);
                }
            };
            let written = tokio::select! {
                r = writer.write_artifact(&a.name, &a.content_type, source) => r,
                () = cancel.cancelled() => {
                    if let Some(h) = &helper {
                        h.remove().await;
                    }
                    writer.abort().await;
                    return Err(RuntimeError::new("cancelled", "Cancelled the backup."));
                }
            };
            if let Some(h) = &helper {
                h.remove().await;
            }
            match written {
                Ok(entry) => report.log(
                    pb::log_chunk::Stream::System,
                    &format!(
                        "{}: {} bytes before storage, {} stored (fingerprint: SHA-256 {}).",
                        entry.name, entry.plaintext_size, entry.stored_size, entry.stored_sha256
                    ),
                ),
                Err(e) => {
                    writer.abort().await;
                    return Err(RuntimeError::new("backup_failed", e.to_string()));
                }
            }
        }
        stage(report, 95, "manifest", "Saving the list of backup files");
        let rep = writer
            .finish()
            .await
            .map_err(|e| RuntimeError::new("backup_failed", e.to_string()))?;
        let mut destinations: Vec<pb::BackupDestinationOutcome> = rep
            .outcomes
            .iter()
            .map(|o| pb::BackupDestinationOutcome {
                id: o.id.clone(),
                ok: o.ok,
                error: o.error.clone(),
                stored_bytes: o.stored_bytes,
            })
            .collect();
        destinations.extend(open_failures);
        if !destinations.iter().any(|d| d.ok) {
            return Err(RuntimeError::new(
                "backup_destinations_failed",
                format!(
                    "Kubeify couldn’t save the backup to any backup destination. Details: {}",
                    destinations
                        .iter()
                        .map(|o| format!("{}: {}", o.id, o.error))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            ));
        }
        Ok(pb::BackupRunResult {
            manifest_json: serde_json::to_string(&rep.manifest).unwrap_or_default(),
            destinations,
            plaintext_size: rep.manifest.plaintext_size(),
            stored_size: rep.manifest.stored_size(),
        })
    }

    /// `BackupRestore`.
    pub async fn restore(
        &self,
        docker: Option<&bollard::Docker>,
        cmd: &pb::BackupRestore,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> Result<pb::BackupRestoreResult, RuntimeError> {
        let backup_id: uuid::Uuid = cmd
            .backup_id
            .parse()
            .map_err(|_| RuntimeError::new("invalid_command", "backup_id"))?;
        let cek = Cek::from_slice(&cmd.cek)
            .ok_or_else(|| RuntimeError::new("invalid_command", "content key"))?;
        let spec = cmd
            .source
            .as_ref()
            .ok_or_else(|| RuntimeError::new("invalid_command", "source destination"))?;
        if !destination::valid_key(&cmd.dir) {
            return Err(RuntimeError::new("invalid_command", "backup directory"));
        }
        stage(report, 2, "manifest", "Reading the list of backup files");
        let src = self.open(spec).await?;
        let manifest = artifact::read_manifest(src.as_ref(), &cmd.dir)
            .await
            .map_err(|e| RuntimeError::new("restore_verify_failed", e.to_string()))?;
        manifest
            .verify(&cek)
            .map_err(|e| RuntimeError::new("restore_verify_failed", e.to_string()))?;
        if manifest.meta.backup_id != backup_id {
            return Err(RuntimeError::new(
                "restore_verify_failed",
                "This file list belongs to a different backup.",
            ));
        }
        if !cmd.expected_manifest_mac.is_empty() && manifest.mac != cmd.expected_manifest_mac {
            return Err(RuntimeError::new(
                "restore_verify_failed",
                "The list of backup files has changed since Kubeify made the backup.",
            ));
        }
        let mut wanted = Vec::new();
        for a in &cmd.artifacts {
            let entry = manifest
                .artifacts
                .iter()
                .find(|e| e.name == a.name)
                .ok_or_else(|| {
                    RuntimeError::new(
                        "restore_verify_failed",
                        format!("The backup doesn’t include the file {}.", a.name),
                    )
                })?
                .clone();
            wanted.push((a, entry));
        }
        if cmd.verify_only && wanted.is_empty() {
            for e in &manifest.artifacts {
                wanted.push((&EMPTY_TARGET, e.clone()));
            }
        }

        // Spool the ciphertext and verify everything before touching a target.
        let spool_root = self
            .paths
            .state_dir
            .join(SPOOL_DIR)
            .join(uuid::Uuid::now_v7().simple().to_string());
        create_private_dir(&spool_root)?;
        let spool = Local::at(spool_root.clone());
        let result = async {
            for (i, (_, entry)) in wanted.iter().enumerate() {
                let pct = 5 + u32::try_from(i * 40 / wanted.len().max(1)).unwrap_or(0);
                stage(report, pct, "download", &entry.name);
                let key = format!("{}/{}", cmd.dir, entry.object);
                let body = src
                    .get(&key)
                    .await
                    .map_err(|e| RuntimeError::new("restore_download_failed", e.to_string()))?;
                tokio::select! {
                    r = spool.put(&key, body) => {
                        r.map_err(|e| RuntimeError::new("restore_download_failed", e.to_string()))?;
                    }
                    () = cancel.cancelled() => {
                        return Err(RuntimeError::new("cancelled", "Cancelled the restore."));
                    }
                }
                stage(report, pct + 2, "verify", &entry.name);
                artifact::verify_artifact(&spool, &cmd.dir, entry, backup_id, &cek)
                    .await
                    .map_err(|e| RuntimeError::new("restore_verify_failed", e.to_string()))?;
                report.log(
                    pb::log_chunk::Stream::System,
                    &format!(
                        "{}: Kubeify checked {} stored bytes (fingerprint: SHA-256 {}) and decrypted {} bytes.",
                        entry.name, entry.stored_size, entry.stored_sha256, entry.plaintext_size
                    ),
                );
            }
            let mut out = pb::BackupRestoreResult::default();
            if cmd.verify_only {
                for (_, e) in &wanted {
                    out.artifacts.push(pb::BackupRestoreOutcome {
                        name: e.name.clone(),
                        bytes: e.plaintext_size,
                        ..Default::default()
                    });
                }
                return Ok(out);
            }
            // Cancellation takes effect until the target is touched. Once a
            // write started it finishes: dropping it half-way would leave
            // the target half-written, its helper behind and its containers
            // stopped. The latch comes first so the command wrapper never
            // drops a restore between this check and the write (DS 7–8 N2).
            report.write_started();
            if cancel.is_cancelled() {
                return Err(RuntimeError::new("cancelled", "Cancelled the restore."));
            }
            for (i, (target, entry)) in wanted.iter().enumerate() {
                let pct = 50 + u32::try_from(i * 45 / wanted.len().max(1)).unwrap_or(0);
                stage(report, pct, "restore", &entry.name);
                let reader = artifact::open_artifact(&spool, &cmd.dir, entry, backup_id, &cek)
                    .await
                    .map_err(|e| RuntimeError::new("restore_failed", e.to_string()))?;
                let outcome = restore_into(docker, target, reader).await?;
                out.artifacts.push(pb::BackupRestoreOutcome {
                    name: entry.name.clone(),
                    ..outcome
                });
            }
            Ok(out)
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&spool_root).await;
        result
    }

    /// `BackupPrune`.
    pub async fn prune(
        &self,
        cmd: &pb::BackupPrune,
    ) -> Result<pb::BackupPruneResult, RuntimeError> {
        let spec = cmd
            .destination
            .as_ref()
            .ok_or_else(|| RuntimeError::new("invalid_command", "destination"))?;
        let dest = self.open(spec).await?;
        let mut out = pb::BackupPruneResult::default();
        for dir in &cmd.dirs {
            if !(dir.starts_with("workloads/") || dir.starts_with("self/")) {
                out.errors
                    .insert(dir.clone(), "not a backup directory".into());
                continue;
            }
            match artifact::delete_backup(dest.as_ref(), dir).await {
                Ok(()) => out.deleted.push(dir.clone()),
                Err(e) => {
                    out.errors.insert(dir.clone(), e.to_string());
                }
            }
        }
        Ok(out)
    }

    /// `BackupDestinationTest`.
    pub async fn test(
        &self,
        cmd: &pb::BackupDestinationTest,
    ) -> Result<pb::BackupDestinationTestResult, RuntimeError> {
        let spec = cmd
            .destination
            .as_ref()
            .ok_or_else(|| RuntimeError::new("invalid_command", "destination"))?;
        let cfg: DestinationConfig = serde_json::from_str(&spec.config_json).map_err(|_| {
            RuntimeError::new("invalid_command", "malformed destination configuration")
        })?;
        let ctx = self.context(spec.allow_private_endpoints);
        let mut out = pb::BackupDestinationTestResult::default();
        match destination::test_connection(&cfg, &ctx).await {
            Ok(r) => {
                out.ok = r.ok;
                out.message = r.message;
                out.observed_host_key = r.observed_host_key.unwrap_or_default();
                out.observed_host_key_fingerprint =
                    r.observed_host_key_fingerprint.unwrap_or_default();
                out.latency_ms = r.latency_ms;
            }
            Err(e) => {
                out.ok = false;
                out.message = e.to_string();
                return Ok(out);
            }
        }
        if out.ok
            && !cmd.list_prefix.is_empty()
            && let Ok(d) = destination::open(&cfg, &ctx).await
            && let Ok(list) = artifact::list_backups(d.as_ref(), &cmd.list_prefix).await
        {
            out.manifests_json = list
                .into_iter()
                .take(1000)
                .filter_map(|(_, m)| serde_json::to_string(&m).ok())
                .collect();
        }
        Ok(out)
    }
}

static EMPTY_TARGET: pb::BackupRestoreArtifact = pb::BackupRestoreArtifact {
    name: String::new(),
    target: None,
};

fn create_private_dir(p: &std::path::Path) -> Result<(), RuntimeError> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p)
        .map_err(|e| RuntimeError::new("restore_failed", format!("spool directory: {e}")))
}

fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let tmp = path.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

/// A volume archive: a read-only helper container runs `tar` on the
/// volume. Crash-consistent (the workload keeps writing meanwhile).
async fn volume_source(
    docker: &bollard::Docker,
    v: &pb::BackupVolumeSource,
) -> Result<(docker_io::Owned, ObjectReader), RuntimeError> {
    docker_io::check_volume(docker, &v.volume, &v.resource_id).await?;
    let h = docker_io::helper(docker, &v.helper_image, &v.volume, &v.resource_id, false).await?;
    match docker_io::exec_stdout(
        docker,
        &h.name,
        vec![
            "tar".into(),
            "-C".into(),
            "/v".into(),
            "-cf".into(),
            "-".into(),
            ".".into(),
        ],
    )
    .await
    {
        Ok(r) => Ok((h, r)),
        Err(e) => {
            h.remove().await;
            Err(e)
        }
    }
}

fn check_rel(p: &str) -> Result<String, RuntimeError> {
    kubeify_core::ops::files::normalize_path(p)
        .ok()
        .filter(|r| !r.is_empty())
        .ok_or_else(|| RuntimeError::new("invalid_command", format!("path {p:?}")))
}

async fn restore_into(
    docker: Option<&bollard::Docker>,
    target: &pb::BackupRestoreArtifact,
    reader: ObjectReader,
) -> Result<pb::BackupRestoreOutcome, RuntimeError> {
    use pb::backup_restore_artifact::Target;
    // Kubernetes targets need no local Docker.
    match &target.target {
        Some(Target::KubeExec(k)) => return kube_exec_restore(k, reader).await,
        Some(Target::KubeScratch(s)) => return kube_scratch_restore(s, reader).await,
        _ => {}
    }
    let docker = docker.ok_or_else(|| {
        RuntimeError::new(
            "docker_unavailable",
            "Docker is unavailable on this server. Check that it’s running.",
        )
    })?;
    match &target.target {
        Some(Target::Exec(e)) => {
            let c = docker_io::resolve_container(docker, &e.container, &e.resource_id).await?;
            let env = (!e.env.is_empty()).then(|| e.env.clone());
            let r = docker_io::exec_stdin(docker, &c, e.command.clone(), env, reader).await?;
            if r.exit_code != 0 {
                return Err(RuntimeError::new(
                    "restore_failed",
                    format!(
                        "The restore failed (code {}). Details: {}",
                        r.exit_code,
                        tail(&r.output)
                    ),
                ));
            }
            Ok(pb::BackupRestoreOutcome {
                bytes: r.bytes,
                exit_code: r.exit_code,
                ..Default::default()
            })
        }
        Some(Target::Volume(v)) => {
            docker_io::check_volume(docker, &v.volume, &v.resource_id).await?;
            let stopped = if v.stop_containers {
                docker_io::stop_resource(docker, &v.resource_id).await?
            } else {
                Vec::new()
            };
            let res = async {
                let h = docker_io::helper(docker, &v.helper_image, &v.volume, &v.resource_id, true)
                    .await?;
                let res = volume_restore(docker, &h.name, v, reader).await;
                h.remove().await;
                res
            }
            .await;
            // Start what was running, whatever happened.
            let started = docker_io::start_containers(docker, &stopped).await;
            let out = res?;
            started?;
            Ok(out)
        }
        Some(Target::Scratch(s)) => scratch_restore(docker, s, reader).await,
        Some(Target::KubeExec(_) | Target::KubeScratch(_)) | None => {
            Err(RuntimeError::new("invalid_command", "restore target"))
        }
    }
}

fn kube_client(c: Option<&pb::KubeEndpoint>) -> Result<kube::Client, RuntimeError> {
    kube_io::client(c.ok_or_else(|| RuntimeError::new("invalid_command", "cluster endpoint"))?)
}

/// Kubernetes mode: the artifact into a command in a pod (the database's
/// restore tool, or a helper pod writing the claim).
async fn kube_exec_restore(
    k: &pb::BackupKubeExecTarget,
    reader: ObjectReader,
) -> Result<pb::BackupRestoreOutcome, RuntimeError> {
    let client = kube_client(k.cluster.as_ref())?;
    let r = kube_io::exec_stdin(
        &client,
        &k.namespace,
        &k.pod,
        &k.container,
        k.command.clone(),
        reader,
    )
    .await?;
    if r.exit_code != 0 {
        return Err(RuntimeError::new(
            "restore_failed",
            format!(
                "The restore failed (code {}). Details: {}",
                r.exit_code,
                tail(&r.output)
            ),
        ));
    }
    Ok(pb::BackupRestoreOutcome {
        bytes: r.bytes,
        exit_code: 0,
        ..Default::default()
    })
}

/// Kubernetes mode restore test: seed (optional), wait for the engine,
/// restore, verify — in the throwaway pod the control plane created (and
/// deletes, with its namespace, afterwards).
async fn kube_scratch_restore(
    s: &pb::BackupKubeScratchTarget,
    reader: ObjectReader,
) -> Result<pb::BackupRestoreOutcome, RuntimeError> {
    let client = kube_client(s.cluster.as_ref())?;
    let (ns, pod) = (s.namespace.as_str(), s.pod.as_str());
    let timeout = Duration::from_secs(u64::from(s.timeout_seconds.clamp(30, 3600)));
    let deadline = tokio::time::Instant::now() + timeout;
    let mut reader = Some(reader);
    let mut bytes = 0;
    if !s.seed_container.is_empty() && !s.seed.is_empty() {
        let rd = reader
            .take()
            .ok_or_else(|| RuntimeError::new("internal", "no data"))?;
        let r =
            kube_io::exec_stdin(&client, ns, pod, &s.seed_container, s.seed.clone(), rd).await?;
        if r.exit_code != 0 {
            return Err(RuntimeError::new(
                "restore_test_failed",
                format!(
                    "Kubeify couldn’t load the starting data. Details: {}",
                    tail(&r.output)
                ),
            ));
        }
        bytes = r.bytes;
    }
    // Wait for the engine (the container may not exist yet while the seed
    // init container finishes).
    while !s.ready.is_empty() {
        let last = match kube_io::exec_output(
            &client,
            ns,
            pod,
            &s.container,
            s.ready.clone(),
            Duration::from_secs(20),
        )
        .await
        {
            Ok((0, _)) => break,
            Ok((_, out)) => out,
            Err(e) => e.message,
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(RuntimeError::new(
                "restore_test_failed",
                format!(
                    "The temporary database didn’t become ready. Details: {}",
                    tail(&last)
                ),
            ));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    if !s.restore.is_empty()
        && let Some(rd) = reader.take()
    {
        let r = kube_io::exec_stdin(&client, ns, pod, &s.container, s.restore.clone(), rd).await?;
        if r.exit_code != 0 {
            return Err(RuntimeError::new(
                "restore_test_failed",
                format!(
                    "The restore failed (code {}). Details: {}",
                    r.exit_code,
                    tail(&r.output)
                ),
            ));
        }
        bytes = r.bytes;
    }
    let (code, out) = if s.verify.is_empty() {
        (0, String::new())
    } else {
        kube_io::exec_output(
            &client,
            ns,
            pod,
            &s.container,
            s.verify.clone(),
            Duration::from_secs(120),
        )
        .await?
    };
    Ok(pb::BackupRestoreOutcome {
        name: String::new(),
        bytes,
        verify_output: out,
        exit_code: code,
    })
}

async fn volume_restore(
    docker: &bollard::Docker,
    helper: &str,
    v: &pb::BackupVolumeTarget,
    reader: ObjectReader,
) -> Result<pb::BackupRestoreOutcome, RuntimeError> {
    let (script, args): (&str, Vec<String>) = match v.mode.as_str() {
        "tar" => (
            "cd /v && find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + && tar -xf - -C /v",
            Vec::new(),
        ),
        "file" => {
            let path = check_rel(&v.path)?;
            let mut args = vec![path];
            for r in &v.remove {
                args.push(check_rel(r)?);
            }
            (
                "set -e; cd /v; target=$1; shift; for r in \"$@\"; do rm -rf -- \"$r\"; done; \
                 cat > \"$target.kubeify-restore\"; mv -f \"$target.kubeify-restore\" \"$target\"",
                args,
            )
        }
        "script" if !v.script.is_empty() => (v.script.as_str(), Vec::new()),
        _ => return Err(RuntimeError::new("invalid_command", "volume restore mode")),
    };
    let mut cmd = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "sh".to_owned(),
    ];
    cmd.extend(args);
    let r = docker_io::exec_stdin(docker, helper, cmd, None, reader).await?;
    if r.exit_code != 0 {
        return Err(RuntimeError::new(
            "restore_failed",
            format!(
                "Kubeify couldn’t restore the files to storage (code {}). Details: {}",
                r.exit_code,
                tail(&r.output)
            ),
        ));
    }
    Ok(pb::BackupRestoreOutcome {
        bytes: r.bytes,
        exit_code: 0,
        ..Default::default()
    })
}

/// Restore test: throwaway volume + container, restore, verify, remove.
async fn scratch_restore(
    docker: &bollard::Docker,
    s: &pb::BackupScratchTarget,
    reader: ObjectReader,
) -> Result<pb::BackupRestoreOutcome, RuntimeError> {
    let labels: HashMap<String, String> = s.labels.clone().into_iter().collect();
    let volume = format!("{}-data", s.name);
    docker_io::scratch_volume(docker, &volume, &labels).await?;
    let mut container = None;
    let res = async {
        let mut bytes = 0;
        let mut reader = Some(reader);
        if !s.data_file.is_empty() {
            let rel = check_rel(&s.data_file)?;
            let resource = labels
                .get(kubeify_core::deploy::naming::LABEL_RESOURCE)
                .cloned()
                .unwrap_or_default();
            let h = docker_io::helper(docker, &s.helper_image, &volume, &resource, true).await?;
            let r = match reader.take() {
                Some(rd) => {
                    docker_io::exec_stdin(
                        docker,
                        &h.name,
                        vec![
                            "sh".into(),
                            "-c".into(),
                            "cat > \"/v/$1\" && chmod 0644 \"/v/$1\"".into(),
                            "sh".into(),
                            rel,
                        ],
                        None,
                        rd,
                    )
                    .await
                }
                None => Err(RuntimeError::new("internal", "no data")),
            };
            h.remove().await;
            let r = r?;
            if r.exit_code != 0 {
                return Err(RuntimeError::new(
                    "restore_test_failed",
                    format!(
                        "Kubeify couldn’t load the starting data file. Details: {}",
                        tail(&r.output)
                    ),
                ));
            }
            bytes = r.bytes;
        }
        let c = docker_io::scratch_container(docker, s, &volume, &labels).await?;
        let name = c.name.clone();
        container = Some(c);
        let timeout = Duration::from_secs(u64::from(s.timeout_seconds.clamp(30, 3600)));
        let deadline = tokio::time::Instant::now() + timeout;
        // Wait for the engine.
        while !s.ready.is_empty() {
            let last = match docker_io::exec_output(
                docker,
                &name,
                s.ready.clone(),
                Duration::from_secs(20),
            )
            .await
            {
                Ok((0, _)) => break,
                Ok((_, out)) => out,
                Err(e) => e.message,
            };
            if tokio::time::Instant::now() >= deadline {
                return Err(RuntimeError::new(
                    "restore_test_failed",
                    format!(
                        "The temporary database didn’t become ready. Details: {}",
                        tail(&last)
                    ),
                ));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !s.restore.is_empty()
            && let Some(rd) = reader.take()
        {
            let r = docker_io::exec_stdin(docker, &name, s.restore.clone(), None, rd).await?;
            if r.exit_code != 0 {
                return Err(RuntimeError::new(
                    "restore_test_failed",
                    format!(
                        "The restore failed (code {}). Details: {}",
                        r.exit_code,
                        tail(&r.output)
                    ),
                ));
            }
            bytes = r.bytes;
        }
        let (code, out) = if s.verify.is_empty() {
            (0, String::new())
        } else {
            docker_io::exec_output(docker, &name, s.verify.clone(), Duration::from_secs(120))
                .await?
        };
        Ok(pb::BackupRestoreOutcome {
            name: String::new(),
            bytes,
            verify_output: out,
            exit_code: code,
        })
    }
    .await;
    if let Some(c) = container {
        c.remove().await;
    }
    docker_io::remove_volume(docker, &volume).await;
    res
}

fn tail(s: &str) -> String {
    let t = s.trim();
    let start = t.len().saturating_sub(800);
    let mut i = start;
    while i < t.len() && !t.is_char_boundary(i) {
        i += 1;
    }
    t[i..].to_owned()
}

/// Reads an object fully (small objects).
pub async fn read_small(mut r: ObjectReader, max: u64) -> std::io::Result<Vec<u8>> {
    let mut v = Vec::new();
    (&mut r).take(max).read_to_end(&mut v).await?;
    Ok(v)
}

/// The store directory under `state_dir` (documented path).
#[must_use]
pub fn store_dir(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join(STORE_DIR)
}

/// Where the backup store listens: the mesh address the control plane
/// sends, never every address (`0.0.0.0`/`::`), like the registry.
/// Empty: no store.
fn store_listen_address(cfg: &StoreConfig) -> Result<String, RuntimeError> {
    if cfg.bind_address.is_empty() {
        return Ok(String::new());
    }
    let ip: std::net::IpAddr = cfg
        .bind_address
        .parse()
        .map_err(|_| RuntimeError::new("invalid_command", "bind address"))?;
    if ip.is_unspecified() {
        return Err(RuntimeError::new(
            "invalid_command",
            "Choose a specific address for backup storage. Kubeify won’t make it available on all addresses.",
        ));
    }
    Ok(std::net::SocketAddr::new(ip, cfg.port).to_string())
}

#[cfg(test)]
mod store_bind_tests {
    use super::*;

    /// Sec review B #6: never on every address.
    #[test]
    fn store_never_binds_every_address() {
        let cfg = |bind: &str| StoreConfig {
            bind_address: bind.into(),
            port: 8449,
            ..Default::default()
        };
        assert!(store_listen_address(&cfg("0.0.0.0")).is_err());
        assert!(store_listen_address(&cfg("::")).is_err());
        assert_eq!(
            store_listen_address(&cfg("10.213.128.4")).unwrap(),
            "10.213.128.4:8449"
        );
        assert_eq!(store_listen_address(&cfg("")).unwrap(), "");
    }
}
