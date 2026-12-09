//! Where a self-backup's bytes are produced and stored.
//!
//! [`Pipeline`] is the seam between the self-backup bookkeeping (this
//! module's parent) and the shared backup pipeline. Production uses
//! [`AgentPipeline`]: the control-plane host's agent runs `pg_dump`
//! (source `BackupControlPlaneDatabase`), streams it through the artifact
//! layer and uploads it to every destination (`crate::backup::run`, the
//! workload half's agent runner). Tests use an in-process pipeline.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use kubeify_backup::artifact::{Cek, KeyWrap};
use kubeify_core::selfbackup as core_sb;
use kubeify_core::{Error, SecretString, ServerId};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::state::AppState;

/// Where the control-plane database is dumped from.
#[derive(Clone)]
pub enum DatabaseSource {
    /// The stack's Postgres container on the control-plane host
    /// (`pg_dump` runs inside it over the local socket).
    Bundled {
        /// Container name (`<prefix>-postgres`).
        container: String,
        /// Database user.
        user: String,
        /// Database name.
        database: String,
    },
    /// An external server: `pg_dump` runs in a throwaway container of
    /// `image`, its secrets in the environment, never in argv.
    External {
        /// Connection URL (secret; the agent command is sealed).
        url: SecretString,
        /// Postgres image (by digest) for the throwaway container.
        image: String,
        /// The CA certificate the URL's `sslrootcert` names (read here,
        /// where that path exists; the helper container gets the PEM).
        root_cert_pem: Vec<u8>,
    },
}

impl fmt::Debug for DatabaseSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bundled { container, .. } => write!(f, "Bundled({container})"),
            Self::External { image, .. } => write!(f, "External(image={image}, url=***)"),
        }
    }
}

/// One self-backup to produce.
#[derive(Debug)]
pub struct Plan {
    /// Agent that dumps and uploads.
    pub server_id: ServerId,
    /// Backup ID.
    pub backup_id: Uuid,
    /// Directory on every destination (`self/<id>`).
    pub dir: String,
    /// Content key.
    pub cek: Cek,
    /// CEK wraps (instance, recovery).
    pub key_wraps: Vec<KeyWrap>,
    /// Plaintext manifest labels.
    pub labels: BTreeMap<String, String>,
    /// Payloads sealed to the recovery key (master key, install settings).
    pub recovery_sealed: BTreeMap<String, Vec<u8>>,
    /// Destination IDs (`backup_destinations`).
    pub destinations: Vec<Uuid>,
    /// The database.
    pub source: DatabaseSource,
    /// Manifest creation time.
    pub created_at: OffsetDateTime,
    /// Upper bound of the run.
    pub timeout: Duration,
    /// Signs the manifest.
    pub signing_key: kubeify_backup::recovery::ManifestSigningKey,
}

/// Outcome per destination (stored in `self_backups.destinations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DestinationOutcome {
    /// Destination ID.
    pub id: Uuid,
    /// Written completely (manifest included).
    pub ok: bool,
    /// Why not.
    #[serde(default)]
    pub error: String,
    /// Bytes stored there.
    #[serde(default)]
    pub stored_bytes: u64,
}

/// What a run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Per destination.
    pub destinations: Vec<DestinationOutcome>,
    /// Bytes before compression and encryption.
    pub plaintext_size: u64,
    /// Bytes stored (one copy).
    pub stored_size: u64,
    /// The manifest the writer produced (the control plane checks its
    /// signature before the backup counts).
    pub manifest: Option<kubeify_backup::artifact::Manifest>,
}

/// Produces and removes self-backups.
#[async_trait]
pub trait Pipeline: Send + Sync + fmt::Debug {
    /// Dumps the database and writes the backup to every destination.
    async fn run(&self, plan: Plan) -> Result<Outcome, Error>;
    /// Removes backup directory `dir` from `destinations` (missing = ok).
    async fn delete(
        &self,
        server_id: ServerId,
        destinations: &[Uuid],
        dir: &str,
    ) -> Result<(), Error>;
}

/// The production pipeline: the control-plane host's agent.
#[derive(Debug, Clone)]
pub struct AgentPipeline {
    /// Server state.
    pub state: AppState,
}

/// The agent source of a self-backup's database artifact.
#[must_use]
pub fn source_message(source: &DatabaseSource) -> pb::BackupControlPlaneDatabase {
    match source {
        DatabaseSource::Bundled {
            container,
            user,
            database,
        } => pb::BackupControlPlaneDatabase {
            container: container.clone(),
            user: user.clone(),
            database: database.clone(),
            url: String::new(),
            image: String::new(),
            root_cert_pem: Vec::new(),
        },
        DatabaseSource::External {
            url,
            image,
            root_cert_pem,
        } => pb::BackupControlPlaneDatabase {
            container: String::new(),
            user: String::new(),
            database: String::new(),
            url: url.expose().to_owned(),
            image: image.clone(),
            root_cert_pem: root_cert_pem.clone(),
        },
    }
}

#[async_trait]
impl Pipeline for AgentPipeline {
    async fn run(&self, plan: Plan) -> Result<Outcome, Error> {
        use crate::backup::run::{AgentBackupPlan, run_on_agent};
        let artifacts = vec![pb::BackupArtifactSource {
            name: core_sb::ARTIFACT_POSTGRES.to_owned(),
            content_type: core_sb::CONTENT_TYPE_PG_DUMP.to_owned(),
            source: Some(pb::backup_artifact_source::Source::ControlPlaneDatabase(
                source_message(&plan.source),
            )),
        }];
        let out = run_on_agent(
            &self.state,
            AgentBackupPlan {
                server_id: plan.server_id,
                backup_id: plan.backup_id,
                scope: core_sb::SCOPE,
                dir: plan.dir,
                cek: plan.cek,
                key_wraps: plan.key_wraps,
                labels: plan.labels,
                recovery_sealed: plan.recovery_sealed,
                destinations: plan.destinations,
                artifacts,
                timeout: plan.timeout,
                requested_by: "self-backup".to_owned(),
                idempotency_key: Some(format!("self-backup:{}", plan.backup_id)),
                manifest_signing_key: Some(plan.signing_key),
            },
        )
        .await?;
        Ok(Outcome {
            destinations: out
                .destinations
                .into_iter()
                .map(|d| DestinationOutcome {
                    id: d.id,
                    ok: d.ok,
                    error: d.error,
                    stored_bytes: d.stored_bytes,
                })
                .collect(),
            plaintext_size: out.plaintext_size,
            stored_size: out.stored_size,
            manifest: Some(out.manifest),
        })
    }

    async fn delete(
        &self,
        server_id: ServerId,
        destinations: &[Uuid],
        dir: &str,
    ) -> Result<(), Error> {
        crate::backup::run::prune_on_agent(&self.state, server_id, destinations, &[dir.to_owned()])
            .await
    }
}
