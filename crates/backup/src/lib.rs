//! Kubeify backups: where backup objects go ([`destination`]: S3-compatible
//! object storage, SFTP, a directory on local disk, another Kubeify server
//! over the mesh) and what they look like ([`artifact`]: zstd-compressed,
//! client-side encrypted, checksummed objects described by a MAC'd
//! manifest), plus the offline recovery key ([`recovery`]).
//!
//! Shared by the agent (which runs workload and self-backup pipelines next
//! to the data), the control plane (retention, verification) and the CLI
//! (`kubeify restore --from`, which has no database and no keyring). It
//! therefore depends on `kubeify-core` only. The contract is described in
//! `docs/architecture.md` ("Backup destination and artifact contract").

pub mod artifact;
mod crypto;
pub mod destination;
pub mod net;
pub mod recovery;

pub use artifact::{ArtifactEntry, BackupWriter, Cek, KeyWrap, Manifest, ManifestMeta};
pub use destination::{
    Destination, DestinationConfig, DestinationError, ObjectInfo, ObjectReader, OpenContext,
};
pub use recovery::{RecoveryPrivateKey, RecoveryPublicKey};
