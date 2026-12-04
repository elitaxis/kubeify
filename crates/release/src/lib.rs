//! Kubeify releases and self-update (Phase 8).
//!
//! - [`manifest`]: the minisign-signed release manifest (decision D6),
//!   channel pointers, and the migration phase markers
//!   (`docs/migrations.md`, expand/contract).
//! - [`trust`]: the verification key embedded at build time and the
//!   development-build rules.
//! - [`source`]: fetching manifests, channel pointers and binaries from
//!   GitHub Releases or a mirror (`https://`, `http://`, `file://`).
//! - [`update`]: pure update rules (offers, upgrade refusals, agent batches,
//!   health verdicts and rollback triggers, run steps).
//!
//! Used by the CLI (`kubeify install`/`update`/`rollback`), `kubeify-server`
//! (release discovery, plans, the rolling update job) and `kubeify-agent`
//! (verifying its own update).

pub mod manifest;
pub mod source;
pub mod trust;
pub mod update;

pub use manifest::{Channel, Manifest, ManifestError, MigrationPhase};
pub use source::{ReleaseSource, SourceError};
