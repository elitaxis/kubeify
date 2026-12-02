//! Library behind the `kubeify` CLI.
//!
//! Phase 0 scope: a minimal installer that brings up the Kubeify control plane
//! (bundled Postgres, `kubeify-server`, `kubeify-web`, Traefik) on one Docker
//! host from a signed release manifest, plus `uninstall`, `status` and
//! `version`.
//!
//! Layout:
//! - [`manifest`] / [`trust`] / [`release`]: the signed release manifest, the
//!   embedded verification key and fetching from GitHub Releases or a mirror.
//! - [`docker`]: the [`docker::DockerApi`] trait (Docker Engine API via
//!   `bollard`) so planning and reconciling are unit-testable.
//! - [`stack`]: the desired containers/networks/volumes for an install.
//! - [`reconcile`]: diff desired vs. actual into a [`reconcile::Plan`] and
//!   apply it.
//! - [`tls`] / [`traefik`]: bootstrap certificate and Traefik file-provider
//!   configuration (decision D8).
//! - [`state`] / [`host`]: persisted install state and host file helpers.
//! - [`commands`]: the subcommands.
//!
//! Later phases add `preflight`, `join`, `admin reset` and `restore` as new
//! modules under [`commands`] and new variants of `cli::Command`.

pub mod cli;
pub mod commands;
pub mod docker;
pub mod error;
pub mod host;
pub mod logging;
pub mod manifest;
pub mod prompt;
pub mod reconcile;
pub mod release;
pub mod stack;
pub mod state;
pub mod tls;
pub mod traefik;
pub mod trust;
pub mod ui;

pub use error::{Error, Result};

/// Version of this CLI (and of the Kubeify release it installs).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Git commit the binary was built from (`unknown` for local builds).
pub const BUILD_COMMIT: &str = env!("KUBEIFY_BUILD_COMMIT");
/// Rust target triple the binary was built for.
pub const BUILD_TARGET: &str = env!("KUBEIFY_BUILD_TARGET");
