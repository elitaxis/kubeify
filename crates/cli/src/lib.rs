//! Library behind the `kubeify` CLI.
//!
//! The installer brings up the Kubeify control plane (Postgres — bundled or
//! external —, `kubeify-server` (API and dashboard), Traefik) on one Docker host
//! from a signed release manifest, after a read-only preflight that can
//! install missing prerequisites (asking first). Also `preflight`,
//! `uninstall`, `status` and `version`.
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
//! - [`preflight`]: read-only host checks (facts behind a probe trait, pure
//!   evaluation, the table); [`prereq`]: ask-before-install remedies behind
//!   an executor trait; [`pgp`]: repository key fingerprint pinning.
//! - [`secrets`]: the secrets master key and the one-time setup token;
//!   [`extdb`]: `--database-url` probing and redaction.
//! - [`commands`]: the subcommands.
//!
//! - [`agent`]: the `kubeify-agent` service on this host (`join`, and the
//!   control-plane host's own agent during `install`).
//!
//! `admin reset` / `admin list-admins` wrap `kubeify-server admin` inside
//! the server container; `backup` wraps `kubeify-server backup`.
//! - [`dr`]: disaster recovery (`kubeify restore --from <destination>`).
//! - [`remote`]: `kubeify login` / `logout` / `whoami` / `build` against a
//!   control plane's API with an API token (n88).
//! - [`selfupdate`]: `kubeify update` / `kubeify rollback` host state
//!   (Phase 8; the commands are in [`commands::update`]).

pub mod agent;
pub mod cli;
pub mod commands;
pub mod docker;
pub mod dr;
pub mod error;
pub mod extdb;
pub mod firewall;
pub mod host;
pub mod kms;
pub mod logging;
pub mod manifest;
pub mod pgp;
pub mod preflight;
pub mod prereq;
pub mod prompt;
pub mod reconcile;
pub mod release;
pub mod remote;
pub mod secrets;
pub mod selfupdate;
pub mod stack;
pub mod state;
pub mod tls;
pub mod traefik;
pub mod trust;
pub mod ui;
pub mod workloads;

pub use error::{Error, Result};

/// Version of this CLI (and of the Kubeify release it installs).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Git commit the binary was built from (`unknown` for local builds).
pub const BUILD_COMMIT: &str = env!("KUBEIFY_BUILD_COMMIT");
/// Rust target triple the binary was built for.
pub const BUILD_TARGET: &str = env!("KUBEIFY_BUILD_TARGET");
