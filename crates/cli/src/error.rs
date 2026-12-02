//! Error type for the CLI. Every variant renders as a plain-language sentence;
//! [`Error::Step`] adds which install/uninstall step failed.

use std::path::PathBuf;

use crate::docker::DockerError;
use crate::manifest::ManifestError;

/// Result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in the CLI.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A named step failed.
    #[error("step \"{step}\" failed: {source}")]
    Step {
        /// Human name of the step.
        step: String,
        /// What went wrong.
        #[source]
        source: Box<Error>,
    },
    /// The command needs root.
    #[error("this command must run as root (try: sudo kubeify {0})")]
    NotRoot(&'static str),
    /// Not Linux, or an unsupported CPU architecture.
    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(String),
    /// Docker Engine is missing or not running.
    #[error(
        "Docker Engine is not available ({0}).\n\
         Kubeify runs its control plane in Docker. Install Docker Engine \
         (https://docs.docker.com/engine/install/) and make sure it is running \
         (`systemctl start docker`), then run this command again. \
         Automatic Docker installation arrives with the full preflight in a later release."
    )]
    DockerUnavailable(String),
    /// A Docker Engine API call failed.
    #[error(transparent)]
    Docker(#[from] DockerError),
    /// The release manifest is missing, unsigned or invalid.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// Downloading a release file failed.
    #[error("could not download {url}: {reason}")]
    Download {
        /// What was requested.
        url: String,
        /// Why it failed.
        reason: String,
    },
    /// Signature trust configuration problem (development builds, keys).
    #[error("{0}")]
    Trust(String),
    /// Filesystem error.
    #[error("{path}: {source}")]
    Io {
        /// The path being accessed.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Certificate generation failed.
    #[error("could not create the bootstrap TLS certificate: {0}")]
    Tls(String),
    /// A container did not become ready.
    #[error("container {name} is not healthy: {detail}")]
    Unhealthy {
        /// Container name.
        name: String,
        /// Status, health output and log tail.
        detail: String,
    },
    /// The host or the existing installation conflicts with the request.
    #[error("{0}")]
    Conflict(String),
    /// Invalid flags or configuration.
    #[error("{0}")]
    Invalid(String),
    /// The user declined, or no terminal was available to ask.
    #[error("{0}")]
    Aborted(String),
}

impl Error {
    /// Wraps an I/O error with the path involved.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Attributes this error to a named step (keeps the innermost step).
    #[must_use]
    pub fn in_step(self, step: &str) -> Self {
        match self {
            Self::Step { .. } => self,
            other => Self::Step {
                step: step.to_owned(),
                source: Box::new(other),
            },
        }
    }

    /// The failed step's name, if known.
    #[must_use]
    pub fn step(&self) -> Option<&str> {
        match self {
            Self::Step { step, .. } => Some(step),
            _ => None,
        }
    }
}
