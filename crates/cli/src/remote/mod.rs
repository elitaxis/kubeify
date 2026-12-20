//! Talking to a Kubeify control plane from a laptop or CI (decision n88):
//! `kubeify login` / `logout` / `whoami` and `kubeify build`.
//!
//! - [`token`]: the API token type (never printed; `Debug` redacts it).
//! - [`config`]: the user config file (`~/.config/kubeify/config.json`,
//!   0600) and the `KUBEIFY_URL` / `KUBEIFY_TOKEN` / `KUBEIFY_CA_FILE`
//!   overrides.
//! - [`client`]: the HTTP API client (TLS verified; a private CA by file).
//! - [`dockerignore`]: `.dockerignore` matching, Docker's rules.
//! - [`context`]: packing a directory into the build context archive.
//! - [`ExitCode`]s distinct per failure class, for scripts and CI.

pub mod client;
pub mod config;
pub mod context;
pub mod dockerignore;
pub mod token;

/// Exit status of the remote commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// Done (the build succeeded, and with `--deploy` the release is live).
    Success = 0,
    /// The build (or the deploy) failed or was cancelled.
    BuildFailed = 1,
    /// Invalid flags or files (clap uses 2 for its own usage errors).
    Usage = 2,
    /// Not signed in, or the token was refused (401) or lacks the
    /// permission (403).
    Auth = 3,
    /// The control plane could not be reached (DNS, connection, TLS,
    /// timeout, the upload cut off).
    Network = 4,
    /// The control plane refused the request (anything else: 4xx/5xx).
    Refused = 5,
    /// Interrupted (Ctrl-C): the build was asked to cancel.
    Interrupted = 130,
}

impl ExitCode {
    /// As a process exit code.
    #[must_use]
    pub fn code(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self as u8)
    }
}

/// A failure of a remote command: what to tell the user, and the class.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct RemoteError {
    /// The exit status it maps to.
    pub exit: ExitCode,
    /// What went wrong (never a token).
    pub message: String,
}

impl RemoteError {
    /// A new error.
    pub fn new(exit: ExitCode, message: impl Into<String>) -> Self {
        Self {
            exit,
            message: message.into(),
        }
    }

    /// An invalid flag or file.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ExitCode::Usage, message)
    }
}

/// Result alias.
pub type Result<T, E = RemoteError> = std::result::Result<T, E>;
