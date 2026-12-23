//! Kubeify host agent (`kubeify-agent`, decision D5).
//!
//! A static binary run by systemd as root on every managed server. It
//! enrolls once with a join token ([`enroll`]), then keeps one outbound
//! mTLS gRPC stream to the control plane ([`control`]) over which it
//! receives typed commands ([`commands`]) and reports facts and metrics
//! ([`facts`]). It listens on no port, except on k3s nodes the HTTP-01
//! relay on the node's mesh address ([`acme_relay`], challenge requests
//! only), and the "no site here" page on the loopback of the edge's own
//! network namespace ([`not_found`]).
//!
//! - [`config`]: `/etc/kubeify-agent/agent.toml` and file locations.
//! - [`identity`]: the node key (generated here, never leaves the host),
//!   certificate chain and CA bundle, with strict permissions.
//! - [`tls`]: client TLS (pinned CA during enrollment, mTLS afterwards) and
//!   the tonic connector.
//! - [`mesh`]: the private mesh (built-in WireGuard with relay fallback and
//!   staged key rotation, or Tailscale/Headscale).
//! - [`firewall`]: the host firewall (nftables/ufw/firewalld), applied with
//!   a revert timer, Docker-published ports governed too.
//! - [`status`]: the status file read by `kubeify-agent status` and
//!   `kubeify join`.
//! - [`selfcheck`]: `kubeify-agent self-check`.

pub mod acme_relay;
pub mod backup;
pub mod commands;
pub mod config;
pub mod control;
pub mod docker;
pub mod enroll;
pub mod facts;
pub mod firewall;
pub mod hostmaint;
pub mod identity;
pub mod k3s;
pub mod mesh;
pub mod not_found;
pub mod selfcheck;
pub mod selfupdate;
pub mod status;
pub mod tls;
pub mod tls_store;

/// Agent version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit code when the server was removed from Kubeify (the systemd unit
/// does not restart on it: `RestartPreventExitStatus=78`).
pub const EXIT_DECOMMISSIONED: u8 = 78;

/// Agent errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: std::path::PathBuf,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
    /// The configuration is invalid or missing.
    #[error("configuration: {0}")]
    Config(String),
    /// Certificates or keys are unusable.
    #[error("identity: {0}")]
    Identity(String),
    /// TLS setup failed.
    #[error("TLS: {0}")]
    Tls(String),
    /// Connecting to the control plane failed.
    #[error("Kubeify couldn’t reach the main Kubeify server at {endpoint}. Details: {message}")]
    Connect {
        /// Endpoint.
        endpoint: String,
        /// Why.
        message: String,
    },
    /// The control plane refused the request.
    #[error("The main Kubeify server refused the request. Details: {0}")]
    Refused(String),
    /// This server was removed from Kubeify.
    #[error("this server was removed from Kubeify: {0}")]
    Decommissioned(String),

    /// The control plane will never renew this certificate again (it was
    /// superseded, or replaced and its successors never confirmed): only
    /// joining again (or restoring the right identity) helps.
    #[error("The main Kubeify server won’t renew this certificate. Details: {0}")]
    RenewalRefused(String),
}

impl AgentError {
    pub(crate) fn io(path: impl Into<std::path::PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// Information about this host sent at enrollment and in `Hello`.
#[must_use]
pub fn agent_info() -> kubeify_proto::agent::v1::AgentInfo {
    let os = facts::os_release();
    kubeify_proto::agent::v1::AgentInfo {
        agent_version: VERSION.to_owned(),
        hostname: facts::hostname(),
        machine_id: facts::machine_id(),
        os_id: os.id,
        os_version: os.version_id,
        kernel_version: facts::kernel_release(),
        arch: std::env::consts::ARCH.to_owned(),
        os_pretty_name: os.pretty_name,
    }
}

/// [`agent_info`] as this agent reports it to the control plane. Test
/// builds only (`hostmaint-sim`): `<state dir>/test-arch` overrides the
/// architecture, so one host can stand in for servers of two
/// architectures (multi-arch build tests, n86). Never in release builds.
#[must_use]
pub fn agent_info_for(state_dir: &std::path::Path) -> kubeify_proto::agent::v1::AgentInfo {
    #[cfg_attr(not(feature = "hostmaint-sim"), allow(unused_mut))]
    let mut info = agent_info();
    #[cfg(feature = "hostmaint-sim")]
    if let Ok(arch) = std::fs::read_to_string(state_dir.join("test-arch"))
        && !arch.trim().is_empty()
    {
        arch.trim().clone_into(&mut info.arch);
    }
    let _ = state_dir;
    info
}
