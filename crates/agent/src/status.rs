//! `/var/lib/kubeify-agent/status.json`: what the running agent is doing,
//! for `kubeify-agent status` and `kubeify join` (which waits for
//! `connected`).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::AgentError;
use crate::config::{Paths, ensure_private_dir, write_private};

/// Connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Trying to reach the control plane.
    Connecting,
    /// The control stream is open.
    Connected,
    /// A TLS handshake with the control plane ended in a
    /// `certificate_revoked` alert. Such an alert is not authenticated (it
    /// can be forged on the path), so the agent keeps its identity and
    /// retries with a long backoff; only a `Decommission` frame or
    /// `PERMISSION_DENIED` over the authenticated channel removes it.
    Suspended,
    /// The server was removed from Kubeify; the agent stopped.
    Decommissioned,
    /// The agent stopped (shutdown).
    Stopped,
}

/// The status file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// State.
    pub state: State,
    /// Server ID.
    pub server_id: String,
    /// Endpoint of the current (or last) connection.
    pub endpoint: String,
    /// Control-plane instance holding the stream.
    pub instance_id: String,
    /// Agent version.
    pub version: String,
    /// Last connection error.
    pub last_error: Option<String>,
    /// Certificate expiry.
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub cert_not_after: Option<OffsetDateTime>,
    /// When the state was entered.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Agent process ID.
    pub pid: u32,
}

impl Status {
    /// Writes the status file.
    pub fn save(&self, paths: &Paths) -> Result<(), AgentError> {
        ensure_private_dir(&paths.state_dir)?;
        let text =
            serde_json::to_vec_pretty(self).map_err(|e| AgentError::Config(e.to_string()))?;
        write_private(&paths.status_file(), &text)
    }

    /// Reads the status file.
    pub fn load(paths: &Paths) -> Result<Self, AgentError> {
        let p = paths.status_file();
        let bytes = std::fs::read(&p).map_err(|e| AgentError::io(&p, e))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| AgentError::Config(format!("{}: {e}", p.display())))
    }
}
