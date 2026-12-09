//! Keeping agents' mesh configuration current, and recording what they
//! report.
//!
//! - **Push**: when `mesh_settings.revision` changes (`NOTIFY
//!   kubeify_mesh`, plus a once-a-minute safety net), every control-plane
//!   instance sends `ApplyMesh` with the new assignment and the current
//!   control endpoints to each agent whose stream it holds and that has not
//!   received that revision (and those endpoints) yet; the agent persists
//!   both. The result (`MeshStatus`) is recorded right away.
//! - **Reconnect**: `Welcome` carries the full assignment, so an agent that
//!   was offline during changes converges at once.
//! - **Status**: while connected, the session collector asks for
//!   `MeshStatus` every metrics interval and for `FirewallStatus` every
//!   five; the allocator learns changed endpoints from it. A report is
//!   stored only when its stable content changed (traffic counters and
//!   handshake times do not count, a peer's handshake going stale does) or
//!   the stored one is older than [`REPORT_REFRESH`] (150 s).

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kubeify_core::ServerId;
use kubeify_db::mesh as db;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::super::AgentHub;
use super::super::commands::{AgentCommand, CommandError};
use super::super::session::SessionHandle;

/// How many of a server's recent `mesh_error` events a new error is
/// compared with (deduplication).
const RECENT_MESH_ERRORS: i64 = 5;

/// How long an `ApplyMesh` may take on the agent.
pub const APPLY_TIMEOUT: Duration = Duration::from_secs(60);

/// An unchanged mesh or firewall report is stored again this often, so
/// `*_reported_at` stays at most this plus one metrics interval old while
/// the agent is connected: well inside the 5 min after which the API calls
/// a control-plane mesh report stale (`api::mesh`).
pub const REPORT_REFRESH: Duration = Duration::from_secs(150);

/// A peer whose last handshake is older than this counts as stale (the
/// dashboard warns from the same age).
pub const STALE_HANDSHAKE: Duration = Duration::from_secs(180);

fn hash_of(v: &impl Serialize) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(v).unwrap_or_default().hash(&mut h);
    h.finish()
}

/// A mesh report without its volatile figures: traffic counters and
/// handshake times are dropped, only whether each peer's handshake is
/// recent stays.
#[must_use]
pub fn stable_mesh(r: &MeshReport, now: OffsetDateTime) -> MeshReport {
    let mut r = r.clone();
    for p in &mut r.peers {
        p.rx_bytes = 0;
        p.tx_bytes = 0;
        p.last_handshake = p
            .last_handshake
            .filter(|t| now - *t <= time::Duration::try_from(STALE_HANDSHAKE).unwrap_or_default())
            .map(|_| OffsetDateTime::UNIX_EPOCH);
    }
    r
}

fn endpoints_hash(endpoints: &[String]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    endpoints.hash(&mut h);
    h.finish()
}

/// A WireGuard peer as reported by a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PeerReport {
    /// The peer's server ID.
    pub server_id: String,
    /// Public key of this entry (base64).
    pub public_key: String,
    /// Current endpoint (`ip:port`; a loopback address while relayed).
    pub endpoint: String,
    /// Last completed handshake.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_handshake: Option<OffsetDateTime>,
    /// Bytes received from the peer.
    pub rx_bytes: u64,
    /// Bytes sent to the peer.
    pub tx_bytes: u64,
    /// Traffic goes through the control plane's relay.
    pub relayed: bool,
    /// Allowed IPs (empty for a staged rotation key).
    pub allowed_ips: Vec<String>,
}

/// A node's mesh interface as it reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MeshReport {
    /// `wireguard`, `tailscale` or empty.
    pub provider: String,
    /// Interface name.
    pub interface: String,
    /// Overlay address (CIDR).
    pub overlay_address: String,
    /// WireGuard public key in use (base64).
    pub public_key: Option<String>,
    /// Prepared key of a rotation in progress (base64).
    pub pending_public_key: Option<String>,
    /// UDP port.
    pub listen_port: u32,
    /// Candidate endpoints.
    pub endpoints: Vec<String>,
    /// Revision of the last applied assignment.
    pub applied_revision: u64,
    /// Whether the relay connection is up.
    pub relay_connected: bool,
    /// Why the mesh is not working (empty when fine).
    pub error: String,
    /// Peers.
    pub peers: Vec<PeerReport>,
}

fn key64(b: &[u8]) -> Option<String> {
    (b.len() == 32).then(|| STANDARD.encode(b))
}

fn time_of(t: Option<&prost_types::Timestamp>) -> Option<OffsetDateTime> {
    let t = t?;
    if t.seconds <= 0 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp(t.seconds).ok()
}

impl From<&pb::MeshStatus> for MeshReport {
    fn from(s: &pb::MeshStatus) -> Self {
        Self {
            provider: s.provider.clone(),
            interface: s.interface.clone(),
            overlay_address: s.overlay_address.clone(),
            public_key: key64(&s.public_key),
            pending_public_key: key64(&s.pending_public_key),
            listen_port: s.listen_port,
            endpoints: s.endpoints.clone(),
            applied_revision: s.applied_revision,
            relay_connected: s.relay_connected,
            error: s.error.chars().take(2000).collect(),
            peers: s
                .peers
                .iter()
                .map(|p| PeerReport {
                    server_id: p.server_id.clone(),
                    public_key: key64(&p.public_key).unwrap_or_default(),
                    endpoint: p.endpoint.clone(),
                    last_handshake: time_of(p.last_handshake.as_ref()),
                    rx_bytes: p.rx_bytes,
                    tx_bytes: p.tx_bytes,
                    relayed: p.relayed,
                    allowed_ips: p.allowed_ips.clone(),
                })
                .collect(),
        }
    }
}

/// The host firewall as a node reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FirewallReport {
    /// Whether Kubeify manages the firewall on this host.
    pub managed: bool,
    /// `nftables`, `ufw`, `firewalld` or empty.
    pub backend: String,
    /// The applied rule set, as text.
    pub ruleset: String,
    /// When it was applied.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub applied_at: Option<OffsetDateTime>,
    /// The live rules differ from what was applied.
    pub drift: bool,
    /// What differs.
    pub drift_detail: String,
    /// Error, if any.
    pub error: String,
    /// An apply is not confirmed yet: it reverts at `pending_deadline`
    /// unless `kubeify-agent firewall confirm` runs on the host.
    #[serde(default)]
    pub pending: bool,
    /// When the unconfirmed apply reverts.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub pending_deadline: Option<OffsetDateTime>,
}

impl From<&pb::FirewallStatus> for FirewallReport {
    fn from(s: &pb::FirewallStatus) -> Self {
        Self {
            managed: s.managed,
            backend: s.backend.clone(),
            ruleset: s.ruleset.chars().take(64 * 1024).collect(),
            applied_at: time_of(s.applied_at.as_ref()),
            drift: s.drift,
            drift_detail: s.drift_detail.chars().take(4000).collect(),
            error: s.error.chars().take(2000).collect(),
            pending: s.pending,
            pending_deadline: s
                .pending
                .then(|| time_of(s.pending_deadline.as_ref()))
                .flatten(),
        }
    }
}

impl AgentHub {
    /// Records a node's mesh status (and lets the allocator learn from it).
    /// A new mesh error (the node cannot bring its interface up) becomes a
    /// `mesh_error` server event.
    pub async fn record_mesh_status(&self, server: ServerId, status: &pb::MeshStatus) {
        let report = MeshReport::from(status);
        let key = hash_of(&stable_mesh(&report, OffsetDateTime::now_utc()));
        if self.network_unchanged(server, false, key) {
            return;
        }
        let r = async {
            let mut tx = self
                .pool()
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            if let Err(e) = self.mesh().observe(&mut tx, server, status).await {
                tracing::warn!(server = %server, error = %e, "cannot update the mesh node");
            }
            let previous_status = db::network_status(&mut *tx, server)
                .await?
                .and_then(|s| s.mesh_status);
            let field = |k: &str| {
                previous_status
                    .as_ref()
                    .and_then(|v| v.get(k).and_then(|e| e.as_str()).map(str::to_owned))
                    .unwrap_or_default()
            };
            let previous = field("error");
            // A control-plane node whose mesh came up (or went down) changes
            // the advertised control endpoints: bump the revision so every
            // instance re-reads them and pushes.
            let was_up = super::working_address(&field("overlay_address"), &previous);
            let is_up = super::working_address(&status.overlay_address, &status.error);
            let error: String = status.error.chars().take(500).collect();
            let message = format!("the mesh is not working on this server: {error}");
            // A node flapping between a few errors records each once (per
            // day), not on every change.
            if !error.is_empty()
                && !previous.starts_with(&error)
                && !kubeify_db::servers::recent_event_with_message(
                    &mut *tx,
                    server,
                    "mesh_error",
                    &message,
                    RECENT_MESH_ERRORS,
                )
                .await?
            {
                kubeify_db::servers::insert_event(
                    &mut *tx,
                    server,
                    "mesh_error",
                    &message,
                    Some(self.instance_id()),
                )
                .await?;
            }
            let json = serde_json::to_value(&report).map_err(kubeify_db::DbError::from)?;
            db::record_mesh_status(
                &mut *tx,
                server,
                &json,
                i64::try_from(status.applied_revision).unwrap_or(0),
            )
            .await?;
            if was_up != is_up && db::is_control_plane(&mut *tx, server).await? {
                tracing::info!(server = %server, address = ?is_up, "the control-plane host's mesh state changed");
                db::bump_revision(&mut tx).await?;
            }
            tx.commit().await.map_err(kubeify_db::DbError::from)
        }
        .await;
        match r {
            Ok(()) => self.network_recorded(server, false, key),
            Err(e) => tracing::warn!(server = %server, error = %e, "cannot record mesh status"),
        }
    }

    /// Whether this instance stored the same report of `server` less than
    /// [`REPORT_REFRESH`] ago (`firewall`: which report).
    fn network_unchanged(&self, server: ServerId, firewall: bool, key: u64) -> bool {
        self.network_recorded
            .lock()
            .ok()
            .and_then(|m| m.get(&(server, firewall)).copied())
            .is_some_and(|(k, at)| k == key && at.elapsed() < REPORT_REFRESH)
    }

    /// Forgets which reports of `server` this instance stored, so the next
    /// ones are stored even when unchanged.
    pub fn forget_network_reports(&self, server: ServerId) {
        if let Ok(mut m) = self.network_recorded.lock() {
            m.retain(|(s, _), _| *s != server);
        }
    }

    fn network_recorded(&self, server: ServerId, firewall: bool, key: u64) {
        if let Ok(mut m) = self.network_recorded.lock() {
            m.insert((server, firewall), (key, std::time::Instant::now()));
        }
    }

    /// Records a node's firewall status.
    pub async fn record_firewall_status(&self, server: ServerId, status: &pb::FirewallStatus) {
        let report = FirewallReport::from(status);
        let key = hash_of(&report);
        if self.network_unchanged(server, true, key) {
            return;
        }
        let r = async {
            let json = serde_json::to_value(&report).map_err(kubeify_db::DbError::from)?;
            db::record_firewall_status(self.pool(), server, &json).await
        }
        .await;
        match r {
            Ok(()) => self.network_recorded(server, true, key),
            Err(e) => tracing::warn!(server = %server, error = %e, "cannot record firewall status"),
        }
    }

    /// The current assignment of `server`, if the mesh has one.
    pub async fn mesh_assignment(&self, server: ServerId) -> Option<super::Assignment> {
        let mut conn = match self.pool().acquire().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the mesh assignment");
                return None;
            }
        };
        match self.mesh().assignment(&mut conn, server).await {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(server = %server, error = %e, "cannot build the mesh assignment");
                None
            }
        }
    }

    /// Records that `handle` got `revision` with `endpoints`; false when it
    /// already has both.
    pub(crate) fn mesh_mark_pushed(
        &self,
        handle: &SessionHandle,
        revision: i64,
        endpoints: &[String],
    ) -> bool {
        let eps = endpoints_hash(endpoints);
        let Ok(mut m) = self.mesh_pushed.lock() else {
            return false;
        };
        match m.get(&handle.server_id) {
            Some((sid, rev, h)) if *sid == handle.session_id && *rev >= revision && *h == eps => {
                false
            }
            _ => {
                m.insert(handle.server_id, (handle.session_id, revision, eps));
                true
            }
        }
    }

    fn mesh_unmark(&self, handle: &SessionHandle) {
        if let Ok(mut m) = self.mesh_pushed.lock()
            && m.get(&handle.server_id)
                .is_some_and(|(s, _, _)| *s == handle.session_id)
        {
            m.remove(&handle.server_id);
        }
    }

    /// Sends the current assignment and control endpoints to one agent held
    /// here, unless it already has that revision and those endpoints (a
    /// control-plane node whose mesh address changed changes the endpoints).
    pub async fn push_mesh(&self, handle: &SessionHandle) {
        let Some(a) = self.mesh_assignment(handle.server_id).await else {
            return;
        };
        let endpoints = self.control_endpoints();
        if !self.mesh_mark_pushed(handle, a.revision, &endpoints) {
            return;
        }
        tracing::debug!(server = %handle.server_id, revision = a.revision, "pushing the mesh assignment");
        let cmd = AgentCommand::ApplyMesh(Box::new(pb::ApplyMesh {
            assignment: Some(a.proto),
            control_endpoints: endpoints,
        }));
        match handle.request(&cmd, APPLY_TIMEOUT).await {
            Ok(r) => {
                if let Some(pb::command_result::Output::MeshStatus(s)) = &r.output {
                    self.record_mesh_status(handle.server_id, s).await;
                }
                if r.status != i32::from(pb::command_result::Status::Succeeded) {
                    tracing::warn!(server = %handle.server_id, error = %r.error_message,
                        "the agent could not apply the mesh assignment");
                    self.mesh_unmark(handle);
                }
            }
            Err(e) => {
                tracing::debug!(server = %handle.server_id, error = %e, "mesh push failed");
                self.mesh_unmark(handle);
            }
        }
    }

    /// Pushes to every agent held by this instance (in parallel).
    pub async fn push_mesh_all(&self) {
        if self.mesh().provider() == "none" {
            return;
        }
        let handles = self.local_sessions();
        let mut set = tokio::task::JoinSet::new();
        for h in handles {
            let hub = self.clone();
            set.spawn(async move { hub.push_mesh(&h).await });
        }
        while set.join_next().await.is_some() {}
    }

    /// Collector hook (every metrics interval while connected).
    pub(crate) async fn mesh_collect(&self, handle: &SessionHandle, tick: u64) {
        if self.mesh().provider() != "none" {
            match handle
                .request(&AgentCommand::MeshStatus, Duration::from_secs(30))
                .await
            {
                Ok(r) => {
                    if let Some(pb::command_result::Output::MeshStatus(s)) = &r.output {
                        self.record_mesh_status(handle.server_id, s).await;
                    }
                }
                Err(CommandError::Disconnected) => return,
                Err(e) => {
                    tracing::debug!(server = %handle.server_id, error = %e, "mesh status unavailable")
                }
            }
        }
        if tick.is_multiple_of(5) {
            match handle
                .request(&AgentCommand::FirewallStatus, Duration::from_secs(30))
                .await
            {
                Ok(r) => {
                    if let Some(pb::command_result::Output::FirewallStatus(s)) = &r.output {
                        self.record_firewall_status(handle.server_id, s).await;
                    }
                }
                Err(e) => {
                    tracing::debug!(server = %handle.server_id, error = %e, "firewall status unavailable")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_mesh_ignores_counters_but_not_stale_peers() {
        let now = OffsetDateTime::now_utc();
        let peer = |hs: i64, rx: u64| PeerReport {
            server_id: "p".into(),
            public_key: "k".into(),
            endpoint: "1.2.3.4:51820".into(),
            last_handshake: Some(now - time::Duration::seconds(hs)),
            rx_bytes: rx,
            tx_bytes: rx,
            relayed: false,
            allowed_ips: vec![],
        };
        let report = |p: PeerReport| MeshReport {
            provider: "wireguard".into(),
            interface: "kubeify0".into(),
            overlay_address: "10.0.0.1/32".into(),
            public_key: None,
            pending_public_key: None,
            listen_port: 51820,
            endpoints: vec![],
            applied_revision: 3,
            relay_connected: false,
            error: String::new(),
            peers: vec![p],
        };
        let a = hash_of(&stable_mesh(&report(peer(10, 1)), now));
        assert_eq!(a, hash_of(&stable_mesh(&report(peer(100, 999)), now)));
        assert_ne!(a, hash_of(&stable_mesh(&report(peer(500, 1)), now)));
    }

    /// The agent's unconfirmed firewall apply reaches the API (P2 R5
    /// observation); reports stored before the field existed still parse.
    #[test]
    fn firewall_reports_carry_the_pending_apply() {
        let r = FirewallReport::from(&pb::FirewallStatus {
            managed: true,
            backend: "nftables".into(),
            pending: true,
            pending_deadline: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            }),
            ..pb::FirewallStatus::default()
        });
        assert!(r.pending);
        assert_eq!(
            r.pending_deadline.map(OffsetDateTime::unix_timestamp),
            Some(1_700_000_000)
        );
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["pending_deadline"], "2023-11-14T22:13:20Z");
        let old: FirewallReport = serde_json::from_value(serde_json::json!({
            "managed": true, "backend": "ufw", "ruleset": "", "applied_at": null,
            "drift": false, "drift_detail": "", "error": "",
        }))
        .unwrap();
        assert!(!old.pending && old.pending_deadline.is_none());
        // A deadline without a pending apply is ignored.
        let done = FirewallReport::from(&pb::FirewallStatus {
            pending_deadline: Some(prost_types::Timestamp::default()),
            ..pb::FirewallStatus::default()
        });
        assert!(done.pending_deadline.is_none());
    }
}
