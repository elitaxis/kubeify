//! `Enrollment.Enroll`: a new server exchanges a join token and a CSR for
//! its node certificate (spec §1 "Joining a server", D7).
//!
//! Exposed only on the enrollment listener (TLS; a client certificate is
//! optional), which serves no other service. Every attempt is rate limited
//! per client address (`agent.enroll_rate_limit.*`, per control-plane
//! instance) and audited: successes one row each; denials one row for the
//! first attempt of an address per [`DENIAL_WINDOW`] and one summary row
//! with the count of the repeats (the audit log cannot grow by one row per
//! probe). The token is consumed atomically in the same transaction that
//! creates the server, so it can never enroll two servers; invalid,
//! expired, revoked, replayed and unknown tokens get the same answer. The
//! CSR is only signed after the token was found valid (inside that
//! transaction), so unauthenticated callers cannot make the CA do any work.
//!
//! `LocateControl` answers enrolled agents (node certificate presented)
//! with the current control endpoints: the join endpoint is public and
//! stable, so an agent whose stored control endpoints all fail finds its
//! way back through it.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kubeify_core::ServerId;
use kubeify_core::join_token::JoinToken;
use kubeify_core::node::{CONTROL_SERVER_NAME, NodeIdentity};
use kubeify_db::servers::{self as db, JoinTokenRow};
use kubeify_proto::agent::v1 as pb;
use sha2::{Digest, Sha256};
use tonic::{Request, Response, Status};

use super::AgentHub;
use super::commands;
use super::mesh::MeshError;
use super::session::{CertUse, check_cert};
use super::tls::PeerInfo;
use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::http::rate_limit::KeyedLimiter;

/// Denied enrollments of one address within this window are audited as
/// one row for the first attempt plus one summary row with the count.
pub const DENIAL_WINDOW: Duration = Duration::from_secs(600);
/// Addresses tracked at once; more share one summary bucket.
const MAX_DENIAL_ADDRESSES: usize = 4096;
/// `LocateControl` calls per server and hour.
const LOCATE_PER_HOUR: u32 = 60;
/// Burst of [`LOCATE_PER_HOUR`].
const LOCATE_BURST: u32 = 10;

/// Domain-separated SHA-256 of a join token secret (what is stored).
#[must_use]
pub fn secret_hash(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kubeify/join-token/v1\0");
    h.update(secret);
    h.finalize().into()
}

/// Repeated denials of one address in the current window.
#[derive(Debug, Clone)]
struct DenialWindow {
    started: Instant,
    label: String,
    meta: RequestMeta,
    /// Denials after the first one.
    repeats: u64,
    reasons: BTreeMap<String, u64>,
    first_at: time::OffsetDateTime,
    last_at: time::OffsetDateTime,
}

/// What [`Denials::note`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Noted {
    /// First denial of this address in the window: audit it now.
    First,
    /// A repeat: counted for the window's summary row.
    Counted,
}

/// Per-address aggregation of denied enrollments (this instance).
#[derive(Debug, Default)]
struct Denials {
    windows: Mutex<HashMap<IpAddr, DenialWindow>>,
}

impl Denials {
    fn note(
        &self,
        ip: IpAddr,
        label: &str,
        meta: &RequestMeta,
        reason: &str,
        now: Instant,
    ) -> Noted {
        let Ok(mut w) = self.windows.lock() else {
            return Noted::First;
        };
        let key = if w.contains_key(&ip) || w.len() < MAX_DENIAL_ADDRESSES {
            ip
        } else {
            IpAddr::from([0, 0, 0, 0])
        };
        let at = time::OffsetDateTime::now_utc();
        match w.get_mut(&key) {
            Some(d) if now.duration_since(d.started) < DENIAL_WINDOW => {
                d.repeats += 1;
                *d.reasons.entry(reason.to_owned()).or_default() += 1;
                d.last_at = at;
                Noted::Counted
            }
            // An expired window not flushed yet starts over (its summary is
            // still written by the next flush).
            _ => {
                w.insert(
                    key,
                    DenialWindow {
                        started: now,
                        label: label.to_owned(),
                        meta: meta.clone(),
                        repeats: 0,
                        reasons: BTreeMap::new(),
                        first_at: at,
                        last_at: at,
                    },
                );
                Noted::First
            }
        }
    }

    /// Removes windows older than [`DENIAL_WINDOW`] (all of them with
    /// `all`) and returns those with repeats.
    fn take_expired(&self, now: Instant, all: bool) -> Vec<(IpAddr, DenialWindow)> {
        let Ok(mut w) = self.windows.lock() else {
            return Vec::new();
        };
        let expired: Vec<IpAddr> = w
            .iter()
            .filter(|(_, d)| all || now.duration_since(d.started) >= DENIAL_WINDOW)
            .map(|(ip, _)| *ip)
            .collect();
        expired
            .into_iter()
            .filter_map(|ip| w.remove(&ip).map(|d| (ip, d)))
            .filter(|(_, d)| d.repeats > 0)
            .collect()
    }
}

/// The `Enrollment` service.
#[derive(Debug, Clone)]
pub struct EnrollService {
    hub: AgentHub,
    denials: Arc<Denials>,
    locate_limiter: Arc<KeyedLimiter<ServerId>>,
}

impl EnrollService {
    /// Wraps the hub and starts the task that writes the denial summaries
    /// (until the hub stops, then once more).
    #[must_use]
    pub fn new(hub: AgentHub) -> Self {
        let nz = |n: u32| std::num::NonZeroU32::new(n).unwrap_or(std::num::NonZeroU32::MIN);
        let svc = Self {
            hub,
            denials: Arc::new(Denials::default()),
            locate_limiter: Arc::new(KeyedLimiter::per_hour(
                nz(LOCATE_PER_HOUR),
                nz(LOCATE_BURST),
            )),
        };
        let flusher = svc.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = flusher.hub.stopping() => break,
                    _ = tick.tick() => flusher.flush_denials(false).await,
                }
            }
            flusher.flush_denials(true).await;
        });
        svc
    }

    /// Writes the summary rows of finished denial windows.
    async fn flush_denials(&self, all: bool) {
        for (ip, d) in self.denials.take_expired(Instant::now(), all) {
            let entry = AuditEntry::new(
                "server.enroll_denied",
                AuditTarget::instance("join_token", None, "join token"),
            )
            .metadata(serde_json::json!({
                "reason": "repeated",
                "count": d.repeats,
                "reasons": d.reasons,
                "first_at": d.first_at.unix_timestamp(),
                "last_at": d.last_at.unix_timestamp(),
                "window_secs": DENIAL_WINDOW.as_secs(),
                "address": ip.to_string(),
            }));
            self.write_denial(&d.label, &d.meta, entry).await;
        }
    }
}

const DENIED: &str = "the join token is invalid, expired, revoked or already used; create a new one in the dashboard";

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "enrollment failed");
    Status::internal("internal error")
}

/// A host name turned into a server name: printable, at most 63 chars.
fn sanitize_name(name: &str) -> String {
    let s: String = name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .take(63)
        .collect();
    if s.is_empty() { "server".to_owned() } else { s }
}

async fn unique_name(conn: &mut sqlx::PgConnection, base: &str) -> Result<String, Status> {
    if !db::name_taken(&mut *conn, base).await.map_err(internal)? {
        return Ok(base.to_owned());
    }
    for i in 2..1000 {
        let candidate = format!("{}-{i}", base.chars().take(58).collect::<String>());
        if !db::name_taken(&mut *conn, &candidate)
            .await
            .map_err(internal)?
        {
            return Ok(candidate);
        }
    }
    Ok(format!("server-{}", ServerId::generate()))
}

#[tonic::async_trait]
impl pb::enrollment_server::Enrollment for EnrollService {
    async fn enroll(
        &self,
        request: Request<pb::EnrollRequest>,
    ) -> Result<Response<pb::EnrollResponse>, Status> {
        let info = request
            .extensions()
            .get::<PeerInfo>()
            .copied()
            .ok_or_else(|| Status::internal("missing connection info"))?;
        let hub = &self.hub;
        if let Err(retry) = hub.enroll_limiter.check(info.remote.ip()) {
            tracing::warn!(peer = %info.remote, "enrollment rate limited");
            return Err(Status::resource_exhausted(format!(
                "too many enrollment attempts; retry in {retry} s"
            )));
        }
        let req = request.into_inner();
        let meta = RequestMeta {
            ip: Some(info.remote.ip()),
            user_agent: req
                .agent
                .as_ref()
                .map(|a| format!("kubeify-agent/{}", a.agent_version)),
            request_id: None,
        };
        let agent = req.agent.clone().unwrap_or_default();
        let label = format!("agent@{}", sanitize_name(&agent.hostname));

        let token = match JoinToken::parse(&req.join_token) {
            Ok(t) => t,
            Err(e) => {
                self.audit_denied(&label, &meta, "malformed_token").await;
                return Err(Status::invalid_argument(e.to_string()));
            }
        };
        if !hub.ca().is_trusted_root(token.ca_fingerprint()) {
            self.audit_denied(&label, &meta, "unknown_ca").await;
            return Err(Status::permission_denied(
                "the join token was issued by a different Kubeify installation (CA fingerprint mismatch)",
            ));
        }
        let hash = secret_hash(token.secret().expose());
        let mut tx = hub.pool().begin().await.map_err(internal)?;
        let Some(row) = db::consume_join_token(&mut tx, &hash)
            .await
            .map_err(internal)?
        else {
            drop(tx);
            self.audit_denied(&label, &meta, "invalid_token").await;
            return Err(Status::permission_denied(DENIED));
        };
        // Sign only now that the token checked out; a bad CSR rolls the
        // transaction back, so the token stays usable.
        let server_id = ServerId::generate();
        let now = time::OffsetDateTime::now_utc();
        let issued = match hub.ca().issue_node(
            &req.csr_der,
            NodeIdentity::Server(server_id),
            hub.config().node_cert_validity,
            now,
        ) {
            Ok(i) => i,
            Err(crate::ca::CaError::BadCsr(m)) => {
                drop(tx);
                self.audit_denied(&label, &meta, "bad_csr").await;
                return Err(Status::invalid_argument(format!(
                    "invalid certificate signing request: {m}"
                )));
            }
            Err(e) => return Err(internal(e)),
        };
        let base = row
            .server_name
            .clone()
            .unwrap_or_else(|| sanitize_name(&agent.hostname));
        let name = unique_name(&mut tx, &base).await?;
        let labels = row.labels.clone();
        let mesh_state = serde_json::json!({});
        db::insert_server(
            &mut tx,
            &db::NewServer {
                id: server_id,
                name: &name,
                is_control_plane: row.is_control_plane,
                labels: &labels,
                hostname: &agent.hostname,
                machine_id: &agent.machine_id,
                agent_version: &agent.agent_version,
                os_id: &agent.os_id,
                os_version: &agent.os_version,
                arch: &agent.arch,
                enrolled_from: &info.remote.ip().to_string(),
                mesh: &mesh_state,
                join_token_id: row.id,
                created_by: row.created_by,
                purpose: row.purpose,
            },
        )
        .await
        .map_err(internal)?;
        db::set_token_server(&mut tx, row.id, server_id)
            .await
            .map_err(internal)?;
        db::record_certificate(
            &mut tx,
            &db::NewServerCertificate {
                serial: &issued.serial,
                server_id,
                fingerprint_sha256: &issued.fingerprint,
                issuer_id: issued.issuer_id,
                not_before: issued.not_before,
                not_after: issued.not_after,
                reason: "enroll",
            },
        )
        .await
        .map_err(internal)?;
        let mesh = match hub
            .mesh()
            .on_enroll(&mut tx, server_id, req.mesh.as_ref())
            .await
        {
            Ok(m) => m,
            Err(e @ MeshError::DuplicateKey { .. }) => {
                drop(tx);
                tracing::warn!(peer = %info.remote, error = %e, "refused an enrollment with a WireGuard key another server holds");
                self.audit_denied(&label, &meta, "duplicate_mesh_key").await;
                return Err(Status::already_exists(
                    "this WireGuard key is already used by another server; generate a new key \
                     (remove /etc/kubeify-agent/identity/mesh-keys.json) and join again",
                ));
            }
            Err(e @ MeshError::MissingKey) => {
                drop(tx);
                self.audit_denied(&label, &meta, "missing_mesh_key").await;
                return Err(Status::failed_precondition(e.to_string()));
            }
            Err(e) => return Err(internal(e)),
        };
        db::insert_event(
            &mut *tx,
            server_id,
            "enrolled",
            &format!("enrolled from {} as {name}", info.remote.ip()),
            Some(hub.instance_id()),
        )
        .await
        .map_err(internal)?;
        audit::record_anonymous(
            &mut tx,
            &label,
            &meta,
            enrolled_entry(server_id, &name, &row, &agent, &issued.serial),
        )
        .await
        .map_err(internal)?;
        let shared = db::token_shared(&mut *tx, row.id).await.map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        tracing::info!(
            server = %server_id,
            %name,
            peer = %info.remote,
            control_plane = row.is_control_plane,
            "server enrolled"
        );
        Ok(Response::new(pb::EnrollResponse {
            server_id: server_id.to_string(),
            certificate_chain_der: issued.chain_der,
            ca_bundle_der: hub.ca().trust_bundle(),
            certificate_not_after: Some(commands::proto_time(issued.not_after)),
            control_endpoints: hub.control_endpoints(),
            server_name: name,
            mesh,
            control_server_name: CONTROL_SERVER_NAME.to_owned(),
            shared,
        }))
    }

    async fn locate_control(
        &self,
        request: Request<pb::LocateControlRequest>,
    ) -> Result<Response<pb::LocateControlResponse>, Status> {
        let info = request
            .extensions()
            .get::<PeerInfo>()
            .copied()
            .ok_or_else(|| Status::internal("missing connection info"))?;
        let server = info.server_id.ok_or_else(|| {
            Status::unauthenticated(
                "present this server's node certificate to locate the control plane",
            )
        })?;
        let hub = &self.hub;
        if hub.is_revoked(server) {
            return Err(Status::permission_denied("this server was removed"));
        }
        if let Err(retry) = self.locate_limiter.check(&server) {
            return Err(Status::resource_exhausted(format!(
                "too many lookups; retry in {retry} s"
            )));
        }
        check_cert(hub, &info, server, CertUse::Locate).await?;
        tracing::info!(server = %server, peer = %info.remote, "an agent looked up the control endpoints");
        Ok(Response::new(pb::LocateControlResponse {
            control_endpoints: hub.control_endpoints(),
            control_server_name: CONTROL_SERVER_NAME.to_owned(),
        }))
    }
}

fn enrolled_entry(
    server_id: ServerId,
    name: &str,
    token: &JoinTokenRow,
    agent: &pb::AgentInfo,
    serial: &str,
) -> AuditEntry {
    AuditEntry::new(
        "server.enroll",
        AuditTarget::instance("server", Some(server_id.to_string()), name),
    )
    .metadata(serde_json::json!({
        "join_token_id": token.id.to_string(),
        "token_created_by": token.created_by.map(|u| u.to_string()),
        "control_plane": token.is_control_plane,
        "hostname": agent.hostname,
        "machine_id": agent.machine_id,
        "os": format!("{} {}", agent.os_id, agent.os_version),
        "arch": agent.arch,
        "agent_version": agent.agent_version,
        "certificate_serial": serial,
    }))
}

impl EnrollService {
    async fn audit_denied(&self, label: &str, meta: &RequestMeta, reason: &str) {
        let ip = meta.ip.unwrap_or(IpAddr::from([0, 0, 0, 0]));
        if self.denials.note(ip, label, meta, reason, Instant::now()) == Noted::Counted {
            tracing::debug!(%ip, reason, "repeated denied enrollment (counted for the summary)");
            return;
        }
        let entry = AuditEntry::new(
            "server.enroll_denied",
            AuditTarget::instance("join_token", None, "join token"),
        )
        .metadata(serde_json::json!({
            "reason": reason,
            "window_secs": DENIAL_WINDOW.as_secs(),
        }));
        self.write_denial(label, meta, entry).await;
    }

    async fn write_denial(&self, label: &str, meta: &RequestMeta, entry: AuditEntry) {
        let r = async {
            let mut conn = self
                .hub
                .pool()
                .acquire()
                .await
                .map_err(kubeify_db::DbError::from)?;
            audit::record_anonymous(&mut conn, label, meta, entry).await
        }
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "cannot audit a denied enrollment");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_name("web-1.example"), "web-1.example");
        assert_eq!(sanitize_name("  héllo wörld "), "hllowrld");
        assert_eq!(sanitize_name(""), "server");
        assert_eq!(sanitize_name(&"a".repeat(100)).len(), 63);
    }

    #[test]
    fn denials_are_aggregated_per_address_and_window() {
        let d = Denials::default();
        let meta = RequestMeta::default();
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.8".parse().unwrap();
        let t0 = Instant::now();
        assert_eq!(
            d.note(a, "agent@x", &meta, "invalid_token", t0),
            Noted::First
        );
        for _ in 0..50 {
            assert_eq!(
                d.note(a, "agent@x", &meta, "invalid_token", t0),
                Noted::Counted
            );
        }
        assert_eq!(d.note(a, "agent@x", &meta, "bad_csr", t0), Noted::Counted);
        assert_eq!(
            d.note(b, "agent@y", &meta, "invalid_token", t0),
            Noted::First
        );
        // Nothing to summarize before the window ends.
        assert!(d.take_expired(t0, false).is_empty());
        let later = t0 + DENIAL_WINDOW;
        let done = d.take_expired(later, false);
        // b had no repeats: no summary row.
        assert_eq!(done.len(), 1);
        let (ip, w) = &done[0];
        assert_eq!(*ip, a);
        assert_eq!(w.repeats, 51);
        assert_eq!(w.reasons["invalid_token"], 50);
        assert_eq!(w.reasons["bad_csr"], 1);
        // A new window starts with a fresh first row.
        assert_eq!(
            d.note(a, "agent@x", &meta, "invalid_token", later),
            Noted::First
        );
    }

    #[test]
    fn secret_hash_is_domain_separated() {
        let a = secret_hash(&[1; 32]);
        assert_ne!(a, <[u8; 32]>::from(Sha256::digest([1_u8; 32])));
        assert_eq!(a, secret_hash(&[1; 32]));
    }
}
