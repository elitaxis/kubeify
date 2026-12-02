//! `Enrollment.Enroll`: a new server exchanges a join token and a CSR for
//! its node certificate (spec §1 "Joining a server", D7).
//!
//! Exposed only on the enrollment listener (TLS, no client certificate),
//! which serves no other RPC. Every attempt is rate limited per client
//! address (`agent.enroll_rate_limit.*`) and every outcome is audited.
//! The token is consumed atomically in the same transaction that creates
//! the server, so it can never enroll two servers; invalid, expired,
//! revoked, replayed and unknown tokens get the same answer. The CSR is
//! only signed after the token was found valid (inside that transaction),
//! so unauthenticated callers cannot make the CA do any work.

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
use super::tls::PeerInfo;
use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};

/// Domain-separated SHA-256 of a join token secret (what is stored).
#[must_use]
pub fn secret_hash(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kubeify/join-token/v1\0");
    h.update(secret);
    h.finalize().into()
}

/// The `Enrollment` service.
#[derive(Debug, Clone)]
pub struct EnrollService {
    hub: AgentHub,
}

impl EnrollService {
    /// Wraps the hub.
    #[must_use]
    pub fn new(hub: AgentHub) -> Self {
        Self { hub }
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
        let entry = AuditEntry::new(
            "server.enroll_denied",
            AuditTarget::instance("join_token", None, "join token"),
        )
        .metadata(serde_json::json!({ "reason": reason }));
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
    fn secret_hash_is_domain_separated() {
        let a = secret_hash(&[1; 32]);
        assert_ne!(a, <[u8; 32]>::from(Sha256::digest([1_u8; 32])));
        assert_eq!(a, secret_hash(&[1; 32]));
    }
}
