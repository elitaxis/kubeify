//! Enrollment: exchange a join token and a locally generated CSR for a node
//! certificate, over TLS pinned to the CA fingerprint in the token.

use std::time::Duration;

use kubeify_core::join_token::JoinToken;
use kubeify_core::node::JOIN_SERVER_NAME;
use kubeify_proto::agent::v1 as pb;
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};

use crate::AgentError;
use crate::config::{AgentConfig, Paths};
use crate::identity::{self, Identity};
use crate::mesh::MeshAgent;

/// What enrollment produced.
#[derive(Debug, Clone)]
pub struct Enrolled {
    /// Server ID.
    pub server_id: String,
    /// Server name.
    pub server_name: String,
    /// Certificate expiry.
    pub not_after: time::OffsetDateTime,
    /// Pinned CA fingerprint.
    pub ca_fingerprint: String,
    /// The mesh assignment could not be applied yet (it is stored; the
    /// service retries it): what went wrong.
    pub mesh_error: Option<String>,
    /// Joined as a server other orgs' work runs on (hardened).
    pub shared: bool,
    /// Where that answer came from: `flag` (`--shared[=x]`), `token` (the
    /// dashboard's choice for the join token) or `default` (neither: not
    /// shared).
    pub shared_from: &'static str,
}

/// The enrollment's shared-server decision in words (printed by
/// `kubeify-agent enroll` and `kubeify join`).
#[must_use]
pub fn shared_words(shared: bool, from: &str) -> String {
    let why = match from {
        "flag" => "as asked on the command line",
        "token" => "as chosen for the join token in the dashboard",
        _ => "no choice was given or recorded for the join token",
    };
    if shared {
        format!(
            "Joined as a server shared between organizations ({why}): the host shell and \
             privileged workloads are turned off in agent.toml"
        )
    } else {
        format!(
            "Joined as a server not shared with other organizations ({why}): the host shell and \
             privileged workloads stay as configured in agent.toml"
        )
    }
}

/// The join question's answer: the explicit flag, else the join token's
/// recorded choice, else not shared.
#[must_use]
pub fn shared_answer(flag: Option<bool>, token: Option<bool>) -> (bool, &'static str) {
    match (flag, token) {
        (Some(v), _) => (v, "flag"),
        (None, Some(v)) => (v, "token"),
        (None, None) => (false, "default"),
    }
}

/// The hardening switches `agent.toml` gets at enrollment
/// (`allow_host_shell`, `allow_privileged_workloads`): both off on a
/// server other orgs' work runs on (`shared`, the join question; GLM final
/// F1), else what an earlier registration of this host had (an admin's
/// hardening survives a re-join), else on.
#[must_use]
pub fn hardening(previous: Option<&AgentConfig>, shared: bool) -> (bool, bool) {
    if shared {
        return (false, false);
    }
    (
        previous.is_none_or(|p| p.allow_host_shell),
        previous.is_none_or(|p| p.allow_privileged_workloads),
    )
}

/// Enrolls this host. `server` overrides the join address embedded in the
/// token. Writes the identity and `agent.toml`. Refuses when an identity
/// already exists unless `force` (re-enrollment after removal).
pub async fn enroll(
    paths: &Paths,
    token_text: &str,
    server: Option<&str>,
    mesh: &dyn MeshAgent,
    force: bool,
) -> Result<Enrolled, AgentError> {
    enroll_with(paths, token_text, server, mesh, force, None).await
}

/// [`enroll`]; `shared`: other orgs' work runs on this server, so the
/// host shell and privileged workloads are turned off in `agent.toml`
/// ([`hardening`]); `None`: as chosen for the join token ([`shared_answer`]).
pub async fn enroll_with(
    paths: &Paths,
    token_text: &str,
    server: Option<&str>,
    mesh: &dyn MeshAgent,
    force: bool,
    shared: Option<bool>,
) -> Result<Enrolled, AgentError> {
    let token = JoinToken::parse(token_text).map_err(|e| AgentError::Config(e.to_string()))?;
    if Identity::exists(paths) && !force {
        return Err(AgentError::Config(format!(
            "this host is already enrolled ({} exists); remove it first or pass --force",
            paths.identity_dir().display()
        )));
    }
    let address = match server {
        Some(s) => kubeify_core::join_token::validate_address(s).map_err(|_| {
            AgentError::Config(format!("invalid --server '{s}' (expected host[:port])"))
        })?,
        None => token.join_address().to_owned(),
    };
    let fp = *token.ca_fingerprint();
    let info = crate::agent_info_for(&paths.state_dir);
    let (key_der, csr) = identity::new_key_and_csr(&info.hostname)?;
    let advertisement = mesh
        .advertisement()
        .await
        .map_err(|e| AgentError::Config(e.to_string()))?;

    tracing::info!(
        endpoint = %address,
        ca = %token.ca_fingerprint_text(),
        "enrolling with the control plane (CA pinned by the join token)"
    );
    let channel = crate::tls::connect(
        &address,
        JOIN_SERVER_NAME,
        crate::tls::enroll_config(fp)?,
        Duration::from_secs(15),
    )
    .await?;
    let mut client = pb::enrollment_client::EnrollmentClient::new(channel);
    let resp = client
        .enroll(pb::EnrollRequest {
            join_token: token.encode().expose().to_owned(),
            csr_der: csr,
            agent: Some(info),
            mesh: advertisement,
        })
        .await
        .map_err(|s| AgentError::Refused(s.message().to_owned()))?
        .into_inner();

    // The stream was pinned, but check the bundle anyway: it becomes the
    // trust anchor for every later connection.
    if !resp
        .ca_bundle_der
        .iter()
        .any(|c| <[u8; 32]>::from(Sha256::digest(c)) == fp)
    {
        return Err(AgentError::Identity(
            "the control plane's CA bundle does not contain the pinned root".into(),
        ));
    }
    let chain: Vec<CertificateDer<'static>> = resp
        .certificate_chain_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let ca: Vec<CertificateDer<'static>> = resp
        .ca_bundle_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let id = Identity::from_parts(key_der, chain, ca)?;
    if id.server_id.map(|s| s.to_string()).as_deref() != Some(resp.server_id.as_str()) {
        return Err(AgentError::Identity(
            "the issued certificate does not name the assigned server".into(),
        ));
    }
    id.store(paths)?;
    // A re-join keeps the host's hardening switches; a shared server gets
    // both off.
    let previous = AgentConfig::load(paths).ok();
    let (shared, shared_from) = shared_answer(shared, resp.shared);
    let (allow_host_shell, allow_privileged_workloads) = hardening(previous.as_ref(), shared);
    let cfg = AgentConfig {
        server_id: resp.server_id.clone(),
        server_name: resp.server_name.clone(),
        join_address: address,
        control_endpoints: resp.control_endpoints,
        control_server_name: if resp.control_server_name.is_empty() {
            kubeify_core::node::CONTROL_SERVER_NAME.to_owned()
        } else {
            resp.control_server_name
        },
        ca_fingerprint: token.ca_fingerprint_text(),
        docker_socket: "/var/run/docker.sock".to_owned(),
        docker_certs_dir: None,
        mesh_endpoint: None,
        mesh_listen_port: None,
        firewall: crate::firewall::Settings::default(),
        allow_host_shell,
        allow_privileged_workloads,
    };
    cfg.save(paths)?;
    // A new registration starts the control plane's routing and
    // certificate revisions over: forget the ones applied for an earlier
    // registration of this host (the files stay until the new ones come).
    let edge_dir = paths.state_dir.join("edge");
    if let Err(e) = crate::docker::edge::reset_routing_revision(&edge_dir) {
        tracing::warn!(error = %e.message, "cannot reset the routing revision");
    }
    let docker = crate::docker::Runtime::new(cfg.docker_socket.clone(), paths.state_dir.clone())
        .client()
        .ok();
    let cp_dir = crate::tls_store::control_plane_config_dir(docker.as_ref()).await;
    crate::tls_store::reset_revisions(&edge_dir, cp_dir.as_deref());
    // The token is spent and the identity stored: a mesh that cannot come
    // up yet (missing WireGuard module, tailscale not installed) must not
    // strand the server. The assignment is kept and the service retries it;
    // `kubeify join` reports the problem and resumes with this identity.
    let mut mesh_error = None;
    if let Some(m) = resp.mesh
        && let Err(e) = mesh.apply(&m).await
    {
        tracing::warn!(error = %e, "enrolled, but the mesh assignment cannot be applied yet");
        mesh_error = Some(e.to_string());
    }
    tracing::info!(server_id = %resp.server_id, name = %resp.server_name, "enrolled");
    Ok(Enrolled {
        server_id: resp.server_id,
        server_name: resp.server_name,
        not_after: id.not_after,
        ca_fingerprint: token.ca_fingerprint_text(),
        mesh_error,
        shared,
        shared_from,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_servers_join_hardened() {
        let base = "server_id = \"s\"\njoin_address = \"cp:443\"\n";
        let open: AgentConfig = toml::from_str(base).unwrap();
        let hardened: AgentConfig = toml::from_str(&format!(
            "{base}allow_host_shell = false\nallow_privileged_workloads = false\n"
        ))
        .unwrap();
        // A first join: today's default unless the server is shared.
        assert_eq!(hardening(None, false), (true, true));
        assert_eq!(hardening(None, true), (false, false));
        // A re-join keeps an admin's hardening; `--shared` always hardens.
        assert_eq!(hardening(Some(&hardened), false), (false, false));
        assert_eq!(hardening(Some(&open), false), (true, true));
        assert_eq!(hardening(Some(&open), true), (false, false));
    }

    /// GLM/DeepSeek final round 2: without `--shared` (`kubeify join
    /// --yes`) the join token's choice applies, not "not shared".
    #[test]
    fn the_token_answers_when_the_flag_does_not() {
        assert_eq!(shared_answer(None, Some(true)), (true, "token"));
        assert_eq!(shared_answer(Some(false), Some(true)), (false, "flag"));
        assert_eq!(shared_answer(Some(true), None), (true, "flag"));
        assert_eq!(shared_answer(None, None), (false, "default"));
    }
}
