//! Git sources (Phase 3 builds): deploy keys, HTTPS tokens and SSH host
//! key pinning.
//!
//! - **Deploy keys** are ed25519 key pairs generated here. The private key
//!   (OpenSSH format) is encrypted with the org key
//!   (`resource.git_credentials`) and only ever decrypted to go, sealed,
//!   to the build server; the public key is shown to the user to add to
//!   their Git host (read-only access is enough).
//! - **HTTPS tokens** are stored the same way and handed to git through a
//!   credential helper on the build server.
//! - **Host keys** are recorded per org and `host:port` the first time a
//!   build or lookup connects (trust on first use); afterwards SSH checks
//!   them strictly and a changed key fails the build until an admin
//!   forgets the recorded keys.

use base64::Engine as _;
use kubeify_core::deploy::build::{
    GitTransport, GitUrl, HostKey, HostKeyDecision, verify_host_keys,
};
use kubeify_core::{Error as CoreError, OrgId, ResourceId};
use kubeify_db::builds as db;
use kubeify_proto::agent::v1 as pb;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::secrets::SecretContext;
use crate::state::AppState;

/// Encryption context of a resource's Git credentials.
#[must_use]
pub fn credentials_context(org: OrgId, resource: ResourceId) -> SecretContext {
    SecretContext::org(org, "resource.git_credentials").for_object(resource)
}

/// A generated deploy key.
pub struct DeployKey {
    /// `ssh-ed25519 AAAA... <comment>`.
    pub public: String,
    /// OpenSSH private key file.
    pub private: Zeroizing<String>,
    /// `SHA256:...`.
    pub fingerprint: String,
}

impl std::fmt::Debug for DeployKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeployKey")
            .field("public", &self.public)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(data);
}

/// The ed25519 public key of a 32-byte seed (RFC 8032).
#[must_use]
pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    let h = Sha512::digest(seed);
    let mut scalar = [0_u8; 32];
    scalar.copy_from_slice(&h[..32]);
    curve25519_dalek::edwards::EdwardsPoint::mul_base_clamped(scalar)
        .compress()
        .to_bytes()
}

/// An ed25519 key pair in OpenSSH formats from a seed.
#[must_use]
pub fn openssh_ed25519(seed: &[u8; 32], comment: &str, check: u32) -> DeployKey {
    let public = ed25519_public(seed);
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &public);
    let b64 = base64::engine::general_purpose::STANDARD;
    let fingerprint = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&blob))
    );
    // openssh-key-v1, unencrypted (it is encrypted at rest by Kubeify and
    // only decrypted into a RAM-backed file on the build server).
    let mut private_section = Zeroizing::new(Vec::new());
    private_section.extend_from_slice(&check.to_be_bytes());
    private_section.extend_from_slice(&check.to_be_bytes());
    ssh_string(&mut private_section, b"ssh-ed25519");
    ssh_string(&mut private_section, &public);
    let mut secret = Zeroizing::new([0_u8; 64]);
    secret[..32].copy_from_slice(seed);
    secret[32..].copy_from_slice(&public);
    ssh_string(&mut private_section, secret.as_slice());
    ssh_string(&mut private_section, comment.as_bytes());
    let mut pad = 1_u8;
    while private_section.len() % 8 != 0 {
        private_section.push(pad);
        pad += 1;
    }
    let mut file = Zeroizing::new(Vec::new());
    file.extend_from_slice(b"openssh-key-v1\0");
    ssh_string(&mut file, b"none");
    ssh_string(&mut file, b"none");
    ssh_string(&mut file, b"");
    file.extend_from_slice(&1_u32.to_be_bytes());
    ssh_string(&mut file, &blob);
    ssh_string(&mut file, &private_section);
    let encoded = Zeroizing::new(b64.encode(file.as_slice()));
    let mut private = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for chunk in encoded.as_bytes().chunks(70) {
        private.push_str(&String::from_utf8_lossy(chunk));
        private.push('\n');
    }
    private.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    DeployKey {
        public: format!("ssh-ed25519 {} {comment}", b64.encode(&blob)),
        private,
        fingerprint,
    }
}

/// Generates a deploy key.
pub fn generate_deploy_key(comment: &str) -> Result<DeployKey, CoreError> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(seed.as_mut_slice())
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let mut check = [0_u8; 4];
    getrandom::fill(&mut check)
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let comment: String = comment
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    Ok(openssh_ed25519(&seed, &comment, u32::from_be_bytes(check)))
}

/// The secret part of a resource's credentials.
#[derive(Default)]
pub struct Secrets {
    /// Deploy key (OpenSSH private key).
    pub ssh_private_key: Zeroizing<String>,
    /// HTTPS token.
    pub https_token: Zeroizing<String>,
    /// HTTPS user.
    pub https_user: String,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("ssh_private_key", &(!self.ssh_private_key.is_empty()))
            .field("https_token", &(!self.https_token.is_empty()))
            .finish_non_exhaustive()
    }
}

/// Decrypts a resource's Git credentials (empty when there are none).
pub async fn secrets(
    state: &AppState,
    org: OrgId,
    resource: ResourceId,
) -> Result<Secrets, CoreError> {
    // GitHub App repositories: a short-lived installation token.
    if let Some(s) = crate::github::source::clone_credentials(state, org, resource).await? {
        return Ok(s);
    }
    let Some(c) = db::git_credentials(&state.pool, resource).await? else {
        return Ok(Secrets::default());
    };
    let plain = state
        .keyring
        .decrypt_str(&credentials_context(org, resource), &c.ciphertext)
        .await
        .map_err(CoreError::from)?;
    let value = Zeroizing::new(plain.expose().to_owned());
    Ok(if c.kind == "deploy_key" {
        Secrets {
            ssh_private_key: value,
            ..Secrets::default()
        }
    } else {
        Secrets {
            https_token: value,
            https_user: c.https_user.unwrap_or_default(),
            ..Secrets::default()
        }
    })
}

/// `known_hosts` lines (`type key`) recorded for the URL's host.
pub async fn known_hosts(
    state: &AppState,
    org: OrgId,
    url: &GitUrl,
) -> Result<Vec<String>, CoreError> {
    if url.transport != GitTransport::Ssh {
        return Ok(Vec::new());
    }
    Ok(
        db::host_keys(&state.pool, org, &url.host, i32::from(url.port))
            .await?
            .into_iter()
            .map(|k| format!("{} {}", k.key_type, k.public_key))
            .collect(),
    )
}

/// What the agent needs to reach a repository.
pub async fn source_spec(
    state: &AppState,
    org: OrgId,
    resource: ResourceId,
    url: &str,
    git_ref: &str,
    commit: Option<&str>,
) -> Result<pb::GitSourceSpec, CoreError> {
    let s = secrets(state, org, resource).await?;
    source_spec_with(state, org, &s, url, git_ref, commit).await
}

/// [`source_spec`] with given credentials (detection before a resource
/// exists: none, or a GitHub installation token).
pub async fn source_spec_with(
    state: &AppState,
    org: OrgId,
    s: &Secrets,
    url: &str,
    git_ref: &str,
    commit: Option<&str>,
) -> Result<pb::GitSourceSpec, CoreError> {
    let parsed = GitUrl::parse(url).map_err(|e| CoreError::Conflict(e.to_string()))?;
    Ok(pb::GitSourceSpec {
        url: url.to_owned(),
        r#ref: git_ref.to_owned(),
        commit: commit.unwrap_or_default().to_owned(),
        ssh_private_key: if parsed.transport == GitTransport::Ssh {
            s.ssh_private_key.as_str().to_owned()
        } else {
            String::new()
        },
        https_token: if parsed.transport == GitTransport::Https {
            s.https_token.as_str().to_owned()
        } else {
            String::new()
        },
        https_user: s.https_user.clone(),
        known_hosts: known_hosts(state, org, &parsed).await?,
        helper_image: state.config.deploy.buildkit_image.clone(),
        internal_networks: internal_networks(state).await?,
        allowed_hosts: state.config.deploy.allowed_internal_hosts.clone(),
    })
}

/// Networks user-supplied hosts (Git, registries, webhooks, GitHub
/// Enterprise, RFC 2136 servers) must not resolve to: the mesh overlay
/// (and a tailnet's ranges), the control plane's Docker networks (internal
/// and edge: `agent.mesh.avoid_cidrs`, set by the installer) and the
/// control-plane host's own interface addresses (its public and LAN
/// addresses and every Docker bridge gateway, as its agent reports them):
/// the host firewall accepts traffic from its Docker bridges, so the
/// server would reach services there the internet cannot.
///
/// Callers must fail closed on an error (never fall back to an empty
/// list).
pub async fn internal_networks(state: &AppState) -> Result<Vec<String>, CoreError> {
    let mut out: Vec<String> = Vec::new();
    for a in kubeify_db::servers::control_plane_host_addresses(&state.pool).await? {
        if let Ok(ip) = a.parse::<std::net::IpAddr>() {
            out.push(kubeify_core::validate::net::host_cidr(ip));
        }
    }
    if let Some(cidr) = kubeify_db::mesh::settings(&state.pool)
        .await?
        .and_then(|m| m.overlay_cidr)
    {
        out.push(cidr);
    }
    if let Some(a) = &state.agents {
        let mesh = &a.config().mesh;
        out.extend(mesh.avoid_cidrs.iter().map(ToString::to_string));
        if mesh.provider == kubeify_core::mesh::Provider::Tailscale {
            out.extend(mesh.tailscale_prefixes.iter().map(ToString::to_string));
        }
    }
    out.retain(|c| !c.is_empty());
    out.sort();
    out.dedup();
    Ok(out)
}

/// Refuses a Git or registry host given as an IP literal that is never
/// allowed (loopback, link-local/metadata) or lies in Kubeify's private
/// networks unless allowlisted (`422`). Host names are checked by the
/// agent when it resolves them, right before connecting.
pub async fn check_host_literal(
    state: &AppState,
    field: &str,
    host: &str,
    port: u16,
) -> Result<(), CoreError> {
    use kubeify_core::validate::net;
    let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() else {
        return Ok(());
    };
    let reason = match net::fixed_reason(ip) {
        Some(r) => Some(r),
        None if net::host_allowed(host, port, &state.config.deploy.allowed_internal_hosts) => None,
        None => net::refused_reason(ip, &internal_networks(state).await?),
    };
    match reason {
        Some(r) => Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: field.to_owned(),
            code: "host_not_allowed".to_owned(),
            message: format!(
                "{host} is {r}; Git servers and registries there are not allowed (an instance admin can allow private-network hosts with deploy.allowed_internal_hosts)"
            ),
        }])),
        None => Ok(()),
    }
}

/// A host key problem, as a stable code and a message for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyProblem {
    /// `git_host_key_changed` or `git_host_key_missing`.
    pub code: &'static str,
    /// What happened and what to do.
    pub message: String,
}

/// Who a first-use host key is audited for ([`after_fetch_audited`]).
#[derive(Debug, Clone, Copy)]
pub struct HostKeyAudit<'a> {
    /// The caller.
    pub caller: &'a crate::actor::Caller,
    /// Project of the request.
    pub project: kubeify_core::ProjectId,
    /// Environment of the request.
    pub environment: kubeify_core::EnvironmentId,
    /// What fetched (e.g. `source.detect`).
    pub via: &'static str,
}

/// After an agent connected: records host keys it scanned on first use
/// (audited as Kubeify's own action, in the same transaction), or notes
/// that the recorded ones were verified. A concurrent first use that
/// recorded different keys is refused.
pub async fn after_fetch(
    state: &AppState,
    org: OrgId,
    resource: Option<ResourceId>,
    url: &str,
    presented: &[String],
    scanned: bool,
) -> Result<Result<(), HostKeyProblem>, CoreError> {
    after_fetch_audited(state, org, resource, url, presented, scanned, None).await
}

/// [`after_fetch`], auditing host keys recorded on first use for
/// `audit`'s caller (else as Kubeify's own action), in the same
/// transaction: a key is never trusted without its audit entry.
pub async fn after_fetch_audited(
    state: &AppState,
    org: OrgId,
    resource: Option<ResourceId>,
    url: &str,
    presented: &[String],
    scanned: bool,
    audit: Option<HostKeyAudit<'_>>,
) -> Result<Result<(), HostKeyProblem>, CoreError> {
    let Ok(parsed) = GitUrl::parse(url) else {
        return Ok(Ok(()));
    };
    if parsed.transport != GitTransport::Ssh {
        return Ok(Ok(()));
    }
    let port = i32::from(parsed.port);
    let keys: Vec<HostKey> = presented
        .iter()
        .filter_map(|l| HostKey::parse_line(l))
        .collect();
    if !scanned {
        db::touch_host_keys(&state.pool, org, &parsed.host, port).await?;
        return Ok(Ok(()));
    }
    let rows: Vec<(String, String, String)> = keys
        .iter()
        .map(|k| (k.key_type.clone(), k.key.clone(), k.fingerprint()))
        .collect();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let added = db::record_host_keys(&mut tx, org, &parsed.host, port, &rows, resource).await?;
    if added > 0 {
        let name = parsed.known_hosts_name();
        let mut target = crate::audit::AuditTarget::org(org, "git_host", &name, name.clone());
        if let Some(a) = audit {
            target = target.in_project(a.project).in_environment(a.environment);
        }
        let entry = crate::audit::AuditEntry::new("git_host_key.record", target).metadata(
            serde_json::json!({
                "via": audit.map_or("fetch", |a| a.via),
                "resource_id": resource,
                "keys": rows.iter().map(|r| r.2.clone()).collect::<Vec<_>>(),
            }),
        );
        match audit {
            Some(a) => {
                crate::audit::record(
                    &mut tx,
                    a.caller.actor.principal(),
                    &a.caller.label,
                    &a.caller.meta,
                    entry,
                )
                .await?;
            }
            None => crate::audit::record_system(&mut tx, entry).await?,
        }
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    let recorded: Vec<HostKey> = db::host_keys(&state.pool, org, &parsed.host, port)
        .await?
        .into_iter()
        .map(|r| HostKey {
            key_type: r.key_type,
            key: r.public_key,
        })
        .collect();
    Ok(match verify_host_keys(&recorded, &keys) {
        HostKeyDecision::Trusted | HostKeyDecision::Record(_) => Ok(()),
        HostKeyDecision::NoKeys => Err(HostKeyProblem {
            code: "git_host_key_missing",
            message: format!(
                "{} presented no usable SSH host key",
                parsed.known_hosts_name()
            ),
        }),
        HostKeyDecision::Changed {
            expected,
            presented,
        } => Err(changed(&parsed, &expected, &presented)),
    })
}

/// The message of a changed host key.
#[must_use]
pub fn changed(url: &GitUrl, expected: &[String], presented: &[String]) -> HostKeyProblem {
    HostKeyProblem {
        code: "git_host_key_changed",
        message: format!(
            "the SSH host key of {} does not match the one recorded on first use (recorded {}, presented {}). \
             If the host's key really changed, forget the recorded keys (Git host keys) and deploy again.",
            url.known_hosts_name(),
            expected.join(", "),
            if presented.is_empty() {
                "a different key".to_owned()
            } else {
                presented.join(", ")
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_public_key() {
        // RFC 8032, 7.1, test 1.
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            hex::encode(ed25519_public(&seed)),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }

    #[test]
    fn openssh_format() {
        let seed = [7_u8; 32];
        let k = openssh_ed25519(&seed, "kubeify-deploy", 0x0102_0304);
        assert!(
            k.public
                .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI")
        );
        assert!(k.public.ends_with(" kubeify-deploy"));
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert!(
            k.private
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        );
        assert!(k.private.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        // The public key parses as a host key line and fingerprints the same.
        let parts: Vec<&str> = k.public.split(' ').collect();
        let hk = HostKey::parse_line(&format!("{} {}", parts[0], parts[1])).unwrap();
        assert_eq!(hk.fingerprint(), k.fingerprint);
        // The private section decodes with matching check words.
        let body: String = k
            .private
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();
        assert!(raw.starts_with(b"openssh-key-v1\0"));
        let a = generate_deploy_key("x y\nz").unwrap();
        let b = generate_deploy_key("x").unwrap();
        assert_ne!(a.public, b.public);
        assert!(a.public.ends_with(" xyz"));
    }
}
