//! Registries for built images (Phase 3 builds).
//!
//! ```text
//!  managed (default)   kubeify-registry on the control-plane host (or a chosen server),
//!                      published only on that server's mesh address (D7),
//!                      TLS certificate from the internal CA (90 days, renewed at 30),
//!                      token auth: ES256 JWTs signed by a dedicated key whose
//!                      self-signed certificate is the registry's only trust root
//!                      (agents and nodes never hold it); tokens are per push/pull,
//!                      scoped to the resource's repositories, short-lived
//!  external (per org)  host[:port][/namespace] + username/password (org key)
//! ```
//!
//! Images are pushed to `<registry>/<org>/<resource>[-<service>]:<deployment>`
//! and deployed by digest. Garbage collection (job `registry.gc`, run by
//! the maintenance leader every `deploy.registry_gc_interval`) deletes the
//! tags of built images no running, in-flight or kept release references
//! (`kubeify_core::deploy::build::gc_select`) and then runs the registry's
//! garbage collector. Builds do not push while it runs (and it does not
//! start while a build is in flight).

use std::time::Duration;

use base64::Engine as _;
use kubeify_core::deploy::build::{ReleaseRef, StoredImage, gc_select};
use kubeify_core::validate::ImageRef;
use kubeify_core::{Error as CoreError, OrgId, ServerId};
use kubeify_db::builds as db;
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::{self as servers_db, CommandState, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SigningKey as _};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::secrets::SecretContext;
use crate::state::AppState;

/// `service` of registry tokens.
pub const SERVICE: &str = "kubeify-registry";
/// `iss` of registry tokens.
pub const ISSUER: &str = "kubeify";
/// DNS name in the registry's certificate.
pub const REGISTRY_NAME: &str = "registry.kubeify.internal";
/// TLS certificate lifetime.
const TLS_VALIDITY: time::Duration = time::Duration::days(90);
/// Renew the TLS certificate when less remains.
const TLS_RENEW_BEFORE: time::Duration = time::Duration::days(30);
/// Lifetime of pull tokens (a rollout pulls within minutes).
pub const PULL_TOKEN_TTL: Duration = Duration::from_secs(3600);

fn tls_key_context() -> SecretContext {
    SecretContext::instance("registry.tls_key")
}

fn signer_key_context() -> SecretContext {
    SecretContext::instance("registry.signer_key")
}

/// Encryption context of an org's external registry password.
#[must_use]
pub fn external_context(org: OrgId) -> SecretContext {
    SecretContext::org(org, "registry.external").for_object(org)
}

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::internal(std::io::Error::other(e.to_string()))
}

/// Where built images of an org go.
#[derive(Clone)]
pub struct Target {
    /// `managed` or `external`.
    pub kind: &'static str,
    /// `host:port` (registry part of image references).
    pub address: String,
    /// Path prefix inside the registry (`<org>` for the managed one, the
    /// configured namespace for external ones).
    pub prefix: String,
    /// External user.
    pub username: String,
    /// External password.
    pub password: Zeroizing<String>,
    /// CA bundle (managed registry).
    pub ca_pem: Vec<u8>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("kind", &self.kind)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Target {
    /// The repository of a resource's image (`<prefix>/<resource>[-<svc>]`).
    #[must_use]
    pub fn repository(
        &self,
        org: OrgId,
        resource: kubeify_core::ResourceId,
        component: &str,
    ) -> String {
        if self.kind == "managed" {
            kubeify_core::deploy::naming::registry_repository(
                org.as_uuid(),
                resource.as_uuid(),
                component,
            )
        } else {
            let name = kubeify_core::deploy::naming::registry_repository(
                org.as_uuid(),
                resource.as_uuid(),
                component,
            );
            let tail = name
                .split_once('/')
                .map_or(name.as_str(), |(_, t)| t)
                .to_owned();
            if self.prefix.is_empty() {
                tail
            } else {
                format!("{}/{tail}", self.prefix)
            }
        }
    }
}

/// The CA bundle clients use for the managed registry.
fn ca_pem(state: &AppState) -> Result<String, CoreError> {
    let hub = state.agents.as_ref().ok_or_else(|| {
        CoreError::Conflict(
            "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
        )
    })?;
    Ok(hub.ca().trust_bundle_pem())
}

/// Where an org pushes built images; ensures the managed registry runs.
pub async fn push_target(state: &AppState, org: OrgId) -> Result<Target, CoreError> {
    if let Some(r) = db::org_registry(&state.pool, org).await?
        && r.mode == "external"
    {
        let (url, user, ct) = match (
            &r.external_url,
            &r.external_username,
            &r.credentials_ciphertext,
        ) {
            (Some(u), Some(n), Some(c)) => (u.clone(), n.clone(), c.clone()),
            _ => {
                return Err(CoreError::Conflict(
                    "Finish setting up the external image registry.".into(),
                ));
            }
        };
        let password = state
            .keyring
            .decrypt_str(&external_context(org), &ct)
            .await
            .map_err(CoreError::from)?;
        let (address, prefix) = match url.split_once('/') {
            Some((a, p)) => (a.to_owned(), p.trim_matches('/').to_owned()),
            None => (url.clone(), String::new()),
        };
        return Ok(Target {
            kind: "external",
            address,
            prefix,
            username: user,
            password: Zeroizing::new(password.expose().to_owned()),
            ca_pem: Vec::new(),
        });
    }
    let address = ensure(state).await?;
    Ok(Target {
        kind: "managed",
        prefix: org.as_uuid().simple().to_string(),
        address,
        username: String::new(),
        password: Zeroizing::new(String::new()),
        ca_pem: ca_pem(state)?.into_bytes(),
    })
}

/// The server the managed registry runs on: the chosen one, else the
/// (first) control-plane host.
async fn registry_server(
    state: &AppState,
    chosen: Option<ServerId>,
) -> Result<ServerId, CoreError> {
    if let Some(s) = chosen {
        return Ok(s);
    }
    let servers = servers_db::list_servers(&state.pool, false).await?;
    servers
        .iter()
        .filter(|s| s.is_control_plane)
        .min_by_key(|s| (s.status != ServerStatus::Online, s.enrolled_at))
        .map(|s| s.id)
        .ok_or_else(|| {
            CoreError::Conflict(
                "Choose a server for the image registry. The main Kubeify server has no connected Kubeify agent.".into(),
            )
        })
}

/// The mesh address the registry binds to on `server` (or the
/// `deploy.registry_bind` override for development and tests).
async fn bind_address(state: &AppState, server: ServerId) -> Result<String, CoreError> {
    if let Some(b) = &state.config.deploy.registry_bind {
        return Ok(b.clone());
    }
    let addr = sqlx::query_scalar!(
        r#"SELECT host(address) AS "address!" FROM mesh_addresses
           WHERE server_id = $1 AND released_at IS NULL"#,
        server.as_uuid(),
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(kubeify_db::DbError::from)?;
    addr.ok_or_else(|| {
        CoreError::Conflict(
            "The image registry is only available on the private network. Wait for its server to get a private address.".into(),
        )
    })
}

/// A self-signed ECDSA certificate whose key signs registry tokens.
fn new_signer(now: OffsetDateTime) -> Result<(String, Zeroizing<Vec<u8>>), CoreError> {
    let key = KeyPair::generate().map_err(internal)?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Kubeify registry token signer");
    params.distinguished_name = dn;
    params.not_before = now - time::Duration::minutes(10);
    params.not_after = now + time::Duration::days(3650);
    let cert = params.self_signed(&key).map_err(internal)?;
    Ok((cert.pem(), Zeroizing::new(key.serialize_der())))
}

/// Ensures the managed registry runs (certificates current, container
/// up on its server) and returns its `host:port`.
pub async fn ensure(state: &AppState) -> Result<String, CoreError> {
    let hub = state.agents.as_ref().ok_or_else(|| {
        CoreError::Conflict(
            "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
        )
    })?;
    let reg = db::managed_registry(&state.pool).await?;
    if !reg.enabled {
        return Err(CoreError::Conflict(
            "Turn on Kubeify’s image registry or set up an external one for this organization."
                .into(),
        ));
    }
    // Never on the mesh backup store's port (both listen on the mesh
    // address; the registry host is often a mesh destination too).
    let store_port = kubeify_db::backups::get_settings(&state.pool)
        .await?
        .mesh_store_port;
    if store_port == reg.port {
        return Err(CoreError::Conflict(format!(
            "Backup storage and the image registry both use port {store_port} on the private network. Change one port in backup or image registry settings."
        )));
    }
    let server = registry_server(state, reg.server_id).await?;
    let bind = bind_address(state, server).await?;
    let port = u16::try_from(reg.port).unwrap_or(kubeify_core::deploy::ports::REGISTRY_PORT);
    let address = if bind.contains(':') {
        format!("[{bind}]:{port}")
    } else {
        format!("{bind}:{port}")
    };
    let now = OffsetDateTime::now_utc();
    // Key material (under the row lock, so instances agree).
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let mut locked = db::lock_managed_registry(&mut tx).await?;
    let names_ok = locked
        .tls_cert_pem
        .as_deref()
        .and_then(|p| cert_has_ip(p, &bind))
        .unwrap_or(false);
    let tls_due = locked
        .tls_not_after
        .is_none_or(|t| t - now < TLS_RENEW_BEFORE);
    if locked.signer_cert_pem.is_none() || tls_due || !names_ok {
        let (signer_pem, signer_key) =
            match (&locked.signer_cert_pem, &locked.signer_key_ciphertext) {
                (Some(p), Some(k)) => (
                    p.clone(),
                    Zeroizing::new(
                        state
                            .keyring
                            .decrypt(&signer_key_context(), k)
                            .await
                            .map_err(CoreError::from)?
                            .expose()
                            .to_vec(),
                    ),
                ),
                _ => new_signer(now)?,
            };
        let cert = hub
            .ca()
            .issue_service(
                "Kubeify registry",
                &[bind.clone(), REGISTRY_NAME.to_owned()],
                TLS_VALIDITY,
                now,
            )
            .map_err(internal)?;
        let tls_key_ct = state
            .keyring
            .encrypt(&tls_key_context(), cert.key_pem.as_bytes())
            .await
            .map_err(CoreError::from)?;
        let signer_ct = state
            .keyring
            .encrypt(&signer_key_context(), &signer_key)
            .await
            .map_err(CoreError::from)?;
        db::set_registry_material(
            &mut tx,
            &db::RegistryMaterial {
                tls_cert_pem: &cert.chain_pem,
                tls_key_ciphertext: &tls_key_ct,
                tls_not_after: cert.not_after,
                signer_cert_pem: &signer_pem,
                signer_key_ciphertext: &signer_ct,
            },
        )
        .await?;
        locked.tls_cert_pem = Some(cert.chain_pem);
        locked.tls_key_ciphertext = Some(tls_key_ct);
        locked.signer_cert_pem = Some(signer_pem);
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    let (Some(tls_pem), Some(tls_key_ct), Some(signer_pem)) = (
        &locked.tls_cert_pem,
        &locked.tls_key_ciphertext,
        &locked.signer_cert_pem,
    ) else {
        return Err(internal("registry key material missing"));
    };
    // Where clients without a token of their own (k3s nodes) fetch one:
    // the token endpoint on the control plane's mesh entrypoint.
    let realm = crate::clusters::registry::realm(state).await?;
    let mut h = Sha256::new();
    for part in [
        state.config.deploy.registry_image.as_str(),
        tls_pem,
        signer_pem,
        &bind,
        &port.to_string(),
        &realm,
    ] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    let hash = hex::encode(&h.finalize()[..16]);
    let fresh = locked.config_hash.as_deref() == Some(hash.as_str())
        && locked.running_on == Some(server)
        && locked.address.as_deref() == Some(address.as_str())
        && locked.last_error.is_none()
        && locked
            .ensured_at
            .is_some_and(|t| now - t < time::Duration::minutes(10));
    if fresh {
        return Ok(address);
    }
    let tls_key = state
        .keyring
        .decrypt(&tls_key_context(), tls_key_ct)
        .await
        .map_err(CoreError::from)?;
    let cmd = AgentCommand::RegistryEnsure(Box::new(pb::RegistryEnsure {
        image: state.config.deploy.registry_image.clone(),
        bind_address: bind.clone(),
        port: u32::from(port),
        tls_cert_pem: tls_pem.clone().into_bytes(),
        tls_key_pem: tls_key.expose().to_vec(),
        token_cert_pem: signer_pem.clone().into_bytes(),
        service: SERVICE.to_owned(),
        issuer: ISSUER.to_owned(),
        realm,
        config_hash: hash.clone(),
    }));
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(60),
        timeout: Some(Duration::from_secs(600)),
        idempotency_key: Some(format!(
            "registry:ensure:{hash}:{}",
            now.unix_timestamp() / 600
        )),
        requested_by: "registry".to_owned(),
    };
    let out = hub.run(server, &cmd, &opts).await.map_err(|e| {
        CoreError::Conflict(format!(
            "Kubeify couldn’t reach the image registry server. Details: {e}"
        ))
    })?;
    if out.state != CommandState::Succeeded {
        let msg = out
            .error_message
            .clone()
            .unwrap_or_else(|| "The image registry didn’t start.".to_owned());
        db::set_registry_state(&state.pool, None, None, None, Some(&msg)).await?;
        return Err(CoreError::Conflict(format!(
            "Kubeify’s image registry isn’t available. Details: {msg}"
        )));
    }
    // A move to another server: the old container stays until removed by
    // an admin (its images are not migrated).
    if let Some(prev) = locked.running_on
        && prev != server
    {
        tracing::warn!(previous = %prev, now = %server, "the managed registry moved; images stay on the previous server");
    }
    db::set_registry_state(&state.pool, Some(&address), Some(server), Some(&hash), None).await?;
    Ok(address)
}

/// Whether a PEM certificate names `ip` (or the name) in its SANs.
fn cert_has_ip(pem: &str, name: &str) -> Option<bool> {
    let block = pem.split("-----END CERTIFICATE-----").next()?;
    let b64: String = block.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    let ip: Option<std::net::IpAddr> = name.parse().ok();
    let Some(san) = cert.subject_alternative_name().ok()? else {
        return Some(false);
    };
    Some(san.value.general_names.iter().any(|g| match g {
        x509_parser::extensions::GeneralName::IPAddress(b) => match ip {
            Some(std::net::IpAddr::V4(v4)) => *b == v4.octets().as_slice(),
            Some(std::net::IpAddr::V6(v6)) => *b == v6.octets().as_slice(),
            None => false,
        },
        x509_parser::extensions::GeneralName::DNSName(d) => *d == name,
        _ => false,
    }))
}

/// DER ECDSA signature → JOSE `r || s` (32 bytes each).
fn der_to_jose(der: &[u8]) -> Option<Vec<u8>> {
    fn read_len(b: &[u8], i: &mut usize) -> Option<usize> {
        let first = *b.get(*i)?;
        *i += 1;
        if first < 0x80 {
            return Some(usize::from(first));
        }
        let n = usize::from(first & 0x7f);
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | usize::from(*b.get(*i)?);
            *i += 1;
        }
        Some(len)
    }
    let mut i = 0;
    if *der.get(i)? != 0x30 {
        return None;
    }
    i += 1;
    read_len(der, &mut i)?;
    let mut out = Vec::with_capacity(64);
    for _ in 0..2 {
        if *der.get(i)? != 0x02 {
            return None;
        }
        i += 1;
        let len = read_len(der, &mut i)?;
        let mut v: &[u8] = der.get(i..i + len)?;
        i += len;
        while v.len() > 32 && v.first() == Some(&0) {
            v = &v[1..];
        }
        if v.len() > 32 {
            return None;
        }
        out.extend(std::iter::repeat_n(0, 32 - v.len()));
        out.extend_from_slice(v);
    }
    Some(out)
}

/// Access a token grants: repository → actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// Repository.
    pub repository: String,
    /// `pull`, `push`, `delete`.
    pub actions: Vec<&'static str>,
}

/// Mints a registry token (ES256 JWT with the signer certificate in `x5c`).
pub async fn token(
    state: &AppState,
    access: &[Access],
    ttl: Duration,
) -> Result<Zeroizing<String>, CoreError> {
    token_for(state, "kubeify", access, ttl).await
}

/// Mints a registry token for `subject` (`kubeify` for the control plane's
/// own pushes and pulls, `cluster:<id>` for a cluster's nodes).
pub async fn token_for(
    state: &AppState,
    subject: &str,
    access: &[Access],
    ttl: Duration,
) -> Result<Zeroizing<String>, CoreError> {
    let reg = db::managed_registry(&state.pool).await?;
    let (Some(cert_pem), Some(key_ct)) = (reg.signer_cert_pem, reg.signer_key_ciphertext) else {
        return Err(CoreError::Conflict(
            "Set up Kubeify’s image registry first.".into(),
        ));
    };
    let key_der = state
        .keyring
        .decrypt(&signer_key_context(), &key_ct)
        .await
        .map_err(CoreError::from)?;
    let key = KeyPair::try_from(key_der.expose()).map_err(internal)?;
    let cert_b64: String = cert_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut jti = [0_u8; 16];
    getrandom::fill(&mut jti).map_err(internal)?;
    let header = json!({"alg": "ES256", "typ": "JWT", "x5c": [cert_b64]});
    let claims = claims(subject, access, now, ttl, &hex::encode(jti));
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signing_input = format!(
        "{}.{}",
        b64.encode(header.to_string()),
        b64.encode(claims.to_string())
    );
    let der = key.sign(signing_input.as_bytes()).map_err(internal)?;
    let sig = der_to_jose(&der).ok_or_else(|| internal("unexpected signature encoding"))?;
    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        b64.encode(sig)
    )))
}

/// The claims of a registry token (distribution's token format).
#[must_use]
pub fn claims(subject: &str, access: &[Access], now: i64, ttl: Duration, jti: &str) -> Value {
    json!({
        "iss": ISSUER,
        "sub": subject,
        "aud": SERVICE,
        "iat": now,
        "nbf": now - 60,
        "exp": now + i64::try_from(ttl.as_secs()).unwrap_or(3600),
        "jti": jti,
        "access": access.iter().map(|a| json!({
            "type": "repository", "name": a.repository, "actions": a.actions,
        })).collect::<Vec<_>>(),
    })
}

/// The error for an image in another resource's managed-registry
/// repository (422).
#[must_use]
pub fn foreign_repository_error(field: &str, image: &str) -> CoreError {
    CoreError::InvalidInput(vec![kubeify_core::error::FieldError {
        field: field.to_owned(),
        code: "registry_repository_not_owned".to_owned(),
        message: format!(
            "Kubeify’s image registry only lets this resource download images built for it. Choose one of those images instead of {image}."
        ),
    }])
}

/// Refuses `image` when it lives in the managed registry under a
/// repository the resource does not own (another resource's, project's or
/// org's built images). Images elsewhere are not this check's business.
pub async fn check_pull_scope(
    state: &AppState,
    org: OrgId,
    resource: kubeify_core::ResourceId,
    image: &str,
    field: &str,
) -> Result<(), CoreError> {
    let Ok(r) = ImageRef::parse(image) else {
        return Ok(());
    };
    let reg = db::managed_registry(&state.pool).await?;
    if reg.address.as_deref() == Some(r.registry())
        && !kubeify_core::deploy::naming::owns_registry_repository(
            org.as_uuid(),
            resource.as_uuid(),
            r.repository(),
        )
    {
        return Err(foreign_repository_error(field, image));
    }
    Ok(())
}

/// Pull credentials for `image` when it lives in the managed registry (a
/// short-lived token for its repository plus the CA bundle). Only the
/// resource's own repositories get a token; any other managed-registry
/// repository is refused ([`foreign_repository_error`]).
pub async fn pull_auth(
    state: &AppState,
    org: OrgId,
    resource: kubeify_core::ResourceId,
    image: &str,
) -> Result<Option<pb::RegistryAuth>, CoreError> {
    let Ok(r) = ImageRef::parse(image) else {
        return Ok(None);
    };
    let reg = db::managed_registry(&state.pool).await?;
    if reg.address.as_deref() != Some(r.registry()) {
        return Ok(None);
    }
    if !kubeify_core::deploy::naming::owns_registry_repository(
        org.as_uuid(),
        resource.as_uuid(),
        r.repository(),
    ) {
        return Err(foreign_repository_error("image", image));
    }
    let token = token(
        state,
        &[Access {
            repository: r.repository().to_owned(),
            actions: vec!["pull"],
        }],
        PULL_TOKEN_TTL,
    )
    .await?;
    Ok(Some(pb::RegistryAuth {
        server: r.registry().to_owned(),
        username: String::new(),
        password: String::new(),
        registry_token: token.as_str().to_owned(),
        ca_pem: ca_pem(state)?.into_bytes(),
    }))
}

/// Registry garbage collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryGcJob {
    /// Requested by (`schedule` or a user label).
    pub requested_by: String,
}

impl Job for RegistryGcJob {
    const KIND: &'static str = "registry.gc";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Handler for [`RegistryGcJob`].
#[derive(Debug, Clone)]
pub struct RegistryGcHandler {
    /// Server state.
    pub state: AppState,
}

fn digests_of(d: &db::GcDeployment) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: &str| {
        if let Ok(r) = ImageRef::parse(s)
            && let Some(dg) = r.digest()
        {
            out.push(dg.as_str().to_owned());
        }
    };
    if let Some(i) = &d.image_digest {
        push(i);
    }
    for svc in d.config["build"]["images"].as_array().into_iter().flatten() {
        if let Some(p) = svc["pinned"].as_str() {
            push(p);
        }
    }
    for svc in d.config["compose"]["services"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(p) = svc["image"].as_str() {
            push(p);
        }
    }
    out
}

/// The managed-registry images a deployment's `built_images` records (at
/// the registry's current `address`). A per-platform image an index lists
/// (`child_of`, n86) lives and goes with its index: it counts as the
/// index's digest.
fn stored_images(
    resource: uuid::Uuid,
    built: Option<&Value>,
    address: Option<&str>,
) -> Vec<StoredImage> {
    built
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|i| {
            i["registry"] == "managed" && address.is_some() && i["address"].as_str() == address
        })
        .filter_map(|i| {
            Some(StoredImage {
                resource,
                repository: i["repository"].as_str()?.to_owned(),
                tag: i["tag"].as_str()?.to_owned(),
                digest: i["child_of"]
                    .as_str()
                    .or_else(|| i["digest"].as_str())?
                    .to_owned(),
            })
        })
        .collect()
}

/// What the collector would delete now.
pub async fn gc_plan(state: &AppState) -> Result<Vec<(String, String)>, CoreError> {
    let rows = db::gc_deployments(&state.pool).await?;
    let reg = db::managed_registry(&state.pool).await?;
    let mut releases = Vec::new();
    let mut images = Vec::new();
    for d in &rows {
        let state_s = d.state.as_str();
        releases.push(ReleaseRef {
            resource: d.resource_id.as_uuid(),
            number: d.number,
            release: state_s == "succeeded"
                && matches!(d.trigger.as_str(), "deploy" | "redeploy" | "rollback"),
            active: matches!(state_s, "queued" | "building" | "pushing" | "deploying"),
            current: d.current,
            digests: digests_of(d),
            keep: u32::try_from(d.keep_images.unwrap_or(5)).unwrap_or(5),
        });
        images.extend(stored_images(
            d.resource_id.as_uuid(),
            d.built_images.as_ref(),
            reg.address.as_deref(),
        ));
    }
    let mut plan = gc_select(&releases, &images);
    // Shared build cache (n87): tags of evicted or cleared caches and of
    // deleted resources. A cache tag a build still uses is never selected.
    if let Some(address) = reg.address.as_deref() {
        for (_, repo, tag) in
            kubeify_db::build_insights::collectable_cache_tags(&state.pool, address).await?
        {
            plan.push((repo, tag));
        }
        plan.sort();
        plan.dedup();
    }
    Ok(plan)
}

/// After a collection deleted `deleted`: the cache entries whose tags are
/// gone are forgotten (n87).
async fn forget_collected_caches(
    state: &AppState,
    deleted: &[(String, String)],
) -> Result<(), CoreError> {
    let reg = db::managed_registry(&state.pool).await?;
    let Some(address) = reg.address.as_deref() else {
        return Ok(());
    };
    let gone: Vec<uuid::Uuid> =
        kubeify_db::build_insights::collectable_cache_tags(&state.pool, address)
            .await?
            .into_iter()
            .filter(|(_, r, t)| deleted.iter().any(|(dr, dt)| dr == r && dt == t))
            .map(|(id, _, _)| id)
            .collect();
    kubeify_db::build_insights::delete_entries(&state.pool, &gone).await?;
    Ok(())
}

/// The releases whose images a collection deleting `plan` removes (their
/// managed-registry images are gone: recorded as retired).
pub async fn gc_retired(
    state: &AppState,
    plan: &[(String, String)],
) -> Result<Vec<kubeify_core::DeploymentId>, CoreError> {
    let deleted: std::collections::BTreeSet<(&str, &str)> =
        plan.iter().map(|(r, t)| (r.as_str(), t.as_str())).collect();
    let mut digests: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let rows = db::gc_deployments(&state.pool).await?;
    for d in &rows {
        for i in d
            .built_images
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(repo), Some(tag), Some(digest)) = (
                i["repository"].as_str(),
                i["tag"].as_str(),
                i["digest"].as_str(),
            ) && deleted.contains(&(repo, tag))
            {
                digests.insert(digest.to_owned());
            }
        }
    }
    // Releases running a deleted image; and any other deployment whose
    // managed-registry tags are all gone (marked so history retention may
    // delete the row: the collector no longer needs it).
    let all_tags_deleted = |d: &db::GcDeployment| {
        let mut tags = d
            .built_images
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|i| i["registry"] == "managed")
            .peekable();
        tags.peek().is_some()
            && tags.all(|i| {
                deleted.contains(&(
                    i["repository"].as_str().unwrap_or_default(),
                    i["tag"].as_str().unwrap_or_default(),
                ))
            })
    };
    Ok(rows
        .iter()
        .filter(|d| {
            let release = d.state == "succeeded"
                && matches!(d.trigger.as_str(), "deploy" | "redeploy" | "rollback");
            if release {
                digests_of(d).iter().any(|g| digests.contains(g))
            } else {
                all_tags_deleted(d)
            }
        })
        .map(|d| d.id)
        .collect())
}

impl JobHandler for RegistryGcHandler {
    type Job = RegistryGcJob;

    async fn handle(&self, _job: RegistryGcJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(hub) = state.agents.as_ref() else {
            return Ok(());
        };
        let reg = db::managed_registry(&state.pool).await?;
        let Some(server) = reg.running_on else {
            return Ok(());
        };
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let started = db::start_registry_gc(&mut tx).await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        if !started {
            // A build is in flight (or another collection runs): the
            // maintenance leader schedules the next attempt.
            tracing::debug!("registry garbage collection skipped: builds in flight");
            return Ok(());
        }
        let result = async {
            let plan = gc_plan(state)
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?;
            let _ = ctx
                .progress(Some(10), &format!("Removing old images ({})", plan.len()))
                .await;
            let cmd = AgentCommand::RegistryGc(Box::new(pb::RegistryGc {
                tags: plan
                    .iter()
                    .map(|(r, t)| pb::RegistryTag {
                        repository: r.clone(),
                        tag: t.clone(),
                    })
                    .collect(),
            }));
            let opts = DispatchOptions {
                deliver_within: Duration::from_secs(300),
                timeout: Some(Duration::from_secs(3000)),
                idempotency_key: Some(format!("registry:gc:{}:{}", ctx.id(), ctx.attempt())),
                requested_by: format!("job:{}", ctx.id()),
            };
            let out = hub
                .run(server, &cmd, &opts)
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?;
            match (&out.state, &out.output) {
                (CommandState::Succeeded, Some(CommandOutput::RegistryGc(r))) => {
                    // Releases whose tags were actually deleted leave the
                    // rollback window for good. Agents from before the
                    // `deleted` list report a count only: all of the plan
                    // when it matches.
                    let deleted: Vec<(String, String)> = if r.deleted.is_empty()
                        && usize::try_from(r.deleted_tags).ok() == Some(plan.len())
                    {
                        plan.clone()
                    } else {
                        r.deleted
                            .iter()
                            .filter(|t| {
                                plan.iter()
                                    .any(|(pr, pt)| *pr == t.repository && *pt == t.tag)
                            })
                            .map(|t| (t.repository.clone(), t.tag.clone()))
                            .collect()
                    };
                    if let Err(e) = forget_collected_caches(state, &deleted).await {
                        tracing::warn!(error = %e, "cannot forget collected build caches");
                    }
                    match gc_retired(state, &deleted).await {
                        Ok(ids) => {
                            if let Err(e) =
                                kubeify_db::deploy::mark_images_retired(&state.pool, &ids).await
                            {
                                tracing::warn!(error = %e, "cannot record retired releases");
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "cannot record retired releases"),
                    }
                    Ok(json!({
                        "deleted_tags": r.deleted_tags,
                        "selected": plan.len(),
                        "output": r.output,
                    }))
                }
                _ => Err(JobError::retryable(out.error_message.unwrap_or_else(
                    || "Kubeify couldn’t clean up old images.".into(),
                ))),
            }
        }
        .await;
        let value = match &result {
            Ok(v) => v.clone(),
            Err(e) => json!({"error": e.to_string()}),
        };
        db::finish_registry_gc(&state.pool, &value).await?;
        result.map(|_| ())
    }
}

/// Queues garbage collection when it is due (maintenance leader).
pub async fn maybe_schedule_gc(state: &AppState) -> Result<(), kubeify_db::DbError> {
    let reg = db::managed_registry(&state.pool).await?;
    if reg.running_on.is_none() {
        return Ok(());
    }
    let interval = time::Duration::try_from(state.config.deploy.registry_gc_interval)
        .unwrap_or(time::Duration::days(1));
    let Some(last) = reg.gc_finished_at else {
        // The first interval starts when the registry first runs.
        db::finish_registry_gc(&state.pool, &json!({"scheduled": true})).await?;
        return Ok(());
    };
    let due = OffsetDateTime::now_utc() - last >= interval;
    if !due || reg.gc_started_at.is_some() {
        return Ok(());
    }
    // At most one attempt per hour while due (an attempt is skipped while
    // builds are in flight).
    let slot = OffsetDateTime::now_utc().unix_timestamp() / 3600;
    state
        .queue
        .enqueue(
            &RegistryGcJob {
                requested_by: "schedule".into(),
            },
            EnqueueOptions::new().idempotency_key(format!("registry:gc:{slot}")),
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_children_live_and_go_with_their_index() {
        use kubeify_core::deploy::build::{ReleaseRef, gc_select};
        let res = uuid::Uuid::from_u128(7);
        let idx = format!("sha256:{}", "a".repeat(64));
        let old_idx = format!("sha256:{}", "b".repeat(64));
        let entry = |tag: &str, digest: &str, child_of: Option<&str>| {
            let mut v = json!({"registry": "managed", "address": "10.0.0.1:8447",
                "repository": "o/r", "tag": tag, "digest": digest});
            if let Some(c) = child_of {
                v["child_of"] = json!(c);
            }
            v
        };
        let new_built = json!([
            entry("new", &idx, None),
            entry(
                "new-linux-amd64",
                &format!("sha256:{}", "c".repeat(64)),
                Some(&idx)
            ),
            entry(
                "new-linux-arm64",
                &format!("sha256:{}", "d".repeat(64)),
                Some(&idx)
            ),
        ]);
        let old_built = json!([
            entry("old", &old_idx, None),
            entry(
                "old-linux-amd64",
                &format!("sha256:{}", "e".repeat(64)),
                Some(&old_idx)
            ),
        ]);
        let mut images = stored_images(res, Some(&new_built), Some("10.0.0.1:8447"));
        images.extend(stored_images(res, Some(&old_built), Some("10.0.0.1:8447")));
        assert_eq!(images.len(), 5);
        // Another registry address (or none configured): nothing to collect.
        assert!(stored_images(res, Some(&new_built), Some("10.0.0.2:8447")).is_empty());
        assert!(stored_images(res, Some(&new_built), None).is_empty());
        let release = |number: i32, digest: &str, current: bool| ReleaseRef {
            resource: res,
            number,
            release: true,
            active: false,
            current,
            digests: vec![digest.to_owned()],
            keep: 1,
        };
        let plan = gc_select(
            &[release(2, &idx, true), release(1, &old_idx, false)],
            &images,
        );
        // The current index keeps its children; the old index goes with its.
        assert_eq!(
            plan,
            vec![
                ("o/r".to_owned(), "old".to_owned()),
                ("o/r".to_owned(), "old-linux-amd64".to_owned()),
            ]
        );
    }

    #[test]
    fn der_signatures_convert_to_jose() {
        // SEQUENCE { INTEGER 0x00ff..(33 bytes), INTEGER 0x01 }
        let mut der = vec![0x30, 0x26, 0x02, 0x21, 0x00];
        der.extend(std::iter::repeat_n(0xff, 32));
        der.extend([0x02, 0x01, 0x01]);
        let jose = der_to_jose(&der).unwrap();
        assert_eq!(jose.len(), 64);
        assert!(jose[..32].iter().all(|b| *b == 0xff));
        assert_eq!(jose[63], 1);
        assert!(jose[32..63].iter().all(|b| *b == 0));
        assert!(der_to_jose(&[0x31]).is_none());
    }

    /// A cluster's pull token: its subject, the registry as audience,
    /// short-lived, only the granted repositories, only `pull`.
    #[test]
    fn node_token_claims() {
        let c = claims(
            "cluster:abc",
            &[Access {
                repository: "o/r".into(),
                actions: vec!["pull"],
            }],
            1_000,
            Duration::from_secs(300),
            "j",
        );
        assert_eq!(c["sub"], "cluster:abc");
        assert_eq!(c["aud"], SERVICE);
        assert_eq!(c["iss"], ISSUER);
        assert_eq!(c["exp"], 1_300);
        assert_eq!(c["nbf"], 940);
        assert_eq!(
            c["access"],
            json!([{"type": "repository", "name": "o/r", "actions": ["pull"]}])
        );
        assert_eq!(
            claims("s", &[], 0, Duration::from_secs(1), "j")["access"],
            json!([])
        );
    }

    #[test]
    fn signer_and_sans() {
        let (pem, key) = new_signer(OffsetDateTime::now_utc()).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        let kp = KeyPair::try_from(key.as_slice()).unwrap();
        let sig = kp.sign(b"msg").unwrap();
        assert_eq!(der_to_jose(&sig).unwrap().len(), 64);
        assert_eq!(cert_has_ip(&pem, "10.0.0.1"), Some(false));
    }
}
