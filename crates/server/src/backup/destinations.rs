//! Backup destinations on the control plane: encrypted configurations,
//! where each destination is reached from, connection tests, the mesh
//! store on storing servers, and deleting backups from a destination.
//!
//! - **Credentials** (S3 secret keys, SFTP passwords/keys, mesh tokens)
//!   live only inside `config_ciphertext`, encrypted with the org's data
//!   key (instance key for instance-scope destinations) and bound to the
//!   row; the API never returns them.
//! - **Where operations run**: S3 and SFTP are reached from the control
//!   plane (tests, retention) and from agents (backups, restores); `local`
//!   only from its server's agent; `mesh` from agents (node certificates).

use std::collections::HashMap;
use std::time::Duration;

use kubeify_backup::artifact;
use kubeify_backup::destination::mesh::{self as mesh_dest, MeshConfig};
use kubeify_backup::destination::{self, Destination, DestinationConfig, OpenContext};
use kubeify_core::node::NodeIdentity;
use kubeify_core::{Error as CoreError, OrgId, ServerId};
use kubeify_db::backups as db;
use kubeify_proto::agent::v1 as pb;
use serde::Serialize;
use uuid::Uuid;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::secrets::SecretContext;
use crate::state::AppState;

/// Secret purpose of destination configurations.
pub const PURPOSE: &str = "backup.destination";

/// The secret context of a destination's configuration.
#[must_use]
pub fn context(org: Option<Uuid>, id: Uuid) -> SecretContext {
    match org {
        Some(o) => SecretContext::org(OrgId::from_uuid(o), PURPOSE),
        None => SecretContext::instance(PURPOSE),
    }
    .for_object(id)
}

/// Encrypts a configuration for the row `id`.
pub async fn seal(
    state: &AppState,
    org: Option<Uuid>,
    id: Uuid,
    cfg: &DestinationConfig,
) -> Result<Vec<u8>, CoreError> {
    let raw = zeroize::Zeroizing::new(serde_json::to_vec(cfg).map_err(CoreError::internal)?);
    Ok(state.keyring.encrypt(&context(org, id), &raw).await?)
}

/// Decrypts a destination's configuration.
pub async fn open_config(
    state: &AppState,
    d: &db::Destination,
) -> Result<DestinationConfig, CoreError> {
    let raw = state
        .keyring
        .decrypt(&context(d.org_id, d.id), &d.config_ciphertext)
        .await?;
    serde_json::from_slice(raw.expose()).map_err(CoreError::internal)
}

/// A destination row and its decrypted configuration.
pub async fn resolve_config(
    state: &AppState,
    id: Uuid,
) -> Result<(db::Destination, DestinationConfig), CoreError> {
    let d = db::get_destination(&state.pool, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "backup destination",
            id: id.to_string(),
        })?;
    let cfg = open_config(state, &d).await?;
    Ok((d, cfg))
}

/// What an agent needs to use a destination (the command carrying it is
/// sealed).
pub async fn spec(
    state: &AppState,
    d: &db::Destination,
) -> Result<pb::BackupDestinationSpec, CoreError> {
    let mut cfg = open_config(state, d).await?;
    let settings = db::get_settings(&state.pool).await?;
    // The store listens on the current port (re-synced before each use);
    // the endpoint recorded at creation may name an earlier one (8447
    // before decision n41, or a since-changed setting).
    if let DestinationConfig::Mesh(m) = &mut cfg {
        m.endpoint = current_store_endpoint(&m.endpoint, settings.mesh_store_port);
    }
    Ok(pb::BackupDestinationSpec {
        id: d.id.to_string(),
        config_json: serde_json::to_string(&cfg).map_err(CoreError::internal)?,
        allow_private_endpoints: settings.allow_private_endpoints,
    })
}

/// Where operations on a destination run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// In the control plane (S3, SFTP).
    ControlPlane,
    /// On a server's agent (local disk, mesh store).
    Agent(ServerId),
}

/// The site of a destination.
#[must_use]
pub fn site(d: &db::Destination) -> Site {
    match (d.kind.as_str(), d.server_id) {
        ("local" | "mesh", Some(s)) => Site::Agent(ServerId::from_uuid(s)),
        _ => Site::ControlPlane,
    }
}

/// Whether a pipeline on `server` can use `d` (`Err`: why not).
pub fn usable_from(d: &db::Destination, server: ServerId) -> Result<(), String> {
    match (d.kind.as_str(), d.server_id) {
        ("local", Some(s)) if s != server.as_uuid() => Err(format!(
            "{} is a directory on another server; use a mesh destination to store backups on another server",
            d.name
        )),
        _ => Ok(()),
    }
}

/// Opens a destination in the control plane (S3, SFTP).
pub async fn open_here(
    state: &AppState,
    cfg: &DestinationConfig,
) -> Result<Box<dyn Destination>, CoreError> {
    let settings = db::get_settings(&state.pool).await?;
    destination::open(
        cfg,
        &OpenContext {
            allow_private_endpoints: settings.allow_private_endpoints,
            mesh_tls: None,
            read_only: false,
        },
    )
    .await
    .map_err(|e| CoreError::Conflict(format!("the destination cannot be reached: {e}")))
}

/// Result of a connection test.
#[derive(Debug, Clone, Default, Serialize, utoipa::ToSchema)]
pub struct TestOutcome {
    /// Write, read back and delete succeeded.
    pub ok: bool,
    /// Plain-language outcome.
    pub message: String,
    /// SFTP: the host key the server presented (pin it to use the
    /// destination).
    pub observed_host_key: Option<String>,
    /// SFTP: its SHA-256 fingerprint.
    pub observed_host_key_fingerprint: Option<String>,
    /// Round trip in milliseconds.
    pub latency_ms: u64,
}

fn agent_opts(requested_by: &str, timeout: Duration) -> DispatchOptions {
    DispatchOptions {
        deliver_within: Duration::from_secs(60),
        timeout: Some(timeout),
        idempotency_key: None,
        requested_by: requested_by.to_owned(),
    }
}

/// Tests a destination where it is used and records the outcome.
pub async fn test(state: &AppState, d: &db::Destination) -> Result<TestOutcome, CoreError> {
    let cfg = open_config(state, d).await?;
    let out = match site(d) {
        Site::ControlPlane => {
            let settings = db::get_settings(&state.pool).await?;
            match destination::test_connection(
                &cfg,
                &OpenContext {
                    allow_private_endpoints: settings.allow_private_endpoints,
                    mesh_tls: None,
                    read_only: false,
                },
            )
            .await
            {
                Ok(r) => TestOutcome {
                    ok: r.ok,
                    message: r.message,
                    observed_host_key: r.observed_host_key,
                    observed_host_key_fingerprint: r.observed_host_key_fingerprint,
                    latency_ms: r.latency_ms,
                },
                Err(e) => TestOutcome {
                    ok: false,
                    message: e.to_string(),
                    ..TestOutcome::default()
                },
            }
        }
        Site::Agent(server) => {
            if d.kind == "mesh" {
                sync_store(state, server).await?;
            }
            let cmd = AgentCommand::BackupDestinationTest(Box::new(pb::BackupDestinationTest {
                destination: Some(spec(state, d).await?),
                list_prefix: String::new(),
            }));
            let o = super::hub(state)?
                .run(
                    server,
                    &cmd,
                    &agent_opts(
                        &format!("backup-destination-test:{}", d.id),
                        Duration::from_secs(120),
                    ),
                )
                .await
                .map_err(|e| CoreError::Unavailable(e.to_string()))?;
            match o.output {
                Some(CommandOutput::BackupDestinationTest(r)) => TestOutcome {
                    ok: r.ok,
                    message: r.message,
                    observed_host_key: None,
                    observed_host_key_fingerprint: None,
                    latency_ms: r.latency_ms,
                },
                _ => TestOutcome {
                    ok: false,
                    message: o
                        .error_message
                        .unwrap_or_else(|| format!("the agent command ended {}", o.state.as_str())),
                    ..TestOutcome::default()
                },
            }
        }
    };
    db::set_destination_test(&state.pool, d.id, out.ok, &out.message).await?;
    Ok(out)
}

/// `endpoint` (`address:port`) with the mesh store's current port;
/// unchanged when it does not parse or the port is out of range.
fn current_store_endpoint(endpoint: &str, store_port: i32) -> String {
    match (
        endpoint.parse::<std::net::SocketAddr>(),
        u16::try_from(store_port),
    ) {
        (Ok(mut a), Ok(p)) => {
            a.set_port(p);
            a.to_string()
        }
        _ => endpoint.to_owned(),
    }
}

/// A new mesh destination's configuration (stored on `server`).
pub async fn new_mesh_config(
    state: &AppState,
    id: Uuid,
    server: ServerId,
) -> Result<MeshConfig, CoreError> {
    let address = db::mesh_address(&state.pool, server.as_uuid())
        .await?
        .ok_or_else(|| {
            CoreError::Conflict(
                "the server has no private mesh address yet: mesh destinations are reached over the mesh only"
                    .into(),
            )
        })?;
    let ip: std::net::IpAddr = address
        .split('/')
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|_| {
            CoreError::Conflict(format!("the server's mesh address {address} is not an IP"))
        })?;
    let settings = db::get_settings(&state.pool).await?;
    check_store_port(state, settings.mesh_store_port).await?;
    let port = u16::try_from(settings.mesh_store_port).unwrap_or(mesh_dest::DEFAULT_PORT);
    let trust_domain = super::hub(state)?.ca().trust_domain();
    Ok(MeshConfig {
        endpoint: std::net::SocketAddr::new(ip, port).to_string(),
        server_uri: NodeIdentity::Server(server).uri(&trust_domain),
        namespace: id.simple().to_string(),
        token: crate::ops::databases::random_secret(43),
    })
}

/// Refuses a mesh store port equal to the managed registry's: both listen
/// on the mesh address, and the registry host is often a mesh destination
/// too (the second listener would fail to bind).
///
/// # Errors
///
/// `Conflict` when they are equal; database errors.
pub async fn check_store_port(state: &AppState, store_port: i32) -> Result<(), CoreError> {
    let registry = kubeify_db::builds::managed_registry(&state.pool).await?;
    if registry.port == store_port {
        return Err(CoreError::Conflict(format!(
            "the mesh backup store and the managed registry would both use port {store_port} \
             on the mesh address; change one of them (Settings → Backups, or the registry)"
        )));
    }
    Ok(())
}

/// [`spec`] for a command that reaches the destination now: a mesh
/// destination's store is configured first (best effort, like a backup
/// run), so it listens on the port [`spec`] points at — after an upgrade
/// the agent may still serve the store on an earlier port (DS 7–8 N8).
pub async fn synced_spec(
    state: &AppState,
    d: &db::Destination,
) -> Result<pb::BackupDestinationSpec, CoreError> {
    if d.kind == "mesh"
        && let Site::Agent(store) = site(d)
        && let Err(e) = sync_store(state, store).await
    {
        tracing::warn!(destination = %d.id, error = %e, "cannot configure the mesh backup store");
    }
    spec(state, d).await
}

/// Configures the mesh store of `server` with every mesh destination
/// stored there (namespaces and token hashes; an empty set stops it).
pub async fn sync_store(state: &AppState, server: ServerId) -> Result<(), CoreError> {
    let dests = db::mesh_destinations_on(&state.pool, server.as_uuid()).await?;
    let mut namespaces = HashMap::new();
    for d in &dests {
        if let DestinationConfig::Mesh(m) = open_config(state, d).await? {
            namespaces.insert(m.namespace.clone(), mesh_dest::token_hash(&m.token));
        }
    }
    let address = db::mesh_address(&state.pool, server.as_uuid()).await?;
    let settings = db::get_settings(&state.pool).await?;
    if !namespaces.is_empty() {
        check_store_port(state, settings.mesh_store_port).await?;
    }
    let bind = match (&address, namespaces.is_empty()) {
        (Some(a), false) => a.split('/').next().unwrap_or_default().to_owned(),
        _ => String::new(),
    };
    let cmd = AgentCommand::BackupStoreConfigure(Box::new(pb::BackupStoreConfigure {
        bind_address: bind,
        port: u32::try_from(settings.mesh_store_port).unwrap_or(u32::from(mesh_dest::DEFAULT_PORT)),
        namespaces,
    }));
    let o = super::hub(state)?
        .run(
            server,
            &cmd,
            &agent_opts("backup-store-sync", Duration::from_secs(60)),
        )
        .await
        .map_err(|e| CoreError::Unavailable(e.to_string()))?;
    if o.state != kubeify_db::servers::CommandState::Succeeded {
        return Err(CoreError::Unavailable(format!(
            "the storing server's agent did not configure its backup store: {}",
            o.error_message.unwrap_or_default()
        )));
    }
    Ok(())
}

/// Deletes backup directories from a destination (missing = fine).
/// Returns the directories deleted and errors per directory.
pub async fn delete_dirs(
    state: &AppState,
    d: &db::Destination,
    dirs: &[String],
) -> Result<(Vec<String>, HashMap<String, String>), CoreError> {
    match site(d) {
        Site::ControlPlane => {
            let cfg = open_config(state, d).await?;
            let dest = open_here(state, &cfg).await?;
            let mut ok = Vec::new();
            let mut errs = HashMap::new();
            for dir in dirs {
                match artifact::delete_backup(dest.as_ref(), dir).await {
                    Ok(()) => ok.push(dir.clone()),
                    Err(e) => {
                        errs.insert(dir.clone(), e.to_string());
                    }
                }
            }
            Ok((ok, errs))
        }
        Site::Agent(server) => {
            let r =
                super::run::prune_on_agent_spec(state, server, synced_spec(state, d).await?, dirs)
                    .await?;
            Ok((r.deleted, r.errors.into_iter().collect()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::current_store_endpoint;

    #[test]
    fn store_endpoint_follows_the_current_port() {
        assert_eq!(
            current_store_endpoint("10.0.0.5:8447", 8449),
            "10.0.0.5:8449"
        );
        assert_eq!(
            current_store_endpoint("[fd00::5]:8447", 8449),
            "[fd00::5]:8449"
        );
        assert_eq!(
            current_store_endpoint("10.0.0.5:8449", 8449),
            "10.0.0.5:8449"
        );
        assert_eq!(current_store_endpoint("garbage", 8449), "garbage");
        assert_eq!(
            current_store_endpoint("10.0.0.5:8447", 0x1_0000),
            "10.0.0.5:8447"
        );
    }
}
