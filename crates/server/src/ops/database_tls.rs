//! TLS of public one-click databases: which certificate a database stores,
//! renewal without a deploy, and delivery to the running container.
//!
//! ```text
//!  certs leader pass ──(every pass, hourly per database, and whenever the
//!  │                   public certificate of its domain changes)──▶ database.tls job
//!  database.tls job (any instance):
//!    ├─ ensure: plan() ─ public certificate of the linked domain usable? install it
//!    │                 └ else Kubeify's CA: reissue when missing, within 30 days of
//!    │                   expiry, names changed, or issued by a rotated intermediate
//!    └─ deliver, unless the running container already serves the stored material:
//!         Docker + engine can reload ─▶ DockerReloadFiles (sealed): files replaced in
//!         │                             place, engine reloads (no restart)
//!         else / reload failed ───────▶ redeploy of the running release with the
//!                                       stored TLS files swapped in (deploy::ops::
//!                                       start, Trigger::Redeploy, system caller:
//!                                       freeze windows refuse it; staged changes
//!                                       stay staged)
//! ```
//!
//! What the container serves is known from the current deployment's
//! snapshot (file fingerprints) or, after a live reload, from
//! `database_tls.delivered_print` with the deployment that ran then (a
//! later deployment built from an older snapshot, e.g. a rollback, shows up
//! as not delivered and is reloaded again).

use std::time::Duration;

use kubeify_core::authz::Actor;
use kubeify_core::deploy::Trigger;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::ops::database::{self as catalogue, Engine, TlsRoots};
use kubeify_core::{OrgId, ResourceId};
use kubeify_db::certs::Certificate;
use kubeify_db::deploy::{self as ddb, Resource};
use kubeify_db::ops::{self as db, DatabaseTls};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::actor::{Caller, RequestMeta};
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, record_system};
use crate::deploy::snapshot;
use crate::error::ApiError;
use crate::ops::databases::{self as dbs, TLS_RENEW_BEFORE, TLS_VALIDITY};
use crate::state::AppState;

/// Actor label of renewals and the redeploys they start.
pub const ACTOR_LABEL: &str = "system:database-tls";
/// Backoff after a failed renewal or delivery (doubling, at most a day).
const RETRY_MIN: time::Duration = time::Duration::minutes(10);
const RETRY_MAX: time::Duration = time::Duration::days(1);
/// A redeploy started for a renewal is checked again after this long.
const REDEPLOY_RECHECK: time::Duration = time::Duration::minutes(15);
/// A deployment request awaiting approval is checked again after this long.
const APPROVAL_RECHECK: time::Duration = time::Duration::hours(1);
/// Failures in a row before the organization is notified.
const NOTIFY_AFTER_FAILURES: i32 = 3;

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::from(kubeify_core::Error::internal(std::io::Error::other(
        e.to_string(),
    )))
}

// ------------------------------------------------------------------ plan

/// Why a database's certificate is (re)written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No certificate (or no key) stored yet.
    Missing,
    /// Less than [`TLS_RENEW_BEFORE`] left.
    Expiring,
    /// The server's public address or the linked domain changed.
    NamesChanged,
    /// Issued by an intermediate CA that has since been rotated.
    IntermediateRotated,
    /// Kubeify's root CA certificates changed (CA file only).
    CaChanged,
    /// The linked domain's public certificate became usable.
    PublicAvailable,
    /// The linked domain's public certificate was renewed.
    PublicRenewed,
    /// The public certificate is no longer usable (domain removed,
    /// expired): back to Kubeify's CA.
    PublicUnavailable,
    /// Asked for (`POST /databases/{id}/tls/renew`).
    Requested,
}

impl Reason {
    /// Stable name (audit metadata).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Expiring => "expiring",
            Self::NamesChanged => "names_changed",
            Self::IntermediateRotated => "intermediate_rotated",
            Self::CaChanged => "ca_changed",
            Self::PublicAvailable => "public_available",
            Self::PublicRenewed => "public_renewed",
            Self::PublicUnavailable => "public_unavailable",
            Self::Requested => "requested",
        }
    }
}

/// What to store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// Nothing changes.
    Keep,
    /// Only the CA file (new trust anchors).
    CaOnly,
    /// A new certificate from Kubeify's CA.
    Internal(Reason),
    /// The linked domain's public certificate.
    Public(Reason),
}

/// The stored server certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// Validity end.
    pub not_after: OffsetDateTime,
    /// SANs.
    pub names: Vec<String>,
    /// The CA certificate after the leaf in the stored chain (DER).
    pub intermediate_der: Option<Vec<u8>>,
}

/// What [`plan`] decides from.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    /// Now.
    pub now: OffsetDateTime,
    /// The stored certificate.
    pub stored: Option<&'a Stored>,
    /// The key is stored (sealed).
    pub key_ok: bool,
    /// The CA file holds the current trust anchors.
    pub ca_ok: bool,
    /// Names an internal certificate must cover.
    pub names: &'a [String],
    /// The CA's active intermediate (DER).
    pub current_intermediate: &'a [u8],
    /// The public certificate installed (ID, fingerprint).
    pub installed: Option<(Uuid, &'a str)>,
    /// The usable public certificate of the linked domain (ID,
    /// fingerprint).
    pub candidate: Option<(Uuid, &'a str)>,
    /// Renew even if nothing is due.
    pub force: bool,
}

/// Decides which certificate a public database stores: its linked domain's
/// public certificate while one is usable, else one from Kubeify's CA that
/// covers its names, stays valid for [`TLS_RENEW_BEFORE`] and chains to
/// the active intermediate.
#[must_use]
pub fn plan(i: &Inputs<'_>) -> Plan {
    if let Some(c) = i.candidate {
        let current = i.installed == Some(c) && i.key_ok && i.stored.is_some();
        return match (current, i.ca_ok) {
            (true, true) if !i.force => Plan::Keep,
            (true, false) if !i.force => Plan::CaOnly,
            _ if i.force => Plan::Public(Reason::Requested),
            _ if i.installed.is_some() => Plan::Public(Reason::PublicRenewed),
            _ => Plan::Public(Reason::PublicAvailable),
        };
    }
    let reason = match i.stored {
        _ if i.installed.is_some() => Some(Reason::PublicUnavailable),
        None => Some(Reason::Missing),
        Some(_) if !i.key_ok => Some(Reason::Missing),
        Some(s) if s.not_after - i.now <= TLS_RENEW_BEFORE => Some(Reason::Expiring),
        Some(s) if !i.names.iter().all(|n| s.names.contains(n)) => Some(Reason::NamesChanged),
        Some(s) if s.intermediate_der.as_deref() != Some(i.current_intermediate) => {
            Some(Reason::IntermediateRotated)
        }
        Some(_) if i.force => Some(Reason::Requested),
        Some(_) => None,
    };
    match reason {
        Some(r) => Plan::Internal(r),
        None if !i.ca_ok => Plan::CaOnly,
        None => Plan::Keep,
    }
}

// ------------------------------------------------------------- material

/// A file's fingerprint as a deployment snapshot records it (SHA-256 of the
/// stored content, first 12 bytes, hex).
#[must_use]
pub fn file_print(stored: &[u8]) -> String {
    hex::encode(&Sha256::digest(stored)[..12])
}

/// Fingerprint of a database's TLS material: chain and CA file.
#[must_use]
pub fn material_print(chain: &[u8], ca: &[u8]) -> String {
    format!("{}:{}", file_print(chain), file_print(ca))
}

/// The TLS material a deployment's snapshot carries ([`material_print`]
/// form), if any.
#[must_use]
pub fn snapshot_print(config: &serde_json::Value) -> Option<String> {
    let files = config["files"].as_array()?;
    let get = |path: &str| {
        files
            .iter()
            .find(|f| f["path"] == path)
            .and_then(|f| f["fingerprint"].as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    Some(format!(
        "{}:{}",
        get(catalogue::TLS_CERT_PATH)?,
        get(catalogue::TLS_CA_PATH)?
    ))
}

/// Whether the running container serves `print`: the current deployment's
/// snapshot carries it, or a live reload delivered it while that
/// deployment ran.
#[must_use]
pub fn delivered(
    print: &str,
    current: Uuid,
    snapshot: Option<&str>,
    row: Option<&DatabaseTls>,
) -> bool {
    snapshot == Some(print)
        || row.is_some_and(|t| {
            t.delivered_print.as_deref() == Some(print)
                && t.delivered_deployment_id == Some(current)
        })
}

/// Facts of the first certificate in `pem` and the DER of the next one
/// (the issuing intermediate).
#[must_use]
pub fn stored_facts(pem: &[u8]) -> Option<Stored> {
    let (not_after, names) = dbs::cert_facts(pem)?;
    let intermediate_der = x509_parser::pem::Pem::iter_from_buffer(pem)
        .nth(1)
        .and_then(Result::ok)
        .map(|p| p.contents);
    Some(Stored {
        not_after,
        names,
        intermediate_der,
    })
}

/// The org's best usable certificate for `host`: certificates of other
/// orgs and the instance's (its wildcards) never go into a database,
/// whose container the org's members can read.
#[must_use]
pub fn select_public<'a>(
    host: &str,
    org: OrgId,
    certs: &'a [Certificate],
    now: OffsetDateTime,
) -> Option<&'a Certificate> {
    use crate::certs::select;
    certs
        .iter()
        .filter(|c| {
            c.org_id == Some(org)
                && c.fingerprint_sha256.is_some()
                && select::usable(c, now)
                && select::served_names(c)
                    .iter()
                    .any(|p| select::covers(p, host))
        })
        .max_by_key(|c| {
            let exact = select::served_names(c).iter().any(|p| {
                p.trim_end_matches('.')
                    .eq_ignore_ascii_case(host.trim_end_matches('.'))
            });
            (exact, c.not_after, c.id)
        })
}

/// Why the linked domain has no usable public certificate yet.
#[must_use]
pub fn pending_reason(host: &str, org: OrgId, certs: &[Certificate]) -> String {
    use crate::certs::select;
    let order = certs.iter().find(|c| {
        c.org_id == Some(org)
            && c.source == "acme"
            && c.domains.iter().any(|d| select::covers(d, host))
    });
    match order {
        Some(c) if c.issue_state == "failed" => format!(
            "the certificate order for {host} failed: {}",
            c.last_error.as_deref().unwrap_or("unknown error")
        ),
        Some(c) => match c.last_error.as_deref() {
            Some(e) => format!("the certificate for {host} is being issued ({e})"),
            None => format!("the certificate for {host} is being issued"),
        },
        None => format!(
            "waiting for the certificate order for {host} (the domain must resolve to the database's server for HTTP-01, or the org needs a DNS provider for its zone)"
        ),
    }
}

/// The public endpoint of a database: its domain while a public
/// certificate for it is installed (verified against the system's roots),
/// else the server's address (verified against Kubeify's CA).
pub async fn public_host(
    state: &AppState,
    r: &Resource,
    row: Option<&DatabaseTls>,
) -> Result<Option<(String, TlsRoots)>, ApiError> {
    if row.is_some_and(|t| t.issuer == "public")
        && let Some(d) = kubeify_db::routing::list_for_resource(&state.pool, r.id)
            .await?
            .into_iter()
            .next()
    {
        return Ok(Some((d.hostname, TlsRoots::System)));
    }
    Ok(match r.server_id {
        Some(server) => Some((dbs::server_address(state, server).await, TlsRoots::Kubeify)),
        None => None,
    })
}

/// Rewrites `DATABASE_PUBLIC_URL` for the endpoint the database serves now.
pub async fn refresh_public_url(
    state: &AppState,
    r: &Resource,
    engine: Engine,
) -> Result<(), ApiError> {
    let row = db::get_database_tls(&state.pool, r.id.as_uuid()).await?;
    let port = ddb::resource_ports(&state.pool, r.id)
        .await?
        .iter()
        .find(|p| p.container_port == i32::from(engine.public_port()))
        .and_then(|p| u16::try_from(p.host_port).ok());
    let (Some((host, roots)), Some(port)) = (public_host(state, r, row.as_ref()).await?, port)
    else {
        return Ok(());
    };
    let creds = dbs::current_credentials(state, engine, r.id).await?;
    let url = catalogue::public_url_for(engine, &host, port, &creds, roots);
    if dbs::public_url(state, r)
        .await?
        .is_some_and(|cur| cur.as_str() == url)
    {
        return Ok(());
    }
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    dbs::set_public_url(state, &mut conn, r, Some(&url)).await
}

/// What [`ensure`] wrote.
#[derive(Debug, Clone)]
pub struct Change {
    /// Why.
    pub reason: Reason,
    /// `internal` or `public`.
    pub issuer: &'static str,
    /// Validity end of the stored certificate.
    pub not_after: Option<OffsetDateTime>,
}

/// Makes sure a database whose spec serves TLS stores the certificate
/// [`plan`] wants (and the current CA file); the key is stored sealed like
/// any secret file and reaches the container only through a deployment's
/// sealed snapshot or a sealed reload command. Records why the domain's
/// public certificate is not in use yet. Returns what was written.
pub async fn ensure(
    state: &AppState,
    r: &Resource,
    force: bool,
) -> Result<Option<Change>, ApiError> {
    let hub = state.agents.as_ref().ok_or_else(|| {
        ApiError::from(kubeify_core::Error::Conflict(
            "A public database needs certificates from Kubeify. Ask a Kubeify admin to turn on server connections first.".into(),
        ))
    })?;
    let now = OffsetDateTime::now_utc();
    let names = dbs::tls_names(state, r).await;
    let ca_pem = hub.ca().trust_bundle_pem();
    let current_intermediate = hub.ca().intermediate_der();
    let files = ddb::list_files(&state.pool, r.id).await?;
    let get = |p: &str| files.iter().find(|f| f.path == p);
    let stored = get(catalogue::TLS_CERT_PATH).and_then(|f| stored_facts(&f.content));
    let key_ok = get(catalogue::TLS_KEY_PATH).is_some_and(|k| k.secret);
    let ca_ok = get(catalogue::TLS_CA_PATH).is_some_and(|f| f.content == ca_pem.as_bytes());
    let row = db::get_database_tls(&state.pool, r.id.as_uuid()).await?;
    // The linked domain's public certificate (Docker-mode databases only:
    // domains are refused in Kubernetes environments).
    let domain = kubeify_db::routing::list_for_resource(&state.pool, r.id)
        .await?
        .into_iter()
        .map(|d| d.hostname)
        .find(|h| !h.starts_with("*."));
    let certs = match &domain {
        Some(_) => kubeify_db::certs::list_all_certificates(&state.pool).await?,
        None => Vec::new(),
    };
    let candidate = domain
        .as_deref()
        .and_then(|h| select_public(h, r.org_id, &certs, now));
    let pending = match (&domain, candidate) {
        (Some(h), None) => Some(pending_reason(h, r.org_id, &certs)),
        _ => None,
    };
    db::set_database_tls_public_pending(&state.pool, r.id.as_uuid(), pending.as_deref()).await?;
    let installed = row
        .as_ref()
        .filter(|t| t.issuer == "public")
        .and_then(|t| Some((t.certificate_id?, t.certificate_fingerprint.as_deref()?)));
    let decision = plan(&Inputs {
        now,
        stored: stored.as_ref(),
        key_ok,
        ca_ok,
        names: &names,
        current_intermediate: &current_intermediate,
        installed,
        candidate: candidate.and_then(|c| Some((c.id, c.fingerprint_sha256.as_deref()?))),
        force,
    });
    let (chain, key, issuer, reason, cert) = match decision {
        Plan::Keep => return Ok(None),
        Plan::CaOnly => (None, None, "", Reason::CaChanged, None),
        Plan::Internal(reason) => {
            let c = hub
                .ca()
                .issue_service(
                    &format!("kubeify database {}", r.slug),
                    &names,
                    TLS_VALIDITY,
                    now,
                )
                .map_err(internal)?;
            (Some(c.chain_pem), Some(c.key_pem), "internal", reason, None)
        }
        Plan::Public(reason) => {
            let Some(c) = candidate else {
                return Ok(None);
            };
            let (Some(chain), Some(key_ct)) = (&c.chain_pem, &c.key_ciphertext) else {
                return Ok(None);
            };
            let key = state
                .keyring
                .decrypt(&crate::certs::acme::key_context(c.org_id, c.id), key_ct)
                .await
                .map_err(internal)?;
            let key = zeroize::Zeroizing::new(String::from_utf8_lossy(key.expose()).into_owned());
            (Some(chain.clone()), Some(key), "public", reason, Some(c))
        }
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    // One writer per database at a time (a deploy and a renewal job).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.database_tls:' || $1::text))")
        .bind(r.id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(kubeify_db::DbError::from)?;
    let mut not_after = stored.as_ref().map(|s| s.not_after);
    if let (Some(chain), Some(key)) = (&chain, &key) {
        let sealed = state
            .keyring
            .encrypt(
                &snapshot::file_context(r.org_id, r.id, catalogue::TLS_KEY_PATH),
                key.as_bytes(),
            )
            .await
            .map_err(|e| ApiError::from(kubeify_core::Error::from(e)))?;
        ddb::put_file(
            &mut tx,
            r.id,
            &ddb::StoredFile {
                path: catalogue::TLS_KEY_PATH.to_owned(),
                secret: true,
                content: sealed,
            },
        )
        .await?;
        ddb::put_file(
            &mut tx,
            r.id,
            &ddb::StoredFile {
                path: catalogue::TLS_CERT_PATH.to_owned(),
                secret: false,
                content: chain.clone().into_bytes(),
            },
        )
        .await?;
        not_after = stored_facts(chain.as_bytes()).map(|s| s.not_after);
        db::set_database_tls_installed(
            &mut *tx,
            r.id.as_uuid(),
            issuer,
            cert.and_then(|c| Some((c.id, c.fingerprint_sha256.as_deref()?))),
        )
        .await?;
    }
    ddb::put_file(
        &mut tx,
        r.id,
        &ddb::StoredFile {
            path: catalogue::TLS_CA_PATH.to_owned(),
            secret: false,
            content: ca_pem.into_bytes(),
        },
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    let issuer = match (issuer, row.as_ref()) {
        ("", Some(t)) if t.issuer == "public" => "public",
        ("", _) => "internal",
        (i, _) => i,
    };
    Ok(Some(Change {
        reason,
        issuer,
        not_after,
    }))
}

// ------------------------------------------------------------- delivery

/// How stored material reached (or is reaching) the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Nothing to deliver (it serves the stored material, nothing runs, or
    /// a deployment is in flight).
    None,
    /// Replaced in place and reloaded by the engine (no restart).
    Reload,
    /// A redeploy was queued.
    Redeploy(Uuid),
    /// A deployment request waits for approval.
    Approval(Uuid),
}

impl Delivery {
    fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Reload => "reload",
            Self::Redeploy(_) => "redeploy",
            Self::Approval(_) => "approval",
        }
    }
}

/// Whether the database runs in Docker on its server (else Kubernetes).
async fn docker_mode(state: &AppState, r: &Resource) -> Result<bool, ApiError> {
    Ok(r.server_id.is_some()
        && crate::k8s::deploy::target(state, r.environment_id)
            .await?
            .is_none())
}

/// Delivers the stored material to the running container: a live reload
/// where the engine supports it (Docker mode), else a redeploy through the
/// deploy controls. `reload_error` receives why a reload was not possible.
pub async fn deliver(
    state: &AppState,
    r: &Resource,
    engine: Engine,
    reload_error: &mut Option<String>,
) -> Result<Delivery, ApiError> {
    let Some(current) = r.current_deployment_id else {
        return Ok(Delivery::None);
    };
    if r.desired_state == "stopped" || ddb::active_deployment(&state.pool, r.id).await?.is_some() {
        return Ok(Delivery::None);
    }
    let files = ddb::list_files(&state.pool, r.id).await?;
    let get = |p: &str| files.iter().find(|f| f.path == p);
    let (Some(chain), Some(key), Some(ca)) = (
        get(catalogue::TLS_CERT_PATH),
        get(catalogue::TLS_KEY_PATH),
        get(catalogue::TLS_CA_PATH),
    ) else {
        return Ok(Delivery::None);
    };
    let print = material_print(&chain.content, &ca.content);
    let snap = ddb::get_deployment(&state.pool, current)
        .await?
        .and_then(|d| snapshot_print(&d.config));
    let row = db::get_database_tls(&state.pool, r.id.as_uuid()).await?;
    if delivered(&print, current.as_uuid(), snap.as_deref(), row.as_ref()) {
        return Ok(Delivery::None);
    }
    // The running container's snapshot has no TLS files at all (deployed
    // private, the exposure change still rolling out): its next deploy
    // carries them.
    if snap.is_none()
        && row
            .as_ref()
            .and_then(|t| t.delivered_print.as_ref())
            .is_none()
    {
        let spec: Option<ResourceSpec> = ddb::get_deployment(&state.pool, current)
            .await?
            .and_then(|d| snapshot::spec_of(&d.config).ok());
        if spec.is_some_and(|s| !catalogue::tls_enabled(&s)) {
            return Ok(Delivery::None);
        }
    }
    if let (true, Some(reload), Some(server)) = (
        docker_mode(state, r).await?,
        catalogue::tls_reload_command(engine),
        r.server_id,
    ) {
        match reload_live(state, r, server, &chain.content, key, &ca.content, reload).await {
            Ok(()) => {
                db::set_database_tls_delivered(
                    &state.pool,
                    r.id.as_uuid(),
                    &print,
                    Some(current.as_uuid()),
                    "reload",
                )
                .await?;
                return Ok(Delivery::Reload);
            }
            Err(e) => {
                tracing::warn!(resource = %r.id, error = %e, "database certificate reload failed; redeploying");
                *reload_error = Some(e);
            }
        }
    } else if catalogue::tls_reload_command(engine).is_none() {
        *reload_error = Some(format!(
            "{} cannot reload its certificate without a restart",
            engine.label()
        ));
    } else {
        *reload_error = Some("Kubernetes mounts cannot change in a running pod".to_owned());
    }
    redeploy(state, r, &print, row.as_ref()).await
}

async fn reload_live(
    state: &AppState,
    r: &Resource,
    server: kubeify_core::ServerId,
    chain: &[u8],
    key: &ddb::StoredFile,
    ca: &[u8],
    reload: Vec<String>,
) -> Result<(), String> {
    let hub = state.agents.clone().ok_or_else(|| {
        "Server connections are turned off. Ask a Kubeify admin to enable them.".to_owned()
    })?;
    let key_plain = state
        .keyring
        .decrypt(
            &snapshot::file_context(r.org_id, r.id, catalogue::TLS_KEY_PATH),
            &key.content,
        )
        .await
        .map_err(|e| e.to_string())?;
    let cmd = pb::DockerReloadFiles {
        resource_id: r.id.to_string(),
        // In the order the agent writes them (see its reload module): the
        // CA bundle first, then the chain, the key last.
        files: vec![
            pb::ReloadFile {
                path: catalogue::TLS_CA_PATH.to_owned(),
                content: ca.to_vec(),
            },
            pb::ReloadFile {
                path: catalogue::TLS_CERT_PATH.to_owned(),
                content: chain.to_vec(),
            },
            pb::ReloadFile {
                path: catalogue::TLS_KEY_PATH.to_owned(),
                content: key_plain.expose().to_vec(),
            },
        ],
        reload,
        timeout_seconds: 60,
    };
    let outcome = hub
        .run(
            server,
            &AgentCommand::DockerReloadFiles(Box::new(cmd)),
            &DispatchOptions {
                deliver_within: Duration::from_secs(60),
                timeout: Some(Duration::from_secs(120)),
                idempotency_key: Some(format!(
                    "database-tls:{}:{}",
                    r.id,
                    OffsetDateTime::now_utc().unix_timestamp_nanos()
                )),
                requested_by: ACTOR_LABEL.to_owned(),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    match outcome.output {
        Some(CommandOutput::DockerFilesReloaded(_)) => Ok(()),
        _ => Err(outcome
            .error_message
            .or(outcome.error_code)
            .unwrap_or_else(|| format!("reload ended {:?}", outcome.state))),
    }
}

/// Redeploys the database's running release with only the stored TLS
/// material swapped in, through the deploy controls as the system: a
/// `Redeploy` of the current deployment, which
/// [`crate::ops::databases::rebase_release`] gives the current TLS files,
/// ports and command (everything else stays the release's: variables,
/// limits or a version saved since but not deployed are not shipped under
/// `system:database-tls`). Freeze windows refuse it (retried with backoff);
/// like any redeploy it needs no approval, as it deploys nothing new. Its
/// snapshot records the new files' fingerprints, so [`delivered`] sees the
/// material as served once it runs.
async fn redeploy(
    state: &AppState,
    r: &Resource,
    print: &str,
    row: Option<&DatabaseTls>,
) -> Result<Delivery, ApiError> {
    use crate::deploy::ops::{Outcome, Request, start};
    let project = kubeify_db::tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| internal("project gone"))?;
    let env = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| internal("environment gone"))?;
    let caller = Caller::new(Actor::system(), ACTOR_LABEL, RequestMeta::default());
    let attempt = row.map_or(0, |t| t.failures);
    let req = Request {
        idempotency_key: Some(format!("database-tls:{print}:{attempt}")),
        reason: Some("renewed TLS certificate".to_owned()),
        // A stop that finished after `deliver` read the resource wins: the
        // next start carries the stored certificate.
        only_if_running: true,
        ..Request::new(Trigger::Redeploy)
    };
    let now = OffsetDateTime::now_utc();
    let outcome = match start(state, &caller, r, &project, &env, req).await {
        Err(e) if e.reason() == Some("resource_stopped") => return Ok(Delivery::None),
        x => x?,
    };
    match outcome {
        // The key's earlier redeploy ended without delivering: a failure
        // (the next attempt, after the backoff, uses a new key).
        Outcome::Queued {
            deployment,
            created: false,
        } if matches!(deployment.state.as_str(), "failed" | "cancelled") => {
            Err(ApiError::from(kubeify_core::Error::Conflict(format!(
                "the redeploy carrying the renewed certificate {}",
                deployment.state
            ))))
        }
        Outcome::Queued { deployment, .. } => {
            db::set_database_tls_attempt(
                &state.pool,
                r.id.as_uuid(),
                "redeploy",
                now + REDEPLOY_RECHECK,
            )
            .await?;
            Ok(Delivery::Redeploy(deployment.id.as_uuid()))
        }
        Outcome::AwaitingApproval { request, .. } => {
            db::set_database_tls_attempt(
                &state.pool,
                r.id.as_uuid(),
                "approval",
                now + APPROVAL_RECHECK,
            )
            .await?;
            Ok(Delivery::Approval(request.id))
        }
    }
}

// ------------------------------------------------------------------ job

/// Renew and deliver one database's certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewJob {
    /// The database.
    pub resource_id: Uuid,
    /// Renew even if nothing is due (`POST /databases/{id}/tls/renew`).
    #[serde(default)]
    pub force: bool,
}

impl Job for RenewJob {
    const KIND: &'static str = "database.tls";
    const MAX_ATTEMPTS: u32 = 1;
}

/// Handler for [`RenewJob`].
#[derive(Debug, Clone)]
pub struct RenewHandler {
    /// State.
    pub state: AppState,
}

impl JobHandler for RenewHandler {
    type Job = RenewJob;

    async fn handle(&self, job: RenewJob, _ctx: JobContext) -> Result<(), JobError> {
        run(
            &self.state,
            ResourceId::from_uuid(job.resource_id),
            job.force,
        )
        .await
        .map_err(|e| {
            JobError::permanent(
                e.to_problem()
                    .detail
                    .unwrap_or_else(|| "database certificate renewal failed".to_owned()),
            )
        })
    }
}

/// Enqueues the renewal check of a database (`force`: renew now).
pub async fn enqueue(
    state: &AppState,
    resource: Uuid,
    key: &str,
    force: bool,
) -> Result<(), kubeify_db::DbError> {
    state
        .queue
        .enqueue(
            &RenewJob {
                resource_id: resource,
                force,
            },
            EnqueueOptions::new()
                .idempotency_key(format!("database.tls:{resource}:{key}"))
                .fairness_key(format!("database:{resource}")),
        )
        .await?;
    Ok(())
}

/// The certificates leader's pass over public databases: a check per
/// database every hour and whenever the public certificate of its domain
/// changes (its fingerprint is part of the job's key).
pub async fn pass(
    state: &AppState,
    certs: &[Certificate],
    now: OffsetDateTime,
) -> Result<(), kubeify_db::DbError> {
    let hour = now.unix_timestamp() / 3600;
    for d in db::public_databases(&state.pool).await? {
        let public = d.domain.as_deref().and_then(|h| {
            select_public(h, OrgId::from_uuid(d.org_id), certs, now)
                .and_then(|c| c.fingerprint_sha256.clone())
        });
        let key = format!("{hour}:{}", public.as_deref().unwrap_or("-"));
        enqueue(state, d.resource_id, &key, false).await?;
    }
    Ok(())
}

/// Renews and delivers one database's certificate; failures back off,
/// are audited, and notify the org after [`NOTIFY_AFTER_FAILURES`] in a
/// row.
pub async fn run(state: &AppState, id: ResourceId, force: bool) -> Result<(), ApiError> {
    let Some(r) = ddb::get_resource(&state.pool, id).await? else {
        return Ok(());
    };
    if r.deleted_at.is_some() {
        return Ok(());
    }
    let Some((settings, engine)) = dbs::settings(state, &r).await? else {
        return Ok(());
    };
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone()).unwrap_or_default();
    if !settings.public || !catalogue::tls_enabled(&spec) {
        return Ok(());
    }
    let now = OffsetDateTime::now_utc();
    let row = db::get_database_tls(&state.pool, r.id.as_uuid()).await?;
    if !force
        && row
            .as_ref()
            .and_then(|t| t.next_attempt_at)
            .is_some_and(|t| t > now)
    {
        return Ok(());
    }
    let outcome = async {
        let change = ensure(state, &r, force).await?;
        refresh_public_url(state, &r, engine).await?;
        let mut reload_error = None;
        let delivery = deliver(state, &r, engine, &mut reload_error).await?;
        Ok::<_, ApiError>((change, delivery, reload_error))
    }
    .await;
    match outcome {
        Ok((change, delivery, reload_error)) => {
            if change.is_none() && delivery == Delivery::None {
                return Ok(());
            }
            let mut meta = json!({
                "engine": engine,
                "delivery": delivery.as_str(),
            });
            if let Some(c) = &change {
                meta["reason"] = json!(c.reason.as_str());
                meta["issuer"] = json!(c.issuer);
                meta["not_after"] = json!(c.not_after.map(OffsetDateTime::unix_timestamp));
            }
            match &delivery {
                Delivery::Redeploy(d) => meta["deployment_id"] = json!(d),
                Delivery::Approval(q) => meta["deployment_request_id"] = json!(q),
                _ => {}
            }
            if let Some(e) = reload_error {
                meta["reload_error"] = json!(e);
            }
            let action = if change.is_some() {
                "database.tls_renew"
            } else {
                "database.tls_deliver"
            };
            let mut tx = state
                .pool
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            record_system(
                &mut tx,
                AuditEntry::new(action, crate::deploy::ops::resource_audit(&r)).metadata(meta),
            )
            .await?;
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            tracing::info!(resource = %r.id, action, delivery = delivery.as_str(), "database certificate");
            Ok(())
        }
        Err(e) => {
            let msg = e
                .to_problem()
                .detail
                .unwrap_or_else(|| "renewal failed".to_owned());
            failed(state, &r, row.as_ref(), &msg).await;
            Err(e)
        }
    }
}

/// Records a failed renewal or delivery: backoff, audit, and a
/// notification (the existing `certificate.expiring` event) after a few
/// failures in a row or close to expiry.
async fn failed(state: &AppState, r: &Resource, row: Option<&DatabaseTls>, msg: &str) {
    let now = OffsetDateTime::now_utc();
    let n = row.map_or(0, |t| t.failures);
    let backoff =
        (RETRY_MIN * 2_i32.saturating_pow(u32::try_from(n.min(10)).unwrap_or(0))).min(RETRY_MAX);
    let failures =
        match db::set_database_tls_failure(&state.pool, r.id.as_uuid(), msg, now + backoff).await {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(error = %e, "cannot record a database certificate failure");
                return;
            }
        };
    let not_after = match ddb::list_files(&state.pool, r.id).await {
        Ok(files) => files
            .iter()
            .find(|f| f.path == catalogue::TLS_CERT_PATH)
            .and_then(|f| stored_facts(&f.content))
            .map(|s| s.not_after),
        Err(_) => None,
    };
    let days_left = not_after.map(|na| crate::certs::alerts::days_left(na, now));
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "cannot record a database certificate failure");
            return;
        }
    };
    let entry = AuditEntry::new(
        "database.tls_renew_failed",
        crate::deploy::ops::resource_audit(r),
    )
    .metadata(json!({"error": msg, "failures": failures, "days_left": days_left}));
    if let Err(e) = record_system(&mut tx, entry).await {
        tracing::warn!(error = %e, "cannot audit a database certificate failure");
        return;
    }
    let threshold = days_left.and_then(crate::certs::alerts::threshold_for);
    let alert = match (threshold, not_after) {
        (Some(t), Some(na)) => Some((na, t)),
        (None, Some(na)) if failures >= NOTIFY_AFTER_FAILURES => {
            Some((na, crate::certs::alerts::RENEWAL_FAILING))
        }
        _ => None,
    };
    if let Some((na, t)) = alert {
        match db::record_database_tls_alert(&mut *tx, r.id.as_uuid(), na, t).await {
            Ok(true) => {
                let event = crate::notify::sources::database_certificate_failing(
                    r,
                    days_left.unwrap_or(0),
                    msg,
                );
                if let Err(e) = crate::notify::emit(&mut tx, event).await {
                    tracing::warn!(error = %e, "cannot notify a database certificate failure");
                }
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, "cannot record a database certificate alert"),
        }
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(error = %e, "cannot record a database certificate failure");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(days: i64, names: &[&str], intermediate: &[u8], now: OffsetDateTime) -> Stored {
        Stored {
            not_after: now + time::Duration::days(days),
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            intermediate_der: Some(intermediate.to_vec()),
        }
    }

    fn inputs<'a>(
        now: OffsetDateTime,
        s: Option<&'a Stored>,
        names: &'a [String],
        intermediate: &'a [u8],
    ) -> Inputs<'a> {
        Inputs {
            now,
            stored: s,
            key_ok: true,
            ca_ok: true,
            names,
            current_intermediate: intermediate,
            installed: None,
            candidate: None,
            force: false,
        }
    }

    #[test]
    fn internal_renewal_selection() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        let names = vec!["203.0.113.7".to_owned(), "db".to_owned()];
        let good = stored(200, &["203.0.113.7", "db"], b"int-a", now);
        assert_eq!(
            plan(&inputs(now, Some(&good), &names, b"int-a")),
            Plan::Keep
        );
        assert_eq!(
            plan(&inputs(now, None, &names, b"int-a")),
            Plan::Internal(Reason::Missing)
        );
        let mut i = inputs(now, Some(&good), &names, b"int-a");
        i.key_ok = false;
        assert_eq!(plan(&i), Plan::Internal(Reason::Missing));
        // Within the renewal window (30 days), not before.
        let soon = stored(30, &["203.0.113.7", "db"], b"int-a", now);
        assert_eq!(
            plan(&inputs(now, Some(&soon), &names, b"int-a")),
            Plan::Internal(Reason::Expiring)
        );
        let later = stored(31, &["203.0.113.7", "db"], b"int-a", now);
        assert_eq!(
            plan(&inputs(now, Some(&later), &names, b"int-a")),
            Plan::Keep
        );
        // A new public address.
        let moved = vec!["198.51.100.9".to_owned(), "db".to_owned()];
        assert_eq!(
            plan(&inputs(now, Some(&good), &moved, b"int-a")),
            Plan::Internal(Reason::NamesChanged)
        );
        // The intermediate was rotated.
        assert_eq!(
            plan(&inputs(now, Some(&good), &names, b"int-b")),
            Plan::Internal(Reason::IntermediateRotated)
        );
        // New roots only: the CA file.
        let mut i = inputs(now, Some(&good), &names, b"int-a");
        i.ca_ok = false;
        assert_eq!(plan(&i), Plan::CaOnly);
        let mut i = inputs(now, Some(&good), &names, b"int-a");
        i.force = true;
        assert_eq!(plan(&i), Plan::Internal(Reason::Requested));
    }

    #[test]
    fn public_certificate_selection() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        let names = vec!["db".to_owned()];
        let s = stored(200, &["db"], b"int-a", now);
        let id = Uuid::now_v7();
        let mut i = inputs(now, Some(&s), &names, b"int-a");
        i.candidate = Some((id, "aa"));
        assert_eq!(plan(&i), Plan::Public(Reason::PublicAvailable));
        i.installed = Some((id, "aa"));
        assert_eq!(plan(&i), Plan::Keep, "installed and current");
        i.installed = Some((id, "old"));
        assert_eq!(plan(&i), Plan::Public(Reason::PublicRenewed));
        // Installed but no longer usable: back to Kubeify's CA even though
        // the stored certificate is far from expiry.
        i.installed = Some((id, "aa"));
        i.candidate = None;
        assert_eq!(plan(&i), Plan::Internal(Reason::PublicUnavailable));
    }

    #[test]
    fn delivery_follows_the_snapshot_or_the_reload() {
        let dep = Uuid::now_v7();
        assert!(delivered("a:b", dep, Some("a:b"), None));
        assert!(!delivered("a:b", dep, Some("x:b"), None));
        let mut row = DatabaseTls {
            resource_id: Uuid::now_v7(),
            issuer: "internal".into(),
            certificate_id: None,
            certificate_fingerprint: None,
            delivered_print: Some("a:b".into()),
            delivered_deployment_id: Some(dep),
            renewed_at: None,
            last_delivery: Some("reload".into()),
            attempted_at: None,
            next_attempt_at: None,
            failures: 0,
            last_error: None,
            public_pending: None,
            alerted_not_after: None,
            alerted_threshold: None,
        };
        assert!(delivered("a:b", dep, Some("x:b"), Some(&row)));
        // A later deployment from an older snapshot (rollback, restart of
        // the old release): reloaded again.
        assert!(!delivered("a:b", Uuid::now_v7(), Some("x:b"), Some(&row)));
        row.delivered_print = Some("old:b".into());
        assert!(!delivered("a:b", dep, Some("x:b"), Some(&row)));
    }

    #[test]
    fn snapshot_prints_match_material_prints() {
        let chain = b"chain";
        let ca = b"ca";
        let config = json!({"files": [
            {"path": catalogue::TLS_CERT_PATH, "fingerprint": file_print(chain)},
            {"path": catalogue::TLS_KEY_PATH, "fingerprint": "zz"},
            {"path": catalogue::TLS_CA_PATH, "fingerprint": file_print(ca)},
        ]});
        assert_eq!(
            snapshot_print(&config).as_deref(),
            Some(material_print(chain, ca).as_str())
        );
        assert_eq!(snapshot_print(&json!({"files": []})), None);
    }

    #[test]
    fn only_the_orgs_own_certificates_go_into_a_database() {
        use crate::certs::select::tests_support::cert;
        let now = OffsetDateTime::now_utc();
        let org = OrgId::generate();
        let mut instance = cert("acme", &["*.example.com"], 60);
        instance.org_id = None;
        instance.fingerprint_sha256 = Some("i".into());
        let mut other = cert("acme", &["db.example.com"], 60);
        other.org_id = Some(OrgId::generate());
        other.fingerprint_sha256 = Some("o".into());
        let certs = vec![instance, other];
        assert!(select_public("db.example.com", org, &certs, now).is_none());
        let mut own = cert("acme", &["db.example.com"], 60);
        own.org_id = Some(org);
        own.fingerprint_sha256 = Some("m".into());
        let mut certs = certs;
        certs.push(own);
        assert_eq!(
            select_public("db.example.com", org, &certs, now)
                .and_then(|c| c.fingerprint_sha256.as_deref()),
            Some("m")
        );
        assert!(pending_reason("x.example.com", org, &certs).contains("waiting"));
    }
}
