//! One-click databases: credentials as encrypted resource variables, the
//! connection information, public exposure.

use kubeify_core::ops::database::{self as catalogue, Credentials, Engine};
use kubeify_core::{OrgId, ResourceId, UserId, VariableId};
use kubeify_db::deploy::{self as ddb, Resource, StoredValue, VarOwner, VariableWrite};
use kubeify_db::ops as db;
use serde_json::json;
use zeroize::Zeroizing;

use crate::deploy::snapshot;
use crate::error::ApiError;
use crate::state::AppState;

/// A random credential of `len` letters and digits.
#[must_use]
pub fn random_secret(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut b = [0_u8; 64];
        if getrandom::fill(&mut b).is_err() {
            continue;
        }
        // Rejection sampling keeps the distribution uniform.
        for x in b {
            let limit = (256 / CHARS.len()) * CHARS.len();
            if usize::from(x) < limit && out.len() < len {
                out.push(char::from(CHARS[usize::from(x) % CHARS.len()]));
            }
        }
    }
    out
}

/// Fresh credentials for a database of `slug`: the app user's, and the
/// password of the engine's administrator (PostgreSQL, MongoDB;
/// [`catalogue::admin_user`]).
#[must_use]
pub fn credentials(engine: Engine, slug: &str) -> (Credentials, String) {
    let database = if engine.has_user() {
        catalogue::database_name(slug)
    } else {
        String::new()
    };
    let creds = Credentials {
        user: if engine.has_user() {
            "app".into()
        } else {
            String::new()
        },
        password: random_secret(32),
        auth_database: (engine == Engine::Mongodb).then(|| database.clone()),
        database,
    };
    (creds, random_secret(32))
}

/// Stores the database's variables on the resource (secrets encrypted with
/// the org key; history entries without values for secrets).
pub async fn store_variables(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    vars: &[(String, String, bool, bool)],
    by: Option<UserId>,
    label: &str,
) -> Result<(), ApiError> {
    for (name, value, secret, runtime) in vars {
        let id = VariableId::generate();
        let sealed;
        let stored = if *secret {
            sealed = state
                .keyring
                .encrypt(&snapshot::variable_context(r.org_id, id), value.as_bytes())
                .await
                .map_err(|e| ApiError::from(kubeify_core::Error::from(e)))?;
            StoredValue::Sealed(&sealed)
        } else {
            StoredValue::Plain(value)
        };
        ddb::insert_variable(
            conn,
            id,
            r.org_id,
            VarOwner::Resource(r.id),
            &VariableWrite {
                name,
                value: stored,
                build: false,
                runtime: *runtime,
                by,
            },
        )
        .await?;
        ddb::insert_variable_change(
            conn,
            &ddb::NewVariableChange {
                org_id: r.org_id,
                owner: VarOwner::Resource(r.id),
                name,
                action: "create",
                secret: *secret,
                old_value: None,
                new_value: (!*secret).then_some(value.as_str()),
                changes: &json!({}),
                actor_user_id: by,
                actor_label: label,
            },
        )
        .await?;
    }
    Ok(())
}

/// The current credentials (from the resource's variables).
pub async fn current_credentials(
    state: &AppState,
    engine: Engine,
    resource: ResourceId,
) -> Result<Credentials, ApiError> {
    let vars = ddb::list_variables(&state.pool, VarOwner::Resource(resource)).await?;
    let mut values = std::collections::BTreeMap::new();
    for v in &vars {
        let plain = snapshot::variable_value(&state.keyring, v).await?;
        values.insert(v.name.clone(), Zeroizing::new(plain.as_str().to_owned()));
    }
    let value = |name: &str| -> String {
        values
            .get(name)
            .map(|v| v.as_str().to_owned())
            .unwrap_or_default()
    };
    // Created with a separate administrator: clients use the app user.
    if values.contains_key(catalogue::APP_USER_VARIABLE) {
        let database = value(match engine {
            Engine::Mongodb => "MONGO_INITDB_DATABASE",
            _ => "POSTGRES_DB",
        });
        return Ok(Credentials {
            user: value(catalogue::APP_USER_VARIABLE),
            password: value(catalogue::APP_PASSWORD_VARIABLE),
            auth_database: (engine == Engine::Mongodb).then(|| database.clone()),
            database,
        });
    }
    // Created before: the engine's administrator is also the client user.
    let (u, p, d) = match engine {
        Engine::Postgres => ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"),
        Engine::Mysql => ("MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DATABASE"),
        Engine::Mariadb => ("MARIADB_USER", "MARIADB_PASSWORD", "MARIADB_DATABASE"),
        Engine::Mongodb => (
            "MONGO_INITDB_ROOT_USERNAME",
            "MONGO_INITDB_ROOT_PASSWORD",
            "MONGO_INITDB_DATABASE",
        ),
        Engine::Redis | Engine::Valkey => ("", "REDIS_PASSWORD", ""),
    };
    Ok(Credentials {
        user: value(u),
        password: value(p),
        database: value(d),
        auth_database: None,
    })
}

/// The address the control plane saw the server's agent connect from (mesh
/// observations, else its enrollment). Nothing the server says about itself.
#[must_use]
pub fn seen_address(s: &kubeify_db::servers::Server) -> Option<String> {
    let observed = [&s.mesh["observed_ips"], &s.mesh["node"]["observed_ips"]]
        .into_iter()
        .find_map(|v| {
            v.as_array()
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
        })
        .map(str::to_owned);
    observed.or_else(|| {
        let ip: std::net::IpAddr = s.enrolled_from.split(':').next()?.parse().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
    })
}

/// The public address of a server (for public connection strings): the one
/// its agent connects from, else its host name.
pub async fn server_address(state: &AppState, server: kubeify_core::ServerId) -> String {
    let s = kubeify_db::servers::get_server(&state.pool, server)
        .await
        .ok()
        .flatten();
    s.as_ref()
        .and_then(seen_address)
        .or_else(|| {
            s.as_ref()
                .map(|s| s.hostname.clone())
                .filter(|h| !h.is_empty())
        })
        .unwrap_or_else(|| "<server address>".into())
}

/// The public connection string variable's value, if set.
pub async fn public_url(
    state: &AppState,
    r: &Resource,
) -> Result<Option<zeroize::Zeroizing<String>>, ApiError> {
    let vars = ddb::list_variables(&state.pool, VarOwner::Resource(r.id)).await?;
    match vars
        .iter()
        .find(|v| v.name == catalogue::PUBLIC_URL_VARIABLE)
    {
        Some(v) => Ok(Some(
            crate::deploy::snapshot::variable_value(&state.keyring, v).await?,
        )),
        None => Ok(None),
    }
}

/// Sets (or clears) the public connection string variable.
pub async fn set_public_url(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    url: Option<&str>,
) -> Result<(), ApiError> {
    let vars = ddb::list_variables(&mut *conn, VarOwner::Resource(r.id)).await?;
    if let Some(v) = vars
        .iter()
        .find(|v| v.name == catalogue::PUBLIC_URL_VARIABLE)
    {
        ddb::delete_variable(conn, v.id).await?;
    }
    if let Some(url) = url {
        store_variables(
            state,
            conn,
            r,
            &[(
                catalogue::PUBLIC_URL_VARIABLE.to_owned(),
                url.to_owned(),
                true,
                false,
            )],
            None,
            "system",
        )
        .await?;
    }
    Ok(())
}

/// The settings of a database resource.
pub async fn settings(
    state: &AppState,
    r: &Resource,
) -> Result<Option<(db::DatabaseSettings, Engine)>, ApiError> {
    let Some(s) = db::get_database(&state.pool, r.id.as_uuid()).await? else {
        return Ok(None);
    };
    let Some(e) = Engine::parse(&s.engine) else {
        return Ok(None);
    };
    Ok(Some((s, e)))
}

/// An org ID helper for contexts.
#[must_use]
pub fn org_of(r: &Resource) -> OrgId {
    r.org_id
}

/// Lifetime of a public database's server certificate (at most the
/// intermediate CA's remaining lifetime).
pub const TLS_VALIDITY: time::Duration = time::Duration::days(397);
/// The certificate is renewed (by the `database.tls` job, or a deploy)
/// when less than this remains.
pub const TLS_RENEW_BEFORE: time::Duration = time::Duration::days(30);

/// The names a database's certificate from Kubeify's CA is issued for: its
/// server's public address (what public clients connect to; an IP or DNS
/// SAN), its linked domain (while the domain's public certificate is not
/// in use yet, clients with Kubeify's CA can verify that name too) and its
/// slug (its host name in the environment).
pub async fn tls_names(state: &AppState, r: &Resource) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(server) = r.server_id {
        let addr = server_address(state, server).await;
        // Not a placeholder ("<server address>") or a bracketed IPv6.
        let addr = addr.trim_matches(|c| c == '[' || c == ']').to_owned();
        let host_name = !addr.is_empty()
            && addr.len() <= 253
            && addr
                .split('.')
                .all(|l| kubeify_core::deploy::kubernetes::is_dns_label(&l.to_ascii_lowercase()));
        if addr.parse::<std::net::IpAddr>().is_ok() || host_name {
            names.push(addr);
        }
    }
    if let Ok(domains) = kubeify_db::routing::list_for_resource(&state.pool, r.id).await {
        for d in domains {
            if !d.hostname.starts_with("*.") && !names.contains(&d.hostname) {
                names.push(d.hostname);
            }
        }
    }
    names.push(r.slug.clone());
    names
}

/// The validity end and SANs (as strings) of the first certificate in
/// `pem`.
pub fn cert_facts(pem: &[u8]) -> Option<(time::OffsetDateTime, Vec<String>)> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = block.parse_x509().ok()?;
    let not_after =
        time::OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp()).ok()?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push((*d).to_owned()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    let ip = match b.len() {
                        4 => <[u8; 4]>::try_from(*b).ok().map(std::net::IpAddr::from),
                        16 => <[u8; 16]>::try_from(*b).ok().map(std::net::IpAddr::from),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        names.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    Some((not_after, names))
}

/// What a database's stored certificate says (`None`: none stored).
#[derive(Debug, Clone)]
pub struct TlsState {
    /// Kubeify's root CA certificate(s) clients verify against, PEM.
    pub ca_pem: String,
    /// The server certificate's validity end.
    pub not_after: time::OffsetDateTime,
}

/// The stored TLS material of a public database, if any.
pub async fn tls_state(state: &AppState, r: &Resource) -> Result<Option<TlsState>, ApiError> {
    let files = ddb::list_files(&state.pool, r.id).await?;
    let get = |p: &str| {
        files
            .iter()
            .find(|f| f.path == p)
            .map(|f| f.content.clone())
    };
    let (Some(cert), Some(ca)) = (get(catalogue::TLS_CERT_PATH), get(catalogue::TLS_CA_PATH))
    else {
        return Ok(None);
    };
    Ok(cert_facts(&cert).map(|(not_after, _)| TlsState {
        ca_pem: String::from_utf8_lossy(&ca).into_owned(),
        not_after,
    }))
}

/// Makes sure a database whose spec serves TLS stores a current server
/// certificate (see [`crate::ops::database_tls::ensure`]): its linked
/// domain's public certificate while one is usable, else one from
/// Kubeify's internal CA, and the current CA certificate. Returns whether
/// anything was written.
pub async fn ensure_tls(state: &AppState, r: &Resource) -> Result<bool, ApiError> {
    Ok(crate::ops::database_tls::ensure(state, r, false)
        .await?
        .is_some())
}

/// Drops a database's TLS files (public access turned off).
pub async fn drop_tls(conn: &mut sqlx::PgConnection, r: &Resource) -> Result<(), ApiError> {
    let keep: Vec<String> = ddb::list_files(&mut *conn, r.id)
        .await?
        .into_iter()
        .map(|f| f.path)
        .filter(|p| !p.starts_with(catalogue::TLS_DIR))
        .collect();
    ddb::retain_files(&mut *conn, r.id, &keep).await?;
    db::delete_database_tls(&mut *conn, r.id.as_uuid()).await?;
    Ok(())
}

/// Makes a stored release that is deployed again (redeploy, rollback,
/// restart, start, stop, scale, a certificate renewal's redeploy) run with
/// the database's *current* exposure, read in `conn` (the resource row
/// locked by the caller's transaction, or about to be): the command,
/// ports and TLS file mounts of its current spec (what
/// [`catalogue::set_public`] decides), the host ports allocated now
/// ([`snapshot::ports_of`]) and the TLS material stored now. Everything
/// else (image, variables, other files, limits) stays the release's.
///
/// In Docker mode every one of those triggers runs the deployment's
/// (rebased) snapshot. In Kubernetes mode only the triggers that create a
/// release (redeploy, rollback) apply it; restart, start, stop and scale
/// act on the release the cluster recorded (`k8s::deploy`), so their
/// deployment rows record a rebased config the cluster did not run.
///
/// Without this, a rollback to a release from before the database was made
/// private would publish the old host port again (freed, maybe another
/// resource's by now; plaintext, or with a certificate no longer renewed)
/// while the database reads private; a renewal redeploy would carry the
/// old certificate. Does nothing for other resources.
pub(crate) async fn rebase_release(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    source: &mut crate::deploy::ops::Source,
) -> Result<(), ApiError> {
    use kubeify_core::deploy::ResourceKind;
    use kubeify_core::deploy::spec::ResourceSpec;
    if r.kind != ResourceKind::Database.as_str()
        || db::get_database(&mut *conn, r.id.as_uuid())
            .await?
            .is_none()
    {
        return Ok(());
    }
    let internal = |e: kubeify_core::Error| ApiError::from(e);
    let current: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| internal(kubeify_core::Error::internal(e)))?;
    let mut run = snapshot::spec_of(&source.config).map_err(internal)?;
    let tls_file = |p: &str| p.starts_with(catalogue::TLS_DIR);
    // The command differs only by whether it serves TLS.
    if catalogue::tls_enabled(&run) != catalogue::tls_enabled(&current) {
        run.command.clone_from(&current.command);
    }
    run.ports.clone_from(&current.ports);
    run.files.retain(|f| !tls_file(&f.path));
    let tls_mounts: Vec<_> = current
        .files
        .iter()
        .filter(|f| tls_file(&f.path))
        .cloned()
        .collect();
    run.files.extend(tls_mounts.iter().cloned());
    let mut bundle = snapshot::open_bundle(&state.keyring, r.org_id, r.id, &source.secrets)
        .await
        .map_err(internal)?;
    bundle.files.retain(|f| !tls_file(&f.path));
    let mut entries = source.config["files"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    entries.retain(|f| !f["path"].as_str().is_some_and(tls_file));
    let stored = ddb::list_files(&mut *conn, r.id).await?;
    for f in &tls_mounts {
        let (entry, file) = snapshot::file_entry(state, r, f, &stored).await?;
        entries.push(entry);
        bundle.files.push(file);
    }
    source.config["spec"] =
        serde_json::to_value(&run).map_err(|e| internal(kubeify_core::Error::internal(e)))?;
    source.config["files"] = serde_json::Value::Array(entries);
    source.config["ports"] = snapshot::ports_of(&mut *conn, r.id).await?;
    source.config_hash = snapshot::hash_config(&source.config);
    source.secrets = snapshot::seal_bundle(&state.keyring, r.org_id, r.id, &bundle)
        .await
        .map_err(internal)?;
    Ok(())
}

/// Before a deploy of a database builds its snapshot: a TLS database gets
/// a current certificate ([`ensure_tls`]), and a database published before
/// public databases served TLS is prepared for the switch to TLS on the
/// same host port. Nothing about that switch is stored here: it comes back
/// as the resource with the switched spec (to build the snapshot from) and
/// the exposure change that makes it, which the deploy applies in its own
/// transaction ([`crate::deploy::ops::Request::exposure`], audited as
/// `database.tls_enable`), so a freeze, quota or approval refusal leaves it
/// unchanged. Only the certificate files are written ahead (inert while
/// the spec serves no TLS; the next deploy reuses them).
pub async fn prepare_deploy(
    state: &AppState,
    r: &Resource,
) -> Result<(Option<Resource>, Option<crate::deploy::ops::Exposure>), ApiError> {
    use kubeify_core::deploy::spec::ResourceSpec;
    let Some((_, engine)) = settings(state, r).await? else {
        return Ok((None, None));
    };
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| ApiError::from(kubeify_core::Error::internal(e)))?;
    if !catalogue::tls_enabled(&spec) && spec.ports.iter().any(|p| p.publish.is_some()) {
        // The host port it has (or asked for) stays its public port.
        let host_port = ddb::resource_ports(&state.pool, r.id)
            .await?
            .iter()
            .find(|p| p.container_port == i32::from(engine.port()))
            .and_then(|p| u16::try_from(p.host_port).ok())
            .or_else(|| {
                spec.ports
                    .iter()
                    .find(|p| p.container_port == engine.port())
                    .and_then(|p| p.publish.as_ref())
                    .and_then(|p| p.host_port)
            });
        let mut next = spec;
        catalogue::set_public(&mut next, engine, Some(host_port));
        let mut prospective = r.clone();
        prospective.spec = serde_json::to_value(&next)
            .map_err(|e| ApiError::from(kubeify_core::Error::internal(e)))?;
        ensure_tls(state, &prospective).await?;
        let upgrade = crate::deploy::ops::Exposure {
            public: true,
            host_port,
            tls_upgrade: true,
        };
        return Ok((Some(prospective), Some(upgrade)));
    }
    if catalogue::tls_enabled(&spec) && ensure_tls(state, r).await? {
        crate::ops::database_tls::refresh_public_url(state, r, engine).await?;
    }
    Ok((None, None))
}

/// The audit entry of the TLS switch of a database published before
/// public databases served TLS (`database.tls_enable`), with `extra`
/// metadata.
pub(crate) async fn tls_upgrade_audit(
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    e: crate::deploy::ops::Exposure,
    extra: serde_json::Value,
) -> Result<crate::audit::AuditEntry, ApiError> {
    let engine = db::get_database(&mut *conn, r.id.as_uuid())
        .await?
        .map(|s| s.engine)
        .unwrap_or_default();
    let mut meta = json!({"engine": engine, "host_port": e.host_port});
    if let (Some(m), serde_json::Value::Object(x)) = (meta.as_object_mut(), extra) {
        m.extend(x);
    }
    Ok(
        crate::audit::AuditEntry::new("database.tls_enable", crate::deploy::ops::resource_audit(r))
            .metadata(meta),
    )
}

/// What a deploy carrying the TLS switch of a database published before
/// public databases served TLS ([`crate::deploy::ops::Exposure::tls_upgrade`])
/// does, given the database as it stands under its resource row lock.
/// [`prepare_deploy`] decided the switch without that lock, and a
/// deployment request may wait for approval long after it: the database
/// may have been made private (or moved) meanwhile, and the snapshot was
/// built from the public spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsUpgrade {
    /// Still public without TLS on the host port it was prepared for:
    /// switch it with the deployment.
    Apply,
    /// Already switched on that host port (another deploy did it):
    /// nothing left to apply.
    Done,
    /// Made private, or published on another host port, since: the
    /// deploy must be refused (applying it would publish the database
    /// again).
    Stale,
}

/// Why a deploy carrying a TLS switch is refused ([`TlsUpgrade::Stale`]).
pub(crate) const TLS_UPGRADE_STALE: &str = "the database's public access changed since this deploy was prepared (it was made private or published on another port); deploy it again";

/// [`TlsUpgrade`] from the database's current state: whether it is public
/// (settings row and a published listener), whether its spec serves TLS,
/// the host port of its listener, and the host port the switch was
/// prepared for.
fn tls_upgrade_check(
    public: bool,
    tls: bool,
    host_port: Option<u16>,
    prepared: Option<u16>,
) -> TlsUpgrade {
    if !public || host_port != prepared {
        TlsUpgrade::Stale
    } else if tls {
        TlsUpgrade::Done
    } else {
        TlsUpgrade::Apply
    }
}

/// Checks a TLS switch ([`TlsUpgrade`]) against the locked resource `r`,
/// read in `conn` (the transaction holding its row lock).
pub(crate) async fn recheck_tls_upgrade(
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    e: crate::deploy::ops::Exposure,
) -> Result<TlsUpgrade, ApiError> {
    use kubeify_core::deploy::spec::ResourceSpec;
    let Some(s) = db::get_database(&mut *conn, r.id.as_uuid()).await? else {
        return Ok(TlsUpgrade::Stale);
    };
    let Some(engine) = Engine::parse(&s.engine) else {
        return Ok(TlsUpgrade::Stale);
    };
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| ApiError::from(kubeify_core::Error::internal(e)))?;
    let tls = catalogue::tls_enabled(&spec);
    // The published listener: the plain port before the switch, the
    // public (TLS) port after it.
    let listener = if tls {
        engine.public_port()
    } else {
        engine.port()
    };
    let published = spec
        .ports
        .iter()
        .find(|p| p.container_port == listener)
        .and_then(|p| p.publish.as_ref());
    let host_port = ddb::resource_ports(&mut *conn, r.id)
        .await?
        .iter()
        .find(|p| p.container_port == i32::from(listener))
        .and_then(|p| u16::try_from(p.host_port).ok())
        .or_else(|| published.and_then(|p| p.host_port));
    Ok(tls_upgrade_check(
        s.public && published.is_some(),
        tls,
        host_port,
        e.host_port,
    ))
}

#[cfg(test)]
mod tls_upgrade_tests {
    use super::{TlsUpgrade, tls_upgrade_check};

    #[test]
    fn switch_applies_only_to_the_public_database_it_was_prepared_for() {
        // Untouched since it was prepared: switch it.
        assert_eq!(
            tls_upgrade_check(true, false, Some(21235), Some(21235)),
            TlsUpgrade::Apply
        );
        assert_eq!(
            tls_upgrade_check(true, false, None, None),
            TlsUpgrade::Apply
        );
        // Another deploy switched it on the same port: nothing to apply.
        assert_eq!(
            tls_upgrade_check(true, true, Some(21235), Some(21235)),
            TlsUpgrade::Done
        );
        // Made private meanwhile (TLS dropped, port freed): refused, never
        // published again.
        assert_eq!(
            tls_upgrade_check(false, false, None, Some(21235)),
            TlsUpgrade::Stale
        );
        assert_eq!(
            tls_upgrade_check(false, false, Some(21235), Some(21235)),
            TlsUpgrade::Stale
        );
        // Published on another port (TLS or not): the snapshot's port is
        // wrong.
        assert_eq!(
            tls_upgrade_check(true, true, Some(21300), Some(21235)),
            TlsUpgrade::Stale
        );
        assert_eq!(
            tls_upgrade_check(true, false, Some(21300), Some(21235)),
            TlsUpgrade::Stale
        );
        assert_eq!(
            tls_upgrade_check(true, true, Some(21300), None),
            TlsUpgrade::Stale
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::cert_facts;

    #[test]
    fn reads_validity_and_names() {
        let mut p = rcgen::CertificateParams::new(vec!["db.example".to_owned()]).unwrap();
        p.subject_alt_names
            .push(rcgen::SanType::IpAddress("203.0.113.7".parse().unwrap()));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        let (not_after, names) = cert_facts(cert.pem().as_bytes()).unwrap();
        assert!(not_after > time::OffsetDateTime::now_utc());
        assert_eq!(names, vec!["db.example", "203.0.113.7"]);
        assert!(cert_facts(b"nope").is_none());
    }
}
