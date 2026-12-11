//! Managed DNS records at Cloudflare (decision n78): the leader-elected
//! reconciler that keeps a record for every routed name in a zone a
//! connection holds, Kubeify's per-host SSL rules, and Authenticated
//! Origin Pulls.
//!
//! ```text
//!  domains, settings, servers ──▶ wanted names (plan::Want)
//!     ▲ routing::kick / kick_all,    │ zone by owner (plan::pick_zone)
//!     │ API (take over, switch)      ▼
//!     └── wake (crate::wake) ──▶ pass (leader `cloudflare_dns`, every
//!                                  cloudflare.dns_interval at the latest)
//!         per zone: tls_client_auth on ─▶ SSL rules (http_config_settings,
//!                   refs kubeify_ssl_strict_*) ─▶ names: list ─▶ classify
//!                   (ours / conflicts) ─▶ changes ─▶ store records,
//!                   proxied_live ─▶ routing::kick_all + certificates
//! ```
//!
//! Ordering keeps every name served with a valid certificate:
//! - a record turns **proxied** only once Cloudflare uses Full (strict) for
//!   it (Kubeify's rule, or the zone's own mode) and a certificate for it
//!   reached every edge routing it;
//! - a record turns **DNS only** only once a publicly trusted certificate
//!   reached every edge routing it (an Origin CA certificate is trusted by
//!   Cloudflare only) and those edges stopped requiring Cloudflare's client
//!   certificate for it.
//!
//! Kubeify never changes or deletes a record it does not own (its stored
//! IDs, or its comment): another A/AAAA/CNAME record at a name is a
//! conflict until an admin takes it over (audited, API).
//!
//! Cloudflare for SaaS (n79): a zone used for customer domains without a
//! fallback origin of someone else's gets the proxied record
//! `kubeify-saas-fallback.<zone>` (`NameKind::Fallback`, through the
//! connection customer domains use), and the origin domain customer
//! domains ride on is proxied under `auto`; the setups of such a zone are
//! re-checked when one of its names changes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use kubeify_core::routing::model::{WwwRedirect, www_alias};
use kubeify_core::{Error as CoreError, OrgId, ServerId};
use kubeify_db::certs::{self as certs_db, Certificate};
use kubeify_db::cloudflare::{self as conn_db, Connection};
use kubeify_db::cloudflare_dns::{self as db, DnsName, Synced, ZoneState};
use kubeify_db::servers::ServerStatus;
use kubeify_db::{LeaderConfig, LeaderElection, Leadership};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::check::{Capability, ZoneEntry, parse_zones};
use super::client::{CfError, Client, DnsRecordFilter, Rule};
use super::connections::client_for;
use super::plan::{self, Change, NameKind, Target, Want, ZoneView};
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::certs::select;
use crate::state::AppState;

/// Leader role of the reconciler.
pub const ROLE: &str = "cloudflare_dns";
/// The `http_config_settings` phase (configuration rules).
pub const CONFIG_PHASE: &str = "http_config_settings";
/// Healthy names are compared with Cloudflare this often (drift).
pub const DRIFT_INTERVAL: time::Duration = time::Duration::minutes(30);
/// Names in conflict or missing a permission are looked at again this often.
pub const RECHECK_INTERVAL: time::Duration = time::Duration::minutes(10);
/// A name waiting for an ordering step is looked at again this often (and
/// on every change that wakes the reconciler).
pub const WAITING_RECHECK: time::Duration = time::Duration::seconds(5);
/// A failed name is retried after this long.
pub const ERROR_RETRY: time::Duration = time::Duration::minutes(2);
/// Zone settings (AOP, SSL mode) are read again this often.
pub const ZONE_REFRESH: time::Duration = time::Duration::hours(6);

fn wake_notify() -> &'static tokio::sync::Notify {
    static W: OnceLock<tokio::sync::Notify> = OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// Wakes this instance's reconciler (when it leads).
pub fn wake() {
    wake_notify().notify_one();
}

/// Something the records depend on changed (after commit): wakes the
/// reconciler on whichever instance leads it.
pub fn changed(state: &AppState) {
    crate::wake::changed(state, crate::wake::Scheduler::CloudflareDns);
}

/// Starts the leader-elected reconciler.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| run(s.clone(), leadership),
        )),
    ]
}

async fn run(state: AppState, leadership: Leadership) {
    tracing::info!(term = leadership.term(), "cloudflare dns leader: starting");
    loop {
        tokio::select! {
            () = leadership.lost() => break,
            r = pass(&state) => {
                if let Err(e) = r {
                    tracing::warn!(error = %e, "managed DNS pass failed");
                }
            }
        }
        tokio::select! {
            () = leadership.lost() => break,
            r = super::evidence::refresh(&state) => {
                if let Err(e) = r {
                    tracing::warn!(error = %e, "Cloudflare proxy evidence refresh failed");
                }
            }
        }
        tokio::select! {
            () = leadership.lost() => break,
            () = wake_notify().notified() => {
                // Coalesce bursts (a deploy kicks several servers).
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            () = tokio::time::sleep(state.config.cloudflare.dns_interval) => {}
        }
    }
    tracing::info!(term = leadership.term(), "cloudflare dns leader: stopped");
}

// ------------------------------------------------------------ the inputs

/// Cloudflare's origin-pull CA the edges require (the configured file,
/// else the built-in copy). A configured file that cannot be read or is
/// not a certificate bundle falls back to the built-in one, with a warning.
#[must_use]
pub fn origin_pull_ca(state: &AppState) -> String {
    static CACHE: OnceLock<std::sync::Mutex<Option<(std::path::PathBuf, String)>>> =
        OnceLock::new();
    let builtin = kubeify_core::routing::origin::CLOUDFLARE_ORIGIN_PULL_CA.to_owned();
    let Some(path) = state.config.cloudflare.origin_pull_ca_file.clone() else {
        return builtin;
    };
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    let mut g = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((p, v)) = g.as_ref()
        && *p == path
    {
        return v.clone();
    }
    let v = match std::fs::read_to_string(&path) {
        Ok(s) if kubeify_core::routing::origin::valid_ca_bundle(&s) => s,
        Ok(_) => {
            tracing::warn!(path = %path.display(), "cloudflare.origin_pull_ca_file is not a PEM certificate bundle; using the built-in origin-pull CA");
            builtin
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read cloudflare.origin_pull_ca_file; using the built-in origin-pull CA");
            builtin
        }
    };
    *g = Some((path, v.clone()));
    v
}

/// Connections whose token works and that manage DNS, or that customer
/// domains use (their zones' fallback origin records, n79; also while
/// Kubeify's fallback records there are being removed).
async fn managing(state: &AppState) -> Result<Vec<Connection>, CoreError> {
    let mut ids: BTreeSet<Uuid> = db::managing_connections(&state.pool)
        .await?
        .into_iter()
        .collect();
    ids.extend(
        kubeify_db::custom_hostnames::fallback_zones(&state.pool)
            .await?
            .into_iter()
            .map(|z| z.connection_id),
    );
    ids.extend(
        db::list_names(&state.pool)
            .await?
            .into_iter()
            .filter(|n| n.kind == NameKind::Fallback.as_str() && n.state != "released")
            .map(|n| n.connection_id),
    );
    let mut out = Vec::new();
    for id in ids {
        if let Some(c) = healthy(state, id).await? {
            out.push(c);
        }
    }
    Ok(out)
}

/// A connection whose token works (whether or not it manages DNS).
async fn healthy(state: &AppState, id: Uuid) -> Result<Option<Connection>, CoreError> {
    Ok(conn_db::get_connection(&state.pool, id)
        .await?
        .filter(|c| matches!(c.status.as_str(), "ok" | "limited")))
}

fn zone_views(conns: &[Connection]) -> Vec<ZoneView> {
    conns
        .iter()
        .flat_map(|c| {
            parse_zones(&c.zones).into_iter().map(|z| ZoneView {
                connection_id: c.id,
                org_id: c.org_id,
                zone: z,
                manage_dns: c.manage_dns,
            })
        })
        .collect()
}

/// Whether the instance has at most one org: instance connections then
/// also manage that org's names (decision n78, like n63's single-org
/// relaxation).
///
/// # Errors
///
/// Database errors.
pub async fn single_org<'e>(e: impl sqlx::PgExecutor<'e>) -> Result<bool, kubeify_db::DbError> {
    Ok(kubeify_db::tenancy::count_orgs(e).await? <= 1)
}

/// Public addresses of servers (override or observed), by server.
async fn addresses(state: &AppState, servers: &[ServerId]) -> BTreeMap<ServerId, IpAddr> {
    let mut out = BTreeMap::new();
    for s in servers {
        if let Some(ip) = crate::routing::public_address(state, *s).await {
            out.insert(*s, ip);
        }
    }
    out
}

/// Every name Kubeify wants a record for (zones not picked yet).
///
/// # Errors
///
/// Database errors.
pub async fn wanted(state: &AppState) -> Result<Vec<Want>, CoreError> {
    let existing: BTreeMap<String, DnsName> = db::list_names(&state.pool)
        .await?
        .into_iter()
        .map(|n| (n.hostname.clone(), n))
        .collect();
    wanted_with(state, &existing).await
}

/// [`wanted`] with the stored rows (for what Kubeify adopted and whether
/// the ingress host name is proxied now).
async fn wanted_with(
    state: &AppState,
    existing: &BTreeMap<String, DnsName>,
) -> Result<Vec<Want>, CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let settings = kubeify_db::routing::settings(&mut *conn).await?;
    let prefs = db::name_prefs(&mut *conn).await?;
    let ingress = crate::routing::ingress(&mut conn, &settings).await?;
    let servers = kubeify_db::servers::list_servers(&mut *conn, false).await?;
    let online: BTreeSet<ServerId> = servers
        .iter()
        .filter(|s| s.status == ServerStatus::Online)
        .map(|s| s.id)
        .collect();
    let control_planes = kubeify_db::routing::control_plane_servers(&mut *conn).await?;
    let routed = db::routed_names(&mut *conn).await?;
    let single = single_org(&mut *conn).await?;
    let saas_zones = kubeify_db::custom_hostnames::fallback_zones(&mut *conn).await?;
    let origins: BTreeSet<String> = kubeify_db::custom_hostnames::origin_hostnames(&mut *conn)
        .await?
        .into_iter()
        .collect();
    drop(conn);
    let mut ids: BTreeSet<ServerId> = ingress.peers.keys().copied().collect();
    ids.extend(control_planes.iter().copied());
    ids.extend(routed.iter().map(|r| r.server_id));
    let ids: Vec<ServerId> = ids.into_iter().collect();
    let addr = addresses(state, &ids).await;
    // Online servers' addresses; all known ones when none is online (a
    // record is never left without an address because everything is
    // briefly offline).
    let pick = |list: &[ServerId]| -> Vec<IpAddr> {
        let up: Vec<IpAddr> = list
            .iter()
            .filter(|s| online.contains(s))
            .filter_map(|s| addr.get(s).copied())
            .collect();
        let mut v = if up.is_empty() {
            list.iter().filter_map(|s| addr.get(s).copied()).collect()
        } else {
            up
        };
        v.sort();
        v.dedup();
        v
    };
    let peers: Vec<ServerId> = ingress.peers.keys().copied().collect();
    let ingress_on = ingress.enabled && !peers.is_empty();
    let ingress_addrs = pick(&peers);
    let ingress_name = settings
        .ingress_hostname
        .clone()
        .filter(|_| settings.route_from_any_server && ingress_on);
    // Proxied names CNAME to the ingress host name only while Cloudflare
    // proxies it (and Kubeify means it to stay so): a DNS-only target's
    // records would list the servers' addresses (Opus M2). Otherwise they
    // get the servers' addresses themselves, proxied.
    let cname = ingress_name.clone().filter(|i| {
        existing
            .get(i)
            .is_some_and(|n| n.proxied_live && n.proxied && n.state != "released")
    });
    let keep = |h: &str| existing.get(h).is_some_and(|n| n.keep_proxied);
    let sslip = |h: &str| crate::routing::origin::sslip_name(&settings, h);
    let mut out: Vec<Want> = Vec::new();
    let mut push = |w: Want| {
        if !sslip(&w.hostname) && !out.iter().any(|o: &Want| o.hostname == w.hostname) {
            out.push(w);
        }
    };
    let target = |cname: Option<String>, addresses: Vec<IpAddr>| Target {
        cname,
        addresses,
        ingress: ingress_name.clone(),
    };
    if let Some(i) = &ingress_name {
        push(Want {
            hostname: i.clone(),
            kind: NameKind::Ingress,
            org_id: None,
            domain_id: None,
            pref: prefs.ingress,
            instance_ok: true,
            connection: None,
            target: Target {
                cname: None,
                addresses: ingress_addrs.clone(),
                ingress: None,
            },
            keep_proxied: keep(i),
            covers: Vec::new(),
        });
    }
    let cp_addrs = pick(&control_planes);
    for (kind, name) in [
        (NameKind::Panel, settings.panel_domain.clone()),
        (
            NameKind::PanelPending,
            settings.panel_domain_pending.clone(),
        ),
    ] {
        if let Some(n) = name {
            push(Want {
                keep_proxied: keep(&n),
                hostname: n,
                kind,
                org_id: None,
                domain_id: None,
                pref: prefs.panel,
                instance_ok: true,
                connection: None,
                target: target(None, cp_addrs.clone()),
                covers: Vec::new(),
            });
        }
    }
    // The instance's wildcard base: one record for every generated name
    // when every server forwards (otherwise each generated name gets its
    // own record pointing at its server).
    let base = settings.preview_base_domain.clone();
    let base_managed = base.is_some() && ingress_on;
    let directly_under = |h: &str| {
        base.as_ref().is_some_and(|b| {
            h.strip_suffix(&format!(".{b}"))
                .is_some_and(|l| !l.contains('.'))
        })
    };
    if let Some(b) = base.as_ref().filter(|_| base_managed) {
        let wild = format!("*.{b}");
        let covers: Vec<String> = routed
            .iter()
            .filter(|r| !r.database && directly_under(&r.hostname))
            .map(|r| r.hostname.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        push(Want {
            keep_proxied: keep(&wild),
            hostname: wild,
            kind: NameKind::Base,
            org_id: None,
            domain_id: None,
            pref: prefs.base,
            instance_ok: true,
            connection: None,
            target: target(cname.clone(), ingress_addrs.clone()),
            covers,
        });
    }
    for r in &routed {
        let under_base = base
            .as_ref()
            .is_some_and(|b| crate::certs::acme::under_base(&r.hostname, b));
        if base_managed && directly_under(&r.hostname) && !r.database {
            continue;
        }
        let own: Vec<IpAddr> = addr.get(&r.server_id).copied().into_iter().collect();
        let t = if r.database || !ingress_on {
            target(None, own)
        } else {
            target(cname.clone(), ingress_addrs.clone())
        };
        let kind = if r.database {
            NameKind::Database
        } else {
            NameKind::Domain
        };
        let alias = (!r.database)
            .then(|| www_alias(&r.hostname, WwwRedirect::parse(&r.www_redirect)))
            .flatten();
        // The origin of customer domains (n79) must be proxied: Cloudflare
        // only sends custom hostnames to a proxied origin. `auto` means on
        // for it (the API refuses `off` while customer domains use it).
        let pref = if !r.database && origins.contains(&r.hostname) {
            r.proxied.or(Some(true))
        } else {
            r.proxied
        };
        push(Want {
            hostname: r.hostname.clone(),
            kind,
            org_id: Some(r.org_id),
            domain_id: Some(r.domain_id),
            pref,
            instance_ok: under_base || single,
            connection: None,
            target: t.clone(),
            keep_proxied: keep(&r.hostname),
            covers: Vec::new(),
        });
        if let Some(a) = alias {
            push(Want {
                keep_proxied: keep(&a),
                hostname: a,
                kind: NameKind::Alias,
                org_id: Some(r.org_id),
                domain_id: Some(r.domain_id),
                pref: r.proxied,
                instance_ok: under_base || single,
                connection: None,
                target: t,
                covers: Vec::new(),
            });
        }
    }
    // Fallback origins of zones used for customer domains (n79): Kubeify's
    // own record while the zone has none of someone else's (and until the
    // one Kubeify set is removed at Cloudflare), through the connection
    // customer domains use. Always proxied: a CNAME to the ingress host
    // name while that is proxied, else the servers' addresses; without
    // route from any server, a CNAME to the origin domain (proxied: the
    // customer domains' setup requires it). Its name carries this
    // installation's marker (another installation's fallback record is
    // never Kubeify's).
    let marker = if saas_zones.is_empty() {
        String::new()
    } else {
        db::instance_marker(&state.pool).await?
    };
    for z in &saas_zones {
        let wanted = z.fallback_set || (z.origin_hostname.is_some() && z.fallback_origin.is_none());
        if !wanted {
            continue;
        }
        let t = if ingress_on {
            target(cname.clone(), ingress_addrs.clone())
        } else {
            let origin = z.origin_hostname.clone();
            let own: Vec<IpAddr> = origin
                .as_ref()
                .and_then(|o| routed.iter().find(|r| &r.hostname == o))
                .and_then(|r| addr.get(&r.server_id).copied())
                .into_iter()
                .collect();
            target(origin, own)
        };
        push(Want {
            hostname: crate::cloudflare::saas::fallback_name(&marker, &z.zone_name),
            kind: NameKind::Fallback,
            org_id: z.org_id,
            domain_id: None,
            pref: Some(true),
            instance_ok: false,
            connection: Some(z.connection_id),
            target: t,
            keep_proxied: false,
            covers: Vec::new(),
        });
    }
    Ok(out)
}

// ------------------------------------------------------------- the pass

/// Certificates, deliveries and routing, read once per pass.
struct CertView {
    certs: Vec<Certificate>,
    dists: Vec<certs_db::Distribution>,
    now: OffsetDateTime,
}

impl CertView {
    async fn load(state: &AppState) -> Result<Self, kubeify_db::DbError> {
        Ok(Self {
            certs: certs_db::list_all_certificates(&state.pool).await?,
            dists: certs_db::list_distributions(&state.pool).await?,
            now: OffsetDateTime::now_utc(),
        })
    }

    /// Whether every Traefik routing `want`'s name (a wildcard: every
    /// routed name it covers, Sol #9) confirmed a certificate set with a
    /// usable certificate covering it that `accept` likes (a name nothing
    /// routes yet has nothing to wait for).
    async fn delivered(
        &self,
        state: &AppState,
        want: &Want,
        accept: impl Fn(&Certificate) -> bool,
    ) -> Result<bool, kubeify_db::DbError> {
        let names: Vec<String> = if want.hostname.starts_with("*.") {
            want.covers.clone()
        } else {
            vec![want.hostname.clone()]
        };
        if names.is_empty() {
            return Ok(true);
        }
        let routed = certs_db::routed_hosts_named(&state.pool, &names).await?;
        Ok(routed.iter().all(|r| {
            self.dists
                .iter()
                .find(|d| d.server_id == r.server_id && d.target == r.target)
                .is_some_and(|d| {
                    d.applied_revision >= d.desired_revision
                        && d.certificate_ids.iter().any(|id| {
                            self.certs.iter().any(|c| {
                                c.id == *id
                                    && select::usable(c, self.now)
                                    && select::served_names(c)
                                        .iter()
                                        .any(|p| select::covers(p, &r.hostname))
                                    && accept(c)
                            })
                        })
                })
        }))
    }
}

/// Whether every server routing `want`'s name (a wildcard: the names it
/// covers) serves a routing document that no longer requires a Cloudflare
/// client certificate for it: the document as it is now built leaves the
/// name out, it is the one stored (same hash) and its agent confirmed that
/// revision.
async fn client_auth_dropped(state: &AppState, want: &Want) -> Result<bool, CoreError> {
    let names: Vec<String> = if want.hostname.starts_with("*.") {
        want.covers.clone()
    } else {
        vec![want.hostname.clone()]
    };
    if names.is_empty() {
        return Ok(true);
    }
    let rows = certs_db::routed_hosts_routing(&state.pool, &names).await?;
    let servers: BTreeSet<ServerId> = rows.iter().map(|r| r.server_id).collect();
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    for server in servers {
        let doc = crate::routing::document(state, &mut conn, server).await?;
        if doc.spec.cloudflare.as_ref().is_some_and(|c| {
            names.iter().any(|n| {
                c.client_auth.iter().any(|h| h == n)
                    || c.client_auth_groups.iter().any(|g| g.hosts.contains(n))
            })
        }) {
            return Ok(false);
        }
        let Some(row) = kubeify_db::routing::server_routing(&mut *conn, server).await? else {
            continue;
        };
        if row.spec_hash != crate::routing::hash(&doc.spec) || row.applied_revision < row.revision {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What a pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassOutcome {
    /// Names synced with Cloudflare.
    pub synced: usize,
    /// Names whose records were removed.
    pub removed: usize,
    /// Some name's proxy state at Cloudflare changed (or what the edges
    /// must check for it: Authenticated Origin Pulls).
    pub proxy_changed: bool,
}

/// A name the pass works on.
struct Item {
    want: Want,
    proxied: bool,
    why: Option<String>,
    row: DnsName,
    changed: bool,
}

/// Names of one zone, through one connection.
#[derive(Default)]
struct Group {
    items: Vec<Item>,
    released: Vec<DnsName>,
}

/// IDs in a stored list (`["id", ...]` or `[{"id": ...}, ...]`).
fn ids_of(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r.as_str().or_else(|| r["id"].as_str()).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Zone settings and rules are read again this often while Kubeify
/// proxies names in the zone (Authenticated Origin Pulls turned off at
/// Cloudflare, rules edited: Opus L4, Sol #10), else every
/// [`ZONE_REFRESH`].
pub const ZONE_REFRESH_ACTIVE: time::Duration = DRIFT_INTERVAL;

/// One reconcile pass.
///
/// # Errors
///
/// Database errors (Cloudflare's answers end up in each name's state).
#[allow(clippy::too_many_lines)]
pub async fn pass(state: &AppState) -> Result<PassOutcome, CoreError> {
    let mut out = PassOutcome::default();
    let conns = managing(state).await?;
    let existing: BTreeMap<String, DnsName> = db::list_names(&state.pool)
        .await?
        .into_iter()
        .map(|n| (n.hostname.clone(), n))
        .collect();
    let states: BTreeMap<(String, Uuid), ZoneState> = db::list_zone_states(&state.pool)
        .await?
        .into_iter()
        .map(|z| ((z.zone_id.clone(), z.connection_id), z))
        .collect();
    // Nothing to manage and nothing managed: no further queries (most
    // instances have no Cloudflare connection).
    if conns.is_empty() && existing.is_empty() && states.is_empty() {
        return Ok(out);
    }
    let marker = db::instance_marker(&state.pool).await?;
    let zones = zone_views(&conns);
    let wants = wanted_with(state, &existing).await?;
    let wanted_hosts: BTreeSet<String> = wants.iter().map(|w| w.hostname.clone()).collect();
    let single = single_org(&state.pool).await?;
    let base = kubeify_db::routing::settings(&state.pool)
        .await?
        .preview_base_domain;
    let saas_zones: BTreeSet<String> = kubeify_db::custom_hostnames::fallback_zones(&state.pool)
        .await?
        .into_iter()
        .map(|z| z.zone_id)
        .collect();
    let mut certs_changed = false;
    // 1. What is wanted, per zone and connection.
    let mut groups: BTreeMap<(String, Uuid), Group> = BTreeMap::new();
    let mut kept: BTreeSet<String> = BTreeSet::new();
    for w in wants {
        let Some(view) = plan::pick_zone(&w, &zones).cloned() else {
            continue;
        };
        let (proxied, why) = plan::proxied(&w, &view.zone.name);
        // A fallback origin serves no requests of its own (Host is always
        // the customer's name), so it never needs a certificate.
        let cert_mode = if proxied
            && w.kind != NameKind::Fallback
            && plan::may(&view.zone, Capability::SslCertificates)
        {
            "origin_ca"
        } else {
            "acme"
        };
        let desired = json!(plan::records(&w, proxied, false));
        let (mut row, changed) = db::upsert_wanted(
            &state.pool,
            &db::Wanted {
                hostname: &w.hostname,
                kind: w.kind.as_str(),
                org_id: w.org_id,
                domain_id: w.domain_id,
                connection_id: view.connection_id,
                zone_id: &view.zone.id,
                zone_name: &view.zone.name,
                proxied,
                desired: &desired,
                cert_mode,
            },
        )
        .await?;
        if let Some(prev) = existing.get(&w.hostname) {
            row.state = if changed {
                "pending".into()
            } else {
                prev.state.clone()
            };
            row.detail.clone_from(&prev.detail);
            row.records = prev.records.clone();
            row.proxied_live = prev.proxied_live;
            row.conflicts = prev.conflicts.clone();
            row.take_over_ids = prev.take_over_ids.clone();
            row.keep_proxied = prev.keep_proxied;
            row.synced_at = prev.synced_at;
            row.updated_at = prev.updated_at;
            certs_changed |= prev.cert_mode != cert_mode || changed;
            // Edges stop requiring Cloudflare's client certificate for a
            // name leaving the proxy before its record changes.
            out.proxy_changed |= prev.proxied != proxied;
        } else {
            row.state = "pending".into();
            row.records = json!([]);
            row.conflicts = json!([]);
            row.take_over_ids = json!([]);
            certs_changed = true;
        }
        kept.insert(w.hostname.clone());
        groups
            .entry((view.zone.id.clone(), view.connection_id))
            .or_default()
            .items
            .push(Item {
                want: w,
                proxied,
                why,
                row,
                changed,
            });
    }
    // 2. Names not picked this time.
    let mut released: Vec<DnsName> = Vec::new();
    for (host, row) in &existing {
        if kept.contains(host) {
            continue;
        }
        if row.state == "released" {
            if wanted_hosts.contains(host) {
                released.push(row.clone());
            } else {
                // Not routed any more: nothing to keep in use for it (its
                // records stay at Cloudflare as they are).
                db::delete_name(&state.pool, host).await?;
                certs_changed = true;
                out.proxy_changed |= row.proxied_live;
            }
            continue;
        }
        let fallback = row.kind == NameKind::Fallback.as_str();
        if wanted_hosts.contains(host) && !row.proxied_live {
            // Not proxied: nothing to keep in use for it; Kubeify only
            // forgets it (the records stay; recognised by their IDs or
            // marker when picked again).
            db::delete_name(&state.pool, host).await?;
            certs_changed = true;
            continue;
        }
        if wanted_hosts.contains(host) {
            // Still routed, but Kubeify lost write authority (the
            // connection stopped managing DNS, fails its check, no longer
            // lists the zone, or a second org appeared while an instance
            // connection held an org's name): the records stay as they are
            // and the name is only observed, so a proxied name keeps its
            // Origin CA certificate and HTTPS (Sol #4). Picked again later,
            // its records are recognised by their stored IDs.
            let why = if conns.iter().any(|c| c.id == row.connection_id) {
                "Kubeify no longer manages this record (its connection stopped managing DNS, or another owner's connection must manage it); the record stays at Cloudflare as it is"
            } else {
                "Kubeify cannot reach this record's Cloudflare connection; the record stays at Cloudflare as it is"
            };
            db::release_name(&state.pool, host, why).await?;
            certs_changed = true;
            let mut r = row.clone();
            r.state = "released".into();
            r.proxied = r.proxied_live;
            released.push(r);
            continue;
        }
        // The records go only when the name itself is gone (domain removed,
        // setting changed) while its zone is still in the connection: a
        // connection that stopped managing DNS, failed its check or no
        // longer lists the zone (a transient listing problem must never
        // delete records) only makes Kubeify forget the name.
        let zone_listed = conns.iter().any(|c| {
            c.id == row.connection_id && parse_zones(&c.zones).iter().any(|z| z.id == row.zone_id)
        });
        let left_single_org = !single
            && row.org_id.is_some()
            && !fallback
            && !base
                .as_ref()
                .is_some_and(|b| crate::certs::acme::under_base(&row.hostname, b));
        let Some(c) = conns
            .iter()
            .find(|c| c.id == row.connection_id)
            .filter(|_| zone_listed)
            .filter(|c| c.manage_dns || fallback)
            .filter(|c| !(left_single_org && c.org_id.is_none()))
        else {
            db::delete_name(&state.pool, host).await?;
            certs_changed = true;
            out.proxy_changed |= row.proxied_live;
            continue;
        };
        match remove_records(state, c, row).await {
            Ok(()) => {
                db::delete_name(&state.pool, host).await?;
                out.removed += 1;
                certs_changed = true;
                out.proxy_changed |= row.proxied_live;
            }
            Err(e) => {
                tracing::warn!(hostname = %host, error = %e, "cannot remove a managed DNS record");
                db::set_state(
                    &state.pool,
                    host,
                    "error",
                    Some(&format!("cannot remove its record: {e}")),
                )
                .await?;
            }
        }
    }
    // Released names: observed (read-only through their connection when it
    // still works, else by lookup); one Cloudflare no longer proxies is
    // forgotten.
    let now = OffsetDateTime::now_utc();
    for row in released {
        let live = if row.synced_at.is_some_and(|t| t > now - RELEASED_RECHECK) {
            row.proxied_live
        } else {
            let live = observe(state, &row).await;
            if live {
                out.proxy_changed |= db::observe_released(&state.pool, &row.hostname, true).await?;
            } else {
                db::delete_name(&state.pool, &row.hostname).await?;
                certs_changed = true;
                out.proxy_changed |= row.proxied_live;
            }
            live
        };
        if live {
            groups
                .entry((row.zone_id.clone(), row.connection_id))
                .or_default()
                .released
                .push(row);
        }
    }
    // 3. Per zone and connection: zone settings, SSL rules, Authenticated
    //    Origin Pulls, then the names, each through its own connection
    //    (Sol #1: one owner's token never writes another owner's names).
    let view = CertView::load(state).await?;
    let mut done: BTreeSet<(String, Uuid)> = BTreeSet::new();
    for ((zone_id, conn_id), group) in &groups {
        let Some(c) = (match conns.iter().find(|c| c.id == *conn_id) {
            Some(c) => Some(c.clone()),
            None => healthy(state, *conn_id).await?,
        }) else {
            continue;
        };
        let Some(zone) = parse_zones(&c.zones).into_iter().find(|z| z.id == *zone_id) else {
            continue;
        };
        let client = match client_for(state, &c).await {
            Ok(cl) => cl,
            Err(e) => {
                tracing::warn!(connection = %c.id, error = %e, "cannot open a Cloudflare token");
                continue;
            }
        };
        done.insert((zone_id.clone(), *conn_id));
        let mut zs = states
            .get(&(zone_id.clone(), *conn_id))
            .cloned()
            .unwrap_or_else(|| new_zone_state(zone_id, c.id, &zone.name));
        zs.zone_name.clone_from(&zone.name);
        // Names Kubeify proxies (or means to) here; fallback origins carry
        // no requests of their own (no SSL rule, no client certificate).
        let proxied_items: Vec<&Item> = group
            .items
            .iter()
            .filter(|i| i.proxied && i.row.state != "conflict" && i.want.kind != NameKind::Fallback)
            .collect();
        // SSL rule names: a name proxied now only once a certificate for it
        // is in place (the rule makes Cloudflare check it); released names
        // keep theirs while Cloudflare proxies them (Sol #4).
        let mut rule_hosts_wanted: Vec<String> = Vec::new();
        for i in &proxied_items {
            let names = if i.want.hostname.starts_with("*.") {
                plan::rule_names(&i.want.hostname, &zone.name, &i.want.covers)
            } else {
                vec![i.want.hostname.clone()]
            };
            if !i.row.proxied_live || view.delivered(state, &i.want, |_| true).await? {
                rule_hosts_wanted.extend(names);
            } else {
                // Keep what an earlier pass already covered.
                let had = rule_hosts(&zs);
                rule_hosts_wanted.extend(names.into_iter().filter(|n| had.contains(n)));
            }
        }
        for r in &group.released {
            if r.hostname.starts_with("*.") {
                rule_hosts_wanted.extend(
                    rule_hosts(&zs)
                        .into_iter()
                        .filter(|h| select::covers(&r.hostname, h) || h == &r.hostname),
                );
            } else {
                rule_hosts_wanted.push(r.hostname.clone());
            }
        }
        rule_hosts_wanted.sort();
        rule_hosts_wanted.dedup();
        let aop_hosts: Vec<String> = proxied_items
            .iter()
            .flat_map(|i| {
                if i.want.hostname.starts_with("*.") {
                    i.want.covers.clone()
                } else {
                    vec![i.want.hostname.clone()]
                }
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let interval = if proxied_items.is_empty() && group.released.is_empty() {
            ZONE_REFRESH
        } else {
            ZONE_REFRESH_ACTIVE
        };
        let refresh = zs.refreshed_at.is_none_or(|t| t < now - interval)
            || group
                .items
                .iter()
                .any(|i| i.changed || i.row.state == "pending");
        let aop_before = (
            zs.aop.clone(),
            zs.aop_mode.clone(),
            zs.aop_ca.clone(),
            zs.aop_hosts.clone(),
        );
        if refresh || zs.aop == "unknown" {
            zone_settings(state, &client, &zone, !proxied_items.is_empty(), &mut zs).await;
        }
        let prefix = plan::ssl_rule_prefix(&marker, c.id);
        let want_rules: Vec<Rule> = plan::ssl_rules(&prefix, &rule_hosts_wanted);
        if refresh || rules_differ(&zs, &want_rules) {
            sync_rules(
                &client,
                &zone,
                &marker,
                &prefix,
                &want_rules,
                &rule_hosts_wanted,
                &mut zs,
            )
            .await;
        }
        let pool = state.pool.clone();
        super::aop::sync(
            &super::aop::Sync {
                client: &client,
                zone: &zone,
                marker: &marker,
                hosts: &aop_hosts,
                drift: refresh,
                enabled: state.config.cloudflare.authenticated_origin_pulls,
            },
            &mut zs,
            |z| {
                let pool = pool.clone();
                async move {
                    if let Err(e) = db::put_zone_state(&pool, &z).await {
                        tracing::warn!(error = %e, "cannot store a zone's client certificates");
                    }
                }
            },
        )
        .await;
        out.proxy_changed |= aop_before
            != (
                zs.aop.clone(),
                zs.aop_mode.clone(),
                zs.aop_ca.clone(),
                zs.aop_hosts.clone(),
            );
        db::put_zone_state(&state.pool, &zs).await?;
        let covered = rule_hosts(&zs);
        for item in &group.items {
            let due = item.changed
                || match item.row.state.as_str() {
                    "pending" => true,
                    "waiting" => item.row.synced_at.is_none_or(|t| t < now - WAITING_RECHECK),
                    "ok" => item.row.synced_at.is_none_or(|t| t < now - DRIFT_INTERVAL),
                    "error" => item.row.synced_at.is_none_or(|t| t < now - ERROR_RETRY),
                    _ => {
                        item.row
                            .synced_at
                            .is_none_or(|t| t < now - RECHECK_INTERVAL)
                            || item.row.updated_at > item.row.synced_at.unwrap_or(now)
                    }
                };
            if !due {
                continue;
            }
            let ssl_covered = if item.want.hostname.starts_with("*.") {
                let names = plan::rule_names(&item.want.hostname, &zone.name, &item.want.covers);
                names.iter().all(|n| covered.contains(n))
            } else {
                covered.contains(&item.want.hostname)
            };
            let ctx = NameCtx {
                zone: &zone,
                zone_state: &zs,
                ssl_covered,
                proxied: item.proxied,
                why: item.why.as_deref(),
                marker: &marker,
            };
            match sync_name(state, &client, &view, &item.want, &item.row, &ctx).await {
                Ok(changed) => {
                    out.synced += 1;
                    out.proxy_changed |= changed;
                    // Customer domain setups (n79) wait for the zone's
                    // fallback origin record and the origin domain's proxy.
                    if saas_zones.contains(zone_id)
                        && db::get_name(&state.pool, &item.want.hostname)
                            .await?
                            .is_some_and(|n| {
                                n.state != item.row.state || n.proxied_live != item.row.proxied_live
                            })
                        && kubeify_db::custom_hostnames::setups_due_in_zone(&state.pool, zone_id)
                            .await?
                            > 0
                    {
                        crate::cloudflare::saas::wake();
                    }
                }
                Err(e) => {
                    tracing::warn!(hostname = %item.want.hostname, error = %e, "managed DNS sync failed")
                }
            }
        }
    }
    // 4. Zones Kubeify no longer has names in (through a connection): its
    //    SSL rules and client certificates go, through that connection.
    //    Without a working connection the state stays (the record of what
    //    is left at Cloudflare) unless nothing is left.
    for (key, zs) in &states {
        if done.contains(key) || groups.contains_key(key) {
            continue;
        }
        let empty = zs.rules.as_array().is_none_or(Vec::is_empty)
            && zs.aop_certs.as_array().is_none_or(Vec::is_empty)
            && zs
                .aop_hosts
                .as_object()
                .is_none_or(serde_json::Map::is_empty);
        let c = healthy(state, zs.connection_id).await?;
        let zone = c.as_ref().and_then(|c| {
            parse_zones(&c.zones)
                .into_iter()
                .find(|z| z.id == zs.zone_id)
        });
        let client = match &c {
            Some(c) => client_for(state, c).await.ok(),
            None => None,
        };
        let (Some(zone), Some(client)) = (zone, client) else {
            if empty {
                db::delete_zone_state(&state.pool, &zs.zone_id, zs.connection_id).await?;
            }
            continue;
        };
        let mut z = zs.clone();
        let prefix = plan::ssl_rule_prefix(&marker, zs.connection_id);
        sync_rules(&client, &zone, &marker, &prefix, &[], &[], &mut z).await;
        super::aop::sync(
            &super::aop::Sync {
                client: &client,
                zone: &zone,
                marker: &marker,
                hosts: &[],
                drift: false,
                enabled: state.config.cloudflare.authenticated_origin_pulls,
            },
            &mut z,
            |_| async {},
        )
        .await;
        let clean = z.rules_state != "error"
            && z.rules.as_array().is_none_or(Vec::is_empty)
            && z.aop_certs.as_array().is_none_or(Vec::is_empty);
        if clean {
            db::delete_zone_state(&state.pool, &zs.zone_id, zs.connection_id).await?;
        } else {
            db::put_zone_state(&state.pool, &z).await?;
        }
    }
    if out.proxy_changed {
        crate::routing::kick_all(state);
    }
    if out.proxy_changed || certs_changed {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        certs_db::notify_changed(&mut conn).await?;
    }
    Ok(out)
}

/// A released name is observed again this often.
pub const RELEASED_RECHECK: time::Duration = time::Duration::minutes(10);

fn new_zone_state(zone_id: &str, connection: Uuid, name: &str) -> ZoneState {
    ZoneState {
        zone_id: zone_id.to_owned(),
        connection_id: connection,
        zone_name: name.to_owned(),
        aop: "unknown".into(),
        aop_detail: None,
        ssl_mode: None,
        ruleset_id: None,
        rules: json!([]),
        rules_state: "none".into(),
        rules_detail: None,
        updated_at: OffsetDateTime::UNIX_EPOCH,
        refreshed_at: None,
        aop_mode: "none".into(),
        aop_ca: None,
        aop_certs: json!([]),
        aop_hosts: json!({}),
    }
}

/// Whether Cloudflare proxies a released name now: its records read
/// through its connection while that still works and holds the zone, else
/// a lookup resolving only to Cloudflare's addresses.
async fn observe(state: &AppState, row: &DnsName) -> bool {
    if let Ok(Some(c)) = healthy(state, row.connection_id).await
        && parse_zones(&c.zones).iter().any(|z| z.id == row.zone_id)
        && let Ok(client) = client_for(state, &c).await
    {
        let filter = DnsRecordFilter {
            name: Some(row.hostname.clone()),
            ..DnsRecordFilter::default()
        };
        if let Ok(found) = client.dns_records(&row.zone_id, &filter).await {
            let managed: Vec<_> = found
                .iter()
                .filter(|r| plan::managed_type(&r.record_type))
                .collect();
            return !managed.is_empty() && managed.iter().all(|r| r.proxied == Some(true));
        }
    }
    let resolved =
        crate::routing::dns::resolve(&crate::routing::dns::probe_name(&row.hostname)).await;
    super::evidence::proxied_by(&state.cloudflare_ranges.get(), &resolved)
}

fn rule_hosts(zs: &ZoneState) -> BTreeSet<String> {
    zs.rules
        .as_array()
        .map(|a| {
            a.iter()
                .flat_map(|r| {
                    r["hosts"]
                        .as_array()
                        .map(|h| {
                            h.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn rules_differ(zs: &ZoneState, want: &[Rule]) -> bool {
    let have: BTreeSet<String> = zs
        .rules
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["expression"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let wanted: BTreeSet<String> = want.iter().map(|r| r.expression.clone()).collect();
    have != wanted
}

/// Reads the zone's SSL mode and turns global Authenticated Origin Pulls
/// on when Kubeify proxies names there (never off: it is harmless to
/// origins that do not ask for a client certificate; it is the fallback
/// while Kubeify's own certificate deploys or cannot be used). Notes the
/// time of a successful read (Sol #10).
async fn zone_settings(
    state: &AppState,
    client: &Client,
    zone: &ZoneEntry,
    proxied_names: bool,
    zs: &mut ZoneState,
) {
    if !plan::may(zone, Capability::ZoneSettings) {
        zs.aop = "denied".into();
        zs.aop_detail = Some(plan::missing(zone, Capability::ZoneSettings));
        zs.ssl_mode = None;
        zs.refreshed_at = Some(OffsetDateTime::now_utc());
        return;
    }
    match client.zone_setting(&zone.id, "ssl").await {
        Ok(s) => zs.ssl_mode = s.value.as_str().map(str::to_owned),
        Err(e) => {
            tracing::debug!(zone = %zone.name, error = %e, "cannot read the zone's SSL mode");
            return;
        }
    }
    if !state.config.cloudflare.authenticated_origin_pulls {
        zs.aop = "off".into();
        zs.aop_detail =
            Some("turned off in the configuration (cloudflare.authenticated_origin_pulls)".into());
        zs.refreshed_at = Some(OffsetDateTime::now_utc());
        return;
    }
    match client.zone_setting(&zone.id, "tls_client_auth").await {
        Ok(s) if s.value == json!("on") => {
            zs.aop = "on".into();
        }
        Ok(_) if !proxied_names => {
            zs.aop = "off".into();
        }
        Ok(_) => match client
            .set_zone_setting(&zone.id, "tls_client_auth", &json!("on"))
            .await
        {
            Ok(s) if s.value == json!("on") => {
                zs.aop = "on".into();
                tracing::info!(zone = %zone.name, "turned on Authenticated Origin Pulls");
            }
            Ok(s) => {
                zs.aop = "error".into();
                zs.aop_detail = Some(format!("Cloudflare kept tls_client_auth at {}", s.value));
            }
            Err(e) => {
                zs.aop = if matches!(e, CfError::Forbidden(_) | CfError::Auth(_)) {
                    "denied"
                } else {
                    "error"
                }
                .into();
                zs.aop_detail = Some(e.to_string());
            }
        },
        Err(e) => {
            // Unknown: the edges stop requiring Cloudflare's shared
            // certificate rather than refusing every visitor.
            zs.aop = "error".into();
            zs.aop_detail = Some(e.to_string());
            return;
        }
    }
    zs.refreshed_at = Some(OffsetDateTime::now_utc());
}

/// Makes this installation's SSL rules (`prefix`, through one connection)
/// in the zone's `http_config_settings` entry point match `want`, one rule
/// at a time, and keeps them after every other rule that sets the SSL
/// mode (Configuration Rules: a later rule's setting wins; Sol #11). Rules
/// others created (other installations and connections included) are
/// never changed.
async fn sync_rules(
    client: &Client,
    zone: &ZoneEntry,
    marker: &str,
    prefix: &str,
    want: &[Rule],
    hosts: &[String],
    zs: &mut ZoneState,
) {
    if want.is_empty() && zs.rules.as_array().is_none_or(Vec::is_empty) && zs.ruleset_id.is_none() {
        zs.rules_state = "none".into();
        zs.rules_detail = None;
        return;
    }
    if !plan::may(zone, Capability::ConfigRules) {
        zs.rules_state = "missing_permission".into();
        zs.rules_detail = Some(plan::missing(zone, Capability::ConfigRules));
        zs.rules = json!([]);
        return;
    }
    let ours = |rs: &[Rule]| -> Vec<Rule> {
        rs.iter()
            .filter(|r| plan::is_ssl_rule(r, prefix))
            .cloned()
            .collect()
    };
    let result: Result<Vec<Rule>, CfError> = async {
        let entry = client.phase_entrypoint(&zone.id, CONFIG_PHASE).await?;
        let Some(entry) = entry else {
            if want.is_empty() {
                return Ok(Vec::new());
            }
            let rs = client
                .create_zone_ruleset(&zone.id, "default", CONFIG_PHASE, want)
                .await?;
            zs.ruleset_id = Some(rs.id.clone());
            return Ok(ours(&rs.rules));
        };
        zs.ruleset_id = Some(entry.id.clone());
        let mut all: Vec<Rule> = entry.rules;
        for w in want {
            match ours(&all).iter().find(|r| r.reference == w.reference) {
                Some(r) if plan::same_rule(r, w) => {}
                Some(r) => {
                    let id = r.id.clone().unwrap_or_default();
                    all = client.update_rule(&zone.id, &entry.id, &id, w).await?.rules;
                }
                None => {
                    all = client.add_rule(&zone.id, &entry.id, w).await?.rules;
                }
            }
        }
        let extra: Vec<String> = ours(&all)
            .iter()
            .filter(|r| !want.iter().any(|w| w.reference == r.reference))
            .filter_map(|r| r.id.clone())
            .collect();
        for id in extra {
            client.delete_rule(&zone.id, &entry.id, &id).await?;
            all.retain(|r| r.id.as_deref() != Some(id.as_str()));
        }
        // Another rule that sets the SSL mode after Kubeify's would decide
        // it for Kubeify's names: Kubeify's rules move to the end (only
        // their position changes). This installation's other rules (other
        // connections', customer domains' `ssl: full`) name other hosts.
        let behind = plan::to_move_last(
            &all,
            |r| plan::is_ssl_rule(r, prefix),
            |r| plan::is_installation_ssl_rule(r, marker) || plan::is_full_rule(r, marker),
        );
        for id in behind {
            all = client.move_rule_last(&zone.id, &entry.id, &id).await?.rules;
        }
        Ok(ours(&all))
    }
    .await;
    match result {
        Ok(rules) => {
            // The hosts each applied rule covers (the plan's chunks).
            let stored: Vec<Value> = rules
                .iter()
                .map(|r| {
                    let covered: Vec<&String> = hosts
                        .iter()
                        .filter(|h| r.action_parameters == json!({"ssl": "strict"}) && expression_names(&r.expression, h))
                        .collect();
                    json!({"id": r.id, "ref": r.reference, "expression": r.expression, "hosts": covered})
                })
                .collect();
            zs.rules = json!(stored);
            zs.rules_state = if want.is_empty() { "none" } else { "ok" }.into();
            zs.rules_detail = None;
        }
        Err(e) => {
            zs.rules_state = if matches!(e, CfError::Forbidden(_) | CfError::Auth(_)) {
                "missing_permission"
            } else {
                "error"
            }
            .into();
            zs.rules_detail = Some(e.to_string());
        }
    }
}

/// Whether the expression Kubeify wrote names `host`.
fn expression_names(expr: &str, host: &str) -> bool {
    expr.contains(&format!("\"{host}\""))
}

/// What a name's sync needs besides the name.
struct NameCtx<'a> {
    zone: &'a ZoneEntry,
    zone_state: &'a ZoneState,
    ssl_covered: bool,
    proxied: bool,
    why: Option<&'a str>,
    marker: &'a str,
}

/// Why a name meant to be proxied cannot turn proxied yet (None: ready).
async fn not_ready(
    state: &AppState,
    view: &CertView,
    want: &Want,
    ctx: &NameCtx<'_>,
) -> Result<Option<String>, CoreError> {
    // Full (strict) for the name: Kubeify's rule (kept after every other
    // SSL rule), or the zone's own mode `strict` when Kubeify cannot write
    // rules (`full` does not check the certificate: Sol #11).
    let strict_zone =
        ctx.zone_state.ssl_mode.as_deref() == Some("strict") && ctx.zone_state.rules_state != "ok";
    if !ctx.ssl_covered && !strict_zone {
        return Ok(Some(match ctx.zone_state.rules_state.as_str() {
            "missing_permission" | "error" => format!(
                "Cloudflare must validate it with SSL Full (strict) first: {}",
                ctx.zone_state
                    .rules_detail
                    .clone()
                    .unwrap_or_else(|| plan::missing(ctx.zone, Capability::ConfigRules))
            ),
            _ => "waiting for Kubeify's SSL Full (strict) rule".into(),
        }));
    }
    if !view.delivered(state, want, |_| true).await? {
        return Ok(Some(
            "waiting for its certificate to reach the servers".into(),
        ));
    }
    Ok(None)
}

/// Syncs one name with Cloudflare. Returns whether its proxy state at
/// Cloudflare changed.
#[allow(clippy::too_many_lines)]
async fn sync_name(
    state: &AppState,
    client: &Client,
    view: &CertView,
    want: &Want,
    row: &DnsName,
    ctx: &NameCtx<'_>,
) -> Result<bool, CoreError> {
    let host = want.hostname.as_str();
    if !plan::may(ctx.zone, Capability::DnsRecords) {
        db::set_state(
            &state.pool,
            host,
            "missing_permission",
            Some(&plan::missing(ctx.zone, Capability::DnsRecords)),
        )
        .await?;
        return Ok(false);
    }
    let found = match client
        .dns_records(
            &ctx.zone.id,
            &DnsRecordFilter {
                name: Some(host.to_owned()),
                ..DnsRecordFilter::default()
            },
        )
        .await
    {
        Ok(f) => f,
        Err(e) => return record_error(state, host, row, &e).await,
    };
    let others = found.iter().any(|r| !plan::managed_type(&r.record_type));
    let stored = plan::stored_ids(&row.records);
    let take_over = ids_of(&row.take_over_ids);
    let adoptable = plan::adoptable(want, others);
    let sorted = plan::classify(
        &found,
        &plan::Ownership {
            stored: &stored,
            take_over: &take_over,
            marker: ctx.marker,
            adoptable: &adoptable,
        },
    );
    if !sorted.conflicts.is_empty() {
        let list: Vec<String> = sorted
            .conflicts
            .iter()
            .map(|r| format!("{} {}", r.record_type, r.content))
            .collect();
        // What Cloudflare does with the name now, whoever owns the
        // records (Opus M3: the origin plan and firewall see reality).
        let all: Vec<_> = sorted.ours.iter().chain(&sorted.conflicts).collect();
        let observed = !all.is_empty() && all.iter().all(|r| r.proxied == Some(true));
        let other_install = sorted
            .conflicts
            .iter()
            .any(|r| r.owner(ctx.marker) == super::client::MarkOwner::OtherInstance);
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "conflict",
                detail: Some(&format!(
                    "{host} already has records Kubeify did not create{} ({}); take them over to let Kubeify manage the name",
                    if other_install { " (another Kubeify installation's among them)" } else { "" },
                    list.join(", ")
                )),
                records: &plan::stored(&sorted.ours),
                proxied_live: observed,
                conflicts: &plan::stored(&sorted.conflicts),
                consume_take_over: false,
                keep_proxied: false,
            },
        )
        .await?;
        return Ok(changed);
    }
    // A record taken over or adopted while proxied stays proxied (never
    // orange to grey by taking it over; only an explicit Off).
    let keep = sorted.acquired.iter().any(|r| r.proxied == Some(true)) && want.pref != Some(false);
    if sorted.adopted && !sorted.acquired.is_empty() {
        tracing::info!(hostname = %host, records = sorted.acquired.len(), "adopted records that already pointed at Kubeify");
    }
    let mut proxied = ctx.proxied || keep;
    let live = !sorted.ours.is_empty() && sorted.ours.iter().all(|r| r.proxied == Some(true));
    let published = !sorted.ours.is_empty();
    // Ordering. Turning the proxy on: Cloudflare validates the origin
    // strictly and a certificate is in place first; until then a name
    // with no record is not published at all (its servers' addresses
    // never appear in DNS, Sol #5 / Opus M1), one already DNS only stays
    // so. Turning it off: a publicly trusted certificate is in place and
    // the edges stopped asking for Cloudflare's client certificate first.
    let mut waiting: Option<String> = None;
    let ordered = want.kind != NameKind::Fallback;
    if ordered && proxied && !live {
        if let Some(why) = not_ready(state, view, want, ctx).await? {
            if !published {
                let changed = db::record_sync(
                    &state.pool,
                    host,
                    &Synced {
                        state: "waiting",
                        detail: Some(&format!(
                            "not published yet (Kubeify creates its record already proxied, so the servers' addresses never appear in DNS): {why}"
                        )),
                        records: &json!([]),
                        proxied_live: false,
                        conflicts: &json!([]),
                        consume_take_over: true,
                        keep_proxied: keep,
                    },
                )
                .await?;
                return Ok(changed);
            }
            proxied = false;
            waiting = Some(format!("stays DNS only for now: {why}"));
        }
    } else if ordered && !proxied && live {
        let trusted = view
            .delivered(state, want, |c| c.source != select::ORIGIN_CA)
            .await?;
        if !trusted || !client_auth_dropped(state, want).await? {
            proxied = true;
            waiting = Some("waiting for a Let's Encrypt certificate to reach the servers before turning Cloudflare's proxy off".into());
        }
    }
    let desired = plan::records(want, proxied, others);
    if desired.is_empty() {
        // Never remove the last record because no address is known now.
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "error",
                detail: Some("no public address of a server is known for this name; set it in the server's routing settings (the current records stay)"),
                records: &plan::stored(&sorted.ours),
                proxied_live: live,
                conflicts: &json!([]),
                consume_take_over: true,
                keep_proxied: keep,
            },
        )
        .await?;
        return Ok(changed);
    }
    let comment = plan::comment(ctx.marker, want.kind);
    let changes = plan::changes(host, &desired, proxied, &comment, &sorted.ours);
    let mut ours = sorted.ours.clone();
    let mut applied: Vec<Value> = Vec::new();
    for ch in &changes {
        let r = match ch {
            Change::Update { id, record } => client
                .update_dns_record(&ctx.zone.id, id, record)
                .await
                .map(|rec| {
                    ours.retain(|o| o.id != *id);
                    applied.push(json!({"op": "update", "type": rec.record_type, "content": rec.content, "proxied": rec.proxied}));
                    ours.push(rec);
                }),
            Change::Delete { id } => client.delete_dns_record(&ctx.zone.id, id).await.map(|()| {
                if let Some(o) = ours.iter().find(|o| o.id == *id) {
                    applied.push(json!({"op": "delete", "type": o.record_type, "content": o.content}));
                }
                ours.retain(|o| o.id != *id);
            }),
            Change::Create { record } => client
                .create_dns_record(&ctx.zone.id, record)
                .await
                .map(|rec| {
                    applied.push(json!({"op": "create", "type": rec.record_type, "content": rec.content, "proxied": rec.proxied}));
                    ours.push(rec);
                }),
        };
        if let Err(e) = r {
            audit_changes(state, want, &applied, &sorted).await;
            let changed = db::record_sync(
                &state.pool,
                host,
                &Synced {
                    state: "error",
                    detail: Some(&format!("Cloudflare refused a change: {e}")),
                    records: &plan::stored(&ours),
                    proxied_live: !ours.is_empty() && ours.iter().all(|o| o.proxied == Some(true)),
                    conflicts: &json!([]),
                    consume_take_over: true,
                    keep_proxied: keep,
                },
            )
            .await?;
            return Ok(changed);
        }
    }
    audit_changes(state, want, &applied, &sorted).await;
    let live_now = !ours.is_empty() && ours.iter().all(|o| o.proxied == Some(true));
    let (st, detail) = match waiting {
        Some(w) => ("waiting", Some(w)),
        None => ("ok", ctx.why.map(str::to_owned)),
    };
    let changed = db::record_sync(
        &state.pool,
        host,
        &Synced {
            state: st,
            detail: detail.as_deref(),
            records: &plan::stored(&ours),
            proxied_live: live_now,
            conflicts: &json!([]),
            consume_take_over: true,
            keep_proxied: keep,
        },
    )
    .await?;
    if !applied.is_empty() {
        tracing::info!(hostname = %host, changes = applied.len(), proxied = live_now, "managed DNS record synced");
    }
    Ok(changed)
}

async fn record_error(
    state: &AppState,
    host: &str,
    row: &DnsName,
    e: &CfError,
) -> Result<bool, CoreError> {
    let st = if matches!(e, CfError::Forbidden(_) | CfError::Auth(_)) {
        "missing_permission"
    } else {
        "error"
    };
    Ok(db::record_sync(
        &state.pool,
        host,
        &Synced {
            state: st,
            detail: Some(&format!("Cloudflare: {e}")),
            records: &row.records,
            proxied_live: row.proxied_live,
            conflicts: &row.conflicts,
            consume_take_over: false,
            keep_proxied: false,
        },
    )
    .await?)
}

fn audit_target(org: Option<OrgId>, host: &str) -> AuditTarget {
    match org {
        Some(o) => AuditTarget::org(o, "cloudflare_dns_name", host, host.to_owned()),
        None => AuditTarget::instance(
            "cloudflare_dns_name",
            Some(host.to_owned()),
            host.to_owned(),
        ),
    }
}

/// Audits record changes Kubeify made at Cloudflare, and records it
/// adopted or took over (system).
async fn audit_changes(state: &AppState, want: &Want, applied: &[Value], found: &plan::Found) {
    if applied.is_empty() && found.acquired.is_empty() {
        return;
    }
    let acquired: Vec<Value> = found
        .acquired
        .iter()
        .map(|r| json!({"id": r.id, "type": r.record_type, "content": r.content, "proxied": r.proxied}))
        .collect();
    let r: Result<(), kubeify_db::DbError> = async {
        let mut conn = state.pool.acquire().await?;
        record_system(
            &mut conn,
            AuditEntry::new(
                "cloudflare.dns.sync",
                audit_target(want.org_id, &want.hostname),
            )
            .metadata(json!({
                "kind": want.kind.as_str(),
                "changes": applied,
                "adopted": if found.adopted { acquired.clone() } else { Vec::new() },
                "taken_over": if found.adopted { Vec::new() } else { acquired },
            })),
        )
        .await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot audit a managed DNS change");
    }
}

/// Deletes the records Kubeify owns for a name it no longer wants.
async fn remove_records(state: &AppState, c: &Connection, row: &DnsName) -> Result<(), CfError> {
    let ids = plan::stored_ids(&row.records);
    if ids.is_empty() {
        return Ok(());
    }
    let client = client_for(state, c)
        .await
        .map_err(|e| CfError::Network(e.to_string()))?;
    for id in &ids {
        client.delete_dns_record(&row.zone_id, id).await?;
    }
    let r: Result<(), kubeify_db::DbError> = async {
        let mut conn = state.pool.acquire().await?;
        record_system(
            &mut conn,
            AuditEntry::new(
                "cloudflare.dns.remove",
                audit_target(row.org_id, &row.hostname),
            )
            .metadata(json!({"kind": row.kind, "records": row.records})),
        )
        .await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot audit a managed DNS removal");
    }
    Ok(())
}

/// An org's names in zones only the instance's connections hold, while
/// the instance has several orgs: Kubeify does not manage their records
/// (instance connections keep an org's names only while the instance has a
/// single org, n78); the org should connect its own token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgNamesNotice {
    /// The org.
    pub org_id: OrgId,
    /// Its name.
    pub org_name: String,
    /// Its names (sorted; at most 20).
    pub hostnames: Vec<String>,
    /// How many there are.
    pub count: usize,
}

/// [`OrgNamesNotice`]s, of every org (`None`) or of one.
///
/// # Errors
///
/// Database errors.
pub async fn org_names_notices(
    state: &AppState,
    only: Option<OrgId>,
) -> Result<Vec<OrgNamesNotice>, CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    if single_org(&mut *conn).await? {
        return Ok(Vec::new());
    }
    let mut conns: Vec<Connection> = Vec::new();
    for id in db::managing_connections(&mut *conn).await? {
        if let Some(c) = conn_db::get_connection(&mut *conn, id).await?
            && matches!(c.status.as_str(), "ok" | "limited")
        {
            conns.push(c);
        }
    }
    let zones = zone_views(&conns);
    let base = kubeify_db::routing::settings(&mut *conn)
        .await?
        .preview_base_domain;
    let mut by_org: BTreeMap<OrgId, BTreeSet<String>> = BTreeMap::new();
    for r in db::routed_names(&mut *conn).await? {
        if r.database
            || only.is_some_and(|o| o != r.org_id)
            || base
                .as_ref()
                .is_some_and(|b| crate::certs::acme::under_base(&r.hostname, b))
        {
            continue;
        }
        let mut want = Want {
            hostname: r.hostname.clone(),
            kind: NameKind::Domain,
            org_id: Some(r.org_id),
            domain_id: Some(r.domain_id),
            pref: None,
            instance_ok: false,
            connection: None,
            target: Target::default(),
            keep_proxied: false,
            covers: Vec::new(),
        };
        if plan::pick_zone(&want, &zones).is_some() {
            continue;
        }
        want.instance_ok = true;
        if plan::pick_zone(&want, &zones).is_some() {
            by_org.entry(r.org_id).or_default().insert(r.hostname);
        }
    }
    let mut out = Vec::new();
    for (org, names) in by_org {
        let org_name = kubeify_db::tenancy::get_org(&mut *conn, org)
            .await?
            .map_or_else(|| org.to_string(), |o| o.name);
        out.push(OrgNamesNotice {
            org_id: org,
            org_name,
            count: names.len(),
            hostnames: names.into_iter().take(20).collect(),
        });
    }
    Ok(out)
}

/// The managed names of `org`'s domains, for the API.
///
/// # Errors
///
/// Database errors.
pub async fn names_for_domains(
    state: &AppState,
    domains: &[Uuid],
) -> Result<Vec<DnsName>, kubeify_db::DbError> {
    db::names_for_domains(&state.pool, domains).await
}

// ------------------------------------------------------------- API views

/// Cloudflare's proxy for a name whose record Kubeify manages.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareProxyChoice)]
pub enum ProxyChoice {
    /// Proxied when Cloudflare's free certificate covers the name (the
    /// zone apex or one level below it); database domains never; the
    /// ingress host name stays DNS only.
    #[default]
    Auto,
    /// Always proxied (orange cloud).
    On,
    /// DNS only (grey cloud): Let's Encrypt, direct connections.
    Off,
}

impl ProxyChoice {
    /// From the stored preference (None: automatic).
    #[must_use]
    pub const fn from_pref(p: Option<bool>) -> Self {
        match p {
            None => Self::Auto,
            Some(true) => Self::On,
            Some(false) => Self::Off,
        }
    }

    /// The stored preference.
    #[must_use]
    pub const fn to_pref(self) -> Option<bool> {
        match self {
            Self::Auto => None,
            Self::On => Some(true),
            Self::Off => Some(false),
        }
    }
}

/// A record found at Cloudflare.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[schema(as = CloudflareDnsRecord)]
pub struct RecordView {
    /// Cloudflare's record ID (what a take-over approves).
    pub id: Option<String>,
    /// `A`, `AAAA` or `CNAME`.
    #[serde(rename = "type")]
    pub record_type: String,
    /// Content.
    pub content: String,
    /// Proxied.
    pub proxied: bool,
}

/// A name whose record Kubeify manages at Cloudflare.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[schema(as = CloudflareDnsName)]
pub struct NameView {
    /// Host name (`*.base` for the generated names' wildcard).
    pub hostname: String,
    /// `domain`, `alias`, `database`, `base`, `ingress`, `panel`,
    /// `panel_pending`, `fallback`.
    pub kind: String,
    /// The domain it belongs to (domains, www aliases, database domains).
    pub domain_id: Option<Uuid>,
    /// Zone.
    pub zone: String,
    /// Connection.
    pub connection_id: Uuid,
    /// `pending`, `ok`, `waiting` (an ordering step: SSL rule or
    /// certificate first; a name meant to be proxied is not published
    /// until then), `conflict` (records Kubeify did not create: take them
    /// over), `missing_permission` (the token lacks a permission, named in
    /// `detail`), `error`, `released` (Kubeify no longer manages the
    /// record: it stays at Cloudflare as it is; observed only).
    pub state: String,
    /// What is missing or why, in plain words.
    pub detail: Option<String>,
    /// Kubeify means the name to be proxied.
    pub proxied: bool,
    /// The record is proxied at Cloudflare now.
    pub proxied_live: bool,
    /// The certificate it gets: `origin_ca` (Cloudflare Origin CA) or
    /// `acme` (Let's Encrypt).
    pub certificate: String,
    /// Kubeify's SSL Full (strict) rule covers it.
    pub ssl_strict_rule: bool,
    /// Cloudflare authenticates itself to the servers for it
    /// (Authenticated Origin Pulls on in the zone, name proxied).
    pub authenticated_origin_pulls: bool,
    /// The client certificate the servers check for it: `own` (Kubeify's,
    /// presented only by this installation's zones), `shared`
    /// (Cloudflare's shared one is accepted: any Cloudflare customer can
    /// present it), `none`.
    pub origin_pull_certificate: String,
    /// A caveat worth showing next to the name (e.g. what the shared
    /// origin-pull certificate means for IP allowlists and rate limits).
    pub warning: Option<String>,
    /// Records Kubeify owns.
    pub records: Vec<RecordView>,
    /// Records Kubeify did not create at the name (state `conflict`).
    pub conflicts: Vec<RecordView>,
    /// Last sync with Cloudflare (RFC 3339).
    pub synced_at: Option<String>,
}

fn record_views(v: &Value) -> Vec<RecordView> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|r| RecordView {
                    id: r["id"].as_str().map(str::to_owned),
                    record_type: r["type"].as_str().unwrap_or_default().to_owned(),
                    content: r["content"].as_str().unwrap_or_default().to_owned(),
                    proxied: r["proxied"].as_bool().unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The view of a managed name (`zones`: the zones' states).
#[must_use]
pub fn name_view(n: &DnsName, zones: &[ZoneState]) -> NameView {
    let z = zones
        .iter()
        .find(|z| z.zone_id == n.zone_id && z.connection_id == n.connection_id);
    let p = super::proxied::Proxied::from_rows(std::slice::from_ref(n)).with_zones(zones);
    let kind = if n.hostname.starts_with("*.") {
        "none"
    } else {
        p.aop_kind(&n.hostname)
    };
    let warning = match kind {
        "shared" => Some(format!(
            "The servers accept Cloudflare's shared origin-pull certificate for {}: anyone with a Cloudflare account can send requests to the servers' addresses through Cloudflare, so IP allowlists and per-visitor rate limits are only as strong as that.{}",
            n.hostname,
            z.and_then(|z| z.aop_detail.clone())
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        )),
        _ => None,
    };
    NameView {
        hostname: n.hostname.clone(),
        kind: n.kind.clone(),
        domain_id: n.domain_id,
        zone: n.zone_name.clone(),
        connection_id: n.connection_id,
        state: n.state.clone(),
        detail: n.detail.clone(),
        proxied: n.proxied,
        proxied_live: n.proxied_live,
        certificate: n.cert_mode.clone(),
        ssl_strict_rule: z.is_some_and(|z| rule_hosts(z).contains(&n.hostname)),
        authenticated_origin_pulls: kind != "none",
        origin_pull_certificate: kind.to_owned(),
        warning,
        records: record_views(&n.records),
        conflicts: record_views(&n.conflicts),
        synced_at: n.synced_at.map(crate::api::certs::rfc3339),
    }
}

/// A zone's Cloudflare-side state.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[schema(as = CloudflareZoneState)]
pub struct ZoneStateView {
    /// Zone.
    pub zone: String,
    /// Connection.
    pub connection_id: Uuid,
    /// Global Authenticated Origin Pulls (Cloudflare's shared
    /// certificate): `on`, `off`, `denied` (the token lacks Zone Settings
    /// Edit), `error`, `unknown`.
    pub authenticated_origin_pulls: String,
    /// Kubeify's own origin-pull certificate per host name: `own` (in
    /// use), `shared` (not possible here: Cloudflare's shared certificate
    /// is used), `none`.
    pub origin_pull_certificate: String,
    /// Why (not on).
    pub authenticated_origin_pulls_detail: Option<String>,
    /// The zone's own SSL mode, as last read.
    pub ssl_mode: Option<String>,
    /// Kubeify's SSL rules: `none`, `ok`, `missing_permission`, `error`.
    pub ssl_rules: String,
    /// Why.
    pub ssl_rules_detail: Option<String>,
    /// Names Kubeify's SSL rules cover.
    pub ssl_rule_hosts: Vec<String>,
}

/// The view of a zone's state.
#[must_use]
pub fn zone_view(z: &ZoneState) -> ZoneStateView {
    ZoneStateView {
        zone: z.zone_name.clone(),
        connection_id: z.connection_id,
        authenticated_origin_pulls: z.aop.clone(),
        origin_pull_certificate: z.aop_mode.clone(),
        authenticated_origin_pulls_detail: z.aop_detail.clone(),
        ssl_mode: z.ssl_mode.clone(),
        ssl_rules: z.rules_state.clone(),
        ssl_rules_detail: z.rules_detail.clone(),
        ssl_rule_hosts: rule_hosts(z).into_iter().collect(),
    }
}
