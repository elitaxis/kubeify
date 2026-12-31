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
/// A name turns proxied only on Full (strict) verified this recently at
/// Cloudflare (Kubeify's rule in place and last, or the zone's own mode;
/// Sol R2-8).
pub const STRICT_FRESH: time::Duration = time::Duration::minutes(15);
/// While names wait for a fresh verification, Cloudflare is read again at
/// most this often.
pub const WAITING_REFRESH: time::Duration = time::Duration::minutes(1);
/// After Cloudflare stopped proxying a name, its SSL rule and origin-pull
/// association stay this long (Sol R2-6; [`plan::POLICY_AFTER_PROXY`]).
pub const PROPAGATION_DELAY: time::Duration = plan::POLICY_AFTER_PROXY;
/// A zone that is not active is read again this often while names wait
/// for it (Sol R2-2).
pub const ZONE_STATUS_RECHECK: time::Duration = time::Duration::minutes(5);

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
    // What Tailscale-only names point at (decision n94): the tailnet
    // addresses of the server that runs the app, no other server's.
    let tailnet: BTreeMap<ServerId, Vec<IpAddr>> =
        kubeify_db::tailscale::statuses(&state.pool, Some(&ids))
            .await?
            .into_iter()
            .map(|t| {
                let list = t.addresses.iter().filter_map(|a| a.parse().ok()).collect();
                (t.server_id, list)
            })
            .collect();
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
    let grey = |h: &str| existing.get(h).is_some_and(|n| n.adopted_grey);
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
            adopted_grey: grey(i),
            covers: Vec::new(),
            may_create: true,
            tailscale: false,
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
                adopted_grey: grey(&n),
                hostname: n,
                kind,
                org_id: None,
                domain_id: None,
                pref: prefs.panel,
                instance_ok: true,
                connection: None,
                target: target(None, cp_addrs.clone()),
                covers: Vec::new(),
                may_create: true,
                tailscale: false,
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
            .filter(|r| !r.database && !r.tailscale && directly_under(&r.hostname))
            .map(|r| r.hostname.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        push(Want {
            keep_proxied: keep(&wild),
            adopted_grey: grey(&wild),
            hostname: wild,
            kind: NameKind::Base,
            org_id: None,
            domain_id: None,
            pref: prefs.base,
            instance_ok: true,
            connection: None,
            target: target(cname.clone(), ingress_addrs.clone()),
            covers,
            may_create: true,
            tailscale: false,
        });
    }
    for r in &routed {
        let under_base = base
            .as_ref()
            .is_some_and(|b| crate::certs::acme::under_base(&r.hostname, b));
        // A Tailscale-only name under the base needs a record of its own:
        // the wildcard leads to the public addresses.
        if base_managed && directly_under(&r.hostname) && !r.database && !r.tailscale {
            continue;
        }
        let own: Vec<IpAddr> = addr.get(&r.server_id).copied().into_iter().collect();
        let t = if r.tailscale && !r.database {
            Target {
                cname: None,
                addresses: tailnet.get(&r.server_id).cloned().unwrap_or_default(),
                ingress: None,
            }
        } else if r.database || !ingress_on {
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
        let pref = if r.tailscale {
            Some(false)
        } else if !r.database && origins.contains(&r.hostname) {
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
            adopted_grey: grey(&r.hostname),
            covers: Vec::new(),
            may_create: true,
            tailscale: r.tailscale,
        });
        if let Some(a) = alias {
            push(Want {
                keep_proxied: keep(&a),
                adopted_grey: grey(&a),
                hostname: a,
                kind: NameKind::Alias,
                org_id: Some(r.org_id),
                domain_id: Some(r.domain_id),
                pref: if r.tailscale { Some(false) } else { r.proxied },
                instance_ok: under_base || single,
                connection: None,
                target: t,
                covers: Vec::new(),
                may_create: true,
                tailscale: r.tailscale,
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
        let name = crate::cloudflare::saas::fallback_name(&marker, &z.zone_name);
        // Kept while the fallback origin Kubeify set (or one naming this
        // record, kept for review, or one an unresolved attempt may have
        // set: Sol r4) is in place; created (first, or again when it is
        // gone) only while a resource's connection may still provision it
        // (Sol H6, r4 H6: a connection no longer eligible never publishes
        // it again; an existing record is not removed for that).
        let may_create =
            crate::cloudflare::saas::may_provision(state, &z.zone_id, z.connection_id).await?;
        let keep = z.fallback_set
            || z.fallback_origin.as_deref() == Some(name.as_str())
            || z.fallback_attempt.is_some();
        let fresh = z.origin_hostname.is_some() && z.fallback_origin.is_none() && may_create;
        if !(keep || fresh) {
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
            hostname: name,
            kind: NameKind::Fallback,
            org_id: z.org_id,
            domain_id: None,
            pref: Some(true),
            instance_ok: false,
            connection: Some(z.connection_id),
            target: t,
            keep_proxied: false,
            adopted_grey: false,
            covers: Vec::new(),
            may_create,
            tailscale: false,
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
        // A wildcard row: the routed names it covers and, for an explicit
        // wildcard route, the wildcard route itself (Sol R2-7: its own
        // certificate distribution gates it).
        let mut names: Vec<String> = want.covers.clone();
        names.push(want.hostname.clone());
        let routed = certs_db::routed_hosts_named(&state.pool, &names).await?;
        if routed.is_empty() && plan::explicit_wildcard(want) {
            // Routed but not on any Traefik yet: nothing delivered.
            return Ok(false);
        }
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

/// One reconcile pass, fenced against the ownership reset (Sol H10: the
/// pass reads the installation's marker and stored IDs only after it holds
/// the [`db::WriterFence`], and holds it until it ends).
///
/// # Errors
///
/// Database errors (Cloudflare's answers end up in each name's state).
pub async fn pass(state: &AppState) -> Result<PassOutcome, CoreError> {
    let fence = db::WriterFence::acquire(&state.pool).await?;
    let r = pass_fenced(state).await;
    fence.release().await;
    r
}

#[allow(clippy::too_many_lines)]
async fn pass_fenced(state: &AppState) -> Result<PassOutcome, CoreError> {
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
            row.authority = prev.authority
                && prev.connection_id == view.connection_id
                && prev.zone_id == view.zone.id;
            row.adopted_grey = prev.adopted_grey;
            row.proxied_off_at = prev.proxied_off_at;
            row.wildcard_overlap = prev.wildcard_overlap.clone();
            row.wildcard_approved = prev.wildcard_approved.clone();
            row.aop_take_over = prev.aop_take_over.clone();
            certs_changed |= prev.cert_mode != cert_mode || changed;
            // Edges stop requiring Cloudflare's client certificate for a
            // name leaving the proxy before its record changes.
            out.proxy_changed |= prev.proxied != proxied;
        } else {
            row.state = "pending".into();
            row.records = json!([]);
            row.conflicts = json!([]);
            row.take_over_ids = json!([]);
            row.wildcard_overlap = Value::Null;
            row.wildcard_approved = json!([]);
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
        let zone_listed = conns.iter().any(|c| {
            c.id == row.connection_id && parse_zones(&c.zones).iter().any(|z| z.id == row.zone_id)
        });
        if wanted_hosts.contains(host) && !zone_listed {
            // Its connection fails its check or does not list the zone
            // right now: unknown, not an end of authority (Sol R2-11). The
            // row (what Kubeify owns at Cloudflare) stays as it is until
            // the connection works again, unless the connection is gone
            // or stopped managing DNS (explicit, audited choices).
            let explicit = match conn_db::get_connection(&state.pool, row.connection_id).await? {
                None => true,
                Some(c) => !(c.manage_dns || fallback),
            };
            if !explicit {
                continue;
            }
        }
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
                "Kubeify stopped managing this record because the connection no longer manages DNS or another account needs to manage it. The record stays in Cloudflare."
            } else {
                "Kubeify stopped managing this record because the connection was removed or no longer manages DNS. The record stays in Cloudflare."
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
        let left_single_org = !single
            && row.org_id.is_some()
            && !fallback
            && !base
                .as_ref()
                .is_some_and(|b| crate::certs::acme::under_base(&row.hostname, b));
        // Handed off (an explicit, audited choice): the connection was
        // disconnected leaving its records at Cloudflare, it stopped
        // managing DNS, or a second org ended an instance connection's
        // authority over an org's name. Kubeify forgets the name.
        let handed_off = match conn_db::get_connection(&state.pool, row.connection_id).await? {
            None => true,
            Some(c) => !(c.manage_dns || fallback) || (left_single_org && c.org_id.is_none()),
        };
        if handed_off {
            db::delete_name(&state.pool, host).await?;
            certs_changed = true;
            out.proxy_changed |= row.proxied_live;
            continue;
        }
        let Some(c) = conns
            .iter()
            .find(|c| c.id == row.connection_id)
            .filter(|_| zone_listed)
        else {
            // Unknown, not gone (Sol R2-11): the connection fails its
            // check or does not list the zone right now. The row (the
            // only record of what to remove) stays; tried again.
            if row.state != "error" {
                db::set_state(
                    &state.pool,
                    host,
                    "error",
                    Some("Kubeify can’t remove these records because the Cloudflare connection failed its check or no longer lists the zone. Kubeify will retry. Disconnect Cloudflare to leave the records there."),
                )
                .await?;
            }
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
                    Some(&format!("Kubeify couldn’t remove the record. Details: {e}")),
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
            match observe(state, &row).await {
                Some(true) => {
                    out.proxy_changed |=
                        db::observe_released(&state.pool, &row.hostname, true).await?;
                    true
                }
                Some(false) => {
                    db::delete_name(&state.pool, &row.hostname).await?;
                    certs_changed = true;
                    out.proxy_changed |= row.proxied_live;
                    false
                }
                // Unknown (lookup or Cloudflare failed): kept as it was,
                // looked at again next pass (Sol R2-11).
                None => row.proxied_live,
            }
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
    // Zones where global Authenticated Origin Pulls is needed: a live
    // proxied name there relies on Cloudflare's shared certificate (live
    // test 2026-12-12: never for blocked or unpublished names).
    let origins: BTreeSet<String> = kubeify_db::custom_hostnames::origin_hostnames(&state.pool)
        .await?
        .into_iter()
        .collect();
    let shared_needed = {
        let rows: Vec<DnsName> = existing.values().cloned().collect();
        let zones: Vec<ZoneState> = states.values().cloned().collect();
        super::proxied::Proxied::zones_relying_on_shared(&rows, &zones, &origins)
    };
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
        // The zone's status (Sol R2-2, H2): a zone that is not active yet
        // (pending until its nameservers point at Cloudflare) or paused
        // serves its records DNS only. Read again every few minutes while
        // Kubeify proxies (or means to proxy) names there.
        let cutover: Vec<&Item> = group
            .items
            .iter()
            .filter(|i| i.proxied && !i.row.proxied_live && i.row.state != "conflict")
            .collect();
        let protected = !group.released.is_empty()
            || group.items.iter().any(|i| i.proxied || i.row.proxied_live);
        let status_fresh = |zs: &ZoneState| {
            zs.zone_status_at
                .is_some_and(|t| t > now - ZONE_STATUS_RECHECK)
        };
        let status_before = zs.zone_status.clone();
        // The connection's own check lists the zone too: when it read the
        // zone after Kubeify last did, its observation is the newest. Only
        // an entry that carries the pause flag counts (Sol r4 H2: one
        // stored before the flag was read says nothing about a pause).
        if let Some(at) = c.last_check_at
            && zs.zone_status_at.is_none_or(|t| t < at)
            && !zone.status.is_empty()
            && let Some(p) = zone.paused
        {
            zs.zone_status = Some(if p {
                "paused".to_owned()
            } else {
                zone.status.clone()
            });
            zs.zone_status_at = Some(at);
        }
        if protected && !status_fresh(&zs) {
            match client.zone(&zone.id).await {
                Ok(z) => match z.paused {
                    Some(p) => {
                        zs.zone_status = Some(if p { "paused".to_owned() } else { z.status });
                        zs.zone_status_at = Some(OffsetDateTime::now_utc());
                    }
                    // Not active: Cloudflare proxies nothing there, paused
                    // or not.
                    None if z.status != "active" => {
                        zs.zone_status = Some(z.status);
                        zs.zone_status_at = Some(OffsetDateTime::now_utc());
                    }
                    // Active, but without the (optional) pause flag: no
                    // evidence (Sol r5 H2). The last observation stays and
                    // ages like after a failed read.
                    None => {
                        tracing::debug!(zone = %zone.name, "a zone's answer did not say whether it is paused");
                    }
                },
                Err(e) => {
                    tracing::debug!(zone = %zone.name, error = %e, "cannot read a zone's status");
                }
            }
        }
        // Protected writes (publishing a record meant to be proxied,
        // rewriting or adding to one that is, SaaS setup) need a fresh,
        // affirmative observation: active and not paused (Sol H2, r4 H2;
        // a failed read leaves it false and the records as they are).
        let zone_active = status_fresh(&zs) && zs.zone_status.as_deref() == Some("active");
        // What Cloudflare does with the zone's orange records as last seen
        // (a paused or pending zone serves them DNS only).
        let zone_live = match zs.zone_status.as_deref() {
            Some(st) => st == "active",
            None => zone.status == "active" && zone.paused != Some(true),
        };
        let paused = zs.zone_status.as_deref() == Some("paused")
            || (zs.zone_status.is_none() && zone.paused == Some(true));
        let status_changed = status_before.is_some() && status_before != zs.zone_status;
        // Kubeify's records in this zone through this connection (their
        // IDs): what the wildcard overlap scan counts as Kubeify's, by
        // current remote ownership, never by local rows (Sol H7: a local
        // `conflict` row is not owned).
        let owned_ids: BTreeSet<String> = existing
            .values()
            .filter(|n| n.zone_id == *zone_id && n.connection_id == *conn_id)
            .flat_map(|n| plan::stored_ids(&n.records))
            .collect();
        // This installation's records in the zone held through another
        // connection (another owner's names): overlap like any other name
        // (Sol r4 H7: ownership is per connection, the marker is not).
        let held_ids: BTreeSet<String> = existing
            .values()
            .filter(|n| n.zone_id == *zone_id && n.connection_id != *conn_id)
            .flat_map(|n| plan::stored_ids(&n.records))
            .collect();
        let had = rule_hosts(&zs);
        // Hosts associated with Kubeify's certificate, and every host the
        // association state tracks (someone else's or refused ones too:
        // kept in the list so their state is not forgotten, never re-listed
        // as new every pass).
        let aop_had: BTreeSet<String> = super::aop::host_states(&zs)
            .into_iter()
            .filter(|(_, (cert, _))| !cert.is_empty())
            .map(|(h, _)| h)
            .collect();
        let aop_known: BTreeSet<String> = super::aop::host_states(&zs).into_keys().collect();
        // Tracked, but not coverage (Sol r4 H3): refused or unverified
        // associations are written again only after the same fresh
        // authority check as a first one (on the regular refresh, and only
        // with the permission to write them).
        let aop_retry_due = plan::may(&zone, Capability::SslCertificates)
            && zs
                .refreshed_at
                .is_none_or(|t| t < now - ZONE_REFRESH_ACTIVE);
        let aop_unsettled: BTreeSet<String> = if aop_retry_due {
            super::aop::retry_hosts(&zs)
        } else {
            BTreeSet::new()
        };
        let mut aop_retry: BTreeSet<String> = BTreeSet::new();
        let mut force_due: BTreeSet<String> = BTreeSet::new();
        // Explicit wildcard routes (Sol R2-7, H7, Opus N-1): Cloudflare's
        // wildcard operator matches every name under the base, at any
        // depth. Adding a wildcard to Kubeify's rule needs a scan in this
        // pass that found nothing there Kubeify does not own, or only
        // names an admin accepted; a failed scan adds nothing. A wildcard
        // already covered keeps its rule: names found there later are a
        // warning on the name and a notification (approve them, or move
        // them), never a reason to drop the rule from a live site.
        let mut overlap: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
        let mut overlap_fresh: BTreeSet<String> = BTreeSet::new();
        for i in group
            .items
            .iter()
            .filter(|i| plan::explicit_wildcard(&i.want) && i.proxied)
        {
            let stored: Option<Vec<String>> = i.row.wildcard_overlap.as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            });
            let covered = had.contains(&i.want.hostname);
            let ok: BTreeSet<&str> = i
                .row
                .wildcard_approved
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let stored_ok = stored
                .as_ref()
                .is_none_or(|o| o.iter().all(|n| ok.contains(n.as_str())));
            let timer = zs
                .refreshed_at
                .is_none_or(|t| t < now - ZONE_REFRESH_ACTIVE);
            let look = if covered {
                timer || i.changed || stored.is_none()
            } else {
                // About to be added: only on a scan of this pass.
                i.row.authority && (stored_ok || timer || i.changed || i.row.state == "pending")
            };
            let found = if look {
                let base = i.want.hostname.trim_start_matches("*.");
                match client
                    .dns_records(
                        &zone.id,
                        &DnsRecordFilter {
                            name_endswith: Some(format!(".{base}")),
                            ..DnsRecordFilter::default()
                        },
                    )
                    .await
                {
                    Ok(f) => {
                        let o = plan::wildcard_overlap(
                            &i.want.hostname,
                            &f,
                            &marker,
                            &owned_ids,
                            &held_ids,
                        );
                        overlap_fresh.insert(i.want.hostname.clone());
                        if stored.as_ref() != Some(&o) {
                            db::set_wildcard_overlap(&state.pool, &i.want.hostname, &json!(o))
                                .await?;
                            let new: Vec<&String> = o
                                .iter()
                                .filter(|n| !ok.contains(n.as_str()))
                                .filter(|n| !stored.as_ref().is_some_and(|s| s.contains(n)))
                                .collect();
                            if covered && !new.is_empty() {
                                notify_policy_conflict(
                                    state,
                                    &c,
                                    &i.want.hostname,
                                    &format!(
                                        "Cloudflare’s SSL Full (strict) rule for {} also covers domains Kubeify doesn’t manage: {}. Removing the rule could disrupt the live site, so Kubeify kept it. Approve these domains or move them outside {}.",
                                        i.want.hostname,
                                        new.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
                                        base
                                    ),
                                )
                                .await;
                            }
                        }
                        Some(o)
                    }
                    Err(e) => {
                        tracing::debug!(hostname = %i.want.hostname, error = %e, "cannot list the names under a wildcard");
                        stored
                    }
                }
            } else {
                stored
            };
            overlap.insert(i.want.hostname.clone(), found);
        }
        // Whether an explicit wildcard may be added to the rule now: a scan
        // of this pass found only accepted names (Sol H7).
        let approved_now = |i: &Item| -> bool {
            if !plan::explicit_wildcard(&i.want) {
                return true;
            }
            let ok: BTreeSet<&str> = i
                .row
                .wildcard_approved
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            overlap_fresh.contains(&i.want.hostname)
                && overlap
                    .get(&i.want.hostname)
                    .and_then(Option::as_ref)
                    .is_some_and(|o| o.iter().all(|n| ok.contains(n.as_str())))
        };
        // Policy (SSL rule, origin-pull association), Opus N-1 and Sol H3:
        // a name *keeps* what it already has while Cloudflare proxies it
        // and for the propagation delay after, whatever happened at the
        // name since (a conflict is shown and notified, never answered by
        // dropping Full (strict) from a live site); a name *gains* it only
        // with authority confirmed by a listing of its records in this
        // pass, right before the write (owned, adopted or taken over; a
        // failed listing adds nothing). Fallback origins carry no requests
        // of their own.
        let mut rule_hosts_wanted: Vec<String> = Vec::new();
        let mut aop_hosts_set: BTreeSet<String> = BTreeSet::new();
        let mut policy_items = 0_usize;
        for i in &group.items {
            let p = plan::PolicyInput {
                authority: i.row.authority,
                conflict: i.row.state == "conflict",
                fallback: i.want.kind == NameKind::Fallback,
                proxied: i.proxied,
                proxied_live: i.row.proxied_live,
                proxied_off_at: i.row.proxied_off_at,
                now,
            };
            let keeps = plan::keeps_policy(&p);
            let may_add = plan::has_policy(&p);
            if !(keeps || may_add) {
                continue;
            }
            policy_items += 1;
            let rule_names = plan::rule_names(&i.want);
            let aop_names: Vec<String> = if i.want.hostname.starts_with("*.") {
                i.want.covers.clone()
            } else {
                vec![i.want.hostname.clone()]
            };
            if keeps {
                rule_hosts_wanted.extend(rule_names.iter().filter(|n| had.contains(*n)).cloned());
                aop_hosts_set.extend(aop_names.iter().filter(|n| aop_known.contains(*n)).cloned());
            }
            if !may_add {
                continue;
            }
            // New rule names: once a certificate for a live name is in
            // place (the rule makes Cloudflare check it), and for an
            // explicit wildcard only on a fresh, approved scan.
            let mut new_rules: Vec<String> = Vec::new();
            if approved_now(i)
                && (!i.proxied
                    || !i.row.proxied_live
                    || view.delivered(state, &i.want, |_| true).await?)
            {
                new_rules.extend(rule_names.iter().filter(|n| !had.contains(*n)).cloned());
            }
            let new_aop: Vec<String> = aop_names
                .iter()
                .filter(|n| !aop_known.contains(*n) || aop_unsettled.contains(*n))
                .cloned()
                .collect();
            // Known hosts stay in the list while the name may hold policy.
            aop_hosts_set.extend(aop_names.iter().filter(|n| aop_known.contains(*n)).cloned());
            if new_rules.is_empty() && new_aop.is_empty() {
                continue;
            }
            match fresh_authority(&client, &zone.id, &marker, &i.want, &i.row).await {
                Some(clear) => {
                    // Generated names: only the ones with nothing of
                    // someone else's at them.
                    let ok = |n: &String| i.want.kind != NameKind::Base || clear.contains(n);
                    rule_hosts_wanted.extend(new_rules.into_iter().filter(|n| ok(n)));
                    for n in new_aop.into_iter().filter(|n| ok(n)) {
                        if aop_unsettled.contains(&n) {
                            aop_retry.insert(n.clone());
                        }
                        aop_hosts_set.insert(n);
                    }
                }
                None => {
                    // Something at the name Kubeify does not own (or the
                    // listing failed): no new policy; looked at now.
                    force_due.insert(i.want.hostname.clone());
                }
            }
        }
        for r in &group.released {
            if r.hostname.starts_with("*.") {
                rule_hosts_wanted.extend(
                    had.iter()
                        .filter(|h| select::covers(&r.hostname, h) || *h == &r.hostname)
                        .cloned(),
                );
            } else {
                rule_hosts_wanted.push(r.hostname.clone());
            }
        }
        rule_hosts_wanted.sort();
        rule_hosts_wanted.dedup();
        let aop_hosts: Vec<String> = aop_hosts_set.into_iter().collect();
        let interval = if policy_items == 0 && group.released.is_empty() {
            ZONE_REFRESH
        } else {
            ZONE_REFRESH_ACTIVE
        };
        // Names about to turn proxied need Full (strict) verified recently
        // (Sol R2-8, H8): read Cloudflare again for them, at most every
        // WAITING_REFRESH.
        let fresh = |t: Option<OffsetDateTime>| t.is_some_and(|t| t > now - STRICT_FRESH);
        // Not while only the owner can unblock them (no Config Rules
        // permission and a zone not in Full (strict), or whose rules
        // cannot be read: the fix wakes the pass), nor in a zone that is
        // not active.
        let could_verify = plan::may(&zone, Capability::ConfigRules)
            || (zs.ssl_mode.as_deref() == Some("strict") && zs.ssl_overrides != UNREADABLE);
        let needs_verify = zone_active
            && could_verify
            && cutover.iter().any(|i| i.row.authority)
            && !fresh(zs.rules_verified_at)
            && !fresh(zs.overrides_checked_at)
            && zs.refreshed_at.is_none_or(|t| t < now - WAITING_REFRESH);
        // Every association is read again (drift) only on the regular
        // refresh, not for a verification.
        let drift = zs.refreshed_at.is_none_or(|t| t < now - interval)
            || group
                .items
                .iter()
                .any(|i| i.changed || i.row.state == "pending");
        let refresh = drift || needs_verify;
        let aop_before = (
            zs.aop.clone(),
            zs.aop_mode.clone(),
            zs.aop_ca.clone(),
            zs.aop_hosts.clone(),
        );
        // Global AOP is turned on once a live proxied name relies on
        // Cloudflare's shared certificate there: read again as soon as
        // there is one.
        let needs_shared = shared_needed.contains(zone_id);
        let aop_due = zs.aop == "unknown"
            || (zs.aop == "off"
                && needs_shared
                && state.config.cloudflare.authenticated_origin_pulls);
        if refresh || aop_due {
            zone_settings(state, &client, &c, &zone, needs_shared, &mut zs).await;
        }
        let prefix = plan::ssl_rule_prefix(&marker, c.id);
        let want_rules: Vec<Rule> = plan::ssl_rules(&prefix, &rule_hosts_wanted);
        // Rules are retried on their own after a failure (Sol S10), not
        // only when the zone's settings are read again.
        if refresh || rules_differ(&zs, &want_rules) || zs.rules_state == "error" {
            let writes = sync_rules(
                &client,
                &zone,
                &marker,
                &prefix,
                &want_rules,
                &rule_hosts_wanted,
                &mut zs,
            )
            .await;
            audit_rules(
                state,
                &c,
                &zone,
                writes,
                "SSL Full (strict) for exactly the names Kubeify proxies through this connection, after every other rule setting the SSL mode",
            )
            .await;
        }
        // The rules that could override the zone's own Full (strict), read
        // with whatever access the token has to them (Edit or Read; Sol
        // H8): the zone's mode counts for a name only on a fresh read. With
        // Edit, writing Kubeify's rules read them already.
        let stale = !fresh(zs.overrides_checked_at);
        let read = zs.ssl_mode.as_deref() == Some("strict")
            && if plan::may(&zone, Capability::ConfigRules) {
                stale && (refresh || !cutover.is_empty())
            } else if zs.ssl_overrides == UNREADABLE {
                refresh
            } else {
                refresh || (stale && !cutover.is_empty())
            };
        if read {
            read_overrides(&client, &zone, &mut zs).await;
        }
        let overrides_changed = states
            .get(&(zone_id.clone(), *conn_id))
            .is_some_and(|z| z.ssl_overrides != zs.ssl_overrides);
        let take_over: BTreeMap<String, String> = group
            .items
            .iter()
            .filter_map(|i| {
                i.row
                    .aop_take_over
                    .clone()
                    .map(|id| (i.want.hostname.clone(), id))
            })
            .collect();
        let pool = state.pool.clone();
        let aop_out = super::aop::sync(
            &super::aop::Sync {
                client: &client,
                zone: &zone,
                marker: &marker,
                hosts: &aop_hosts,
                drift,
                enabled: state.config.cloudflare.authenticated_origin_pulls,
                take_over: &take_over,
                retry: &aop_retry,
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
        audit_origin_pull(
            state,
            &c,
            &zone,
            aop_out.writes.clone(),
            "Kubeify's own origin-pull client certificate for exactly the names it proxies through this connection",
        )
        .await;
        for h in &aop_out.take_over_done {
            db::clear_aop_take_over(&state.pool, h).await?;
        }
        // Someone else's association on a name Kubeify proxies (Sol H4): a
        // trust conflict, notified once when found.
        let foreign = super::aop::foreign_hosts(&zs);
        let foreign_before: BTreeSet<String> = states
            .get(&(zone_id.clone(), *conn_id))
            .map(|z| super::aop::foreign_hosts(z).into_keys().collect())
            .unwrap_or_default();
        for (h, cert) in &foreign {
            if !foreign_before.contains(h) {
                notify_policy_conflict(
                    state,
                    &c,
                    h,
                    &format!(
                        "Cloudflare uses another client certificate for {h} (ID {}). Your servers no longer require a client certificate for {h}, so requests from any Cloudflare account can reach them. In Cloudflare, remove the link under SSL/TLS → Origin Server → Authenticated Origin Pulls or let Kubeify take it over in the domain settings.",
                        cert.as_deref().unwrap_or("unknown")
                    ),
                )
                .await;
            }
        }
        out.proxy_changed |= aop_before
            != (
                zs.aop.clone(),
                zs.aop_mode.clone(),
                zs.aop_ca.clone(),
                zs.aop_hosts.clone(),
            );
        // Names blocked because Kubeify cannot make Cloudflare check the
        // origin's certificate verifiably (Sol R2-8, H8, Opus M-b): the
        // owner is told once, with the fixes.
        let strict_blocked: Vec<String> = if strict_reachable(&zone, &zs) {
            Vec::new()
        } else {
            cutover
                .iter()
                .filter(|i| i.row.authority && i.want.kind != NameKind::Fallback)
                .map(|i| i.want.hostname.clone())
                .collect()
        };
        if !strict_blocked.is_empty() && !zs.strict_blocked {
            let mode = zs.ssl_mode.clone();
            notify_blocked(
                state,
                &c,
                &zone.name,
                Blocked::Strict(mode.as_deref()),
                &strict_blocked,
            )
            .await;
        }
        zs.strict_blocked = !strict_blocked.is_empty();
        // Names waiting for an active zone, and (Sol H2) names Cloudflare
        // stopped protecting because the zone is paused.
        let inactive_blocked: Vec<String> = if paused {
            group
                .items
                .iter()
                .filter(|i| i.proxied || i.row.proxied_live)
                .map(|i| i.want.hostname.clone())
                .collect()
        } else if zone_active || !status_fresh(&zs) {
            Vec::new()
        } else {
            cutover
                .iter()
                .filter(|i| i.row.authority)
                .map(|i| i.want.hostname.clone())
                .collect()
        };
        if !inactive_blocked.is_empty() && !zs.inactive_blocked {
            let st = zs.zone_status.clone().or_else(|| Some(zone.status.clone()));
            notify_blocked(
                state,
                &c,
                &zone.name,
                Blocked::Inactive(st.as_deref()),
                &inactive_blocked,
            )
            .await;
        }
        zs.inactive_blocked = !inactive_blocked.is_empty();
        db::put_zone_state(&state.pool, &zs).await?;
        let covered = rule_hosts(&zs);
        for item in &group.items {
            let due = item.changed
                || status_changed
                || overrides_changed
                || force_due.contains(&item.want.hostname)
                || match item.row.state.as_str() {
                    "pending" => true,
                    "waiting" => item.row.synced_at.is_none_or(|t| t < now - WAITING_RECHECK),
                    "ok" => item.row.synced_at.is_none_or(|t| t < now - DRIFT_INTERVAL),
                    "error" => item.row.synced_at.is_none_or(|t| t < now - ERROR_RETRY),
                    // Blocked: looked at again once what blocked it looks
                    // fixed (the zone active, a way to Full (strict)), else
                    // every minute.
                    "blocked" => {
                        (zone_active && strict_reachable(&zone, &zs))
                            || item.row.synced_at.is_none_or(|t| t < now - WAITING_REFRESH)
                    }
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
            let names = plan::rule_names(&item.want);
            let ssl_covered = if item.want.kind == NameKind::Base && names.is_empty() {
                // Nothing routed under the base yet: nothing served.
                true
            } else {
                !names.is_empty() && names.iter().all(|n| covered.contains(n))
            };
            let wildcard_blocked = if plan::explicit_wildcard(&item.want)
                && !covered.contains(&item.want.hostname)
                && !approved_now(item)
            {
                Some(
                    overlap
                        .get(&item.want.hostname)
                        .cloned()
                        .flatten()
                        .unwrap_or_default(),
                )
            } else {
                None
            };
            let ctx = NameCtx {
                zone: &zone,
                zone_state: &zs,
                ssl_covered,
                proxied: item.proxied,
                why: item.why.as_deref(),
                marker: &marker,
                zone_active,
                zone_live,
                paused,
                wildcard_blocked: wildcard_blocked.as_deref(),
                policy_kept: covered.contains(&item.want.hostname)
                    || aop_had.contains(&item.want.hostname),
                connection: &c,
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
        let writes = sync_rules(&client, &zone, &marker, &prefix, &[], &[], &mut z).await;
        let gone_why = "Kubeify no longer manages domains in this zone through this connection.";
        if let Some(c) = &c {
            audit_rules(state, c, &zone, writes, gone_why).await;
        }
        let out = super::aop::sync(
            &super::aop::Sync {
                client: &client,
                zone: &zone,
                marker: &marker,
                hosts: &[],
                drift: false,
                enabled: state.config.cloudflare.authenticated_origin_pulls,
                take_over: &BTreeMap::new(),
                retry: &BTreeSet::new(),
            },
            &mut z,
            |_| async {},
        )
        .await;
        if let Some(c) = &c {
            audit_origin_pull(state, c, &zone, out.writes, gone_why).await;
        }
        let clean = z.rules_state != "error"
            && z.rules.as_array().is_none_or(Vec::is_empty)
            && z.aop_certs.as_array().is_none_or(Vec::is_empty);
        if clean {
            db::delete_zone_state(&state.pool, &zs.zone_id, zs.connection_id).await?;
        } else {
            db::put_zone_state(&state.pool, &z).await?;
        }
    }
    // 5. Zone settings Kubeify turned on that no name needs any more
    //    (judged on this pass's outcome) go back to what they were.
    if restore_zone_settings(state, &origins).await? {
        out.proxy_changed = true;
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

/// Resets this installation's Cloudflare ownership from the host (`kubeify-server
/// admin reset-cloudflare-ownership`; audited as `system`): see
/// [`kubeify_db::cloudflare_dns::reset_ownership`] (fenced against running
/// Cloudflare passes, Sol H10). None: a pass or a customer
/// domain operation is under way; nothing changed (try again shortly).
///
/// # Errors
///
/// Database errors.
pub async fn reset_ownership(
    pool: &sqlx::PgPool,
) -> Result<Option<kubeify_db::cloudflare_dns::OwnershipReset>, CoreError> {
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    let Some(r) = db::reset_ownership(&mut tx).await? else {
        return Ok(None);
    };
    record_system(
        &mut tx,
        AuditEntry::new(
            "instance.cloudflare.reset_ownership",
            AuditTarget::instance("cloudflare_dns", None, "Cloudflare ownership"),
        )
        .metadata(json!({"from": "cli", "forgot": ownership_reset_json(&r)})),
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(Some(r))
}

/// What a reset forgot (counts; the marker stays out of logs).
#[must_use]
pub fn ownership_reset_json(r: &kubeify_db::cloudflare_dns::OwnershipReset) -> Value {
    json!({"names": r.names, "zones": r.zones, "certificates": r.certificates,
           "custom_hostnames": r.custom_hostnames,
           "custom_hostnames_dropped": r.custom_hostnames_dropped,
           "full_rules": r.full_rules})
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
        rules_verified_at: None,
        ssl_overrides: "unknown".into(),
        zone_status: None,
        zone_status_at: None,
        strict_blocked: false,
        inactive_blocked: false,
        overrides_checked_at: None,
    }
}

/// Whether Cloudflare proxies a released name now: its records read
/// through its connection while that still works and holds the zone (one
/// proxied record proxies the name), else a lookup resolving only to
/// Cloudflare's addresses. `None`: unknown (both failed; Sol R2-11).
async fn observe(state: &AppState, row: &DnsName) -> Option<bool> {
    if let Ok(Some(c)) = healthy(state, row.connection_id).await
        && parse_zones(&c.zones).iter().any(|z| z.id == row.zone_id)
        && let Ok(client) = client_for(state, &c).await
    {
        let filter = DnsRecordFilter {
            name: Some(row.hostname.clone()),
            ..DnsRecordFilter::default()
        };
        if let Ok(found) = client.dns_records(&row.zone_id, &filter).await {
            return Some(plan::effectively_proxied(&found));
        }
    }
    let resolved =
        crate::routing::dns::resolve_checked(&crate::routing::dns::probe_name(&row.hostname))
            .await?;
    Some(super::evidence::proxied_by(
        &state.cloudflare_ranges.get(),
        &resolved,
    ))
}

/// Why names of a zone are blocked (the owner is told once).
#[derive(Debug, Clone, Copy)]
enum Blocked<'a> {
    /// No way to Full (strict) (`cloudflare.ssl_strict_blocked`; the
    /// zone's SSL mode).
    Strict(Option<&'a str>),
    /// The zone is not active (`cloudflare.zone_not_active`; its status).
    Inactive(Option<&'a str>),
}

/// Tells the connection's owner once that names of a zone are blocked.
async fn notify_blocked(
    state: &AppState,
    c: &Connection,
    zone: &str,
    why: Blocked<'_>,
    names: &[String],
) {
    let (action, event, what) = match why {
        Blocked::Strict(mode) => (
            "cloudflare.dns.ssl_strict_blocked",
            crate::notify::sources::cloudflare_strict_blocked(c, zone, mode, names),
            json!({"ssl_mode": mode}),
        ),
        Blocked::Inactive(status) => (
            "cloudflare.dns.zone_not_active",
            crate::notify::sources::cloudflare_zone_not_active(c, zone, status, names),
            json!({"zone_status": status}),
        ),
    };
    let r: Result<(), kubeify_db::DbError> = async {
        let mut tx = state.pool.begin().await?;
        record_system(
            &mut tx,
            AuditEntry::new(
                action,
                match c.org_id {
                    Some(o) => AuditTarget::org(o, "cloudflare_connection", c.id, c.name.clone()),
                    None => AuditTarget::instance(
                        "cloudflare_connection",
                        Some(c.id.to_string()),
                        c.name.clone(),
                    ),
                },
            )
            .metadata(json!({"zone": zone, "why": what, "hostnames": names})),
        )
        .await?;
        crate::notify::emit(&mut tx, event).await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot notify about blocked names");
    }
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

/// The zone setting for global Authenticated Origin Pulls.
const TLS_CLIENT_AUTH: &str = "tls_client_auth";

/// Turns global Authenticated Origin Pulls back to its value before, in
/// every zone where Kubeify turned it on and no live proxied name relies
/// on Cloudflare's shared certificate any more (audited). A setting
/// someone else changed since is forgotten, never changed; without a
/// working connection it stays (listed among what the connection leaves at
/// Cloudflare). Returns whether a setting was turned off (the edges'
/// client certificate requirements follow).
async fn restore_zone_settings(
    state: &AppState,
    origins: &BTreeSet<String>,
) -> Result<bool, CoreError> {
    let set = db::settings_set(&state.pool).await?;
    if set.is_empty() {
        return Ok(false);
    }
    let rows = db::list_names(&state.pool).await?;
    let zones = db::list_zone_states(&state.pool).await?;
    let needed = super::proxied::Proxied::zones_relying_on_shared(&rows, &zones, origins);
    let mut changed = false;
    for z in set.iter().filter(|z| z.setting == TLS_CLIENT_AUTH) {
        if needed.contains(&z.zone_id) && state.config.cloudflare.authenticated_origin_pulls {
            continue;
        }
        let Some(c) = healthy(state, z.connection_id).await? else {
            continue;
        };
        let Some(zone) = parse_zones(&c.zones)
            .into_iter()
            .find(|e| e.id == z.zone_id)
        else {
            continue;
        };
        let Ok(client) = client_for(state, &c).await else {
            continue;
        };
        let now = match client.zone_setting(&z.zone_id, TLS_CLIENT_AUTH).await {
            Ok(s) => s.value,
            Err(e) => {
                tracing::debug!(zone = %z.zone_name, error = %e, "cannot read tls_client_auth");
                continue;
            }
        };
        if now != json!("on") {
            // Turned off by someone else meanwhile: not Kubeify's any more.
            db::forget_setting_set(&state.pool, &z.zone_id, TLS_CLIENT_AUTH).await?;
            continue;
        }
        let back = if z.previous.is_string() && z.previous != json!("on") {
            z.previous.clone()
        } else {
            json!("off")
        };
        match client
            .set_zone_setting(&z.zone_id, TLS_CLIENT_AUTH, &back)
            .await
        {
            Ok(s) if s.value == back => {
                db::forget_setting_set(&state.pool, &z.zone_id, TLS_CLIENT_AUTH).await?;
                db::set_zone_aop_off(&state.pool, &z.zone_id).await?;
                tracing::info!(zone = %z.zone_name, "turned Authenticated Origin Pulls back off");
                audit_zone_setting(state, &c, &zone, &now, &s.value,
                    "no proxied name relies on Cloudflare's shared origin-pull certificate any more").await;
                changed = true;
            }
            Ok(s) => {
                tracing::warn!(zone = %z.zone_name, value = %s.value, "Cloudflare kept tls_client_auth on");
            }
            Err(e) => {
                tracing::warn!(zone = %z.zone_name, error = %e, "cannot turn tls_client_auth back off");
            }
        }
    }
    Ok(changed)
}

/// Audits a zone-wide setting Kubeify changed (system).
async fn audit_zone_setting(
    state: &AppState,
    c: &Connection,
    zone: &ZoneEntry,
    from: &Value,
    to: &Value,
    why: &str,
) {
    let target = match c.org_id {
        Some(o) => AuditTarget::org(o, "cloudflare_zone", &zone.id, zone.name.clone()),
        None => AuditTarget::instance("cloudflare_zone", Some(zone.id.clone()), zone.name.clone()),
    };
    let r: Result<(), kubeify_db::DbError> = async {
        let mut conn = state.pool.acquire().await?;
        record_system(
            &mut conn,
            AuditEntry::new("cloudflare.zone_setting.update", target).metadata(json!({
                "connection_id": c.id,
                "zone_id": zone.id,
                "zone_name": zone.name,
                "setting": TLS_CLIENT_AUTH,
                "from": from,
                "to": to,
                "reason": why,
            })),
        )
        .await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot audit a zone setting change");
    }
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
/// on when a live proxied name relies on Cloudflare's shared certificate
/// there (`needs_shared`: the fallback while Kubeify's own certificate
/// deploys or cannot be used, and for names carrying customer domains).
/// Turning it on is recorded (with the value before) and audited; it is
/// turned back off by [`restore_zone_settings`] once no name needs it, and
/// only when Kubeify turned it on. Notes the time of a successful read
/// (Sol #10).
async fn zone_settings(
    state: &AppState,
    client: &Client,
    c: &Connection,
    zone: &ZoneEntry,
    needs_shared: bool,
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
        Ok(_) if !needs_shared => {
            zs.aop = "off".into();
        }
        Ok(before) => {
            // Remembered before the write: an answer lost on the way back
            // must not make the setting look like the owner's.
            let set = db::ZoneSettingSet {
                zone_id: zone.id.clone(),
                setting: TLS_CLIENT_AUTH.into(),
                connection_id: c.id,
                zone_name: zone.name.clone(),
                previous: before.value.clone(),
            };
            if let Err(e) = db::record_setting_set(&state.pool, &set).await {
                tracing::warn!(zone = %zone.name, error = %e, "cannot record a zone setting change");
                return;
            }
            match client
                .set_zone_setting(&zone.id, TLS_CLIENT_AUTH, &json!("on"))
                .await
            {
                Ok(s) if s.value == json!("on") => {
                    zs.aop = "on".into();
                    tracing::info!(zone = %zone.name, "turned on Authenticated Origin Pulls");
                    audit_zone_setting(
                        state,
                        c,
                        zone,
                        &before.value,
                        &s.value,
                        "a proxied name relies on Cloudflare's shared origin-pull certificate",
                    )
                    .await;
                }
                Ok(s) => {
                    zs.aop = "error".into();
                    zs.aop_detail = Some(format!("Cloudflare kept tls_client_auth at {}", s.value));
                    let _ = db::forget_setting_set(&state.pool, &zone.id, TLS_CLIENT_AUTH).await;
                }
                Err(e) => {
                    let definite = matches!(e, CfError::Forbidden(_) | CfError::Auth(_));
                    zs.aop = if definite { "denied" } else { "error" }.into();
                    zs.aop_detail = Some(e.to_string());
                    if definite {
                        let _ =
                            db::forget_setting_set(&state.pool, &zone.id, TLS_CLIENT_AUTH).await;
                    }
                }
            }
        }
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
/// never changed. Returns the writes made (for the audit), also when a
/// later one failed.
async fn sync_rules(
    client: &Client,
    zone: &ZoneEntry,
    marker: &str,
    prefix: &str,
    want: &[Rule],
    hosts: &[String],
    zs: &mut ZoneState,
) -> Vec<Value> {
    let mut writes: Vec<Value> = Vec::new();
    if want.is_empty() && zs.rules.as_array().is_none_or(Vec::is_empty) && zs.ruleset_id.is_none() {
        zs.rules_state = "none".into();
        zs.rules_detail = None;
        return writes;
    }
    if !plan::may(zone, Capability::ConfigRules) {
        zs.rules_state = "missing_permission".into();
        zs.rules_detail = Some(plan::missing(zone, Capability::ConfigRules));
        // `rules` stays what Cloudflare last answered (Opus N-1, Sol r4):
        // the rules are still there, and a name they cover keeps its
        // coverage when the permission comes back (never dropped from a
        // live name because the permission was missing for a while). Not
        // verified now: no name turns proxied on it.
        zs.rules_verified_at = None;
        // The rules may still be readable (Config Rules Read): see
        // [`read_overrides`].
        return writes;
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
            zs.ssl_overrides = "none".into();
            zs.overrides_checked_at = Some(OffsetDateTime::now_utc());
            if want.is_empty() {
                return Ok(Vec::new());
            }
            let rs = client
                .create_zone_ruleset(&zone.id, "default", CONFIG_PHASE, want)
                .await?;
            writes.push(json!({"op": "create_ruleset", "ruleset_id": rs.id,
                "rules": ours(&rs.rules).iter().map(rule_ref).collect::<Vec<_>>()}));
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
                    writes.push(
                        json!({"op": "update", "ruleset_id": entry.id, "rule_id": id,
                        "ref": w.reference, "expression": w.expression}),
                    );
                }
                None => {
                    all = client.add_rule(&zone.id, &entry.id, w).await?.rules;
                    let id = all
                        .iter()
                        .find(|r| r.reference == w.reference)
                        .and_then(|r| r.id.clone());
                    writes.push(json!({"op": "add", "ruleset_id": entry.id, "rule_id": id,
                        "ref": w.reference, "expression": w.expression}));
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
            let gone = all.iter().find(|r| r.id.as_deref() == Some(id.as_str()));
            writes.push(
                json!({"op": "delete", "ruleset_id": entry.id, "rule_id": id,
                "ref": gone.map(|r| r.reference.clone())}),
            );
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
            writes.push(json!({"op": "move_last", "ruleset_id": entry.id, "rule_id": id}));
        }
        zs.ssl_overrides = if plan::others_set_ssl(&all) {
            "some"
        } else {
            "none"
        }
        .into();
        zs.overrides_checked_at = Some(OffsetDateTime::now_utc());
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
            // Read and in place, after every other rule setting the mode.
            zs.rules_verified_at = (!want.is_empty()).then(OffsetDateTime::now_utc);
        }
        Err(e) => {
            // Not verified: a name turns proxied only on a fresh check.
            zs.rules_verified_at = None;
            zs.overrides_checked_at = None;
            zs.rules_state = if matches!(e, CfError::Forbidden(_) | CfError::Auth(_)) {
                "missing_permission"
            } else {
                "error"
            }
            .into();
            zs.rules_detail = Some(e.to_string());
        }
    }
    writes
}

fn rule_ref(r: &Rule) -> Value {
    json!({"rule_id": r.id, "ref": r.reference, "expression": r.expression})
}

/// Audits the SSL rule writes of one pass in a zone (system).
async fn audit_rules(
    state: &AppState,
    c: &Connection,
    zone: &ZoneEntry,
    writes: Vec<Value>,
    why: &str,
) {
    super::audit::zone(
        state,
        super::audit::ZoneRef {
            org: c.org_id,
            connection_id: c.id,
            zone_id: &zone.id,
            zone_name: &zone.name,
        },
        "cloudflare.ssl_rules.sync",
        json!({"writes": writes, "reason": why}),
    )
    .await;
}

/// Audits the origin-pull certificate and association writes of one pass
/// in a zone (system).
async fn audit_origin_pull(
    state: &AppState,
    c: &Connection,
    zone: &ZoneEntry,
    writes: Vec<Value>,
    why: &str,
) {
    super::audit::zone(
        state,
        super::audit::ZoneRef {
            org: c.org_id,
            connection_id: c.id,
            zone_id: &zone.id,
            zone_name: &zone.name,
        },
        "cloudflare.origin_pull.sync",
        json!({"writes": writes, "reason": why}),
    )
    .await;
}

/// `ssl_overrides` when the token cannot read the zone's configuration
/// rules (no Config Rules permission at all): the zone's own Full (strict)
/// cannot be verified (Sol H8).
pub const UNREADABLE: &str = "unreadable";

/// Reads the zone's configuration rules (needs Config Rules Read or Edit)
/// to tell whether another rule sets the SSL mode (`ssl_overrides`), and
/// notes when (Sol H8). Refused: `unreadable`; another failure: not
/// verified (the old value is kept, without a time).
async fn read_overrides(client: &Client, zone: &ZoneEntry, zs: &mut ZoneState) {
    match client.phase_entrypoint(&zone.id, CONFIG_PHASE).await {
        Ok(entry) => {
            let some = entry.is_some_and(|e| plan::others_set_ssl(&e.rules));
            zs.ssl_overrides = if some { "some" } else { "none" }.into();
            zs.overrides_checked_at = Some(OffsetDateTime::now_utc());
        }
        Err(e @ (CfError::Forbidden(_) | CfError::Auth(_))) => {
            tracing::debug!(zone = %zone.name, error = %e, "cannot read the zone's configuration rules");
            zs.ssl_overrides = UNREADABLE.into();
            zs.overrides_checked_at = None;
        }
        Err(e) => {
            tracing::debug!(zone = %zone.name, error = %e, "cannot read the zone's configuration rules");
            zs.overrides_checked_at = None;
        }
    }
}

/// Whether Kubeify can get Cloudflare to verifiably use Full (strict) for
/// names of the zone: by its own rule (Config Rules Edit), or through the
/// zone's own mode when the rules that could override it can be read and
/// none does (Sol H8). Otherwise only the owner can fix it.
fn strict_reachable(zone: &ZoneEntry, zs: &ZoneState) -> bool {
    plan::may(zone, Capability::ConfigRules)
        || (zs.ssl_mode.as_deref() == Some("strict")
            && !matches!(zs.ssl_overrides.as_str(), UNREADABLE | "some"))
}

/// Confirms Kubeify's authority over a name by listing its records now,
/// right before adding it to Kubeify's SSL rule or origin-pull
/// association (Sol H3): None when a record there is not Kubeify's
/// (stored, marked, taken over or adoptable) or the listing failed. For
/// the generated names' wildcard, also the routed names under it with no
/// record of someone else's (an exact record there is another site): those
/// are returned; else an empty set.
async fn fresh_authority(
    client: &Client,
    zone_id: &str,
    marker: &str,
    want: &Want,
    row: &DnsName,
) -> Option<BTreeSet<String>> {
    let found = client
        .dns_records(
            zone_id,
            &DnsRecordFilter {
                name: Some(want.hostname.clone()),
                ..DnsRecordFilter::default()
            },
        )
        .await
        .ok()?;
    let others = found.iter().any(|r| !plan::managed_type(&r.record_type));
    let stored = plan::stored_ids(&row.records);
    let take_over = ids_of(&row.take_over_ids);
    let adoptable = plan::adoptable(want, others);
    let sorted = plan::classify(
        &found,
        &plan::Ownership {
            stored: &stored,
            take_over: &take_over,
            marker,
            adoptable: &adoptable,
        },
    );
    if !sorted.conflicts.is_empty() {
        return None;
    }
    let mut clear = BTreeSet::new();
    if want.kind == NameKind::Base {
        for n in &want.covers {
            let Ok(at) = client
                .dns_records(
                    zone_id,
                    &DnsRecordFilter {
                        name: Some(n.clone()),
                        ..DnsRecordFilter::default()
                    },
                )
                .await
            else {
                continue;
            };
            if at.iter().all(|r| {
                !plan::managed_type(&r.record_type)
                    || r.owner(marker) == super::client::MarkOwner::Ours
            }) {
                clear.insert(n.clone());
            }
        }
    }
    Some(clear)
}

/// Tells the connection's owner that a name Kubeify keeps proxied with its
/// policy needs a decision (`cloudflare.policy_conflict`, audited).
async fn notify_policy_conflict(state: &AppState, c: &Connection, host: &str, why: &str) {
    let r: Result<(), kubeify_db::DbError> = async {
        let mut tx = state.pool.begin().await?;
        record_system(
            &mut tx,
            AuditEntry::new(
                "cloudflare.dns.policy_conflict",
                match c.org_id {
                    Some(o) => AuditTarget::org(o, "cloudflare_connection", c.id, c.name.clone()),
                    None => AuditTarget::instance(
                        "cloudflare_connection",
                        Some(c.id.to_string()),
                        c.name.clone(),
                    ),
                },
            )
            .metadata(json!({"hostname": host, "why": why})),
        )
        .await?;
        crate::notify::emit(
            &mut tx,
            crate::notify::sources::cloudflare_policy_conflict(c, host, why),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot notify about a name's conflict");
    }
}

/// Whether the expression Kubeify wrote names `host`.
fn expression_names(expr: &str, host: &str) -> bool {
    expr.contains(&format!("\"{host}\""))
}

/// Part of a name's detail when Kubeify does not create a record because
/// its connection may no longer provision it (Sol r4/r5 H6; the customer
/// domains setup reports it as a blocking problem).
pub const NOT_CREATED_AGAIN: &str = "Kubeify does not create it again";

/// What a name's sync needs besides the name.
struct NameCtx<'a> {
    zone: &'a ZoneEntry,
    zone_state: &'a ZoneState,
    ssl_covered: bool,
    proxied: bool,
    why: Option<&'a str>,
    marker: &'a str,
    /// The zone is active and not paused at Cloudflare, read recently
    /// (protected writes need it; a pending or paused zone serves DNS
    /// only; Sol H2).
    zone_active: bool,
    /// The zone was active (not paused) when last read: whether its orange
    /// records are proxied now.
    zone_live: bool,
    /// The zone is paused at Cloudflare (Sol H2).
    paused: bool,
    /// Kubeify's SSL rule or origin-pull association covers the name now
    /// (kept while Cloudflare proxies it, whatever happens there).
    policy_kept: bool,
    /// The connection (for notifications).
    connection: &'a Connection,
    /// An explicit wildcard route whose SSL rule waits: names under its
    /// base Kubeify does not manage (empty: not looked at yet).
    wildcard_blocked: Option<&'a [String]>,
}

/// Why a name meant to be proxied cannot turn proxied yet.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NotReady {
    /// An ordering step that comes on its own (rule being written,
    /// certificate on its way, a fresh check).
    Waiting(String),
    /// Something only the owner can fix (named in the text).
    Blocked(String),
}

/// Why a name meant to be proxied cannot turn proxied yet (None: ready).
/// Cloudflare must use a current, verified Full (strict) for it (Sol
/// R2-8, Opus M-b): Kubeify's rule, read back recently and after every
/// other rule setting the SSL mode; or the zone's own mode `strict`, read
/// recently, with no other rule setting the mode (unknown without the
/// Config Rules permission: then the zone's mode is taken as it is). Never
/// published DNS only instead.
async fn not_ready(
    state: &AppState,
    view: &CertView,
    want: &Want,
    ctx: &NameCtx<'_>,
    orange_takeover: bool,
) -> Result<Option<NotReady>, CoreError> {
    let zs = ctx.zone_state;
    let fresh =
        |t: Option<OffsetDateTime>| t.is_some_and(|t| t > OffsetDateTime::now_utc() - STRICT_FRESH);
    let nothing_served = want.kind == NameKind::Base && want.covers.is_empty();
    let rule_ok = ctx.ssl_covered && zs.rules_state == "ok" && fresh(zs.rules_verified_at);
    // The zone's own mode only on a fresh read that found no other rule
    // setting the SSL mode (Sol H8: an unread or stale `none` is not
    // verified).
    let zone_ok = zs.ssl_mode.as_deref() == Some("strict")
        && fresh(zs.refreshed_at)
        && zs.ssl_overrides == "none"
        && fresh(zs.overrides_checked_at);
    if !(nothing_served || rule_ok || zone_ok) {
        let mode = zs.ssl_mode.as_deref().unwrap_or("unknown");
        if let Some(names) = ctx.wildcard_blocked {
            return Ok(Some(if names.is_empty() {
                NotReady::Waiting(format!(
                    "Kubeify is checking for other domains under {} because the SSL rule would apply to them too.",
                    want.hostname.trim_start_matches("*.")
                ))
            } else {
                NotReady::Blocked(format!(
                    "Cloudflare’s SSL Full (strict) rule for {} would also cover domains Kubeify doesn’t manage: {}. Move them or apply the rule in the domain settings. All those domains will then need a certificate Cloudflare accepts.",
                    want.hostname,
                    names.join(", ")
                ))
            }));
        }
        // Blocked on what only the owner can fix (no Config Rules Edit,
        // and the rules that could override the zone's Full (strict) are
        // unreadable or one does): judged on the last read, before its
        // age. A fresh read of the zone's mode could not make the name
        // ready, and nothing reads it sooner than the regular refresh for
        // these (`needs_verify`), so an aged read meant `waiting` for half
        // of every refresh interval, an Origin CA certificate ordered and
        // revoked each time (production, 2026-12-13). Only the hold's
        // wording depends on it; publishing still needs `rule_ok` or
        // `zone_ok` above, both fresh affirmative reads.
        if !plan::may(ctx.zone, Capability::ConfigRules)
            && zs.ssl_mode.as_deref() == Some("strict")
            && zs.ssl_overrides == UNREADABLE
        {
            return Ok(Some(NotReady::Blocked(format!(
                "Kubeify can’t confirm that Cloudflare checks the server certificate. The zone {} uses Full (strict), but the token cannot read its Configuration Rules to check for exceptions. Add “Zone → Config Rules → Edit” or “Zone → Config Rules → Read” to the token.",
                ctx.zone.name
            ))));
        }
        if !plan::may(ctx.zone, Capability::ConfigRules)
            && zs.ssl_mode.as_deref() == Some("strict")
            && zs.ssl_overrides == "some"
        {
            return Ok(Some(NotReady::Blocked(format!(
                "Cloudflare must check the server certificate. The zone {} uses Full (strict), but another Configuration Rule sets the SSL mode. Add “Zone → Config Rules → Edit” to the token so Kubeify can put its rule last.",
                ctx.zone.name
            ))));
        }
        if zs.ssl_mode.as_deref() == Some("strict") && !fresh(zs.refreshed_at) {
            return Ok(Some(NotReady::Waiting(
                "Kubeify is checking the zone’s SSL mode in Cloudflare again.".into(),
            )));
        }
        if !plan::may(ctx.zone, Capability::ConfigRules) && zs.ssl_mode.as_deref() == Some("strict")
        {
            return Ok(Some(NotReady::Waiting(
                "Kubeify is checking whether any Cloudflare Configuration Rules override Full (strict)."
                    .into(),
            )));
        }
        if !plan::may(ctx.zone, Capability::ConfigRules) && zs.ssl_mode.as_deref() != Some("strict")
        {
            return Ok(Some(NotReady::Blocked(format!(
                "Cloudflare must check the server certificate. The token can’t change Configuration Rules for {}, which uses SSL mode {mode}. Add “Zone → Config Rules → Edit” to the token. Alternatively, set the zone to Full (strict) on the connection page and grant “Zone → Config Rules → Read” so Kubeify can check for exceptions. This changes SSL for every site in the zone.",
                ctx.zone.name
            ))));
        }
        return Ok(Some(match zs.rules_state.as_str() {
            "missing_permission" => NotReady::Blocked(format!(
                "Cloudflare must check the server certificate with SSL Full (strict) first. Details: {}",
                zs.rules_detail
                    .clone()
                    .unwrap_or_else(|| plan::missing(ctx.zone, Capability::ConfigRules))
            )),
            "error" => NotReady::Waiting(format!(
                "Kubeify couldn’t set SSL Full (strict) so Cloudflare can check the server certificate. Kubeify will retry. Details: {}",
                zs.rules_detail.clone().unwrap_or_default()
            )),
            _ if zs.ssl_overrides == "some" && !ctx.ssl_covered => NotReady::Waiting(
                "Kubeify is waiting for its SSL Full (strict) rule because another rule changes the zone’s SSL mode.".into(),
            ),
            _ if ctx.ssl_covered => {
                NotReady::Waiting("checking Kubeify's SSL Full (strict) rule at Cloudflare again".into())
            }
            _ => NotReady::Waiting("Kubeify is waiting for its SSL Full (strict) rule.".into()),
        }));
    }
    // A public ACME certificate can arrive during a conflict, before
    // Origin CA is even ordered. On an orange takeover, wait for delivery
    // of the intended certificate. Custom uploads still take precedence,
    // and repeated issuance failures still allow the normal ACME fallback.
    let wait_for_origin = orange_takeover
        && !select::origin_for(&want.hostname, want.org_id, &view.certs).any(|c| {
            c.failures >= crate::certs::reconcile::ORIGIN_FALLBACK_AFTER
                && !select::usable(c, view.now)
        });
    if !view
        .delivered(state, want, |c| !wait_for_origin || c.source != "acme")
        .await?
    {
        return Ok(Some(NotReady::Waiting(
            "Kubeify is waiting for the certificate to reach the servers.".into(),
        )));
    }
    // Kubeify's own origin-pull association decided (live test
    // 2026-12-12, second run): until it is active, a name Cloudflare sends
    // to the servers would rely on Cloudflare's shared certificate, which
    // turns zone-wide `tls_client_auth` on.
    if state.config.cloudflare.authenticated_origin_pulls
        && !want.hostname.starts_with("*.")
        && plan::may(ctx.zone, Capability::SslCertificates)
        && super::aop::deploying(
            zs,
            &want.hostname,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
    {
        return Ok(Some(NotReady::Waiting(
            "Kubeify is waiting for Cloudflare to start using the client certificate.".into(),
        )));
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
        // records (Opus M3: the origin plan and firewall see reality; one
        // proxied record proxies the name, Sol R2-1).
        let observed =
            plan::effectively_proxied(sorted.ours.iter().chain(&sorted.conflicts)) && ctx.zone_live;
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
                    "{host} already has DNS records Kubeify didn’t create{} ({}). Take over these records to let Kubeify manage this domain.",
                    if other_install { " (including records from another Kubeify installation)" } else { "" },
                    list.join(", ")
                )),
                records: &plan::stored(&sorted.ours),
                proxied_live: observed,
                conflicts: &plan::stored(&sorted.conflicts),
                consume_take_over: false,
                keep_proxied: false,
                authority: Some(false),
                adopted_grey: false,
            },
        )
        .await?;
        // A live name Kubeify keeps its SSL rule or origin-pull
        // association on (Opus N-1): the owner decides; told once.
        if ctx.policy_kept && observed && row.state != "conflict" {
            notify_policy_conflict(
                state,
                ctx.connection,
                host,
                &format!(
                    "New DNS records appeared for {host} in Cloudflare ({}). Kubeify left the records and its SSL Full (strict) rule in place because removing the rule could break this live site. Take over the records in the domain settings or remove them in Cloudflare.",
                    list.join(", ")
                ),
            )
            .await;
        }
        return Ok(changed);
    }
    // A paused zone (Sol H2): Cloudflare serves the name's records DNS
    // only, so the name is not protected now; nothing is changed until it
    // is active again.
    if ctx.paused && !sorted.ours.is_empty() {
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "blocked",
                detail: Some(&format!(
                    "Cloudflare is paused for this zone. DNS now shows the servers’ addresses for {}. Resume Cloudflare under Overview → Advanced Actions. Kubeify will continue automatically.",
                    ctx.zone.name
                )),
                records: &plan::stored(&sorted.ours),
                proxied_live: false,
                conflicts: &json!([]),
                consume_take_over: false,
                keep_proxied: false,
                authority: Some(true),
                adopted_grey: row.adopted_grey,
            },
        )
        .await?;
        return Ok(changed);
    }
    // Not created (again) without the right to (Sol r4 H6): a fallback
    // origin record whose connection is no longer eligible.
    if !want.may_create && sorted.ours.is_empty() {
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "blocked",
                detail: Some(&format!(
                    "Cloudflare has no record. {NOT_CREATED_AGAIN} because this connection can no longer create records here. Check the customer domain settings.",
                )),
                records: &json!([]),
                proxied_live: false,
                conflicts: &json!([]),
                consume_take_over: false,
                keep_proxied: false,
                authority: Some(true),
                adopted_grey: false,
            },
        )
        .await?;
        return Ok(changed);
    }
    // A record taken over or adopted while proxied stays proxied (never
    // orange to grey by taking it over; only an explicit Off). Adopted
    // DNS-only records stay DNS only under `auto` (Opus L-a): adopting
    // never changes how the name behaves.
    let keep = plan::effectively_proxied(&sorted.acquired) && want.pref != Some(false);
    let adopted_grey = sorted.adopted
        && !sorted.acquired.is_empty()
        && !keep
        && want.pref.is_none()
        && !want.keep_proxied
        && want.kind != NameKind::Fallback;
    if sorted.adopted && !sorted.acquired.is_empty() {
        tracing::info!(hostname = %host, records = sorted.acquired.len(), dns_only = adopted_grey, "adopted records that already pointed at Kubeify");
    }
    let mut proxied = (ctx.proxied || keep) && !adopted_grey;
    // Cloudflare's own view (Sol R2-1): one proxied record proxies the
    // whole name, so no orange record ever turns grey unless a DNS-only
    // transition was asked for and is ready (below).
    let orange = plan::effectively_proxied(&sorted.ours);
    let published = !sorted.ours.is_empty();
    // Kubeify's servers are not behind the name's proxied records yet
    // (live test 2026-12-12, second run): proxied records just taken over
    // or adopted, or kept as they were while waiting, that point
    // elsewhere. Repointing them is the cutover, with the same ordering
    // as publishing a new name; until then they stay exactly as they are
    // (orange and pointing elsewhere, so nothing of Kubeify's is exposed).
    let first_cutover = orange
        && !plan::serves(&sorted.ours, &adoptable)
        && (!sorted.acquired.is_empty() || !row.proxied_live || row.state == "conflict");
    // Ordering. Turning the proxy on: the zone is active, Cloudflare
    // validates the origin strictly and a certificate is in place first;
    // until then a name with no record is not published at all (its
    // servers' addresses never appear in DNS, Sol #5 / Opus M1), one
    // already DNS only stays so. Turning it off: a publicly trusted
    // certificate is in place and the edges stopped asking for
    // Cloudflare's client certificate first.
    let mut waiting: Option<String> = None;
    let mut blocked = false;
    // A name that became Tailscale only leaves the proxy at once: Cloudflare
    // reaches nothing of it any more (n94).
    let ordered = want.kind != NameKind::Fallback && !want.tailscale;
    let mut hold: Option<NotReady> = None;
    if proxied && (!orange || first_cutover) {
        if ctx.paused {
            hold = Some(NotReady::Blocked(format!(
                "Cloudflare is paused for this zone ({}). To send traffic through Cloudflare, resume it under Overview → Advanced Actions.",
                ctx.zone.name
            )));
        } else if !ctx.zone_active
            && ctx
                .zone_state
                .zone_status
                .as_deref()
                .is_some_and(|s| s != "active")
        {
            hold = Some(NotReady::Blocked(format!(
                "The zone {} is not active in Cloudflare yet. Point its nameservers to Cloudflare at your domain provider before sending traffic through Cloudflare.",
                ctx.zone.name
            )));
        } else if !ctx.zone_active {
            hold = Some(NotReady::Waiting(format!(
                "checking that the zone {} is active at Cloudflare",
                ctx.zone.name
            )));
        } else if ordered {
            hold = not_ready(
                state,
                view,
                want,
                ctx,
                first_cutover && row.cert_mode == select::ORIGIN_CA,
            )
            .await?;
        }
    }
    if let Some(h) = hold {
        let (why, is_blocked) = match h {
            NotReady::Waiting(w) => (w, false),
            NotReady::Blocked(b) => (b, true),
        };
        if !published {
            let changed = db::record_sync(
                &state.pool,
                host,
                &Synced {
                    state: if is_blocked { "blocked" } else { "waiting" },
                    detail: Some(&format!(
                        "This domain is not published yet. Kubeify waits until traffic can go through Cloudflare so DNS never shows the servers’ addresses. Details: {why}"
                    )),
                    records: &json!([]),
                    proxied_live: false,
                    conflicts: &json!([]),
                    consume_take_over: true,
                    keep_proxied: keep,
                    authority: Some(true),
                    adopted_grey,
                },
            )
            .await?;
            return Ok(changed);
        }
        // Proxied records pointing elsewhere (taken over): left exactly as
        // they are until the cutover is ready.
        if orange {
            audit_changes(state, row, &[], &sorted).await;
            let changed = db::record_sync(
                &state.pool,
                host,
                &Synced {
                    state: if is_blocked { "blocked" } else { "waiting" },
                    detail: Some(&format!(
                        "Existing records stay in place and send traffic through Cloudflare to another address until Kubeify can point them at your servers. Details: {why}"
                    )),
                    records: &plan::stored(&sorted.ours),
                    proxied_live: false,
                    conflicts: &json!([]),
                    consume_take_over: true,
                    keep_proxied: keep,
                    authority: Some(true),
                    adopted_grey,
                },
            )
            .await?;
            return Ok(changed);
        }
        // Already published DNS only (Kubeify's own grey records, or
        // records just taken over or adopted): a name meant to be proxied
        // never gets a server's address written into a DNS-only record
        // (live test: a taken-over `A 192.0.2.10` was rewritten to the
        // server's address, grey, while the name stayed blocked). Nothing
        // is written; the records stay exactly as they are (they become
        // Kubeify's, so the proxied rewrite happens once the name can go
        // proxied).
        audit_changes(state, row, &[], &sorted).await;
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: if is_blocked { "blocked" } else { "waiting" },
                detail: Some(&format!(
                    "Direct (DNS only) records stay in place until traffic can go through Cloudflare. Kubeify won’t publish your servers’ addresses in these records. Details: {why}"
                )),
                records: &plan::stored(&sorted.ours),
                proxied_live: false,
                conflicts: &json!([]),
                consume_take_over: true,
                keep_proxied: keep,
                authority: Some(true),
                adopted_grey,
            },
        )
        .await?;
        return Ok(changed);
    } else if ordered && !proxied && orange {
        let trusted = view
            .delivered(state, want, |c| c.source != select::ORIGIN_CA)
            .await?;
        if !trusted || !client_auth_dropped(state, want).await? {
            proxied = true;
            waiting = Some("Kubeify is waiting for a Let’s Encrypt certificate to reach the servers before switching to direct traffic.".into());
        }
    }
    let live = orange && ctx.zone_live;
    let desired = plan::records(want, proxied, others);
    // A fallback origin record kept while the zone's fallback origin names
    // it (kept for the owner's review, no app uses customer domains in the
    // zone any more): nothing to point it at, nothing to fix — it stays as
    // it is until the review (screens 02/04/05: it said "no public address
    // of a server is known" for a CNAME).
    if desired.is_empty()
        && want.kind == NameKind::Fallback
        && want.target.cname.is_none()
        && want.target.addresses.is_empty()
    {
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "ok",
                detail: Some("Cloudflare still uses this record as its fallback origin, so Kubeify kept it. No app uses customer domains in this zone now. Review the fallback origin on the Cloudflare page."),
                records: &plan::stored(&sorted.ours),
                proxied_live: orange && ctx.zone_live,
                conflicts: &json!([]),
                consume_take_over: true,
                keep_proxied: keep,
                authority: Some(true),
                adopted_grey,
            },
        )
        .await?;
        return Ok(changed);
    }
    if desired.is_empty() {
        // Never remove the last record because no address is known now.
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "error",
                detail: Some(if want.tailscale {
                    "Kubeify doesn’t know this server’s Tailscale address yet. Connect the server to your tailnet. Existing records stay in place."
                } else {
                    "Kubeify doesn’t know a public address for this domain. Set one in the server’s web traffic settings. Existing records stay in place."
                }),
                records: &plan::stored(&sorted.ours),
                proxied_live: live,
                conflicts: &json!([]),
                consume_take_over: true,
                keep_proxied: keep,
                authority: Some(true),
                adopted_grey,
            },
        )
        .await?;
        return Ok(changed);
    }
    let comment = plan::comment(ctx.marker, want.kind);
    let mut changes = plan::changes(host, &desired, proxied, &comment, &sorted.ours);
    // Every planned create needs the right to create (Sol r5 H6): a
    // fallback record set missing some of its records is not completed
    // through a connection no longer eligible; the records still there are
    // updated or removed as usual.
    let held_creates =
        !want.may_create && changes.iter().any(|c| matches!(c, Change::Create { .. }));
    if held_creates {
        changes.retain(|c| !matches!(c, Change::Create { .. }));
        if waiting.is_none() {
            blocked = true;
            waiting = Some(format!(
                "Some records are missing at Cloudflare. {NOT_CREATED_AGAIN} because this connection can no longer create records here. Check the customer domain settings."
            ));
        }
    }
    // Every protected write (Sol r4 H2): creating, rewriting or adding a
    // proxied record — on a name already orange too — needs the zone read
    // as active and not paused within the last few minutes. A paused zone
    // serves the records DNS only, so a new address written there would be
    // visible; without that observation (a failed read) nothing is
    // written and the current records stay as they are.
    let protected_write = changes.iter().any(|ch| match ch {
        Change::Create { record } | Change::Update { record, .. } => record.proxied == Some(true),
        Change::Delete { .. } => false,
    });
    let mut ours = sorted.ours.clone();
    let mut applied: Vec<Value> = Vec::new();
    for ch in &changes {
        // A slow response can spend the remaining window between
        // two changes to the same name. Save exactly what succeeded.
        if protected_write && !zone_active_now(ctx) {
            audit_changes(state, row, &applied, &sorted).await;
            let known = ctx
                .zone_state
                .zone_status
                .as_deref()
                .filter(|s| *s != "active" && status_known(ctx));
            let (st, why) = match known {
                Some(s) => (
                    "blocked",
                    format!(
                        "Cloudflare reports that zone {} is {s}. Kubeify only changes records that send traffic through Cloudflare when the zone is active. Existing records stay in place.",
                        ctx.zone.name
                    ),
                ),
                None => (
                    "waiting",
                    format!(
                        "Kubeify is checking that zone {} is active in Cloudflare before changing the records that send traffic through it. Existing records stay in place.",
                        ctx.zone.name
                    ),
                ),
            };
            let changed = db::record_sync(
                &state.pool,
                host,
                &Synced {
                    state: st,
                    detail: Some(&why),
                    records: &plan::stored(&ours),
                    proxied_live: plan::effectively_proxied(&ours) && ctx.zone_live,
                    conflicts: &json!([]),
                    consume_take_over: false,
                    keep_proxied: keep,
                    authority: Some(true),
                    adopted_grey,
                },
            )
            .await?;
            return Ok(changed);
        }
        let r = match ch {
            Change::Update { id, record } => client
                .update_dns_record(&ctx.zone.id, id, record)
                .await
                .map(|rec| {
                    ours.retain(|o| o.id != *id);
                    applied.push(json!({"op": "update", "id": rec.id, "type": rec.record_type, "content": rec.content, "proxied": rec.proxied}));
                    ours.push(rec);
                }),
            Change::Delete { id } => client.remove_dns_record(&ctx.zone.id, id).await.map(|deleted| {
                if deleted && let Some(o) = ours.iter().find(|o| o.id == *id) {
                    applied.push(json!({"op": "delete", "id": id, "type": o.record_type, "content": o.content}));
                }
                ours.retain(|o| o.id != *id);
            }),
            Change::Create { record } => client
                .create_dns_record(&ctx.zone.id, record)
                .await
                .map(|rec| {
                    applied.push(json!({"op": "create", "id": rec.id, "type": rec.record_type, "content": rec.content, "proxied": rec.proxied}));
                    ours.push(rec);
                }),
        };
        if let Err(e) = r {
            audit_changes(state, row, &applied, &sorted).await;
            let changed = db::record_sync(
                &state.pool,
                host,
                &Synced {
                    state: "error",
                    detail: Some(&format!("Cloudflare rejected the change. Details: {e}")),
                    records: &plan::stored(&ours),
                    proxied_live: plan::effectively_proxied(&ours) && ctx.zone_live,
                    conflicts: &json!([]),
                    consume_take_over: true,
                    keep_proxied: keep,
                    authority: Some(true),
                    adopted_grey,
                },
            )
            .await?;
            return Ok(changed);
        }
    }
    audit_changes(state, row, &applied, &sorted).await;
    let live_now = plan::effectively_proxied(&ours) && ctx.zone_live;
    let (st, detail) = match waiting {
        Some(w) => (if blocked { "blocked" } else { "waiting" }, Some(w)),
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
            authority: Some(true),
            adopted_grey,
        },
    )
    .await?;
    if !applied.is_empty() {
        tracing::info!(hostname = %host, changes = applied.len(), proxied = live_now, "managed DNS record synced");
    }
    Ok(changed)
}

/// Whether the zone's status was read recently (it says what the zone is
/// now, not only what it was).
fn status_known(ctx: &NameCtx<'_>) -> bool {
    ctx.zone_state
        .zone_status_at
        .is_some_and(|t| t > OffsetDateTime::now_utc() - ZONE_STATUS_RECHECK)
}

/// The zone is active and not paused by an observation that is still fresh
/// *now*, at the write (Sol r5 H2: the pass's start time does not count;
/// earlier work in the pass may have used up the rest of the window).
fn zone_active_now(ctx: &NameCtx<'_>) -> bool {
    ctx.zone_active && status_known(ctx)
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
            authority: None,
            adopted_grey: false,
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
async fn audit_changes(state: &AppState, row: &DnsName, applied: &[Value], found: &plan::Found) {
    if applied.is_empty() && found.acquired.is_empty() {
        return;
    }
    let acquired: Vec<Value> = found
        .acquired
        .iter()
        .map(|r| json!({"id": r.id, "type": r.record_type, "content": r.content, "proxied": r.proxied}))
        .collect();
    super::audit::write(
        state,
        AuditEntry::new(
            "cloudflare.dns.sync",
            audit_target(row.org_id, &row.hostname),
        )
        .metadata(json!({
            "kind": row.kind,
            "connection_id": row.connection_id,
            "zone_id": row.zone_id,
            "changes": applied,
            "adopted": if found.adopted { acquired.clone() } else { Vec::new() },
            "taken_over": if found.adopted { Vec::new() } else { acquired },
        })),
    )
    .await;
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
        if client.remove_dns_record(&row.zone_id, id).await? {
            // A later record can fail. Keep a trace of each completed
            // write before attempting the next one.
            let record = row
                .records
                .as_array()
                .and_then(|records| records.iter().find(|r| r["id"] == *id));
            super::audit::write(
                state,
                AuditEntry::new("cloudflare.dns.remove", audit_target(row.org_id, &row.hostname))
                    .metadata(json!({"kind": row.kind, "connection_id": c.id, "zone_id": row.zone_id, "records": [record]})),
            ).await;
        }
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
            adopted_grey: false,
            covers: Vec::new(),
            may_create: true,
            tailscale: false,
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
    /// until then), `blocked` (meant to be proxied, and only the owner can
    /// unblock it: the zone is not active yet, Cloudflare cannot be made to
    /// check the origin's certificate, or a wildcard rule needs approval;
    /// `detail` names the fix), `conflict` (records Kubeify did not
    /// create: take them over), `missing_permission` (the token lacks a
    /// permission, named in `detail`), `error`, `released` (Kubeify no
    /// longer manages the record: it stays at Cloudflare as it is;
    /// observed only).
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
    /// Kubeify adopted DNS-only records here and keeps them DNS only
    /// under `auto` until the owner switches the proxy on (`POST
    /// …/cloudflare-connections/{id}/proxy-adopted`).
    pub adopted_dns_only: bool,
    /// An explicit wildcard route: names under its base Kubeify does not
    /// manage, which its SSL rule would also cover (they wait for an admin
    /// to accept them, `POST /domains/{id}/cloudflare/wildcard-rule`).
    pub wildcard_overlap: Vec<String>,
    /// The overlapping names an admin accepted.
    pub wildcard_approved: Vec<String>,
    /// A trust conflict (Sol H4): the name has someone else's
    /// per-hostname origin-pull certificate at Cloudflare, so its servers
    /// require no client certificate for it. Remove that association in
    /// Cloudflare, or let Kubeify take it over (`POST
    /// /domains/{id}/cloudflare/origin-pull-take-over`).
    pub trust_conflict: Option<String>,
    /// That certificate's ID (send it to take the association over).
    pub foreign_origin_pull_certificate: Option<String>,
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

/// The view of a managed name (`zones`: the zones' states; `customers`:
/// it carries customer domains, so its servers also accept Cloudflare's
/// shared origin-pull certificate, Sol R2-13).
#[must_use]
pub fn name_view(n: &DnsName, zones: &[ZoneState], customers: bool) -> NameView {
    let z = zones
        .iter()
        .find(|z| z.zone_id == n.zone_id && z.connection_id == n.connection_id);
    let p = super::proxied::Proxied::from_rows(std::slice::from_ref(n)).with_zones(zones);
    let kind = if n.hostname.starts_with("*.") {
        "none"
    } else {
        p.aop_kind(&n.hostname, customers)
    };
    let warning = match kind {
        "shared" if customers => Some(format!(
            "{} serves customer domains. Cloudflare doesn’t say which client certificate they use, so your servers also accept its shared certificate. Anyone with a Cloudflare account can send requests to these servers through Cloudflare. Allowed IP addresses and request limits per visitor depend on that shared certificate.",
            n.hostname
        )),
        "shared" => Some(format!(
            "Your servers accept Cloudflare’s shared client certificate for {}. Anyone with a Cloudflare account can send requests to these servers through Cloudflare. Allowed IP addresses and request limits per visitor depend on that shared certificate.{}",
            n.hostname,
            z.and_then(|z| z.aop_detail.clone())
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        )),
        _ if z.is_some_and(|z| super::aop::unverified_hosts(z).contains(&n.hostname)) => {
            Some(format!(
                "Kubeify can’t check Cloudflare’s client certificate for {}. Until it can, your servers don’t require one and requests from any Cloudflare account can reach them. Give the token “Zone → SSL and Certificates → Read” or “Edit”.",
                n.hostname
            ))
        }
        _ if z.is_some_and(|z| super::aop::unread_hosts(z).contains(&n.hostname)) => Some(format!(
            "The token can only read Cloudflare’s client certificate settings. Kubeify hasn’t checked {} recently because it checks a few dozen domains at a time. Your servers won’t require a client certificate for this domain until Kubeify checks again.",
            n.hostname
        )),
        _ => None,
    };
    let list = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let foreign = z.and_then(|z| super::aop::foreign_hosts(z).remove(&n.hostname));
    let trust_conflict = foreign.as_ref().map(|cert| {
        format!(
            "Cloudflare uses another client certificate for {}{}. Your servers don’t require a client certificate for this domain, so requests from any Cloudflare account can reach them. Remove the link in Cloudflare under SSL/TLS → Origin Server → Authenticated Origin Pulls or let Kubeify take it over.{}",
            n.hostname,
            cert.as_ref().map(|c| format!(" (ID {c})")).unwrap_or_default(),
            if n.aop_take_over.is_some() { " Take-over approved; Kubeify replaces it shortly." } else { "" }
        )
    });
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
        adopted_dns_only: n.adopted_grey && n.state != "released",
        wildcard_overlap: list(&n.wildcard_overlap),
        wildcard_approved: list(&n.wildcard_approved),
        trust_conflict,
        foreign_origin_pull_certificate: foreign.flatten(),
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
    /// Kubeify last confirmed its SSL rules at Cloudflare (read back,
    /// after every other rule setting the SSL mode; RFC 3339).
    pub ssl_rules_verified_at: Option<String>,
    /// Other configuration rules set the SSL mode: `some`, `none`,
    /// `unknown` (they cannot be read without the Config Rules permission).
    pub ssl_overrides: String,
    /// The zone's status at Cloudflare when Kubeify last read it (`active`,
    /// `pending`, `paused`, ...); nothing meant to be proxied is published
    /// in a zone that is not active.
    pub zone_status: Option<String>,
    /// Names meant to be proxied wait because the token cannot write
    /// Configuration Rules and the zone is not Full (strict): add the
    /// permission, or set the zone's SSL mode (`POST
    /// …/cloudflare-connections/{id}/zones/{zone_id}/ssl-strict`).
    pub strict_blocked: bool,
    /// Cloudflare's zone ID.
    pub zone_id: String,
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
        ssl_rules_verified_at: z.rules_verified_at.map(crate::api::certs::rfc3339),
        ssl_overrides: z.ssl_overrides.clone(),
        zone_status: z.zone_status.clone(),
        strict_blocked: z.strict_blocked,
        zone_id: z.zone_id.clone(),
    }
}
