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
            .filter(|n| n.kind == NameKind::Fallback.as_str())
            .map(|n| n.connection_id),
    );
    let mut out = Vec::new();
    for id in ids {
        if let Some(c) = conn_db::get_connection(&state.pool, id).await?
            && matches!(c.status.as_str(), "ok" | "limited")
        {
            out.push(c);
        }
    }
    Ok(out)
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
pub async fn wanted(state: &AppState) -> Result<Vec<Want>, CoreError> {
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
        .filter(|_| settings.route_from_any_server);
    let sslip = |h: &str| crate::routing::origin::sslip_name(&settings, h);
    let mut out: Vec<Want> = Vec::new();
    let mut push = |w: Want| {
        if !sslip(&w.hostname) && !out.iter().any(|o: &Want| o.hostname == w.hostname) {
            out.push(w);
        }
    };
    if let Some(i) = &ingress_name
        && ingress_on
    {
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
            },
        });
    }
    let cname = ingress_name.clone().filter(|_| ingress_on);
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
                hostname: n,
                kind,
                org_id: None,
                domain_id: None,
                pref: prefs.panel,
                instance_ok: true,
                connection: None,
                target: Target {
                    cname: None,
                    addresses: cp_addrs.clone(),
                },
            });
        }
    }
    // The instance's wildcard base: one record for every generated name
    // when every server forwards (otherwise each generated name gets its
    // own record pointing at its server).
    let base = settings.preview_base_domain.clone();
    let base_managed = base.is_some() && ingress_on;
    if let Some(b) = base.as_ref().filter(|_| base_managed) {
        push(Want {
            hostname: format!("*.{b}"),
            kind: NameKind::Base,
            org_id: None,
            domain_id: None,
            pref: prefs.base,
            instance_ok: true,
            connection: None,
            target: Target {
                cname: cname.clone(),
                addresses: ingress_addrs.clone(),
            },
        });
    }
    for r in &routed {
        let under_base = base
            .as_ref()
            .is_some_and(|b| crate::certs::acme::under_base(&r.hostname, b));
        let directly_under = base.as_ref().is_some_and(|b| {
            r.hostname
                .strip_suffix(&format!(".{b}"))
                .is_some_and(|l| !l.contains('.'))
        });
        if base_managed && directly_under && !r.database {
            continue;
        }
        let own: Vec<IpAddr> = addr.get(&r.server_id).copied().into_iter().collect();
        let target = if r.database || !ingress_on {
            Target {
                cname: None,
                addresses: own,
            }
        } else {
            Target {
                cname: cname.clone(),
                addresses: ingress_addrs.clone(),
            }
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
            target: target.clone(),
        });
        if let Some(a) = alias {
            push(Want {
                hostname: a,
                kind: NameKind::Alias,
                org_id: Some(r.org_id),
                domain_id: Some(r.domain_id),
                pref: r.proxied,
                instance_ok: under_base || single,
                connection: None,
                target,
            });
        }
    }
    // Fallback origins of zones used for customer domains (n79): Kubeify's
    // own record while the zone has none of someone else's (and until the
    // one Kubeify set is removed at Cloudflare), through the connection
    // customer domains use. Always proxied. Its name carries this
    // instance's tag (another instance's fallback record is not Kubeify's).
    let saas_tag = if saas_zones.is_empty() {
        String::new()
    } else {
        crate::cloudflare::saas::instance_tag(state).await?
    };
    for z in &saas_zones {
        let wanted = z.fallback_set || (z.origin_hostname.is_some() && z.fallback_origin.is_none());
        if !wanted {
            continue;
        }
        let target = if ingress_on {
            Target {
                cname: cname.clone(),
                addresses: ingress_addrs.clone(),
            }
        } else {
            let origin = z.origin_hostname.clone();
            let own: Vec<IpAddr> = origin
                .as_ref()
                .and_then(|o| routed.iter().find(|r| &r.hostname == o))
                .and_then(|r| addr.get(&r.server_id).copied())
                .into_iter()
                .collect();
            Target {
                cname: origin,
                addresses: own,
            }
        };
        push(Want {
            hostname: crate::cloudflare::saas::fallback_name(&saas_tag, &z.zone_name),
            kind: NameKind::Fallback,
            org_id: z.org_id,
            domain_id: None,
            pref: Some(true),
            instance_ok: false,
            connection: Some(z.connection_id),
            target,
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

    /// Whether every Traefik routing `host` confirmed a certificate set
    /// with a usable certificate covering it that `accept` likes (a name
    /// nothing routes yet has nothing to wait for).
    async fn delivered(
        &self,
        state: &AppState,
        host: &str,
        accept: impl Fn(&Certificate) -> bool,
    ) -> Result<bool, kubeify_db::DbError> {
        if host.starts_with("*.") {
            return Ok(true);
        }
        let routed = certs_db::routed_hosts_named(&state.pool, &[host.to_owned()]).await?;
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
                                        .any(|p| select::covers(p, host))
                                    && accept(c)
                            })
                        })
                })
        }))
    }
}

/// Whether every server routing `host` serves a routing document that no
/// longer requires Cloudflare's client certificate for it: the document
/// as it is now built leaves the name out, it is the one stored (same
/// hash) and its agent confirmed that revision.
async fn client_auth_dropped(state: &AppState, host: &str) -> Result<bool, CoreError> {
    if host.starts_with("*.") {
        return Ok(true);
    }
    let rows = certs_db::routed_hosts_routing(&state.pool, &[host.to_owned()]).await?;
    let servers: BTreeSet<ServerId> = rows.iter().map(|r| r.server_id).collect();
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    for server in servers {
        let doc = crate::routing::document(state, &mut conn, server).await?;
        if doc
            .spec
            .cloudflare
            .as_ref()
            .is_some_and(|c| c.client_auth.iter().any(|h| h == host))
        {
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
    /// Some name's proxy state at Cloudflare changed.
    pub proxy_changed: bool,
}

/// One reconcile pass.
///
/// # Errors
///
/// Database errors (Cloudflare's answers end up in each name's state).
pub async fn pass(state: &AppState) -> Result<PassOutcome, CoreError> {
    let mut out = PassOutcome::default();
    let conns = managing(state).await?;
    let existing: BTreeMap<String, DnsName> = db::list_names(&state.pool)
        .await?
        .into_iter()
        .map(|n| (n.hostname.clone(), n))
        .collect();
    // Nothing to manage and nothing managed: no further queries (most
    // instances have no Cloudflare connection).
    if conns.is_empty()
        && existing.is_empty()
        && db::list_zone_states(&state.pool).await?.is_empty()
    {
        return Ok(out);
    }
    let zones = zone_views(&conns);
    let wants = wanted(state).await?;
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
    // 1. What is wanted, per zone.
    struct Item {
        want: Want,
        view: ZoneView,
        proxied: bool,
        why: Option<String>,
        row: DnsName,
        changed: bool,
    }
    let mut by_zone: BTreeMap<String, Vec<Item>> = BTreeMap::new();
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
            row.take_over = prev.take_over;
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
            certs_changed = true;
        }
        kept.insert(w.hostname.clone());
        by_zone.entry(view.zone.id.clone()).or_default().push(Item {
            want: w,
            view,
            proxied,
            why,
            row,
            changed,
        });
    }
    // 2. Names no longer wanted: their records go (while the connection
    //    still manages them; otherwise Kubeify just forgets them).
    for (host, row) in &existing {
        if kept.contains(host) {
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
        // Also only forgotten: names of a connection that stopped managing
        // DNS (fallback origins aside), and an org's names an instance
        // connection kept while the instance had a single org (a second
        // org appeared: the org connects its own token, n78).
        let fallback = row.kind == NameKind::Fallback.as_str();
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
    // 3. Per zone: AOP, SSL rules, then the names.
    let view = CertView::load(state).await?;
    let now = OffsetDateTime::now_utc();
    let states: BTreeMap<String, ZoneState> = db::list_zone_states(&state.pool)
        .await?
        .into_iter()
        .map(|z| (z.zone_id.clone(), z))
        .collect();
    for (zone_id, items) in &by_zone {
        let Some(first) = items.first() else { continue };
        let Some(c) = conns.iter().find(|c| c.id == first.view.connection_id) else {
            continue;
        };
        let client = match client_for(state, c).await {
            Ok(cl) => cl,
            Err(e) => {
                tracing::warn!(connection = %c.id, error = %e, "cannot open a Cloudflare token");
                continue;
            }
        };
        let zone = &first.view.zone;
        // Fallback origins carry no requests of their own: no SSL rule, and
        // they alone do not turn Authenticated Origin Pulls on.
        let proxied_hosts: Vec<String> = items
            .iter()
            .filter(|i| i.proxied && i.row.state != "conflict" && i.want.kind != NameKind::Fallback)
            .map(|i| i.want.hostname.clone())
            .collect();
        let mut zs = states.get(zone_id).cloned().unwrap_or_else(|| ZoneState {
            zone_id: zone_id.clone(),
            connection_id: c.id,
            zone_name: zone.name.clone(),
            aop: "unknown".into(),
            aop_detail: None,
            ssl_mode: None,
            ruleset_id: None,
            rules: json!([]),
            rules_state: "none".into(),
            rules_detail: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        });
        zs.connection_id = c.id;
        zs.zone_name.clone_from(&zone.name);
        let refresh = zs.updated_at < now - ZONE_REFRESH
            || items.iter().any(|i| i.changed || i.row.state == "pending");
        if refresh || zs.aop == "unknown" {
            zone_settings(state, &client, zone, !proxied_hosts.is_empty(), &mut zs).await;
        }
        let want_rules: Vec<Rule> = plan::ssl_rules(&proxied_hosts);
        if refresh || rules_differ(&zs, &want_rules) {
            sync_rules(&client, zone, &want_rules, &proxied_hosts, &mut zs).await;
        }
        db::put_zone_state(&state.pool, &zs).await?;
        let covered = rule_hosts(&zs);
        for item in items {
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
            let ctx = NameCtx {
                zone,
                zone_state: &zs,
                ssl_covered: covered.contains(&item.want.hostname),
                proxied: item.proxied,
                why: item.why.as_deref(),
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
    // 4. Zones Kubeify no longer has names in: its SSL rules go.
    for (zone_id, zs) in &states {
        if by_zone.contains_key(zone_id) {
            continue;
        }
        if let Some(c) = conns.iter().find(|c| c.id == zs.connection_id)
            && let Ok(client) = client_for(state, c).await
            && let Some(zone) = parse_zones(&c.zones).into_iter().find(|z| z.id == *zone_id)
        {
            let mut z = zs.clone();
            sync_rules(&client, &zone, &[], &[], &mut z).await;
            if z.rules_state == "error" {
                db::put_zone_state(&state.pool, &z).await?;
                continue;
            }
        }
        db::delete_zone_state(&state.pool, zone_id).await?;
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

/// Reads the zone's SSL mode and turns Authenticated Origin Pulls on when
/// Kubeify proxies names there (never off: it is harmless to origins that
/// do not ask for a client certificate).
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
        return;
    }
    match client.zone_setting(&zone.id, "ssl").await {
        Ok(s) => zs.ssl_mode = s.value.as_str().map(str::to_owned),
        Err(e) => tracing::debug!(zone = %zone.name, error = %e, "cannot read the zone's SSL mode"),
    }
    if !state.config.cloudflare.authenticated_origin_pulls {
        zs.aop = "off".into();
        zs.aop_detail =
            Some("turned off in the configuration (cloudflare.authenticated_origin_pulls)".into());
        return;
    }
    match client.zone_setting(&zone.id, "tls_client_auth").await {
        Ok(s) if s.value == json!("on") => {
            zs.aop = "on".into();
            zs.aop_detail = None;
        }
        Ok(_) if !proxied_names => {
            zs.aop = "off".into();
            zs.aop_detail = None;
        }
        Ok(_) => match client
            .set_zone_setting(&zone.id, "tls_client_auth", &json!("on"))
            .await
        {
            Ok(s) if s.value == json!("on") => {
                zs.aop = "on".into();
                zs.aop_detail = None;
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
            zs.aop = "error".into();
            zs.aop_detail = Some(e.to_string());
        }
    }
}

/// Makes Kubeify's SSL rules in the zone's `http_config_settings` entry
/// point match `want`, one rule at a time; rules others created are never
/// touched.
async fn sync_rules(
    client: &Client,
    zone: &ZoneEntry,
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
            return Ok(rs.rules.into_iter().filter(plan::is_ssl_rule).collect());
        };
        zs.ruleset_id = Some(entry.id.clone());
        let mut current: Vec<Rule> = entry.rules.into_iter().filter(plan::is_ssl_rule).collect();
        for w in want {
            match current.iter().find(|r| r.reference == w.reference) {
                Some(r) if plan::same_rule(r, w) => {}
                Some(r) => {
                    let id = r.id.clone().unwrap_or_default();
                    let rs = client.update_rule(&zone.id, &entry.id, &id, w).await?;
                    current = rs.rules.into_iter().filter(plan::is_ssl_rule).collect();
                }
                None => {
                    let rs = client.add_rule(&zone.id, &entry.id, w).await?;
                    current = rs.rules.into_iter().filter(plan::is_ssl_rule).collect();
                }
            }
        }
        let extra: Vec<String> = current
            .iter()
            .filter(|r| !want.iter().any(|w| w.reference == r.reference))
            .filter_map(|r| r.id.clone())
            .collect();
        for id in extra {
            client.delete_rule(&zone.id, &entry.id, &id).await?;
            current.retain(|r| r.id.as_deref() != Some(id.as_str()));
        }
        Ok(current)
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
}

/// Syncs one name with Cloudflare. Returns whether its proxy state at
/// Cloudflare changed.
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
    // Ordering: the proxy goes on once Cloudflare validates the origin
    // strictly and a certificate is in place, and off once a publicly
    // trusted certificate is in place and the edges stopped asking for
    // Cloudflare's client certificate.
    let mut proxied = ctx.proxied;
    let mut waiting: Option<String> = None;
    let live = row.proxied_live;
    // A fallback origin (n79) is never asked for by name (requests carry
    // the customer's name): no ordering to wait for.
    let ordered = want.kind != NameKind::Fallback;
    if ordered && proxied && !live {
        let strict_zone = matches!(ctx.zone_state.ssl_mode.as_deref(), Some("strict" | "full"));
        if !ctx.ssl_covered && !strict_zone {
            proxied = false;
            waiting = Some(match ctx.zone_state.rules_state.as_str() {
                "missing_permission" | "error" => format!(
                    "stays DNS only until Cloudflare validates it with SSL Full (strict): {}",
                    ctx.zone_state
                        .rules_detail
                        .clone()
                        .unwrap_or_else(|| plan::missing(ctx.zone, Capability::ConfigRules))
                ),
                _ => "waiting for Kubeify's SSL Full (strict) rule".into(),
            });
        } else if !view.delivered(state, host, |_| true).await? {
            proxied = false;
            waiting = Some("waiting for its certificate to reach the servers before turning Cloudflare's proxy on".into());
        }
    } else if ordered && !proxied && live {
        let trusted = view
            .delivered(state, host, |c| c.source != select::ORIGIN_CA)
            .await?;
        if !trusted || !client_auth_dropped(state, host).await? {
            proxied = true;
            waiting = Some("waiting for a Let's Encrypt certificate to reach the servers before turning Cloudflare's proxy off".into());
        }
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
    let stored = plan::stored_ids(&row.records);
    let sorted = plan::classify(&found, &stored, row.take_over);
    if !sorted.conflicts.is_empty() {
        let list: Vec<String> = sorted
            .conflicts
            .iter()
            .map(|r| format!("{} {}", r.record_type, r.content))
            .collect();
        let live_now =
            !sorted.ours.is_empty() && sorted.ours.iter().all(|r| r.proxied == Some(true));
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "conflict",
                detail: Some(&format!(
                    "{host} already has records Kubeify did not create ({}); take them over to let Kubeify manage the name",
                    list.join(", ")
                )),
                records: &plan::stored(&sorted.ours),
                proxied_live: live_now,
                conflicts: &plan::stored(&sorted.conflicts),
            },
        )
        .await?;
        return Ok(changed);
    }
    let desired = plan::records(want, proxied, sorted.others);
    if desired.is_empty() {
        // Never remove the last record because no address is known now.
        let changed = db::record_sync(
            &state.pool,
            host,
            &Synced {
                state: "error",
                detail: Some("no public address of a server is known for this name; set it in the server's routing settings (the current records stay)"),
                records: &plan::stored(&sorted.ours),
                proxied_live: live && !sorted.ours.is_empty(),
                conflicts: &json!([]),
            },
        )
        .await?;
        return Ok(changed);
    }
    let comment = plan::comment(want.kind);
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
            audit_changes(state, want, &applied).await;
            let changed = db::record_sync(
                &state.pool,
                host,
                &Synced {
                    state: "error",
                    detail: Some(&format!("Cloudflare refused a change: {e}")),
                    records: &plan::stored(&ours),
                    proxied_live: !ours.is_empty() && ours.iter().all(|o| o.proxied == Some(true)),
                    conflicts: &json!([]),
                },
            )
            .await?;
            return Ok(changed);
        }
    }
    audit_changes(state, want, &applied).await;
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

/// Audits record changes Kubeify made at Cloudflare (system).
async fn audit_changes(state: &AppState, want: &Want, applied: &[Value]) {
    if applied.is_empty() {
        return;
    }
    let r: Result<(), kubeify_db::DbError> = async {
        let mut conn = state.pool.acquire().await?;
        record_system(
            &mut conn,
            AuditEntry::new(
                "cloudflare.dns.sync",
                audit_target(want.org_id, &want.hostname),
            )
            .metadata(json!({"kind": want.kind.as_str(), "changes": applied})),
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
    /// certificate first), `conflict` (records Kubeify did not create:
    /// take them over), `missing_permission` (the token lacks a
    /// permission, named in `detail`), `error`.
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
    let z = zones.iter().find(|z| z.zone_id == n.zone_id);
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
        authenticated_origin_pulls: n.proxied_live
            && !n.hostname.starts_with("*.")
            && z.is_some_and(|z| z.aop == "on"),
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
    /// Authenticated Origin Pulls: `on`, `off`, `denied` (the token lacks
    /// Zone Settings Edit), `error`, `unknown`.
    pub authenticated_origin_pulls: String,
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
        authenticated_origin_pulls_detail: z.aop_detail.clone(),
        ssl_mode: z.ssl_mode.clone(),
        ssl_rules: z.rules_state.clone(),
        ssl_rules_detail: z.rules_detail.clone(),
        ssl_rule_hosts: rule_hosts(z).into_iter().collect(),
    }
}
