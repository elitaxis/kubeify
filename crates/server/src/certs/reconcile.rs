//! The `certs` leader: issue what routed names need, renew, alert, and
//! keep every Traefik's certificate set current (convergence by revision),
//! plus the `cert.distribute` job that delivers one set.
//!
//! Convergence: per (server, Traefik) the desired set is the best usable
//! certificate of every name it routes. Its digest (IDs and fingerprints)
//! changes on issuance, renewal, upload, deletion and routing changes;
//! a change bumps `desired_revision`. While `applied_revision` lags and the
//! server is online, a `cert.distribute` job delivers the full set
//! (sealed); a server that comes back online is caught up on the next
//! pass. Confirmed sets are re-sent every 12 hours, which also restores
//! files an agent lost.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use kubeify_core::{OrgId, ServerId};
use kubeify_db::certs::{self as db, Certificate};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::{self as sdb, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use super::hosts::EdgeTarget;
use super::{acme, alerts, issue, select, unlinked};
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::state::AppState;

/// Confirmed sets are re-sent after this long.
pub const RESEND_AFTER: time::Duration = time::Duration::hours(12);
/// A failed delivery is retried after this long.
pub const RETRY_DELIVERY: time::Duration = time::Duration::seconds(30);

/// The leader loop: a pass every `certs.reconcile_interval` and on every
/// `kubeify_certs` notification.
pub async fn run(state: AppState, leadership: kubeify_db::Leadership) {
    let mut listener = match kubeify_db::pool::listener(&state.pool).await {
        Ok(mut l) => match l.listen(db::CHANNEL_CERTS).await {
            Ok(()) => Some(l),
            Err(e) => {
                tracing::warn!(error = %e, "certificate reconciler cannot LISTEN; polling only");
                None
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "certificate reconciler cannot LISTEN; polling only");
            None
        }
    };
    let mut tick = tokio::time::interval(state.config.certs.reconcile_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = leadership.lost() => return,
            _ = tick.tick() => {}
            n = async {
                match listener.as_mut() {
                    // A resync (`Ok(None)`) also runs a pass.
                    Some(l) => l.try_recv().await.map(|_| ()),
                    None => std::future::pending().await,
                }
            } => {
                if n.is_err() {
                    listener = None;
                }
                // Coalesce bursts of notifications.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if let Err(e) = pass(&state).await {
            tracing::warn!(error = %e, "certificate reconcile pass failed");
        }
    }
}

/// The certificate name a Traefik gets for `c` (stable per material).
#[must_use]
pub fn file_name(c: &Certificate) -> String {
    let fp = c
        .fingerprint_sha256
        .as_deref()
        .unwrap_or("0000000000000000");
    format!("{}-{}", c.id.simple(), &fp[..fp.len().min(12)])
}

/// Digest of a desired set.
#[must_use]
pub fn set_digest(certs: &[&Certificate]) -> String {
    digest_names(certs.iter().map(|c| file_name(c)).collect())
}

fn digest_names(mut parts: Vec<String>) -> String {
    parts.sort_unstable();
    hex::encode(Sha256::digest(parts.join(",").as_bytes()))
}

fn matches_revision(cmd: &pb::ApplyCertificates, expected: &str) -> bool {
    digest_names(cmd.certificates.iter().map(|c| c.name.clone()).collect()) == expected
}

/// `*.<instance wildcard base>` when the base is set and an instance DNS
/// provider or Cloudflare connection holds its zone (DNS-01 for the wildcard is possible).
pub async fn preview_base_wildcard(state: &AppState) -> Option<String> {
    let base = kubeify_db::routing::settings(&state.pool)
        .await
        .ok()?
        .preview_base_domain?;
    let wildcard = format!("*.{base}");
    let providers = acme::sources(state, None).await.ok()?;
    acme::pick_provider(&super::dns::challenge_name(&wildcard), &providers)?;
    Some(wildcard)
}

/// One reconcile pass.
pub async fn pass(state: &AppState) -> Result<(), kubeify_db::DbError> {
    let now = OffsetDateTime::now_utc();
    let eff = acme::effective(state).await.ok();
    let auto_issue = eff.as_ref().is_none_or(|e| e.auto_issue);
    let key_type = eff
        .as_ref()
        .map_or("ecdsa_p256", |e| e.key_type.as_str())
        .to_owned();
    let routed = db::list_routed_hosts(&state.pool).await?;
    // Names routed in provisioned clusters: issued and renewed like the
    // others; the Kubernetes renderer delivers them (TLS Secrets).
    let cluster_routed = db::list_cluster_routed_hosts(&state.pool).await?;
    // Names only a tailnet reaches (decision n94): the CA cannot fetch an
    // HTTP-01 answer from them, so they only ever use DNS-01.
    let private: HashSet<String> = {
        let names = kubeify_db::tailscale::names(&state.pool).await?;
        if !names.is_empty() {
            db::move_to_dns(&state.pool, &names).await?;
        }
        names.into_iter().collect()
    };
    let proxied = {
        let mut conn = state.pool.acquire().await?;
        crate::cloudflare::proxied::Proxied::load_all(&mut conn).await?
    };
    // And back once every name of them is public again, unless Cloudflare's
    // records need DNS-01 now (certificates on DNS-01 for another reason
    // are not among these).
    for (id, names) in db::moved_to_dns(&state.pool).await? {
        if names
            .iter()
            .any(|h| private.contains(h) || h.starts_with("*.") || proxied.needs_dns_challenge(h))
        {
            continue;
        }
        if db::back_from_dns(&state.pool, id).await? {
            tracing::info!(certificate = %id, "its names are public again: back to HTTP-01");
        }
    }
    let mut certs = db::list_all_certificates(&state.pool).await?;

    // 1. Names without a usable certificate or a pending order. Generated
    //    and preview names under the instance's wildcard base share one
    //    instance-owned `*.base` certificate when an instance DNS provider
    //    can validate it (no certificate per preview: Let's Encrypt's
    //    per-domain limits). Names Cloudflare proxies (or is about to)
    //    through a managed record get a Cloudflare Origin CA certificate
    //    instead (decision n78), for their own name or the managed
    //    wildcard covering them; Let's Encrypt only while that one is not
    //    coming (failing) or once the name leaves the proxy.
    let base_wildcard = preview_base_wildcard(state).await;
    let mut wanted: BTreeSet<(Option<OrgId>, String)> = BTreeSet::new();
    let mut origin_wanted: BTreeSet<(Option<OrgId>, String, Uuid)> = BTreeSet::new();
    let all_routed = routed
        .iter()
        .map(|r| (r.org_id, &r.hostname))
        .chain(cluster_routed.iter().map(|r| (r.org_id, &r.hostname)));
    for (org, hostname) in all_routed {
        if let Some(o) = proxied.origin_target(hostname) {
            // No row yet means we are about to order it below. ACME
            // fallback starts only after repeated Origin CA failures.
            let coming = {
                let mut origins = select::origin_for(&o.1, o.0, &certs).peekable();
                origins.peek().is_none()
                    || origins.any(|c| select::usable(c, now) || c.failures < ORIGIN_FALLBACK_AFTER)
            };
            origin_wanted.insert(o);
            if coming {
                continue;
            }
        }
        match &base_wildcard {
            Some(w) if select::covers(w, hostname) => {
                wanted.insert((None, w.clone()));
            }
            _ => {
                wanted.insert((org, hostname.clone()));
            }
        }
    }
    // The page of names nothing is linked to (n92) uses the same wildcard.
    unlinked::verify_in_background(state);
    let pages = unlinked::Unlinked::load(state).await?;
    if let Some(w) = base_wildcard.as_ref().filter(|w| pages.needs(w)) {
        wanted.insert((None, w.clone()));
    }
    // Let's Encrypt is needed where nothing usable serves the name as it
    // will be served: a name leaving the proxy needs a publicly trusted
    // certificate even while its Origin CA one still works.
    let acme_proxy = |host: &str| {
        let p = proxied.cert_proxy(host);
        if p.allow_origin && !p.prefer_origin && proxied.live(host) {
            select::Proxy::default()
        } else {
            p
        }
    };
    // A manual ACME certificate that failed and serves nothing does not
    // hold the name back: an automatic one is ordered next to it (it may
    // never succeed, DS 5 R3 #1). A failed automatic one is retried itself.
    let missing = |certs: &[Certificate]| -> Vec<(Option<OrgId>, String)> {
        wanted
            .iter()
            .filter(|(org, host)| {
                select::best_for_with(host, *org, certs, now, acme_proxy(host)).is_none()
                    && !select::acme_for(host, *org, certs)
                        .any(|c| c.auto || c.issue_state != "failed")
            })
            .cloned()
            .collect()
    };
    let origin_missing = |certs: &[Certificate]| -> Vec<(Option<OrgId>, String, Uuid)> {
        origin_wanted
            .iter()
            .filter(|(org, name, _)| select::origin_for(name, *org, certs).next().is_none())
            .cloned()
            .collect()
    };
    if (auto_issue && !missing(&certs).is_empty()) || !origin_missing(&certs).is_empty() {
        // Passes can overlap (a leader change: `kubeify_db::leader`). Order
        // under a lock and decide again from the certificates as they are
        // now, so no name is ordered twice.
        let mut tx = state.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.certs.order'))")
            .execute(&mut *tx)
            .await?;
        certs = db::list_all_certificates(&mut *tx).await?;
        let acme_now = if auto_issue {
            missing(&certs)
        } else {
            Vec::new()
        };
        for (org, host) in acme_now {
            let id = Uuid::now_v7();
            // Until cutover, the name may be absent or point at the old
            // origin. Only DNS-01 can validate it reliably.
            let dns_challenge = host.starts_with("*.")
                || proxied.needs_dns_challenge(&host)
                || private.contains(&host);
            let c = db::insert_certificate(
                &mut tx,
                &db::NewCertificate {
                    id,
                    org_id: org,
                    source: "acme",
                    name: &host,
                    domains: std::slice::from_ref(&host),
                    auto: true,
                    challenge: Some(if dns_challenge { "dns-01" } else { "http-01" }),
                    dns_provider_id: None,
                    key_type: &key_type,
                    created_by: None,
                },
            )
            .await?;
            // Only because of n94: back to HTTP-01 when the name is public.
            if private.contains(&host)
                && !host.starts_with("*.")
                && !proxied.needs_dns_challenge(&host)
            {
                db::dns_for_tailscale(&mut *tx, c.id).await?;
            }
            // Queued below (step 2), once its routing is confirmed.
            tracing::info!(hostname = %host, "ordering a certificate for a routed name");
            certs.push(c);
        }
        for (org, name, connection) in origin_missing(&certs) {
            let c = db::insert_certificate(
                &mut tx,
                &db::NewCertificate {
                    id: Uuid::now_v7(),
                    org_id: org,
                    source: select::ORIGIN_CA,
                    name: &name,
                    domains: std::slice::from_ref(&name),
                    auto: true,
                    challenge: None,
                    dns_provider_id: Some(connection),
                    key_type: &key_type,
                    created_by: None,
                },
            )
            .await?;
            tracing::info!(hostname = %name, "requesting a Cloudflare Origin CA certificate for a proxied name");
            certs.push(c);
        }
        tx.commit().await?;
    }

    // 2. Due issuance and renewals; unused automatic certificates go.
    let serving: HashSet<String> = db::serving_origin_ids(&state.pool)
        .await?
        .into_iter()
        .collect();
    for c in &mut certs {
        if c.source == select::ORIGIN_CA {
            origin_step(state, c, &origin_wanted, &serving, now).await?;
            continue;
        }
        if c.source != "acme" {
            continue;
        }
        let needed = !c.auto
            || wanted.iter().any(|(org, h)| {
                select::same_owner(c, *org) && c.domains.iter().any(|d| select::covers(d, h))
            });
        // Routing can wake this leader before the DNS leader discovers
        // the name. HTTP-01 cannot validate a name that does not yet
        // point here. Replan only automatic orders without material.
        if needed
            && c.auto
            && c.chain_pem.is_none()
            && c.challenge.as_deref() == Some("http-01")
            && c.domains.iter().any(|h| proxied.needs_dns_challenge(h))
            && c.issue_state != "issuing"
        {
            if !db::use_dns_challenge(&state.pool, c.id).await? {
                continue;
            }
            let Some(updated) = db::get_certificate(&state.pool, c.id).await? else {
                continue;
            };
            *c = updated;
        }
        // And back (live test 2026-12-12): an order moved to DNS-01 while
        // its name was unpublished goes back to HTTP-01 once every name is
        // published DNS only (DNS-01 was only ever the way around the
        // missing record), with the old challenge's error cleared.
        if needed
            && c.auto
            && c.chain_pem.is_none()
            && c.challenge.as_deref() == Some("dns-01")
            && c.issue_state != "issuing"
            && c.domains.iter().all(|h| {
                !h.starts_with("*.")
                    && !private.contains(h)
                    && !proxied.unpublished(h)
                    && proxied.entry(h).is_some_and(|e| e.published && !e.wanted)
            })
            && db::use_http_challenge(&state.pool, c.id).await?
            && let Some(updated) = db::get_certificate(&state.pool, c.id).await?
        {
            tracing::info!(certificate = %c.id, "its names are published again: back to HTTP-01");
            *c = updated;
        }
        let due_retry = c.next_attempt_at.is_none_or(|t| t <= now);
        let stale = c.issue_state == "issuing"
            && c.issue_started_at
                .is_some_and(|t| t < now - time::Duration::seconds(issue::STALE_CLAIM_SECS));
        if !needed {
            let unusable = !select::usable(c, now);
            let past_renewal = c.renew_after.is_some_and(|t| t <= now);
            if c.issue_state != "issuing" && (unusable || past_renewal) {
                db::delete_certificate(&state.pool, c.id).await?;
                tracing::info!(certificate = %c.id, "removed an unused automatic certificate");
            }
            continue;
        }
        let first = c.chain_pem.is_none() && c.issue_state != "issuing" && due_retry;
        let renew = c.chain_pem.is_some()
            && c.renew_after.is_some_and(|t| t <= now)
            && c.issue_state != "issuing"
            && due_retry;
        // A name routed moments ago: wait until its server's edge router
        // serves the routing (HTTP-01 challenge route included), or the
        // CA's validation fails and the order backs off for 10 minutes.
        // Routing wakes this loop when the agent confirms.
        if (first || renew)
            && !stale
            && let Some(reason) = issue::route_pending(state, c).await?
        {
            if db::note_waiting(&state.pool, c.id, &reason).await? {
                tracing::info!(certificate = %c.id, reason = %reason, "certificate order waits for routing");
            }
            continue;
        }
        if first || renew || stale {
            let mut tx = state.pool.begin().await?;
            issue::enqueue(&state.queue, &mut tx, c, false).await?;
            tx.commit().await?;
        }
    }
    let certs = db::list_all_certificates(&state.pool).await?;

    // 3. Desired set per (server, Traefik).
    let existing = db::list_distributions(&state.pool).await?;
    let servers = sdb::list_servers(&state.pool, false).await?;
    let mut hosts = unlinked::Servers::default();
    for s in &servers {
        if let Some(org) = s.dedicated_org_id {
            hosts.dedicated.insert(s.id, org);
        }
    }
    for d in &existing {
        let held = hosts.held.entry(d.server_id).or_default();
        held.extend(d.certificate_ids.iter().copied());
    }
    let mut desired: BTreeMap<(ServerId, String), Vec<&Certificate>> = BTreeMap::new();
    for r in &routed {
        let entry = desired.entry((r.server_id, r.target.clone())).or_default();
        if let Some(c) = select::best_for_with(
            &r.hostname,
            r.org_id,
            &certs,
            now,
            proxied.cert_proxy(&r.hostname),
        )
        .or_else(|| pages.stand_in(&r.hostname, r.server_id, &hosts, now))
            && !entry.iter().any(|x| x.id == c.id)
        {
            entry.push(c);
        }
    }
    let missing = pages.add_to(&mut desired, &certs, base_wildcard.as_deref(), &hosts, now);
    pages
        .issue(state, missing, &desired, auto_issue, &key_type, now)
        .await?;
    for d in &existing {
        desired.entry((d.server_id, d.target.clone())).or_default();
    }
    let online: HashSet<ServerId> = servers
        .iter()
        .filter(|s| s.status == ServerStatus::Online)
        .map(|s| s.id)
        .collect();
    let mut in_use: HashSet<Uuid> = HashSet::new();
    for r in &cluster_routed {
        if let Some(c) = select::best_for(&r.hostname, r.org_id, &certs, now) {
            in_use.insert(c.id);
        }
    }
    for ((server, target), set) in &desired {
        in_use.extend(set.iter().map(|c| c.id));
        if !servers.iter().any(|s| s.id == *server) {
            continue;
        }
        let ids: Vec<Uuid> = set.iter().map(|c| c.id).collect();
        let mut conn = state.pool.acquire().await?;
        let origin_ids: Vec<String> = set
            .iter()
            .filter_map(|c| c.cloudflare_cert_id.clone())
            .collect();
        let d = db::set_desired(
            &mut conn,
            *server,
            target,
            &set_digest(set),
            &ids,
            &origin_ids,
        )
        .await?;
        drop(conn);
        if !online.contains(server) {
            continue;
        }
        let behind = d.applied_revision < d.desired_revision;
        let resend = !behind && d.applied_at.is_some_and(|t| t < now - RESEND_AFTER);
        let retry_ok = d
            .last_attempt_at
            .is_none_or(|t| t < now - RETRY_DELIVERY || d.last_error.is_none());
        if (behind && retry_ok) || resend {
            let attempt = d.last_attempt_at.map_or(0, |t| t.unix_timestamp_nanos());
            let key = if resend {
                format!(
                    "cert.distribute:{server}:{target}:{}:resend:{}",
                    d.desired_revision,
                    now.unix_timestamp() / RESEND_AFTER.whole_seconds()
                )
            } else {
                format!(
                    "cert.distribute:{server}:{target}:{}:{attempt}",
                    d.desired_revision
                )
            };
            state
                .queue
                .enqueue(
                    &DistributeJob {
                        server_id: *server,
                        target: target.clone(),
                        revision: d.desired_revision,
                    },
                    EnqueueOptions::new()
                        .idempotency_key(key)
                        .fairness_key(format!("server:{server}")),
                )
                .await?;
        }
    }

    // 4. Public databases: renewal of their certificates without a deploy,
    //    and the public certificates of their domains (`database.tls`).
    if let Err(e) = crate::ops::database_tls::pass(state, &certs, now).await {
        tracing::warn!(error = %e, "queueing database certificate checks");
    }

    // 5. Alerts, housekeeping.
    retire_origins(state).await?;
    alerts::check(state, &certs, &in_use, now).await;
    db::purge_http_challenges(&state.pool).await?;
    if let Err(e) = acme::sweep_dns_records(state).await {
        tracing::warn!(error = %e, "sweeping leftover DNS-01 records");
    }
    Ok(())
}

/// Renewals keep the local certificate UUID, so compare remote serials
/// after planning the desired sets. The reset must not forget an ID
/// between the read and the provider call.
async fn retire_origins(state: &AppState) -> Result<(), kubeify_db::DbError> {
    if db::origin_revocations(&state.pool).await?.is_empty() {
        return Ok(());
    }
    let fence = kubeify_db::cloudflare_dns::WriterFence::acquire(&state.pool).await?;
    let pending = db::origin_revocations(&state.pool).await?;
    let serving: HashSet<String> = db::serving_origin_ids(&state.pool)
        .await?
        .into_iter()
        .collect();
    for (id, connection) in pending {
        if serving.contains(&id) {
            continue;
        }
        match crate::cloudflare::origin_ca::revoke(
            state,
            connection,
            &id,
            "retired (replaced by a renewed certificate, or its certificate went), and no server serves it any more",
        )
        .await
        {
            Ok(()) => db::finish_origin_revocation(&state.pool, &id).await?,
            Err(e) => {
                tracing::warn!(serial = %id, error = %e, "cannot revoke a retired Origin CA certificate; trying again later")
            }
        }
    }
    fence.release().await;
    Ok(())
}

/// An Origin CA certificate whose first issuance failed this often lets
/// the name get a Let's Encrypt certificate meanwhile.
pub const ORIGIN_FALLBACK_AFTER: i32 = 2;

/// Issuance, renewal and removal of one Origin CA certificate: issued and
/// renewed while some proxied name needs it; once none does and no
/// Traefik holds it any more, revoked at Cloudflare and deleted.
async fn origin_step(
    state: &AppState,
    c: &Certificate,
    wanted: &BTreeSet<(Option<OrgId>, String, Uuid)>,
    serving: &HashSet<String>,
    now: OffsetDateTime,
) -> Result<(), kubeify_db::DbError> {
    let needed = !c.auto
        || wanted.iter().any(|(org, name, _)| {
            *org == c.org_id && c.domains.iter().any(|d| d.eq_ignore_ascii_case(name))
        });
    if !needed {
        if c.issue_state == "issuing"
            || c.cloudflare_cert_id
                .as_ref()
                .is_some_and(|id| serving.contains(id))
        {
            return Ok(());
        }
        let fence = kubeify_db::cloudflare_dns::WriterFence::acquire(&state.pool).await?;
        let mut tx = state.pool.begin().await?;
        db::lock_certificate(&mut tx, c.id).await?;
        if let Some(current) = db::get_certificate(&mut *tx, c.id).await?
            && current.issue_state != "issuing"
            && current.cloudflare_cert_id == c.cloudflare_cert_id
        {
            // A failed revocation leaves the row for another pass.
            if let (Some(connection), Some(id)) =
                (current.dns_provider_id, &current.cloudflare_cert_id)
                && let Err(e) = crate::cloudflare::origin_ca::revoke(
                    state,
                    connection,
                    id,
                    "no proxied name needs it any more, and no server serves it",
                )
                .await
            {
                tracing::warn!(certificate = %c.id, error = %e, "cannot revoke an unused Origin CA certificate; trying again later");
            } else {
                db::delete_certificate(&mut *tx, c.id).await?;
                tracing::info!(certificate = %c.id, "removed an unused Origin CA certificate");
            }
        }
        tx.commit().await?;
        fence.release().await;
        return Ok(());
    }
    let due_retry = c.next_attempt_at.is_none_or(|t| t <= now);
    let stale = c.issue_state == "issuing"
        && c.issue_started_at
            .is_some_and(|t| t < now - time::Duration::seconds(issue::STALE_CLAIM_SECS));
    let first = c.chain_pem.is_none() && c.issue_state != "issuing" && due_retry;
    let renew = c.chain_pem.is_some()
        && c.renew_after.is_some_and(|t| t <= now)
        && c.issue_state != "issuing"
        && due_retry;
    if first || renew || stale {
        let mut tx = state.pool.begin().await?;
        issue::enqueue(&state.queue, &mut tx, c, false).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Deliver one Traefik's certificate set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributeJob {
    /// Server.
    pub server_id: ServerId,
    /// `edge` / `control_plane`.
    pub target: String,
    /// Revision to deliver.
    pub revision: i64,
}

impl Job for DistributeJob {
    const KIND: &'static str = "cert.distribute";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Handler for [`DistributeJob`].
#[derive(Debug, Clone)]
pub struct DistributeHandler {
    /// State.
    pub state: AppState,
}

/// Hosts of the ACME directories whose certificates browsers trust.
/// Staging and private directories are not among them.
const PUBLIC_CAS: [&str; 4] = [
    "acme-v02.api.letsencrypt.org",
    "acme.zerossl.com",
    "dv.acme-v02.api.pki.goog",
    "acme.ssl.com",
];

/// Whether browsers trust what the CA at `directory` issues.
#[must_use]
pub fn public_ca(directory: &str) -> bool {
    url::Url::parse(directory).is_ok_and(|u| {
        u.scheme() == "https" && u.host_str().is_some_and(|h| PUBLIC_CAS.contains(&h))
    })
}

/// Builds the sealed command for a set (decrypts every key).
pub async fn build_command(
    state: &AppState,
    target: EdgeTarget,
    revision: i64,
    ids: &[Uuid],
) -> Result<pb::ApplyCertificates, String> {
    let public: HashSet<Uuid> = db::acme_account_directories(&state.pool)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|(_, url)| public_ca(url))
        .map(|(id, _)| id)
        .collect();
    let mut certificates = Vec::with_capacity(ids.len());
    for id in ids {
        let Some(c) = db::get_certificate(&state.pool, *id)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        let (Some(chain), Some(key_ct)) = (&c.chain_pem, &c.key_ciphertext) else {
            continue;
        };
        let key = state
            .keyring
            .decrypt(&acme::key_context(c.org_id, c.id), key_ct)
            .await
            .map_err(|e| e.to_string())?;
        certificates.push(pb::TlsCertificate {
            name: file_name(&c),
            chain_pem: chain.as_bytes().to_vec(),
            key_pem: key.expose().to_vec(),
            domains: select::served_names(&c).to_vec(),
            not_after: c.not_after.map(crate::agents::commands::proto_time),
            fingerprint_sha256: c
                .fingerprint_sha256
                .as_deref()
                .and_then(|f| hex::decode(f).ok())
                .unwrap_or_default(),
            browser_trusted: c.source == "acme"
                && c.acme_account_id.is_some_and(|a| public.contains(&a)),
        });
    }
    Ok(pb::ApplyCertificates {
        target: match target {
            EdgeTarget::Edge => pb::TlsTarget::Edge,
            EdgeTarget::ControlPlane => pb::TlsTarget::ControlPlane,
        }
        .into(),
        revision: u64::try_from(revision).unwrap_or(0),
        certificates,
    })
}

impl JobHandler for DistributeHandler {
    type Job = DistributeJob;

    async fn handle(&self, job: DistributeJob, _ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let retry = |e: &dyn std::fmt::Display| JobError::retryable(e.to_string());
        let Some(target) = EdgeTarget::parse(&job.target) else {
            return Err(JobError::permanent("unknown TLS target"));
        };
        let Some(d) = db::get_distribution(&state.pool, job.server_id, &job.target)
            .await
            .map_err(|e| retry(&e))?
        else {
            return Ok(());
        };
        // Superseded by a newer revision: that one has its own job.
        if d.desired_revision != job.revision {
            return Ok(());
        }
        db::record_attempt(&state.pool, job.server_id, &job.target, None)
            .await
            .map_err(|e| retry(&e))?;
        let Some(hub) = state.agents.clone() else {
            return Err(JobError::permanent(
                "Server connections are turned off. Ask a Kubeify admin to enable them.",
            ));
        };
        let cmd = build_command(state, target, d.desired_revision, &d.certificate_ids)
            .await
            .map_err(|e| retry(&e))?;
        // A renewal can change the material behind an ID while a job
        // waits. Only the next revision tracks delivery of that serial.
        if !matches_revision(&cmd, &d.desired_set) {
            return Ok(());
        }
        let outcome = hub
            .run(
                job.server_id,
                &AgentCommand::ApplyCertificates(Box::new(cmd)),
                &DispatchOptions {
                    deliver_within: Duration::from_secs(60),
                    timeout: Some(Duration::from_secs(120)),
                    idempotency_key: Some(format!(
                        "certs:{}:{}:{}:{}",
                        job.server_id,
                        job.target,
                        job.revision,
                        OffsetDateTime::now_utc().unix_timestamp_nanos()
                    )),
                    requested_by: "system:certs".to_owned(),
                },
            )
            .await;
        let (server_id, target_name) = (job.server_id, job.target.clone());
        let fail = |msg: String| async move {
            let _ = db::record_attempt(&state.pool, server_id, &target_name, Some(&msg)).await;
            Err(JobError::retryable(msg))
        };
        match outcome {
            Ok(o) => match o.output {
                Some(CommandOutput::CertificatesApplied(out))
                    if i64::try_from(out.revision).unwrap_or(0) >= job.revision =>
                {
                    db::mark_applied(&state.pool, job.server_id, &job.target, job.revision)
                        .await
                        .map_err(|e| retry(&e))?;
                    Ok(())
                }
                _ => {
                    fail(
                        o.error_message
                            .or(o.error_code)
                            .unwrap_or_else(|| format!("delivery ended {:?}", o.state)),
                    )
                    .await
                }
            },
            Err(e) => fail(e.to_string()).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_queued_revision_cannot_deliver_renewed_material_or_a_partial_set() {
        let mut c = super::select::tests_support::cert("origin_ca", &["a.example.com"], 30);
        let expected = set_digest(&[&c]);
        let mut cmd = pb::ApplyCertificates::default();
        assert!(!matches_revision(&cmd, &expected));
        cmd.certificates.push(pb::TlsCertificate {
            name: file_name(&c),
            ..Default::default()
        });
        assert!(matches_revision(&cmd, &expected));
        c.fingerprint_sha256 = Some("ab0123456789".into());
        cmd.certificates[0].name = file_name(&c);
        assert!(!matches_revision(&cmd, &expected));
    }

    #[test]
    fn staging_and_private_cas_are_not_public() {
        assert!(public_ca(crate::config::DEFAULT_ACME_DIRECTORY));
        assert!(public_ca("https://acme.zerossl.com/v2/DV90"));
        for no in [
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            "https://pebble:14000/dir",
            "http://acme-v02.api.letsencrypt.org/directory",
        ] {
            assert!(!public_ca(no), "{no}");
        }
    }

    #[test]
    fn digests_follow_material() {
        let mut a = super::select::tests_support::cert("acme", &["a.example.com"], 30);
        let b = super::select::tests_support::cert("acme", &["b.example.com"], 30);
        let d1 = set_digest(&[&a, &b]);
        assert_eq!(d1, set_digest(&[&b, &a]), "order-independent");
        a.fingerprint_sha256 = Some("ffffffffffffffffffff".into());
        assert_ne!(d1, set_digest(&[&a, &b]), "renewal changes the set");
        assert_eq!(set_digest(&[]), set_digest(&[]));
        assert!(file_name(&a).ends_with("-ffffffffffff"));
        assert!(kubeify_agent_name_ok(&file_name(&a)));
    }

    fn kubeify_agent_name_ok(n: &str) -> bool {
        (1..=80).contains(&n.len())
            && n.bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
    }
}
