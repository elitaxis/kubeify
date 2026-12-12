//! Evidence that a name Kubeify does not manage is proxied by Cloudflare
//! (decision n77, review fix for Sol #13): it resolves only to
//! Cloudflare's addresses.
//!
//! The Cloudflare-only firewall's `auto` restricts a server's 80/443 only
//! when every name its edge answers is proxied. For a name whose record
//! Kubeify manages that is the record's state at Cloudflare; for any other
//! name it is this evidence, never the instance's *Behind Cloudflare*
//! setting (which only decides whose `X-Forwarded-For` the edges trust):
//! a DNS-only name kept by hand would otherwise lose its direct visitors.
//!
//! The `cloudflare_dns` leader looks the names up every
//! [`EVIDENCE_INTERVAL`] while the instance is behind Cloudflare (nothing
//! else reads the evidence), stores the result, and re-plans every server
//! when a name's evidence changes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use kubeify_core::Error as CoreError;
use kubeify_core::routing::model::{WwwRedirect, www_alias};
use kubeify_db::cloudflare_dns as db;
use time::OffsetDateTime;

use super::proxied::Proxied;
use crate::state::AppState;

/// A name's evidence is looked up again this often.
pub const EVIDENCE_INTERVAL: time::Duration = time::Duration::minutes(10);
/// Evidence older than this counts for nothing (lookups kept failing:
/// unknown, Sol S13).
pub const EVIDENCE_MAX_AGE: time::Duration = time::Duration::minutes(30);
/// Most lookups per pass (the rest wait for the next one).
const MAX_LOOKUPS: usize = 200;
/// Lookups at once.
const PARALLEL: usize = 16;

/// Whether addresses are evidence of Cloudflare's proxy: at least one, and
/// every one in Cloudflare's ranges.
#[must_use]
pub fn proxied_by(cf: &super::ranges::Ranges, resolved: &[IpAddr]) -> bool {
    !resolved.is_empty() && resolved.iter().all(|ip| cf.contains(ip))
}

/// Looks up the names that need evidence (served names Kubeify does not
/// manage, not sslip.io-style) and stores what they resolve to. Returns
/// whether some name's evidence changed (every server was re-planned).
///
/// # Errors
///
/// Database errors.
pub async fn refresh(state: &AppState) -> Result<bool, CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let settings = kubeify_db::routing::settings(&mut *conn).await?;
    let proxied = Proxied::load_all(&mut conn).await?;
    if !crate::routing::origin::behind_cloudflare(&settings, &proxied) {
        let gone = db::prune_evidence(&mut *conn, &[]).await?;
        return Ok(gone > 0);
    }
    let mut names: BTreeSet<String> = BTreeSet::new();
    for r in db::routed_names(&mut *conn).await? {
        if !r.database
            && let Some(a) = www_alias(&r.hostname, WwwRedirect::parse(&r.www_redirect))
        {
            names.insert(a);
        }
        names.insert(r.hostname);
    }
    names.extend(settings.panel_domain.iter().cloned());
    names.extend(settings.panel_domain_pending.iter().cloned());
    // The installer's `--host`: whether Cloudflare proxies it decides how
    // the exposure report lists it (and, served on 80/443, `auto`).
    names.extend(crate::routing::public_base_host(state));
    if settings.route_from_any_server {
        names.extend(settings.ingress_hostname.iter().cloned());
    }
    names.retain(|h| !proxied.managed(h) && !crate::routing::origin::sslip_name(&settings, h));
    let keep: Vec<String> = names.iter().cloned().collect();
    db::prune_evidence(&mut *conn, &keep).await?;
    let known: BTreeMap<String, OffsetDateTime> = db::list_evidence(&mut *conn)
        .await?
        .into_iter()
        .map(|e| {
            (
                e.hostname,
                e.failed_at.map_or(e.checked_at, |f| f.max(e.checked_at)),
            )
        })
        .collect();
    drop(conn);
    let now = OffsetDateTime::now_utc();
    let due: Vec<String> = names
        .into_iter()
        .filter(|h| known.get(h).is_none_or(|t| *t < now - EVIDENCE_INTERVAL))
        .take(MAX_LOOKUPS)
        .collect();
    if due.is_empty() {
        return Ok(false);
    }
    let cf = state.cloudflare_ranges.get();
    let mut changed = false;
    for chunk in due.chunks(PARALLEL) {
        let lookups = chunk.iter().map(|h| async move {
            let resolved =
                crate::routing::dns::resolve_checked(&crate::routing::dns::probe_name(h)).await;
            (h.clone(), resolved)
        });
        for (host, resolved) in futures::future::join_all(lookups).await {
            let Some(resolved) = resolved else {
                // Unknown: the last observation stays (and ages out).
                db::evidence_failed(&state.pool, &host).await?;
                continue;
            };
            let shown: Vec<String> = resolved.iter().map(ToString::to_string).collect();
            changed |=
                db::put_evidence(&state.pool, &host, proxied_by(&cf, &resolved), &shown).await?;
        }
    }
    if changed {
        crate::routing::kick_all(state);
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cloudflare_addresses_are_evidence() {
        let cf = super::super::ranges::Ranges::builtin();
        let edge: IpAddr = "104.16.0.1".parse().unwrap();
        let origin: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(proxied_by(&cf, &[edge]));
        assert!(!proxied_by(&cf, &[edge, origin]), "one direct address");
        assert!(!proxied_by(&cf, &[]), "nothing resolved");
    }

    /// Sol R2-11: only the resolver's "no such name" is an answer; any
    /// other failure is unknown.
    #[test]
    fn failed_lookups_are_unknown() {
        use crate::routing::dns::lookup_says_no_name;
        assert!(lookup_says_no_name(
            "failed to lookup address information: Name or service not known"
        ));
        assert!(lookup_says_no_name(
            "failed to lookup address information: No address associated with hostname"
        ));
        assert!(!lookup_says_no_name(
            "failed to lookup address information: Temporary failure in name resolution"
        ));
        assert!(!lookup_says_no_name(
            "failed to lookup address information: Name server failure"
        ));
    }
}
