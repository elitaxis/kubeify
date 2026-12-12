//! Which names Cloudflare proxies, from the records Kubeify manages
//! (decision n78): the one view routing (origin protection, n77) and
//! certificates (Origin CA or Let's Encrypt) read.
//!
//! A name is *live* when its managed record is proxied at Cloudflare right
//! now (last sync, or observed for a released name), *wanted* when Kubeify
//! means it to be. A wildcard row (`*.base`) covers the names one label
//! under its base. A name Kubeify does not manage is proxied only on
//! evidence (it resolves only to Cloudflare, [`super::evidence`]).

use std::collections::BTreeMap;

use kubeify_db::DbError;
use kubeify_db::cloudflare_dns::{self as db, DnsName, ZoneState};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::certs::select::{Proxy, covers};

/// What Kubeify knows about one managed name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Proxied at Cloudflare now.
    pub live: bool,
    /// Meant to be proxied.
    pub wanted: bool,
    /// `origin_ca` or `acme`.
    pub cert_mode: String,
    /// Sync state.
    pub state: String,
    /// The zone.
    pub zone_id: String,
    /// The row's owner (None: instance).
    pub org_id: Option<kubeify_core::OrgId>,
    /// The connection managing it.
    pub connection_id: uuid::Uuid,
    /// Records exist at Cloudflare (a name meant to be proxied is not
    /// published until its origin is ready, decision n78).
    pub published: bool,
    /// A proxied record may still point at the previous origin while
    /// Kubeify prepares its own edge for a takeover.
    pub pending_orange: bool,
    /// Kubeify's last look at Cloudflare found nothing at the name it does
    /// not own (so "not published" is an observation, not a guess).
    pub authority: bool,
    /// The records at the name Kubeify did not create, when it has none
    /// of its own there (`A 192.0.2.80`, `CNAME example.ghost.io`).
    pub foreign: Vec<(String, String)>,
}

/// One connection's Authenticated Origin Pulls in a zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneAop {
    /// Global AOP (`tls_client_auth`, Cloudflare's shared certificate) is on.
    pub global_on: bool,
    /// Kubeify's own CA bundle for the zone (per-hostname AOP).
    pub own_ca: Option<String>,
    /// Per-hostname associations: host → status.
    pub hosts: BTreeMap<String, String>,
}

/// A CA the edges trust for a name's client certificate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum AopCa {
    /// Kubeify's own (PEM bundle).
    Own(String),
    /// Cloudflare's shared origin-pull CA.
    Shared,
}

/// The managed names, by host name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proxied {
    names: BTreeMap<String, Entry>,
    /// Authenticated Origin Pulls per (zone, connection).
    aop: BTreeMap<(String, Uuid), ZoneAop>,
    /// Evidence for names Kubeify does not manage (proxied or not).
    evidence: BTreeMap<String, bool>,
    /// What those names resolved to (fresh observations only).
    resolved: BTreeMap<String, Vec<String>>,
    /// Zones (with their connection) read recently as active and not
    /// paused (Sol H2): only there do proxied records protect a name.
    zones_active: std::collections::BTreeSet<(String, Uuid)>,
}

impl Proxied {
    /// From stored rows.
    #[must_use]
    pub fn from_rows(rows: &[DnsName]) -> Self {
        Self {
            names: rows
                .iter()
                .map(|r| {
                    (
                        r.hostname.clone(),
                        Entry {
                            live: r.proxied_live,
                            wanted: r.proxied,
                            cert_mode: r.cert_mode.clone(),
                            state: r.state.clone(),
                            zone_id: r.zone_id.clone(),
                            org_id: r.org_id,
                            connection_id: r.connection_id,
                            published: r.records.as_array().is_some_and(|a| !a.is_empty()),
                            pending_orange: r.authority
                                && r.proxied
                                && !r.proxied_live
                                && r.state == "waiting"
                                && r.records.as_array().is_some_and(|records| {
                                    records.iter().any(|rec| rec["proxied"] == true)
                                }),
                            authority: r.authority,
                            foreign: if r.records.as_array().is_some_and(|a| !a.is_empty()) {
                                Vec::new()
                            } else {
                                r.conflicts
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|c| {
                                                Some((
                                                    c["type"].as_str()?.to_owned(),
                                                    c["content"].as_str()?.to_owned(),
                                                ))
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default()
                            },
                        },
                    )
                })
                .collect(),
            aop: BTreeMap::new(),
            evidence: BTreeMap::new(),
            resolved: BTreeMap::new(),
            zones_active: std::collections::BTreeSet::new(),
        }
    }

    /// With the zones' Authenticated Origin Pulls, and which zones were
    /// read recently (within [`super::evidence::EVIDENCE_MAX_AGE`]) as
    /// active and not paused.
    #[must_use]
    pub fn with_zones(mut self, zones: &[ZoneState]) -> Self {
        let oldest = time::OffsetDateTime::now_utc() - super::evidence::EVIDENCE_MAX_AGE;
        self.zones_active = zones
            .iter()
            .filter(|z| {
                z.zone_status.as_deref() == Some("active")
                    && z.zone_status_at.is_some_and(|t| t >= oldest)
            })
            .map(|z| (z.zone_id.clone(), z.connection_id))
            .collect();
        self.aop = zones
            .iter()
            .map(|z| {
                (
                    (z.zone_id.clone(), z.connection_id),
                    ZoneAop {
                        global_on: z.aop == "on",
                        own_ca: z.aop_ca.clone(),
                        hosts: super::aop::host_states(z)
                            .into_iter()
                            .map(|(h, (_, st))| (h, st))
                            .collect(),
                    },
                )
            })
            .collect();
        self
    }

    /// With the evidence for names Kubeify does not manage (`(host,
    /// proxied, observed at)`): an observation older than
    /// [`super::evidence::EVIDENCE_MAX_AGE`] counts for nothing (Sol S13).
    #[must_use]
    pub fn with_evidence(
        mut self,
        e: impl IntoIterator<Item = (String, bool, time::OffsetDateTime)>,
    ) -> Self {
        let oldest = time::OffsetDateTime::now_utc() - super::evidence::EVIDENCE_MAX_AGE;
        self.evidence = e
            .into_iter()
            .map(|(h, p, at)| (h, p && at >= oldest))
            .collect();
        self
    }

    /// With what names Kubeify does not manage resolved to (`(host,
    /// addresses, observed at)`; stale observations count for nothing).
    #[must_use]
    pub fn with_resolved(
        mut self,
        r: impl IntoIterator<Item = (String, Vec<String>, time::OffsetDateTime)>,
    ) -> Self {
        let oldest = time::OffsetDateTime::now_utc() - super::evidence::EVIDENCE_MAX_AGE;
        self.resolved = r
            .into_iter()
            .filter(|(_, a, at)| *at >= oldest && !a.is_empty())
            .map(|(h, a, _)| (h, a))
            .collect();
        self
    }

    /// What `host`'s DNS shows when Kubeify knows it does not point at this
    /// server (`here`: its addresses): records Kubeify did not create
    /// (none of its own there), or what an unmanaged name resolved to.
    /// Empty: it shows this server's address, or nothing is known (screen
    /// tour 2026-12-12: such names were said to show this server's
    /// address).
    #[must_use]
    pub fn dns_elsewhere(&self, host: &str, here: &[String]) -> Vec<String> {
        let shown: Vec<(String, String)> = match self.entry(host) {
            Some(e) => e.foreign.clone(),
            None => self
                .resolved
                .get(&host.trim_end_matches('.').to_ascii_lowercase())
                .map(|a| {
                    a.iter()
                        .map(|ip| {
                            let t = if ip.contains(':') { "AAAA" } else { "A" };
                            (t.to_owned(), ip.clone())
                        })
                        .collect()
                })
                .unwrap_or_default(),
        };
        if shown.is_empty() || shown.iter().any(|(_, c)| here.contains(c)) {
            return Vec::new();
        }
        shown.into_iter().map(|(t, c)| format!("{t} {c}")).collect()
    }

    /// Reads the managed names.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn load<'e>(e: impl PgExecutor<'e>) -> Result<Self, DbError> {
        Ok(Self::from_rows(&db::list_names(e).await?))
    }

    /// Whether `host` counts as proxied for origin protection (the
    /// firewall's `auto`, the exposure report): a managed name whose record
    /// is proxied now in a zone read recently as active and not paused
    /// (Sol H2: a paused zone serves the records DNS only; stale evidence
    /// counts for nothing; needs [`Self::with_zones`]), or that is meant to be and that
    /// Kubeify saw unpublished at Cloudflare (no record reveals an
    /// address; a name not looked at yet is unknown, Sol S13); any other
    /// name on fresh evidence.
    #[must_use]
    pub fn counts_proxied(&self, host: &str) -> bool {
        match self.entry(host) {
            Some(e) => {
                (e.live
                    && self
                        .zones_active
                        .contains(&(e.zone_id.clone(), e.connection_id)))
                    || (e.wanted
                        && !e.published
                        && e.authority
                        && matches!(e.state.as_str(), "waiting" | "blocked"))
            }
            None => self
                .evidence
                .get(&host.trim_end_matches('.').to_ascii_lowercase())
                .copied()
                .unwrap_or(false),
        }
    }

    /// Whether a managed name is meant to be proxied and has no record yet
    /// (its certificate cannot use HTTP-01: DNS-01 through the
    /// connection).
    #[must_use]
    pub fn unpublished(&self, host: &str) -> bool {
        self.entry(host)
            .is_some_and(|e| e.wanted && !e.published && e.state != "released")
    }

    /// During a takeover the previous owner's record can still serve
    /// HTTP while Kubeify waits for a certificate before repointing it.
    /// Use DNS validation without treating that record as unpublished
    /// for the firewall or the exposure report.
    #[must_use]
    pub fn needs_dns_challenge(&self, host: &str) -> bool {
        self.unpublished(host)
            || self.entry(host).is_some_and(|e| {
                e.wanted
                    && !e.live
                    && e.authority
                    && matches!(e.state.as_str(), "waiting" | "blocked")
            })
    }

    /// Reads the managed names and the zones with Authenticated Origin
    /// Pulls on.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn load_all(conn: &mut sqlx::PgConnection) -> Result<Self, DbError> {
        let names = db::list_names(&mut *conn).await?;
        let zones = db::list_zone_states(&mut *conn).await?;
        let evidence = db::list_evidence(&mut *conn).await?;
        let resolved: Vec<(String, Vec<String>, time::OffsetDateTime)> = evidence
            .iter()
            .map(|e| (e.hostname.clone(), e.resolved.clone(), e.checked_at))
            .collect();
        Ok(Self::from_rows(&names)
            .with_zones(&zones)
            .with_evidence(
                evidence
                    .into_iter()
                    .map(|e| (e.hostname, e.proxied, e.checked_at)),
            )
            .with_resolved(resolved))
    }

    /// The CAs the edges must trust for `host`'s client certificate (empty:
    /// require none). Only exact names Cloudflare proxies through a record
    /// Kubeify manages (and means to keep proxied): Kubeify's own CA once
    /// the name's per-hostname association is active; its own and
    /// Cloudflare's shared CA while the association is being deployed, or
    /// when the name carries customer domains (`customers`: which
    /// certificate their requests present is not documented); the shared
    /// CA alone when Kubeify's own certificate is not in use there and
    /// global AOP is on; none while someone else's per-hostname
    /// association is in place ([`Self::trust_conflict`]).
    #[must_use]
    pub fn client_auth_cas(&self, host: &str, customers: bool) -> Vec<AopCa> {
        if host.starts_with("*.") {
            return Vec::new();
        }
        let Some(e) = self.entry(host) else {
            return Vec::new();
        };
        if !(e.live && e.wanted) || matches!(e.state.as_str(), "conflict" | "released") {
            return Vec::new();
        }
        let Some(z) = self.aop.get(&(e.zone_id.clone(), e.connection_id)) else {
            return Vec::new();
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let own = z.own_ca.clone().map(AopCa::Own);
        match (z.hosts.get(&host).map(String::as_str), own) {
            // Someone else's association (Sol H4): Cloudflare presents its
            // certificate for the name, which the edges cannot know; they
            // require none (the name shows a trust conflict). Likewise when
            // Kubeify cannot read the association at all (Sol r4 H4: unknown
            // never breaks a live site; the name shows "origin pull
            // unverified"), or has not read it recently enough (Sol r5 H4).
            (Some(super::aop::FOREIGN | super::aop::UNVERIFIED | super::aop::UNREAD), _) => {
                Vec::new()
            }
            (Some("active"), Some(own)) if !customers => vec![own],
            (Some("active" | "initializing" | "pending_deployment"), Some(own)) if z.global_on => {
                vec![own, AopCa::Shared]
            }
            _ if z.global_on => vec![AopCa::Shared],
            _ => Vec::new(),
        }
    }

    /// The zones where a live proxied name relies on Cloudflare's shared
    /// origin-pull certificate: its servers would accept it with global
    /// Authenticated Origin Pulls on (its own per-hostname association is
    /// not active yet, or it carries customer domains, `origins`). Only
    /// there does Kubeify turn `tls_client_auth` on (live test 2026-12-12:
    /// it was turned on for a name that stayed blocked and unpublished),
    /// and only for names whose records are Kubeify's (`authority`). A
    /// live wildcard whose names have no association read yet counts too.
    #[must_use]
    pub fn zones_relying_on_shared(
        rows: &[DnsName],
        zones: &[ZoneState],
        origins: &std::collections::BTreeSet<String>,
    ) -> std::collections::BTreeSet<String> {
        let forced: Vec<ZoneState> = zones
            .iter()
            .cloned()
            .map(|mut z| {
                z.aop = "on".into();
                z
            })
            .collect();
        let p = Self::from_rows(rows).with_zones(&forced);
        let relies = |h: &str| {
            p.client_auth_cas(h, origins.contains(h))
                .contains(&AopCa::Shared)
        };
        let mut out = std::collections::BTreeSet::new();
        for r in rows {
            // Only names whose records are Kubeify's (authority): a name
            // whose foreign proxied records were just taken over still
            // shows Cloudflare proxying *them* (`proxied_live` from the
            // conflict), not Kubeify's servers (live test 2026-12-12,
            // second run: `tls_client_auth` went on in the take-over pass).
            if !(r.proxied && r.proxied_live && r.authority)
                || r.kind == "fallback"
                || matches!(r.state.as_str(), "conflict" | "released")
            {
                continue;
            }
            let hit = if r.hostname.starts_with("*.") {
                let known: Vec<String> = zones
                    .iter()
                    .filter(|z| z.zone_id == r.zone_id && z.connection_id == r.connection_id)
                    .flat_map(|z| super::aop::host_states(z).into_keys())
                    .filter(|h| covers(&r.hostname, h))
                    .collect();
                known.is_empty() || known.iter().any(|h| relies(h))
            } else {
                relies(&r.hostname)
            };
            if hit {
                out.insert(r.zone_id.clone());
            }
        }
        out
    }

    /// Whether `host` has someone else's per-hostname origin-pull
    /// association (Sol H4): Kubeify leaves it, and the edges require no
    /// client certificate for the name until it is removed or taken over.
    #[must_use]
    pub fn trust_conflict(&self, host: &str) -> bool {
        let Some(e) = self.entry(host) else {
            return false;
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.aop
            .get(&(e.zone_id.clone(), e.connection_id))
            .is_some_and(|z| z.hosts.get(&host).map(String::as_str) == Some(super::aop::FOREIGN))
    }

    /// Whether the edges must require a Cloudflare client certificate for
    /// `host` ([`Self::client_auth_cas`] without customer domains).
    #[must_use]
    pub fn client_auth(&self, host: &str) -> bool {
        !self.client_auth_cas(host, false).is_empty()
    }

    /// Which client certificate the edges check for `host`: `own`
    /// (Kubeify's only), `shared` (Cloudflare's shared one accepted), or
    /// `none`. `customers`: the name carries customer domains (its edges
    /// also accept the shared one, Sol R2-13).
    #[must_use]
    pub fn aop_kind(&self, host: &str, customers: bool) -> &'static str {
        let cas = self.client_auth_cas(host, customers);
        if cas.is_empty() {
            "none"
        } else if cas.contains(&AopCa::Shared) {
            "shared"
        } else {
            "own"
        }
    }

    /// The Origin CA certificate `host` should have: `(owner, name,
    /// connection)` of its managed row (its own, or the wildcard covering
    /// it), when that row is meant to be proxied with an Origin CA
    /// certificate.
    #[must_use]
    pub fn origin_target(
        &self,
        host: &str,
    ) -> Option<(Option<kubeify_core::OrgId>, String, uuid::Uuid)> {
        let name = self.origin_name(host)?;
        let e = self.names.get(&name)?;
        // Not for a name whose record Kubeify does not control (conflict,
        // no permission, failing): it may never be proxied.
        (e.wanted
            && e.cert_mode == "origin_ca"
            && matches!(e.state.as_str(), "ok" | "waiting" | "pending"))
        .then_some((e.org_id, name, e.connection_id))
    }

    /// The managed row whose Origin CA certificate serves `host` (its own,
    /// or the wildcard covering it).
    #[must_use]
    pub fn origin_name(&self, host: &str) -> Option<String> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.names.contains_key(&host) {
            return Some(host);
        }
        self.names
            .keys()
            .find(|n| n.starts_with("*.") && covers(n, &host))
            .cloned()
    }

    /// The managed entry for `host`: its own row, else a wildcard row
    /// covering it.
    #[must_use]
    pub fn entry(&self, host: &str) -> Option<&Entry> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.names.get(&host).or_else(|| {
            self.names
                .iter()
                .find(|(n, _)| n.starts_with("*.") && covers(n, &host))
                .map(|(_, e)| e)
        })
    }

    /// Whether Kubeify manages `host`'s record.
    #[must_use]
    pub fn managed(&self, host: &str) -> bool {
        self.entry(host).is_some()
    }

    /// Whether Cloudflare proxies `host` now (a managed record).
    #[must_use]
    pub fn live(&self, host: &str) -> bool {
        self.entry(host).is_some_and(|e| e.live)
    }

    /// Whether Cloudflare proxies `host` now and Kubeify means it to stay
    /// so (requests for it must come from Cloudflare).
    #[must_use]
    pub fn steady(&self, host: &str) -> bool {
        self.entry(host).is_some_and(|e| e.live && e.wanted)
    }

    /// Whether any managed record is proxied now.
    #[must_use]
    pub fn any_live(&self) -> bool {
        self.names.values().any(|e| e.live)
    }

    /// How certificate selection treats `host`.
    #[must_use]
    pub fn cert_proxy(&self, host: &str) -> Proxy {
        self.entry(host).map_or_else(Proxy::default, |e| {
            Proxy::new(e.live || e.pending_orange, e.wanted)
        })
    }

    /// Whether `host` should get an Origin CA certificate.
    #[must_use]
    pub fn wants_origin_ca(&self, host: &str) -> bool {
        self.entry(host)
            .is_some_and(|e| e.wanted && e.cert_mode == "origin_ca")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::OffsetDateTime;
    use uuid::Uuid;

    /// Screen tour (2026-12-12): records that point elsewhere were said to
    /// show this server's address in the exposure list.
    #[test]
    fn dns_elsewhere_lists_what_points_elsewhere() {
        let mut conflict = row("foreign.example.com", false, true);
        conflict.state = "conflict".into();
        conflict.records = json!([]);
        conflict.conflicts = json!([
            {"id": "a", "type": "A", "content": "192.0.2.80", "proxied": false},
            {"id": "b", "type": "CNAME", "content": "acme.ghost.io", "proxied": false},
        ]);
        let mut mine = row("mine.example.com", false, false);
        mine.records =
            json!([{"id": "m", "type": "A", "content": "203.0.113.10", "proxied": false}]);
        let p = Proxied::from_rows(&[conflict, mine]).with_resolved([
            (
                "unmanaged.other.org".to_owned(),
                vec!["198.51.100.7".to_owned()],
                OffsetDateTime::now_utc(),
            ),
            (
                "here.other.org".to_owned(),
                vec!["203.0.113.10".to_owned()],
                OffsetDateTime::now_utc(),
            ),
        ]);
        let here = vec!["203.0.113.10".to_owned()];
        assert_eq!(
            p.dns_elsewhere("foreign.example.com", &here),
            ["A 192.0.2.80", "CNAME acme.ghost.io"]
        );
        assert!(p.dns_elsewhere("mine.example.com", &here).is_empty());
        assert_eq!(
            p.dns_elsewhere("unmanaged.other.org", &here),
            ["A 198.51.100.7"]
        );
        assert!(p.dns_elsewhere("here.other.org", &here).is_empty());
        assert!(p.dns_elsewhere("unknown.other.org", &here).is_empty());
    }

    fn row(host: &str, live: bool, wanted: bool) -> DnsName {
        DnsName {
            hostname: host.into(),
            kind: "domain".into(),
            org_id: None,
            domain_id: None,
            connection_id: Uuid::nil(),
            zone_id: "z".into(),
            zone_name: "example.com".into(),
            proxied: wanted,
            desired: json!([]),
            state: "ok".into(),
            detail: None,
            records: json!([]),
            proxied_live: live,
            conflicts: json!([]),
            take_over_ids: json!([]),
            keep_proxied: false,
            cert_mode: if wanted { "origin_ca" } else { "acme" }.into(),
            synced_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            authority: true,
            adopted_grey: false,
            proxied_off_at: None,
            wildcard_overlap: json!([]),
            wildcard_approved: json!([]),
            aop_take_over: None,
        }
    }

    fn zone(aop: &str, ca: Option<&str>, hosts: serde_json::Value) -> ZoneState {
        ZoneState {
            zone_id: "z".into(),
            connection_id: Uuid::nil(),
            zone_name: "example.com".into(),
            aop: aop.into(),
            aop_detail: None,
            ssl_mode: None,
            ruleset_id: None,
            rules: json!([]),
            rules_state: "none".into(),
            rules_detail: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            refreshed_at: None,
            aop_mode: "own".into(),
            aop_ca: ca.map(str::to_owned),
            aop_certs: json!([]),
            aop_hosts: hosts,
            rules_verified_at: None,
            ssl_overrides: "unknown".into(),
            zone_status: None,
            zone_status_at: None,
            strict_blocked: false,
            inactive_blocked: false,
            overrides_checked_at: None,
        }
    }

    #[test]
    fn exact_rows_win_over_wildcards() {
        let p = Proxied::from_rows(&[
            row("*.example.com", true, true),
            row("grey.example.com", false, false),
        ]);
        assert!(p.live("a.example.com"));
        assert!(p.steady("A.Example.com."));
        assert!(!p.live("grey.example.com"));
        assert!(!p.live("a.b.example.com"));
        assert!(!p.managed("example.org"));
        assert!(p.any_live());
        assert_eq!(p.cert_proxy("grey.example.com"), Proxy::default());
        assert!(p.wants_origin_ca("x.example.com"));
        assert!(!Proxied::default().any_live());
        assert!(!p.client_auth("a.example.com"), "AOP off in the zone");
        let p = p.with_zones(&[zone("on", None, json!({}))]);
        assert!(p.client_auth("a.example.com"));
        assert!(!p.client_auth("*.example.com"));
        assert!(!p.client_auth("grey.example.com"));
        assert_eq!(
            p.origin_name("a.example.com").as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            p.origin_name("grey.example.com").as_deref(),
            Some("grey.example.com")
        );
    }

    /// Opus M5: Kubeify's own CA alone once the association is active;
    /// both while it deploys or with customer domains; the shared one as
    /// the fallback.
    #[test]
    fn edges_trust_kubeifys_own_ca_once_active() {
        let rows = [
            row("a.example.com", true, true),
            row("b.example.com", true, true),
            row("c.example.com", true, true),
        ];
        let hosts = json!({
            "a.example.com": {"cert": "1", "status": "active"},
            "b.example.com": {"cert": "1", "status": "pending_deployment"},
        });
        let own = AopCa::Own("CA".into());
        let p = Proxied::from_rows(&rows).with_zones(&[zone("on", Some("CA"), hosts.clone())]);
        assert_eq!(
            p.client_auth_cas("a.example.com", false),
            std::slice::from_ref(&own)
        );
        assert_eq!(p.aop_kind("a.example.com", false), "own");
        // Sol R2-13: a name carrying customer domains shows what its
        // edges accept (the shared certificate too).
        assert_eq!(p.aop_kind("a.example.com", true), "shared");
        assert_eq!(
            p.client_auth_cas("a.example.com", true),
            [own.clone(), AopCa::Shared]
        );
        assert_eq!(
            p.client_auth_cas("b.example.com", false),
            [own.clone(), AopCa::Shared]
        );
        assert_eq!(p.client_auth_cas("c.example.com", false), [AopCa::Shared]);
        assert_eq!(p.aop_kind("c.example.com", false), "shared");
        // A refused association: the shared certificate, like a name
        // without Kubeify's.
        let p = Proxied::from_rows(&rows).with_zones(&[zone(
            "on",
            Some("CA"),
            json!({"a.example.com": {"cert": "", "status": "refused"}}),
        )]);
        assert_eq!(p.client_auth_cas("a.example.com", false), [AopCa::Shared]);
        assert!(!p.trust_conflict("a.example.com"));
        // Sol H4: someone else's association. Cloudflare presents that
        // certificate for the name (per-hostname first), so requiring the
        // shared CA (or Kubeify's) would refuse every request: none is
        // required, with or without customer domains, and the name shows a
        // trust conflict.
        let p = Proxied::from_rows(&rows).with_zones(&[zone(
            "on",
            Some("CA"),
            json!({"a.example.com": {"cert": "", "status": "foreign", "foreign": "ext-1"}}),
        )]);
        assert!(p.client_auth_cas("a.example.com", false).is_empty());
        assert!(p.client_auth_cas("a.example.com", true).is_empty());
        assert_eq!(p.aop_kind("a.example.com", false), "none");
        assert!(p.trust_conflict("a.example.com"));
        assert!(!p.trust_conflict("b.example.com"));
        // Sol r4 H4: an association Kubeify cannot read (no SSL and
        // Certificates permission at all) is unknown: none is required
        // either, though global AOP is on.
        let p = Proxied::from_rows(&rows).with_zones(&[zone(
            "on",
            None,
            json!({"a.example.com": {"cert": "", "status": "unverified"}}),
        )]);
        assert!(p.client_auth_cas("a.example.com", false).is_empty());
        assert_eq!(p.aop_kind("a.example.com", false), "none");
        // Global AOP off: only an active association is required.
        let p = Proxied::from_rows(&rows).with_zones(&[zone("off", Some("CA"), hosts)]);
        assert_eq!(p.client_auth_cas("a.example.com", false), [own]);
        assert!(p.client_auth_cas("a.example.com", true).is_empty());
        assert!(p.client_auth_cas("b.example.com", false).is_empty());
        assert!(p.client_auth_cas("c.example.com", false).is_empty());
        // Conflicts and released names never require it.
        let mut r = row("a.example.com", true, true);
        r.state = "released".into();
        let p = Proxied::from_rows(&[r]).with_zones(&[zone("on", None, json!({}))]);
        assert!(!p.client_auth("a.example.com"));
    }

    /// Sol #13, #5: names Kubeify does not manage count as proxied only on
    /// evidence; a managed name not published yet counts (nothing reveals
    /// it), a published DNS-only one does not.
    #[test]
    fn proxied_for_origin_protection() {
        let mut waiting = row("new.example.com", false, true);
        waiting.state = "waiting".into();
        let mut grey = row("grey.example.com", false, true);
        grey.state = "waiting".into();
        grey.records =
            json!([{"id": "1", "type": "A", "content": "203.0.113.7", "proxied": false}]);
        let mut fresh = row("fresh.example.com", false, true);
        fresh.state = "pending".into();
        fresh.authority = false;
        let mut seen_conflict = row("other.example.com", false, true);
        seen_conflict.state = "waiting".into();
        seen_conflict.authority = false;
        let now = OffsetDateTime::now_utc();
        let p = Proxied::from_rows(&[waiting, grey, fresh, seen_conflict]).with_evidence([
            ("hand.example.org".to_owned(), true, now),
            ("direct.example.org".to_owned(), false, now),
            (
                "old.example.org".to_owned(),
                true,
                now - super::super::evidence::EVIDENCE_MAX_AGE - time::Duration::minutes(1),
            ),
        ]);
        assert!(p.counts_proxied("new.example.com") && p.unpublished("new.example.com"));
        assert!(!p.counts_proxied("grey.example.com") && !p.unpublished("grey.example.com"));
        // Sol S13: not looked at yet (or not Kubeify's to publish): unknown,
        // never protected.
        assert!(!p.counts_proxied("fresh.example.com"));
        assert!(!p.counts_proxied("other.example.com"));
        assert!(p.counts_proxied("hand.example.org"));
        assert!(!p.counts_proxied("direct.example.org"));
        assert!(!p.counts_proxied("unknown.example.org"));
        assert!(!p.counts_proxied("old.example.org"), "stale evidence");
        // Sol H2: a live name counts only while its zone was read recently
        // as active and not paused.
        let live = row("live.example.com", true, true);
        let mut z = zone("on", None, json!({}));
        z.zone_status = Some("active".into());
        z.zone_status_at = Some(now);
        let p =
            Proxied::from_rows(std::slice::from_ref(&live)).with_zones(std::slice::from_ref(&z));
        assert!(p.counts_proxied("live.example.com"));
        let mut paused = z.clone();
        paused.zone_status = Some("paused".into());
        let p = Proxied::from_rows(std::slice::from_ref(&live)).with_zones(&[paused]);
        assert!(!p.counts_proxied("live.example.com"), "paused zone");
        let mut stale = z;
        stale.zone_status_at =
            Some(now - super::super::evidence::EVIDENCE_MAX_AGE - time::Duration::minutes(1));
        let p = Proxied::from_rows(std::slice::from_ref(&live)).with_zones(&[stale]);
        assert!(!p.counts_proxied("live.example.com"), "stale zone status");
        let p = Proxied::from_rows(&[live]);
        assert!(!p.counts_proxied("live.example.com"), "zone never read");
    }
}
