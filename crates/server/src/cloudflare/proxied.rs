//! Which names Cloudflare proxies, from the records Kubeify manages
//! (decision n78): the one view routing (origin protection, n77) and
//! certificates (Origin CA or Let's Encrypt) read.
//!
//! A name is *live* when its managed record is proxied at Cloudflare right
//! now (last sync), *wanted* when Kubeify means it to be. A wildcard row
//! (`*.base`) covers the names one label under its base.

use std::collections::{BTreeMap, BTreeSet};

use kubeify_db::DbError;
use kubeify_db::cloudflare_dns::{self as db, DnsName};
use sqlx::PgExecutor;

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
}

/// The managed names, by host name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proxied {
    names: BTreeMap<String, Entry>,
    /// Zones where Authenticated Origin Pulls are on.
    aop_zones: BTreeSet<String>,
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
                        },
                    )
                })
                .collect(),
            aop_zones: BTreeSet::new(),
        }
    }

    /// With the zones where Authenticated Origin Pulls are on.
    #[must_use]
    pub fn with_aop(mut self, zones: impl IntoIterator<Item = String>) -> Self {
        self.aop_zones = zones.into_iter().collect();
        self
    }

    /// Reads the managed names.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn load<'e>(e: impl PgExecutor<'e>) -> Result<Self, DbError> {
        Ok(Self::from_rows(&db::list_names(e).await?))
    }

    /// Reads the managed names and the zones with Authenticated Origin
    /// Pulls on.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn load_all(conn: &mut sqlx::PgConnection) -> Result<Self, DbError> {
        let names = db::list_names(&mut *conn).await?;
        let aop = db::list_zone_states(&mut *conn)
            .await?
            .into_iter()
            .filter(|z| z.aop == "on")
            .map(|z| z.zone_id);
        Ok(Self::from_rows(&names).with_aop(aop))
    }

    /// Whether the edges must require Cloudflare's client certificate for
    /// `host`: an exact name Cloudflare proxies (and is meant to) in a zone
    /// whose Authenticated Origin Pulls are on.
    #[must_use]
    pub fn client_auth(&self, host: &str) -> bool {
        !host.starts_with("*.")
            && self
                .entry(host)
                .is_some_and(|e| e.live && e.wanted && self.aop_zones.contains(&e.zone_id))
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
        self.entry(host)
            .map_or_else(Proxy::default, |e| Proxy::new(e.live, e.wanted))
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
            take_over: false,
            cert_mode: if wanted { "origin_ca" } else { "acme" }.into(),
            synced_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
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
        let p = p.with_aop(["z".to_owned()]);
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
}
