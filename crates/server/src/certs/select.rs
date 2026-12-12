//! Which certificate serves a name.
//!
//! A certificate serves a host when it has current material (not
//! expired), belongs to the host's org or to the instance (instance-owned
//! certificates, e.g. a wildcard for an instance-wide preview base, serve
//! every org; an org's certificates never serve another org), and covers
//! it:
//! - ACME certificates cover their SANs;
//! - custom certificates cover the names they are **assigned** to
//!   (`domains`, each checked against the SANs at upload).
//!
//! - Cloudflare Origin CA certificates (decision n78) cover their SANs,
//!   but only for names Cloudflare proxies ([`Proxy`]): browsers do not
//!   trust them.
//!
//! Among candidates, custom certificates win (an explicit choice), then
//! (for a name proxied now) an Origin CA certificate, then one naming the
//! host exactly over a wildcard, then the one valid the longest.

use kubeify_core::OrgId;
use kubeify_db::certs::Certificate;
use time::OffsetDateTime;

/// Whether `pattern` (a SAN or assigned name, possibly `*.base`) covers
/// `host` (possibly `*.base` itself). A wildcard covers exactly one label.
#[must_use]
pub fn covers(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.');
    let host = host.trim_end_matches('.');
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    let Some(base) = pattern.strip_prefix("*.") else {
        return false;
    };
    if host.starts_with("*.") {
        return false;
    }
    match host.split_once('.') {
        Some((label, rest)) => !label.is_empty() && rest.eq_ignore_ascii_case(base),
        None => false,
    }
}

/// Names a certificate serves.
#[must_use]
pub fn served_names(c: &Certificate) -> &[String] {
    if c.source == "custom" {
        &c.domains
    } else {
        &c.sans
    }
}

/// Whether `c` currently has usable material at `now`.
#[must_use]
pub fn usable(c: &Certificate, now: OffsetDateTime) -> bool {
    c.chain_pem.is_some() && c.key_ciphertext.is_some() && c.not_after.is_some_and(|na| na > now)
}

/// Whether `c` may serve a host of `org`.
#[must_use]
pub fn same_owner(c: &Certificate, org: Option<OrgId>) -> bool {
    c.org_id.is_none() || c.org_id == org
}

/// How a name relates to Cloudflare's proxy, for the choice of its
/// certificate (decision n78). A Cloudflare Origin CA certificate is
/// trusted by Cloudflare only, never by browsers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Proxy {
    /// An Origin CA certificate may serve the name (its record is proxied
    /// now, or is about to be).
    pub allow_origin: bool,
    /// An Origin CA certificate is preferred (the record is proxied now and
    /// meant to stay so).
    pub prefer_origin: bool,
}

impl Proxy {
    /// From the managed record: proxied at Cloudflare now (`live`) and
    /// meant to be (`wanted`).
    #[must_use]
    pub const fn new(live: bool, wanted: bool) -> Self {
        Self {
            allow_origin: live || wanted,
            prefer_origin: live && wanted,
        }
    }
}

/// The best usable certificate for `host` among `certs`, for a name that
/// Cloudflare does not proxy (Origin CA certificates never serve it).
#[must_use]
pub fn best_for<'a>(
    host: &str,
    org: Option<OrgId>,
    certs: &'a [Certificate],
    now: OffsetDateTime,
) -> Option<&'a Certificate> {
    best_for_with(host, org, certs, now, Proxy::default())
}

/// The best usable certificate for `host` among `certs`: custom first,
/// then (for a name proxied now) an Origin CA certificate — for any other
/// name an Origin CA certificate comes last —, then one naming the host
/// exactly over a wildcard, then the one valid the longest.
#[must_use]
pub fn best_for_with<'a>(
    host: &str,
    org: Option<OrgId>,
    certs: &'a [Certificate],
    now: OffsetDateTime,
    proxy: Proxy,
) -> Option<&'a Certificate> {
    certs
        .iter()
        .filter(|c| {
            usable(c, now)
                && same_owner(c, org)
                && (c.source != ORIGIN_CA || proxy.allow_origin)
                && served_names(c).iter().any(|p| covers(p, host))
        })
        .max_by_key(|c| {
            let exact = served_names(c).iter().any(|p| {
                p.trim_end_matches('.')
                    .eq_ignore_ascii_case(host.trim_end_matches('.'))
            });
            // Origin CA first for a name proxied now, last otherwise (it
            // only stands in until a publicly trusted one exists).
            let origin = c.source == ORIGIN_CA;
            (
                c.source == "custom",
                if proxy.prefer_origin { origin } else { !origin },
                exact,
                c.not_after,
                c.id,
            )
        })
}

/// Source of Cloudflare Origin CA certificates.
pub const ORIGIN_CA: &str = "origin_ca";

/// Origin CA certificates meant for `host`, usable or not.
pub fn origin_for<'a>(
    host: &'a str,
    org: Option<OrgId>,
    certs: &'a [Certificate],
) -> impl Iterator<Item = &'a Certificate> + 'a {
    certs.iter().filter(move |c| {
        c.source == ORIGIN_CA && same_owner(c, org) && c.domains.iter().any(|d| covers(d, host))
    })
}

/// ACME certificates meant for `host` (its order names include a name
/// covering it), usable or not — for status and to avoid ordering twice.
pub fn acme_for<'a>(
    host: &'a str,
    org: Option<OrgId>,
    certs: &'a [Certificate],
) -> impl Iterator<Item = &'a Certificate> + 'a {
    certs.iter().filter(move |c| {
        c.source == "acme" && same_owner(c, org) && c.domains.iter().any(|d| covers(d, host))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_coverage() {
        assert!(covers("app.example.com", "APP.example.com."));
        assert!(covers("*.example.com", "app.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(!covers("*.example.com", "*.other.com"));
        assert!(!covers("app.example.com", "*.example.com"));
        assert!(!covers("*.example.com", ".example.com"));
    }

    fn cert(source: &str, sans: &[&str], domains: &[&str], days: i64) -> Certificate {
        let mut c = tests_support::cert(source, sans, days);
        c.domains = domains.iter().map(|s| (*s).to_owned()).collect();
        c
    }

    #[test]
    fn origin_certificates_serve_proxied_names_only() {
        let now = OffsetDateTime::now_utc();
        let acme = cert("acme", &["a.example.com"], &["a.example.com"], 30);
        let origin = cert(ORIGIN_CA, &["a.example.com"], &["a.example.com"], 5000);
        let all = vec![acme.clone(), origin.clone()];
        let pick = |p: Proxy| best_for_with("a.example.com", None, &all, now, p).map(|c| c.id);
        // Grey cloud: never the Origin CA certificate.
        assert_eq!(pick(Proxy::new(false, false)), Some(acme.id));
        assert_eq!(
            best_for("a.example.com", None, std::slice::from_ref(&origin), now),
            None
        );
        // Proxied and staying so: the Origin CA certificate.
        assert_eq!(pick(Proxy::new(true, true)), Some(origin.id));
        // Leaving the proxy: the publicly trusted one while both exist,
        // the Origin CA one only while nothing else serves.
        assert_eq!(pick(Proxy::new(true, false)), Some(acme.id));
        assert_eq!(
            best_for_with(
                "a.example.com",
                None,
                std::slice::from_ref(&origin),
                now,
                Proxy::new(true, false)
            )
            .map(|c| c.id),
            Some(origin.id)
        );
        // About to be proxied: allowed, not preferred.
        assert_eq!(pick(Proxy::new(false, true)), Some(acme.id));
        assert_eq!(origin_for("a.example.com", None, &all).count(), 1);
    }

    #[test]
    fn selection_prefers_custom_then_longest_valid() {
        let now = OffsetDateTime::now_utc();
        let short = cert("acme", &["a.example.com"], &["a.example.com"], 10);
        let long = cert("acme", &["*.example.com"], &["*.example.com"], 80);
        let custom = cert("custom", &["*.example.com"], &["a.example.com"], 5);
        let expired = cert("custom", &["a.example.com"], &["a.example.com"], -1);
        let all = vec![short.clone(), long.clone()];
        // An exact name beats a longer-lived wildcard.
        assert_eq!(
            best_for("a.example.com", None, &all, now).unwrap().id,
            short.id
        );
        assert_eq!(
            best_for("b.example.com", None, &all, now).unwrap().id,
            long.id
        );
        let longer_exact = cert("acme", &["a.example.com"], &["a.example.com"], 70);
        let all3 = vec![short.clone(), long.clone(), longer_exact.clone()];
        assert_eq!(
            best_for("a.example.com", None, &all3, now).unwrap().id,
            longer_exact.id
        );
        let all = vec![short, long, custom.clone(), expired];
        assert_eq!(
            best_for("a.example.com", None, &all, now).unwrap().id,
            custom.id
        );
        // A custom certificate serves only the names assigned to it.
        assert_ne!(
            best_for("b.example.com", None, &all, now).unwrap().id,
            custom.id
        );
    }

    #[test]
    fn org_certificates_never_cross_orgs() {
        let now = OffsetDateTime::now_utc();
        let org_a = OrgId::generate();
        let org_b = OrgId::generate();
        let mut a = cert("acme", &["x.example.com"], &["x.example.com"], 30);
        a.org_id = Some(org_a);
        let all = vec![a];
        assert!(best_for("x.example.com", Some(org_a), &all, now).is_some());
        assert!(best_for("x.example.com", Some(org_b), &all, now).is_none());
        assert!(best_for("x.example.com", None, &all, now).is_none());
        // Instance certificates serve every org.
        let inst = cert("acme", &["*.apps.example.com"], &["*.apps.example.com"], 30);
        let all = vec![inst];
        assert!(best_for("pr-1.apps.example.com", Some(org_b), &all, now).is_some());
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;
    use uuid::Uuid;

    pub(crate) fn cert(source: &str, sans: &[&str], days: i64) -> Certificate {
        let now = OffsetDateTime::now_utc();
        Certificate {
            id: Uuid::now_v7(),
            org_id: None,
            source: source.into(),
            name: "c".into(),
            domains: sans.iter().map(|s| (*s).to_owned()).collect(),
            auto: false,
            challenge: None,
            dns_provider_id: None,
            key_type: "ecdsa_p256".into(),
            chain_pem: Some("x".into()),
            key_ciphertext: Some(vec![1]),
            sans: sans.iter().map(|s| (*s).to_owned()).collect(),
            issuer: None,
            serial: None,
            fingerprint_sha256: None,
            not_before: Some(now),
            not_after: Some(now + time::Duration::days(days)),
            issue_state: "idle".into(),
            issue_started_at: None,
            last_error: None,
            last_error_at: None,
            failures: 0,
            next_attempt_at: None,
            renew_after: None,
            acme_account_id: None,
            acme_order_url: None,
            cloudflare_cert_id: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        }
    }
}
