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
//! Among candidates, custom certificates win (an explicit choice), then
//! one naming the host exactly over a wildcard, then the one valid the
//! longest.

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

/// The best usable certificate for `host` among `certs`.
#[must_use]
pub fn best_for<'a>(
    host: &str,
    org: Option<OrgId>,
    certs: &'a [Certificate],
    now: OffsetDateTime,
) -> Option<&'a Certificate> {
    certs
        .iter()
        .filter(|c| {
            usable(c, now) && same_owner(c, org) && served_names(c).iter().any(|p| covers(p, host))
        })
        .max_by_key(|c| {
            let exact = served_names(c).iter().any(|p| {
                p.trim_end_matches('.')
                    .eq_ignore_ascii_case(host.trim_end_matches('.'))
            });
            (c.source == "custom", exact, c.not_after, c.id)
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
            created_by: None,
            created_at: now,
            updated_at: now,
        }
    }
}
