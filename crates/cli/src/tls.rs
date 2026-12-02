//! Bootstrap TLS certificate for the dashboard port (decision D8).
//!
//! The installer generates a self-signed ECDSA P-256 certificate covering
//! the server's address(es); the CLI prints its SHA-256 fingerprint
//! (`kubeify install`, `kubeify status`) so the admin can confirm it in the
//! browser. It stays self-signed after Phase 2: Traefik serves the bootstrap
//! port before `kubeify-server` (which holds the internal CA) runs — see
//! the dated D8 notes in `docs/decisions.md`. Agent traffic uses the
//! internal CA end to end.

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::error::{Error, Result};

/// Validity of a bootstrap certificate.
pub const VALIDITY_DAYS: i64 = 365;
/// Renew when fewer than this many days remain.
pub const RENEW_BEFORE_DAYS: i64 = 30;

/// A generated certificate and key.
#[derive(Debug, Clone)]
pub struct BootstrapCert {
    /// PEM certificate.
    pub cert_pem: String,
    /// PEM private key (PKCS#8).
    pub key_pem: String,
    /// Metadata kept in the install state.
    pub info: CertInfo,
}

/// What the installer remembers about the current certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    /// `AA:BB:...` SHA-256 fingerprint of the DER certificate.
    pub sha256_fingerprint: String,
    /// Subject alternative names (sorted).
    pub sans: Vec<String>,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

impl CertInfo {
    /// Whether this certificate can be reused for `sans` at `now`.
    #[must_use]
    pub fn reusable_for(&self, sans: &[String], now: OffsetDateTime) -> bool {
        let mut wanted = sans.to_vec();
        wanted.sort();
        wanted.dedup();
        self.sans == wanted && self.not_after - now > time::Duration::days(RENEW_BEFORE_DAYS)
    }
}

/// Colon-separated uppercase hex SHA-256 of `der`.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Generates a self-signed server certificate for `sans` (DNS names or IPs).
pub fn generate(sans: &[String], now: OffsetDateTime) -> Result<BootstrapCert> {
    let mut sans = sans.to_vec();
    sans.sort();
    sans.dedup();
    if sans.is_empty() {
        return Err(Error::Tls(
            "no host names or addresses to put in the certificate".into(),
        ));
    }
    let tls = |e: rcgen::Error| Error::Tls(e.to_string());
    let key = KeyPair::generate().map_err(tls)?;
    let mut params = CertificateParams::new(sans.clone()).map_err(tls)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Kubeify bootstrap (self-signed)");
    dn.push(DnType::OrganizationName, "Kubeify");
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let not_before = whole_seconds(now - time::Duration::hours(1));
    let not_after = whole_seconds(now + time::Duration::days(VALIDITY_DAYS));
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.self_signed(&key).map_err(tls)?;
    Ok(BootstrapCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        info: CertInfo {
            sha256_fingerprint: fingerprint(cert.der()),
            sans,
            not_after,
        },
    })
}

/// `t` in UTC truncated to whole seconds (certificate times have no fractions).
fn whole_seconds(t: OffsetDateTime) -> OffsetDateTime {
    let t = t.to_offset(time::UtcOffset::UTC);
    t.replace_nanosecond(0).unwrap_or(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_cert_with_fingerprint() {
        let now = OffsetDateTime::now_utc();
        let c = generate(
            &[
                "203.0.113.7".into(),
                "kube.example".into(),
                "localhost".into(),
            ],
            now,
        )
        .unwrap();
        assert!(c.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(c.key_pem.contains("PRIVATE KEY"));
        assert_eq!(c.info.sha256_fingerprint.len(), 32 * 3 - 1);
        assert!(c.info.reusable_for(
            &[
                "localhost".into(),
                "kube.example".into(),
                "203.0.113.7".into()
            ],
            now
        ));
        assert!(!c.info.reusable_for(&["localhost".into()], now));
        assert!(
            !c.info
                .reusable_for(&c.info.sans.clone(), now + time::Duration::days(340))
        );
    }

    #[test]
    fn refuses_empty_sans() {
        assert!(generate(&[], OffsetDateTime::now_utc()).is_err());
    }
}
