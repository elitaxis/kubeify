//! DNS-01 providers: put the `_acme-challenge` TXT record in place, remove
//! it afterwards, and test the credentials.
//!
//! Built in: Route 53 (access keys, optionally assuming a role; hosted
//! zone found by name or configured), RFC 2136 (dynamic update signed with
//! TSIG, for BIND, Knot, PowerDNS and most self-hosted servers). Cloudflare
//! is a Cloudflare connection (n76, [`crate::cloudflare::dns01`]); the
//! `cloudflare` kind stays in [`Kind`] because the DNS provider API still
//! accepts it (creating a connection). **Adding a provider**: implement [`DnsProvider`]
//! in a new module, add its kind to [`Kind`], its credential/config
//! validation to [`ProviderSpec::validate`] and its constructor to
//! [`build`]; the API, storage (encrypted credentials), zone matching,
//! propagation checks and cleanup are shared.
//!
//! Credentials are stored encrypted with the owner's data key (org or
//! instance) and are write-only in the API.

pub mod propagation;
pub mod rfc2136;
pub mod route53;
pub mod wire;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::CertsConfig;

/// Provider failures (never contain credentials).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    /// Credentials refused.
    #[error(
        "The DNS provider rejected the credentials. Check them at your domain provider. Details: {0}"
    )]
    Auth(String),
    /// No zone found for the name.
    #[error("This provider doesn’t manage DNS records for {0}. Choose the provider that does.")]
    NoZone(String),
    /// The provider answered with an error.
    #[error("The DNS provider reported an error. Details: {0}")]
    Provider(String),
    /// Network failure.
    #[error("Kubeify can’t reach the DNS provider. Details: {0}")]
    Network(String),
    /// The record did not appear in time.
    #[error("{0}")]
    Propagation(String),
    /// Invalid configuration.
    #[error("{0}")]
    Config(String),
}

/// A TXT record put in place (enough to remove it again).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxtRecord {
    /// `_acme-challenge.<name>`.
    pub fqdn: String,
    /// Value.
    pub value: String,
    /// Zone it was created in.
    pub zone: String,
    /// Provider's record ID (Cloudflare) or empty.
    pub provider_ref: String,
}

/// A DNS-01 provider.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Creates (adds) the TXT record `fqdn` = `value` (TTL 60 s). Other
    /// values at the same name stay (several authorizations may share it).
    async fn present(&self, fqdn: &str, value: &str) -> Result<TxtRecord, DnsError>;
    /// Removes exactly that record.
    async fn cleanup(&self, record: &TxtRecord) -> Result<(), DnsError>;
    /// Checks the credentials (and lists the zones it sees, if it can).
    async fn test(&self) -> Result<String, DnsError>;
}

/// Provider kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Cloudflare (accepted by the API, stored as a Cloudflare connection).
    Cloudflare,
    /// Amazon Route 53.
    Route53,
    /// RFC 2136 dynamic update with TSIG.
    Rfc2136,
}

impl Kind {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Route53 => "route53",
            Self::Rfc2136 => "rfc2136",
        }
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "cloudflare" => Some(Self::Cloudflare),
            "route53" => Some(Self::Route53),
            "rfc2136" => Some(Self::Rfc2136),
            _ => None,
        }
    }
}

/// A provider's settings and secrets, decoded.
#[derive(Debug, Clone)]
pub struct ProviderSpec {
    /// Kind.
    pub kind: Kind,
    /// Non-secret settings.
    pub config: Value,
    /// Secrets (decrypted).
    pub credentials: Value,
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

impl ProviderSpec {
    /// Validates settings and secrets; returns `(field, message)` on error.
    pub fn validate(&self) -> Result<(), (&'static str, String)> {
        let need = |v: &Value, key: &'static str, field: &'static str| {
            str_field(v, key)
                .map(|_| ())
                .ok_or((field, format!("Enter a value for {key}.")))
        };
        let only = |v: &Value, allowed: &[&str], field: &'static str| match v.as_object() {
            Some(m) => match m.keys().find(|k| !allowed.contains(&k.as_str())) {
                Some(k) => Err((field, format!("Kubeify doesn’t recognize the field {k}."))),
                None => Ok(()),
            },
            None if v.is_null() => Ok(()),
            None => Err((field, "Enter a JSON object.".to_owned())),
        };
        match self.kind {
            Kind::Cloudflare => {
                only(&self.config, &[], "config")?;
                only(&self.credentials, &["api_token"], "credentials")?;
                need(&self.credentials, "api_token", "credentials")
            }
            Kind::Route53 => {
                only(
                    &self.config,
                    &["hosted_zone_id", "region", "role_arn", "external_id"],
                    "config",
                )?;
                only(
                    &self.credentials,
                    &["access_key_id", "secret_access_key", "session_token"],
                    "credentials",
                )?;
                need(&self.credentials, "access_key_id", "credentials")?;
                need(&self.credentials, "secret_access_key", "credentials")?;
                if let Some(arn) = str_field(&self.config, "role_arn")
                    && !arn.starts_with("arn:")
                {
                    return Err(("config", "Enter the IAM role ARN from AWS.".into()));
                }
                Ok(())
            }
            Kind::Rfc2136 => {
                only(
                    &self.config,
                    &["server", "tsig_key_name", "tsig_algorithm"],
                    "config",
                )?;
                only(&self.credentials, &["tsig_secret"], "credentials")?;
                need(&self.config, "server", "config")?;
                need(&self.config, "tsig_key_name", "config")?;
                need(&self.credentials, "tsig_secret", "credentials")?;
                rfc2136::Settings::from_spec(self).map(|_| ())
            }
        }
    }
}

/// Builds the provider for `spec`.
pub fn build(
    spec: &ProviderSpec,
    zones: &[String],
    cfg: &CertsConfig,
) -> Result<Arc<dyn DnsProvider>, DnsError> {
    match spec.kind {
        Kind::Cloudflare => Err(DnsError::Config(
            "Connect Cloudflare in Settings → Cloudflare to manage DNS records.".into(),
        )),
        Kind::Route53 => Ok(Arc::new(route53::Route53::new(
            route53::Settings::from_spec(spec, cfg.route53_endpoint.as_deref())?,
            zones,
        ))),
        Kind::Rfc2136 => Ok(Arc::new(rfc2136::Rfc2136::new(
            rfc2136::Settings::from_spec(spec).map_err(|(_, m)| DnsError::Config(m))?,
            zones,
        ))),
    }
}

/// `_acme-challenge.<name>` for an identifier (`*.` stripped).
#[must_use]
pub fn challenge_name(identifier: &str) -> String {
    let base = identifier
        .strip_prefix("*.")
        .unwrap_or(identifier)
        .trim_end_matches('.');
    format!("_acme-challenge.{base}")
}

/// The configured zone (longest suffix) that holds `fqdn`, if any.
#[must_use]
pub fn configured_zone(fqdn: &str, zones: &[String]) -> Option<String> {
    let fqdn = fqdn.trim_end_matches('.').to_ascii_lowercase();
    zones
        .iter()
        .map(|z| z.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|z| !z.is_empty() && (fqdn == *z || fqdn.ends_with(&format!(".{z}"))))
        .max_by_key(String::len)
}

/// Candidate zones of `fqdn`, longest first, stopping before the TLD.
#[must_use]
pub fn candidate_zones(fqdn: &str) -> Vec<String> {
    let fqdn = fqdn.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = fqdn.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

/// Shared HTTP client of HTTP-API providers (bounded, no redirects).
#[must_use]
pub fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "cannot build the DNS provider HTTP client");
                reqwest::Client::new()
            })
    })
}

/// A network error without URLs or query strings (which could carry
/// tokens in some APIs).
#[must_use]
pub fn network(e: reqwest::Error) -> DnsError {
    DnsError::Network(e.without_url().to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn names_and_zones() {
        assert_eq!(
            challenge_name("*.example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            challenge_name("a.example.com."),
            "_acme-challenge.a.example.com"
        );
        assert_eq!(
            candidate_zones("_acme-challenge.a.example.co.uk"),
            vec![
                "_acme-challenge.a.example.co.uk",
                "a.example.co.uk",
                "example.co.uk",
                "co.uk"
            ]
        );
        let zones = vec!["example.com".to_owned(), "a.example.com".to_owned()];
        assert_eq!(
            configured_zone("_acme-challenge.x.a.example.com", &zones).as_deref(),
            Some("a.example.com")
        );
        assert_eq!(configured_zone("_acme-challenge.other.com", &zones), None);
        assert_eq!(
            configured_zone("_acme-challenge.notexample.com", &zones),
            None,
            "suffix match is label-aligned"
        );
    }

    #[test]
    fn spec_validation() {
        let s = |kind, config, credentials| ProviderSpec {
            kind,
            config,
            credentials,
        };
        assert!(
            s(Kind::Cloudflare, json!({}), json!({"api_token": "t"}))
                .validate()
                .is_ok()
        );
        assert_eq!(
            s(Kind::Cloudflare, json!({}), json!({}))
                .validate()
                .unwrap_err()
                .0,
            "credentials"
        );
        assert!(
            s(
                Kind::Cloudflare,
                json!({}),
                json!({"api_token": "t", "x": 1})
            )
            .validate()
            .is_err()
        );
        assert!(
            s(
                Kind::Route53,
                json!({"region": "us-east-1"}),
                json!({"access_key_id": "AKIA", "secret_access_key": "s"})
            )
            .validate()
            .is_ok()
        );
        assert!(
            s(
                Kind::Route53,
                json!({"role_arn": "role"}),
                json!({"access_key_id": "AKIA", "secret_access_key": "s"})
            )
            .validate()
            .is_err()
        );
        assert!(
            s(
                Kind::Rfc2136,
                json!({"server": "192.0.2.1:53", "tsig_key_name": "k."}),
                json!({"tsig_secret": "c2VjcmV0"})
            )
            .validate()
            .is_ok()
        );
        assert!(
            s(
                Kind::Rfc2136,
                json!({"server": "ns.example.com", "tsig_key_name": "k."}),
                json!({"tsig_secret": "c2VjcmV0"})
            )
            .validate()
            .is_err(),
            "server must be an address"
        );
        assert_eq!(Kind::parse("route53"), Some(Kind::Route53));
    }
}
