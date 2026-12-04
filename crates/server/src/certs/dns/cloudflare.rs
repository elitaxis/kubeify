//! Cloudflare (API v4, API token with `Zone:DNS:Edit` on the zones).

use async_trait::async_trait;
use serde_json::{Value, json};

use super::{DnsError, DnsProvider, TxtRecord, candidate_zones, configured_zone, http, network};

/// Most bytes of one Cloudflare answer read.
const MAX_ANSWER: usize = 4 * 1024 * 1024;

/// The Cloudflare provider.
pub struct Cloudflare {
    base: String,
    token: String,
    zones: Vec<String>,
}

impl std::fmt::Debug for Cloudflare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cloudflare")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

/// Builds a request with the token (tests check the header).
pub fn authorize(req: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    req.bearer_auth(token)
        .header("content-type", "application/json")
}

/// The record body Cloudflare expects for a TXT record.
#[must_use]
pub fn record_body(fqdn: &str, value: &str) -> Value {
    json!({"type": "TXT", "name": fqdn, "content": format!("\"{value}\""), "ttl": 60})
}

fn api_error(v: &Value) -> String {
    v["errors"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|e| e["message"].as_str())
        .unwrap_or("unknown error")
        .to_owned()
}

impl Cloudflare {
    /// A provider for `base` (`https://api.cloudflare.com/client/v4`).
    #[must_use]
    pub fn new(base: &str, token: &str, zones: &[String]) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
            zones: zones.to_vec(),
        }
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> Result<reqwest::Url, DnsError> {
        let mut u = reqwest::Url::parse(&format!("{}/{path}", self.base))
            .map_err(|_| DnsError::Config("invalid Cloudflare API URL".into()))?;
        if !query.is_empty() {
            u.query_pairs_mut().extend_pairs(query);
        }
        Ok(u)
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<Value, DnsError> {
        let resp = authorize(req, &self.token).send().await.map_err(network)?;
        let status = resp.status();
        let bytes = crate::outbound::read_capped(resp, MAX_ANSWER)
            .await
            .map_err(|e| DnsError::Network(e.to_string()))?;
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| {
            DnsError::Network("Cloudflare answered something other than JSON".into())
        })?;
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(DnsError::Auth(api_error(&v)));
        }
        if !status.is_success() || v["success"] != json!(true) {
            return Err(DnsError::Provider(api_error(&v)));
        }
        Ok(v)
    }

    /// Zone ID and name for `fqdn`.
    async fn zone_for(&self, fqdn: &str) -> Result<(String, String), DnsError> {
        let candidates = match configured_zone(fqdn, &self.zones) {
            Some(z) => vec![z],
            None => candidate_zones(fqdn),
        };
        for name in candidates {
            let v = self
                .call(http().get(self.url("zones", &[("name", &name), ("status", "active")])?))
                .await?;
            if let Some(id) = v["result"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|z| z["id"].as_str())
            {
                return Ok((id.to_owned(), name));
            }
        }
        Err(DnsError::NoZone(fqdn.to_owned()))
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn present(&self, fqdn: &str, value: &str) -> Result<TxtRecord, DnsError> {
        let (zone_id, zone) = self.zone_for(fqdn).await?;
        let v = self
            .call(
                http()
                    .post(format!("{}/zones/{zone_id}/dns_records", self.base))
                    .json(&record_body(fqdn, value)),
            )
            .await?;
        let id = v["result"]["id"]
            .as_str()
            .ok_or_else(|| DnsError::Provider("no record ID in the response".into()))?;
        Ok(TxtRecord {
            fqdn: fqdn.to_owned(),
            value: value.to_owned(),
            zone,
            provider_ref: format!("{zone_id}/{id}"),
        })
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), DnsError> {
        let Some((zone_id, id)) = record.provider_ref.split_once('/') else {
            return Ok(());
        };
        self.call(http().delete(format!("{}/zones/{zone_id}/dns_records/{id}", self.base)))
            .await
            .map(|_| ())
    }

    async fn test(&self) -> Result<String, DnsError> {
        self.call(http().get(format!("{}/user/tokens/verify", self.base)))
            .await?;
        let v = self
            .call(http().get(self.url("zones", &[("per_page", "50")])?))
            .await?;
        let names: Vec<&str> = v["result"]
            .as_array()
            .map(|a| a.iter().filter_map(|z| z["name"].as_str()).collect())
            .unwrap_or_default();
        Ok(if names.is_empty() {
            "token valid; it can see no zones".to_owned()
        } else {
            format!("token valid; zones: {}", names.join(", "))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn requests_carry_the_token_and_a_quoted_value() {
        let req = authorize(
            reqwest::Client::new().get("https://api.example.test/zones"),
            "tok123",
        )
        .build()
        .unwrap();
        assert_eq!(req.headers()["authorization"], "Bearer tok123");
        let b = record_body("_acme-challenge.a.example.com", "abc");
        assert_eq!(b["content"], "\"abc\"");
        assert_eq!(b["type"], "TXT");
        assert_eq!(b["ttl"], 60);
        let dbg = format!("{:?}", Cloudflare::new("https://x", "secret-token", &[]));
        assert!(!dbg.contains("secret-token"));
    }
}
