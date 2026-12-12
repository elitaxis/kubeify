//! DNS-01 through a Cloudflare connection: the `_acme-challenge` TXT
//! record is created in the connection's zone (zone ID from the check,
//! else looked up by name) and removed afterwards.

use async_trait::async_trait;
use serde_json::json;

use crate::state::AppState;

use super::client::{CfError, Client, NewDnsRecord, owned_comment};
use crate::certs::dns::{DnsError, DnsProvider, TxtRecord, candidate_zones, configured_zone};

/// A connection as a DNS-01 provider.
#[derive(Debug)]
pub struct CloudflareDns {
    state: AppState,
    connection_id: uuid::Uuid,
    org: Option<kubeify_core::OrgId>,
    client: Client,
    /// Zones the connection holds: `(name, id)` (ID empty when not known).
    zones: Vec<(String, String)>,
    /// This installation's marker (`kubeify_db::cloudflare_dns::instance_marker`),
    /// carried by the challenge record's comment like every Cloudflare
    /// object Kubeify creates (the record itself is found by its ID).
    marker: String,
}

/// The TXT record body for a challenge.
#[must_use]
pub fn record_body(marker: &str, fqdn: &str, value: &str) -> NewDnsRecord {
    NewDnsRecord {
        record_type: "TXT".into(),
        name: fqdn.to_owned(),
        content: format!("\"{value}\""),
        ttl: 60,
        proxied: None,
        comment: Some(owned_comment(marker, "ACME challenge")),
        tags: Vec::new(),
    }
}

fn dns_err(e: CfError) -> DnsError {
    match e {
        CfError::Auth(_) | CfError::Forbidden(_) => DnsError::Auth(e.to_string()),
        CfError::Network(m) => DnsError::Network(m),
        other => DnsError::Provider(other.to_string()),
    }
}

impl CloudflareDns {
    /// A provider for `client` with the connection's zones (`marker`:
    /// this installation's).
    #[must_use]
    pub fn new(
        state: &AppState,
        connection: &kubeify_db::cloudflare::Connection,
        client: Client,
        zones: Vec<(String, String)>,
        marker: String,
    ) -> Self {
        Self {
            state: state.clone(),
            connection_id: connection.id,
            org: connection.org_id,
            client,
            zones,
            marker,
        }
    }

    // Never include the challenge value or the request body.
    async fn audit(&self, zone_id: &str, zone_name: &str, hostname: &str, id: &str, op: &str) {
        super::audit::zone(
            &self.state,
            super::audit::ZoneRef {
                org: self.org,
                connection_id: self.connection_id,
                zone_id,
                zone_name,
            },
            "cloudflare.dns.challenge",
            json!({"hostname": hostname, "record_id": id, "op": op, "type": "TXT", "reason": "dns-01"}),
        ).await;
    }

    /// Zone ID and name for `fqdn`.
    async fn zone_for(&self, fqdn: &str) -> Result<(String, String), DnsError> {
        let names: Vec<String> = self.zones.iter().map(|(n, _)| n.clone()).collect();
        let candidates = match configured_zone(fqdn, &names) {
            Some(z) => {
                if let Some((_, id)) = self.zones.iter().find(|(n, id)| *n == z && !id.is_empty()) {
                    return Ok((id.clone(), z));
                }
                vec![z]
            }
            None => candidate_zones(fqdn),
        };
        for name in candidates {
            let found = self.client.zones(Some(&name)).await.map_err(dns_err)?;
            if let Some(z) = found
                .into_iter()
                .find(|z| z.name.eq_ignore_ascii_case(&name))
            {
                return Ok((z.id, name));
            }
        }
        Err(DnsError::NoZone(fqdn.to_owned()))
    }
}

#[async_trait]
impl DnsProvider for CloudflareDns {
    async fn present(&self, fqdn: &str, value: &str) -> Result<TxtRecord, DnsError> {
        let (zone_id, zone) = self.zone_for(fqdn).await?;
        let rec = self
            .client
            .create_dns_record(&zone_id, &record_body(&self.marker, fqdn, value))
            .await
            .map_err(dns_err)?;
        self.audit(&zone_id, &zone, fqdn, &rec.id, "create").await;
        Ok(TxtRecord {
            fqdn: fqdn.to_owned(),
            value: value.to_owned(),
            zone,
            provider_ref: format!("{zone_id}/{}", rec.id),
        })
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), DnsError> {
        let Some((zone_id, id)) = record.provider_ref.split_once('/') else {
            return Ok(());
        };
        if self
            .client
            .remove_dns_record(zone_id, id)
            .await
            .map_err(dns_err)?
        {
            self.audit(zone_id, &record.zone, &record.fqdn, id, "delete")
                .await;
        }
        Ok(())
    }

    async fn test(&self) -> Result<String, DnsError> {
        self.client.verify_token(None).await.map_err(dns_err)?;
        let zones = self.client.zones(None).await.map_err(dns_err)?;
        let names: Vec<String> = zones.into_iter().map(|z| z.name).collect();
        Ok(if names.is_empty() {
            "token valid; it can see no zones".to_owned()
        } else {
            format!("token valid; zones: {}", names.join(", "))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_record() {
        let b = serde_json::to_value(record_body(
            "abcde12345",
            "_acme-challenge.a.example.com",
            "abc",
        ))
        .unwrap();
        assert_eq!(b["content"], "\"abc\"");
        assert_eq!(b["type"], "TXT");
        assert_eq!(b["ttl"], 60);
        assert!(
            b["comment"]
                .as_str()
                .unwrap()
                .starts_with("Managed by Kubeify abcde12345 ")
        );
        assert!(b.get("proxied").is_none());
    }
}
