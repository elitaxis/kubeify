//! RFC 2136 dynamic DNS update signed with TSIG (RFC 8945): works with
//! BIND, Knot, PowerDNS and most self-hosted primaries. Settings: the
//! primary's address (`server`, `ip[:port]`), the TSIG key name, algorithm
//! (`hmac-sha256` default, `hmac-sha384`, `hmac-sha512`) and secret
//! (base64, stored encrypted). The zone comes from the provider's zones
//! (longest suffix) or the server's SOA answer.

use std::net::SocketAddr;

use async_trait::async_trait;
use base64::Engine as _;
use hickory_proto::op::{Message, ResponseCode, update_message};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
use hickory_proto::rr::{Name, RData, Record, RecordSet, RecordType, TSigner};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::wire::{exchange, query_message};
use super::{DnsError, DnsProvider, ProviderSpec, TxtRecord, configured_zone, str_field};

/// TSIG fudge (seconds of clock skew accepted).
pub const FUDGE: u16 = 300;

/// RFC 2136 settings.
#[derive(Clone)]
pub struct Settings {
    /// Primary server.
    pub server: SocketAddr,
    /// TSIG key name.
    pub key_name: String,
    /// TSIG algorithm.
    pub algorithm: TsigAlgorithm,
    /// TSIG secret.
    pub secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("server", &self.server)
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

/// Parses an algorithm name.
#[must_use]
pub fn algorithm(name: &str) -> Option<TsigAlgorithm> {
    match name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "hmac-sha256" => Some(TsigAlgorithm::HmacSha256),
        "hmac-sha384" => Some(TsigAlgorithm::HmacSha384),
        "hmac-sha512" => Some(TsigAlgorithm::HmacSha512),
        _ => None,
    }
}

impl Settings {
    /// From a provider spec; `(field, message)` on error.
    pub fn from_spec(spec: &ProviderSpec) -> Result<Self, (&'static str, String)> {
        let server = str_field(&spec.config, "server").unwrap_or_default();
        let server = server
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| {
                server
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            })
            .ok_or((
                "config",
                "Enter the DNS server’s IP address, optionally followed by a port.".to_owned(),
            ))?;
        let key_name = str_field(&spec.config, "tsig_key_name")
            .ok_or(("config", "Enter the TSIG key name.".to_owned()))?;
        if Name::from_ascii(key_name).is_err() {
            return Err(("config", "Use a valid DNS name for the TSIG key.".into()));
        }
        let algorithm =
            algorithm(str_field(&spec.config, "tsig_algorithm").unwrap_or("")).ok_or((
                "config",
                "Choose hmac-sha256, hmac-sha384 or hmac-sha512.".to_owned(),
            ))?;
        let secret = str_field(&spec.credentials, "tsig_secret").unwrap_or_default();
        let secret = base64::engine::general_purpose::STANDARD
            .decode(secret)
            .map_err(|_| {
                (
                    "credentials",
                    "Use a TSIG secret encoded in base64.".to_owned(),
                )
            })?;
        if secret.is_empty() {
            return Err(("credentials", "Enter the TSIG secret.".into()));
        }
        Ok(Self {
            server,
            key_name: key_name.to_owned(),
            algorithm,
            secret: Zeroizing::new(secret),
        })
    }

    fn signer(&self) -> Result<TSigner, DnsError> {
        let name = Name::from_ascii(&self.key_name)
            .map_err(|_| DnsError::Config("Check the TSIG key name.".into()))?;
        TSigner::new(self.secret.to_vec(), self.algorithm.clone(), name, FUDGE)
            .map_err(|e| DnsError::Config(format!("TSIG: {e}")))
    }
}

fn fqdn_name(s: &str) -> Result<Name, DnsError> {
    Name::from_ascii(format!("{}.", s.trim_end_matches('.')))
        .map_err(|_| DnsError::Config(format!("Check the DNS name {s}.")))
}

fn rrset(fqdn: &Name, value: &str) -> Result<RecordSet, DnsError> {
    let txt = TXT::try_from(value.to_owned()).map_err(|_| {
        DnsError::Config("Check the TXT record value at your domain provider.".into())
    })?;
    let record = Record::from_rdata(fqdn.clone(), 60, RData::TXT(txt));
    let mut set = RecordSet::new(fqdn.clone(), RecordType::TXT, 0);
    set.insert(record, 0);
    Ok(set)
}

/// The signed UPDATE that adds (`add`) or removes one TXT value.
pub fn update_message(
    settings: &Settings,
    zone: &str,
    fqdn: &str,
    value: &str,
    add: bool,
    now: OffsetDateTime,
) -> Result<Message, DnsError> {
    let zone_name = fqdn_name(zone)?;
    let name = fqdn_name(fqdn)?;
    if !zone_name.zone_of(&name) {
        return Err(DnsError::Config(format!(
            "The name {fqdn} is outside the DNS zone {zone}."
        )));
    }
    let set = rrset(&name, value)?;
    let mut msg = if add {
        update_message::append(set, zone_name, false, false)
    } else {
        update_message::delete_by_rdata(set, zone_name, false)
    };
    let signer = settings.signer()?;
    let inception = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    msg.finalize(&signer, inception).map_err(|e| {
        DnsError::Config(format!(
            "Kubeify couldn’t sign the DNS update with TSIG. Details: {e}"
        ))
    })?;
    Ok(msg)
}

/// The RFC 2136 provider.
#[derive(Debug)]
pub struct Rfc2136 {
    s: Settings,
    zones: Vec<String>,
}

impl Rfc2136 {
    /// A provider with `settings`.
    #[must_use]
    pub fn new(s: Settings, zones: &[String]) -> Self {
        Self {
            s,
            zones: zones.to_vec(),
        }
    }

    /// The zone holding `fqdn`: configured, else the SOA owner the server
    /// reports.
    async fn zone_for(&self, fqdn: &str) -> Result<String, DnsError> {
        if let Some(z) = configured_zone(fqdn, &self.zones) {
            return Ok(z);
        }
        let resp = exchange(
            self.s.server,
            &query_message(fqdn, RecordType::SOA, false)?,
            false,
        )
        .await?;
        resp.answers
            .iter()
            .chain(resp.authorities.iter())
            .find(|r| r.record_type() == RecordType::SOA)
            .map(|r| r.name.to_ascii().trim_end_matches('.').to_owned())
            .ok_or_else(|| DnsError::NoZone(fqdn.to_owned()))
    }

    async fn send(&self, msg: &Message) -> Result<(), DnsError> {
        let resp = exchange(self.s.server, msg, true).await?;
        match resp.metadata.response_code {
            ResponseCode::NoError => Ok(()),
            ResponseCode::NotAuth | ResponseCode::Refused => Err(DnsError::Auth(format!(
                "The DNS server rejected the update. Details: {}",
                resp.metadata.response_code
            ))),
            other => Err(DnsError::Provider(format!(
                "The DNS update failed. Details: {other}"
            ))),
        }
    }
}

#[async_trait]
impl DnsProvider for Rfc2136 {
    async fn present(&self, fqdn: &str, value: &str) -> Result<TxtRecord, DnsError> {
        let zone = self.zone_for(fqdn).await?;
        let msg = update_message(&self.s, &zone, fqdn, value, true, OffsetDateTime::now_utc())?;
        self.send(&msg).await?;
        Ok(TxtRecord {
            fqdn: fqdn.to_owned(),
            value: value.to_owned(),
            zone,
            provider_ref: String::new(),
        })
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), DnsError> {
        let msg = update_message(
            &self.s,
            &record.zone,
            &record.fqdn,
            &record.value,
            false,
            OffsetDateTime::now_utc(),
        )?;
        self.send(&msg).await
    }

    async fn test(&self) -> Result<String, DnsError> {
        // Adding and removing a harmless TXT record proves the key works.
        let zone = match self.zones.first() {
            Some(z) => z.trim_end_matches('.').to_owned(),
            None => {
                return Err(DnsError::Config(
                    "To test the key, add the DNS zone this server manages.".into(),
                ));
            }
        };
        let fqdn = format!("_kubeify-test.{zone}");
        let value = format!("kubeify-{}", OffsetDateTime::now_utc().unix_timestamp());
        let rec = self.present(&fqdn, &value).await?;
        self.cleanup(&rec).await?;
        Ok(format!("The DNS server accepted the update for {zone}."))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::DNSClass;
    use serde_json::json;

    use super::*;

    fn settings() -> Settings {
        Settings::from_spec(&ProviderSpec {
            kind: super::super::Kind::Rfc2136,
            config: json!({"server": "192.0.2.53", "tsig_key_name": "acme-key."}),
            credentials: json!({"tsig_secret": base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef0123456789abcdef")}),
        })
        .unwrap()
    }

    #[test]
    fn update_messages_are_well_formed_and_signed() {
        let s = settings();
        assert_eq!(s.server, "192.0.2.53:53".parse().unwrap());
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let add = update_message(
            &s,
            "example.com",
            "_acme-challenge.a.example.com",
            "tok",
            true,
            now,
        )
        .unwrap();
        // Round trip through the wire format.
        let wire = add.to_vec().unwrap();
        let back = Message::from_vec(&wire).unwrap();
        assert_eq!(back.metadata.op_code, OpCode::Update);
        // Zone section: example.com SOA.
        assert_eq!(back.queries.len(), 1);
        assert_eq!(back.queries[0].name().to_ascii(), "example.com.");
        assert_eq!(back.queries[0].query_type(), RecordType::SOA);
        // Update section (authorities): the TXT record, class IN, TTL 60.
        let up = &back.authorities[0];
        assert_eq!(up.name.to_ascii(), "_acme-challenge.a.example.com.");
        assert_eq!(up.dns_class, DNSClass::IN);
        assert_eq!(up.ttl, 60);
        match &up.data {
            RData::TXT(t) => assert_eq!(t.txt_data[0].as_ref(), b"tok"),
            other => panic!("not TXT: {other:?}"),
        }
        // Signed with the key, verifiable with the same secret.
        let sig = back.signature().expect("TSIG record");
        assert_eq!(sig.name.to_ascii(), "acme-key.");
        let signer = s.signer().unwrap();
        signer
            .verify_message_byte(&wire, None, true)
            .expect("valid TSIG");
        // A different secret does not verify.
        let mut other = s.clone();
        other.secret = Zeroizing::new(b"another-secret-another-secret!!!".to_vec());
        assert!(
            other
                .signer()
                .unwrap()
                .verify_message_byte(&wire, None, true)
                .is_err()
        );

        // Removal: class NONE, TTL 0.
        let del = update_message(
            &s,
            "example.com",
            "_acme-challenge.a.example.com",
            "tok",
            false,
            now,
        )
        .unwrap();
        let del = Message::from_vec(&del.to_vec().unwrap()).unwrap();
        assert_eq!(del.authorities[0].dns_class, DNSClass::NONE);
        assert_eq!(del.authorities[0].ttl, 0);

        // Names outside the zone are refused (never a panic).
        assert!(
            update_message(
                &s,
                "example.org",
                "_acme-challenge.a.example.com",
                "t",
                true,
                now
            )
            .is_err()
        );
    }

    #[test]
    fn settings_validation() {
        assert!(algorithm("HMAC-SHA512.").is_some());
        assert!(algorithm("hmac-md5").is_none());
        let bad = ProviderSpec {
            kind: super::super::Kind::Rfc2136,
            config: json!({"server": "192.0.2.53:5353", "tsig_key_name": "k"}),
            credentials: json!({"tsig_secret": "not base64!"}),
        };
        assert_eq!(Settings::from_spec(&bad).unwrap_err().0, "credentials");
        let dbg = format!("{:?}", settings());
        assert!(!dbg.contains("0123456789"));
    }
}
