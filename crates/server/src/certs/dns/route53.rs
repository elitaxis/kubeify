//! Amazon Route 53: REST API signed with AWS Signature Version 4.
//! Credentials are an access key (optionally with a session token);
//! `role_arn` makes Kubeify assume that role through STS first (short-lived
//! credentials, refreshed per operation). The hosted zone is configured
//! (`hosted_zone_id`) or found by name.
//!
//! TXT records at one name form one record set in Route 53, so adding a
//! value reads the set and writes it back with the value added (wildcard
//! and apex authorizations share `_acme-challenge.<base>`); cleanup writes
//! it back without the value, or deletes the set when it is empty.

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    DnsError, DnsProvider, ProviderSpec, TxtRecord, candidate_zones, configured_zone, http,
    network, str_field,
};

const API_VERSION: &str = "2013-04-01";

/// Route 53 settings.
#[derive(Clone)]
pub struct Settings {
    /// API endpoint (`https://route53.amazonaws.com`).
    pub endpoint: String,
    /// STS endpoint (`https://sts.amazonaws.com`).
    pub sts_endpoint: String,
    /// Signing region (`us-east-1` for the global endpoint).
    pub region: String,
    /// Access key ID.
    pub access_key_id: String,
    /// Secret access key.
    pub secret_access_key: Zeroizing<String>,
    /// Session token.
    pub session_token: Option<Zeroizing<String>>,
    /// Hosted zone ID.
    pub hosted_zone_id: Option<String>,
    /// Role to assume.
    pub role_arn: Option<String>,
    /// External ID for the role.
    pub external_id: Option<String>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("endpoint", &self.endpoint)
            .field("access_key_id", &self.access_key_id)
            .field("hosted_zone_id", &self.hosted_zone_id)
            .field("role_arn", &self.role_arn)
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// From a provider spec.
    pub fn from_spec(spec: &ProviderSpec, endpoint: Option<&str>) -> Result<Self, DnsError> {
        let cred = |k| str_field(&spec.credentials, k).map(str::to_owned);
        let cfg = |k| str_field(&spec.config, k).map(str::to_owned);
        Ok(Self {
            endpoint: endpoint
                .unwrap_or("https://route53.amazonaws.com")
                .trim_end_matches('/')
                .to_owned(),
            sts_endpoint: endpoint.map_or_else(
                || "https://sts.amazonaws.com".to_owned(),
                |e| e.trim_end_matches('/').to_owned(),
            ),
            region: cfg("region").unwrap_or_else(|| "us-east-1".to_owned()),
            access_key_id: cred("access_key_id")
                .ok_or_else(|| DnsError::Config("Enter your AWS access key ID.".into()))?,
            secret_access_key: Zeroizing::new(
                cred("secret_access_key")
                    .ok_or_else(|| DnsError::Config("Enter your AWS secret access key.".into()))?,
            ),
            session_token: cred("session_token").map(Zeroizing::new),
            hosted_zone_id: cfg("hosted_zone_id")
                .map(|z| z.trim_start_matches("/hostedzone/").to_owned()),
            role_arn: cfg("role_arn"),
            external_id: cfg("external_id"),
        })
    }
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length.
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| <HmacSha256 as KeyInit>::new(&Default::default()));
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// RFC 3986 encoding as SigV4 wants it (unreserved characters kept).
#[must_use]
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/')
        {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A request to sign.
#[derive(Debug, Clone)]
pub struct SignRequest<'a> {
    /// Method.
    pub method: &'a str,
    /// Host header value.
    pub host: &'a str,
    /// Path (already absolute).
    pub path: &'a str,
    /// Query parameters (unencoded).
    pub query: &'a [(&'a str, &'a str)],
    /// Extra headers to sign (lowercase names).
    pub headers: &'a [(&'a str, &'a str)],
    /// Body.
    pub payload: &'a [u8],
}

/// SigV4: returns `(authorization, x-amz-date, canonical query string)`.
#[must_use]
pub fn sign_v4(
    req: &SignRequest<'_>,
    access_key_id: &str,
    secret: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    now: OffsetDateTime,
) -> (String, String, String) {
    let amz_date = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let date = &amz_date[..8];
    let mut q: Vec<(String, String)> = req
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    q.sort();
    let canonical_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), req.host.to_owned()),
        ("x-amz-date".into(), amz_date.clone()),
    ];
    if let Some(t) = session_token {
        headers.push(("x-amz-security-token".into(), t.to_owned()));
    }
    for (k, v) in req.headers {
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        uri_encode(req.path, true),
        canonical_query,
        canonical_headers,
        signed_headers,
        hex::encode(Sha256::digest(req.payload))
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    (
        format!(
            "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        ),
        amz_date,
        canonical_query,
    )
}

/// The first `<tag>…</tag>` text in an XML document (enough for these
/// fixed-shape responses).
#[must_use]
pub fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

/// Every `<tag>…</tag>` text.
#[must_use]
pub fn xml_all<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after = &rest[s + open.len()..];
        let Some(e) = after.find(&close) else { break };
        out.push(&after[..e]);
        rest = &after[e + close.len()..];
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// A ChangeResourceRecordSets body for one TXT record set.
#[must_use]
pub fn change_body(action: &str, fqdn: &str, values: &[String]) -> String {
    let records: String = values
        .iter()
        .map(|v| {
            format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                xml_escape(&format!("\"{v}\""))
            )
        })
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/{API_VERSION}/\"><ChangeBatch><Comment>Kubeify ACME DNS-01</Comment><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{}.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
        fqdn.trim_end_matches('.')
    )
}

struct Creds {
    key: String,
    secret: Zeroizing<String>,
    token: Option<Zeroizing<String>>,
}

/// The Route 53 provider.
#[derive(Debug)]
pub struct Route53 {
    s: Settings,
    zones: Vec<String>,
}

impl Route53 {
    /// A provider with `settings`.
    #[must_use]
    pub fn new(s: Settings, zones: &[String]) -> Self {
        Self {
            s,
            zones: zones.to_vec(),
        }
    }

    async fn creds(&self) -> Result<Creds, DnsError> {
        let base = Creds {
            key: self.s.access_key_id.clone(),
            secret: self.s.secret_access_key.clone(),
            token: self.s.session_token.clone(),
        };
        let Some(role) = &self.s.role_arn else {
            return Ok(base);
        };
        let mut query = vec![
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", role.as_str()),
            ("RoleSessionName", "kubeify-acme"),
            ("DurationSeconds", "900"),
        ];
        if let Some(x) = &self.s.external_id {
            query.push(("ExternalId", x.as_str()));
        }
        let xml = self
            .signed(&base, "sts", &self.s.sts_endpoint, "GET", "/", &query, b"")
            .await?;
        let get = |t| xml_text(&xml, t).map(xml_unescape);
        Ok(Creds {
            key: get("AccessKeyId")
                .ok_or_else(|| DnsError::Auth("AWS didn’t return credentials.".into()))?,
            secret: Zeroizing::new(
                get("SecretAccessKey")
                    .ok_or_else(|| DnsError::Auth("AWS didn’t return credentials.".into()))?,
            ),
            token: get("SessionToken").map(Zeroizing::new),
        })
    }

    #[expect(clippy::too_many_arguments, reason = "one signed AWS call")]
    async fn signed(
        &self,
        creds: &Creds,
        service: &str,
        endpoint: &str,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: &[u8],
    ) -> Result<String, DnsError> {
        let url = reqwest::Url::parse(endpoint)
            .map_err(|_| DnsError::Config("Check the Route 53 address.".into()))?;
        let host = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => return Err(DnsError::Config("Check the Route 53 address.".into())),
        };
        let region = if service == "sts" {
            "us-east-1"
        } else {
            self.s.region.as_str()
        };
        let headers: &[(&str, &str)] = if body.is_empty() {
            &[]
        } else {
            &[("content-type", "application/xml")]
        };
        let (auth, date, qs) = sign_v4(
            &SignRequest {
                method,
                host: &host,
                path,
                query,
                headers,
                payload: body,
            },
            &creds.key,
            &creds.secret,
            creds.token.as_deref().map(|t| t.as_str()),
            region,
            service,
            OffsetDateTime::now_utc(),
        );
        let full = if qs.is_empty() {
            format!(
                "{}{}",
                endpoint.trim_end_matches('/'),
                uri_encode(path, true)
            )
        } else {
            format!(
                "{}{}?{qs}",
                endpoint.trim_end_matches('/'),
                uri_encode(path, true)
            )
        };
        let mut req = http()
            .request(
                method
                    .parse()
                    .map_err(|_| DnsError::Config("method".into()))?,
                full,
            )
            .header("authorization", auth)
            .header("x-amz-date", date);
        if let Some(t) = &creds.token {
            req = req.header("x-amz-security-token", t.as_str());
        }
        if !body.is_empty() {
            req = req
                .header("content-type", "application/xml")
                .body(body.to_vec());
        }
        let resp = req.send().await.map_err(network)?;
        let status = resp.status();
        // Bounded: a misbehaving endpoint cannot make Kubeify buffer
        // without limit.
        let bytes = crate::outbound::read_capped(resp, 4 * 1024 * 1024)
            .await
            .map_err(|e| DnsError::Network(e.to_string()))?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if status.is_success() {
            return Ok(text);
        }
        let msg = xml_text(&text, "Message").map_or_else(|| status.to_string(), xml_unescape);
        if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::UNAUTHORIZED {
            Err(DnsError::Auth(msg))
        } else {
            Err(DnsError::Provider(msg))
        }
    }

    async fn zone_for(&self, creds: &Creds, fqdn: &str) -> Result<(String, String), DnsError> {
        if let Some(id) = &self.s.hosted_zone_id {
            let zone = configured_zone(fqdn, &self.zones).unwrap_or_default();
            return Ok((id.clone(), zone));
        }
        let candidates = match configured_zone(fqdn, &self.zones) {
            Some(z) => vec![z],
            None => candidate_zones(fqdn),
        };
        for name in candidates {
            let xml = self
                .signed(
                    creds,
                    "route53",
                    &self.s.endpoint,
                    "GET",
                    &format!("/{API_VERSION}/hostedzonesbyname"),
                    &[("dnsname", name.as_str()), ("maxitems", "1")],
                    b"",
                )
                .await?;
            let names = xml_all(&xml, "Name");
            let ids = xml_all(&xml, "Id");
            if let (Some(n), Some(id)) = (names.first(), ids.first())
                && n.trim_end_matches('.').eq_ignore_ascii_case(&name)
            {
                return Ok((id.trim_start_matches("/hostedzone/").to_owned(), name));
            }
        }
        Err(DnsError::NoZone(fqdn.to_owned()))
    }

    async fn current_values(
        &self,
        creds: &Creds,
        zone_id: &str,
        fqdn: &str,
    ) -> Result<Vec<String>, DnsError> {
        let name = format!("{}.", fqdn.trim_end_matches('.'));
        let xml = self
            .signed(
                creds,
                "route53",
                &self.s.endpoint,
                "GET",
                &format!("/{API_VERSION}/hostedzone/{zone_id}/rrset"),
                &[("name", name.as_str()), ("type", "TXT"), ("maxitems", "1")],
                b"",
            )
            .await?;
        // Only the set named exactly fqdn (the listing starts there).
        let Some(set) = xml_text(&xml, "ResourceRecordSet") else {
            return Ok(Vec::new());
        };
        let same = xml_text(set, "Name").is_some_and(|n| n.eq_ignore_ascii_case(&name))
            && xml_text(set, "Type") == Some("TXT");
        if !same {
            return Ok(Vec::new());
        }
        Ok(xml_all(set, "Value")
            .into_iter()
            .map(|v| xml_unescape(v).trim_matches('"').to_owned())
            .collect())
    }

    async fn change(
        &self,
        creds: &Creds,
        zone_id: &str,
        action: &str,
        fqdn: &str,
        values: &[String],
    ) -> Result<(), DnsError> {
        let body = change_body(action, fqdn, values);
        let xml = self
            .signed(
                creds,
                "route53",
                &self.s.endpoint,
                "POST",
                &format!("/{API_VERSION}/hostedzone/{zone_id}/rrset"),
                &[],
                body.as_bytes(),
            )
            .await?;
        // Wait (bounded) for the change to reach Route 53's servers.
        let Some(change) =
            xml_text(&xml, "Id").map(|i| i.trim_start_matches("/change/").to_owned())
        else {
            return Ok(());
        };
        for _ in 0..60 {
            let x = self
                .signed(
                    creds,
                    "route53",
                    &self.s.endpoint,
                    "GET",
                    &format!("/{API_VERSION}/change/{change}"),
                    &[],
                    b"",
                )
                .await?;
            if xml_text(&x, "Status") == Some("INSYNC") {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for Route53 {
    async fn present(&self, fqdn: &str, value: &str) -> Result<TxtRecord, DnsError> {
        let creds = self.creds().await?;
        let (zone_id, zone) = self.zone_for(&creds, fqdn).await?;
        let mut values = self.current_values(&creds, &zone_id, fqdn).await?;
        if !values.iter().any(|v| v == value) {
            values.push(value.to_owned());
        }
        self.change(&creds, &zone_id, "UPSERT", fqdn, &values)
            .await?;
        Ok(TxtRecord {
            fqdn: fqdn.to_owned(),
            value: value.to_owned(),
            zone,
            provider_ref: zone_id,
        })
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), DnsError> {
        let creds = self.creds().await?;
        let zone_id = record.provider_ref.as_str();
        let values = self.current_values(&creds, zone_id, &record.fqdn).await?;
        if !values.contains(&record.value) {
            return Ok(());
        }
        let rest: Vec<String> = values
            .iter()
            .filter(|v| **v != record.value)
            .cloned()
            .collect();
        if rest.is_empty() {
            self.change(&creds, zone_id, "DELETE", &record.fqdn, &values)
                .await
        } else {
            self.change(&creds, zone_id, "UPSERT", &record.fqdn, &rest)
                .await
        }
    }

    async fn test(&self) -> Result<String, DnsError> {
        let creds = self.creds().await?;
        if let Some(id) = &self.s.hosted_zone_id {
            let xml = self
                .signed(
                    &creds,
                    "route53",
                    &self.s.endpoint,
                    "GET",
                    &format!("/{API_VERSION}/hostedzone/{id}"),
                    &[],
                    b"",
                )
                .await?;
            return Ok(format!(
                "The credentials work for the hosted zone {}.",
                xml_text(&xml, "Name").unwrap_or(id)
            ));
        }
        let xml = self
            .signed(
                &creds,
                "route53",
                &self.s.endpoint,
                "GET",
                &format!("/{API_VERSION}/hostedzone"),
                &[("maxitems", "50")],
                b"",
            )
            .await?;
        let names = xml_all(&xml, "Name");
        Ok(if names.is_empty() {
            "The credentials work, but Kubeify can’t see any hosted zones.".to_owned()
        } else {
            format!("The credentials work. Hosted zones: {}.", names.join(", "))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS Signature Version 4 test suite, `get-vanilla`.
    #[test]
    fn sigv4_matches_the_aws_test_suite() {
        let now = OffsetDateTime::from_unix_timestamp(1_440_938_160)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH); // 2015-08-30T12:36:00Z
        let (auth, date, qs) = sign_v4(
            &SignRequest {
                method: "GET",
                host: "example.amazonaws.com",
                path: "/",
                query: &[],
                headers: &[],
                payload: b"",
            },
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "service",
            now,
        );
        assert_eq!(date, "20150830T123600Z");
        assert_eq!(qs, "");
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    /// `get-vanilla-query-order-key-case`: parameters sorted.
    #[test]
    fn sigv4_sorts_query_parameters() {
        let now = OffsetDateTime::from_unix_timestamp(1_440_938_160)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let (auth, _, qs) = sign_v4(
            &SignRequest {
                method: "GET",
                host: "example.amazonaws.com",
                path: "/",
                query: &[("Param2", "value2"), ("Param1", "value1")],
                headers: &[],
                payload: b"",
            },
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "service",
            now,
        );
        assert_eq!(qs, "Param1=value1&Param2=value2");
        assert!(auth.ends_with(
            "Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
        ));
    }

    #[test]
    fn xml_helpers_and_bodies() {
        let xml = "<a><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Id>/x</Id></a>";
        assert_eq!(xml_text(xml, "Id"), Some("/hostedzone/Z1"));
        assert_eq!(xml_all(xml, "Id"), vec!["/hostedzone/Z1", "/x"]);
        let b = change_body(
            "UPSERT",
            "_acme-challenge.example.com",
            &["v1".into(), "v2".into()],
        );
        assert!(b.contains("<Action>UPSERT</Action>"));
        assert!(b.contains("<Name>_acme-challenge.example.com.</Name>"));
        assert!(b.contains("<Value>&quot;v1&quot;</Value>"));
        assert!(b.contains("<Value>&quot;v2&quot;</Value>"));
        assert_eq!(uri_encode("a b/c", true), "a%20b/c");
        assert_eq!(uri_encode("a.b-c_d~", false), "a.b-c_d~");
    }
}
