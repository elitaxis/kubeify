//! Authenticated Origin Pulls with Kubeify's own client certificate
//! (decision n78, review fix for Opus M5): per-hostname AOP.
//!
//! Cloudflare's shared origin-pull certificate (global AOP, the zone
//! setting `tls_client_auth`) is the same for every Cloudflare customer:
//! anyone can point a zone of their own at a server's address and pass an
//! edge that only checks it. Per-hostname AOP lets a zone present a client
//! certificate of its own for named host names only, so the edges can
//! require a certificate only this installation's zones present.
//!
//! - Per zone and connection, Kubeify generates a CA and a client
//!   certificate it signs (ECDSA P-256, 10 years), uploads the certificate
//!   with its key (`POST /zones/{id}/origin_tls_client_auth/hostnames/certificates`)
//!   and keeps only the public parts: the private keys are never stored
//!   (a lost certificate is replaced by a new pair). One certificate serves
//!   at most [`HOSTS_PER_CERT`] names (Cloudflare's limit per certificate).
//! - Each proxied name of Kubeify's is associated with it
//!   (`PUT …/origin_tls_client_auth/hostnames`, `enabled: true`; `null`
//!   removes it). Other names of the zone are never touched (per-hostname
//!   settings apply to the named host only).
//! - The edges trust, per name: Kubeify's CA once the association is
//!   `active`; Kubeify's CA *and* Cloudflare's shared CA while it is being
//!   deployed (no gap whichever Cloudflare presents) or for names carrying
//!   customer domains (Cloudflare does not document which certificate a
//!   custom hostname's request presents); Cloudflare's shared CA alone when
//!   the upload is not possible (`aop_mode = shared`: no SSL and
//!   Certificates permission, or Cloudflare refused it), with a warning on
//!   the name.
//!
//! *Verified against Cloudflare's public docs (2026-12-11)*: the
//! per-hostname certificate upload (`certificate`, `private_key`; leaf
//! certificates only), the association (`config: [{hostname, cert_id,
//! enabled}]`, `null` invalidates it, at most 100 host names per
//! certificate, `status` values), that per-hostname certificates take
//! precedence over zone-level and global ones for their host name, and the
//! permission (SSL and Certificates Write). *Not verifiable without an
//! account*: the certificate list and delete paths (`GET`/`DELETE
//! …/hostnames/certificates[/{id}]`), and which certificate a custom
//! hostname's request presents.

use std::collections::{BTreeMap, BTreeSet};

use kubeify_db::cloudflare_dns::ZoneState;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::check::{Capability, ZoneEntry};
use super::client::{CfError, Client, HostnameAuthConfig};
use super::plan;

/// Most host names Cloudflare associates with one client certificate.
pub const HOSTS_PER_CERT: usize = 100;
/// Most association states read again per pass (pending ones first).
const MAX_STATUS_READS: usize = 50;

/// A generated client certificate and its CA.
pub struct ClientCert {
    /// The CA's certificate (PEM): what the edges trust.
    pub ca_pem: String,
    /// The client certificate (PEM), signed by the CA.
    pub leaf_pem: String,
    /// The client certificate's key (PKCS#8 PEM): sent to Cloudflare once,
    /// never stored.
    pub key_pem: Zeroizing<String>,
}

impl std::fmt::Debug for ClientCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCert")
            .field("ca_pem", &self.ca_pem)
            .field("leaf_pem", &self.leaf_pem)
            .finish_non_exhaustive()
    }
}

/// Generates a CA and a client certificate signed by it.
///
/// # Errors
///
/// Key or certificate generation errors.
pub fn generate(marker: &str, zone: &str) -> Result<ClientCert, rcgen::Error> {
    let now = OffsetDateTime::now_utc();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.distinguished_name.push(
        DnType::CommonName,
        format!("Kubeify origin pull CA {marker} {zone}"),
    );
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = now - time::Duration::hours(1);
    ca.not_after = now + time::Duration::days(3660);
    let ca_cert = ca.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca, &ca_key);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut leaf = CertificateParams::new(Vec::<String>::new())?;
    leaf.distinguished_name.push(
        DnType::CommonName,
        format!("Kubeify origin pull {marker} {zone}"),
    );
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    leaf.not_before = now - time::Duration::hours(1);
    leaf.not_after = now + time::Duration::days(3650);
    let leaf_cert = leaf.signed_by(&key, &issuer)?;
    Ok(ClientCert {
        ca_pem: ca_cert.pem(),
        leaf_pem: leaf_cert.pem(),
        key_pem: Zeroizing::new(key.serialize_pem()),
    })
}

/// One of Kubeify's client certificates in a zone (`zone_state.aop_certs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertEntry {
    /// Cloudflare's ID (None: uploaded without an answer; looked up by its
    /// certificate next time).
    #[serde(default)]
    pub id: Option<String>,
    /// The CA that signed it.
    pub ca: String,
    /// The certificate.
    pub pem: String,
    /// Host names associated with it.
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// The stored certificates.
#[must_use]
pub fn entries(zs: &ZoneState) -> Vec<CertEntry> {
    serde_json::from_value(zs.aop_certs.clone()).unwrap_or_default()
}

/// The stored association states (`host → status`; `cert` alongside).
#[must_use]
pub fn host_states(zs: &ZoneState) -> BTreeMap<String, (String, String)> {
    zs.aop_hosts
        .as_object()
        .map(|o| {
            o.iter()
                .map(|(h, v)| {
                    (
                        h.clone(),
                        (
                            v["cert"].as_str().unwrap_or_default().to_owned(),
                            v["status"].as_str().unwrap_or_default().to_owned(),
                        ),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn store_hosts(zs: &mut ZoneState, m: &BTreeMap<String, (String, String)>) {
    zs.aop_hosts = Value::Object(
        m.iter()
            .map(|(h, (c, s))| (h.clone(), json!({"cert": c, "status": s})))
            .collect(),
    );
}

fn store_entries(zs: &mut ZoneState, e: &[CertEntry]) {
    zs.aop_certs = serde_json::to_value(e).unwrap_or_else(|_| json!([]));
    let mut cas: Vec<String> = e
        .iter()
        .filter(|c| c.id.is_some())
        .map(|c| c.ca.clone())
        .collect();
    cas.sort();
    cas.dedup();
    zs.aop_ca = (!cas.is_empty()).then(|| cas.concat());
}

/// Whether Cloudflare's answer is a refusal that keeps happening (missing
/// permission, plan, a body it does not accept): Kubeify then uses the
/// shared certificate.
fn refusal(e: &CfError) -> bool {
    matches!(
        e,
        CfError::Forbidden(_) | CfError::Auth(_) | CfError::Invalid { .. } | CfError::NotFound(_)
    )
}

fn same_pem(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.split_whitespace().collect::<String>();
    norm(a) == norm(b)
}

/// What [`sync`] needs.
#[derive(Debug)]
pub struct Sync<'a> {
    /// The API client of the zone's connection.
    pub client: &'a Client,
    /// The zone.
    pub zone: &'a ZoneEntry,
    /// This installation's marker.
    pub marker: &'a str,
    /// Proxied names that should present Kubeify's certificate (empty:
    /// remove every association and certificate).
    pub hosts: &'a [String],
    /// Re-read every association's state (drift), not only pending ones.
    pub drift: bool,
    /// Per-hostname AOP is wanted at all (`cloudflare.authenticated_origin_pulls`).
    pub enabled: bool,
}

/// Brings the zone's per-hostname client certificates and associations in
/// line with `s.hosts`. `save` persists `zs` before an upload (so a lost
/// answer can be recognised later). Returns whether what the edges should
/// trust changed.
pub async fn sync<F, Fut>(s: &Sync<'_>, zs: &mut ZoneState, mut save: F) -> bool
where
    F: FnMut(ZoneState) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let before = (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone());
    let want: BTreeSet<String> = if s.enabled {
        s.hosts
            .iter()
            .filter(|h| !h.starts_with("*."))
            .cloned()
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut certs = entries(zs);
    let mut states = host_states(zs);
    if want.is_empty() && certs.is_empty() && states.is_empty() {
        zs.aop_mode = if s.enabled && !s.hosts.is_empty() {
            "shared"
        } else {
            "none"
        }
        .into();
        store_entries(zs, &certs);
        return before != (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone());
    }
    if !want.is_empty() && !plan::may(s.zone, Capability::SslCertificates) {
        zs.aop_mode = "shared".into();
        zs.aop_detail = Some(format!(
            "Kubeify's own origin-pull certificate needs SSL and Certificates Edit on {}; Cloudflare's shared certificate is used (any Cloudflare customer can present it)",
            s.zone.name
        ));
        return before != (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone());
    }
    let result: Result<(), CfError> = async {
        // 1. Certificates uploaded without an answer: found by their PEM,
        //    else forgotten (their key is gone; a new pair replaces them).
        if certs.iter().any(|c| c.id.is_none()) {
            let listed = s.client.hostname_client_certs(&s.zone.id).await?;
            for c in certs.iter_mut().filter(|c| c.id.is_none()) {
                c.id = listed
                    .iter()
                    .find(|l| {
                        l.certificate
                            .as_deref()
                            .is_some_and(|p| same_pem(p, &c.pem))
                    })
                    .map(|l| l.id.clone());
            }
            certs.retain(|c| c.id.is_some());
        }
        // 2. Host names to certificates: kept where they are, new ones
        //    where there is room, else on a new certificate.
        for c in &mut certs {
            c.hosts.retain(|h| want.contains(h));
        }
        let placed: BTreeSet<String> = certs.iter().flat_map(|c| c.hosts.clone()).collect();
        for h in want.iter().filter(|h| !placed.contains(*h)) {
            if let Some(c) = certs.iter_mut().find(|c| c.hosts.len() < HOSTS_PER_CERT) {
                c.hosts.push(h.clone());
                continue;
            }
            let g = generate(s.marker, &s.zone.name).map_err(|e| {
                CfError::Decode(format!("cannot generate a client certificate: {e}"))
            })?;
            certs.push(CertEntry {
                id: None,
                ca: g.ca_pem.clone(),
                pem: g.leaf_pem.clone(),
                hosts: vec![h.clone()],
            });
            store_entries(zs, &certs);
            save(zs.clone()).await;
            let up = s
                .client
                .upload_hostname_client_cert(&s.zone.id, &g.leaf_pem, &g.key_pem)
                .await?;
            if let Some(last) = certs.last_mut() {
                last.id = Some(up.id);
            }
        }
        // 3. Associations: new or moved names on, gone names removed.
        let mut config = Vec::new();
        for c in &certs {
            let Some(id) = &c.id else { continue };
            for h in &c.hosts {
                if states.get(h).is_none_or(|(cert, _)| cert != id) {
                    config.push(HostnameAuthConfig {
                        hostname: h.clone(),
                        cert_id: id.clone(),
                        enabled: Some(true),
                    });
                }
            }
        }
        for (h, (cert, _)) in &states {
            if !want.contains(h) && !cert.is_empty() {
                config.push(HostnameAuthConfig {
                    hostname: h.clone(),
                    cert_id: cert.clone(),
                    enabled: None,
                });
            }
        }
        if !config.is_empty() {
            let answer = s
                .client
                .set_hostname_client_auth(&s.zone.id, &config)
                .await?;
            for cfg in &config {
                if cfg.enabled.is_none() {
                    states.remove(&cfg.hostname);
                    continue;
                }
                let status = answer
                    .iter()
                    .find(|a| a.hostname == cfg.hostname)
                    .and_then(|a| a.status.clone())
                    .unwrap_or_else(|| "pending_deployment".into());
                states.insert(cfg.hostname.clone(), (cfg.cert_id.clone(), status));
            }
        }
        // 4. States still being deployed (or all of them, for drift).
        let mut reads: Vec<String> = states
            .iter()
            .filter(|(_, (_, st))| st != "active")
            .map(|(h, _)| h.clone())
            .collect();
        if s.drift {
            reads.extend(
                states
                    .iter()
                    .filter(|(_, (_, st))| st == "active")
                    .map(|(h, _)| h.clone()),
            );
        }
        for h in reads.into_iter().take(MAX_STATUS_READS) {
            match s.client.hostname_client_auth(&s.zone.id, &h).await {
                Ok(a) => {
                    if let Some(e) = states.get_mut(&h) {
                        e.1 = if a.enabled == Some(false)
                            || a.cert_id.as_deref() != Some(e.0.as_str())
                        {
                            "disabled".into()
                        } else {
                            a.status.unwrap_or_else(|| "pending_deployment".into())
                        };
                    }
                }
                Err(CfError::NotFound(_)) => {
                    // Gone at Cloudflare: associated again next time.
                    states.remove(&h);
                }
                Err(e) => return Err(e),
            }
        }
        // 5. Certificates nothing uses any more.
        let mut kept = Vec::new();
        for c in certs.drain(..) {
            if c.hosts.is_empty() {
                if let Some(id) = &c.id {
                    s.client.delete_hostname_client_cert(&s.zone.id, id).await?;
                }
            } else {
                kept.push(c);
            }
        }
        certs = kept;
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            zs.aop_mode = if certs.is_empty() { "none" } else { "own" }.into();
            if zs.aop_mode == "own" {
                zs.aop_detail = None;
            }
        }
        Err(e) if refusal(&e) => {
            tracing::info!(zone = %s.zone.name, error = %e, "per-hostname authenticated origin pulls refused; using Cloudflare's shared certificate");
            certs.retain(|c| c.id.is_some());
            zs.aop_mode = if certs.is_empty() { "shared" } else { "own" }.into();
            zs.aop_detail = Some(format!(
                "Cloudflare refused Kubeify's own origin-pull certificate ({e}); Cloudflare's shared certificate is used for the names it does not cover (any Cloudflare customer can present it)"
            ));
        }
        Err(e) => {
            tracing::warn!(zone = %s.zone.name, error = %e, "per-hostname authenticated origin pulls");
            zs.aop_detail = Some(format!(
                "cannot update Kubeify's origin-pull certificate: {e}"
            ));
        }
    }
    store_entries(zs, &certs);
    store_hosts(zs, &states);
    before != (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_client_certificates_chain_to_their_ca() {
        let g = generate("abcde12345", "example.com").unwrap();
        assert!(g.ca_pem.contains("BEGIN CERTIFICATE") && g.leaf_pem.contains("BEGIN CERTIFICATE"));
        assert!(g.key_pem.contains("PRIVATE KEY"));
        assert!(kubeify_core::routing::origin::valid_ca_bundle(&g.ca_pem));
        let leaf = crate::certs::pem::parse_chain(&g.leaf_pem).unwrap();
        let ca = crate::certs::pem::parse_chain(&g.ca_pem).unwrap();
        assert_eq!(leaf.issuer, ca.subject, "signed by its CA");
        assert!(leaf.not_after > OffsetDateTime::now_utc() + time::Duration::days(3600));
    }

    #[test]
    fn stored_entries_round_trip() {
        let mut zs = ZoneState {
            zone_id: "z".into(),
            connection_id: uuid::Uuid::nil(),
            zone_name: "example.com".into(),
            aop: "unknown".into(),
            aop_detail: None,
            ssl_mode: None,
            ruleset_id: None,
            rules: json!([]),
            rules_state: "none".into(),
            rules_detail: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            refreshed_at: None,
            aop_mode: "none".into(),
            aop_ca: None,
            aop_certs: json!([]),
            aop_hosts: json!({}),
        };
        let e = vec![
            CertEntry {
                id: Some("1".into()),
                ca: "CA1\n".into(),
                pem: "P1".into(),
                hosts: vec!["a.example.com".into()],
            },
            CertEntry {
                id: None,
                ca: "CA2\n".into(),
                pem: "P2".into(),
                hosts: vec![],
            },
        ];
        store_entries(&mut zs, &e);
        assert_eq!(entries(&zs), e);
        assert_eq!(
            zs.aop_ca.as_deref(),
            Some("CA1\n"),
            "only uploaded ones are trusted"
        );
        let mut m = BTreeMap::new();
        m.insert(
            "a.example.com".to_owned(),
            ("1".to_owned(), "active".to_owned()),
        );
        store_hosts(&mut zs, &m);
        assert_eq!(host_states(&zs), m);
        assert!(same_pem("A\nB\n", "AB"));
    }
}
