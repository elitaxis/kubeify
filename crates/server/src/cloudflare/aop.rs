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

/// The stored association states (`host → (cert, status)`).
#[must_use]
pub fn host_states(zs: &ZoneState) -> BTreeMap<String, (String, String)> {
    host_entries(zs)
        .into_iter()
        .map(|(h, e)| (h, (e.cert, e.status)))
        .collect()
}

/// One host name's association as Kubeify last saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    /// Kubeify's certificate it is associated with (empty: none of
    /// Kubeify's: `foreign` or `refused`).
    pub cert: String,
    /// Cloudflare's status (`active`, `pending_deployment`, ...),
    /// `disabled`, [`FOREIGN`] or [`REFUSED`].
    pub status: String,
    /// When Kubeify last read it at Cloudflare (Unix seconds; 0: never).
    pub checked: i64,
    /// When Kubeify last wrote Kubeify's association (Unix seconds; 0:
    /// not written by this version, or not Kubeify's): how long a name
    /// about to turn proxied has waited for it to deploy.
    pub since: i64,
    /// [`FOREIGN`]: the other certificate's ID (what a take-over must name).
    pub foreign: Option<String>,
}

/// Host names whose association is someone else's ([`FOREIGN`]), with the
/// other certificate's ID when known.
#[must_use]
pub fn foreign_hosts(zs: &ZoneState) -> BTreeMap<String, Option<String>> {
    host_entries(zs)
        .into_iter()
        .filter(|(_, e)| e.status == FOREIGN)
        .map(|(h, e)| (h, e.foreign))
        .collect()
}

/// The host name has an association with a certificate that is not
/// Kubeify's: never changed or removed (Sol R2-3, Opus L-b) unless an
/// admin approves replacing exactly that one. Cloudflare presents that
/// certificate for the name (per-hostname associations take precedence),
/// so the edges require no client certificate for it (Sol H4): the name
/// shows a trust conflict until the association is removed or taken over.
pub const FOREIGN: &str = "foreign";
/// Cloudflare refused to associate the host name (for that name only).
/// Not coverage (Sol r4 H3): retried only with authority confirmed in the
/// same pass (`Sync::retry`).
pub const REFUSED: &str = "refused";
/// Kubeify cannot read the host name's association (the token has no SSL
/// and Certificates permission, not even Read; Sol r4 H4): whether someone
/// else's certificate is associated is unknown, so the edges require no
/// client certificate for the name (a live site is never broken on missing
/// information), and it shows "origin pull unverified".
pub const UNVERIFIED: &str = "unverified";

/// Read without the permission to change it (Sol r5 H4): Cloudflare has
/// no association for the host name. Kept with its read time, so reads
/// rotate over every wanted name instead of starting again with the same
/// ones.
pub const NONE: &str = "none";
/// Not read (recently enough) without the permission to change it (Sol r5
/// H4): unknown, like [`UNVERIFIED`], so the edges require no client
/// certificate for the name until a read says what is there.
pub const UNREAD: &str = "unread";
/// How long a read finding no association counts ([`NONE`]); older, the
/// name is [`UNREAD`] until read again.
const NONE_FRESH: i64 = 3600;

/// How long a name about to turn proxied waits for its own association to
/// deploy (seconds). Cloudflare activates one within seconds; past this the
/// name is published anyway and relies on Cloudflare's shared certificate
/// until it is active (global Authenticated Origin Pulls, n78).
pub const DEPLOY_WAIT: i64 = 600;

/// Detail prefixes of a zone whose own client certificate cannot be
/// written now ([`sync`]): a name without an association does not wait
/// for one.
const REFUSED_DETAIL: &str = "Cloudflare refused Kubeify's own origin-pull certificate";
const FAILED_DETAIL: &str = "cannot update Kubeify's origin-pull certificate";

/// Whether `host`'s own per-hostname association is still on its way
/// (live test 2026-12-12, second run): a name about to point Cloudflare at
/// the servers waits for it, so nothing relies on Cloudflare's shared
/// certificate (zone-wide `tls_client_auth`) in between. Not on its way:
/// active; someone else's, refused, unread or unverified (the edges
/// require no client certificate, or the shared one, as documented);
/// written longer than [`DEPLOY_WAIT`] ago (or before Kubeify kept the
/// time); none at all while the zone's certificate cannot be written.
#[must_use]
pub fn deploying(zs: &ZoneState, host: &str, now: i64) -> bool {
    match host_entries(zs).get(host) {
        None => {
            zs.aop_mode != "shared"
                && !zs
                    .aop_detail
                    .as_deref()
                    .is_some_and(|d| d.starts_with(REFUSED_DETAIL) || d.starts_with(FAILED_DETAIL))
        }
        Some(e) => !e.cert.is_empty() && e.status != "active" && e.since > now - DEPLOY_WAIT,
    }
}

/// Host names whose association Kubeify cannot read ([`UNVERIFIED`]).
#[must_use]
pub fn unverified_hosts(zs: &ZoneState) -> BTreeSet<String> {
    host_entries(zs)
        .into_iter()
        .filter(|(_, e)| e.status == UNVERIFIED)
        .map(|(h, _)| h)
        .collect()
}

/// Host names whose association Kubeify has not read recently enough
/// ([`UNREAD`]).
#[must_use]
pub fn unread_hosts(zs: &ZoneState) -> BTreeSet<String> {
    host_entries(zs)
        .into_iter()
        .filter(|(_, e)| e.status == UNREAD)
        .map(|(h, _)| h)
        .collect()
}

/// Host names with no association of Kubeify's that Kubeify would write
/// one for only on fresh authority: refused, unverified, or only read
/// without the permission to write (Sol r4 H3, r5 H4).
#[must_use]
pub fn retry_hosts(zs: &ZoneState) -> BTreeSet<String> {
    host_entries(zs)
        .into_iter()
        .filter(|(_, e)| matches!(e.status.as_str(), REFUSED | UNVERIFIED | NONE | UNREAD))
        .map(|(h, _)| h)
        .collect()
}

fn host_entries(zs: &ZoneState) -> BTreeMap<String, HostEntry> {
    zs.aop_hosts
        .as_object()
        .map(|o| {
            o.iter()
                .map(|(h, v)| {
                    (
                        h.clone(),
                        HostEntry {
                            cert: v["cert"].as_str().unwrap_or_default().to_owned(),
                            status: v["status"].as_str().unwrap_or_default().to_owned(),
                            checked: v["checked"].as_i64().unwrap_or(0),
                            since: v["since"].as_i64().unwrap_or(0),
                            foreign: v["foreign"].as_str().map(str::to_owned),
                        },
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn store_hosts(zs: &mut ZoneState, m: &BTreeMap<String, HostEntry>) {
    zs.aop_hosts = Value::Object(
        m.iter()
            .map(|(h, e)| {
                (
                    h.clone(),
                    json!({"cert": e.cert, "status": e.status, "checked": e.checked,
                           "since": e.since, "foreign": e.foreign}),
                )
            })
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
        CfError::Forbidden(_)
            | CfError::Auth(_)
            | CfError::NotEntitled(_)
            | CfError::Invalid { .. }
            | CfError::NotFound(_)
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
    /// Foreign associations an admin approved replacing with Kubeify's
    /// (host → the foreign certificate ID shown; Sol H4). Any other
    /// foreign association is left alone.
    pub take_over: &'a BTreeMap<String, String>,
    /// Refused or unverified host names whose records a listing of this
    /// pass confirmed as Kubeify's (Sol r4 H3): only these are associated
    /// again (refused ones on drift); the others stay as they are.
    pub retry: &'a BTreeSet<String>,
}

/// What [`sync`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// What the edges should trust changed.
    pub changed: bool,
    /// Host names whose approved take-over was handled (replaced, or the
    /// association changed since it was shown): the approval is used up.
    pub take_over_done: Vec<String>,
    /// The writes made at Cloudflare (for the audit): certificate uploads
    /// and deletions, associations made, re-enabled and removed.
    pub writes: Vec<Value>,
}

/// Brings the zone's per-hostname client certificates and associations in
/// line with `s.hosts`. `save` persists `zs` before an upload (so a lost
/// answer can be recognised later). Returns whether what the edges should
/// trust changed.
///
/// Every association is read before Kubeify writes or removes it (Sol
/// R2-3, Opus L-b): one with a certificate that is not Kubeify's is
/// [`FOREIGN`] and never touched; Kubeify removes only associations still
/// on its own certificate. Host names are associated one at a time, so a
/// name Cloudflare refuses ([`REFUSED`], tried again on drift) never
/// moves the rest of the zone to the shared certificate. Association
/// states are read again least recently read first (Sol S10), and one of
/// Kubeify's found disabled is enabled again. A foreign association is
/// replaced only when an admin approved replacing exactly that one
/// (`s.take_over`, Sol H4). A certificate leaves the stored list only once
/// Cloudflare confirmed deleting it (Sol H9: a failed delete keeps it, and
/// every other certificate's CA stays trusted).
pub async fn sync<F, Fut>(s: &Sync<'_>, zs: &mut ZoneState, mut save: F) -> Outcome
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
    let mut states = host_entries(zs);
    if want.is_empty() && certs.is_empty() && states.is_empty() {
        zs.aop_mode = if s.enabled && !s.hosts.is_empty() {
            "shared"
        } else {
            "none"
        }
        .into();
        store_entries(zs, &certs);
        return Outcome {
            changed: before != (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone()),
            take_over_done: Vec::new(),
            writes: Vec::new(),
        };
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if !want.is_empty() && !plan::may(s.zone, Capability::SslCertificates) {
        // No Edit: nothing is written, but every wanted name's association
        // is still read (Read is enough, Sol r4 H4), so someone else's is
        // seen (the edges then require no client certificate for it).
        read_only(s, &want, &certs, &mut states, now).await;
        zs.aop_mode = "shared".into();
        let unverified: Vec<&String> = states
            .iter()
            .filter(|(_, e)| e.status == UNVERIFIED)
            .map(|(h, _)| h)
            .collect();
        let unread = states.values().filter(|e| e.status == UNREAD).count();
        let unread = if unread == 0 {
            String::new()
        } else {
            format!(
                " Origin pull not verified yet for {unread} name(s): Kubeify reads their per-hostname origin-pull associations in turns, and the servers require no client certificate for them until it has."
            )
        };
        zs.aop_detail = Some(if unverified.is_empty() {
            format!(
                "Kubeify's own origin-pull certificate needs SSL and Certificates Edit on {}; Cloudflare's shared certificate is used (any Cloudflare customer can present it).{unread}",
                s.zone.name
            )
        } else {
            format!(
                "Kubeify's own origin-pull certificate needs SSL and Certificates Edit on {}; Cloudflare's shared certificate is used. Origin pull unverified for {}: the token cannot read their per-hostname origin-pull associations (give it Zone → SSL and Certificates → Read or Edit), so the servers require no client certificate for them.{unread}",
                s.zone.name,
                unverified
                    .iter()
                    .map(|h| h.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        });
        store_hosts(zs, &states);
        return Outcome {
            changed: before != (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone()),
            take_over_done: Vec::new(),
            writes: Vec::new(),
        };
    }
    let mut take_over_done: Vec<String> = Vec::new();
    let mut writes: Vec<Value> = Vec::new();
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
        //    where there is room, else on a new certificate. Names someone
        //    else associated are left alone; refused ones wait for drift.
        let blocked = |h: &str, states: &BTreeMap<String, HostEntry>| {
            states.get(h).is_some_and(|e| {
                (e.status == FOREIGN && !s.take_over.contains_key(h))
                    || (e.status == REFUSED && !(s.drift && s.retry.contains(h)))
                    || (matches!(e.status.as_str(), UNVERIFIED | NONE | UNREAD)
                        && !s.retry.contains(h))
            })
        };
        for c in &mut certs {
            c.hosts.retain(|h| want.contains(h) && !blocked(h, &states));
        }
        let placed: BTreeSet<String> = certs.iter().flat_map(|c| c.hosts.clone()).collect();
        for h in want
            .iter()
            .filter(|h| !placed.contains(*h) && !blocked(h, &states))
        {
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
                .await;
            writes.push(json!({"op": "upload_certificate",
                "certificate_id": up.as_ref().ok().map(|u| u.id.clone()),
                "for": h, "ok": up.is_ok()}));
            let up = up?;
            if let Some(last) = certs.last_mut() {
                last.id = Some(up.id);
            }
        }
        let ours: BTreeSet<String> = certs.iter().filter_map(|c| c.id.clone()).collect();
        // 3. New or moved names: read first, then associate one at a time.
        let mut todo: Vec<(String, String)> = Vec::new();
        for c in &certs {
            let Some(id) = &c.id else { continue };
            for h in &c.hosts {
                if states.get(h).is_none_or(|e| &e.cert != id) {
                    todo.push((h.clone(), id.clone()));
                }
            }
        }
        for (h, id) in &todo {
            let remote = match s.client.hostname_client_auth(&s.zone.id, h).await {
                Ok(a) => a.cert_id.filter(|c| !c.is_empty()),
                Err(CfError::NotFound(_)) => None,
                Err(e) => return Err(e),
            };
            let approved = s.take_over.get(h);
            if approved.is_some() {
                take_over_done.push(h.clone());
            }
            if let Some(other) = remote
                .filter(|c| !ours.contains(c))
                .filter(|c| approved != Some(c))
            {
                tracing::info!(zone = %s.zone.name, hostname = %h, cert = %other, "a host name has someone else's origin-pull certificate; Kubeify leaves it");
                states.insert(
                    h.clone(),
                    HostEntry {
                        cert: String::new(),
                        status: FOREIGN.into(),
                        checked: now,
                        since: 0,
                        foreign: Some(other),
                    },
                );
                continue;
            }
            let cfg = [HostnameAuthConfig {
                hostname: h.clone(),
                cert_id: id.clone(),
                enabled: Some(true),
            }];
            let answer = s.client.set_hostname_client_auth(&s.zone.id, &cfg).await;
            writes.push(json!({"op": "associate", "hostname": h, "certificate_id": id,
                "replaced": approved, "ok": answer.is_ok()}));
            match answer {
                Ok(answer) => {
                    let status = answer
                        .iter()
                        .find(|a| &a.hostname == h)
                        .and_then(|a| a.status.clone())
                        .unwrap_or_else(|| "pending_deployment".into());
                    states.insert(
                        h.clone(),
                        HostEntry {
                            cert: id.clone(),
                            status,
                            checked: now,
                            since: now,
                            foreign: None,
                        },
                    );
                }
                Err(e @ CfError::Invalid { .. }) => {
                    tracing::info!(zone = %s.zone.name, hostname = %h, error = %e, "Cloudflare refused a host name's origin-pull association");
                    states.insert(
                        h.clone(),
                        HostEntry {
                            cert: String::new(),
                            status: REFUSED.into(),
                            checked: now,
                            since: 0,
                            foreign: None,
                        },
                    );
                }
                Err(e) => return Err(e),
            }
        }
        // Names that turned out someone else's (or refused) leave their
        // certificate.
        for c in &mut certs {
            let id = c.id.clone();
            c.hosts
                .retain(|h| states.get(h).is_some_and(|e| id.as_deref() == Some(e.cert.as_str())));
        }
        // 4. Names Kubeify no longer wants: removed only while still on
        //    Kubeify's certificate (read first); others are forgotten.
        let gone: Vec<(String, String)> = states
            .iter()
            .filter(|(h, _)| !want.contains(*h))
            .map(|(h, e)| (h.clone(), e.cert.clone()))
            .collect();
        for (h, cert) in gone {
            if cert.is_empty() {
                states.remove(&h);
                continue;
            }
            let remote = match s.client.hostname_client_auth(&s.zone.id, &h).await {
                Ok(a) => a.cert_id,
                Err(CfError::NotFound(_)) => None,
                Err(e) => return Err(e),
            };
            if remote.as_deref() == Some(cert.as_str()) {
                let r = s
                    .client
                    .set_hostname_client_auth(
                        &s.zone.id,
                        &[HostnameAuthConfig {
                            hostname: h.clone(),
                            cert_id: cert.clone(),
                            enabled: None,
                        }],
                    )
                    .await;
                writes.push(json!({"op": "disassociate", "hostname": h,
                    "certificate_id": cert, "ok": r.is_ok()}));
                r?;
            }
            states.remove(&h);
        }
        // 5. States still being deployed (or all of them, for drift),
        //    least recently read first.
        let mut reads: Vec<(i64, String)> = states
            .iter()
            .filter(|(h, e)| {
                !todo.iter().any(|(t, _)| t == *h)
                    && (s.drift
                        || !matches!(e.status.as_str(), "active" | FOREIGN | REFUSED | UNVERIFIED))
            })
            .map(|(h, e)| (e.checked, h.clone()))
            .collect();
        reads.sort();
        for (_, h) in reads.into_iter().take(MAX_STATUS_READS) {
            let Some(e) = states.get(&h).cloned() else {
                continue;
            };
            match s.client.hostname_client_auth(&s.zone.id, &h).await {
                Ok(a) => {
                    let remote = a.cert_id.clone().filter(|c| !c.is_empty());
                    let next = if e.cert.is_empty() {
                        // Someone else's (or refused): free again → placed
                        // next time (through fresh authority); still
                        // someone else's → stays so. One unverified until
                        // now that turns out someone else's is `foreign`.
                        match remote {
                            Some(c)
                                if !ours.contains(&c)
                                    && matches!(e.status.as_str(), UNVERIFIED | NONE | UNREAD) =>
                            {
                                Some(HostEntry {
                                    cert: String::new(),
                                    status: FOREIGN.into(),
                                    checked: now,
                                    since: 0,
                                    foreign: Some(c),
                                })
                            }
                            Some(c) if !ours.contains(&c) => Some(HostEntry {
                                checked: now,
                                foreign: (e.status == FOREIGN).then_some(c),
                                ..e.clone()
                            }),
                            _ => None,
                        }
                    } else if remote.as_deref() != Some(e.cert.as_str()) {
                        match remote {
                            // Moved to another certificate of someone else's.
                            Some(c) if !ours.contains(&c) => Some(HostEntry {
                                cert: String::new(),
                                status: FOREIGN.into(),
                                checked: now,
                                since: 0,
                                foreign: Some(c),
                            }),
                            // Cleared: associated again next time.
                            _ => None,
                        }
                    } else if a.enabled == Some(false) {
                        // Kubeify's own, turned off: on again.
                        let answer = s
                            .client
                            .set_hostname_client_auth(
                                &s.zone.id,
                                &[HostnameAuthConfig {
                                    hostname: h.clone(),
                                    cert_id: e.cert.clone(),
                                    enabled: Some(true),
                                }],
                            )
                            .await;
                        writes.push(json!({"op": "enable_again", "hostname": h,
                            "certificate_id": e.cert, "ok": answer.is_ok()}));
                        let answer = answer?;
                        tracing::info!(zone = %s.zone.name, hostname = %h, "enabled Kubeify's origin-pull association again");
                        Some(HostEntry {
                            status: answer
                                .first()
                                .and_then(|x| x.status.clone())
                                .unwrap_or_else(|| "pending_deployment".into()),
                            checked: now,
                            since: now,
                            ..e.clone()
                        })
                    } else {
                        Some(HostEntry {
                            status: a.status.unwrap_or_else(|| "pending_deployment".into()),
                            checked: now,
                            ..e.clone()
                        })
                    };
                    match next {
                        Some(n) => {
                            states.insert(h.clone(), n);
                        }
                        None => {
                            states.remove(&h);
                        }
                    }
                }
                Err(CfError::NotFound(_)) => {
                    // Gone at Cloudflare: associated again next time.
                    states.remove(&h);
                }
                Err(e) => return Err(e),
            }
        }
        for c in &mut certs {
            let id = c.id.clone();
            c.hosts
                .retain(|h| states.get(h).is_some_and(|e| id.as_deref() == Some(e.cert.as_str())));
        }
        // 6. Certificates nothing uses any more: each leaves the list only
        //    once Cloudflare confirmed deleting it (Sol H9). On a failure
        //    the rest stays as it is (their CAs stay trusted, the failed
        //    one's ID stays for the next try).
        while let Some(i) = certs.iter().position(|c| c.hosts.is_empty()) {
            if let Some(id) = certs[i].id.clone() {
                let r = s.client.delete_hostname_client_cert(&s.zone.id, &id).await;
                writes.push(json!({"op": "delete_certificate", "certificate_id": id,
                    "ok": r.is_ok()}));
                r?;
            }
            certs.remove(i);
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            zs.aop_mode = if certs.is_empty() && want.is_empty() {
                "none"
            } else if certs.is_empty() {
                "shared"
            } else {
                "own"
            }
            .into();
            let odd: Vec<&String> = states
                .iter()
                .filter(|(_, e)| matches!(e.status.as_str(), FOREIGN | REFUSED | UNVERIFIED))
                .map(|(h, _)| h)
                .collect();
            zs.aop_detail = if odd.is_empty() {
                (zs.aop_mode == "shared").then(|| {
                    "Kubeify's own origin-pull certificate is not in use here; Cloudflare's shared certificate is accepted".to_owned()
                })
            } else {
                Some(format!(
                    "Kubeify's own origin-pull certificate is not used for {} (another certificate is associated with it, or Cloudflare refused it): Cloudflare's shared certificate is accepted there",
                    odd.iter()
                        .map(|h| h.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            };
        }
        Err(e) if refusal(&e) => {
            tracing::info!(zone = %s.zone.name, error = %e, "per-hostname authenticated origin pulls refused; using Cloudflare's shared certificate");
            certs.retain(|c| c.id.is_some());
            zs.aop_mode = if certs.is_empty() { "shared" } else { "own" }.into();
            zs.aop_detail = Some(format!(
                "{REFUSED_DETAIL} ({e}); Cloudflare's shared certificate is used for the names it does not cover (any Cloudflare customer can present it)"
            ));
        }
        Err(e) => {
            tracing::warn!(zone = %s.zone.name, error = %e, "per-hostname authenticated origin pulls");
            zs.aop_detail = Some(format!("{FAILED_DETAIL}: {e}"));
        }
    }
    store_entries(zs, &certs);
    store_hosts(zs, &states);
    Outcome {
        changed: before != (zs.aop_mode.clone(), zs.aop_ca.clone(), zs.aop_hosts.clone()),
        take_over_done,
        writes,
    }
}

/// Reads the wanted names' associations without the permission to change
/// them (Sol r4 H4): someone else's becomes [`FOREIGN`], Kubeify's own stays
/// as it is, one without any is [`NONE`] (kept with its read time), and
/// one Kubeify cannot read is [`UNVERIFIED`] (on a refusal, or a failed
/// first read). Names no longer wanted keep Kubeify's own entries (they
/// cannot be removed without Edit) and lose the rest.
///
/// At most [`MAX_STATUS_READS`] reads per pass, least recently read first
/// (never read: first), so every wanted name is read within a bounded
/// number of passes (Sol r5 H4). A wanted name not read yet, or whose last
/// read found nothing more than [`NONE_FRESH`] ago, is [`UNREAD`]: unknown,
/// so the edges require no client certificate for it.
async fn read_only(
    s: &Sync<'_>,
    want: &BTreeSet<String>,
    certs: &[CertEntry],
    states: &mut BTreeMap<String, HostEntry>,
    now: i64,
) {
    let ours: BTreeSet<String> = certs.iter().filter_map(|c| c.id.clone()).collect();
    states.retain(|h, e| want.contains(h) || !e.cert.is_empty());
    let mut reads: Vec<(i64, String)> = want
        .iter()
        .filter(|h| {
            states.get(*h).is_none_or(|e| {
                s.drift || !matches!(e.status.as_str(), "active" | FOREIGN | UNVERIFIED)
            })
        })
        .map(|h| (states.get(h).map_or(0, |e| e.checked), h.clone()))
        .collect();
    reads.sort();
    let unknown = |checked: i64| HostEntry {
        cert: String::new(),
        status: UNREAD.into(),
        checked,
        since: 0,
        foreign: None,
    };
    for (_, h) in reads.into_iter().take(MAX_STATUS_READS) {
        let none = HostEntry {
            cert: String::new(),
            status: NONE.into(),
            checked: now,
            since: 0,
            foreign: None,
        };
        match s.client.hostname_client_auth(&s.zone.id, &h).await {
            Ok(a) => match a.cert_id.filter(|c| !c.is_empty()) {
                Some(c) if !ours.contains(&c) => {
                    states.insert(
                        h.clone(),
                        HostEntry {
                            cert: String::new(),
                            status: FOREIGN.into(),
                            checked: now,
                            since: 0,
                            foreign: Some(c),
                        },
                    );
                }
                Some(c) => {
                    states.insert(
                        h.clone(),
                        HostEntry {
                            cert: c,
                            status: a.status.unwrap_or_else(|| "pending_deployment".into()),
                            checked: now,
                            since: 0,
                            foreign: None,
                        },
                    );
                }
                None => {
                    states.insert(h.clone(), none);
                }
            },
            Err(CfError::NotFound(_)) => {
                states.insert(h.clone(), none);
            }
            Err(e) => {
                let refused = matches!(e, CfError::Forbidden(_) | CfError::Auth(_));
                tracing::debug!(zone = %s.zone.name, hostname = %h, error = %e, "cannot read a host name's origin-pull association");
                if refused {
                    states.insert(
                        h.clone(),
                        HostEntry {
                            cert: String::new(),
                            status: UNVERIFIED.into(),
                            checked: now,
                            since: 0,
                            foreign: None,
                        },
                    );
                    continue;
                }
                // Tried: next in line after the others (a failing read
                // never holds every batch).
                match states.get_mut(&h) {
                    Some(e) if e.cert.is_empty() && e.status != FOREIGN => *e = unknown(now),
                    Some(e) => e.checked = now,
                    None => {
                        states.insert(h.clone(), unknown(now));
                    }
                }
            }
        }
    }
    // What was not read (recently enough) is unknown.
    for h in want {
        match states.get_mut(h) {
            None => {
                states.insert(h.clone(), unknown(0));
            }
            Some(e) if e.status == NONE && now - e.checked > NONE_FRESH => e.status = UNREAD.into(),
            Some(_) => {}
        }
    }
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
            rules_verified_at: None,
            ssl_overrides: "unknown".into(),
            zone_status: None,
            zone_status_at: None,
            strict_blocked: false,
            inactive_blocked: false,
            overrides_checked_at: None,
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
            HostEntry {
                cert: "1".to_owned(),
                status: "active".to_owned(),
                checked: 7,
                since: 0,
                foreign: None,
            },
        );
        store_hosts(&mut zs, &m);
        assert_eq!(host_entries(&zs), m);
        assert_eq!(
            host_states(&zs)["a.example.com"],
            ("1".to_owned(), "active".to_owned())
        );
        assert!(same_pem("A\nB\n", "AB"));
    }
}
