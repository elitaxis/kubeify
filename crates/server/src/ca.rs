//! The internal Kubeify certificate authority (spec §1, decision D7).
//!
//! ```text
//! root CA (10 years, ECDSA P-256)            fingerprint pinned by join tokens
//!   └─ intermediate CA (1 year, renewed      signs everything below; the root key
//!        └─ by the leader 90 days ahead)     is only used to sign intermediates
//!          ├─ node certificates (agents)     client auth, 14 days (agent.node_cert_validity),
//!          │                                 URI SAN kubeify://<trust-domain>/server/<id>
//!          └─ listener certificates          server auth, 30 days, per control-plane
//!                                            instance, key kept in memory only,
//!                                            DNS SANs join./control.kubeify.internal
//! ```
//!
//! Both CA private keys are stored in Postgres (`ca_certificates`),
//! encrypted with the keyring (instance data key, wrapped by the master
//! key), so every control-plane instance can sign and the CA is captured by
//! the Kubeify self-backup (database + master key). Keeping the root key
//! offline later only requires exporting it and deleting `key_ciphertext`:
//! day-to-day signing never touches it.
//!
//! Revocation is by server: removing a server marks it `removed`, and every
//! instance rejects certificates naming a removed server during the TLS
//! handshake (see `agents::tls`). Node certificates are short-lived, so a
//! certificate superseded by a renewal simply expires.

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use kubeify_core::node::{CONTROL_SERVER_NAME, JOIN_SERVER_NAME, NodeIdentity};
use kubeify_core::{CaCertificateId, InstanceId};
use kubeify_db::servers::{self as db, CaCertificate, CaKind, NewCaCertificate};
use kubeify_db::{DbError, PgPool};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls_pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::secrets::{CryptoError, Keyring, SecretContext};

/// Root CA lifetime.
pub const ROOT_VALIDITY: time::Duration = time::Duration::days(3650);
/// Intermediate CA lifetime.
pub const INTERMEDIATE_VALIDITY: time::Duration = time::Duration::days(365);
/// Renew the intermediate when less than this remains.
pub const INTERMEDIATE_RENEW_BEFORE: time::Duration = time::Duration::days(90);
/// Lifetime of control-plane listener certificates.
pub const LISTENER_VALIDITY: time::Duration = time::Duration::days(30);
/// Renew listener certificates when less than this remains.
pub const LISTENER_RENEW_BEFORE: time::Duration = time::Duration::days(10);
/// Backdating of `not_before` (tolerates clock skew between hosts).
const BACKDATE: time::Duration = time::Duration::minutes(10);
/// Largest CSR accepted.
pub const MAX_CSR_LEN: usize = 8 * 1024;

const KEY_PURPOSE: &str = "ca.private_key";

/// CA failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaError {
    /// Encryption of the CA keys is unavailable or failed.
    #[error("CA key encryption: {0}")]
    Crypto(#[from] CryptoError),
    /// Database error.
    #[error(transparent)]
    Db(#[from] DbError),
    /// Certificate generation or parsing failed.
    #[error("certificate error: {0}")]
    Cert(#[from] CertError),
    /// The certificate signing request is unacceptable.
    #[error("invalid certificate signing request: {0}")]
    BadCsr(String),
    /// No CA exists yet.
    #[error("the internal CA has not been initialized")]
    Missing,
}

/// Why a certificate could not be generated or read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CertError {
    /// Generating or signing failed.
    #[error("cannot generate the certificate: {0}")]
    Generate(#[from] rcgen::Error),
    /// A DER certificate could not be parsed.
    #[error("cannot parse certificate: {0}")]
    Parse(#[from] x509_parser::error::X509Error),
    /// A validity period or timestamp is out of range.
    #[error("certificate validity out of range")]
    Validity,
}

impl From<rcgen::Error> for CaError {
    fn from(e: rcgen::Error) -> Self {
        Self::Cert(CertError::Generate(e))
    }
}

impl From<CaError> for kubeify_core::Error {
    fn from(e: CaError) -> Self {
        match e {
            CaError::Crypto(c) => c.into(),
            CaError::Db(d) => d.into(),
            CaError::BadCsr(m) => Self::PreconditionFailed(m),
            other => Self::internal(other),
        }
    }
}

/// SHA-256 of a DER certificate.
#[must_use]
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// A certificate issued to a node.
#[derive(Debug, Clone)]
pub struct IssuedCert {
    /// Leaf first, then the intermediate.
    pub chain_der: Vec<Vec<u8>>,
    /// Hex serial.
    pub serial: String,
    /// SHA-256 of the leaf.
    pub fingerprint: [u8; 32],
    /// Issuing intermediate.
    pub issuer_id: CaCertificateId,
    /// Validity start.
    pub not_before: OffsetDateTime,
    /// Validity end.
    pub not_after: OffsetDateTime,
}

/// A listener certificate with its in-memory key.
pub struct ListenerCert {
    /// Leaf, intermediate, root (the root lets agents find the pinned
    /// fingerprint during enrollment).
    pub chain: Vec<CertificateDer<'static>>,
    /// Private key (PKCS#8).
    pub key: PrivateKeyDer<'static>,
    /// Validity end.
    pub not_after: OffsetDateTime,
}

impl fmt::Debug for ListenerCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerCert")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

struct Signer {
    id: CaCertificateId,
    cert_der: Vec<u8>,
    key: KeyPair,
    not_after: OffsetDateTime,
}

struct State {
    trust_domain: String,
    root_id: CaCertificateId,
    root_der: Vec<u8>,
    root_fingerprint: [u8; 32],
    root_not_after: OffsetDateTime,
    /// Unexpired roots (trust anchors), active first.
    roots: Vec<Vec<u8>>,
    intermediate: Signer,
}

/// The CA as loaded by one control-plane instance. Cheap to clone.
#[derive(Clone)]
pub struct Authority {
    pool: PgPool,
    keyring: Keyring,
    state: Arc<RwLock<Arc<State>>>,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.snapshot();
        f.debug_struct("Authority")
            .field("trust_domain", &s.trust_domain)
            .field(
                "root",
                &kubeify_core::join_token::format_fingerprint(&s.root_fingerprint),
            )
            .field("intermediate", &s.intermediate.id)
            .finish_non_exhaustive()
    }
}

/// What [`Authority::load_or_init`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InitReport {
    /// A new root was created (first start).
    pub created_root: bool,
    /// A new intermediate was created (first start or renewal).
    pub created_intermediate: bool,
}

fn key_context(id: CaCertificateId) -> SecretContext {
    SecretContext::instance(KEY_PURPOSE).for_object(id)
}

fn whole_seconds(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).unwrap_or(t)
}

fn random_serial() -> Result<SerialNumber, CaError> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).map_err(|_| CaError::Crypto(CryptoError::Rng))?;
    // Positive, non-zero, 127 bits of entropy.
    b[0] &= 0x7f;
    b[0] |= 0x01;
    Ok(SerialNumber::from_slice(&b))
}

fn dn(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Kubeify");
    dn.push(DnType::CommonName, common_name);
    dn
}

fn new_trust_domain() -> Result<String, CaError> {
    let mut b = [0_u8; 8];
    getrandom::fill(&mut b).map_err(|_| CaError::Crypto(CryptoError::Rng))?;
    Ok(format!("kubeify-{}", hex::encode(b)))
}

fn ia5(s: &str) -> Result<rcgen::string::Ia5String, CaError> {
    Ok(rcgen::string::Ia5String::try_from(s.to_owned())?)
}

impl Authority {
    /// Loads the CA, creating the root and/or intermediate when missing and
    /// renewing an intermediate that is close to expiry. Safe to call from
    /// several instances at once (advisory lock).
    pub async fn load_or_init(
        pool: PgPool,
        keyring: Keyring,
    ) -> Result<(Self, InitReport), CaError> {
        let report = ensure(&pool, &keyring, OffsetDateTime::now_utc()).await?;
        let state = load_state(&pool, &keyring).await?;
        Ok((
            Self {
                pool,
                keyring,
                state: Arc::new(RwLock::new(Arc::new(state))),
            },
            report,
        ))
    }

    /// Re-reads the CA from the database (another instance may have
    /// renewed the intermediate).
    pub async fn refresh(&self) -> Result<(), CaError> {
        let state = load_state(&self.pool, &self.keyring).await?;
        if let Ok(mut s) = self.state.write() {
            *s = Arc::new(state);
        }
        Ok(())
    }

    /// Leader task: renews the intermediate when it is close to expiry, then
    /// refreshes. Returns whether a new intermediate was created.
    pub async fn rotate_if_due(&self) -> Result<bool, CaError> {
        let report = ensure(&self.pool, &self.keyring, OffsetDateTime::now_utc()).await?;
        if report.created_intermediate || report.created_root {
            self.refresh().await?;
        }
        Ok(report.created_intermediate)
    }

    fn snapshot(&self) -> Arc<State> {
        match self.state.read() {
            Ok(s) => s.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The installation's trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> String {
        self.snapshot().trust_domain.clone()
    }

    /// SHA-256 of the active root certificate (pinned by join tokens).
    #[must_use]
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.snapshot().root_fingerprint
    }

    /// Active root ID.
    #[must_use]
    pub fn root_id(&self) -> CaCertificateId {
        self.snapshot().root_id
    }

    /// Expiry of the active root.
    #[must_use]
    pub fn root_not_after(&self) -> OffsetDateTime {
        self.snapshot().root_not_after
    }

    /// Expiry of the active intermediate.
    #[must_use]
    pub fn intermediate_not_after(&self) -> OffsetDateTime {
        self.snapshot().intermediate.not_after
    }

    /// The active intermediate certificate (DER): what newly issued
    /// certificates chain to. A stored certificate chaining to another one
    /// was issued before a rotation.
    #[must_use]
    pub fn intermediate_der(&self) -> Vec<u8> {
        self.snapshot().intermediate.cert_der.clone()
    }

    /// Trust anchors (DER) handed to agents: every unexpired root, active
    /// first.
    #[must_use]
    pub fn trust_bundle(&self) -> Vec<Vec<u8>> {
        self.snapshot().roots.clone()
    }

    /// Whether `fp` is the fingerprint of a currently trusted root.
    #[must_use]
    pub fn is_trusted_root(&self, fp: &[u8]) -> bool {
        self.snapshot()
            .roots
            .iter()
            .any(|r| fingerprint(r).as_slice() == fp)
    }

    /// Signs a node certificate for `identity` from an agent's CSR. Only the
    /// CSR's public key is used (after checking its self-signature, i.e.
    /// proof of possession); every other field is set here.
    pub fn issue_node(
        &self,
        csr_der: &[u8],
        identity: NodeIdentity,
        validity: Duration,
        now: OffsetDateTime,
    ) -> Result<IssuedCert, CaError> {
        if csr_der.is_empty() || csr_der.len() > MAX_CSR_LEN {
            return Err(CaError::BadCsr("missing or too large".into()));
        }
        let csr =
            CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(csr_der))
                .map_err(|e| CaError::BadCsr(e.to_string()))?;
        let alg = csr.public_key.algorithm();
        let accepted = [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
        ];
        if !accepted.contains(&alg) {
            return Err(CaError::BadCsr(
                "unsupported key type (use ECDSA P-256/P-384 or Ed25519)".into(),
            ));
        }
        let s = self.snapshot();
        let not_before = whole_seconds(now - BACKDATE);
        let mut not_after = whole_seconds(
            now + time::Duration::try_from(validity).map_err(|_| CertError::Validity)?,
        );
        if not_after > s.intermediate.not_after {
            not_after = s.intermediate.not_after;
        }
        let mut params = CertificateParams::default();
        let name = match identity {
            NodeIdentity::Server(id) => format!("server {id}"),
            NodeIdentity::ControlPlane(id) => format!("control plane {id}"),
        };
        params.distinguished_name = dn(&name);
        params.subject_alt_names = vec![SanType::URI(ia5(&identity.uri(&s.trust_domain))?)];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        let serial = random_serial()?;
        let serial_hex = hex::encode(serial.to_bytes());
        params.serial_number = Some(serial);
        params.not_before = not_before;
        params.not_after = not_after;
        let issuer = Issuer::from_ca_cert_der(
            &CertificateDer::from(s.intermediate.cert_der.as_slice()),
            &s.intermediate.key,
        )?;
        let cert = CertificateSigningRequestParams {
            params,
            public_key: csr.public_key,
        }
        .signed_by(&issuer)?;
        let leaf = cert.der().to_vec();
        Ok(IssuedCert {
            fingerprint: fingerprint(&leaf),
            chain_der: vec![leaf, s.intermediate.cert_der.clone()],
            serial: serial_hex,
            issuer_id: s.intermediate.id,
            not_before,
            not_after,
        })
    }

    /// Issues a fresh listener certificate (new key, kept in memory) for
    /// this control-plane instance: DNS SANs for the join and control
    /// server names plus `extra_names`, and the instance's URI identity.
    pub fn issue_listener(
        &self,
        instance: InstanceId,
        extra_names: &[String],
        now: OffsetDateTime,
    ) -> Result<ListenerCert, CaError> {
        let s = self.snapshot();
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(&format!("kubeify-server {instance}"));
        let mut sans = vec![
            SanType::DnsName(ia5(JOIN_SERVER_NAME)?),
            SanType::DnsName(ia5(CONTROL_SERVER_NAME)?),
            SanType::DnsName(ia5(kubeify_core::mesh::RELAY_SERVER_NAME)?),
            SanType::URI(ia5(
                &NodeIdentity::ControlPlane(instance).uri(&s.trust_domain)
            )?),
        ];
        for n in extra_names {
            match n.parse::<std::net::IpAddr>() {
                Ok(ip) => sans.push(SanType::IpAddress(ip)),
                Err(_) => sans.push(SanType::DnsName(ia5(n)?)),
            }
        }
        params.subject_alt_names = sans;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial()?);
        params.not_before = whole_seconds(now - BACKDATE);
        let mut not_after = whole_seconds(now + LISTENER_VALIDITY);
        if not_after > s.intermediate.not_after {
            not_after = s.intermediate.not_after;
        }
        params.not_after = not_after;
        let issuer = Issuer::from_ca_cert_der(
            &CertificateDer::from(s.intermediate.cert_der.as_slice()),
            &s.intermediate.key,
        )?;
        let cert = params.signed_by(&key, &issuer)?;
        Ok(ListenerCert {
            chain: vec![
                cert.der().clone(),
                CertificateDer::from(s.intermediate.cert_der.clone()),
                CertificateDer::from(s.root_der.clone()),
            ],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            not_after,
        })
    }
}

/// PEM armour of DER blocks.
#[must_use]
pub fn pem(label: &str, blocks: &[&[u8]]) -> String {
    use base64::Engine as _;
    let mut out = String::new();
    for b in blocks {
        out.push_str(&format!("-----BEGIN {label}-----\n"));
        let enc = base64::engine::general_purpose::STANDARD.encode(b);
        for chunk in enc.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(chunk));
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
    }
    out
}

/// A TLS certificate for a Kubeify service on the mesh (the managed
/// registry): chain and key in PEM.
pub struct ServiceCert {
    /// Leaf and intermediate, PEM.
    pub chain_pem: String,
    /// PKCS#8 key, PEM.
    pub key_pem: Zeroizing<String>,
    /// Validity end.
    pub not_after: OffsetDateTime,
}

impl fmt::Debug for ServiceCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceCert")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Authority {
    /// Issues a server certificate (new key) for a service reachable on the
    /// mesh: `names` become IP or DNS SANs.
    pub fn issue_service(
        &self,
        common_name: &str,
        names: &[String],
        validity: time::Duration,
        now: OffsetDateTime,
    ) -> Result<ServiceCert, CaError> {
        let s = self.snapshot();
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(common_name);
        let mut sans = Vec::new();
        for n in names {
            match n.parse::<std::net::IpAddr>() {
                Ok(ip) => sans.push(SanType::IpAddress(ip)),
                Err(_) => sans.push(SanType::DnsName(ia5(n)?)),
            }
        }
        params.subject_alt_names = sans;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial()?);
        params.not_before = whole_seconds(now - BACKDATE);
        let mut not_after = whole_seconds(now + validity);
        if not_after > s.intermediate.not_after {
            not_after = s.intermediate.not_after;
        }
        params.not_after = not_after;
        let issuer = Issuer::from_ca_cert_der(
            &CertificateDer::from(s.intermediate.cert_der.as_slice()),
            &s.intermediate.key,
        )?;
        let cert = params.signed_by(&key, &issuer)?;
        Ok(ServiceCert {
            chain_pem: pem(
                "CERTIFICATE",
                &[cert.der().as_ref(), s.intermediate.cert_der.as_slice()],
            ),
            key_pem: Zeroizing::new(key.serialize_pem()),
            not_after,
        })
    }

    /// The trust anchors (unexpired roots) in PEM.
    #[must_use]
    pub fn trust_bundle_pem(&self) -> String {
        let roots = self.trust_bundle();
        let refs: Vec<&[u8]> = roots.iter().map(Vec::as_slice).collect();
        pem("CERTIFICATE", &refs)
    }
}

async fn load_state(pool: &PgPool, keyring: &Keyring) -> Result<State, CaError> {
    let all = db::ca_unexpired(pool).await?;
    let root = all
        .iter()
        .find(|c| c.kind == CaKind::Root && c.active)
        .ok_or(CaError::Missing)?;
    let inter = all
        .iter()
        .find(|c| c.kind == CaKind::Intermediate && c.active)
        .ok_or(CaError::Missing)?;
    let key = decrypt_key(keyring, inter).await?;
    let mut roots: Vec<Vec<u8>> = vec![root.cert_der.clone()];
    roots.extend(
        all.iter()
            .filter(|c| c.kind == CaKind::Root && c.id != root.id)
            .map(|c| c.cert_der.clone()),
    );
    Ok(State {
        trust_domain: root.trust_domain.clone(),
        root_id: root.id,
        root_der: root.cert_der.clone(),
        root_fingerprint: fingerprint(&root.cert_der),
        root_not_after: root.not_after,
        roots,
        intermediate: Signer {
            id: inter.id,
            cert_der: inter.cert_der.clone(),
            key,
            not_after: inter.not_after,
        },
    })
}

async fn decrypt_key(keyring: &Keyring, ca: &CaCertificate) -> Result<KeyPair, CaError> {
    let der = keyring
        .decrypt(&key_context(ca.id), &ca.key_ciphertext)
        .await?;
    let der = Zeroizing::new(der.expose().to_vec());
    KeyPair::try_from(der.as_slice()).map_err(CaError::from)
}

/// Creates whatever is missing or due, under the CA lock.
async fn ensure(
    pool: &PgPool,
    keyring: &Keyring,
    now: OffsetDateTime,
) -> Result<InitReport, CaError> {
    // Fast path without the lock.
    let root = db::ca_active(pool, CaKind::Root).await?;
    let inter = db::ca_active(pool, CaKind::Intermediate).await?;
    if root.is_some()
        && inter
            .as_ref()
            .is_some_and(|i| i.not_after - now > INTERMEDIATE_RENEW_BEFORE)
    {
        return Ok(InitReport::default());
    }
    let mut report = InitReport::default();
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    db::ca_lock(&mut tx).await?;
    let root = match db::ca_active(&mut *tx, CaKind::Root).await? {
        Some(r) => r,
        None => {
            report.created_root = true;
            create_root(&mut tx, keyring, now).await?
        }
    };
    let inter = db::ca_active(&mut *tx, CaKind::Intermediate).await?;
    let due = inter.as_ref().is_none_or(|i| {
        i.not_after - now <= INTERMEDIATE_RENEW_BEFORE || i.parent_id != Some(root.id)
    });
    if due {
        create_intermediate(&mut tx, keyring, &root, now).await?;
        report.created_intermediate = true;
    }
    tx.commit().await.map_err(DbError::from)?;
    if report.created_root {
        tracing::info!(
            fingerprint = %kubeify_core::join_token::format_fingerprint(&fingerprint(&root.cert_der)),
            "created the internal CA root certificate"
        );
    }
    if report.created_intermediate {
        tracing::info!("issued a new intermediate CA certificate");
    }
    Ok(report)
}

async fn create_root(
    conn: &mut sqlx::PgConnection,
    keyring: &Keyring,
    now: OffsetDateTime,
) -> Result<CaCertificate, CaError> {
    let id = CaCertificateId::generate();
    let trust_domain = new_trust_domain()?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = dn(&format!("Kubeify root CA ({trust_domain})"));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.serial_number = Some(random_serial()?);
    params.not_before = whole_seconds(now - BACKDATE);
    params.not_after = whole_seconds(now + ROOT_VALIDITY);
    let cert = params.self_signed(&key)?;
    store(
        conn,
        keyring,
        id,
        CaKind::Root,
        None,
        &trust_domain,
        cert.der(),
        &key,
        params.not_before,
        params.not_after,
    )
    .await?;
    db::ca_active(&mut *conn, CaKind::Root)
        .await?
        .ok_or(CaError::Missing)
}

async fn create_intermediate(
    conn: &mut sqlx::PgConnection,
    keyring: &Keyring,
    root: &CaCertificate,
    now: OffsetDateTime,
) -> Result<(), CaError> {
    let root_key = decrypt_key(keyring, root).await?;
    let issuer =
        Issuer::from_ca_cert_der(&CertificateDer::from(root.cert_der.as_slice()), &root_key)?;
    let id = CaCertificateId::generate();
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = dn(&format!("Kubeify intermediate CA ({})", root.trust_domain));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(random_serial()?);
    params.not_before = whole_seconds(now - BACKDATE);
    let mut not_after = whole_seconds(now + INTERMEDIATE_VALIDITY);
    if not_after > root.not_after {
        not_after = root.not_after;
    }
    params.not_after = not_after;
    let cert = params.signed_by(&key, &issuer)?;
    store(
        conn,
        keyring,
        id,
        CaKind::Intermediate,
        Some(root.id),
        &root.trust_domain,
        cert.der(),
        &key,
        params.not_before,
        not_after,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn store(
    conn: &mut sqlx::PgConnection,
    keyring: &Keyring,
    id: CaCertificateId,
    kind: CaKind,
    parent_id: Option<CaCertificateId>,
    trust_domain: &str,
    cert_der: &[u8],
    key: &KeyPair,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<(), CaError> {
    let key_der = Zeroizing::new(key.serialize_der());
    let key_ciphertext = keyring.encrypt(&key_context(id), &key_der).await?;
    let fp = fingerprint(cert_der);
    db::ca_insert_active(
        conn,
        &NewCaCertificate {
            id,
            kind,
            parent_id,
            trust_domain,
            cert_der,
            key_ciphertext: &key_ciphertext,
            fingerprint_sha256: &fp,
            not_before,
            not_after,
        },
    )
    .await?;
    Ok(())
}

/// Facts read from a DER certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    /// Node identity from the URI SAN (with its trust domain), if any.
    pub identity: Option<(String, NodeIdentity)>,
    /// Validity end.
    pub not_after: OffsetDateTime,
    /// Hex serial.
    pub serial: String,
}

/// Parses the facts Kubeify needs from a DER certificate.
pub fn cert_facts(der: &[u8]) -> Result<CertFacts, CaError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| match e {
        x509_parser::nom::Err::Error(e) | x509_parser::nom::Err::Failure(e) => CertError::Parse(e),
        x509_parser::nom::Err::Incomplete(_) => {
            CertError::Parse(x509_parser::error::X509Error::InvalidCertificate)
        }
    })?;
    let mut identity = None;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::URI(uri) = name
                && let Some(id) = NodeIdentity::parse(uri)
            {
                identity = Some(id);
                break;
            }
        }
    }
    let not_after = OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp())
        .map_err(|_| CertError::Validity)?;
    Ok(CertFacts {
        identity,
        not_after,
        serial: hex::encode(cert.raw_serial()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CA built in memory (no database) for unit tests.
    pub(crate) fn test_state() -> (State, KeyPair) {
        let now = OffsetDateTime::now_utc();
        let root_key = KeyPair::generate().unwrap();
        let mut rp = CertificateParams::default();
        rp.distinguished_name = dn("root");
        rp.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        rp.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        rp.not_before = whole_seconds(now - BACKDATE);
        rp.not_after = whole_seconds(now + ROOT_VALIDITY);
        let root = rp.self_signed(&root_key).unwrap();
        let issuer = Issuer::from_ca_cert_der(root.der(), &root_key).unwrap();
        let ikey = KeyPair::generate().unwrap();
        let mut ip = CertificateParams::default();
        ip.distinguished_name = dn("intermediate");
        ip.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ip.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ip.use_authority_key_identifier_extension = true;
        ip.not_before = whole_seconds(now - BACKDATE);
        ip.not_after = whole_seconds(now + INTERMEDIATE_VALIDITY);
        let inter = ip.signed_by(&ikey, &issuer).unwrap();
        let state = State {
            trust_domain: "kubeify-test".into(),
            root_id: CaCertificateId::generate(),
            root_der: root.der().to_vec(),
            root_fingerprint: fingerprint(root.der()),
            root_not_after: rp.not_after,
            roots: vec![root.der().to_vec()],
            intermediate: Signer {
                id: CaCertificateId::generate(),
                cert_der: inter.der().to_vec(),
                key: ikey,
                not_after: ip.not_after,
            },
        };
        (state, root_key)
    }

    fn csr(key: &KeyPair) -> Vec<u8> {
        let params = CertificateParams::new(vec![]).unwrap();
        params.serialize_request(key).unwrap().der().to_vec()
    }

    fn authority(state: State) -> Authority {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@localhost/unused")
            .unwrap();
        let keyring = Keyring::new(pool.clone(), None, vec![]);
        Authority {
            pool,
            keyring,
            state: Arc::new(RwLock::new(Arc::new(state))),
        }
    }

    #[tokio::test]
    async fn issues_node_certificates_that_verify_and_carry_the_identity() {
        let (state, _) = test_state();
        let ca = authority(state);
        let key = KeyPair::generate().unwrap();
        let server = kubeify_core::ServerId::generate();
        let now = OffsetDateTime::now_utc();
        let issued = ca
            .issue_node(
                &csr(&key),
                NodeIdentity::Server(server),
                Duration::from_secs(3600),
                now,
            )
            .unwrap();
        assert_eq!(issued.chain_der.len(), 2);
        let facts = cert_facts(&issued.chain_der[0]).unwrap();
        assert_eq!(
            facts.identity,
            Some(("kubeify-test".to_owned(), NodeIdentity::Server(server)))
        );
        assert_eq!(facts.serial, issued.serial);
        assert!(
            (facts.not_after - (now + time::Duration::hours(1))).abs() < time::Duration::seconds(2)
        );

        // The chain verifies as a client certificate against the root.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.trust_bundle()[0].clone()))
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
        let leaf = CertificateDer::from(issued.chain_der[0].clone());
        let inter = CertificateDer::from(issued.chain_der[1].clone());
        verifier
            .verify_client_cert(&leaf, &[inter], rustls_pki_types::UnixTime::now())
            .unwrap();
    }

    #[tokio::test]
    async fn validity_is_capped_by_the_intermediate() {
        let (state, _) = test_state();
        let cap = state.intermediate.not_after;
        let ca = authority(state);
        let key = KeyPair::generate().unwrap();
        let issued = ca
            .issue_node(
                &csr(&key),
                NodeIdentity::Server(kubeify_core::ServerId::generate()),
                Duration::from_secs(10 * 365 * 86_400),
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        assert_eq!(issued.not_after, cap);
    }

    #[tokio::test]
    async fn rejects_bad_csrs() {
        let (state, _) = test_state();
        let ca = authority(state);
        let id = NodeIdentity::Server(kubeify_core::ServerId::generate());
        let now = OffsetDateTime::now_utc();
        let d = Duration::from_secs(60);
        assert!(matches!(
            ca.issue_node(&[], id, d, now),
            Err(CaError::BadCsr(_))
        ));
        assert!(matches!(
            ca.issue_node(&[1, 2, 3], id, d, now),
            Err(CaError::BadCsr(_))
        ));
        let mut tampered = csr(&KeyPair::generate().unwrap());
        let n = tampered.len();
        tampered[n - 5] ^= 0xff;
        assert!(matches!(
            ca.issue_node(&tampered, id, d, now),
            Err(CaError::BadCsr(_))
        ));
        assert!(matches!(
            ca.issue_node(&vec![0; MAX_CSR_LEN + 1], id, d, now),
            Err(CaError::BadCsr(_))
        ));
    }

    #[tokio::test]
    async fn listener_certificates_cover_the_fixed_names() {
        let (state, _) = test_state();
        let root_fp = state.root_fingerprint;
        let ca = authority(state);
        let instance = InstanceId::generate();
        let lc = ca
            .issue_listener(
                instance,
                &["10.0.0.1".into(), "cp.example".into()],
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        assert_eq!(lc.chain.len(), 3);
        assert_eq!(fingerprint(&lc.chain[2]), root_fp);
        let (_, cert) = x509_parser::parse_x509_certificate(&lc.chain[0]).unwrap();
        let san = cert.subject_alternative_name().unwrap().unwrap();
        let names: Vec<String> = san
            .value
            .general_names
            .iter()
            .map(|n| n.to_string())
            .collect();
        let joined = names.join(" ");
        for want in [
            JOIN_SERVER_NAME,
            CONTROL_SERVER_NAME,
            kubeify_core::mesh::RELAY_SERVER_NAME,
            "cp.example",
            "0a:00:00:01",
            "control-plane",
        ] {
            assert!(joined.contains(want), "{want} missing in {joined}");
        }
        // A node certificate is not a server certificate and vice versa.
        let facts = cert_facts(&lc.chain[0]).unwrap();
        assert_eq!(
            facts.identity.map(|(_, i)| i),
            Some(NodeIdentity::ControlPlane(instance))
        );
    }
}
