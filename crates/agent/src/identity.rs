//! The node identity: private key (generated on this host, never sent
//! anywhere), certificate chain and trusted CA roots.
//!
//! Files are written with mode 0600 inside a 0700 directory. Renewal
//! writes `*.next` files first (fsynced), then renames them into place; an
//! interrupted renewal is completed on the next load, so the key and the
//! certificate on disk always belong together.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;

use crate::AgentError;
use crate::config::{Paths, ensure_private_dir, write_private};

/// A loaded identity.
pub struct Identity {
    /// PKCS#8 private key (DER).
    pub key_der: Vec<u8>,
    /// Leaf first.
    pub chain: Vec<CertificateDer<'static>>,
    /// Trusted roots.
    pub ca: Vec<CertificateDer<'static>>,
    /// Leaf validity start.
    pub not_before: OffsetDateTime,
    /// Leaf validity end.
    pub not_after: OffsetDateTime,
    /// Server ID from the leaf's URI SAN.
    pub server_id: Option<kubeify_core::ServerId>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("server_id", &self.server_id)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// The private key for rustls.
    #[must_use]
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }

    /// SHA-256 of the leaf certificate (DER).
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::Digest as _;
        self.chain
            .first()
            .map(|c| sha2::Sha256::digest(c.as_ref()).into())
            .unwrap_or_default()
    }

    /// Whether the certificate should be renewed at `now`: less than half
    /// of its lifetime is left.
    #[must_use]
    pub fn renewal_due(&self, now: OffsetDateTime) -> bool {
        let lifetime = self.not_after - self.not_before;
        self.not_after - now < lifetime / 2
    }

    /// Loads the identity (finishing an interrupted renewal first).
    pub fn load(paths: &Paths) -> Result<Self, AgentError> {
        finish_pending(paths)?;
        let read = |p: &Path| fs::read(p).map_err(|e| AgentError::io(p, e));
        let key_pem = read(&paths.key_file())?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(&key_pem)
            .map_err(|e| AgentError::Identity(format!("node.key: {e}")))?;
        let chain = certs_from_pem(&read(&paths.cert_file())?, "node.crt")?;
        let ca = certs_from_pem(&read(&paths.ca_file())?, "ca.pem")?;
        let key_der = key.secret_pkcs8_der().to_vec();
        Self::from_parts(key_der, chain, ca)
    }

    /// Builds an identity from DER parts, checking that the key matches the
    /// leaf certificate.
    pub fn from_parts(
        key_der: Vec<u8>,
        chain: Vec<CertificateDer<'static>>,
        ca: Vec<CertificateDer<'static>>,
    ) -> Result<Self, AgentError> {
        let leaf = chain
            .first()
            .ok_or_else(|| AgentError::Identity("empty certificate chain".into()))?;
        if ca.is_empty() {
            return Err(AgentError::Identity("empty CA bundle".into()));
        }
        let facts = leaf_facts(leaf)?;
        let key = KeyPair::try_from(key_der.as_slice())
            .map_err(|e| AgentError::Identity(format!("unreadable private key: {e}")))?;
        if key.public_key_raw() != facts.public_key.as_slice() {
            return Err(AgentError::Identity(
                "the private key does not match the certificate".into(),
            ));
        }
        Ok(Self {
            key_der,
            chain,
            ca,
            not_before: facts.not_before,
            not_after: facts.not_after,
            server_id: facts.server_id,
        })
    }

    /// Writes the identity (0600 files in a 0700 directory). Existing files
    /// are replaced only after all new files are safely on disk.
    pub fn store(&self, paths: &Paths) -> Result<(), AgentError> {
        ensure_private_dir(&paths.config_dir)?;
        ensure_private_dir(&paths.identity_dir())?;
        let next = |p: &Path| p.with_extension(format!("{}.next", ext(p)));
        let key_pem = pem("PRIVATE KEY", &[self.key_der.as_slice()]);
        let chain_pem = pem(
            "CERTIFICATE",
            &self.chain.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        );
        let ca_pem = pem(
            "CERTIFICATE",
            &self.ca.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        );
        write_private(&next(&paths.ca_file()), ca_pem.as_bytes())?;
        write_private(&next(&paths.cert_file()), chain_pem.as_bytes())?;
        write_private(&next(&paths.key_file()), key_pem.as_bytes())?;
        finish_pending(paths)
    }

    /// Deletes the identity (decommissioning).
    pub fn remove(paths: &Paths) -> Result<(), AgentError> {
        let dir = paths.identity_dir();
        match fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AgentError::io(dir, e)),
        }
    }

    /// Whether an identity exists on disk.
    #[must_use]
    pub fn exists(paths: &Paths) -> bool {
        paths.key_file().exists() && paths.cert_file().exists()
    }
}

fn ext(p: &Path) -> String {
    p.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_owned()
}

/// Completes an interrupted [`Identity::store`]: the `.next` files were
/// fully written (and fsynced) before the first rename, so renaming the
/// remaining ones is always correct. Key last: a key without its
/// certificate never ends up in place.
fn finish_pending(paths: &Paths) -> Result<(), AgentError> {
    for target in [paths.ca_file(), paths.cert_file(), paths.key_file()] {
        let next = target.with_extension(format!("{}.next", ext(&target)));
        if next.exists() {
            fs::rename(&next, &target).map_err(|e| AgentError::io(&target, e))?;
        }
    }
    Ok(())
}

/// PEM encoding of DER blocks.
#[must_use]
pub fn pem(label: &str, blocks: &[&[u8]]) -> String {
    let mut out = String::new();
    for der in blocks {
        out.push_str(&format!("-----BEGIN {label}-----\n"));
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        for line in b64.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
    }
    out
}

fn certs_from_pem(pem: &[u8], what: &str) -> Result<Vec<CertificateDer<'static>>, AgentError> {
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem).collect();
    let certs = certs.map_err(|e| AgentError::Identity(format!("{what}: {e}")))?;
    if certs.is_empty() {
        return Err(AgentError::Identity(format!("{what}: no certificates")));
    }
    Ok(certs)
}

/// Facts from a leaf certificate.
#[derive(Debug, Clone)]
pub struct LeafFacts {
    /// Validity start.
    pub not_before: OffsetDateTime,
    /// Validity end.
    pub not_after: OffsetDateTime,
    /// Raw public key bits.
    pub public_key: Vec<u8>,
    /// Server ID (URI SAN).
    pub server_id: Option<kubeify_core::ServerId>,
}

/// Parses a leaf certificate.
pub fn leaf_facts(der: &[u8]) -> Result<LeafFacts, AgentError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| AgentError::Identity(format!("unreadable certificate: {e}")))?;
    let ts = |t: x509_parser::time::ASN1Time| {
        OffsetDateTime::from_unix_timestamp(t.timestamp())
            .map_err(|e| AgentError::Identity(e.to_string()))
    };
    let mut server_id = None;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::URI(uri) = name
                && let Some((_, kubeify_core::node::NodeIdentity::Server(id))) =
                    kubeify_core::node::NodeIdentity::parse(uri)
            {
                server_id = Some(id);
            }
        }
    }
    Ok(LeafFacts {
        not_before: ts(cert.validity().not_before)?,
        not_after: ts(cert.validity().not_after)?,
        public_key: cert.public_key().subject_public_key.data.to_vec(),
        server_id,
    })
}

/// A fresh ECDSA P-256 key and a CSR for it (PKCS#8 DER, CSR DER).
pub fn new_key_and_csr(common_name: &str) -> Result<(Vec<u8>, Vec<u8>), AgentError> {
    let key = KeyPair::generate().map_err(|e| AgentError::Identity(e.to_string()))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| AgentError::Identity(e.to_string()))?;
    let mut dn = DistinguishedName::new();
    let cn: String = common_name
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    dn.push(
        DnType::CommonName,
        if cn.is_empty() {
            "kubeify-agent".to_owned()
        } else {
            cn
        },
    );
    params.distinguished_name = dn;
    let csr = params
        .serialize_request(&key)
        .map_err(|e| AgentError::Identity(e.to_string()))?;
    Ok((key.serialize_der(), csr.der().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa, Issuer, KeyUsagePurpose};

    /// A CA and a leaf signed for `key_der`.
    fn issue(key_der: &[u8]) -> (CertificateDer<'static>, CertificateDer<'static>) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, &ca_key);
        let key = KeyPair::try_from(key_der).unwrap();
        let id = kubeify_core::ServerId::generate();
        let leaf = CertificateParams::new(vec![]).unwrap();
        let mut leaf = leaf;
        leaf.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(format!("kubeify://td/server/{id}")).unwrap(),
        )];
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        (cert.der().clone(), ca_cert.der().clone())
    }

    #[test]
    fn store_load_roundtrip_with_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let (key, csr) = new_key_and_csr("host-1").unwrap();
        assert!(!csr.is_empty());
        let (leaf, ca) = issue(&key);
        let id = Identity::from_parts(key.clone(), vec![leaf], vec![ca]).unwrap();
        assert!(id.server_id.is_some());
        id.store(&paths).unwrap();
        let back = Identity::load(&paths).unwrap();
        assert_eq!(back.key_der, key);
        assert_eq!(back.server_id, id.server_id);
        for p in [paths.key_file(), paths.cert_file(), paths.ca_file()] {
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::metadata(paths.identity_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        Identity::remove(&paths).unwrap();
        assert!(!Identity::exists(&paths));
    }

    #[test]
    fn mismatched_key_is_rejected_and_pending_renewals_complete() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let (k1, _) = new_key_and_csr("h").unwrap();
        let (k2, _) = new_key_and_csr("h").unwrap();
        let (leaf1, ca) = issue(&k1);
        assert!(Identity::from_parts(k2.clone(), vec![leaf1.clone()], vec![ca.clone()]).is_err());
        Identity::from_parts(k1, vec![leaf1], vec![ca.clone()])
            .unwrap()
            .store(&paths)
            .unwrap();
        // Simulate a renewal interrupted after writing all .next files.
        let (leaf2, _) = issue(&k2);
        let next = |p: std::path::PathBuf| p.with_extension(format!("{}.next", ext(&p)));
        write_private(
            &next(paths.cert_file()),
            pem("CERTIFICATE", &[leaf2.as_ref()]).as_bytes(),
        )
        .unwrap();
        write_private(
            &next(paths.key_file()),
            pem("PRIVATE KEY", &[k2.as_slice()]).as_bytes(),
        )
        .unwrap();
        let loaded = Identity::load(&paths).unwrap();
        assert_eq!(loaded.key_der, k2);
    }

    #[test]
    fn renewal_is_due_after_half_the_lifetime() {
        let (key, _) = new_key_and_csr("h").unwrap();
        let (leaf, ca) = issue(&key);
        let mut id = Identity::from_parts(key, vec![leaf], vec![ca]).unwrap();
        let now = OffsetDateTime::now_utc();
        id.not_before = now - time::Duration::days(1);
        id.not_after = now + time::Duration::days(13);
        assert!(!id.renewal_due(now));
        id.not_after = now + time::Duration::hours(12);
        assert!(id.renewal_due(now));
    }
}
