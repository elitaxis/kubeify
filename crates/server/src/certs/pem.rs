//! Certificates and keys: parsing and validating PEM (uploads and issued
//! chains), fresh keys and CSRs for every issuance.
//!
//! - Chains: 1–10 `CERTIFICATE` blocks, leaf first. Out-of-order chains
//!   are put in order (each certificate must be signed by the next; a
//!   certificate that links to nothing is an error).
//! - Keys: PKCS#8 (`PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`, P-256/P-384)
//!   and PKCS#1 (`RSA PRIVATE KEY`); stored and delivered as PKCS#8.
//!   Encrypted keys are refused.
//! - Every issuance uses a fresh key (ECDSA P-256 by default; P-384 or RSA
//!   2048/3072/4096 on request).

use ::time::OffsetDateTime;
use rcgen::{
    CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PublicKeyData,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

/// Longest chain accepted.
pub const MAX_CHAIN: usize = 10;
/// Largest PEM accepted.
pub const MAX_PEM_BYTES: usize = 64 * 1024;
/// Warn about uploads expiring within this many days.
pub const WARN_EXPIRY_DAYS: i64 = 30;

/// Key types for new certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// ECDSA P-256 (default).
    EcdsaP256,
    /// ECDSA P-384.
    EcdsaP384,
    /// RSA 2048.
    Rsa2048,
    /// RSA 3072.
    Rsa3072,
    /// RSA 4096.
    Rsa4096,
}

impl KeyType {
    /// Every key type.
    pub const ALL: [Self; 5] = [
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
    ];

    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa_p256",
            Self::EcdsaP384 => "ecdsa_p384",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa3072 => "rsa3072",
            Self::Rsa4096 => "rsa4096",
        }
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// Parsing and validation failures (messages never contain key material).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PemError {
    /// The chain is not usable.
    #[error("{0}")]
    Chain(String),
    /// The key is not usable.
    #[error("{0}")]
    Key(String),
    /// The key does not belong to the certificate.
    #[error("The private key doesn’t match the HTTPS certificate. Choose the matching key.")]
    KeyMismatch,
    /// The certificate does not cover a name.
    #[error("Choose an HTTPS certificate that covers {0}.")]
    NotCovered(String),
    /// Expired or not yet valid.
    #[error("{0}")]
    Validity(String),
    /// Generating a key or CSR failed.
    #[error("Kubeify couldn’t create a key or certificate request. Details: {0}")]
    Generate(String),
}

/// A parsed chain (leaf first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedChain {
    /// The chain as PEM, leaf first (normalized).
    pub chain_pem: String,
    /// DNS SANs of the leaf (lowercase).
    pub sans: Vec<String>,
    /// Issuer (common name, else the full DN).
    pub issuer: String,
    /// Subject (common name, else the full DN).
    pub subject: String,
    /// Serial (hex).
    pub serial: String,
    /// SHA-256 of the leaf DER (hex).
    pub fingerprint_sha256: String,
    /// Validity.
    pub not_before: OffsetDateTime,
    /// Validity.
    pub not_after: OffsetDateTime,
    /// The leaf's SubjectPublicKeyInfo (DER).
    pub spki_der: Vec<u8>,
    /// The leaf's DER.
    pub leaf_der: Vec<u8>,
}

fn name_of(n: &X509Name<'_>) -> String {
    n.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map_or_else(|| n.to_string(), str::to_owned)
}

fn to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn signed_by(child: &X509Certificate<'_>, parent: &X509Certificate<'_>) -> bool {
    child.issuer() == parent.subject() && child.verify_signature(Some(parent.public_key())).is_ok()
}

/// Parses a PEM chain; reorders it leaf first if needed.
pub fn parse_chain(pem: &str) -> Result<ParsedChain, PemError> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(PemError::Chain(
            "The certificate chain is too large.".into(),
        ));
    }
    let ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| PemError::Chain("Upload the certificate chain in PEM format.".into()))?;
    if ders.is_empty() {
        return Err(PemError::Chain(
            "No certificate found. Look for a file starting with -----BEGIN CERTIFICATE-----."
                .into(),
        ));
    }
    if ders.len() > MAX_CHAIN {
        return Err(PemError::Chain(format!(
            "Include up to {MAX_CHAIN} certificates in the chain."
        )));
    }
    let mut parsed = Vec::with_capacity(ders.len());
    for (i, d) in ders.iter().enumerate() {
        let (_, c) = X509Certificate::from_der(d.as_ref()).map_err(|_| {
            PemError::Chain(format!(
                "Certificate {} in the chain isn’t a valid X.509 certificate.",
                i + 1
            ))
        })?;
        parsed.push(c);
    }
    // Leaf: the certificate no other certificate in the chain was issued
    // by... i.e. that signs nothing else here.
    let n = parsed.len();
    let leaf = (0..n)
        .find(|&i| !(0..n).any(|j| j != i && signed_by(&parsed[j], &parsed[i])))
        .ok_or_else(|| PemError::Chain("Include the certificate for your domain first.".into()))?;
    let mut order = vec![leaf];
    while order.len() < n {
        let cur = order[order.len() - 1];
        let next = (0..n).find(|&j| !order.contains(&j) && signed_by(&parsed[cur], &parsed[j]));
        match next {
            Some(j) => order.push(j),
            None => {
                return Err(PemError::Chain(
                    "The certificates don’t form a valid chain. Start with your domain certificate and include only its intermediate certificates in order.".into(),
                ));
            }
        }
    }
    let leaf_cert = &parsed[order[0]];
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = leaf_cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            if let GeneralName::DNSName(d) = gn {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                if !sans.contains(&d) {
                    sans.push(d);
                }
            }
        }
    }
    let ts = |t: ASN1Time| OffsetDateTime::from_unix_timestamp(t.timestamp()).ok();
    let not_before = ts(leaf_cert.validity().not_before)
        .ok_or_else(|| PemError::Chain("Check the dates on the certificate.".into()))?;
    let not_after = ts(leaf_cert.validity().not_after)
        .ok_or_else(|| PemError::Chain("Check the dates on the certificate.".into()))?;
    let leaf_der = ders[order[0]].as_ref().to_vec();
    Ok(ParsedChain {
        chain_pem: order.iter().map(|&i| to_pem(ders[i].as_ref())).collect(),
        sans,
        issuer: name_of(leaf_cert.issuer()),
        subject: name_of(leaf_cert.subject()),
        serial: leaf_cert.raw_serial_as_string().replace(':', ""),
        fingerprint_sha256: hex::encode(Sha256::digest(&leaf_der)),
        not_before,
        not_after,
        spki_der: leaf_cert.public_key().raw.to_vec(),
        leaf_der,
    })
}

/// A private key, normalized to PKCS#8.
pub struct ParsedKey {
    /// Signing key.
    pub key_pair: KeyPair,
    /// PKCS#8 PEM (secret).
    pub pkcs8_pem: Zeroizing<String>,
}

impl std::fmt::Debug for ParsedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ParsedKey(..)")
    }
}

// DER prefixes wrapping a SEC1 EC key into PKCS#8 (RFC 5958/5915):
// SEQUENCE { INTEGER 0, SEQUENCE { id-ecPublicKey, <curve> }, OCTET STRING <sec1> }
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, u8::try_from(len).unwrap_or(0)]);
    } else {
        let [hi, lo] = u16::try_from(len).unwrap_or(0).to_be_bytes();
        out.extend_from_slice(&[0x82, hi, lo]);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

/// Wraps a SEC1 EC key in PKCS#8 (curve from its parameters).
fn sec1_to_pkcs8(sec1: &[u8]) -> Result<Vec<u8>, PemError> {
    // ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING, [0]
    // parameters OPTIONAL, [1] publicKey OPTIONAL }: without parameters
    // the private key's length names the curve.
    let key_len = match sec1 {
        [0x30, l, 0x02, 0x01, 0x01, 0x04, n, ..] if *l < 0x80 => Some(*n),
        [0x30, 0x81, _, 0x02, 0x01, 0x01, 0x04, n, ..] => Some(*n),
        _ => None,
    };
    let curve = if sec1.windows(OID_P256.len()).any(|w| w == OID_P256) {
        OID_P256
    } else if sec1.windows(OID_P384.len()).any(|w| w == OID_P384) {
        OID_P384
    } else if key_len == Some(32) {
        OID_P256
    } else if key_len == Some(48) {
        OID_P384
    } else {
        return Err(PemError::Key(
            "Use a P-256 or P-384 key in PKCS#8 format (openssl pkcs8 -topk8 -nocrypt).".into(),
        ));
    };
    let mut alg = OID_EC_PUBLIC_KEY.to_vec();
    alg.extend_from_slice(curve);
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend(der_tlv(0x30, &alg));
    body.extend(der_tlv(0x04, sec1));
    Ok(der_tlv(0x30, &body))
}

fn rsa_pkcs1_to_pkcs8(pkcs1: &[u8]) -> Result<Zeroizing<Vec<u8>>, PemError> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;
    let k = rsa::RsaPrivateKey::from_pkcs1_der(pkcs1)
        .map_err(|_| PemError::Key("Check your RSA private key.".into()))?;
    let doc = k
        .to_pkcs8_der()
        .map_err(|_| PemError::Key("Check your RSA private key.".into()))?;
    Ok(Zeroizing::new(doc.as_bytes().to_vec()))
}

fn key_pair_from_pkcs8(der: &[u8]) -> Result<KeyPair, PemError> {
    let pk = rustls_pki_types::PrivatePkcs8KeyDer::from(der);
    // ECDSA and Ed25519 are recognised directly; RSA needs its algorithm.
    KeyPair::try_from(&pk)
        .or_else(|_| KeyPair::from_pkcs8_der_and_sign_algo(&pk, &rcgen::PKCS_RSA_SHA256))
        .map_err(|_| PemError::Key("Use an ECDSA P-256, ECDSA P-384 or RSA private key.".into()))
}

/// Parses a private key PEM (PKCS#8, SEC1 or PKCS#1).
pub fn parse_key(pem: &str) -> Result<ParsedKey, PemError> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(PemError::Key("The private key file is too large.".into()));
    }
    if pem.contains("ENCRYPTED") {
        return Err(PemError::Key(
            "Upload a private key without a passphrase.".into(),
        ));
    }
    let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| {
        PemError::Key(
            "No private key found. Look for a file starting with -----BEGIN PRIVATE KEY-----."
                .into(),
        )
    })?;
    let pkcs8: Zeroizing<Vec<u8>> = match &der {
        PrivateKeyDer::Pkcs8(k) => Zeroizing::new(k.secret_pkcs8_der().to_vec()),
        PrivateKeyDer::Sec1(k) => Zeroizing::new(sec1_to_pkcs8(k.secret_sec1_der())?),
        PrivateKeyDer::Pkcs1(k) => rsa_pkcs1_to_pkcs8(k.secret_pkcs1_der())?,
        _ => {
            return Err(PemError::Key(
                "Use an ECDSA P-256, ECDSA P-384 or RSA private key.".into(),
            ));
        }
    };
    check_rsa_size(&pkcs8)?;
    let key_pair = key_pair_from_pkcs8(&pkcs8)?;
    if key_pair.algorithm() == &rcgen::PKCS_ED25519 {
        return Err(PemError::Key(
            "Browsers don’t accept Ed25519 keys for HTTPS. Use ECDSA P-256, ECDSA P-384 or RSA."
                .into(),
        ));
    }
    Ok(ParsedKey {
        pkcs8_pem: Zeroizing::new(key_pair.serialize_pem()),
        key_pair,
    })
}

/// Smallest RSA modulus accepted for uploads (bits).
pub const MIN_RSA_BITS: usize = 2048;

/// Refuses RSA keys below [`MIN_RSA_BITS`] (whatever the signing backend
/// would accept). ECDSA keys are limited to the curves the key parser
/// knows (P-256, P-384); Ed25519 is refused by the caller.
fn check_rsa_size(pkcs8: &[u8]) -> Result<(), PemError> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::traits::PublicKeyParts;
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(pkcs8) {
        let bits = k.n().bits();
        if bits < MIN_RSA_BITS {
            return Err(PemError::Key(format!(
                "This RSA key has {bits} bits. Choose one with at least {MIN_RSA_BITS} bits."
            )));
        }
    }
    Ok(())
}

/// A fresh key of `kind`.
pub fn generate_key(kind: KeyType) -> Result<ParsedKey, PemError> {
    let gen_err = |e: &dyn std::fmt::Display| PemError::Generate(e.to_string());
    let key_pair = match kind {
        KeyType::EcdsaP256 => {
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| gen_err(&e))?
        }
        KeyType::EcdsaP384 => {
            KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|e| gen_err(&e))?
        }
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            use rsa::pkcs8::EncodePrivateKey;
            let bits = match kind {
                KeyType::Rsa2048 => 2048,
                KeyType::Rsa3072 => 3072,
                _ => 4096,
            };
            let mut rng = rsa::rand_core::OsRng;
            let k = rsa::RsaPrivateKey::new(&mut rng, bits).map_err(|e| gen_err(&e))?;
            let doc = k.to_pkcs8_der().map_err(|e| gen_err(&e))?;
            key_pair_from_pkcs8(doc.as_bytes())?
        }
    };
    Ok(ParsedKey {
        pkcs8_pem: Zeroizing::new(key_pair.serialize_pem()),
        key_pair,
    })
}

/// A CSR (DER) for `names` signed by `key`.
/// The subject is empty (rcgen's default is `CN=rcgen self signed cert`,
/// which public CAs refuse as an identifier); the names are SANs only.
pub fn csr(key: &KeyPair, names: &[String]) -> Result<Vec<u8>, PemError> {
    let mut params =
        CertificateParams::new(names.to_vec()).map_err(|e| PemError::Generate(e.to_string()))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let req = params
        .serialize_request(key)
        .map_err(|e| PemError::Generate(e.to_string()))?;
    Ok(req.der().to_vec())
}

/// Whether `key` belongs to the chain's leaf.
#[must_use]
pub fn key_matches(chain: &ParsedChain, key: &ParsedKey) -> bool {
    key.key_pair.subject_public_key_info() == chain.spki_der
}

/// A validated upload.
#[derive(Debug)]
pub struct ValidUpload {
    /// The chain.
    pub chain: ParsedChain,
    /// The key (PKCS#8).
    pub key: ParsedKey,
    /// Names it is assigned to (normalized).
    pub domains: Vec<String>,
    /// Non-fatal findings (expiring soon).
    pub warnings: Vec<String>,
}

/// Validates an uploaded chain and key for `domains` (empty: every SAN).
pub fn validate_upload(
    chain_pem: &str,
    key_pem: &str,
    domains: &[String],
    now: OffsetDateTime,
) -> Result<ValidUpload, PemError> {
    let chain = parse_chain(chain_pem)?;
    let key = parse_key(key_pem)?;
    if !key_matches(&chain, &key) {
        return Err(PemError::KeyMismatch);
    }
    if chain.not_after <= now {
        return Err(PemError::Validity(format!(
            "This certificate expired on {}. Upload a renewed certificate.",
            chain.not_after.date()
        )));
    }
    if chain.not_before > now + ::time::Duration::minutes(5) {
        return Err(PemError::Validity(format!(
            "This certificate won’t work until {}.",
            chain.not_before.date()
        )));
    }
    if chain.sans.is_empty() {
        return Err(PemError::Chain(
            "Use a certificate that lists domain names (subject alternative names).".into(),
        ));
    }
    let mut assigned: Vec<String> = Vec::new();
    for d in domains {
        let d = super::hosts::normalize(d);
        if d.is_empty() || assigned.contains(&d) {
            continue;
        }
        if !chain.sans.iter().any(|s| super::select::covers(s, &d)) {
            return Err(PemError::NotCovered(d));
        }
        assigned.push(d);
    }
    if assigned.is_empty() {
        assigned.clone_from(&chain.sans);
    }
    let mut warnings = Vec::new();
    let left = (chain.not_after - now).whole_days();
    if left < WARN_EXPIRY_DAYS {
        warnings.push(format!(
            "This certificate expires in {left} days. Upload a renewed one before then."
        ));
    }
    Ok(ValidUpload {
        chain,
        key,
        domains: assigned,
        warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer};

    use super::*;

    pub(crate) struct TestCa {
        pub key: KeyPair,
        pub params: CertificateParams,
        pub pem: String,
    }

    pub(crate) fn ca(name: &str) -> TestCa {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        TestCa {
            pem: cert.pem(),
            key,
            params,
        }
    }

    /// A leaf for `names` valid from `from` to `to` (days from now), its
    /// chain (leaf, intermediate) and key.
    pub(crate) fn leaf(names: &[&str], from: i64, to: i64) -> (String, String, String) {
        let root = ca("Test Root");
        let root_issuer = Issuer::new(root.params.clone(), &root.key);
        let int_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ip = CertificateParams::new(Vec::<String>::new()).unwrap();
        ip.distinguished_name
            .push(DnType::CommonName, "Test Intermediate");
        ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let int_cert = ip.signed_by(&int_key, &root_issuer).unwrap();
        let int_issuer = Issuer::new(ip, &int_key);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut lp =
            CertificateParams::new(names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        let now = OffsetDateTime::now_utc();
        lp.not_before = now + ::time::Duration::days(from);
        lp.not_after = now + ::time::Duration::days(to);
        let leaf = lp.signed_by(&key, &int_issuer).unwrap();
        (
            format!("{}{}", leaf.pem(), int_cert.pem()),
            int_cert.pem() + &leaf.pem(),
            key.serialize_pem(),
        )
    }

    #[test]
    fn valid_upload_and_reordered_chain() {
        let (chain, reversed, key) = leaf(&["app.example.com", "*.example.com"], -1, 90);
        let now = OffsetDateTime::now_utc();
        let v = validate_upload(&chain, &key, &["app.example.com".into()], now).unwrap();
        assert_eq!(v.domains, vec!["app.example.com"]);
        assert!(v.warnings.is_empty());
        assert_eq!(v.chain.sans, vec!["app.example.com", "*.example.com"]);
        assert_eq!(v.chain.issuer, "Test Intermediate");
        assert_eq!(v.chain.fingerprint_sha256.len(), 64);
        // Intermediate first: reordered, leaf first.
        let r = validate_upload(&reversed, &key, &[], now).unwrap();
        assert_eq!(r.chain.chain_pem, v.chain.chain_pem);
        assert_eq!(r.domains, vec!["app.example.com", "*.example.com"]);
        // Wildcard covers one label.
        assert!(validate_upload(&chain, &key, &["x.example.com".into()], now).is_ok());
    }

    #[test]
    fn mismatched_key_expired_and_wrong_names_are_refused() {
        let now = OffsetDateTime::now_utc();
        let (chain, _, _) = leaf(&["app.example.com"], -1, 90);
        let (_, _, other_key) = leaf(&["app.example.com"], -1, 90);
        assert_eq!(
            validate_upload(&chain, &other_key, &[], now).unwrap_err(),
            PemError::KeyMismatch
        );
        let (expired, _, key) = leaf(&["app.example.com"], -90, -1);
        assert!(matches!(
            validate_upload(&expired, &key, &[], now).unwrap_err(),
            PemError::Validity(_)
        ));
        let (future, _, key) = leaf(&["app.example.com"], 3, 90);
        assert!(matches!(
            validate_upload(&future, &key, &[], now).unwrap_err(),
            PemError::Validity(_)
        ));
        let (c, _, key) = leaf(&["app.example.com"], -1, 90);
        assert_eq!(
            validate_upload(&c, &key, &["other.example.com".into()], now).unwrap_err(),
            PemError::NotCovered("other.example.com".into())
        );
        assert!(validate_upload(&c, &key, &["a.b.app.example.com".into()], now).is_err());
        let (soon, _, key) = leaf(&["app.example.com"], -60, 10);
        let v = validate_upload(&soon, &key, &[], now).unwrap();
        assert_eq!(v.warnings.len(), 1, "expiring soon is a warning");
    }

    #[test]
    fn broken_chains_and_bad_pem() {
        let now = OffsetDateTime::now_utc();
        let (chain, _, key) = leaf(&["a.example.com"], -1, 90);
        let unrelated = ca("Other Root").pem;
        let broken = format!("{chain}{unrelated}");
        assert!(matches!(
            validate_upload(&broken, &key, &[], now).unwrap_err(),
            PemError::Chain(_)
        ));
        assert!(parse_chain("hello").is_err());
        assert!(parse_key("-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n").is_err());
        assert!(parse_key(&chain).is_err());
    }

    #[test]
    fn sec1_and_pkcs1_keys_are_accepted() {
        // SEC1: re-encode a generated P-256 key's PKCS#8 body.
        let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8 = k.serialize_der();
        // The PKCS#8 OCTET STRING holds the SEC1 key: find it after the
        // algorithm identifier.
        let idx = pkcs8
            .windows(OID_P256.len())
            .position(|w| w == OID_P256)
            .unwrap()
            + OID_P256.len();
        assert_eq!(pkcs8[idx], 0x04);
        let (len, hdr) = if pkcs8[idx + 1] & 0x80 == 0 {
            (usize::from(pkcs8[idx + 1]), 2)
        } else {
            (usize::from(pkcs8[idx + 2]), 3)
        };
        let sec1 = &pkcs8[idx + hdr..idx + hdr + len];
        use base64::Engine as _;
        let pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(sec1)
        );
        let parsed = parse_key(&pem).unwrap();
        assert_eq!(
            parsed.key_pair.subject_public_key_info(),
            k.subject_public_key_info()
        );
        assert!(parsed.pkcs8_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        // As `openssl ecparam -genkey -noout` writes it (with parameters
        // and the public key); a throwaway test key.
        let openssl = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEINCa4WOC/gLqJJaN+be+D1BU9sHaFItPMn8jexnmcG3woAoGCCqGSM49\nAwEHoUQDQgAE5diPOzDqaUS3KkL88DnoFBdaBrH/k42AA148dz00O1adqmXgFBQZ\nHSNdDvvzsQ83tnIF7YppAc++MZD9PjksBA==\n-----END EC PRIVATE KEY-----\n";
        assert!(parse_key(openssl).is_ok());

        use rsa::pkcs1::EncodeRsaPrivateKey;
        let mut rng = rsa::rand_core::OsRng;
        let rk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pkcs1 = rk.to_pkcs1_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let parsed = parse_key(&pkcs1).unwrap();
        assert!(parsed.pkcs8_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn weak_and_unsupported_keys_are_refused() {
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = rsa::rand_core::OsRng;
        let small = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let pem = small
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let e = parse_key(&pem).unwrap_err();
        assert!(e.to_string().contains("1024 bits"), "{e}");
        let ok = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pem = ok
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        assert!(parse_key(&pem).is_ok());
        let ed = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let e = parse_key(&ed.serialize_pem()).unwrap_err();
        assert!(e.to_string().contains("Ed25519"), "{e}");
        for k in [&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P384_SHA384] {
            let kp = KeyPair::generate_for(k).unwrap();
            assert!(parse_key(&kp.serialize_pem()).is_ok());
        }
    }

    #[test]
    fn fresh_keys_and_csrs() {
        for kind in [KeyType::EcdsaP256, KeyType::EcdsaP384, KeyType::Rsa2048] {
            let a = generate_key(kind).unwrap();
            let b = generate_key(kind).unwrap();
            assert_ne!(
                a.key_pair.subject_public_key_info(),
                b.key_pair.subject_public_key_info(),
                "fresh key per issuance"
            );
            let names = vec!["a.example.com".to_owned(), "*.example.com".to_owned()];
            let der = csr(&a.key_pair, &names).unwrap();
            let (_, req) =
                x509_parser::certification_request::X509CertificationRequest::from_der(&der)
                    .unwrap();
            req.verify_signature().unwrap();
            let mut got = Vec::new();
            for ext in req.requested_extensions().into_iter().flatten() {
                if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) = ext {
                    for gn in &san.general_names {
                        if let GeneralName::DNSName(d) = gn {
                            got.push((*d).to_owned());
                        }
                    }
                }
            }
            assert_eq!(got, names);
            // No subject at all: CAs take the identifiers from the SANs and
            // refuse a CN that is not one of them.
            assert_eq!(
                req.certification_request_info
                    .subject
                    .iter_attributes()
                    .count(),
                0,
                "empty subject"
            );
            assert_eq!(
                req.certification_request_info.subject_pki.raw,
                a.key_pair.subject_public_key_info().as_slice()
            );
        }
        assert_eq!(KeyType::parse("rsa4096"), Some(KeyType::Rsa4096));
        assert_eq!(KeyType::parse("dsa"), None);
    }
}
