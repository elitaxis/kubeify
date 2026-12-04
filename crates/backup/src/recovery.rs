//! The offline recovery key: an X25519 key pair whose public half Kubeify
//! keeps (instance setting) and whose private half the operator exports
//! once and stores offline. Every backup's content key is also sealed to
//! the public key, so backups can be decrypted on a machine that has
//! nothing but the destination and this key (`kubeify restore --from`).
//!
//! Sealing (`seal`, an ECIES construction in the style of age): an
//! ephemeral X25519 key agrees a secret with the recipient,
//! HKDF-SHA256(salt = ephemeral public ‖ recipient public, info =
//! `kubeify/backup-recovery/v1/<label>`) derives a one-time key, and
//! XChaCha20-Poly1305 encrypts with the label as associated data.
//! Format: `0x01 ‖ ephemeral public (32) ‖ nonce (24) ‖ ciphertext+tag`.
//!
//! Text forms carry a 4-byte SHA-256 checksum against typos:
//! `KUBEIFY-RECOVERY-2-<base64url(key ‖ verify key ‖ check)>` (private,
//! with the manifest verify key), `KUBEIFY-RECOVERY-1-<base64url(key ‖
//! check)>` (private, older pre-release exports without it),
//! `kubeify-rk1-<base64url(key ‖ check)>` (public) and
//! `kubeify-sv1-<base64url(key ‖ check)>` (manifest verify key).
//!
//! **Manifest signatures**: ECIES has no sender authentication and the
//! manifest MAC is keyed by the CEK, so anyone who knows the recovery
//! *public* key could write a backup that opens and verifies. Self-backup
//! manifests are therefore also signed with an Ed25519
//! [`ManifestSigningKey`] the control plane keeps (encrypted, never
//! exported); its [`ManifestVerifyKey`] travels inside the exported
//! recovery-key text, so `kubeify restore` checks the signature with a key
//! that came from the operator, not from the destination.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::artifact::{Cek, KeyWrap};
use crate::crypto::{derive, random};

const PRIVATE_PREFIX: &str = "KUBEIFY-RECOVERY-1-";
const PRIVATE_PREFIX_V2: &str = "KUBEIFY-RECOVERY-2-";
const PUBLIC_PREFIX: &str = "kubeify-rk1-";
const VERIFY_PREFIX: &str = "kubeify-sv1-";
const VERSION: u8 = 1;

/// Recovery key failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryError {
    /// The text is not a key of the expected kind.
    #[error("not a Kubeify recovery {0} key (or it was mistyped)")]
    Format(&'static str),
    /// Decryption failed: wrong key, wrong label or tampered data.
    #[error("the data cannot be opened with this recovery key")]
    Open,
    /// Random number generation failed.
    #[error("random number generator failed")]
    Rng,
    /// A manifest signature is missing, malformed or does not verify.
    #[error("{0}")]
    Signature(String),
}

fn encode(prefix: &str, key: &[u8; 32]) -> String {
    let mut b = Zeroizing::new(Vec::with_capacity(36));
    b.extend_from_slice(key);
    b.extend_from_slice(&Sha256::digest(key)[..4]);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&*b))
}

fn decode(prefix: &str, s: &str, kind: &'static str) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
    let body = s
        .trim()
        .strip_prefix(prefix)
        .ok_or(RecoveryError::Format(kind))?;
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| RecoveryError::Format(kind))?,
    );
    if raw.len() != 36 || Sha256::digest(&raw[..32])[..4] != raw[32..] {
        return Err(RecoveryError::Format(kind));
    }
    let mut k = Zeroizing::new([0_u8; 32]);
    k.copy_from_slice(&raw[..32]);
    Ok(k)
}

fn encode2(prefix: &str, a: &[u8; 32], b: &[u8; 32]) -> String {
    let mut body = Zeroizing::new(Vec::with_capacity(68));
    body.extend_from_slice(a);
    body.extend_from_slice(b);
    let check = Sha256::digest(&body[..64]);
    body.extend_from_slice(&check[..4]);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&*body))
}

type KeyPair = (Zeroizing<[u8; 32]>, [u8; 32]);

fn decode2(prefix: &str, s: &str, kind: &'static str) -> Result<KeyPair, RecoveryError> {
    let body = s
        .trim()
        .strip_prefix(prefix)
        .ok_or(RecoveryError::Format(kind))?;
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| RecoveryError::Format(kind))?,
    );
    if raw.len() != 68 || Sha256::digest(&raw[..64])[..4] != raw[64..] {
        return Err(RecoveryError::Format(kind));
    }
    let mut a = Zeroizing::new([0_u8; 32]);
    a.copy_from_slice(&raw[..32]);
    let mut b = [0_u8; 32];
    b.copy_from_slice(&raw[32..64]);
    Ok((a, b))
}

/// The public half (kept by Kubeify).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecoveryPublicKey([u8; 32]);

impl RecoveryPublicKey {
    /// Parses `kubeify-rk1-...`.
    pub fn parse(s: &str) -> Result<Self, RecoveryError> {
        let k = decode(PUBLIC_PREFIX, s, "public")?;
        Ok(Self(*k))
    }

    /// `rk-` + 16 hex digits of SHA-256(public key).
    #[must_use]
    pub fn key_id(&self) -> String {
        format!("rk-{}", &hex::encode(Sha256::digest(self.0))[..16])
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for RecoveryPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode(PUBLIC_PREFIX, &self.0))
    }
}

impl fmt::Debug for RecoveryPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryPublicKey({})", self.key_id())
    }
}

impl FromStr for RecoveryPublicKey {
    type Err = RecoveryError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// The private half (exported once, kept offline; zeroed on drop), with
/// the manifest verify key it was exported with.
#[derive(Clone)]
pub struct RecoveryPrivateKey(Zeroizing<[u8; 32]>, Option<ManifestVerifyKey>);

impl RecoveryPrivateKey {
    /// A new random key (no verify key yet: see [`Self::with_verify_key`]).
    pub fn generate() -> Result<Self, RecoveryError> {
        Ok(Self(random::<32>().map_err(|_| RecoveryError::Rng)?, None))
    }

    /// Parses `KUBEIFY-RECOVERY-2-...` (with the manifest verify key) or
    /// `KUBEIFY-RECOVERY-1-...` (without).
    pub fn parse(s: &str) -> Result<Self, RecoveryError> {
        let t = s.trim();
        if t.starts_with(PRIVATE_PREFIX_V2) {
            let (k, v) = decode2(PRIVATE_PREFIX_V2, t, "private")?;
            let v =
                ManifestVerifyKey::from_bytes(v).map_err(|_| RecoveryError::Format("private"))?;
            return Ok(Self(k, Some(v)));
        }
        Ok(Self(decode(PRIVATE_PREFIX, t, "private")?, None))
    }

    /// Parses a recovery key file or answer: the private key line, plus an
    /// optional `kubeify-sv1-...` line (keys generated outside `kubeify
    /// backup recovery-key export`, whose verify key the dashboard showed
    /// separately). Blank lines and `#` comments are ignored.
    pub fn parse_text(text: &str) -> Result<Self, RecoveryError> {
        let mut key: Option<Self> = None;
        let mut verify: Option<ManifestVerifyKey> = None;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with(VERIFY_PREFIX) {
                if verify.is_some() {
                    return Err(RecoveryError::Format("private"));
                }
                verify = Some(ManifestVerifyKey::parse(line)?);
            } else if key.is_none() {
                key = Some(Self::parse(line)?);
            } else {
                return Err(RecoveryError::Format("private"));
            }
        }
        let key = key.ok_or(RecoveryError::Format("private"))?;
        match (key.1, verify) {
            (Some(a), Some(b)) if a != b => Err(RecoveryError::Format("private")),
            (None, Some(v)) => Ok(key.with_verify_key(v)),
            _ => Ok(key),
        }
    }

    /// The same key, exported together with `verify`.
    #[must_use]
    pub fn with_verify_key(mut self, verify: ManifestVerifyKey) -> Self {
        self.1 = Some(verify);
        self
    }

    /// The manifest verify key this key was exported with.
    #[must_use]
    pub const fn verify_key(&self) -> Option<&ManifestVerifyKey> {
        self.1.as_ref()
    }

    /// The matching public key.
    #[must_use]
    pub fn public(&self) -> RecoveryPublicKey {
        RecoveryPublicKey(MontgomeryPoint::mul_base_clamped(*self.0).to_bytes())
    }

    /// The text form (`KUBEIFY-RECOVERY-2-…` when a verify key is set).
    /// Handle with care: this is the secret.
    #[must_use]
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        Zeroizing::new(match &self.1 {
            Some(v) => encode2(PRIVATE_PREFIX_V2, &self.0, &v.0),
            None => encode(PRIVATE_PREFIX, &self.0),
        })
    }
}

// ------------------------------------------------- manifest signatures

/// The control plane's Ed25519 key that signs self-backup manifests
/// (stored encrypted; zeroed on drop).
#[derive(Clone)]
pub struct ManifestSigningKey(Zeroizing<[u8; 32]>);

impl ManifestSigningKey {
    /// A new random key.
    pub fn generate() -> Result<Self, RecoveryError> {
        Ok(Self(random::<32>().map_err(|_| RecoveryError::Rng)?))
    }

    /// From its 32-byte seed.
    pub fn from_slice(b: &[u8]) -> Result<Self, RecoveryError> {
        let mut k = Zeroizing::new([0_u8; 32]);
        if b.len() != 32 {
            return Err(RecoveryError::Format("signing"));
        }
        k.copy_from_slice(b);
        Ok(Self(k))
    }

    /// The seed (to store it encrypted).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn dalek(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.0)
    }

    /// Its verify half.
    #[must_use]
    pub fn verify_key(&self) -> ManifestVerifyKey {
        ManifestVerifyKey(self.dalek().verifying_key().to_bytes())
    }

    /// Signs `msg` (64 bytes).
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        self.dalek().sign(msg).to_bytes()
    }
}

impl fmt::Debug for ManifestSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ManifestSigningKey({})", self.verify_key().key_id())
    }
}

/// The verify half of a [`ManifestSigningKey`] (`kubeify-sv1-…`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ManifestVerifyKey([u8; 32]);

impl ManifestVerifyKey {
    fn from_bytes(b: [u8; 32]) -> Result<Self, RecoveryError> {
        ed25519_dalek::VerifyingKey::from_bytes(&b)
            .map_err(|_| RecoveryError::Format("manifest verify"))?;
        Ok(Self(b))
    }

    /// Parses `kubeify-sv1-...`.
    pub fn parse(s: &str) -> Result<Self, RecoveryError> {
        let k = decode(VERIFY_PREFIX, s, "manifest verify")?;
        Self::from_bytes(*k)
    }

    /// `sv-` + 16 hex digits of SHA-256(key).
    #[must_use]
    pub fn key_id(&self) -> String {
        format!("sv-{}", &hex::encode(Sha256::digest(self.0))[..16])
    }

    /// Checks `sig` over `msg` (strict verification).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), RecoveryError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.0)
            .map_err(|_| RecoveryError::Signature("invalid verify key".into()))?;
        let sig = <[u8; 64]>::try_from(sig)
            .map_err(|_| RecoveryError::Signature("the signature is malformed".into()))?;
        key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))
            .map_err(|_| RecoveryError::Signature("the signature does not verify".into()))
    }
}

impl fmt::Display for ManifestVerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode(VERIFY_PREFIX, &self.0))
    }
}

impl fmt::Debug for ManifestVerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ManifestVerifyKey({})", self.key_id())
    }
}

impl FromStr for ManifestVerifyKey {
    type Err = RecoveryError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// `Display` writes the secret text form (for exporting it once).
impl fmt::Display for RecoveryPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_secret_string())
    }
}

impl fmt::Debug for RecoveryPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryPrivateKey({})", self.public().key_id())
    }
}

impl FromStr for RecoveryPrivateKey {
    type Err = RecoveryError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn kdf(shared: &[u8; 32], eph: &[u8; 32], recipient: &[u8; 32], label: &str) -> XChaCha20Poly1305 {
    let mut salt = [0_u8; 64];
    salt[..32].copy_from_slice(eph);
    salt[32..].copy_from_slice(recipient);
    let key = derive(
        shared,
        &salt,
        format!("kubeify/backup-recovery/v1/{label}").as_bytes(),
    );
    XChaCha20Poly1305::new(&Key::from(*key))
}

/// Seals `data` to `to` under `label` (the label must match on open).
pub fn seal(to: &RecoveryPublicKey, label: &str, data: &[u8]) -> Result<Vec<u8>, RecoveryError> {
    let eph = random::<32>().map_err(|_| RecoveryError::Rng)?;
    let eph_pub = MontgomeryPoint::mul_base_clamped(*eph).to_bytes();
    let shared = Zeroizing::new(MontgomeryPoint(to.0).mul_clamped(*eph).to_bytes());
    if shared.iter().all(|b| *b == 0) {
        return Err(RecoveryError::Format("public"));
    }
    let cipher = kdf(&shared, &eph_pub, &to.0, label);
    let nonce = random::<24>().map_err(|_| RecoveryError::Rng)?;
    let ct = cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: data,
                aad: label.as_bytes(),
            },
        )
        .map_err(|_| RecoveryError::Open)?;
    let mut out = Vec::with_capacity(1 + 32 + 24 + ct.len());
    out.push(VERSION);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens what [`seal`] produced.
pub fn open(
    key: &RecoveryPrivateKey,
    label: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    if sealed.len() < 1 + 32 + 24 + 16 || sealed[0] != VERSION {
        return Err(RecoveryError::Open);
    }
    let mut eph = [0_u8; 32];
    eph.copy_from_slice(&sealed[1..33]);
    let nonce =
        XNonce::from(<[u8; 24]>::try_from(&sealed[33..57]).map_err(|_| RecoveryError::Open)?);
    let shared = Zeroizing::new(MontgomeryPoint(eph).mul_clamped(*key.0).to_bytes());
    if shared.iter().all(|b| *b == 0) {
        return Err(RecoveryError::Open);
    }
    let cipher = kdf(&shared, &eph, key.public().as_bytes(), label);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &sealed[57..],
                aad: label.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| RecoveryError::Open)
}

fn cek_label(backup_id: Uuid) -> String {
    format!("cek/{backup_id}")
}

/// The `recovery` key wrap of a backup's content key.
pub fn wrap_cek(
    to: &RecoveryPublicKey,
    backup_id: Uuid,
    cek: &Cek,
) -> Result<KeyWrap, RecoveryError> {
    let sealed = seal(to, &cek_label(backup_id), cek.as_bytes())?;
    Ok(KeyWrap {
        kind: KeyWrap::RECOVERY.into(),
        key_id: to.key_id(),
        wrapped: base64::engine::general_purpose::STANDARD.encode(sealed),
    })
}

/// Opens a `recovery` key wrap.
pub fn unwrap_cek(
    key: &RecoveryPrivateKey,
    backup_id: Uuid,
    wrap: &KeyWrap,
) -> Result<Cek, RecoveryError> {
    if wrap.kind != KeyWrap::RECOVERY || wrap.key_id != key.public().key_id() {
        return Err(RecoveryError::Open);
    }
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(&wrap.wrapped)
        .map_err(|_| RecoveryError::Open)?;
    let raw = open(key, &cek_label(backup_id), &sealed)?;
    Cek::from_slice(&raw).ok_or(RecoveryError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_forms_round_trip_and_detect_typos() {
        let k = RecoveryPrivateKey::generate().unwrap();
        let text = k.to_string();
        assert!(text.starts_with(PRIVATE_PREFIX));
        let back = RecoveryPrivateKey::parse(&text).unwrap();
        assert_eq!(back.public(), k.public());
        let p = k.public().to_string();
        assert!(p.starts_with(PUBLIC_PREFIX));
        assert_eq!(RecoveryPublicKey::parse(&p).unwrap(), k.public());
        assert!(k.public().key_id().starts_with("rk-"));
        assert_eq!(k.public().key_id().len(), 19);
        // One changed character fails the checksum.
        let mut chars: Vec<char> = p.chars().collect();
        let i = PUBLIC_PREFIX.len() + 3;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(RecoveryPublicKey::parse(&typo).is_err());
        assert!(
            RecoveryPublicKey::parse(&text).is_err(),
            "private is not public"
        );
        assert!(!format!("{k:?}").contains(&text[PRIVATE_PREFIX.len()..]));
    }

    #[test]
    fn v2_text_carries_the_verify_key_and_signatures_check() {
        let sk = ManifestSigningKey::generate().unwrap();
        let vk = sk.verify_key();
        let k = RecoveryPrivateKey::generate().unwrap().with_verify_key(vk);
        let text = k.to_string();
        assert!(text.starts_with(PRIVATE_PREFIX_V2), "{text}");
        let back = RecoveryPrivateKey::parse(&text).unwrap();
        assert_eq!(back.public(), k.public());
        assert_eq!(back.verify_key(), Some(&vk));
        // v1 text + a separate verify line (keys generated elsewhere).
        let v1 = RecoveryPrivateKey::parse(&text).unwrap();
        let plain = RecoveryPrivateKey(v1.0.clone(), None).to_string();
        assert!(plain.starts_with(PRIVATE_PREFIX));
        assert!(
            RecoveryPrivateKey::parse(&plain)
                .unwrap()
                .verify_key()
                .is_none()
        );
        let both = RecoveryPrivateKey::parse_text(&format!("# key\n{plain}\n\n{vk}\n")).unwrap();
        assert_eq!(both.verify_key(), Some(&vk));
        assert_eq!(both.public(), k.public());
        // A different verify line than the v2 text carries is refused.
        let other = ManifestSigningKey::generate().unwrap().verify_key();
        assert!(RecoveryPrivateKey::parse_text(&format!("{text}\n{other}")).is_err());
        assert!(RecoveryPrivateKey::parse_text("").is_err());
        // Typos in a v2 text fail the checksum.
        let mut chars: Vec<char> = text.chars().collect();
        let i = PRIVATE_PREFIX_V2.len() + 50;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        assert!(RecoveryPrivateKey::parse(&chars.into_iter().collect::<String>()).is_err());
        // Signatures.
        let sig = sk.sign(b"manifest");
        assert!(vk.verify(b"manifest", &sig).is_ok());
        assert!(vk.verify(b"manifesT", &sig).is_err());
        assert!(other.verify(b"manifest", &sig).is_err());
        assert!(vk.verify(b"manifest", &sig[..10]).is_err());
        assert_eq!(ManifestVerifyKey::parse(&vk.to_string()).unwrap(), vk);
        assert!(vk.key_id().starts_with("sv-"));
        assert_eq!(
            ManifestSigningKey::from_slice(sk.as_bytes())
                .unwrap()
                .verify_key(),
            vk
        );
        assert!(!format!("{sk:?}").contains(&hex::encode(sk.as_bytes())));
    }

    #[test]
    fn seal_open_and_cek_wraps() {
        let k = RecoveryPrivateKey::generate().unwrap();
        let other = RecoveryPrivateKey::generate().unwrap();
        let sealed = seal(&k.public(), "master-key", b"secret").unwrap();
        assert_eq!(&**open(&k, "master-key", &sealed).unwrap(), b"secret");
        assert!(open(&k, "other-label", &sealed).is_err());
        assert!(open(&other, "master-key", &sealed).is_err());
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open(&k, "master-key", &bad).is_err());

        let id = Uuid::now_v7();
        let cek = Cek::generate().unwrap();
        let w = wrap_cek(&k.public(), id, &cek).unwrap();
        assert_eq!(w.kind, "recovery");
        assert_eq!(w.key_id, k.public().key_id());
        assert_eq!(unwrap_cek(&k, id, &w).unwrap().as_bytes(), cek.as_bytes());
        assert!(
            unwrap_cek(&k, Uuid::now_v7(), &w).is_err(),
            "bound to the backup"
        );
        assert!(unwrap_cek(&other, id, &w).is_err());
    }
}
