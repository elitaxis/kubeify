//! The node's WireGuard keys, generated here; the private keys never leave
//! the host (only public keys are sent to the control plane).
//!
//! `/etc/kubeify-agent/identity/mesh-keys.json` (0600) holds the current
//! key and, during a rotation, the prepared one. The control plane's
//! assignment names the public key the node must use
//! ([`kubeify_core::mesh::WgConfig::self_public_key`]); [`KeyStore::select`]
//! finds the matching private key and drops keys no longer needed.

use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use curve25519_dalek::montgomery::MontgomeryPoint;
use kubeify_core::mesh::PublicKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::MeshError;
use crate::config::{Paths, ensure_private_dir, write_private};

/// A WireGuard private key (zeroized on drop, never printed).
#[derive(Clone)]
pub struct PrivateKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(***)")
    }
}

impl PrivateKey {
    /// A new random key (clamped like `wg genkey`).
    pub fn generate() -> Result<Self, MeshError> {
        let mut b = Zeroizing::new([0_u8; 32]);
        getrandom::fill(b.as_mut())
            .map_err(|e| MeshError(format!("no randomness for a WireGuard key: {e}")))?;
        b[0] &= 248;
        b[31] &= 127;
        b[31] |= 64;
        Ok(Self(b))
    }

    /// From base64.
    #[must_use]
    pub fn from_base64(s: &str) -> Option<Self> {
        let v = Zeroizing::new(STANDARD.decode(s.trim()).ok()?);
        let a: [u8; 32] = v.as_slice().try_into().ok()?;
        Some(Self(Zeroizing::new(a)))
    }

    /// Base64 (what `wg` reads). Handle with care.
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.0.as_ref()))
    }

    /// The matching public key (X25519 with the base point).
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(MontgomeryPoint::mul_base_clamped(*self.0).to_bytes())
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    current: Option<String>,
    #[serde(default)]
    pending: Option<String>,
}

impl Drop for Stored {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(s) = &mut self.current {
            s.zeroize();
        }
        if let Some(s) = &mut self.pending {
            s.zeroize();
        }
    }
}

/// File-backed key store.
#[derive(Debug)]
pub struct KeyStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl KeyStore {
    /// The store under `paths`.
    #[must_use]
    pub fn new(paths: &Paths) -> Self {
        Self {
            path: paths.identity_dir().join("mesh-keys.json"),
            lock: Mutex::new(()),
        }
    }

    fn load(&self) -> Result<Stored, MeshError> {
        match std::fs::read(&self.path) {
            Ok(b) => {
                let b = Zeroizing::new(b);
                serde_json::from_slice(&b)
                    .map_err(|e| MeshError(format!("{}: {e}", self.path.display())))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Stored::default()),
            Err(e) => Err(MeshError(format!("{}: {e}", self.path.display()))),
        }
    }

    fn save(&self, s: &Stored) -> Result<(), MeshError> {
        if let Some(dir) = self.path.parent() {
            ensure_private_dir(dir).map_err(|e| MeshError(e.to_string()))?;
        }
        let text = Zeroizing::new(serde_json::to_vec(s).map_err(|e| MeshError(e.to_string()))?);
        write_private(&self.path, &text).map_err(|e| MeshError(e.to_string()))
    }

    /// The current key, created on first use.
    pub fn current(&self) -> Result<PrivateKey, MeshError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| MeshError("key store lock".into()))?;
        let mut s = self.load()?;
        if let Some(k) = s.current.as_deref().and_then(PrivateKey::from_base64) {
            return Ok(k);
        }
        let k = PrivateKey::generate()?;
        s.current = Some(k.to_base64().to_string());
        self.save(&s)?;
        Ok(k)
    }

    /// Public keys held (current, pending).
    pub fn public_keys(&self) -> Result<(Option<PublicKey>, Option<PublicKey>), MeshError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| MeshError("key store lock".into()))?;
        let s = self.load()?;
        let p = |k: &Option<String>| {
            k.as_deref()
                .and_then(PrivateKey::from_base64)
                .map(|k| k.public_key())
        };
        Ok((p(&s.current), p(&s.pending)))
    }

    /// Rotation stage 1: a new pending key (kept until an assignment uses
    /// it). Repeated calls return the same pending key.
    pub fn prepare(&self) -> Result<PublicKey, MeshError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| MeshError("key store lock".into()))?;
        let mut s = self.load()?;
        if let Some(k) = s.pending.as_deref().and_then(PrivateKey::from_base64) {
            return Ok(k.public_key());
        }
        let k = PrivateKey::generate()?;
        s.pending = Some(k.to_base64().to_string());
        self.save(&s)?;
        Ok(k.public_key())
    }

    /// The private key for `public`. When it is the pending key, it becomes
    /// current and the old one is deleted (rotation committed).
    pub fn select(&self, public: &PublicKey) -> Result<PrivateKey, MeshError> {
        let _g = self
            .lock
            .lock()
            .map_err(|_| MeshError("key store lock".into()))?;
        let mut s = self.load()?;
        let cur = s.current.as_deref().and_then(PrivateKey::from_base64);
        if let Some(k) = cur.filter(|k| &k.public_key() == public) {
            return Ok(k);
        }
        let pend = s.pending.as_deref().and_then(PrivateKey::from_base64);
        if let Some(k) = pend.filter(|k| &k.public_key() == public) {
            s.current = s.pending.take();
            self.save(&s)?;
            tracing::info!(public_key = %public, "switched to the rotated WireGuard key");
            return Ok(k);
        }
        Err(MeshError(format!(
            "this node does not hold the WireGuard key {public} the control plane expects; \
             remove the server and join it again"
        )))
    }

    /// Deletes all keys (decommissioning).
    pub fn remove(&self) -> Result<(), MeshError> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(MeshError(format!("{}: {e}", self.path.display()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn public_key_matches_known_vector() {
        // RFC 7748 §6.1: Alice's private key and public key.
        let sk = hex_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let pk = hex_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let k = PrivateKey(Zeroizing::new(sk));
        assert_eq!(k.public_key().0, pk);
        assert_eq!(format!("{k:?}"), "PrivateKey(***)");
    }

    fn hex_bytes(s: &str) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn store_rotation_flow() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let ks = KeyStore::new(&paths);
        let a = ks.current().unwrap();
        assert_eq!(ks.current().unwrap().public_key(), a.public_key());
        let mode = std::fs::metadata(paths.identity_dir().join("mesh-keys.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        // Prepare is stable until used.
        let p = ks.prepare().unwrap();
        assert_eq!(ks.prepare().unwrap(), p);
        assert_eq!(ks.public_keys().unwrap(), (Some(a.public_key()), Some(p)));
        // Still on the old key while the assignment names it.
        assert_eq!(
            ks.select(&a.public_key()).unwrap().public_key(),
            a.public_key()
        );
        // The assignment names the new key: it becomes current.
        assert_eq!(ks.select(&p).unwrap().public_key(), p);
        assert_eq!(ks.public_keys().unwrap(), (Some(p), None));
        // The old key is gone.
        assert!(ks.select(&a.public_key()).is_err());
        ks.remove().unwrap();
        assert_eq!(ks.public_keys().unwrap(), (None, None));
    }
}
