//! Frame encryption of artifact objects (see `artifact` for the format).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Domain separator in every frame's associated data.
const AAD_TAG: &[u8] = b"kubeify-backup-v1\0";

/// HKDF-SHA256 to a 32-byte key.
pub(crate) fn derive(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0_u8; 32]);
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hk.expand(info, okm.as_mut());
    okm
}

/// HMAC-SHA256.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let Ok(mut m) = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key) else {
        return [0; 32];
    };
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Constant-time equality.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Fills `N` random bytes.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, getrandom::Error> {
    let mut b = Zeroizing::new([0_u8; N]);
    getrandom::fill(b.as_mut())?;
    Ok(b)
}

/// Seals/opens the frames of one artifact object.
pub(crate) struct FrameCipher {
    cipher: XChaCha20Poly1305,
    prefix: [u8; 16],
    aad_base: Vec<u8>,
}

impl FrameCipher {
    /// The cipher of artifact `name` of backup `backup_id` under `cek`
    /// with the object's nonce prefix.
    pub(crate) fn new(cek: &[u8; 32], backup_id: Uuid, name: &str, prefix: [u8; 16]) -> Self {
        let key = derive(
            cek,
            backup_id.as_bytes(),
            format!("kubeify/backup/v1/artifact/{name}").as_bytes(),
        );
        let cipher = XChaCha20Poly1305::new(&Key::from(*key));
        let mut aad_base = Vec::with_capacity(AAD_TAG.len() + 16 + 4 + name.len());
        aad_base.extend_from_slice(AAD_TAG);
        aad_base.extend_from_slice(backup_id.as_bytes());
        aad_base.extend_from_slice(&u32::try_from(name.len()).unwrap_or(u32::MAX).to_be_bytes());
        aad_base.extend_from_slice(name.as_bytes());
        Self {
            cipher,
            prefix,
            aad_base,
        }
    }

    fn nonce_aad(&self, index: u64, last: bool) -> (XNonce, Vec<u8>) {
        let mut n = [0_u8; 24];
        n[..16].copy_from_slice(&self.prefix);
        n[16..].copy_from_slice(&index.to_be_bytes());
        let mut aad = self.aad_base.clone();
        aad.extend_from_slice(&index.to_be_bytes());
        aad.push(u8::from(last));
        (XNonce::from(n), aad)
    }

    pub(crate) fn seal(&self, index: u64, last: bool, plaintext: &[u8]) -> Option<Vec<u8>> {
        let (nonce, aad) = self.nonce_aad(index, last);
        self.cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .ok()
    }

    /// Opens frame `index`; returns the plaintext and whether it was the
    /// final frame (`None`: tampered, reordered or from elsewhere).
    pub(crate) fn open(&self, index: u64, ct: &[u8]) -> Option<(Zeroizing<Vec<u8>>, bool)> {
        for last in [false, true] {
            let (nonce, aad) = self.nonce_aad(index, last);
            if let Ok(p) = self.cipher.decrypt(&nonce, Payload { msg: ct, aad: &aad }) {
                return Some((Zeroizing::new(p), last));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_bound_to_position_finality_and_artifact() {
        let cek = [7_u8; 32];
        let id = Uuid::now_v7();
        let c = FrameCipher::new(&cek, id, "db.dump", [1; 16]);
        let f0 = c.seal(0, false, b"hello").unwrap();
        let f1 = c.seal(1, true, b"world").unwrap();
        assert_eq!(&**c.open(0, &f0).unwrap().0, b"hello");
        assert!(!c.open(0, &f0).unwrap().1);
        assert!(c.open(1, &f1).unwrap().1);
        assert!(c.open(1, &f0).is_none(), "reordered");
        let other = FrameCipher::new(&cek, id, "other", [1; 16]);
        assert!(other.open(0, &f0).is_none(), "other artifact");
        let other = FrameCipher::new(&cek, Uuid::now_v7(), "db.dump", [1; 16]);
        assert!(other.open(0, &f0).is_none(), "other backup");
        let mut bad = f0.clone();
        bad[3] ^= 1;
        assert!(c.open(0, &bad).is_none(), "bit flip");
        assert!(ct_eq(b"ab", b"ab") && !ct_eq(b"ab", b"ac") && !ct_eq(b"a", b"ab"));
    }
}
