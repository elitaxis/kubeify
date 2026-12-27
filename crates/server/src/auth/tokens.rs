//! Opaque random tokens: sessions, API tokens, ceremony handles, emailed
//! links. Every token carries 256 random bits after a recognizable prefix
//! (so secret scanners and humans can tell them apart) and is stored only
//! as its SHA-256: with that much entropy a fast hash cannot be brute
//! forced, and a database leak reveals no usable credential.

use base64::Engine as _;
use kubeify_core::{Error as CoreError, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Session cookie tokens.
pub const SESSION: &str = "kbs_";
/// API tokens (`Authorization: Bearer kbt_...`).
pub const API_TOKEN: &str = "kbt_";
/// Ceremony handles (second factor, passkeys, OAuth state).
pub const CHALLENGE: &str = "kbc_";
/// Email verification links.
pub const EMAIL_VERIFICATION: &str = "kbv_";
/// Password reset links (emailed or issued by `admin reset`).
pub const PASSWORD_RESET: &str = "kbr_";
/// OAuth access tokens of connected apps (accepted at the MCP endpoint only).
pub const OAUTH_ACCESS: &str = "kba_";
/// OAuth refresh tokens.
pub const OAUTH_REFRESH: &str = "kbf_";
/// OAuth authorization codes.
pub const OAUTH_CODE: &str = "kbo_";

/// Random bytes from the OS RNG.
pub fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CoreError> {
    let mut buf = Zeroizing::new([0_u8; N]);
    getrandom::fill(buf.as_mut())
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    Ok(buf)
}

/// URL-safe base64 without padding.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A new token `prefix + base64url(32 random bytes)` and its hash.
pub fn generate(prefix: &str) -> Result<(SecretString, [u8; 32]), CoreError> {
    let raw = random::<32>()?;
    let token = SecretString::new(format!("{prefix}{}", b64(raw.as_ref())));
    let hash = hash(token.expose());
    Ok((token, hash))
}

/// SHA-256 of a token (surrounding whitespace ignored).
#[must_use]
pub fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.trim().as_bytes()).into()
}

/// Whether `token` looks like one of ours with `prefix` (cheap pre-check
/// before a database lookup).
#[must_use]
pub fn has_shape(token: &str, prefix: &str) -> bool {
    token.len() == prefix.len() + 43
        && token.starts_with(prefix)
        && token[prefix.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The non-secret display prefix of an API token (`kbt_` + 8 characters).
#[must_use]
pub fn display_prefix(token: &str) -> String {
    token.chars().take(API_TOKEN.len() + 8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_prefixed_and_hash_stably() {
        let (a, ha) = generate(SESSION).unwrap();
        let (b, hb) = generate(SESSION).unwrap();
        assert_ne!(a, b);
        assert_ne!(ha, hb);
        assert!(has_shape(a.expose(), SESSION));
        assert!(!has_shape(a.expose(), API_TOKEN));
        assert_eq!(hash(a.expose()), ha);
        assert_eq!(hash(&format!(" {}\n", a.expose())), ha);
        assert!(!has_shape("kbs_short", SESSION));
        assert!(!has_shape(&format!("kbs_{}", "!".repeat(43)), SESSION));
        let (t, _) = generate(API_TOKEN).unwrap();
        assert_eq!(display_prefix(t.expose()).len(), 12);
        assert!(t.expose().starts_with(&display_prefix(t.expose())));
    }
}
