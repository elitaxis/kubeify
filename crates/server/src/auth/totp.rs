//! TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30-second steps) and recovery
//! codes.
//!
//! - Secrets are 160 random bits, envelope-encrypted at rest (purpose
//!   `auth.totp_secret`, bound to the user ID).
//! - A code is accepted for the current step and one step either side
//!   (clock skew). The accepted step is stored and only *later* steps are
//!   accepted afterwards, so an observed code cannot be replayed.
//! - Recovery codes: 10 single-use codes of 80 random bits each
//!   (`xxxx-xxxx-xxxx-xxxx`, base32), stored as SHA-256.

use hmac::{Hmac, KeyInit, Mac};
use kubeify_core::{Error as CoreError, SecretBytes, SecretString};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Seconds per step.
pub const STEP_SECS: u64 = 30;
/// Code length.
pub const DIGITS: u32 = 6;
/// Number of recovery codes issued at once.
pub const RECOVERY_CODES: usize = 10;
/// Issuer shown in authenticator apps.
pub const ISSUER: &str = "Kubeify";

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding (uppercase).
#[must_use]
pub fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0_u32;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// A new 160-bit secret.
pub fn generate_secret() -> Result<SecretBytes, CoreError> {
    Ok(SecretBytes::from_slice(
        super::tokens::random::<20>()?.as_ref(),
    ))
}

/// The HOTP value for `counter` (RFC 4226 dynamic truncation).
#[must_use]
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(secret) else {
        return u32::MAX;
    };
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let code = (u32::from(digest[offset]) & 0x7f) << 24
        | u32::from(digest[offset + 1]) << 16
        | u32::from(digest[offset + 2]) << 8
        | u32::from(digest[offset + 3]);
    code % 10_u32.pow(digits)
}

/// The step containing `unix_secs`.
#[must_use]
pub const fn step_at(unix_secs: u64) -> u64 {
    unix_secs / STEP_SECS
}

/// Checks `code` at `unix_secs` (±1 step). Returns the matching step.
#[must_use]
pub fn verify(secret: &[u8], code: &str, unix_secs: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_at(unix_secs);
    let mut found = None;
    // Check every candidate (no early exit) so timing does not reveal which matched.
    for step in [now.saturating_sub(1), now, now + 1] {
        let expected = format!(
            "{:0width$}",
            hotp(secret, step, DIGITS),
            width = DIGITS as usize
        );
        if kubeify_core::secret::constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    found
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `otpauth://` URI for authenticator apps (QR code content).
#[must_use]
pub fn otpauth_uri(account: &str, secret_b32: &str) -> SecretString {
    SecretString::new(format!(
        "otpauth://totp/{issuer}:{account}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        issuer = percent_encode(ISSUER),
        account = percent_encode(account),
    ))
}

/// Normalizes a recovery code as typed (case, dashes, spaces).
#[must_use]
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// SHA-256 of a normalized recovery code.
#[must_use]
pub fn hash_recovery_code(code: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kubeify/recovery-code/v1\0");
    h.update(normalize_recovery_code(code).as_bytes());
    h.finalize().into()
}

/// New recovery codes (shown once) and their hashes (stored).
pub fn generate_recovery_codes() -> Result<(Vec<SecretString>, Vec<[u8; 32]>), CoreError> {
    let mut codes = Vec::with_capacity(RECOVERY_CODES);
    let mut hashes = Vec::with_capacity(RECOVERY_CODES);
    for _ in 0..RECOVERY_CODES {
        let raw = super::tokens::random::<10>()?;
        let s = base32(raw.as_ref()).to_ascii_lowercase();
        let display = format!("{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16]);
        hashes.push(hash_recovery_code(&display));
        codes.push(SecretString::new(display));
    }
    Ok((codes, hashes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA-1, 8 digits.
        let secret = b"12345678901234567890";
        for (t, want) in [
            (59_u64, 94_287_082_u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ] {
            assert_eq!(hotp(secret, step_at(t), 8), want, "t={t}");
        }
        // RFC 4226 appendix D, 6 digits.
        assert_eq!(hotp(secret, 0, 6), 755_224);
        assert_eq!(hotp(secret, 9, 6), 520_489);
    }

    #[test]
    fn verify_window() {
        let secret = b"12345678901234567890";
        let t = 1_111_111_111;
        let code = format!("{:06}", hotp(secret, step_at(t), 6));
        assert_eq!(verify(secret, &code, t), Some(step_at(t)));
        assert_eq!(verify(secret, &code, t + 30), Some(step_at(t)));
        assert_eq!(verify(secret, &code, t - 30), Some(step_at(t)));
        assert_eq!(verify(secret, &code, t + 90), None);
        assert_eq!(verify(secret, "12345", t), None);
        assert_eq!(verify(secret, "abcdef", t), None);
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert_eq!(verify(secret, &spaced, t), Some(step_at(t)));
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(
            base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let uri = otpauth_uri("ada@example.com", "ABC");
        assert_eq!(
            uri.expose(),
            "otpauth://totp/Kubeify:ada%40example.com?secret=ABC&issuer=Kubeify&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn recovery_codes() {
        let (codes, hashes) = generate_recovery_codes().unwrap();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let c = codes[0].expose();
        assert_eq!(c.len(), 19);
        assert_eq!(hash_recovery_code(c), hashes[0]);
        assert_eq!(
            hash_recovery_code(&c.to_uppercase().replace('-', " ")),
            hashes[0]
        );
        assert_ne!(hashes[0], hashes[1]);
    }
}
