//! Generic webhook signatures.
//!
//! Every webhook request carries
//! `X-Kubeify-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256>` where the
//! MAC is computed with the channel's signing secret over
//! `"<t>.<raw request body>"`. Receivers recompute it, compare in constant
//! time, and reject timestamps outside a tolerance window (5 minutes is
//! recommended) so a captured request can't be replayed later. The
//! delivery ID (`X-Kubeify-Delivery`) lets receivers drop duplicates of a
//! retried delivery. See `docs/api.md` for a verification snippet.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Signature header.
pub const HEADER: &str = "x-kubeify-signature";
/// Recommended replay window for receivers.
pub const TOLERANCE_SECS: i64 = 300;
/// Prefix of generated signing secrets.
pub const SECRET_PREFIX: &str = "whsec_";

type HmacSha256 = Hmac<Sha256>;

fn mac(secret: &str, timestamp: i64, body: &[u8]) -> Option<HmacSha256> {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes()).ok()?;
    m.update(timestamp.to_string().as_bytes());
    m.update(b".");
    m.update(body);
    Some(m)
}

/// The header value for `body` signed at `timestamp`.
#[must_use]
pub fn signature_header(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let hex = mac(secret, timestamp, body)
        .map(|m| hex::encode(m.finalize().into_bytes()))
        .unwrap_or_default();
    format!("t={timestamp},v1={hex}")
}

/// Why a signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The header is not `t=...,v1=...`.
    #[error("malformed signature header")]
    Malformed,
    /// The timestamp is outside the tolerance window (a replay or a
    /// skewed clock).
    #[error("timestamp outside the tolerance window")]
    Expired,
    /// No `v1` signature matched.
    #[error("signature mismatch")]
    Mismatch,
}

/// Verifies a signature header as a receiver would (used by tests and as
/// the reference for `docs/api.md`).
///
/// # Errors
///
/// See [`VerifyError`].
pub fn verify(
    secret: &str,
    header: &str,
    body: &[u8],
    now: i64,
    tolerance_secs: i64,
) -> Result<(), VerifyError> {
    let mut timestamp = None;
    let mut sigs = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => timestamp = v.parse::<i64>().ok(),
            Some(("v1", v)) => sigs.push(v),
            _ => {}
        }
    }
    let t = timestamp.ok_or(VerifyError::Malformed)?;
    if sigs.is_empty() {
        return Err(VerifyError::Malformed);
    }
    if (now - t).abs() > tolerance_secs {
        return Err(VerifyError::Expired);
    }
    for s in sigs {
        let Ok(bytes) = hex::decode(s) else { continue };
        let Some(m) = mac(secret, t, body) else {
            return Err(VerifyError::Mismatch);
        };
        // `verify_slice` compares in constant time.
        if m.verify_slice(&bytes).is_ok() {
            return Ok(());
        }
    }
    Err(VerifyError::Mismatch)
}

/// A new random signing secret (`whsec_` + 32 random bytes, base64url).
///
/// # Errors
///
/// The system random source failed.
pub fn generate_secret() -> Result<String, getrandom::Error> {
    use base64::Engine as _;
    let mut b = [0_u8; 32];
    getrandom::fill(&mut b)?;
    Ok(format!(
        "{SECRET_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "whsec_test";

    #[test]
    fn round_trip() {
        let body = br#"{"type":"deploy.failed"}"#;
        let h = signature_header(SECRET, 1_700_000_000, body);
        assert!(h.starts_with("t=1700000000,v1="));
        assert_eq!(
            verify(SECRET, &h, body, 1_700_000_010, TOLERANCE_SECS),
            Ok(())
        );
    }

    #[test]
    fn known_vector() {
        // HMAC-SHA256("whsec_test", "1700000000.hello"), computed independently.
        let h = signature_header(SECRET, 1_700_000_000, b"hello");
        let expected = {
            let mut m = <HmacSha256 as KeyInit>::new_from_slice(SECRET.as_bytes()).unwrap();
            m.update(b"1700000000.hello");
            hex::encode(m.finalize().into_bytes())
        };
        assert_eq!(h, format!("t=1700000000,v1={expected}"));
    }

    #[test]
    fn tampering_and_replay_are_refused() {
        let body = b"payload";
        let h = signature_header(SECRET, 1_000, body);
        assert_eq!(
            verify(SECRET, &h, b"payload2", 1_000, 300),
            Err(VerifyError::Mismatch)
        );
        assert_eq!(
            verify("whsec_other", &h, body, 1_000, 300),
            Err(VerifyError::Mismatch)
        );
        // Replayed after the window, or from the future.
        assert_eq!(
            verify(SECRET, &h, body, 1_301, 300),
            Err(VerifyError::Expired)
        );
        assert_eq!(
            verify(SECRET, &h, body, 699, 300),
            Err(VerifyError::Expired)
        );
        assert_eq!(verify(SECRET, &h, body, 1_300, 300), Ok(()));
        // The timestamp is covered by the MAC: moving it forward breaks it.
        let moved = h.replace("t=1000", "t=1200");
        assert_eq!(
            verify(SECRET, &moved, body, 1_200, 300),
            Err(VerifyError::Mismatch)
        );
        for bad in ["", "v1=abc", "t=12", "t=x,v1=ab", "garbage"] {
            assert_eq!(
                verify(SECRET, bad, body, 1_000, 300),
                Err(VerifyError::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn generated_secrets_are_random_and_prefixed() {
        let a = generate_secret().unwrap();
        let b = generate_secret().unwrap();
        assert!(a.starts_with(SECRET_PREFIX) && a.len() > 40);
        assert_ne!(a, b);
    }
}
