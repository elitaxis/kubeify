//! Secret values that cannot leak by accident.
//!
//! [`SecretString`] and [`SecretBytes`] wrap sensitive material (passwords,
//! API keys, tokens, key bytes):
//!
//! - `Debug` prints `[redacted]`; there is no `Display`.
//! - `Serialize` always writes the string `"[redacted]"`, so a secret that
//!   ends up in an API response, an audit diff or a log field is masked.
//!   Code that must persist or transmit the value calls
//!   [`SecretString::expose`] explicitly (and encrypts it first).
//! - `Deserialize` accepts the plain value, so request bodies can carry
//!   secrets into the server.
//! - The memory is zeroed on drop.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

/// What every redacted secret looks like on the wire and in logs.
pub const REDACTED: &str = "[redacted]";

/// A secret UTF-8 string.
#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// The plaintext. Never log, display or return the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the secret is the empty string.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl PartialEq for SecretString {
    /// Constant-time comparison of the contents.
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(REDACTED)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

/// Secret bytes (key material, decrypted payloads).
#[derive(Clone, Default)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps a buffer (it is zeroed when this value drops).
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies a slice.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    /// The plaintext bytes. Never log the result.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Converts into a [`SecretString`] if the bytes are UTF-8 (the buffer
    /// is zeroed either way).
    pub fn into_secret_string(mut self) -> Option<SecretString> {
        let bytes = std::mem::take(&mut *self.0);
        match String::from_utf8(bytes) {
            Ok(s) => Some(SecretString::new(s)),
            Err(e) => {
                let mut b = e.into_bytes();
                b.zeroize();
                None
            }
        }
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{REDACTED}({} bytes)", self.0.len())
    }
}

impl PartialEq for SecretBytes {
    /// Constant-time comparison of the contents.
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(REDACTED)
    }
}

/// Compares two byte strings in time independent of where they differ
/// (the length is not secret).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // Prevent the compiler from short-circuiting the loop above.
    std::hint::black_box(diff) == 0
}

/// Field names whose values are treated as secrets when redacting
/// free-form JSON (audit diffs, metadata). Matched case-insensitively as a
/// substring of the key.
pub const SECRET_KEY_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "credential",
    "authorization",
    "cookie",
    "session",
    "totp",
    "recovery_code",
    "master_key",
    "client_secret",
];

/// Audit counters of revoked credentials, which are not secrets.
const REVOKED_COUNT_KEYS: &[&str] = &["sessions_revoked", "tokens_revoked"];

/// Whether a JSON object key names a secret (see [`SECRET_KEY_MARKERS`]).
#[must_use]
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    // Identifiers of secret-bearing things (`token_id`, `session_id`) are
    // not secrets themselves and are needed for auditing.
    if k == "id" || k.ends_with("_id") || k.ends_with("_ids") {
        return false;
    }
    // Counts of revoked credentials are what an audit reader needs to see.
    // An exact list: any other `*_revoked` key (`token_revoked`, ...) may
    // still carry a secret.
    if REVOKED_COUNT_KEYS.contains(&k.as_str()) {
        return false;
    }
    SECRET_KEY_MARKERS.iter().any(|m| k.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_printed_or_serialized() {
        let s = SecretString::new("hunter2");
        assert_eq!(format!("{s:?}"), REDACTED);
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"[redacted]\"");
        assert_eq!(s.expose(), "hunter2");
        let b = SecretBytes::from_slice(b"key-material");
        assert!(!format!("{b:?}").contains("key"));
        assert_eq!(serde_json::to_string(&b).unwrap(), "\"[redacted]\"");
    }

    #[test]
    fn deserializes_plain_values() {
        let s: SecretString = serde_json::from_str("\"pw\"").unwrap();
        assert_eq!(s.expose(), "pw");
    }

    #[test]
    fn equality_and_conversion() {
        assert_eq!(SecretString::new("a"), SecretString::new("a"));
        assert_ne!(SecretString::new("a"), SecretString::new("b"));
        assert!(!constant_time_eq(b"a", b"ab"));
        let s = SecretBytes::from_slice(b"abc")
            .into_secret_string()
            .unwrap();
        assert_eq!(s.expose(), "abc");
        assert!(
            SecretBytes::from_slice(&[0xff])
                .into_secret_string()
                .is_none()
        );
    }

    #[test]
    fn secret_key_detection() {
        for k in [
            "password",
            "smtp_password",
            "apiKey",
            "client_secret",
            "Authorization",
        ] {
            assert!(is_secret_key(k), "{k}");
        }
        for k in [
            "name",
            "email",
            "host",
            "port",
            "role",
            "token_id",
            "session_id",
            "sessions_revoked",
            "tokens_revoked",
        ] {
            assert!(!is_secret_key(k), "{k}");
        }
        // Only those exact counters: anything else naming a token still is.
        for k in ["token_revoked", "api_token_revoked", "secret_revoked"] {
            assert!(is_secret_key(k), "{k}");
        }
    }
}
