//! The server join token (spec §1 "Joining a server", decision D7).
//!
//! A join token is what an admin copies from the dashboard into `kubeify
//! join` (passed as `KUBEIFY_JOIN_TOKEN`, so it never appears in a process
//! list; `--token` also works). It carries everything the new server
//! needs to enroll safely over an untrusted network:
//!
//! ```text
//! kbj1_<base64url-nopad( ca_fingerprint[32] ‖ secret[32] ‖ join_address )>
//! ```
//!
//! - **`ca_fingerprint`**: SHA-256 of the DER root certificate of the
//!   control plane's internal CA. The agent pins it: the TLS handshake with
//!   the join endpoint only succeeds if the presented chain ends in a root
//!   with exactly this fingerprint, so a man in the middle cannot pose as
//!   the control plane even though the agent has no CA bundle yet.
//! - **`secret`**: 32 random bytes. The control plane stores only a
//!   domain-separated SHA-256 of it ([`JoinToken::secret`] is hashed by the
//!   server), consumes it atomically on first use and rejects it after its
//!   expiry (default 15 minutes) or revocation.
//! - **`join_address`**: `host[:port]` of the join endpoint (Traefik on 443
//!   or the bootstrap port). `kubeify join --server` may override it.
//!
//! The format is versioned by its prefix; parsing is strict (no padding,
//! exact lengths, printable ASCII address) so a mistyped token fails with a
//! clear message instead of a confusing handshake error.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::SecretBytes;

/// Prefix of version-1 tokens.
pub const PREFIX: &str = "kbj1_";
/// Length of the CA fingerprint (SHA-256).
pub const FINGERPRINT_LEN: usize = 32;
/// Length of the random secret.
pub const SECRET_LEN: usize = 32;
/// Longest accepted join address (`host:port`).
pub const MAX_ADDRESS_LEN: usize = 261;
/// Default port of the join endpoint (Traefik's HTTPS entrypoint).
pub const DEFAULT_JOIN_PORT: u16 = 443;

/// Why a token could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JoinTokenError {
    /// Wrong or missing prefix (not a Kubeify join token, or a newer format).
    #[error("not a Kubeify join token (expected it to start with '{PREFIX}')")]
    Prefix,
    /// The body is not valid unpadded base64url.
    #[error("the join token is damaged (invalid characters); copy it again from the dashboard")]
    Encoding,
    /// The decoded token is too short.
    #[error("the join token is truncated; copy it again from the dashboard")]
    Truncated,
    /// The embedded join address is unusable.
    #[error("the join token contains an invalid server address")]
    Address,
}

/// A parsed join token. `Debug` never shows the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinToken {
    ca_fingerprint: [u8; FINGERPRINT_LEN],
    secret: SecretBytes,
    join_address: String,
}

impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinToken")
            .field("ca_fingerprint", &format_fingerprint(&self.ca_fingerprint))
            .field("join_address", &self.join_address)
            .finish_non_exhaustive()
    }
}

impl JoinToken {
    /// Builds a token. `secret` must be [`SECRET_LEN`] random bytes.
    pub fn new(
        ca_fingerprint: [u8; FINGERPRINT_LEN],
        secret: SecretBytes,
        join_address: &str,
    ) -> Result<Self, JoinTokenError> {
        if secret.len() != SECRET_LEN {
            return Err(JoinTokenError::Truncated);
        }
        let join_address = validate_address(join_address)?;
        Ok(Self {
            ca_fingerprint,
            secret,
            join_address,
        })
    }

    /// Parses `kbj1_...` (surrounding whitespace ignored).
    pub fn parse(text: &str) -> Result<Self, JoinTokenError> {
        let body = text
            .trim()
            .strip_prefix(PREFIX)
            .ok_or(JoinTokenError::Prefix)?;
        let raw = zeroize::Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(body)
                .map_err(|_| JoinTokenError::Encoding)?,
        );
        if raw.len() <= FINGERPRINT_LEN + SECRET_LEN {
            return Err(JoinTokenError::Truncated);
        }
        let mut ca_fingerprint = [0_u8; FINGERPRINT_LEN];
        ca_fingerprint.copy_from_slice(&raw[..FINGERPRINT_LEN]);
        let secret = SecretBytes::new(raw[FINGERPRINT_LEN..FINGERPRINT_LEN + SECRET_LEN].to_vec());
        let address = std::str::from_utf8(&raw[FINGERPRINT_LEN + SECRET_LEN..])
            .map_err(|_| JoinTokenError::Address)?;
        let join_address = validate_address(address)?;
        Ok(Self {
            ca_fingerprint,
            secret,
            join_address,
        })
    }

    /// The token text (`kbj1_...`). It contains the secret: show it once,
    /// never log it.
    #[must_use]
    pub fn encode(&self) -> crate::SecretString {
        let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(
            FINGERPRINT_LEN + SECRET_LEN + self.join_address.len(),
        ));
        raw.extend_from_slice(&self.ca_fingerprint);
        raw.extend_from_slice(self.secret.expose());
        raw.extend_from_slice(self.join_address.as_bytes());
        crate::SecretString::new(format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(raw.as_slice())
        ))
    }

    /// SHA-256 of the pinned CA root certificate (DER).
    #[must_use]
    pub const fn ca_fingerprint(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.ca_fingerprint
    }

    /// The pinned fingerprint as `AA:BB:...`.
    #[must_use]
    pub fn ca_fingerprint_text(&self) -> String {
        format_fingerprint(&self.ca_fingerprint)
    }

    /// The single-use secret (the control plane stores only its hash).
    #[must_use]
    pub const fn secret(&self) -> &SecretBytes {
        &self.secret
    }

    /// `host[:port]` of the join endpoint.
    #[must_use]
    pub fn join_address(&self) -> &str {
        &self.join_address
    }
}

/// Colon-separated uppercase hex (`AB:CD:...`), the form printed by the CLI
/// and shown in the dashboard.
#[must_use]
pub fn format_fingerprint(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{b:02X}"));
    }
    out
}

/// Parses a fingerprint printed by [`format_fingerprint`] (also accepts
/// plain hex, any case).
#[must_use]
pub fn parse_fingerprint(text: &str) -> Option<[u8; FINGERPRINT_LEN]> {
    let hex: String = text.chars().filter(|c| *c != ':').collect();
    if hex.len() != FINGERPRINT_LEN * 2 {
        return None;
    }
    let mut out = [0_u8; FINGERPRINT_LEN];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// Validates a join address: `host`, `host:port`, `[v6]:port` or a bare
/// IPv6 address; printable ASCII, no scheme, no path.
pub fn validate_address(address: &str) -> Result<String, JoinTokenError> {
    let a = address.trim();
    if a.is_empty()
        || a.len() > MAX_ADDRESS_LEN
        || !a.bytes().all(|b| b.is_ascii_graphic())
        || a.contains("://")
        || a.contains('/')
        || a.contains('@')
    {
        return Err(JoinTokenError::Address);
    }
    split_host_port(a, DEFAULT_JOIN_PORT).ok_or(JoinTokenError::Address)?;
    Ok(a.to_owned())
}

/// Splits `host[:port]` (IPv6 literals in brackets, or bare) into host and
/// port, using `default_port` when none is given. The host is returned
/// without brackets.
#[must_use]
pub fn split_host_port(address: &str, default_port: u16) -> Option<(String, u16)> {
    let a = address.trim();
    if let Some(rest) = a.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    if a.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((a.to_owned(), default_port));
    }
    let (host, port) = match a.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => (a, default_port),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    host_ok.then(|| (host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(addr: &str) -> JoinToken {
        JoinToken::new([7; 32], SecretBytes::new(vec![9; 32]), addr).unwrap()
    }

    #[test]
    fn roundtrip() {
        for addr in [
            "203.0.113.7:443",
            "kube.example.com",
            "[2001:db8::1]:8443",
            "2001:db8::1",
            "localhost:8443",
        ] {
            let t = token(addr);
            let text = t.encode();
            assert!(text.expose().starts_with(PREFIX));
            let back = JoinToken::parse(&format!("  {}\n", text.expose())).unwrap();
            assert_eq!(back, t);
            assert_eq!(back.join_address(), addr);
            assert_eq!(back.ca_fingerprint(), &[7; 32]);
            assert_eq!(back.secret().expose(), &[9; 32]);
        }
    }

    #[test]
    fn debug_hides_secret() {
        let d = format!("{:?}", token("h:1"));
        assert!(d.contains("07:07") && !d.contains("9, 9"), "{d}");
    }

    #[test]
    fn rejects_damaged_tokens() {
        let good = token("h.example:443").encode();
        let good = good.expose();
        assert_eq!(JoinToken::parse("kbt_abc"), Err(JoinTokenError::Prefix));
        assert_eq!(JoinToken::parse("kbj1_!!!"), Err(JoinTokenError::Encoding));
        assert_eq!(
            JoinToken::parse(&good[..40]),
            Err(JoinTokenError::Truncated)
        );
        // Padding is not accepted.
        assert!(JoinToken::parse(&format!("{good}=")).is_err());
        // Bad addresses inside a structurally valid token.
        for bad in [
            "",
            "https://x",
            "a/b",
            "h:0",
            "h:99999",
            "u@h",
            "h h",
            "[::1",
        ] {
            let mut raw = vec![1_u8; 64];
            raw.extend_from_slice(bad.as_bytes());
            let t = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
            assert!(JoinToken::parse(&t).is_err(), "{bad:?}");
        }
        assert!(JoinToken::new([0; 32], SecretBytes::new(vec![1; 3]), "h").is_err());
    }

    #[test]
    fn host_port_splitting() {
        assert_eq!(split_host_port("h", 443), Some(("h".into(), 443)));
        assert_eq!(split_host_port("h:8443", 443), Some(("h".into(), 8443)));
        assert_eq!(split_host_port("[::1]:9", 443), Some(("::1".into(), 9)));
        assert_eq!(split_host_port("::1", 443), Some(("::1".into(), 443)));
        assert_eq!(split_host_port("h:", 443), None);
        assert_eq!(split_host_port("[x]:1", 443), None);
    }

    #[test]
    fn fingerprints() {
        let f = format_fingerprint(&[0xab; 32]);
        assert_eq!(f.len(), 95);
        assert!(f.starts_with("AB:AB"));
        assert_eq!(parse_fingerprint(&f), Some([0xab; 32]));
        assert_eq!(parse_fingerprint(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_fingerprint("AB:CD"), None);
        assert_eq!(parse_fingerprint(&"zz".repeat(32)), None);
    }
}
