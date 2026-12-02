//! Node identity naming and server labels.
//!
//! Every certificate issued by the internal Kubeify CA carries one URI
//! subject alternative name naming *what* it identifies, SPIFFE-style:
//!
//! ```text
//! kubeify://<trust-domain>/server/<server-id>          an enrolled server's agent
//! kubeify://<trust-domain>/control-plane/<instance-id> a kubeify-server instance
//! ```
//!
//! The trust domain is generated once per installation when the CA is
//! created. Peers authorize by parsing this name after the chain has been
//! verified, never by common name.
//!
//! The control plane's gRPC listeners present certificates for fixed TLS
//! server names ([`JOIN_SERVER_NAME`], [`CONTROL_SERVER_NAME`]) regardless of
//! the address an agent dials, so the same certificate works behind any
//! address, Traefik's SNI routing can tell the two services apart, and the
//! agent verifies the name instead of trusting whatever host it reached.

use std::collections::BTreeMap;
use std::fmt;

use crate::{InstanceId, ServerId};

/// TLS server name (SNI) of the enrollment endpoint.
pub const JOIN_SERVER_NAME: &str = "join.kubeify.internal";
/// TLS server name (SNI) of the agent control endpoint.
pub const CONTROL_SERVER_NAME: &str = "control.kubeify.internal";
/// URI scheme of node identities.
pub const SCHEME: &str = "kubeify";

/// A parsed node identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeIdentity {
    /// An enrolled server (its agent).
    Server(ServerId),
    /// A control-plane instance.
    ControlPlane(InstanceId),
}

impl NodeIdentity {
    /// The URI SAN for this identity in `trust_domain`.
    #[must_use]
    pub fn uri(&self, trust_domain: &str) -> String {
        match self {
            Self::Server(id) => format!("{SCHEME}://{trust_domain}/server/{id}"),
            Self::ControlPlane(id) => format!("{SCHEME}://{trust_domain}/control-plane/{id}"),
        }
    }

    /// Parses a URI SAN, returning the trust domain and identity.
    #[must_use]
    pub fn parse(uri: &str) -> Option<(String, Self)> {
        let rest = uri.strip_prefix(SCHEME)?.strip_prefix("://")?;
        let mut parts = rest.split('/');
        let domain = parts.next().filter(|d| is_trust_domain(d))?;
        let kind = parts.next()?;
        let id = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let identity = match kind {
            "server" => Self::Server(id.parse().ok()?),
            "control-plane" => Self::ControlPlane(id.parse().ok()?),
            _ => return None,
        };
        Some((domain.to_owned(), identity))
    }
}

/// Whether `s` is a valid trust domain (lowercase DNS-label-like, 1–63
/// characters of `[a-z0-9-]`).
#[must_use]
pub fn is_trust_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Most labels on one server.
pub const MAX_LABELS: usize = 32;

/// Why a label set was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelError {
    /// The offending key.
    pub key: String,
    /// What is wrong.
    pub message: &'static str,
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "label '{}': {}", self.key, self.message)
    }
}

/// Validates server labels (`role=builder`, `region=eu-west`).
///
/// Keys: 1–63 characters, lowercase letters, digits, `.`, `-`, `_` and `/`,
/// starting and ending with a letter or digit. Values: up to 63 characters
/// of letters, digits, `.`, `-` and `_` (may be empty, e.g. `builder=`).
/// At most [`MAX_LABELS`].
pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), LabelError> {
    if labels.len() > MAX_LABELS {
        return Err(LabelError {
            key: String::new(),
            message: "too many labels (at most 32)",
        });
    }
    for (k, v) in labels {
        let err = |message| LabelError {
            key: k.clone(),
            message,
        };
        let key_ok = !k.is_empty()
            && k.len() <= 63
            && k.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'-' | b'_' | b'/')
            })
            && k.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && k.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric());
        if !key_ok {
            return Err(err(
                "keys are 1-63 lowercase letters, digits, '.', '-', '_' or '/', starting and \
                 ending with a letter or digit",
            ));
        }
        let value_ok = v.len() <= 63
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if !value_ok {
            return Err(err(
                "values are at most 63 letters, digits, '.', '-' or '_'",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_uris_roundtrip() {
        let s = ServerId::generate();
        let uri = NodeIdentity::Server(s).uri("abc-123");
        assert_eq!(uri, format!("kubeify://abc-123/server/{s}"));
        assert_eq!(
            NodeIdentity::parse(&uri),
            Some(("abc-123".to_owned(), NodeIdentity::Server(s)))
        );
        let i = InstanceId::generate();
        let uri = NodeIdentity::ControlPlane(i).uri("d");
        assert_eq!(
            NodeIdentity::parse(&uri),
            Some(("d".to_owned(), NodeIdentity::ControlPlane(i)))
        );
        for bad in [
            "spiffe://d/server/x",
            "kubeify://D/server/0190a0a0-0000-7000-8000-000000000000",
            "kubeify://d/server/not-a-uuid",
            "kubeify://d/other/0190a0a0-0000-7000-8000-000000000000",
            "kubeify://d/server/0190a0a0-0000-7000-8000-000000000000/x",
            "kubeify:///server/0190a0a0-0000-7000-8000-000000000000",
        ] {
            assert_eq!(NodeIdentity::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn labels() {
        let ok: BTreeMap<String, String> = [
            ("role", "builder"),
            ("builder", ""),
            ("kubeify.dev/zone", "eu-west_1.a"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        assert!(validate_labels(&ok).is_ok());
        for (k, v) in [
            ("", "x"),
            ("Role", "x"),
            ("-a", "x"),
            ("a-", "x"),
            ("a b", "x"),
            ("a", "x y"),
            ("a", "ü"),
        ] {
            let m = BTreeMap::from([(k.to_owned(), v.to_owned())]);
            assert!(validate_labels(&m).is_err(), "{k}={v}");
        }
        let many: BTreeMap<String, String> =
            (0..33).map(|i| (format!("k{i}"), String::new())).collect();
        assert!(validate_labels(&many).is_err());
    }
}
