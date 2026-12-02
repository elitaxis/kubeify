//! Client TLS for the two control-plane endpoints.
//!
//! - **Enrollment**: the agent has no CA yet. The join token carries the
//!   SHA-256 of the control plane's root certificate; [`PinnedRootVerifier`]
//!   accepts the server only if its presented chain contains a root with
//!   exactly that fingerprint *and* the chain verifies against that root for
//!   the name `join.kubeify.internal`.
//! - **Control**: standard verification against the CA bundle received at
//!   enrollment (name `control.kubeify.internal`), presenting the node
//!   certificate (mTLS).
//!
//! The agent dials whatever address it was given (IP or host name; Traefik
//! routes by SNI with TLS passthrough), but always verifies the fixed
//! server name, so the address itself is not trusted.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};

use crate::AgentError;
use crate::identity::Identity;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Verifies the server against a root pinned by fingerprint.
#[derive(Debug)]
pub struct PinnedRootVerifier {
    fingerprint: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedRootVerifier {
    /// Pins `fingerprint` (SHA-256 of the root certificate DER).
    #[must_use]
    pub fn new(fingerprint: [u8; 32]) -> Self {
        Self {
            fingerprint,
            provider: provider(),
        }
    }
}

impl ServerCertVerifier for PinnedRootVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let root = intermediates
            .iter()
            .find(|c| <[u8; 32]>::from(Sha256::digest(c.as_ref())) == self.fingerprint)
            .ok_or_else(|| {
                rustls::Error::General(
                    "the server's CA does not match the fingerprint in the join token".into(),
                )
            })?;
        let mut roots = RootCertStore::empty();
        roots.add(root.clone().into_owned())?;
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(e.to_string()))?;
        inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS for enrollment (server pinned by root fingerprint, no client cert).
pub fn enroll_config(fingerprint: [u8; 32]) -> Result<rustls::ClientConfig, AgentError> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AgentError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedRootVerifier::new(fingerprint)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// TLS for the control channel (CA bundle, client certificate).
pub fn control_config(identity: &Identity) -> Result<rustls::ClientConfig, AgentError> {
    let mut roots = RootCertStore::empty();
    for c in &identity.ca {
        roots
            .add(c.clone())
            .map_err(|e| AgentError::Tls(format!("CA bundle: {e}")))?;
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AgentError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(identity.chain.clone(), identity.private_key())
        .map_err(|e| AgentError::Tls(format!("client certificate: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Opens a gRPC channel to `address` (`host[:port]`, default port 443)
/// over TLS with `server_name` as SNI and verified name.
pub async fn connect(
    address: &str,
    server_name: &str,
    config: rustls::ClientConfig,
    timeout: Duration,
) -> Result<Channel, AgentError> {
    let (host, port) = kubeify_core::join_token::split_host_port(
        address,
        kubeify_core::join_token::DEFAULT_JOIN_PORT,
    )
    .ok_or_else(|| AgentError::Config(format!("invalid address '{address}'")))?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|e| AgentError::Tls(format!("server name {server_name}: {e}")))?;
    let connector = TlsConnector::from(Arc::new(config));
    let endpoint = Endpoint::from_static("http://kubeify-control-plane")
        .connect_timeout(timeout)
        .tcp_nodelay(true)
        .http2_keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true);
    let target = format!("{host}:{port}");
    let svc = tower::service_fn(move |_: http::Uri| {
        let connector = connector.clone();
        let name = name.clone();
        let target = target.clone();
        async move {
            let tcp = tokio::time::timeout(timeout, TcpStream::connect(&target))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
            let _ = tcp.set_nodelay(true);
            let tls = tokio::time::timeout(timeout, connector.connect(name, tcp))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                })??;
            Ok::<_, io::Error>(TokioIo::new(tls))
        }
    });
    endpoint
        .connect_with_connector(svc)
        .await
        .map_err(|e| AgentError::Connect {
            endpoint: address.to_owned(),
            message: error_chain(&e),
        })
}

/// The full error chain as one line (tonic hides the TLS cause otherwise).
#[must_use]
pub fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        let text = s.to_string();
        if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        cur = s.source();
    }
    out
}

/// Whether a connection error carries a `certificate_revoked` TLS alert.
/// Such an alert arrives before the handshake completes and is therefore
/// **unauthenticated**: callers must never act on it destructively (see
/// [`crate::control`]).
#[must_use]
pub fn is_revoked(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("certificaterevoked") || m.contains("certificate revoked")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_detection() {
        assert!(is_revoked(
            "transport error: received fatal alert: CertificateRevoked"
        ));
        assert!(!is_revoked("connection refused"));
    }
}
