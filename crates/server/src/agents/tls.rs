//! TLS for the agent endpoints.
//!
//! - **Enrollment** (`agent.enroll_listen`): server-authenticated TLS
//!   (new agents have no certificate yet); the listener presents
//!   leaf → intermediate → root so the agent can find the root whose
//!   fingerprint its join token pins. A client certificate is optional
//!   here: enrolled agents present theirs to `LocateControl` (the stable
//!   way back to the control plane when every stored control endpoint
//!   fails); `Enroll` ignores it.
//! - **Control** (`agent.control_listen`): mutual TLS. Client certificates
//!   must chain to a trusted root, carry client-auth and name a server in
//!   this installation's trust domain (`kubeify://<td>/server/<id>`).
//!   Removed servers still complete the handshake but every RPC answers
//!   `PERMISSION_DENIED` — an answer the agent can trust because it comes
//!   over the server-authenticated channel (a handshake alert could be
//!   forged by anyone on the path, so agents never act on one).
//! - The enrollment listener bounds concurrent unauthenticated connections
//!   for their whole lifetime (not only the handshake), and the gRPC server
//!   ends them after [`ENROLL_MAX_CONNECTION_AGE`].
//!
//! Both listeners accept an optional PROXY protocol v2 header from
//! configured peers (Traefik's TCP passthrough), so enrollment sees the
//! real client address. Listener certificates are issued per instance from
//! the intermediate with an in-memory key and hot-swapped before expiry.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use ipnet::IpNet;
use kubeify_core::ServerId;
use kubeify_core::node::NodeIdentity;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::ca::{Authority, ListenerCert};

/// Time allowed for the PROXY header and the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest life of an (unauthenticated) enrollment connection.
pub const ENROLL_MAX_CONNECTION_AGE: Duration = Duration::from_secs(60);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Who is on the other end of an agent connection. Inserted into every
/// gRPC request's extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    /// Client address (from the PROXY header when present).
    pub remote: SocketAddr,
    /// The verified server identity (control endpoint only).
    pub server_id: Option<ServerId>,
    /// SHA-256 of the verified client certificate (control endpoint only).
    pub cert_fingerprint: Option<[u8; 32]>,
}

/// The current listener certificate, swappable at runtime.
#[derive(Debug)]
pub struct ReloadableCert {
    current: RwLock<(Arc<CertifiedKey>, time::OffsetDateTime)>,
}

impl ReloadableCert {
    /// Wraps a certificate.
    pub fn new(cert: &ListenerCert) -> Result<Self, rustls::Error> {
        Ok(Self {
            current: RwLock::new((Arc::new(certified(cert)?), cert.not_after)),
        })
    }

    /// Expiry of the current certificate.
    #[must_use]
    pub fn not_after(&self) -> Option<time::OffsetDateTime> {
        self.current.read().ok().map(|c| c.1)
    }

    /// Replaces the certificate for new handshakes.
    pub fn replace(&self, cert: &ListenerCert) -> Result<(), rustls::Error> {
        let ck = Arc::new(certified(cert)?);
        if let Ok(mut c) = self.current.write() {
            *c = (ck, cert.not_after);
        }
        Ok(())
    }
}

fn certified(cert: &ListenerCert) -> Result<CertifiedKey, rustls::Error> {
    CertifiedKey::from_der(cert.chain.clone(), cert.key.clone_key(), &provider())
}

impl ResolvesServerCert for ReloadableCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|c| c.0.clone())
    }
}

/// Trust state shared by the control listener's verifier and the hub:
/// trusted roots, the trust domain and the revoked (removed) servers.
#[derive(Debug)]
pub struct TrustState {
    trust_domain: RwLock<String>,
    roots: RwLock<Arc<dyn ClientCertVerifier>>,
    revoked: RwLock<HashSet<ServerId>>,
}

impl TrustState {
    /// Builds the trust state from the CA.
    pub fn new(ca: &Authority) -> Result<Self, rustls::Error> {
        Ok(Self {
            trust_domain: RwLock::new(ca.trust_domain()),
            roots: RwLock::new(webpki_verifier(&ca.trust_bundle())?),
            revoked: RwLock::new(HashSet::new()),
        })
    }

    /// Reloads roots and trust domain from the CA.
    pub fn reload_roots(&self, ca: &Authority) -> Result<(), rustls::Error> {
        let v = webpki_verifier(&ca.trust_bundle())?;
        if let Ok(mut r) = self.roots.write() {
            *r = v;
        }
        if let Ok(mut d) = self.trust_domain.write() {
            *d = ca.trust_domain();
        }
        Ok(())
    }

    /// Replaces the revoked set.
    pub fn set_revoked(&self, ids: impl IntoIterator<Item = ServerId>) {
        if let Ok(mut r) = self.revoked.write() {
            *r = ids.into_iter().collect();
        }
    }

    /// Adds one revoked server.
    pub fn revoke(&self, id: ServerId) {
        if let Ok(mut r) = self.revoked.write() {
            r.insert(id);
        }
    }

    /// Whether `id` is revoked.
    #[must_use]
    pub fn is_revoked(&self, id: ServerId) -> bool {
        self.revoked.read().map_or(true, |r| r.contains(&id))
    }

    fn trust_domain(&self) -> String {
        self.trust_domain
            .read()
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    fn inner(&self) -> Option<Arc<dyn ClientCertVerifier>> {
        self.roots.read().ok().map(|r| r.clone())
    }
}

fn webpki_verifier(roots: &[Vec<u8>]) -> Result<Arc<dyn ClientCertVerifier>, rustls::Error> {
    let mut store = RootCertStore::empty();
    for r in roots {
        store.add(CertificateDer::from(r.clone()))?;
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider())
        .build()
        .map_err(|e| rustls::Error::General(e.to_string()))
}

/// The identity of a verified node certificate in `trust_domain`.
#[must_use]
pub fn server_identity(leaf: &[u8], trust_domain: &str) -> Option<ServerId> {
    let facts = crate::ca::cert_facts(leaf).ok()?;
    match facts.identity {
        Some((domain, NodeIdentity::Server(id))) if domain == trust_domain => Some(id),
        _ => None,
    }
}

/// Client verifier of the control endpoint (chain + identity). Revocation
/// is enforced by every RPC instead (see the module docs).
#[derive(Debug)]
pub struct NodeVerifier {
    trust: Arc<TrustState>,
    mandatory: bool,
}

impl NodeVerifier {
    /// A verifier over shared trust state (a client certificate is
    /// required).
    #[must_use]
    pub fn new(trust: Arc<TrustState>) -> Self {
        Self {
            trust,
            mandatory: true,
        }
    }

    /// A verifier that accepts clients without a certificate but verifies
    /// any certificate presented (the enrollment endpoint).
    #[must_use]
    pub fn optional(trust: Arc<TrustState>) -> Self {
        Self {
            trust,
            mandatory: false,
        }
    }
}

impl ClientCertVerifier for NodeVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let inner = self
            .trust
            .inner()
            .ok_or_else(|| rustls::Error::General("trust state unavailable".into()))?;
        inner.verify_client_cert(end_entity, intermediates, now)?;
        if server_identity(end_entity, &self.trust.trust_domain()).is_none() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let inner = self
            .trust
            .inner()
            .ok_or_else(|| rustls::Error::General("trust state unavailable".into()))?;
        inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let inner = self
            .trust
            .inner()
            .ok_or_else(|| rustls::Error::General("trust state unavailable".into()))?;
        inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust
            .inner()
            .map(|i| i.supported_verify_schemes())
            .unwrap_or_default()
    }
}

/// TLS config of the enrollment endpoint (client certificate optional).
pub fn enroll_config(
    cert: Arc<ReloadableCert>,
    trust: Arc<TrustState>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(NodeVerifier::optional(trust)))
        .with_cert_resolver(cert);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// TLS config of the control endpoint.
pub fn control_config(
    cert: Arc<ReloadableCert>,
    trust: Arc<TrustState>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(NodeVerifier::new(trust.clone())))
        .with_cert_resolver(cert);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// An accepted, TLS-terminated agent connection.
#[derive(Debug)]
pub struct AgentConn {
    inner: TlsStream<TcpStream>,
    info: PeerInfo,
    /// Held for the connection's lifetime on listeners that bound
    /// established connections (enrollment).
    _permit: Option<OwnedSemaphorePermit>,
}

impl AsyncRead for AgentConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AgentConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl tonic::transport::server::Connected for AgentConn {
    type ConnectInfo = PeerInfo;

    fn connect_info(&self) -> PeerInfo {
        self.info
    }
}

/// Which listener an accept loop serves.
#[derive(Debug, Clone)]
pub struct ListenerSpec {
    /// `enroll` or `control` (logs).
    pub name: &'static str,
    /// TLS config.
    pub tls: Arc<rustls::ServerConfig>,
    /// Peers that must send PROXY v2.
    pub proxy_from: Vec<IpNet>,
    /// Concurrent TLS handshakes (connections waiting for their PROXY
    /// header or handshake); further connections are dropped.
    pub max_connections: usize,
    /// Also count established connections against `max_connections` until
    /// they close (unauthenticated listeners).
    pub hold_permits: bool,
    /// Extract the server identity from the client certificate (required).
    /// Otherwise a certificate is identified when the client presents one
    /// and `trust` is set (optional client authentication).
    pub identify_client: bool,
    /// Trust domain for identities (control listener).
    pub trust: Option<Arc<TrustState>>,
}

/// Accepts connections until `stop`, handshaking each in its own task, and
/// yields established connections on the returned channel (for tonic's
/// `serve_with_incoming`).
pub fn accept_loop(
    listener: TcpListener,
    spec: ListenerSpec,
    stop: CancellationToken,
) -> mpsc::Receiver<Result<AgentConn, io::Error>> {
    let (tx, rx) = mpsc::channel(64);
    let permits = Arc::new(Semaphore::new(spec.max_connections));
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(spec.tls.clone());
        loop {
            let (tcp, peer) = tokio::select! {
                () = stop.cancelled() => return,
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!(listener = spec.name, error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                tracing::warn!(listener = spec.name, %peer, "too many connections; dropping");
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            let spec = spec.clone();
            tokio::spawn(async move {
                let conn =
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(tcp, peer, &spec, &acceptor))
                        .await;
                match conn {
                    Ok(Ok(mut conn)) => {
                        if spec.hold_permits {
                            conn._permit = Some(permit);
                        }
                        let _ = tx.send(Ok(conn)).await;
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(listener = spec.name, %peer, error = %e, "handshake failed");
                    }
                    Err(_) => {
                        tracing::debug!(listener = spec.name, %peer, "handshake timed out");
                    }
                }
            });
        }
    });
    rx
}

async fn handshake(
    mut tcp: TcpStream,
    peer: SocketAddr,
    spec: &ListenerSpec,
    acceptor: &TlsAcceptor,
) -> io::Result<AgentConn> {
    let mut remote = peer;
    if spec.proxy_from.iter().any(|n| n.contains(&peer.ip()))
        && let Some(addr) = read_proxy_v2(&mut tcp).await?
    {
        remote = addr;
    }
    let tls = acceptor.accept(tcp).await?;
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec());
    let (server_id, cert_fingerprint) = match (&leaf, &spec.trust) {
        (Some(leaf), Some(trust)) => {
            let id = server_identity(leaf, &trust.trust_domain())
                .ok_or_else(|| io::Error::other("client certificate names no server"))?;
            (Some(id), Some(crate::ca::fingerprint(leaf)))
        }
        _ if spec.identify_client => return Err(io::Error::other("no client certificate")),
        _ => (None, None),
    };
    Ok(AgentConn {
        inner: tls,
        info: PeerInfo {
            remote,
            server_id,
            cert_fingerprint,
        },
        _permit: None,
    })
}

const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Reads a PROXY protocol v2 header. Returns the original client address
/// for `PROXY` commands over TCP/IPv4 or TCP/IPv6, `None` for `LOCAL`
/// (health checks) and other families. Fails on anything else: a peer that
/// is configured to send PROXY headers must send one.
pub async fn read_proxy_v2<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<SocketAddr>> {
    let mut head = [0_u8; 16];
    r.read_exact(&mut head).await?;
    if head[..12] != PROXY_V2_SIGNATURE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a PROXY protocol v2 header",
        ));
    }
    let version = head[12] >> 4;
    let command = head[12] & 0x0f;
    if version != 2 || command > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PROXY protocol version or command",
        ));
    }
    let family = head[13];
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    if len > 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PROXY header too long",
        ));
    }
    let mut body = vec![0_u8; len];
    r.read_exact(&mut body).await?;
    if command == 0 {
        return Ok(None);
    }
    match family {
        // TCP over IPv4: src(4) dst(4) sport(2) dport(2).
        0x11 if body.len() >= 12 => {
            let ip = IpAddr::from([body[0], body[1], body[2], body[3]]);
            let port = u16::from_be_bytes([body[8], body[9]]);
            Ok(Some(SocketAddr::new(ip, port)))
        }
        // TCP over IPv6: src(16) dst(16) sport(2) dport(2).
        0x21 if body.len() >= 36 => {
            let mut a = [0_u8; 16];
            a.copy_from_slice(&body[..16]);
            let port = u16::from_be_bytes([body[32], body[33]]);
            Ok(Some(SocketAddr::new(IpAddr::from(a), port)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut h = PROXY_V2_SIGNATURE.to_vec();
        h.push(0x20 | command);
        h.push(family);
        h.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        h.extend_from_slice(body);
        h
    }

    #[tokio::test]
    async fn parses_proxy_v2() {
        let mut b = vec![203, 0, 113, 7, 10, 0, 0, 1];
        b.extend_from_slice(&4242_u16.to_be_bytes());
        b.extend_from_slice(&443_u16.to_be_bytes());
        let mut data = v2(1, 0x11, &b);
        data.extend_from_slice(b"rest");
        let mut r = data.as_slice();
        let addr = read_proxy_v2(&mut r).await.unwrap();
        assert_eq!(addr, Some("203.0.113.7:4242".parse().unwrap()));
        assert_eq!(r, b"rest", "reads exactly the header");

        let mut v6 = vec![0_u8; 36];
        v6[15] = 1;
        v6[32..34].copy_from_slice(&9_u16.to_be_bytes());
        let data = v2(1, 0x21, &v6);
        assert_eq!(
            read_proxy_v2(&mut data.as_slice()).await.unwrap(),
            Some("[::1]:9".parse().unwrap())
        );
        // LOCAL (health check): no address.
        let data = v2(0, 0x00, &[]);
        assert_eq!(read_proxy_v2(&mut data.as_slice()).await.unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_non_proxy_traffic() {
        let tls_hello = [
            0x16_u8, 0x03, 0x01, 0, 0x50, 1, 0, 0, 0x4c, 3, 3, 0, 0, 0, 0, 0,
        ];
        assert!(read_proxy_v2(&mut tls_hello.as_slice()).await.is_err());
        let mut long = v2(1, 0x11, &[0; 12]);
        long[14..16].copy_from_slice(&600_u16.to_be_bytes());
        assert!(read_proxy_v2(&mut long.as_slice()).await.is_err());
    }
}
