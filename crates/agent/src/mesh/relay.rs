//! Relay fallback on the agent: per-peer local UDP proxies feeding one
//! `MeshRelay.Tunnel` stream to the control plane (see the server's
//! `agents::mesh::relay` for the picture and the trade-offs).
//!
//! For a relayed peer P the agent binds `127.0.0.1:<port_P>` and points
//! WireGuard's endpoint for P there. Datagrams WireGuard sends to that
//! socket go up the tunnel addressed to P; datagrams arriving from P are
//! sent from that same socket to WireGuard's listen port, so WireGuard
//! (which roams to the source of authenticated packets) keeps answering P
//! through the relay. Proxies are created on demand, also when a peer
//! starts relaying towards us first.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kubeify_proto::agent::v1 as pb;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use super::MeshError;

/// Upstream queue (datagrams waiting for the stream).
const UPSTREAM_QUEUE: usize = 2048;

struct Proxy {
    socket: Arc<UdpSocket>,
    port: u16,
    task: JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The relay side of the WireGuard driver.
#[derive(Clone)]
pub struct Relay {
    inner: Arc<Inner>,
}

struct Inner {
    upstream: Mutex<Option<mpsc::Sender<pb::RelayPacket>>>,
    proxies: Mutex<HashMap<String, Proxy>>,
    wg_port: AtomicU16,
    connected: AtomicBool,
    running: Mutex<Option<CancellationToken>>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("connected", &self.is_connected())
            .field("proxies", &self.proxy_ports().len())
            .finish()
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    /// No proxies, not connected.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                upstream: Mutex::new(None),
                proxies: Mutex::new(HashMap::new()),
                wg_port: AtomicU16::new(kubeify_core::mesh::DEFAULT_LISTEN_PORT),
                connected: AtomicBool::new(false),
                running: Mutex::new(None),
            }),
        }
    }

    /// WireGuard's listen port (where downstream datagrams go).
    pub fn set_wg_port(&self, port: u16) {
        self.inner.wg_port.store(port, Ordering::Relaxed);
    }

    /// Whether the tunnel to the control plane is up.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::Relaxed)
    }

    /// Local proxy ports by peer server ID.
    #[must_use]
    pub fn proxy_ports(&self) -> HashMap<String, u16> {
        self.inner
            .proxies
            .lock()
            .map(|p| p.iter().map(|(k, v)| (k.clone(), v.port)).collect())
            .unwrap_or_default()
    }

    /// Whether `endpoint` is one of our proxies (i.e. the peer is relayed).
    #[must_use]
    pub fn is_proxy_endpoint(&self, endpoint: &str) -> bool {
        let Ok(a) = endpoint.parse::<SocketAddr>() else {
            return false;
        };
        a.ip().is_loopback() && self.proxy_ports().values().any(|p| *p == a.port())
    }

    /// The local endpoint for `peer` (`127.0.0.1:port`), creating the proxy.
    pub async fn proxy_for(&self, peer: &str) -> Result<SocketAddr, MeshError> {
        if let Some(p) = self
            .inner
            .proxies
            .lock()
            .ok()
            .and_then(|m| m.get(peer).map(|p| p.port))
        {
            return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, p)));
        }
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|e| MeshError(format!("cannot open a relay proxy socket: {e}")))?,
        );
        let port = socket
            .local_addr()
            .map_err(|e| MeshError(e.to_string()))?
            .port();
        let inner = self.inner.clone();
        let s = socket.clone();
        let peer_id = peer.to_owned();
        let task = tokio::spawn(async move {
            let mut buf = vec![0_u8; 65_536];
            loop {
                let Ok((n, from)) = s.recv_from(&mut buf).await else {
                    break;
                };
                // Only WireGuard itself may send through the relay.
                if !from.ip().is_loopback() || from.port() != inner.wg_port.load(Ordering::Relaxed)
                {
                    continue;
                }
                let tx = inner.upstream.lock().ok().and_then(|u| u.clone());
                if let Some(tx) = tx {
                    let _ = tx.try_send(pb::RelayPacket {
                        peer: peer_id.clone(),
                        data: buf[..n].to_vec(),
                    });
                }
            }
        });
        let mut proxies = self
            .inner
            .proxies
            .lock()
            .map_err(|_| MeshError("relay lock".into()))?;
        // Another task may have raced us: keep the first one, and stop
        // ours (a dropped handle would leave it running with its socket).
        if let Some(p) = proxies.get(peer) {
            task.abort();
            return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, p.port)));
        }
        proxies.insert(peer.to_owned(), Proxy { socket, port, task });
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }

    /// Hands a datagram that arrived through the relay from `peer` to
    /// WireGuard.
    pub async fn deliver(&self, peer: &str, data: &[u8]) -> Result<(), MeshError> {
        self.proxy_for(peer).await?;
        let socket = self
            .inner
            .proxies
            .lock()
            .ok()
            .and_then(|m| m.get(peer).map(|p| p.socket.clone()))
            .ok_or_else(|| MeshError("relay proxy vanished".into()))?;
        let to = SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            self.inner.wg_port.load(Ordering::Relaxed),
        ));
        socket
            .send_to(data, to)
            .await
            .map_err(|e| MeshError(format!("relay delivery: {e}")))?;
        Ok(())
    }

    /// Forgets proxies of peers no longer in the mesh.
    pub fn retain(&self, peers: &[String]) {
        if let Ok(mut p) = self.inner.proxies.lock() {
            p.retain(|k, _| peers.contains(k));
        }
    }

    /// Attaches an upstream sender (one tunnel stream) and returns the
    /// receiver the stream reads from. Used by [`Self::run`] and tests.
    pub fn attach(&self) -> mpsc::Receiver<pb::RelayPacket> {
        let (tx, rx) = mpsc::channel(UPSTREAM_QUEUE);
        if let Ok(mut u) = self.inner.upstream.lock() {
            *u = Some(tx);
        }
        rx
    }

    fn detach(&self) {
        if let Ok(mut u) = self.inner.upstream.lock() {
            *u = None;
        }
        self.inner.connected.store(false, Ordering::Relaxed);
    }

    /// Starts the tunnel loop (once): connects with `connect`, reconnects
    /// with backoff (1 s doubling to 60 s, with jitter so a fleet does not
    /// reconnect in step), until [`Self::stop`].
    pub fn start<F, Fut>(&self, connect: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<tonic::transport::Channel, String>> + Send,
    {
        let Ok(mut running) = self.inner.running.lock() else {
            return;
        };
        if running.is_some() {
            return;
        }
        let stop = CancellationToken::new();
        *running = Some(stop.clone());
        drop(running);
        let relay = self.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                if stop.is_cancelled() {
                    break;
                }
                match relay.session(&connect, &stop).await {
                    Ok(lasted) if lasted > Duration::from_secs(30) => {
                        backoff = Duration::from_secs(1);
                    }
                    Ok(_) => {}
                    Err(e) => tracing::debug!(error = %e, "relay connection failed"),
                }
                relay.detach();
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(backoff.mul_f64(crate::control::jitter())) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
            relay.detach();
        });
    }

    /// Stops the tunnel loop and closes every proxy.
    pub fn stop(&self) {
        if let Ok(mut r) = self.inner.running.lock()
            && let Some(t) = r.take()
        {
            t.cancel();
        }
        self.detach();
        if let Ok(mut p) = self.inner.proxies.lock() {
            p.clear();
        }
    }

    async fn session<F, Fut>(
        &self,
        connect: &F,
        stop: &CancellationToken,
    ) -> Result<Duration, String>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<tonic::transport::Channel, String>>,
    {
        let channel = connect().await?;
        let mut client = pb::mesh_relay_client::MeshRelayClient::new(channel)
            .max_decoding_message_size(128 * 1024);
        let rx = self.attach();
        let started = std::time::Instant::now();
        let mut inbound = client
            .tunnel(ReceiverStream::new(rx))
            .await
            .map_err(|s| s.message().to_owned())?
            .into_inner();
        self.inner.connected.store(true, Ordering::Relaxed);
        tracing::info!("relay connected");
        loop {
            let msg = tokio::select! {
                () = stop.cancelled() => return Ok(started.elapsed()),
                m = inbound.message() => m,
            };
            match msg {
                Ok(Some(p)) => {
                    if let Err(e) = self.deliver(&p.peer, &p.data).await {
                        tracing::debug!(error = %e, "relay delivery failed");
                    }
                }
                Ok(None) => return Ok(started.elapsed()),
                Err(s) => return Err(s.message().to_owned()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn proxies_frame_datagrams_both_ways() {
        // A socket standing in for WireGuard.
        let wg = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wg_port = wg.local_addr().unwrap().port();
        let relay = Relay::new();
        relay.set_wg_port(wg_port);
        let mut up = relay.attach();

        // WireGuard sends to peer B's proxy: framed upstream for B.
        let b = relay.proxy_for("server-b").await.unwrap();
        assert!(b.ip().is_loopback());
        assert!(relay.is_proxy_endpoint(&b.to_string()));
        assert!(!relay.is_proxy_endpoint("203.0.113.1:51820"));
        wg.send_to(b"handshake-init", b).await.unwrap();
        let p = tokio::time::timeout(Duration::from_secs(2), up.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.peer, "server-b");
        assert_eq!(p.data, b"handshake-init");

        // A stranger on localhost cannot inject into the relay.
        let stranger = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        stranger.send_to(b"spoof", b).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), up.recv())
                .await
                .is_err()
        );

        // Downstream from C (new peer): a proxy appears and WireGuard gets
        // the datagram from it.
        relay.deliver("server-c", b"response").await.unwrap();
        let mut buf = [0_u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), wg.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"response");
        assert_eq!(Some(&from.port()), relay.proxy_ports().get("server-c"));

        relay.retain(&["server-c".to_owned()]);
        assert_eq!(relay.proxy_ports().len(), 1);
        relay.stop();
        assert!(relay.proxy_ports().is_empty());
    }
}
