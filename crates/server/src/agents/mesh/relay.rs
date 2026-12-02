//! The mesh relay (decision D7: "relay over 443 for NAT'd nodes").
//!
//! Nodes that cannot exchange WireGuard UDP directly (both behind NAT, or
//! UDP blocked) tunnel the datagrams through the control plane instead:
//!
//! ```text
//!  node A: wg kubeify0 ──udp──▶ 127.0.0.1:<proxy for B> ─┐ agent A
//!                                                        │ MeshRelay.Tunnel (gRPC, mTLS,
//!                                                        ▼  TLS passthrough SNI relay.kubeify.internal :443)
//!                                              kubeify-server relay: A→B
//!                                                        │
//!  node B: wg kubeify0 ◀──udp── 127.0.0.1:<proxy for A> ◀┘ agent B
//! ```
//!
//! The relay only sees already-encrypted WireGuard packets and the server
//! IDs from the node certificates; it cannot read or forge traffic. It is
//! best effort: a datagram is dropped when the destination is not
//! connected to this instance or its queue is full (WireGuard retransmits).
//!
//! **Trade-offs** (documented in `docs/security.md`): every relayed packet
//! crosses the control plane twice over TCP, so latency roughly doubles
//! and TCP-over-TCP can stall under loss; throughput is bounded by the
//! control-plane host's bandwidth. Relay pairs must be connected to the
//! same control-plane instance (agents all use the first join address).
//!
//! Only the server's **current** node certificate opens a relay stream (a
//! copy of an older identity is refused and recorded), and each server has
//! at most one active stream: a new one closes the previous one.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use futures::Stream;
use kubeify_core::ServerId;
use kubeify_proto::agent::v1 as pb;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status, Streaming};

use super::super::AgentHub;
use super::super::tls::PeerInfo;

/// Largest datagram relayed.
pub const MAX_PACKET: usize = 65_535;
/// Queue per connected node (packets).
const QUEUE: usize = 2048;

type Tx = mpsc::Sender<Result<pb::RelayPacket, Status>>;

/// Connected relay streams of this instance.
#[derive(Debug, Default)]
pub struct RelayHub {
    conns: Mutex<HashMap<ServerId, (u64, Tx, CancellationToken)>>,
    next: AtomicU64,
    relayed: AtomicU64,
    dropped: AtomicU64,
}

impl RelayHub {
    /// Registers a node's stream, closing an older one of the same node
    /// (one active stream per server). Returns its ID and a token that is
    /// cancelled when it is replaced or the server is disconnected.
    fn register(&self, server: ServerId, tx: Tx) -> (u64, CancellationToken) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let token = CancellationToken::new();
        if let Ok(mut c) = self.conns.lock()
            && let Some((_, _, old)) = c.insert(server, (id, tx, token.clone()))
        {
            old.cancel();
        }
        (id, token)
    }

    fn unregister(&self, server: ServerId, id: u64) {
        if let Ok(mut c) = self.conns.lock()
            && c.get(&server).is_some_and(|(i, _, _)| *i == id)
        {
            c.remove(&server);
        }
    }

    /// Drops a removed server's stream.
    pub fn disconnect(&self, server: ServerId) {
        if let Ok(mut c) = self.conns.lock()
            && let Some((_, _, t)) = c.remove(&server)
        {
            t.cancel();
        }
    }

    /// Forwards one datagram from `from` to `to`. Returns whether it was
    /// queued.
    pub fn forward(&self, from: ServerId, to: ServerId, data: Vec<u8>) -> bool {
        let tx = self
            .conns
            .lock()
            .ok()
            .and_then(|c| c.get(&to).map(|(_, tx, _)| tx.clone()));
        let ok = tx.is_some_and(|tx| {
            tx.try_send(Ok(pb::RelayPacket {
                peer: from.to_string(),
                data,
            }))
            .is_ok()
        });
        if ok {
            self.relayed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Nodes connected to the relay on this instance.
    #[must_use]
    pub fn connected(&self) -> Vec<ServerId> {
        self.conns
            .lock()
            .map(|c| c.keys().copied().collect())
            .unwrap_or_default()
    }

    /// (relayed, dropped) datagrams since start.
    #[must_use]
    pub fn counters(&self) -> (u64, u64) {
        (
            self.relayed.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        )
    }
}

/// The `MeshRelay` service.
#[derive(Debug, Clone)]
pub struct RelayService {
    hub: AgentHub,
}

impl RelayService {
    /// Wraps the hub.
    #[must_use]
    pub fn new(hub: AgentHub) -> Self {
        Self { hub }
    }
}

type TunnelStream = Pin<Box<dyn Stream<Item = Result<pb::RelayPacket, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl pb::mesh_relay_server::MeshRelay for RelayService {
    type TunnelStream = TunnelStream;

    async fn tunnel(
        &self,
        request: Request<Streaming<pb::RelayPacket>>,
    ) -> Result<Response<Self::TunnelStream>, Status> {
        let info = request
            .extensions()
            .get::<PeerInfo>()
            .copied()
            .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
        let server = info
            .server_id
            .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
        if self.hub.is_revoked(server) {
            return Err(Status::permission_denied("this server was removed"));
        }
        // Only the server's current certificate opens relay streams.
        super::super::session::check_cert(
            &self.hub,
            &info,
            server,
            super::super::session::CertUse::Stream,
        )
        .await?;
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(QUEUE);
        let relay = self.hub.mesh_relay().clone();
        let (id, replaced) = relay.register(server, tx);
        // Re-check once registered: a renewal that committed between the
        // first check and the registration refuses this certificate (one
        // committing later is like a renewal while the stream is open).
        if let Err(e) = super::super::session::check_cert(
            &self.hub,
            &info,
            server,
            super::super::session::CertUse::Stream,
        )
        .await
        {
            relay.unregister(server, id);
            return Err(e);
        }
        tracing::info!(server = %server, peer = %info.remote, "relay stream opened");
        // Remember the node's public (NAT) address for peers' firewalls.
        let hub = self.hub.clone();
        let ip = info.remote.ip();
        tokio::spawn(async move {
            let r = async {
                let mut tx = hub.pool().begin().await.map_err(|e| e.to_string())?;
                let bumped = hub
                    .mesh()
                    .observe_address(&mut tx, server, ip)
                    .await
                    .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok::<bool, String>(bumped)
            }
            .await;
            if let Err(e) = r {
                tracing::debug!(server = %server, error = %e, "cannot record the relay address");
            }
        });
        let hub = self.hub.clone();
        tokio::spawn(async move {
            loop {
                let msg = tokio::select! {
                    () = hub.stopping() => break,
                    () = replaced.cancelled() => break,
                    m = inbound.message() => m,
                };
                match msg {
                    Ok(Some(p)) => {
                        if p.data.is_empty() || p.data.len() > MAX_PACKET {
                            continue;
                        }
                        let Ok(to) = p.peer.parse::<ServerId>() else {
                            continue;
                        };
                        if to == server || hub.is_revoked(server) {
                            continue;
                        }
                        relay.forward(server, to, p.data);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            relay.unregister(server, id);
            tracing::info!(server = %server, "relay stream closed");
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forwards_between_registered_nodes_only() {
        let hub = RelayHub::default();
        let a = ServerId::generate();
        let b = ServerId::generate();
        let (tx_b, mut rx_b) = mpsc::channel(4);
        let (id, first) = hub.register(b, tx_b);
        assert!(hub.forward(a, b, vec![1, 2, 3]));
        let got = rx_b.recv().await.unwrap().unwrap();
        assert_eq!(got.peer, a.to_string());
        assert_eq!(got.data, vec![1, 2, 3]);
        // Unknown destination: dropped.
        assert!(!hub.forward(b, a, vec![9]));
        // A newer stream replaces the old one; the old one cannot unregister it.
        let (tx_b2, mut rx_b2) = mpsc::channel(4);
        let (id2, second) = hub.register(b, tx_b2);
        // One active stream per server: the older one is told to stop.
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());
        hub.unregister(b, id);
        assert!(hub.forward(a, b, vec![4]));
        assert_eq!(rx_b2.recv().await.unwrap().unwrap().data, vec![4]);
        hub.unregister(b, id2);
        assert!(!hub.forward(a, b, vec![5]));
        // Disconnecting a removed server stops its stream.
        let (tx, _rx) = mpsc::channel(1);
        let (_, t) = hub.register(a, tx);
        hub.disconnect(a);
        assert!(t.is_cancelled());
        assert_eq!(hub.counters(), (2, 2));
    }

    #[tokio::test]
    async fn full_queue_drops_instead_of_blocking() {
        let hub = RelayHub::default();
        let a = ServerId::generate();
        let b = ServerId::generate();
        let (tx, _rx) = mpsc::channel(1);
        hub.register(b, tx);
        assert!(hub.forward(a, b, vec![1]));
        assert!(!hub.forward(a, b, vec![2]));
    }
}
