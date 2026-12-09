//! The built-in WireGuard mesh on a node.
//!
//! [`WireguardDriver::apply`] converges the kernel interface `kubeify0` to
//! the control plane's [`WgConfig`]: interface, MTU, address, private key
//! (looked up by the public key the assignment names), listen port and the
//! peer set (removing peers no longer present, adding new ones, moving
//! allowed IPs during key rotations — entries that carry addresses are
//! written before the ones that lose them).
//!
//! **NAT and relay.** Every peer gets a persistent keepalive, so a node
//! behind NAT keeps its mapping open and peers learn its public address by
//! roaming. A monitor checks handshakes every [`MONITOR_EVERY`]: a peer
//! without a handshake [`FIRST_HANDSHAKE_WITHIN`] after it was configured,
//! or whose last handshake is older than [`HANDSHAKE_STALE_AFTER`], is
//! switched to the relay (WireGuard's endpoint becomes a local proxy that
//! tunnels through the control plane over 443). Relayed peers try the
//! direct path again every [`RETRY_DIRECT_EVERY`].

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kubeify_core::mesh::{INTERFACE, PublicKey, WgConfig, is_public};
use kubeify_proto::agent::v1 as pb;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::MeshError;
use super::keys::KeyStore;
use super::relay::Relay;
use super::wg::{PeerSpec, WgBackend};
use crate::config::Paths;

/// Peer keys of `cfg` that belong to more than one server, or equal this
/// node's own key.
#[must_use]
pub fn conflicting_keys(cfg: &WgConfig) -> HashSet<PublicKey> {
    let mut owner: HashMap<PublicKey, &str> = HashMap::new();
    let mut bad = HashSet::new();
    for p in &cfg.peers {
        if p.public_key == cfg.self_public_key {
            bad.insert(p.public_key);
        }
        match owner.get(&p.public_key) {
            Some(o) if *o != p.server_id => {
                bad.insert(p.public_key);
            }
            Some(_) => {}
            None => {
                owner.insert(p.public_key, &p.server_id);
            }
        }
    }
    bad
}

/// How often handshakes are checked (only when a relay is configured): a
/// broken direct path is relayed within [`FIRST_HANDSHAKE_WITHIN`] or
/// [`HANDSHAKE_STALE_AFTER`] plus this.
pub const MONITOR_EVERY: Duration = Duration::from_secs(30);
/// A new peer must complete a handshake within this time, or it is relayed.
pub const FIRST_HANDSHAKE_WITHIN: i64 = 35;
/// A handshake older than this means the path broke (WireGuard re-keys
/// every 120 s while traffic — here keepalives — flows).
pub const HANDSHAKE_STALE_AFTER: i64 = 160;
/// Relayed peers retry the direct path this often (seconds).
pub const RETRY_DIRECT_EVERY: i64 = 900;
/// Most candidate endpoints advertised.
const MAX_ENDPOINTS: usize = 8;

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[derive(Debug, Clone)]
struct Track {
    server_id: String,
    direct: Option<String>,
    relayed: bool,
    configured_at: i64,
    switched_at: i64,
    probing_since: Option<i64>,
}

#[derive(Debug, Default)]
struct State {
    config: Option<WgConfig>,
    tracks: HashMap<PublicKey, Track>,
    error: Option<String>,
}

/// How the relay connection is opened (identity, endpoint): supplied by the
/// agent, replaced in tests.
pub type RelayConnector = Arc<
    dyn Fn(
            kubeify_core::mesh::RelayInfo,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<tonic::transport::Channel, String>> + Send>,
        > + Send
        + Sync,
>;

/// The WireGuard driver.
pub struct WireguardDriver {
    backend: Arc<dyn WgBackend>,
    keys: KeyStore,
    relay: Relay,
    connector: Option<RelayConnector>,
    endpoint_override: Option<String>,
    listen_port: u16,
    state: Mutex<State>,
    monitor: std::sync::Mutex<Option<CancellationToken>>,
}

impl std::fmt::Debug for WireguardDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireguardDriver")
            .field("backend", &self.backend)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl WireguardDriver {
    /// A driver. `connector` opens the relay channel (`None`: no relay).
    #[must_use]
    pub fn new(
        paths: &Paths,
        backend: Arc<dyn WgBackend>,
        connector: Option<RelayConnector>,
        endpoint_override: Option<String>,
        listen_port: u16,
    ) -> Self {
        Self {
            backend,
            keys: KeyStore::new(paths),
            relay: Relay::new(),
            connector,
            endpoint_override,
            listen_port,
            state: Mutex::new(State::default()),
            monitor: std::sync::Mutex::new(None),
        }
    }

    /// The relay (status, tests).
    #[must_use]
    pub fn relay(&self) -> &Relay {
        &self.relay
    }

    /// Candidate endpoints: the configured override, then public, then
    /// private host addresses, each with the listen port.
    pub async fn candidate_endpoints(&self, port: u16) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Some(o) = &self.endpoint_override {
            out.push(o.clone());
        }
        let mut addrs = self.backend.host_addresses().await.unwrap_or_default();
        addrs.sort_by_key(|a| !is_public(*a));
        for a in addrs {
            if a.is_loopback() || a.is_unspecified() {
                continue;
            }
            if let std::net::IpAddr::V6(v6) = a
                && (v6.segments()[0] & 0xffc0) == 0xfe80
            {
                continue;
            }
            let s = SocketAddr::new(a, port).to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
        out.truncate(MAX_ENDPOINTS);
        out
    }

    /// Enrollment advertisement data.
    pub async fn advertise(&self) -> Result<std::collections::HashMap<String, Vec<u8>>, MeshError> {
        use kubeify_core::mesh::keys;
        let key = self.keys.current()?;
        let mut data = std::collections::HashMap::new();
        data.insert(keys::WG_PUBLIC_KEY.to_owned(), key.public_key().0.to_vec());
        data.insert(
            keys::WG_ENDPOINTS.to_owned(),
            self.candidate_endpoints(self.listen_port)
                .await
                .join(",")
                .into_bytes(),
        );
        data.insert(
            keys::WG_LISTEN_PORT.to_owned(),
            self.listen_port.to_string().into_bytes(),
        );
        Ok(data)
    }

    /// Converges the interface to `cfg`.
    pub async fn apply(self: &Arc<Self>, cfg: &WgConfig) -> Result<(), MeshError> {
        let r = self.apply_inner(cfg).await;
        let mut st = self.state.lock().await;
        st.error = r.as_ref().err().map(ToString::to_string);
        drop(st);
        if r.is_ok() {
            self.start_monitor();
        }
        r
    }

    async fn apply_inner(&self, cfg: &WgConfig) -> Result<(), MeshError> {
        let key = self.keys.select(&cfg.self_public_key)?;
        self.backend.ensure_link(INTERFACE, cfg.mtu).await?;
        let addrs = self.backend.addresses(INTERFACE).await?;
        if addrs != [cfg.address.clone()] {
            self.backend.set_address(INTERFACE, &cfg.address).await?;
        }
        let dev = self.backend.dump(INTERFACE).await?;
        if dev.public_key != Some(cfg.self_public_key) || dev.listen_port != cfg.listen_port {
            self.backend
                .set_device(INTERFACE, &key, cfg.listen_port)
                .await?;
        }
        drop(key);
        self.relay.set_wg_port(cfg.listen_port);

        let mut st = self.state.lock().await;
        // Backstop for the control plane's uniqueness check: one WireGuard
        // peer per key, so a key claimed by two servers (or equal to ours)
        // would let one take over the other's route. Skip such entries.
        let bad = conflicting_keys(cfg);
        if !bad.is_empty() {
            tracing::error!(keys = ?bad, "the mesh assignment has peers sharing a key; leaving them out");
        }
        let peers: Vec<&kubeify_core::mesh::WgPeer> = cfg
            .peers
            .iter()
            .filter(|p| !bad.contains(&p.public_key))
            .collect();
        let wanted: HashSet<PublicKey> = peers.iter().map(|p| p.public_key).collect();
        for p in &dev.peers {
            if !wanted.contains(&p.public_key) {
                self.backend.remove_peer(INTERFACE, &p.public_key).await?;
                st.tracks.remove(&p.public_key);
            }
        }
        let in_kernel: HashMap<PublicKey, &super::wg::PeerState> =
            dev.peers.iter().map(|p| (p.public_key, p)).collect();
        let i_am_public = self
            .candidate_endpoints(cfg.listen_port)
            .await
            .iter()
            .filter_map(|e| e.parse::<SocketAddr>().ok())
            .any(|a| is_public(a.ip()));
        let relay_on = cfg.relay.is_some() && self.connector.is_some();
        // Entries that gain addresses first, so moving an address between
        // a peer's old and new key never leaves it unrouted.
        let mut order: Vec<&kubeify_core::mesh::WgPeer> = peers.clone();
        order.sort_by_key(|p| p.allowed_ips.is_empty());
        let now = now_unix();
        for p in order {
            let track = st.tracks.entry(p.public_key).or_insert_with(|| Track {
                server_id: p.server_id.clone(),
                direct: None,
                // No endpoint on either side: relay right away.
                relayed: p.endpoint.is_none() && !i_am_public && relay_on,
                configured_at: now,
                switched_at: now,
                probing_since: None,
            });
            let kernel = in_kernel.get(&p.public_key);
            let endpoint = if track.relayed && relay_on {
                let proxy = self.relay.proxy_for(&p.server_id).await?.to_string();
                (kernel.and_then(|k| k.endpoint.as_deref()) != Some(proxy.as_str()))
                    .then_some(proxy)
            } else if track.direct != p.endpoint || kernel.is_none() {
                p.endpoint.clone()
            } else {
                None
            };
            track.direct.clone_from(&p.endpoint);
            let unchanged = kernel.is_some_and(|k| {
                let mut a = k.allowed_ips.clone();
                let mut b = p.allowed_ips.clone();
                a.sort();
                b.sort();
                a == b && endpoint.is_none() && k.keepalive == p.persistent_keepalive.unwrap_or(0)
            });
            if !unchanged {
                self.backend
                    .set_peer(
                        INTERFACE,
                        &PeerSpec {
                            public_key: p.public_key,
                            allowed_ips: p.allowed_ips.clone(),
                            endpoint,
                            keepalive: p.persistent_keepalive,
                        },
                    )
                    .await?;
            }
        }
        let ids: Vec<String> = peers.iter().map(|p| p.server_id.clone()).collect();
        self.relay.retain(&ids);
        if let (Some(info), Some(connector)) = (&cfg.relay, &self.connector) {
            let info = info.clone();
            let connector = connector.clone();
            self.relay.start(move || connector(info.clone()));
        }
        st.config = Some(cfg.clone());
        Ok(())
    }

    fn start_monitor(self: &Arc<Self>) {
        let Ok(mut m) = self.monitor.lock() else {
            return;
        };
        if m.is_some() {
            return;
        }
        let stop = CancellationToken::new();
        *m = Some(stop.clone());
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(MONITOR_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    _ = tick.tick() => {}
                }
                let Some(d) = me.upgrade() else { break };
                if let Err(e) = d.check_paths(now_unix()).await {
                    tracing::debug!(error = %e, "mesh path check failed");
                }
            }
        });
    }

    /// One monitor pass at `now` (unix seconds): relay peers whose direct
    /// path has no handshake, retry direct for relayed ones.
    pub async fn check_paths(&self, now: i64) -> Result<(), MeshError> {
        let mut st = self.state.lock().await;
        let Some(cfg) = st.config.clone() else {
            return Ok(());
        };
        if cfg.relay.is_none() || self.connector.is_none() {
            return Ok(());
        }
        let dev = self.backend.dump(INTERFACE).await?;
        let kernel: HashMap<PublicKey, &super::wg::PeerState> =
            dev.peers.iter().map(|p| (p.public_key, p)).collect();
        for p in cfg.peers.iter().filter(|p| !p.allowed_ips.is_empty()) {
            let Some(k) = kernel.get(&p.public_key) else {
                continue;
            };
            let Some(track) = st.tracks.get_mut(&p.public_key) else {
                continue;
            };
            let on_proxy = k
                .endpoint
                .as_deref()
                .is_some_and(|e| self.relay.is_proxy_endpoint(e));
            if on_proxy && !track.relayed {
                // The peer reached us through the relay and WireGuard roamed.
                track.relayed = true;
                track.switched_at = now;
                track.probing_since = None;
                continue;
            }
            let hs = k.latest_handshake;
            if !track.relayed {
                let since = track.probing_since.unwrap_or(track.configured_at);
                let broken = if track.probing_since.is_some() {
                    hs < since && now - since > FIRST_HANDSHAKE_WITHIN
                } else if hs == 0 {
                    now - since > FIRST_HANDSHAKE_WITHIN
                } else {
                    now - hs > HANDSHAKE_STALE_AFTER
                };
                if broken {
                    let proxy = self.relay.proxy_for(&p.server_id).await?.to_string();
                    tracing::warn!(peer = %p.server_id, "no WireGuard handshake over the direct path; relaying through the control plane");
                    self.backend
                        .set_peer(
                            INTERFACE,
                            &PeerSpec {
                                public_key: p.public_key,
                                allowed_ips: p.allowed_ips.clone(),
                                endpoint: Some(proxy),
                                keepalive: p.persistent_keepalive,
                            },
                        )
                        .await?;
                    track.relayed = true;
                    track.switched_at = now;
                    track.probing_since = None;
                } else if track.probing_since.is_some() && hs >= since {
                    tracing::info!(peer = %p.server_id, "direct WireGuard path works again");
                    track.probing_since = None;
                }
            } else if let Some(direct) = &track.direct
                && now - track.switched_at > RETRY_DIRECT_EVERY
            {
                tracing::info!(peer = %p.server_id, "trying the direct WireGuard path again");
                self.backend
                    .set_peer(
                        INTERFACE,
                        &PeerSpec {
                            public_key: p.public_key,
                            allowed_ips: p.allowed_ips.clone(),
                            endpoint: Some(direct.clone()),
                            keepalive: p.persistent_keepalive,
                        },
                    )
                    .await?;
                track.relayed = false;
                track.switched_at = now;
                track.probing_since = Some(now);
            }
        }
        Ok(())
    }

    /// Current state for the control plane.
    pub async fn status(&self) -> pb::MeshStatus {
        let st = self.state.lock().await;
        let cfg = st.config.clone();
        let error = st.error.clone();
        drop(st);
        let (cur, pending) = self.keys.public_keys().unwrap_or((None, None));
        let port = cfg.as_ref().map_or(self.listen_port, |c| c.listen_port);
        let mut s = pb::MeshStatus {
            provider: "wireguard".to_owned(),
            interface: INTERFACE.to_owned(),
            overlay_address: cfg.as_ref().map(|c| c.address.clone()).unwrap_or_default(),
            public_key: cur.map(|k| k.0.to_vec()).unwrap_or_default(),
            pending_public_key: pending.map(|k| k.0.to_vec()).unwrap_or_default(),
            listen_port: u32::from(port),
            endpoints: self.candidate_endpoints(port).await,
            applied_revision: cfg.as_ref().map_or(0, |c| c.revision),
            peers: Vec::new(),
            error: error.unwrap_or_default(),
            relay_connected: self.relay.is_connected(),
        };
        if cfg.is_none() {
            return s;
        }
        match self.backend.dump(INTERFACE).await {
            Ok(dev) => {
                if let Some(k) = dev.public_key {
                    s.public_key = k.0.to_vec();
                }
                let ids: HashMap<PublicKey, String> = cfg
                    .iter()
                    .flat_map(|c| c.peers.iter().map(|p| (p.public_key, p.server_id.clone())))
                    .collect();
                for p in dev.peers {
                    // Peer endpoints are never loopback except our relay
                    // proxies (also when another process asks for status).
                    let relayed = p.endpoint.as_deref().is_some_and(|e| {
                        self.relay.is_proxy_endpoint(e)
                            || e.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_loopback())
                    });
                    s.peers.push(pb::MeshPeerStatus {
                        server_id: ids.get(&p.public_key).cloned().unwrap_or_default(),
                        public_key: p.public_key.0.to_vec(),
                        endpoint: p.endpoint.unwrap_or_default(),
                        last_handshake: (p.latest_handshake > 0).then_some(
                            prost_types::Timestamp {
                                seconds: p.latest_handshake,
                                nanos: 0,
                            },
                        ),
                        rx_bytes: p.rx_bytes,
                        tx_bytes: p.tx_bytes,
                        relayed,
                        allowed_ips: p.allowed_ips,
                    });
                }
            }
            Err(e) => s.error = e.to_string(),
        }
        s
    }

    /// Rotation stage 1: a new key pair; returns the status with the
    /// pending public key.
    pub async fn prepare_key(&self) -> Result<pb::MeshStatus, MeshError> {
        self.keys.prepare()?;
        Ok(self.status().await)
    }

    /// Removes the interface, stops the relay and deletes the keys.
    pub async fn teardown(&self) -> Result<(), MeshError> {
        if let Ok(mut m) = self.monitor.lock()
            && let Some(t) = m.take()
        {
            t.cancel();
        }
        self.relay.stop();
        self.backend.delete_link(INTERFACE).await?;
        self.keys.remove()?;
        let mut st = self.state.lock().await;
        *st = State::default();
        Ok(())
    }

    /// Removes the interface only (keys stay; `kubeify-agent mesh down`).
    pub async fn down(&self) -> Result<(), MeshError> {
        self.relay.stop();
        self.backend.delete_link(INTERFACE).await
    }

    /// The configuration applied last.
    pub async fn current(&self) -> Option<WgConfig> {
        self.state.lock().await.config.clone()
    }

    /// Remembers `cfg` as applied without touching the interface (status
    /// from another process, e.g. `kubeify-agent mesh status`, which reads
    /// the persisted assignment while the service owns the interface).
    pub async fn remember(&self, cfg: WgConfig) {
        let mut st = self.state.lock().await;
        if st.config.is_none() {
            st.config = Some(cfg);
        }
    }

    /// The key store.
    #[must_use]
    pub fn keys(&self) -> &KeyStore {
        &self.keys
    }

    /// Server IDs of relayed peers (tests, status).
    pub async fn relayed_peers(&self) -> Vec<String> {
        self.state
            .lock()
            .await
            .tracks
            .values()
            .filter(|t| t.relayed)
            .map(|t| t.server_id.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::wg::FakeWg;
    use kubeify_core::mesh::{RelayInfo, WgPeer};

    fn paths(dir: &std::path::Path) -> Paths {
        Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        }
    }

    fn peer(id: &str, k: u8, last: u8, endpoint: Option<&str>, allowed: bool) -> WgPeer {
        WgPeer {
            server_id: id.into(),
            name: id.into(),
            public_key: PublicKey([k; 32]),
            allowed_ips: if allowed {
                vec![format!("10.213.128.{last}/32")]
            } else {
                vec![]
            },
            endpoint: endpoint.map(str::to_owned),
            persistent_keepalive: Some(25),
            relay: endpoint.is_none(),
        }
    }

    fn config(me: PublicKey, peers: Vec<WgPeer>, relay: bool) -> WgConfig {
        WgConfig {
            revision: 1,
            server_id: "me".into(),
            self_public_key: me,
            address: "10.213.128.1/17".into(),
            listen_port: 51820,
            mtu: 1420,
            peers,
            relay: relay.then(|| RelayInfo {
                endpoint: "cp.example:443".into(),
                server_name: kubeify_core::mesh::RELAY_SERVER_NAME.into(),
            }),
            allowed_sources: vec![],
            open_port: false,
        }
    }

    fn never_connects() -> RelayConnector {
        Arc::new(|_| Box::pin(async { Err::<tonic::transport::Channel, _>("test".to_owned()) }))
    }

    #[tokio::test]
    async fn peers_sharing_a_key_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeWg::with_host_addresses(vec![]));
        let d = Arc::new(WireguardDriver::new(
            &paths(dir.path()),
            fake.clone(),
            None,
            None,
            51820,
        ));
        let adv = d.advertise().await.unwrap();
        let me = PublicKey::from_slice(&adv[kubeify_core::mesh::keys::WG_PUBLIC_KEY]).unwrap();
        // "evil" claims b's key to take over 10.213.128.2; another entry
        // claims this node's own key.
        let mut mine = peer("x", 0, 8, Some("198.51.100.8:51820"), true);
        mine.public_key = me;
        let cfg = config(
            me,
            vec![
                peer("b", 2, 2, Some("198.51.100.2:51820"), true),
                peer("evil", 2, 9, Some("198.51.100.9:51820"), true),
                peer("c", 3, 3, Some("198.51.100.3:51820"), true),
                mine,
            ],
            false,
        );
        assert_eq!(conflicting_keys(&cfg), [PublicKey([2; 32]), me].into());
        d.apply(&cfg).await.unwrap();
        let dev = fake.dump(INTERFACE).await.unwrap();
        let keys: Vec<PublicKey> = dev.peers.iter().map(|p| p.public_key).collect();
        assert_eq!(keys, vec![PublicKey([3; 32])]);
    }

    #[tokio::test]
    async fn converges_interface_and_peers() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeWg::with_host_addresses(vec![
            "203.0.113.9".parse().unwrap(),
            "10.0.0.9".parse().unwrap(),
        ]));
        let d = Arc::new(WireguardDriver::new(
            &paths(dir.path()),
            fake.clone(),
            None,
            None,
            51820,
        ));
        let adv = d.advertise().await.unwrap();
        let me = PublicKey::from_slice(&adv[kubeify_core::mesh::keys::WG_PUBLIC_KEY]).unwrap();
        assert_eq!(
            String::from_utf8(adv[kubeify_core::mesh::keys::WG_ENDPOINTS].clone()).unwrap(),
            "203.0.113.9:51820,10.0.0.9:51820"
        );
        let cfg = config(
            me,
            vec![
                peer("b", 2, 2, Some("198.51.100.2:51820"), true),
                peer("c", 3, 3, Some("198.51.100.3:51820"), true),
            ],
            false,
        );
        d.apply(&cfg).await.unwrap();
        let dev = fake.dump(INTERFACE).await.unwrap();
        assert_eq!(dev.public_key, Some(me));
        assert_eq!(dev.peers.len(), 2);
        assert_eq!(
            fake.addresses(INTERFACE).await.unwrap(),
            vec!["10.213.128.1/17"]
        );

        // Re-applying the same config changes nothing (bringing the link
        // up is idempotent and always done).
        let calls = fake.log().len();
        d.apply(&cfg).await.unwrap();
        let changes: Vec<String> = fake.log()[calls..]
            .iter()
            .filter(|l| !l.starts_with("link "))
            .cloned()
            .collect();
        assert!(changes.is_empty(), "{changes:?}");

        // c leaves, d joins.
        let cfg2 = WgConfig {
            revision: 2,
            peers: vec![
                peer("b", 2, 2, Some("198.51.100.2:51820"), true),
                peer("d", 4, 4, Some("198.51.100.4:51820"), true),
            ],
            ..cfg.clone()
        };
        d.apply(&cfg2).await.unwrap();
        let keys: Vec<PublicKey> = fake
            .dump(INTERFACE)
            .await
            .unwrap()
            .peers
            .iter()
            .map(|p| p.public_key)
            .collect();
        assert_eq!(keys, vec![PublicKey([2; 32]), PublicKey([4; 32])]);
        let st = d.status().await;
        assert_eq!(st.applied_revision, 2);
        assert_eq!(st.peers.len(), 2);
        assert_eq!(st.peers[0].server_id, "b");
    }

    #[tokio::test]
    async fn rotation_moves_the_address_without_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeWg::default());
        let d = Arc::new(WireguardDriver::new(
            &paths(dir.path()),
            fake.clone(),
            None,
            None,
            51820,
        ));
        let me = d.keys().current().unwrap().public_key();
        let ep = Some("198.51.100.2:51820");
        d.apply(&config(me, vec![peer("b", 2, 2, ep, true)], false))
            .await
            .unwrap();
        // Prepared: second entry without addresses.
        d.apply(&config(
            me,
            vec![peer("b", 2, 2, ep, true), peer("b", 9, 2, ep, false)],
            false,
        ))
        .await
        .unwrap();
        let dev = fake.dump(INTERFACE).await.unwrap();
        assert_eq!(dev.peers.len(), 2);
        // Committed: the new key gets the address, the old one keeps none.
        let mark = fake.log().len();
        d.apply(&config(
            me,
            vec![peer("b", 2, 2, ep, false), peer("b", 9, 2, ep, true)],
            false,
        ))
        .await
        .unwrap();
        let log = fake.log()[mark..].to_vec();
        let new_first = log
            .iter()
            .position(|l| l.contains(&PublicKey([9; 32]).to_base64()))
            .unwrap();
        let old = log
            .iter()
            .position(|l| l.contains(&PublicKey([2; 32]).to_base64()))
            .unwrap();
        assert!(new_first < old, "{log:?}");
        let dev = fake.dump(INTERFACE).await.unwrap();
        let by: HashMap<_, _> = dev
            .peers
            .iter()
            .map(|p| (p.public_key, p.allowed_ips.clone()))
            .collect();
        assert_eq!(by[&PublicKey([9; 32])], vec!["10.213.128.2/32"]);
        assert!(by[&PublicKey([2; 32])].is_empty());

        // This node's own rotation: the assignment names the prepared key.
        let pending = d.prepare_key().await.unwrap().pending_public_key;
        let pending = PublicKey::from_slice(&pending).unwrap();
        d.apply(&config(pending, vec![peer("b", 9, 2, ep, true)], false))
            .await
            .unwrap();
        assert_eq!(
            fake.dump(INTERFACE).await.unwrap().public_key,
            Some(pending)
        );
        assert_eq!(d.keys().public_keys().unwrap(), (Some(pending), None));
        // An assignment naming a key this node does not hold fails.
        assert!(
            d.apply(&config(PublicKey([7; 32]), vec![], false))
                .await
                .is_err()
        );
        assert!(!d.status().await.error.is_empty());
    }

    #[tokio::test]
    async fn falls_back_to_the_relay_without_handshakes() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeWg::default());
        let d = Arc::new(WireguardDriver::new(
            &paths(dir.path()),
            fake.clone(),
            Some(never_connects()),
            None,
            51820,
        ));
        let me = d.keys().current().unwrap().public_key();
        let cfg = config(
            me,
            vec![
                peer("b", 2, 2, Some("198.51.100.2:51820"), true),
                // No endpoint and this node has no public address: relayed at once.
                peer("c", 3, 3, None, true),
            ],
            true,
        );
        d.apply(&cfg).await.unwrap();
        let mut relayed = d.relayed_peers().await;
        relayed.sort();
        assert_eq!(relayed, vec!["c"]);
        let t0 = now_unix();
        // b handshakes in time: stays direct.
        fake.handshake(&PublicKey([2; 32]), t0);
        d.check_paths(t0 + 5).await.unwrap();
        assert_eq!(d.relayed_peers().await, vec!["c"]);
        // b's path breaks: relayed after the stale limit.
        d.check_paths(t0 + HANDSHAKE_STALE_AFTER + 1).await.unwrap();
        let mut relayed = d.relayed_peers().await;
        relayed.sort();
        assert_eq!(relayed, vec!["b", "c"]);
        let st = d.status().await;
        assert!(st.peers.iter().all(|p| p.relayed), "{:?}", st.peers);
        assert!(
            st.peers
                .iter()
                .all(|p| p.endpoint.starts_with("127.0.0.1:"))
        );
        // Later, b tries direct again.
        d.check_paths(t0 + HANDSHAKE_STALE_AFTER + RETRY_DIRECT_EVERY + 2)
            .await
            .unwrap();
        assert_eq!(d.relayed_peers().await, vec!["c"]);
        let st = d.status().await;
        let b = st.peers.iter().find(|p| p.server_id == "b").unwrap();
        assert_eq!(b.endpoint, "198.51.100.2:51820");
        d.teardown().await.unwrap();
        assert!(!fake.link_exists(INTERFACE).await.unwrap());
    }
}
