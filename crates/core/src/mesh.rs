//! The private mesh (spec §1 "Private networking", decision D7): shared,
//! I/O-free logic used by the control plane (allocation, peer lists,
//! rotation staging) and the agent (applying them).
//!
//! Two providers implement it:
//!
//! - **WireGuard** (built in, default): every node gets an overlay address
//!   from a configurable CIDR ([`DEFAULT_OVERLAY_CIDR`]), generates its key
//!   pair locally (the private key never leaves the node) and receives the
//!   full peer list ([`WgConfig`]) from the control plane, which pushes a
//!   new one whenever a node joins, leaves, changes endpoints or rotates
//!   its key.
//! - **Tailscale / Headscale**: nodes join the user's tailnet with an auth
//!   key; the control plane uses their tailnet addresses ([`TsConfig`]).
//!
//! Wire form: `MeshAssignment.provider_data` carries the JSON of
//! [`WgConfig`] under [`keys::WG_CONFIG`] (or [`TsConfig`] under
//! [`keys::TS_CONFIG`]); `MeshAdvertisement.provider_data` carries what the
//! node offers at enrollment ([`keys::WG_PUBLIC_KEY`],
//! [`keys::WG_ENDPOINTS`], ...).
//!
//! # Key rotation
//!
//! A node's key is replaced in three stages, each pushed to every node as a
//! new revision, so peers always accept the key the node actually uses:
//!
//! 1. [`RotationStage::Prepared`]: the node generated a new key (still using
//!    the old one). Peers add a second entry for the new key **without
//!    allowed IPs** — it can complete handshakes but carries no traffic yet.
//! 2. [`RotationStage::Committed`]: the node switches to the new key; peers
//!    move its overlay address to the new entry and keep the old entry
//!    without allowed IPs. The tunnel re-handshakes within one round trip.
//! 3. Done: the old entry is dropped everywhere and the node forgets the
//!    old private key.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

/// Name of the WireGuard interface Kubeify manages.
pub const INTERFACE: &str = "kubeify0";
/// Default overlay CIDR (room for ~32k nodes; outside Docker's default
/// pools and the installer's internal network `10.213.37.0/24`).
pub const DEFAULT_OVERLAY_CIDR: &str = "10.213.128.0/17";
/// Default WireGuard UDP port.
pub const DEFAULT_LISTEN_PORT: u16 = 51820;
/// MTU of the WireGuard interface (1500 minus the 80-byte IPv6+UDP+WG
/// overhead).
pub const DEFAULT_MTU: u16 = 1420;
/// Keepalive towards every peer: keeps NAT mappings open and handshakes
/// fresh (the status page shows handshake age).
pub const PERSISTENT_KEEPALIVE_SECS: u16 = 25;
/// Port the control plane's agent endpoint is published on, on each
/// control-plane node's overlay address.
pub const MESH_CONTROL_PORT: u16 = 8445;
/// TLS server name of the relay endpoint (Traefik passthrough by SNI).
pub const RELAY_SERVER_NAME: &str = "relay.kubeify.internal";
/// Interface Tailscale creates.
pub const TAILSCALE_INTERFACE: &str = "tailscale0";
/// Shortest allowed overlay prefix (largest network).
pub const MIN_PREFIX: u8 = 16;
/// Longest allowed overlay prefix (smallest network: 62 nodes).
pub const MAX_PREFIX: u8 = 26;
/// Default key rotation interval.
pub const DEFAULT_ROTATION_DAYS: u32 = 30;

/// `provider_data` keys (namespaced by provider).
pub mod keys {
    /// Advertisement: the node's WireGuard public key (32 bytes).
    pub const WG_PUBLIC_KEY: &str = "wireguard.public_key";
    /// Advertisement: candidate endpoints, UTF-8, comma-separated `ip:port`.
    pub const WG_ENDPOINTS: &str = "wireguard.endpoints";
    /// Advertisement: the UDP port the node listens on (decimal UTF-8).
    pub const WG_LISTEN_PORT: &str = "wireguard.listen_port";
    /// Assignment: JSON of [`super::WgConfig`].
    pub const WG_CONFIG: &str = "wireguard.config";
    /// Advertisement: `tailscale version` of the node (UTF-8).
    pub const TS_VERSION: &str = "tailscale.version";
    /// Assignment: JSON of [`super::TsConfig`].
    pub const TS_CONFIG: &str = "tailscale.config";
    /// Assignment: the auth key (UTF-8), only while the node is not yet
    /// logged in to the tailnet.
    pub const TS_AUTH_KEY: &str = "tailscale.auth_key";
}

/// Mesh provider of an installation (chosen at install, fixed afterwards).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    /// No mesh: agents use the address they joined through.
    #[default]
    None,
    /// Built-in WireGuard mesh.
    Wireguard,
    /// Tailscale or Headscale.
    Tailscale,
}

impl Provider {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Wireguard => "wireguard",
            Self::Tailscale => "tailscale",
        }
    }

    /// Parses a stable name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" | "" => Some(Self::None),
            "wireguard" => Some(Self::Wireguard),
            "tailscale" => Some(Self::Tailscale),
            _ => None,
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ------------------------------------------------------------------ keys

/// A WireGuard public key (Curve25519, 32 bytes). Displayed as base64 like
/// `wg` does.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// From raw bytes (must be 32).
    #[must_use]
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        <[u8; 32]>::try_from(b).ok().map(Self)
    }

    /// From base64.
    #[must_use]
    pub fn from_base64(s: &str) -> Option<Self> {
        let b = STANDARD.decode(s.trim()).ok()?;
        Self::from_slice(&b)
    }

    /// Base64 form.
    #[must_use]
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_base64(&s).ok_or_else(|| serde::de::Error::custom("invalid WireGuard key"))
    }
}

// ----------------------------------------------------------- allocation

/// Overlay CIDR problems.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// Not an IPv4 CIDR.
    #[error("'{0}' is not an IPv4 CIDR such as 10.213.128.0/17")]
    Syntax(String),
    /// Not a private range.
    #[error("{0} is not a private (RFC 1918 or 100.64.0.0/10) range")]
    NotPrivate(Ipv4Net),
    /// Prefix too short or too long.
    #[error("{0}: the prefix must be between /{MIN_PREFIX} and /{MAX_PREFIX}")]
    Prefix(Ipv4Net),
    /// Overlaps a network the installation already uses.
    #[error("{0} overlaps {1} ({2})")]
    Overlap(Ipv4Net, Ipv4Net, &'static str),
}

/// Networks an overlay must not overlap: Docker's default bridge and its
/// default address pools (172.17.0.0/16 … 172.31.0.0/16,
/// 192.168.0.0/16 in /20s).
#[must_use]
pub fn docker_default_networks() -> Vec<(Ipv4Net, &'static str)> {
    let mut v = Vec::new();
    if let Ok(n) = "172.16.0.0/12".parse() {
        v.push((n, "Docker's default address pools"));
    }
    if let Ok(n) = "192.168.0.0/16".parse() {
        v.push((n, "Docker's default address pools"));
    }
    v
}

/// Parses and validates an overlay CIDR: private IPv4, prefix between
/// [`MIN_PREFIX`] and [`MAX_PREFIX`], not overlapping `avoid` (e.g. the
/// installer's internal Docker network) nor Docker's default pools.
/// Returns the canonical network (host bits cleared).
pub fn parse_overlay_cidr(
    s: &str,
    avoid: &[(Ipv4Net, &'static str)],
) -> Result<Ipv4Net, CidrError> {
    let net: Ipv4Net = s
        .trim()
        .parse()
        .map_err(|_| CidrError::Syntax(s.trim().to_owned()))?;
    let net = net.trunc();
    let cgnat: Ipv4Net = Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).unwrap_or_default();
    if !(net.network().is_private() || cgnat.contains(&net)) {
        return Err(CidrError::NotPrivate(net));
    }
    if !(MIN_PREFIX..=MAX_PREFIX).contains(&net.prefix_len()) {
        return Err(CidrError::Prefix(net));
    }
    for (other, what) in avoid.iter().copied().chain(docker_default_networks()) {
        if other.contains(&net.network()) || net.contains(&other.network()) {
            return Err(CidrError::Overlap(net, other, what));
        }
    }
    Ok(net)
}

/// The lowest usable host address of `net` for which `taken` is false
/// (network and broadcast addresses are never handed out). Deterministic:
/// the same set of taken addresses always yields the same address.
#[must_use]
pub fn allocate(net: Ipv4Net, taken: &BTreeSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    net.hosts().find(|a| !taken.contains(a))
}

// -------------------------------------------------------- WireGuard state

/// Rotation stage of a node's key (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationStage {
    /// The new key exists on the node; peers accept it for handshakes.
    Prepared,
    /// The node uses the new key; peers route to it.
    Committed,
}

/// The control plane's record of one WireGuard node (`servers.mesh`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgNode {
    /// Server ID.
    pub server_id: String,
    /// Server name (for `wg` comments and the status page).
    #[serde(default)]
    pub name: String,
    /// Overlay address.
    pub overlay_ip: Ipv4Addr,
    /// The key the node uses (before a rotation commits: the old one).
    #[serde(default)]
    pub public_key: Option<PublicKey>,
    /// The prepared key of a rotation in progress.
    #[serde(default)]
    pub next_public_key: Option<PublicKey>,
    /// Rotation in progress.
    #[serde(default)]
    pub rotation: Option<RotationStage>,
    /// Candidate endpoints reported by the node (`ip:port`).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Addresses the control plane saw the node connect from (its public
    /// / NAT address), used for the firewall allow-list.
    #[serde(default)]
    pub observed_ips: Vec<IpAddr>,
    /// UDP port.
    #[serde(default = "default_port")]
    pub listen_port: u16,
    /// When the key was last replaced (unix seconds; enrollment counts).
    #[serde(default)]
    pub key_since: Option<i64>,
    /// When the last rotation finished (unix seconds).
    #[serde(default)]
    pub last_rotated_at: Option<i64>,
    /// Mesh revision at which the current rotation stage was entered.
    #[serde(default)]
    pub rotation_revision: Option<u64>,
    /// When the current rotation stage was entered (unix seconds).
    #[serde(default)]
    pub rotation_stage_at: Option<i64>,
    /// An administrator asked for a rotation now.
    #[serde(default)]
    pub rotate_requested: bool,
}

const fn default_port() -> u16 {
    DEFAULT_LISTEN_PORT
}

impl WgNode {
    /// The key the node must use right now.
    #[must_use]
    pub fn active_key(&self) -> Option<PublicKey> {
        match self.rotation {
            Some(RotationStage::Committed) => self.next_public_key.or(self.public_key),
            _ => self.public_key,
        }
    }

    /// The best endpoint to reach the node directly: an advertised endpoint
    /// on an address the control plane saw the node connect from, else the
    /// observed address on the node's port, else a public advertised
    /// address, else any address it reported (the control plane only keeps
    /// advertised endpoints that are public or explicitly allowed).
    #[must_use]
    pub fn best_endpoint(&self) -> Option<String> {
        let parsed: Vec<SocketAddr> = self
            .endpoints
            .iter()
            .filter_map(|e| e.parse().ok())
            .collect();
        if let Some(a) = parsed.iter().find(|a| self.observed_ips.contains(&a.ip())) {
            return Some(a.to_string());
        }
        if let Some(ip) = self.observed_ips.iter().find(|ip| is_public(**ip)) {
            return Some(SocketAddr::new(*ip, self.listen_port).to_string());
        }
        parsed
            .iter()
            .find(|a| is_public(a.ip()))
            .or_else(|| parsed.first())
            .map(ToString::to_string)
    }

    /// Whether the node has at least one public endpoint.
    #[must_use]
    pub fn has_public_endpoint(&self) -> bool {
        self.endpoints
            .iter()
            .filter_map(|e| e.parse::<SocketAddr>().ok())
            .any(|a| is_public(a.ip()))
    }
}

/// Whether an address is globally routable (not private, loopback,
/// link-local, CGNAT, documentation or unspecified). IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`) are judged as the IPv4 address they carry.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

/// One peer entry for a node's WireGuard interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeer {
    /// The peer's server ID.
    pub server_id: String,
    /// The peer's server name.
    #[serde(default)]
    pub name: String,
    /// Public key of this entry.
    pub public_key: PublicKey,
    /// Allowed IPs (`a.b.c.d/32`); empty for a staged rotation key.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Direct endpoint to start with (`ip:port`), if any.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Persistent keepalive in seconds.
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    /// Start in relay mode (the peer has no usable endpoint).
    #[serde(default)]
    pub relay: bool,
}

/// The relay endpoint nodes fall back to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    /// `host:port` (the control plane's join address).
    pub endpoint: String,
    /// TLS server name ([`RELAY_SERVER_NAME`]).
    pub server_name: String,
}

/// What a node applies (assignment `wireguard.config`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgConfig {
    /// Mesh revision this config belongs to.
    pub revision: u64,
    /// The node's own server ID.
    pub server_id: String,
    /// The key the node must use (it holds the matching private key).
    pub self_public_key: PublicKey,
    /// Overlay address with the overlay prefix (`10.213.128.2/17`).
    pub address: String,
    /// UDP port.
    pub listen_port: u16,
    /// Interface MTU.
    pub mtu: u16,
    /// Peers.
    pub peers: Vec<WgPeer>,
    /// Relay fallback.
    #[serde(default)]
    pub relay: Option<RelayInfo>,
    /// Source addresses allowed to reach the WireGuard port (firewall).
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    /// Some peer has no known stable address: the WireGuard port is open
    /// to everyone (rate limited) instead of the allow-list.
    #[serde(default)]
    pub open_port: bool,
}

/// Server IDs of nodes that share a WireGuard key (current or prepared)
/// with another node. Such nodes are left out of every peer list: one
/// WireGuard interface holds one peer per key, so a duplicate would let one
/// node take over the other's overlay route. The control plane refuses
/// duplicates when keys are advertised; this is the backstop.
#[must_use]
pub fn duplicate_key_nodes(nodes: &[WgNode]) -> BTreeSet<String> {
    let mut owner: std::collections::BTreeMap<PublicKey, &str> = std::collections::BTreeMap::new();
    let mut dup = BTreeSet::new();
    for n in nodes {
        let mut keys: Vec<PublicKey> = n.public_key.into_iter().collect();
        if let Some(k) = n.next_public_key
            && Some(k) != n.public_key
        {
            keys.push(k);
        }
        for k in keys {
            match owner.get(&k) {
                Some(o) if *o != n.server_id => {
                    dup.insert((*o).to_owned());
                    dup.insert(n.server_id.clone());
                }
                Some(_) => {}
                None => {
                    owner.insert(k, &n.server_id);
                }
            }
        }
    }
    dup
}

/// Peer entries for `me` from the full node list (see the module docs for
/// the rotation stages). Nodes without a key yet, and nodes sharing a key
/// with another node ([`duplicate_key_nodes`]), are skipped.
#[must_use]
pub fn peers_for(me: &str, nodes: &[WgNode]) -> Vec<WgPeer> {
    let dup = duplicate_key_nodes(nodes);
    let mut out = Vec::new();
    for n in nodes
        .iter()
        .filter(|n| n.server_id != me && !dup.contains(&n.server_id))
    {
        let Some(current) = n.public_key else {
            continue;
        };
        let allowed = vec![format!("{}/32", n.overlay_ip)];
        let endpoint = n.best_endpoint();
        let entry = |key: PublicKey, allowed_ips: Vec<String>| WgPeer {
            server_id: n.server_id.clone(),
            name: n.name.clone(),
            public_key: key,
            allowed_ips,
            endpoint: endpoint.clone(),
            persistent_keepalive: Some(PERSISTENT_KEEPALIVE_SECS),
            relay: endpoint.is_none(),
        };
        match (n.rotation, n.next_public_key) {
            (Some(RotationStage::Prepared), Some(next)) if next != current => {
                out.push(entry(current, allowed));
                out.push(entry(next, Vec::new()));
            }
            (Some(RotationStage::Committed), Some(next)) if next != current => {
                out.push(entry(next, allowed));
                out.push(entry(current, Vec::new()));
            }
            _ => out.push(entry(current, allowed)),
        }
    }
    out.sort_by(|a, b| {
        (&a.server_id, a.allowed_ips.is_empty()).cmp(&(&b.server_id, b.allowed_ips.is_empty()))
    });
    out
}

/// Firewall sources for the WireGuard port as seen by `me`: every other
/// node's endpoint and observed addresses. The second value is `true` when
/// some peer has no known address (the port must then stay open, rate
/// limited).
#[must_use]
pub fn wg_sources(me: &str, nodes: &[WgNode]) -> (Vec<String>, bool) {
    let mut set = BTreeSet::new();
    let mut unknown = false;
    for n in nodes.iter().filter(|n| n.server_id != me) {
        let mut any = false;
        for e in &n.endpoints {
            if let Ok(a) = e.parse::<SocketAddr>() {
                set.insert(a.ip());
                any = true;
            }
        }
        for ip in &n.observed_ips {
            set.insert(*ip);
            any = true;
        }
        unknown |= !any;
    }
    (set.into_iter().map(|i| i.to_string()).collect(), unknown)
}

/// `node` with `port` as its WireGuard port (the control plane's
/// configured port is authoritative): endpoints on the node's previous port
/// move to `port` (others, e.g. an operator's NAT mapping, stay).
#[must_use]
pub fn with_listen_port(mut node: WgNode, port: u16) -> WgNode {
    if node.listen_port != port {
        node.endpoints = move_endpoint_port(node.endpoints, Some(node.listen_port), port);
        node.listen_port = port;
    }
    node
}

/// Endpoints with port `from` rewritten to `to` (deduplicated). `from:
/// None` leaves them as they are.
#[must_use]
pub fn move_endpoint_port(endpoints: Vec<String>, from: Option<u16>, to: u16) -> Vec<String> {
    let Some(from) = from.filter(|f| *f != to) else {
        return endpoints;
    };
    let mut out: Vec<String> = Vec::new();
    for e in endpoints {
        let e = match e.parse::<SocketAddr>() {
            Ok(a) if a.port() == from => SocketAddr::new(a.ip(), to).to_string(),
            _ => e,
        };
        if !out.contains(&e) {
            out.push(e);
        }
    }
    out
}

/// Builds `me`'s configuration. `None` if `me` is not in `nodes` or has no
/// key yet.
#[must_use]
pub fn config_for(
    me: &str,
    nodes: &[WgNode],
    net: Ipv4Net,
    revision: u64,
    relay: Option<RelayInfo>,
) -> Option<WgConfig> {
    let node = nodes.iter().find(|n| n.server_id == me)?;
    let key = node.active_key()?;
    let (allowed_sources, open_port) = wg_sources(me, nodes);
    Some(WgConfig {
        revision,
        server_id: me.to_owned(),
        self_public_key: key,
        address: format!("{}/{}", node.overlay_ip, net.prefix_len()),
        listen_port: node.listen_port,
        mtu: DEFAULT_MTU,
        peers: peers_for(me, nodes),
        relay,
        allowed_sources,
        open_port,
    })
}

/// Whether `node` is due for a key rotation at `now` (unix seconds) with
/// the given interval.
#[must_use]
pub fn rotation_due(node: &WgNode, now: i64, interval_secs: i64) -> bool {
    if node.rotation.is_some() || node.public_key.is_none() {
        return false;
    }
    if node.rotate_requested {
        return true;
    }
    if interval_secs <= 0 {
        return false;
    }
    let since = node.last_rotated_at.or(node.key_since).unwrap_or(0);
    now.saturating_sub(since) >= interval_secs
}

// ----------------------------------------------------------- Tailscale

/// What a Tailscale node applies (assignment `tailscale.config`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsConfig {
    /// Mesh revision.
    pub revision: u64,
    /// Headscale (or other control server) URL; `None` = Tailscale's.
    #[serde(default)]
    pub login_server: Option<String>,
    /// ACL tags to advertise (`tag:kubeify`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Host name to register.
    pub hostname: String,
    /// Tailnet addresses of the other nodes (firewall / status).
    #[serde(default)]
    pub peers: Vec<TsPeer>,
}

/// Another node on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsPeer {
    /// Server ID.
    pub server_id: String,
    /// Server name.
    #[serde(default)]
    pub name: String,
    /// Tailnet IPv4 address.
    pub address: Ipv4Addr,
}

/// Validates a Tailscale ACL tag (`tag:name`).
#[must_use]
pub fn valid_tag(t: &str) -> bool {
    t.strip_prefix("tag:").is_some_and(|n| {
        !n.is_empty() && n.len() <= 63 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Ipv4Net {
        DEFAULT_OVERLAY_CIDR.parse().unwrap_or_default()
    }

    fn key(b: u8) -> PublicKey {
        PublicKey([b; 32])
    }

    fn node(id: &str, last: u8, k: u8, endpoints: &[&str]) -> WgNode {
        WgNode {
            server_id: id.into(),
            name: format!("n-{id}"),
            overlay_ip: Ipv4Addr::new(10, 213, 128, last),
            public_key: Some(key(k)),
            next_public_key: None,
            rotation: None,
            endpoints: endpoints.iter().map(|s| (*s).to_owned()).collect(),
            observed_ips: Vec::new(),
            listen_port: DEFAULT_LISTEN_PORT,
            key_since: Some(0),
            last_rotated_at: None,
            rotation_revision: None,
            rotation_stage_at: None,
            rotate_requested: false,
        }
    }

    #[test]
    fn cidr_validation() {
        let internal: Ipv4Net = "10.213.37.0/24".parse().unwrap_or_default();
        let avoid = [(internal, "the internal network")];
        assert_eq!(
            parse_overlay_cidr("10.213.128.5/17", &avoid).map(|n| n.to_string()),
            Ok("10.213.128.0/17".to_owned())
        );
        assert!(matches!(
            parse_overlay_cidr("10.213.0.0/16", &avoid),
            Err(CidrError::Overlap(..))
        ));
        assert!(matches!(
            parse_overlay_cidr("10.213.37.0/26", &avoid),
            Err(CidrError::Overlap(..))
        ));
        assert!(matches!(
            parse_overlay_cidr("172.18.0.0/16", &avoid),
            Err(CidrError::Overlap(..))
        ));
        assert!(matches!(
            parse_overlay_cidr("8.8.0.0/16", &avoid),
            Err(CidrError::NotPrivate(_))
        ));
        assert!(matches!(
            parse_overlay_cidr("10.0.0.0/8", &avoid),
            Err(CidrError::Prefix(_))
        ));
        assert!(matches!(
            parse_overlay_cidr("10.0.0.0/30", &avoid),
            Err(CidrError::Prefix(_))
        ));
        assert!(matches!(
            parse_overlay_cidr("nope", &avoid),
            Err(CidrError::Syntax(_))
        ));
        assert!(parse_overlay_cidr("100.100.0.0/16", &avoid).is_ok());
        // The default never collides with the installer's default subnet.
        assert!(parse_overlay_cidr(DEFAULT_OVERLAY_CIDR, &avoid).is_ok());
    }

    #[test]
    fn allocation_is_lowest_free_and_deterministic() {
        let n = net();
        let mut taken = BTreeSet::new();
        let a = allocate(n, &taken);
        assert_eq!(a, Some(Ipv4Addr::new(10, 213, 128, 1)));
        taken.insert(Ipv4Addr::new(10, 213, 128, 1));
        taken.insert(Ipv4Addr::new(10, 213, 128, 3));
        assert_eq!(allocate(n, &taken), Some(Ipv4Addr::new(10, 213, 128, 2)));
        taken.insert(Ipv4Addr::new(10, 213, 128, 2));
        assert_eq!(allocate(n, &taken), Some(Ipv4Addr::new(10, 213, 128, 4)));
        // Exhaustion; network and broadcast are never used.
        let small: Ipv4Net = "10.9.9.0/30".parse().unwrap_or_default();
        let all: BTreeSet<_> = small.hosts().collect();
        assert_eq!(all.len(), 2);
        assert_eq!(allocate(small, &all), None);
        assert!(!all.contains(&Ipv4Addr::new(10, 9, 9, 0)));
        assert!(!all.contains(&Ipv4Addr::new(10, 9, 9, 3)));
    }

    #[test]
    fn peer_list_excludes_self_and_keyless_nodes() {
        let mut nodes = vec![
            node("a", 1, 1, &["203.0.113.10:51820"]),
            node("b", 2, 2, &["10.0.0.5:51820", "93.184.216.34:51820"]),
            node("c", 3, 3, &[]),
        ];
        nodes.push(WgNode {
            public_key: None,
            ..node("d", 4, 4, &[])
        });
        let peers = peers_for("a", &nodes);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].server_id, "b");
        assert_eq!(peers[0].allowed_ips, vec!["10.213.128.2/32"]);
        // Public endpoint preferred over the private one.
        assert_eq!(peers[0].endpoint.as_deref(), Some("93.184.216.34:51820"));
        assert!(!peers[0].relay);
        assert_eq!(
            peers[0].persistent_keepalive,
            Some(PERSISTENT_KEEPALIVE_SECS)
        );
        // No endpoint at all: start relayed.
        assert_eq!(peers[1].server_id, "c");
        assert!(peers[1].relay);
        assert!(peers[1].endpoint.is_none());

        let cfg = config_for("b", &nodes, net(), 7, None);
        let cfg = cfg.unwrap();
        assert_eq!(cfg.address, "10.213.128.2/17");
        assert_eq!(cfg.revision, 7);
        assert_eq!(cfg.self_public_key, key(2));
        assert_eq!(cfg.peers.len(), 2);
        // c has no endpoint: the WireGuard port stays open (rate limited).
        assert!(cfg.open_port);
        assert!(cfg.allowed_sources.contains(&"203.0.113.10".to_owned()));
        assert!(config_for("d", &nodes, net(), 7, None).is_none());
        assert!(config_for("zz", &nodes, net(), 7, None).is_none());
    }

    #[test]
    fn rotation_is_staged() {
        let a = node("a", 1, 1, &["203.0.113.10:51820"]);
        let mut b = node("b", 2, 2, &["198.51.100.7:51820"]);
        b.next_public_key = Some(key(9));

        // Stage 1: peers accept both keys; only the old one routes.
        b.rotation = Some(RotationStage::Prepared);
        let nodes = vec![a.clone(), b.clone()];
        let p = peers_for("a", &nodes);
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].public_key, p[0].allowed_ips.len()), (key(2), 1));
        assert_eq!((p[1].public_key, p[1].allowed_ips.len()), (key(9), 0));
        assert_eq!(b.active_key(), Some(key(2)));
        // Both entries keep the endpoint so either key can handshake.
        assert_eq!(p[1].endpoint, p[0].endpoint);

        // Stage 2: the node switches; peers route to the new key.
        b.rotation = Some(RotationStage::Committed);
        let nodes = vec![a.clone(), b.clone()];
        let p = peers_for("a", &nodes);
        assert_eq!((p[0].public_key, p[0].allowed_ips.len()), (key(9), 1));
        assert_eq!((p[1].public_key, p[1].allowed_ips.len()), (key(2), 0));
        assert_eq!(b.active_key(), Some(key(9)));
        let own = config_for("b", &nodes, net(), 3, None);
        assert_eq!(own.map(|c| c.self_public_key), Some(key(9)));

        // Done: one entry with the new key.
        b.public_key = Some(key(9));
        b.next_public_key = None;
        b.rotation = None;
        let p = peers_for("a", &[a, b]);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].public_key, key(9));
    }

    #[test]
    fn duplicate_keys_are_dropped_from_peer_lists() {
        // b advertises a's key: neither may be routed by key.
        let nodes = vec![
            node("a", 1, 1, &["93.184.216.34:51820"]),
            node("b", 2, 1, &["93.184.216.35:51820"]),
            node("c", 3, 3, &["93.184.216.36:51820"]),
        ];
        assert_eq!(
            duplicate_key_nodes(&nodes),
            ["a".to_owned(), "b".to_owned()].into()
        );
        let p = peers_for("c", &nodes);
        assert!(p.is_empty(), "{p:?}");
        assert!(peers_for("a", &nodes).iter().all(|p| p.server_id == "c"));

        // A prepared key equal to another node's current key is a duplicate
        // too (the next key would take over that node's route on commit).
        let mut b = node("b", 2, 2, &[]);
        b.next_public_key = Some(key(1));
        b.rotation = Some(RotationStage::Prepared);
        let nodes = vec![node("a", 1, 1, &[]), b, node("c", 3, 3, &[])];
        assert_eq!(
            duplicate_key_nodes(&nodes),
            ["a".to_owned(), "b".to_owned()].into()
        );
        // A node's own current and next key being equal is not a duplicate.
        let mut d = node("d", 4, 4, &[]);
        d.next_public_key = Some(key(4));
        assert!(duplicate_key_nodes(&[d]).is_empty());
    }

    #[test]
    fn observed_addresses_win_over_advertised_ones() {
        let mut b = node("b", 2, 2, &["93.184.216.34:51820", "93.184.216.40:51820"]);
        b.observed_ips = vec![
            "93.184.216.40"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        assert_eq!(b.best_endpoint().as_deref(), Some("93.184.216.40:51820"));
        // Observed public address not among the advertised ones (1:1 NAT):
        // the observed address on the node's port.
        b.endpoints = vec!["10.0.0.5:51820".into()];
        assert_eq!(b.best_endpoint().as_deref(), Some("93.184.216.40:51820"));
        b.observed_ips.clear();
        assert_eq!(b.best_endpoint().as_deref(), Some("10.0.0.5:51820"));
    }

    #[test]
    fn the_configured_port_is_authoritative() {
        let mut b = node("b", 2, 2, &["93.184.216.34:51820", "93.184.216.35:40000"]);
        b.observed_ips = vec![
            "93.184.216.36"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        let nodes: Vec<WgNode> = vec![node("a", 1, 1, &["93.184.216.30:51820"]), b]
            .into_iter()
            .map(|n| with_listen_port(n, 51999))
            .collect();
        let cfg = config_for("a", &nodes, net(), 1, None).unwrap_or_else(|| unreachable!());
        assert_eq!(cfg.listen_port, 51999);
        // The peer is dialed on the configured port (observed address).
        assert_eq!(
            cfg.peers[0].endpoint.as_deref(),
            Some("93.184.216.36:51999")
        );
        // Endpoints on the old default port moved; a distinct (NAT) port stayed.
        assert_eq!(
            nodes[1].endpoints,
            vec!["93.184.216.34:51999", "93.184.216.35:40000"]
        );
        assert_eq!(
            move_endpoint_port(vec!["10.0.0.1:1".into(), "10.0.0.1:2".into()], Some(1), 2),
            vec!["10.0.0.1:2"]
        );
        assert_eq!(
            move_endpoint_port(vec!["10.0.0.1:1".into()], None, 2),
            vec!["10.0.0.1:1"]
        );
    }

    #[test]
    fn rotation_due_respects_interval_and_stage() {
        let mut n = node("a", 1, 1, &[]);
        n.key_since = Some(1_000);
        assert!(!rotation_due(&n, 1_000 + 99, 100));
        assert!(rotation_due(&n, 1_000 + 100, 100));
        n.last_rotated_at = Some(5_000);
        assert!(!rotation_due(&n, 5_050, 100));
        n.rotation = Some(RotationStage::Prepared);
        assert!(!rotation_due(&n, 99_999, 100));
        n.rotation = None;
        assert!(!rotation_due(&n, 99_999, 0), "0 disables rotation");
    }

    #[test]
    fn sources_cover_endpoints_and_observed_addresses() {
        let mut b = node("b", 2, 2, &["198.51.100.7:51820"]);
        b.observed_ips = vec![
            "198.51.100.8"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        let nodes = vec![node("a", 1, 1, &[]), b];
        let (s, open) = wg_sources("a", &nodes);
        assert_eq!(s, vec!["198.51.100.7", "198.51.100.8"]);
        assert!(!open);
        let (_, open) = wg_sources("b", &nodes);
        assert!(open, "a has no known address");
    }

    #[test]
    fn public_address_classification() {
        let p = |s: &str| is_public(s.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(p("203.0.114.1"));
        assert!(p("1.1.1.1"));
        assert!(!p("10.1.2.3"));
        assert!(!p("172.17.0.2"));
        assert!(!p("100.64.1.1"));
        assert!(!p("127.0.0.1"));
        assert!(!p("169.254.1.1"));
        assert!(!p("fd00::1"));
        assert!(!p("fe80::1"));
        assert!(p("2a01:4f8::1"));
        // IPv4-mapped IPv6 is the IPv4 address it carries.
        assert!(!p("::ffff:127.0.0.1"));
        assert!(!p("::ffff:10.0.0.1"));
        assert!(!p("::ffff:192.168.1.1"));
        assert!(p("::ffff:1.1.1.1"));
    }

    #[test]
    fn keys_and_names() {
        let k = key(7);
        assert_eq!(PublicKey::from_base64(&k.to_base64()), Some(k));
        assert_eq!(PublicKey::from_base64("short"), None);
        let j = serde_json::to_string(&k).unwrap_or_default();
        assert_eq!(serde_json::from_str::<PublicKey>(&j).ok(), Some(k));
        assert_eq!(Provider::parse("wireguard"), Some(Provider::Wireguard));
        assert_eq!(Provider::parse("zerotier"), None);
        assert!(valid_tag("tag:kubeify"));
        assert!(!valid_tag("kubeify"));
        assert!(!valid_tag("tag:"));
        assert!(!valid_tag("tag:a b"));
    }
}
