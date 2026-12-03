//! Kernel WireGuard and interface configuration behind a trait, so the
//! driver logic is testable without root ([`FakeWg`]).
//!
//! [`WgTools`] drives the kernel module through `ip` (iproute2) and `wg`
//! (wireguard-tools, installed by the preflight). Private keys are passed
//! to `wg` on stdin, never on the command line, and never logged.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Mutex;

use async_trait::async_trait;
use kubeify_core::mesh::PublicKey;
use tokio::io::AsyncWriteExt;

use super::MeshError;
use super::keys::PrivateKey;

/// One peer as configured in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerState {
    /// Public key.
    pub public_key: PublicKey,
    /// Endpoint (`ip:port`), if known.
    pub endpoint: Option<String>,
    /// Allowed IPs.
    pub allowed_ips: Vec<String>,
    /// Last handshake (unix seconds; 0 = never).
    pub latest_handshake: i64,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Bytes sent.
    pub tx_bytes: u64,
    /// Persistent keepalive (seconds; 0 = off).
    pub keepalive: u16,
}

/// The interface as configured in the kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceState {
    /// Public key of the interface's private key.
    pub public_key: Option<PublicKey>,
    /// Listen port.
    pub listen_port: u16,
    /// Peers.
    pub peers: Vec<PeerState>,
}

/// A peer to configure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSpec {
    /// Public key.
    pub public_key: PublicKey,
    /// Allowed IPs (replaces the current list; may be empty).
    pub allowed_ips: Vec<String>,
    /// New endpoint (`None` = leave as is).
    pub endpoint: Option<String>,
    /// Persistent keepalive.
    pub keepalive: Option<u16>,
}

/// Kernel WireGuard + addresses.
#[async_trait]
pub trait WgBackend: Send + Sync + std::fmt::Debug {
    /// Creates the interface if missing, sets the MTU and brings it up.
    async fn ensure_link(&self, name: &str, mtu: u16) -> Result<(), MeshError>;
    /// Whether the interface exists.
    async fn link_exists(&self, name: &str) -> Result<bool, MeshError>;
    /// IPv4 addresses (CIDR) on the interface.
    async fn addresses(&self, name: &str) -> Result<Vec<String>, MeshError>;
    /// Replaces the interface's addresses with `cidr`.
    async fn set_address(&self, name: &str, cidr: &str) -> Result<(), MeshError>;
    /// Sets the private key and listen port.
    async fn set_device(&self, name: &str, key: &PrivateKey, port: u16) -> Result<(), MeshError>;
    /// Current device state.
    async fn dump(&self, name: &str) -> Result<DeviceState, MeshError>;
    /// Adds or updates a peer.
    async fn set_peer(&self, name: &str, peer: &PeerSpec) -> Result<(), MeshError>;
    /// Removes a peer.
    async fn remove_peer(&self, name: &str, key: &PublicKey) -> Result<(), MeshError>;
    /// Deletes the interface.
    async fn delete_link(&self, name: &str) -> Result<(), MeshError>;
    /// Global addresses of the host's other interfaces (endpoint discovery).
    async fn host_addresses(&self) -> Result<Vec<IpAddr>, MeshError>;
}

/// `ip` + `wg`.
#[derive(Debug, Clone, Default)]
pub struct WgTools;

async fn run(argv: &[&str], stdin: Option<&[u8]>) -> Result<String, MeshError> {
    let (prog, args) = argv
        .split_first()
        .ok_or_else(|| MeshError("empty command".into()))?;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| MeshError(format!("cannot run {prog}: {e}")))?;
    if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
        si.write_all(data)
            .await
            .map_err(|e| MeshError(format!("{prog}: {e}")))?;
        drop(si);
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| MeshError(format!("{prog}: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        // Arguments never contain private keys (those go through stdin).
        Err(MeshError(format!(
            "`{}` failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Parses `wg show <if> dump` (the private key on the first line is
/// skipped).
#[must_use]
pub fn parse_dump(text: &str) -> DeviceState {
    let mut lines = text.lines();
    let mut st = DeviceState::default();
    if let Some(first) = lines.next() {
        let f: Vec<&str> = first.split('\t').collect();
        st.public_key = f.get(1).and_then(|k| PublicKey::from_base64(k));
        st.listen_port = f.get(2).and_then(|p| p.parse().ok()).unwrap_or(0);
    }
    for l in lines {
        let f: Vec<&str> = l.split('\t').collect();
        let Some(public_key) = f.first().and_then(|k| PublicKey::from_base64(k)) else {
            continue;
        };
        let endpoint = f
            .get(2)
            .filter(|e| **e != "(none)" && !e.is_empty())
            .map(|e| (*e).to_owned());
        let allowed_ips = f
            .get(3)
            .filter(|a| **a != "(none)" && !a.is_empty())
            .map(|a| a.split(',').map(str::to_owned).collect())
            .unwrap_or_default();
        st.peers.push(PeerState {
            public_key,
            endpoint,
            allowed_ips,
            latest_handshake: f.get(4).and_then(|v| v.parse().ok()).unwrap_or(0),
            rx_bytes: f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
            tx_bytes: f.get(6).and_then(|v| v.parse().ok()).unwrap_or(0),
            keepalive: f.get(7).and_then(|v| v.parse().ok()).unwrap_or(0),
        });
    }
    st
}

/// Interfaces whose addresses are never mesh endpoints.
#[must_use]
pub fn ignored_interface(name: &str) -> bool {
    name == "lo"
        || name.starts_with(kubeify_core::mesh::INTERFACE)
        || name.starts_with("tailscale")
        || name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("veth")
        || name.starts_with("cni")
        || name.starts_with("flannel")
        || name.starts_with("virbr")
}

/// Parses `ip -o addr show scope global`.
#[must_use]
pub fn parse_host_addresses(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (Some(ifname), Some(fam), Some(cidr)) = (f.get(1), f.get(2), f.get(3)) else {
            continue;
        };
        let ifname = ifname.trim_end_matches(':').split('@').next().unwrap_or("");
        if ignored_interface(ifname) || !matches!(*fam, "inet" | "inet6") {
            continue;
        }
        if let Some(ip) = cidr
            .split('/')
            .next()
            .and_then(|a| a.parse::<IpAddr>().ok())
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

#[async_trait]
impl WgBackend for WgTools {
    async fn ensure_link(&self, name: &str, mtu: u16) -> Result<(), MeshError> {
        if !self.link_exists(name).await? {
            run(
                &["ip", "link", "add", "dev", name, "type", "wireguard"],
                None,
            )
            .await?;
        }
        run(
            &[
                "ip",
                "link",
                "set",
                "dev",
                name,
                "mtu",
                &mtu.to_string(),
                "up",
            ],
            None,
        )
        .await?;
        Ok(())
    }

    async fn link_exists(&self, name: &str) -> Result<bool, MeshError> {
        Ok(run(&["ip", "link", "show", "dev", name], None)
            .await
            .is_ok())
    }

    async fn addresses(&self, name: &str) -> Result<Vec<String>, MeshError> {
        let out = run(&["ip", "-o", "-4", "addr", "show", "dev", name], None).await?;
        Ok(out
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let i = f.iter().position(|w| *w == "inet")?;
                f.get(i + 1).map(|s| (*s).to_owned())
            })
            .collect())
    }

    async fn set_address(&self, name: &str, cidr: &str) -> Result<(), MeshError> {
        run(&["ip", "-4", "addr", "flush", "dev", name], None).await?;
        run(&["ip", "-4", "addr", "add", cidr, "dev", name], None).await?;
        Ok(())
    }

    async fn set_device(&self, name: &str, key: &PrivateKey, port: u16) -> Result<(), MeshError> {
        let k = key.to_base64();
        let mut input = zeroize::Zeroizing::new(k.as_bytes().to_vec());
        input.push(b'\n');
        run(
            &[
                "wg",
                "set",
                name,
                "listen-port",
                &port.to_string(),
                "private-key",
                "/dev/stdin",
            ],
            Some(&input),
        )
        .await?;
        Ok(())
    }

    async fn dump(&self, name: &str) -> Result<DeviceState, MeshError> {
        let out = zeroize::Zeroizing::new(run(&["wg", "show", name, "dump"], None).await?);
        Ok(parse_dump(&out))
    }

    async fn set_peer(&self, name: &str, peer: &PeerSpec) -> Result<(), MeshError> {
        let key = peer.public_key.to_base64();
        let allowed = peer.allowed_ips.join(",");
        let mut argv: Vec<String> = vec![
            "wg".into(),
            "set".into(),
            name.into(),
            "peer".into(),
            key,
            "allowed-ips".into(),
            allowed,
        ];
        if let Some(e) = &peer.endpoint {
            argv.push("endpoint".into());
            argv.push(e.clone());
        }
        if let Some(k) = peer.keepalive {
            argv.push("persistent-keepalive".into());
            argv.push(k.to_string());
        }
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        run(&refs, None).await?;
        Ok(())
    }

    async fn remove_peer(&self, name: &str, key: &PublicKey) -> Result<(), MeshError> {
        run(
            &["wg", "set", name, "peer", &key.to_base64(), "remove"],
            None,
        )
        .await?;
        Ok(())
    }

    async fn delete_link(&self, name: &str) -> Result<(), MeshError> {
        if self.link_exists(name).await? {
            run(&["ip", "link", "del", "dev", name], None).await?;
        }
        Ok(())
    }

    async fn host_addresses(&self) -> Result<Vec<IpAddr>, MeshError> {
        let out = run(&["ip", "-o", "addr", "show", "scope", "global"], None).await?;
        Ok(parse_host_addresses(&out))
    }
}

/// In-memory WireGuard for tests (records every call).
#[derive(Debug, Default)]
pub struct FakeWg {
    state: Mutex<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    /// `ensure_link` fails with this (e.g. a missing kernel module).
    fail_link: Option<String>,
    /// `delete_link` fails with this.
    fail_delete: Option<String>,
    link: Option<u16>,
    addresses: Vec<String>,
    device: DeviceState,
    peers: BTreeMap<PublicKey, PeerState>,
    host: Vec<IpAddr>,
    log: Vec<String>,
}

impl FakeWg {
    /// Makes `ensure_link` fail with `error` (`None`: works again).
    pub fn fail_link(&self, error: Option<&str>) {
        if let Ok(mut s) = self.state.lock() {
            s.fail_link = error.map(str::to_owned);
        }
    }

    /// Makes `delete_link` fail with `error` (`None`: works again).
    pub fn fail_delete(&self, error: Option<&str>) {
        if let Ok(mut s) = self.state.lock() {
            s.fail_delete = error.map(str::to_owned);
        }
    }

    /// A fake host with these interface addresses.
    #[must_use]
    pub fn with_host_addresses(host: Vec<IpAddr>) -> Self {
        let f = Self::default();
        if let Ok(mut s) = f.state.lock() {
            s.host = host;
        }
        f
    }

    /// Calls made so far.
    #[must_use]
    pub fn log(&self) -> Vec<String> {
        self.state.lock().map(|s| s.log.clone()).unwrap_or_default()
    }

    /// Pretends a handshake with `key` happened at `at` (unix seconds).
    pub fn handshake(&self, key: &PublicKey, at: i64) {
        if let Ok(mut s) = self.state.lock()
            && let Some(p) = s.peers.get_mut(key)
        {
            p.latest_handshake = at;
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut FakeState) -> T) -> Result<T, MeshError> {
        self.state
            .lock()
            .map(|mut s| f(&mut s))
            .map_err(|_| MeshError("fake lock".into()))
    }
}

#[async_trait]
impl WgBackend for FakeWg {
    async fn ensure_link(&self, name: &str, mtu: u16) -> Result<(), MeshError> {
        if let Some(e) = self.with(|s| s.fail_link.clone())? {
            return Err(MeshError(e));
        }
        self.with(|s| {
            s.link = Some(mtu);
            s.log.push(format!("link {name} mtu {mtu}"));
        })
    }
    async fn link_exists(&self, _name: &str) -> Result<bool, MeshError> {
        self.with(|s| s.link.is_some())
    }
    async fn addresses(&self, _name: &str) -> Result<Vec<String>, MeshError> {
        self.with(|s| s.addresses.clone())
    }
    async fn set_address(&self, name: &str, cidr: &str) -> Result<(), MeshError> {
        self.with(|s| {
            s.addresses = vec![cidr.to_owned()];
            s.log.push(format!("addr {name} {cidr}"));
        })
    }
    async fn set_device(&self, name: &str, key: &PrivateKey, port: u16) -> Result<(), MeshError> {
        self.with(|s| {
            s.device.public_key = Some(key.public_key());
            s.device.listen_port = port;
            s.log
                .push(format!("device {name} {} {port}", key.public_key()));
        })
    }
    async fn dump(&self, _name: &str) -> Result<DeviceState, MeshError> {
        self.with(|s| {
            let mut d = s.device.clone();
            d.peers = s.peers.values().cloned().collect();
            d
        })
    }
    async fn set_peer(&self, name: &str, peer: &PeerSpec) -> Result<(), MeshError> {
        self.with(|s| {
            // Like the kernel: an allowed IP belongs to exactly one peer.
            for other in s.peers.values_mut() {
                if other.public_key != peer.public_key {
                    other.allowed_ips.retain(|a| !peer.allowed_ips.contains(a));
                }
            }
            let e = s.peers.entry(peer.public_key).or_insert_with(|| PeerState {
                public_key: peer.public_key,
                endpoint: None,
                allowed_ips: Vec::new(),
                latest_handshake: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                keepalive: 0,
            });
            e.allowed_ips.clone_from(&peer.allowed_ips);
            if let Some(ep) = &peer.endpoint {
                e.endpoint = Some(ep.clone());
            }
            if let Some(k) = peer.keepalive {
                e.keepalive = k;
            }
            s.log.push(format!(
                "peer {name} {} [{}] {}",
                peer.public_key,
                peer.allowed_ips.join(","),
                peer.endpoint.as_deref().unwrap_or("-")
            ));
        })
    }
    async fn remove_peer(&self, name: &str, key: &PublicKey) -> Result<(), MeshError> {
        self.with(|s| {
            s.peers.remove(key);
            s.log.push(format!("remove {name} {key}"));
        })
    }
    async fn delete_link(&self, name: &str) -> Result<(), MeshError> {
        if let Some(e) = self.with(|s| s.fail_delete.clone())? {
            return Err(MeshError(e));
        }
        self.with(|s| {
            s.link = None;
            s.addresses.clear();
            s.peers.clear();
            s.device = DeviceState::default();
            s.log.push(format!("delete {name}"));
        })
    }
    async fn host_addresses(&self) -> Result<Vec<IpAddr>, MeshError> {
        self.with(|s| s.host.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_parsing_skips_the_private_key() {
        let k1 = PublicKey([1; 32]).to_base64();
        let k2 = PublicKey([2; 32]).to_base64();
        let k3 = PublicKey([3; 32]).to_base64();
        let text = format!(
            "PRIVATEKEYSECRET\t{k1}\t51820\toff\n\
             {k2}\t(none)\t203.0.113.4:51820\t10.213.128.2/32\t1700000000\t100\t200\t25\n\
             {k3}\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
        );
        let d = parse_dump(&text);
        assert_eq!(d.public_key, Some(PublicKey([1; 32])));
        assert_eq!(d.listen_port, 51820);
        assert_eq!(d.peers.len(), 2);
        assert_eq!(d.peers[0].endpoint.as_deref(), Some("203.0.113.4:51820"));
        assert_eq!(d.peers[0].allowed_ips, vec!["10.213.128.2/32"]);
        assert_eq!(d.peers[0].latest_handshake, 1_700_000_000);
        assert_eq!((d.peers[0].rx_bytes, d.peers[0].tx_bytes), (100, 200));
        assert_eq!(d.peers[0].keepalive, 25);
        assert!(d.peers[1].endpoint.is_none());
        assert!(d.peers[1].allowed_ips.is_empty());
        assert!(!format!("{d:?}").contains("PRIVATEKEYSECRET"));
    }

    #[test]
    fn host_address_parsing_skips_internal_interfaces() {
        let text = "2: eth0    inet 203.0.113.7/24 brd 203.0.113.255 scope global eth0\\       valid_lft forever\n\
                    2: eth0    inet6 2a01:4f8::7/64 scope global \\       valid_lft forever\n\
                    3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n\
                    4: kubeify0    inet 10.213.128.1/17 scope global kubeify0\n\
                    5: eth1@if9    inet 10.0.0.4/24 scope global eth1\n\
                    6: br-1234    inet 10.213.37.1/24 scope global br-1234\n";
        let a = parse_host_addresses(text);
        let s: Vec<String> = a.iter().map(ToString::to_string).collect();
        assert_eq!(s, vec!["203.0.113.7", "2a01:4f8::7", "10.0.0.4"]);
    }
}
