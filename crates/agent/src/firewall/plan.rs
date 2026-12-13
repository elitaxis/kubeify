//! Firewall policy → concrete rules (pure; unit-tested).
//!
//! Policy (spec §1, decision D7):
//!
//! - inbound is dropped unless it is: loopback, established/related,
//!   ICMP/ICMPv6, DHCP replies, SSH (every detected port — never lock the
//!   admin out), the public TCP/UDP ports (Traefik 80/443, the bootstrap
//!   and join ports, ports the user explicitly publishes), anything on the
//!   mesh interface, traffic from **Docker's own bridges** to the host (the
//!   interfaces of Docker's bridge networks, enumerated through the Docker
//!   API — not every `br-*` interface, which could be a host bridge that
//!   carries outside traffic), and the WireGuard UDP port **only from known
//!   peer addresses** (or, when some peer has no known address, open with a
//!   rate limit);
//! - **CI bridges** are an exception to Docker bridge trust. Workers and
//!   their builders may reach the public internet and upstream DNS, but
//!   cannot open connections to the host, other containers or private IPs;
//! - **workloads never reach the mesh**: from the bridges of Kubeify's
//!   workload networks (environment and compose-stack networks, labelled
//!   with an environment or resource) traffic to the mesh overlay — the
//!   host's own mesh address included — is dropped in `input` and
//!   `forward` (and out of the mesh interface), before the bridges are
//!   trusted. Kubeify's labelled system build network reaches the overlay
//!   only on the managed registry's port (BuildKit pushes there);
//! - **pods and Docker workloads never meet on a node**: on a k3s node,
//!   new connections between the pod interfaces and the bridges of
//!   Kubeify's workload and build networks are dropped in both directions
//!   (Docker before 28 routes to unpublished container addresses), except
//!   DNATed connections to public ports (reachable from the internet
//!   anyway); and those bridges never reach the cluster's Service network
//!   (kube-proxy DNATs `10.43.0.1:443` to the API server on the mesh, past
//!   the mesh guard's original-destination match);
//! - **Cloudflare only** (decision n77): when the control plane asks for it,
//!   the edge's public web ports (80/443, as the edge publishes them;
//!   never SSH, never the installer Traefik's join port) accept only
//!   Cloudflare's ranges, in `input` and for Docker-published connections
//!   in `forward`, with every backend. The mesh interface and Docker's
//!   bridges are accepted before (peers' edges, local containers);
//! - **Docker coexistence**: Docker-published container ports are DNATed in
//!   `prerouting` and never traverse `input`, so a `forward` chain (priority
//!   before Docker's own chains; a drop in any base chain is final) drops
//!   DNATed connections from outside the host whose original destination
//!   port is not public. Docker's own tables and chains are never touched.
//!
//! Backends: `nftables` (one dedicated `inet kubeify` table, replaced
//! atomically; other tables untouched), `ufw` (when it is the active
//! manager: `ufw allow ... comment 'kubeify: ...'`, its default incoming
//! policy `deny`, plus the `forward` table for Docker), `firewalld` (when
//! running: ports and rich rules via `firewall-cmd --permanent` in a
//! default zone that does not accept everything, the mesh interface in the
//! `trusted` zone, plus the `forward` table). ufw and firewalld need `nft`
//! for the `forward` table (see `firewall` module docs).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Name of Kubeify's nftables table (family `inet`).
pub const TABLE: &str = "kubeify";
/// Rate limit of the WireGuard port when it has to stay open.
pub const WG_OPEN_RATE: &str = "200/second burst 400 packets";

/// Firewall front end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// A dedicated `inet kubeify` table.
    Nftables,
    /// ufw is active.
    Ufw,
    /// firewalld is running.
    Firewalld,
}

impl Backend {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Ufw => "ufw",
            Self::Firewalld => "firewalld",
        }
    }

    /// Parses a name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "nftables" | "nft" => Some(Self::Nftables),
            "ufw" => Some(Self::Ufw),
            "firewalld" => Some(Self::Firewalld),
            _ => None,
        }
    }
}

/// What the mesh contributes to the policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshInputs {
    /// Mesh interface (`kubeify0`, `tailscale0`).
    #[serde(default)]
    pub interface: Option<String>,
    /// WireGuard UDP port (built-in mesh only).
    #[serde(default)]
    pub wg_port: Option<u16>,
    /// Peers' public addresses.
    #[serde(default)]
    pub wg_sources: Vec<IpAddr>,
    /// Some peer has no known address: open the port, rate limited.
    #[serde(default)]
    pub wg_open: bool,
    /// Overlay networks (CIDRs) workloads must never reach.
    #[serde(default)]
    pub overlay: Vec<String>,
}

/// The network (CIDR) of an address with prefix (`10.213.128.2/17` →
/// `10.213.128.0/17`).
#[must_use]
pub fn network_of(addr: &str) -> Option<String> {
    let (ip, len) = addr.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    match ip {
        IpAddr::V4(a) if len <= 32 => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            Some(format!(
                "{}/{len}",
                std::net::Ipv4Addr::from(u32::from(a) & mask)
            ))
        }
        IpAddr::V6(a) if len <= 128 => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            Some(format!(
                "{}/{len}",
                std::net::Ipv6Addr::from(u128::from(a) & mask)
            ))
        }
        _ => None,
    }
}

/// Whether `cidr` is a plain IPv4/IPv6 network (safe to render).
fn valid_cidr(cidr: &str) -> Option<bool> {
    let (ip, len) = cidr.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    match ip {
        IpAddr::V4(_) if len <= 32 => Some(true),
        IpAddr::V6(_) if len <= 128 => Some(false),
        _ => None,
    }
}

/// The complete policy for one host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// SSH ports (never empty: 22 when nothing was detected).
    pub ssh_ports: BTreeSet<u16>,
    /// Public TCP ports.
    pub public_tcp: BTreeSet<u16>,
    /// Public UDP ports.
    pub public_udp: BTreeSet<u16>,
    /// Mesh.
    pub mesh: MeshInputs,
    /// Interfaces of Docker's bridge networks (`docker0`, `br-<12 hex>` or
    /// a network's `com.docker.network.bridge.name`). Never empty after
    /// [`Policy::normalized`] (`docker0`).
    #[serde(default)]
    pub bridges: BTreeSet<String>,
    /// Bridges of Kubeify's workload networks: never reach the mesh.
    #[serde(default)]
    pub workload_bridges: BTreeSet<String>,
    /// Bridges of Kubeify's system build network: reach the mesh only on
    /// [`Policy::registry_ports`].
    #[serde(default)]
    pub build_bridges: BTreeSet<String>,
    /// Isolated Actions workers and their job-local builders.
    #[serde(default)]
    pub runner_bridges: BTreeSet<String>,
    /// Upstream resolvers used by Docker's embedded DNS.
    #[serde(default)]
    pub runner_dns: BTreeSet<IpAddr>,
    /// The managed registry's TCP port(s) on the mesh.
    #[serde(default)]
    pub registry_ports: BTreeSet<u16>,
    /// Pod interfaces of a k3s node (`cni0`, `flannel.1`; Phase 6). Trusted
    /// like container bridges, but they reach the mesh only on
    /// [`Policy::cluster_mesh_ports`].
    #[serde(default)]
    pub cluster_bridges: BTreeSet<String>,
    /// Mesh ports pods may reach directly: the API server and the kubelet
    /// (node addresses are mesh addresses).
    #[serde(default)]
    pub cluster_mesh_ports: BTreeSet<u16>,
    /// The cluster's Service network(s) (`10.43.0.0/16`) on a k3s node:
    /// Docker workloads and builds never reach them.
    #[serde(default)]
    pub cluster_service_cidrs: BTreeSet<String>,
    /// Public TCP ports that accept only Cloudflare (decision n77).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_only: Option<OriginOnly>,
}

/// Public TCP ports restricted to Cloudflare's ranges (decision n77).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginOnly {
    /// The restricted ports (the edge's own web ports).
    pub tcp: BTreeSet<u16>,
    /// IPv4 ranges allowed to reach them.
    pub v4: Vec<String>,
    /// IPv6 ranges allowed to reach them.
    pub v6: Vec<String>,
}

/// Rule comment of the Cloudflare-only accepts.
const CLOUDFLARE_COMMENT: &str = "kubeify: web from Cloudflare only";

/// Default port of the managed registry on the mesh.
pub const DEFAULT_REGISTRY_PORT: u16 = 8447;

/// Bridge name of the default Docker network.
pub const DOCKER0: &str = "docker0";
/// Docker network option naming its bridge interface.
pub const BRIDGE_NAME_OPTION: &str = "com.docker.network.bridge.name";

/// The bridge interface of a Docker bridge network: its
/// `com.docker.network.bridge.name` option if set, else `br-` and the
/// first 12 hex digits of the network ID (Docker's naming). `None` if
/// neither yields a safe interface name.
#[must_use]
pub fn docker_bridge_name(
    id: &str,
    options: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if let Some(n) = options.get(BRIDGE_NAME_OPTION) {
        return safe_ifname(n).then(|| n.clone());
    }
    let short: String = id.chars().take(12).collect();
    (short.len() == 12 && short.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("br-{}", short.to_ascii_lowercase()))
}

fn ports(p: &BTreeSet<u16>) -> String {
    p.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn split_sources(s: &[IpAddr]) -> (Vec<String>, Vec<String>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for ip in s {
        match ip {
            IpAddr::V4(a) => v4.insert(a.to_string()),
            IpAddr::V6(a) => v6.insert(a.to_string()),
        };
    }
    (v4.into_iter().collect(), v6.into_iter().collect())
}

fn safe_ifname(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 15
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Policy {
    /// Normalizes: SSH never empty, ports non-zero, interface name safe.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.ssh_ports.remove(&0);
        if self.ssh_ports.is_empty() {
            self.ssh_ports.insert(22);
        }
        self.public_tcp.remove(&0);
        self.public_udp.remove(&0);
        if self
            .mesh
            .interface
            .as_deref()
            .is_some_and(|i| !safe_ifname(i))
        {
            self.mesh.interface = None;
        }
        self.mesh.wg_port = self.mesh.wg_port.filter(|p| *p != 0);
        self.mesh.wg_sources.sort();
        self.mesh.wg_sources.dedup();
        self.bridges.retain(|b| safe_ifname(b));
        if self.bridges.is_empty() {
            self.bridges.insert(DOCKER0.to_owned());
        }
        self.workload_bridges.retain(|b| safe_ifname(b));
        self.build_bridges.retain(|b| safe_ifname(b));
        self.runner_bridges.retain(|b| safe_ifname(b));
        self.mesh.overlay.retain(|c| valid_cidr(c).is_some());
        self.mesh.overlay.sort();
        self.mesh.overlay.dedup();
        self.registry_ports.remove(&0);
        if self.registry_ports.is_empty() {
            self.registry_ports.insert(DEFAULT_REGISTRY_PORT);
        }
        self.cluster_bridges.retain(|b| safe_ifname(b));
        self.cluster_mesh_ports.remove(&0);
        self.cluster_service_cidrs
            .retain(|c| valid_cidr(c).is_some());
        // Pods are containers: trusted towards the host like Docker's
        // bridges (after the mesh guard).
        let cluster = self.cluster_bridges.clone();
        self.bridges.extend(cluster);
        // Cloudflare only: public ports that are not SSH, with ranges of
        // both families (otherwise nothing is restricted: refusing every
        // IPv6 visitor, or SSH, is never the answer).
        if let Some(o) = self.origin_only.as_mut() {
            let keep = |c: &String, v4: bool| {
                valid_cidr(c) == Some(v4) && kubeify_core::routing::origin::valid_range_str(c)
            };
            o.v4.retain(|c| keep(c, true));
            o.v6.retain(|c| keep(c, false));
            for l in [&mut o.v4, &mut o.v6] {
                l.sort();
                l.dedup();
            }
            o.tcp
                .retain(|p| self.public_tcp.contains(p) && !self.ssh_ports.contains(p));
        }
        if self
            .origin_only
            .as_ref()
            .is_some_and(|o| o.tcp.is_empty() || o.v4.is_empty() || o.v6.is_empty())
        {
            self.origin_only = None;
        }
        self
    }

    /// Public TCP ports open to everyone (the Cloudflare-only ones aside).
    fn open_tcp(&self) -> BTreeSet<u16> {
        match &self.origin_only {
            Some(o) => self.public_tcp.difference(&o.tcp).copied().collect(),
            None => self.public_tcp.clone(),
        }
    }

    /// The `cloudflare4` / `cloudflare6` interval sets.
    fn origin_sets(&self, out: &mut String) {
        let Some(o) = &self.origin_only else { return };
        for (name, ty, elems) in [
            ("cloudflare4", "ipv4_addr", &o.v4),
            ("cloudflare6", "ipv6_addr", &o.v6),
        ] {
            let _ = writeln!(out, "\tset {name} {{");
            let _ = writeln!(out, "\t\ttype {ty}");
            let _ = writeln!(out, "\t\tflags interval");
            let _ = writeln!(out, "\t\telements = {{ {} }}", elems.join(", "));
            let _ = writeln!(out, "\t}}");
        }
    }

    /// Accepts of the Cloudflare-only ports: `prefix` selects the
    /// connections (`tcp dport`, or the original destination of DNATed
    /// ones in `forward`).
    fn origin_accepts(&self, out: &mut String, forward: bool) {
        let Some(o) = &self.origin_only else { return };
        let sel = if forward {
            format!(
                "ct status dnat meta l4proto tcp ct original proto-dst {{ {} }}",
                ports(&o.tcp)
            )
        } else {
            format!("tcp dport {{ {} }}", ports(&o.tcp))
        };
        for (fam, set) in [("ip", "cloudflare4"), ("ip6", "cloudflare6")] {
            let _ = writeln!(
                out,
                "\t\t{sel} {fam} saddr @{set} accept comment \"{CLOUDFLARE_COMMENT}\""
            );
        }
    }

    fn set_of(names: &BTreeSet<String>) -> String {
        let names: Vec<String> = names.iter().map(|b| format!("\"{b}\"")).collect();
        format!("{{ {} }}", names.join(", "))
    }

    /// Guard every CI bridge before any trust of public ports or Docker
    /// interfaces. The builder and runner communicate over a Unix socket.
    fn runner_guard(&self, out: &mut String, forward: bool) {
        if self.runner_bridges.is_empty() {
            return;
        }
        let set = Self::set_of(&self.runner_bridges);
        if !forward {
            // IPv6 gateway discovery is link-local and requires hop limit 255.
            let _ = writeln!(
                out,
                "\t\tiifname {set} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept"
            );
            let _ = writeln!(
                out,
                "\t\tiifname {set} drop comment \"kubeify: runners never reach the host\""
            );
            return;
        }
        // Docker's published ports and Kubernetes services are translated
        // before this chain, including ports bound to a public host IP.
        let _ = writeln!(
            out,
            "\t\tiifname {set} ct status dnat drop comment \"kubeify: no runner DNAT\""
        );
        let mut local = self.bridges.clone();
        local.extend(self.mesh.interface.iter().cloned());
        if !local.is_empty() {
            let _ = writeln!(
                out,
                "\t\tiifname {set} oifname {} drop comment \"kubeify: no runner traffic to local networks\"",
                Self::set_of(&local)
            );
        }
        for cidr in self.mesh.overlay.iter().chain(&self.cluster_service_cidrs) {
            let Some(v4) = valid_cidr(cidr) else { continue };
            let family = if v4 { "ip" } else { "ip6" };
            let _ = writeln!(out, "\t\tiifname {set} {family} daddr {cidr} drop");
        }
        // Docker's resolver at 127.0.0.11 forwards queries from this
        // namespace, sometimes to a private VPC or link-local resolver.
        for ip in &self.runner_dns {
            let family = if ip.is_ipv4() { "ip" } else { "ip6" };
            let _ = writeln!(
                out,
                "\t\tiifname {set} {family} daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 accept comment \"kubeify: runner DNS\""
            );
        }
        let _ = writeln!(
            out,
            "\t\tiifname {set} ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} drop comment \"kubeify: no private IPv4 from runners\""
        );
        // Global unicast only, excluding IPv4 transition networks.
        let _ = writeln!(
            out,
            "\t\tiifname {set} ip6 daddr != 2000::/3 drop comment \"kubeify: no private IPv6 from runners\""
        );
        let _ = writeln!(
            out,
            "\t\tiifname {set} ip6 daddr {{ 2001::/32, 2002::/16 }} drop"
        );
    }

    /// Drops that keep containers off the mesh (rendered before the
    /// bridges are trusted). `forward` also drops leaving through the mesh
    /// interface.
    fn mesh_guard(&self, out: &mut String, forward: bool) {
        let overlay: Vec<(bool, &str)> = self
            .mesh
            .overlay
            .iter()
            .filter_map(|c| valid_cidr(c).map(|v4| (v4, c.as_str())))
            .collect();
        // The connection's *original* destination: services Docker publishes
        // on the mesh address (the control endpoint, the registry) are
        // DNATed to a container before `forward` sees the packet.
        let fam = |v4: bool| if v4 { "ip" } else { "ip6" };
        if !self.build_bridges.is_empty() {
            let set = Self::set_of(&self.build_bridges);
            for (v4, c) in &overlay {
                let _ = writeln!(
                    out,
                    "\t\tiifname {set} ct original {} daddr {c} meta l4proto tcp ct original proto-dst {{ {} }} accept comment \"kubeify: builds push to the registry\"",
                    fam(*v4),
                    ports(&self.registry_ports)
                );
                let _ = writeln!(
                    out,
                    "\t\tiifname {set} ct original {} daddr {c} drop comment \"kubeify: builds never reach the mesh\"",
                    fam(*v4)
                );
            }
        }
        if !self.cluster_bridges.is_empty() {
            let set = Self::set_of(&self.cluster_bridges);
            for (v4, c) in &overlay {
                if !self.cluster_mesh_ports.is_empty() {
                    let _ = writeln!(
                        out,
                        "\t\tiifname {set} ct original {} daddr {c} meta l4proto tcp ct original proto-dst {{ {} }} accept comment \"kubeify: pods reach the API server and kubelets\"",
                        fam(*v4),
                        ports(&self.cluster_mesh_ports)
                    );
                }
                let _ = writeln!(
                    out,
                    "\t\tiifname {set} ct original {} daddr {c} drop comment \"kubeify: pods never reach the rest of the mesh\"",
                    fam(*v4)
                );
            }
        }
        if self.workload_bridges.is_empty() {
            return;
        }
        let set = Self::set_of(&self.workload_bridges);
        for (v4, c) in &overlay {
            let _ = writeln!(
                out,
                "\t\tiifname {set} ct original {} daddr {c} drop comment \"kubeify: workloads never reach the mesh\"",
                fam(*v4)
            );
        }
        if forward && let Some(i) = &self.mesh.interface {
            let _ = writeln!(
                out,
                "\t\tiifname {set} oifname \"{i}\" drop comment \"kubeify: workloads never reach the mesh\""
            );
        }
    }

    /// Kubeify's Docker-side bridges (workload and build networks), which
    /// pods and the cluster's Services are kept apart from.
    fn docker_side(&self) -> BTreeSet<String> {
        self.workload_bridges
            .union(&self.build_bridges)
            .cloned()
            .collect()
    }

    /// Drops that keep Kubeify's Docker workloads and a k3s node's pods
    /// apart (rendered after the mesh guard, before the bridges are
    /// trusted): the Docker side never reaches the cluster's Service
    /// network (by original destination, so kube-proxy's DNAT to the API
    /// server on the mesh or to a pod does not slip past), and new
    /// connections between the pod interfaces and the Docker side are
    /// dropped both ways (`forward`), except DNATed connections to public
    /// ports.
    fn cluster_guard(&self, out: &mut String, forward: bool) {
        let docker = self.docker_side();
        if docker.is_empty() {
            return;
        }
        let dset = Self::set_of(&docker);
        for c in &self.cluster_service_cidrs {
            let Some(v4) = valid_cidr(c) else { continue };
            let _ = writeln!(
                out,
                "\t\tiifname {dset} ct original {} daddr {c} drop comment \"kubeify: workloads never reach the cluster's Services\"",
                if v4 { "ip" } else { "ip6" }
            );
        }
        if !forward || self.cluster_bridges.is_empty() {
            return;
        }
        let cset = Self::set_of(&self.cluster_bridges);
        for (from, to, what) in [
            (&dset, &cset, "workloads never reach pods"),
            (&cset, &dset, "pods never reach workloads"),
        ] {
            for (proto, ports_set) in [("tcp", &self.public_tcp), ("udp", &self.public_udp)] {
                if !ports_set.is_empty() {
                    let _ = writeln!(
                        out,
                        "\t\tiifname {from} oifname {to} ct status dnat meta l4proto {proto} ct original proto-dst {{ {} }} accept comment \"kubeify: public ports\"",
                        ports(ports_set)
                    );
                }
            }
            let _ = writeln!(
                out,
                "\t\tiifname {from} oifname {to} drop comment \"kubeify: {what}\""
            );
        }
    }

    /// Drops that keep containers and pods (every bridge, Docker and k3s
    /// alike) away from cloud instance metadata: link-local IPv4 (AWS, GCP,
    /// Azure IMDS, OpenStack, DigitalOcean, Hetzner…), Alibaba Cloud's
    /// `100.100.100.200`, Azure's WireServer `168.63.129.16` (except DNS on
    /// port 53, which Azure hosts resolve through), and AWS/GCP's IPv6
    /// metadata addresses. Forwarded traffic only: none of them is a host
    /// address.
    fn metadata_guard(&self, out: &mut String) {
        let set = self.bridge_set();
        for (fam, dst) in [
            ("ip", "169.254.0.0/16"),
            ("ip", "100.100.100.200"),
            ("ip6", "fd00:ec2::254"),
            ("ip6", "fd20:ce::/48"),
        ] {
            let _ = writeln!(
                out,
                "\t\tiifname {set} {fam} daddr {dst} drop comment \"kubeify: no cloud metadata from containers\""
            );
        }
        let _ = writeln!(
            out,
            "\t\tiifname {set} ip daddr 168.63.129.16 meta l4proto {{ tcp, udp }} th dport != 53 drop comment \"kubeify: no cloud metadata from containers\""
        );
    }

    /// `{ "docker0", "br-..." }` for nft.
    fn bridge_set(&self) -> String {
        let names: Vec<String> = self.bridges.iter().map(|b| format!("\"{b}\"")).collect();
        format!("{{ {} }}", names.join(", "))
    }

    /// TCP ports allowed for Docker-published (DNATed) connections from
    /// everyone.
    fn forward_tcp(&self) -> BTreeSet<u16> {
        self.open_tcp()
    }

    /// The `forward` chain (Docker-published ports), shared by every backend.
    fn forward_chain(&self, out: &mut String) {
        let _ = writeln!(out, "\tchain forward {{");
        let _ = writeln!(
            out,
            "\t\ttype filter hook forward priority filter - 5; policy accept;"
        );
        let _ = writeln!(out, "\t\tct state established,related accept");
        self.runner_guard(out, true);
        if let Some(i) = &self.mesh.interface {
            let _ = writeln!(out, "\t\tiifname \"{i}\" accept comment \"kubeify: mesh\"");
        }
        self.mesh_guard(out, true);
        self.metadata_guard(out);
        self.cluster_guard(out, true);
        let _ = writeln!(
            out,
            "\t\tiifname {} accept comment \"kubeify: from containers\"",
            self.bridge_set()
        );
        let tcp = self.forward_tcp();
        if !tcp.is_empty() {
            let _ = writeln!(
                out,
                "\t\tct status dnat meta l4proto tcp ct original proto-dst {{ {} }} accept comment \"kubeify: public ports\"",
                ports(&tcp)
            );
        }
        self.origin_accepts(out, true);
        if !self.public_udp.is_empty() {
            let _ = writeln!(
                out,
                "\t\tct status dnat meta l4proto udp ct original proto-dst {{ {} }} accept comment \"kubeify: public ports\"",
                ports(&self.public_udp)
            );
        }
        let _ = writeln!(
            out,
            "\t\tct status dnat counter drop comment \"kubeify: Docker-published port not in the policy\""
        );
        let _ = writeln!(out, "\t}}");
    }

    /// The full `inet kubeify` table (nftables backend).
    #[must_use]
    pub fn nft_table(&self) -> String {
        let (v4, v6) = split_sources(&self.mesh.wg_sources);
        let mut o = String::new();
        let _ = writeln!(o, "table inet {TABLE} {{");
        self.origin_sets(&mut o);
        if self.mesh.wg_port.is_some() {
            for (name, ty, elems) in [
                ("wg_peers4", "ipv4_addr", &v4),
                ("wg_peers6", "ipv6_addr", &v6),
            ] {
                let _ = writeln!(o, "\tset {name} {{");
                let _ = writeln!(o, "\t\ttype {ty}");
                if !elems.is_empty() {
                    let _ = writeln!(o, "\t\telements = {{ {} }}", elems.join(", "));
                }
                let _ = writeln!(o, "\t}}");
            }
        }
        let _ = writeln!(o, "\tchain input {{");
        let _ = writeln!(
            o,
            "\t\ttype filter hook input priority filter - 5; policy drop;"
        );
        let _ = writeln!(o, "\t\tiifname \"lo\" accept");
        let _ = writeln!(o, "\t\tct state established,related accept");
        let _ = writeln!(o, "\t\tct state invalid drop");
        self.runner_guard(&mut o, false);
        let _ = writeln!(o, "\t\tmeta l4proto icmp accept");
        let _ = writeln!(o, "\t\tmeta l4proto ipv6-icmp accept");
        let _ = writeln!(
            o,
            "\t\tudp sport 67 udp dport 68 accept comment \"kubeify: DHCP\""
        );
        let _ = writeln!(
            o,
            "\t\tudp sport 547 udp dport 546 accept comment \"kubeify: DHCPv6\""
        );
        let _ = writeln!(
            o,
            "\t\ttcp dport {{ {} }} accept comment \"kubeify: ssh\"",
            ports(&self.ssh_ports)
        );
        if let Some(i) = &self.mesh.interface {
            let _ = writeln!(o, "\t\tiifname \"{i}\" accept comment \"kubeify: mesh\"");
        }
        self.mesh_guard(&mut o, false);
        self.cluster_guard(&mut o, false);
        let _ = writeln!(
            o,
            "\t\tiifname {} accept comment \"kubeify: containers to host\"",
            self.bridge_set()
        );
        let open = self.open_tcp();
        if !open.is_empty() {
            let _ = writeln!(
                o,
                "\t\ttcp dport {{ {} }} accept comment \"kubeify: public\"",
                ports(&open)
            );
        }
        self.origin_accepts(&mut o, false);
        if !self.public_udp.is_empty() {
            let _ = writeln!(
                o,
                "\t\tudp dport {{ {} }} accept comment \"kubeify: public\"",
                ports(&self.public_udp)
            );
        }
        if let Some(port) = self.mesh.wg_port {
            let _ = writeln!(
                o,
                "\t\tudp dport {port} ip saddr @wg_peers4 accept comment \"kubeify: wireguard from known peers\""
            );
            let _ = writeln!(
                o,
                "\t\tudp dport {port} ip6 saddr @wg_peers6 accept comment \"kubeify: wireguard from known peers\""
            );
            if self.mesh.wg_open {
                let _ = writeln!(
                    o,
                    "\t\tudp dport {port} limit rate {WG_OPEN_RATE} accept comment \"kubeify: wireguard (peer without a known address)\""
                );
            }
        }
        let _ = writeln!(o, "\t}}");
        self.forward_chain(&mut o);
        let _ = writeln!(o, "}}");
        o
    }

    /// The `forward`-only table (ufw / firewalld backends), plus an
    /// accept-by-default `input` chain carrying only the drops that keep
    /// containers off the host's mesh address and CI off the host
    /// altogether (a drop in any base chain is
    /// final, whatever ufw or firewalld accept).
    #[must_use]
    pub fn nft_forward_table(&self) -> String {
        let mut o = String::new();
        let _ = writeln!(o, "table inet {TABLE} {{");
        self.origin_sets(&mut o);
        let mut guard = String::new();
        self.runner_guard(&mut guard, false);
        self.mesh_guard(&mut guard, false);
        self.cluster_guard(&mut guard, false);
        if !guard.is_empty() {
            let _ = writeln!(o, "\tchain input {{");
            let _ = writeln!(
                o,
                "\t\ttype filter hook input priority filter - 5; policy accept;"
            );
            let _ = writeln!(o, "\t\tct state established,related accept");
            o.push_str(&guard);
            let _ = writeln!(o, "\t}}");
        }
        self.forward_chain(&mut o);
        let _ = writeln!(o, "}}");
        o
    }

    /// The nft script that atomically replaces Kubeify's table.
    #[must_use]
    pub fn nft_script(table: &str) -> String {
        format!("table inet {TABLE}\ndelete table inet {TABLE}\n{table}")
    }

    /// ufw rules (arguments after `ufw`).
    #[must_use]
    pub fn ufw_rules(&self) -> Vec<Vec<String>> {
        let mut r: Vec<Vec<String>> = Vec::new();
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        for p in &self.ssh_ports {
            r.push(s(&[
                "allow",
                &format!("{p}/tcp"),
                "comment",
                "kubeify: ssh",
            ]));
        }
        for p in &self.open_tcp() {
            r.push(s(&[
                "allow",
                &format!("{p}/tcp"),
                "comment",
                "kubeify: public",
            ]));
        }
        if let Some(o) = &self.origin_only {
            for p in &o.tcp {
                for src in o.v4.iter().chain(&o.v6) {
                    r.push(s(&[
                        "allow",
                        "proto",
                        "tcp",
                        "from",
                        src,
                        "to",
                        "any",
                        "port",
                        &p.to_string(),
                        "comment",
                        CLOUDFLARE_COMMENT,
                    ]));
                }
            }
        }
        for p in &self.public_udp {
            r.push(s(&[
                "allow",
                &format!("{p}/udp"),
                "comment",
                "kubeify: public",
            ]));
        }
        if let Some(i) = &self.mesh.interface {
            r.push(s(&["allow", "in", "on", i, "comment", "kubeify: mesh"]));
        }
        if let Some(port) = self.mesh.wg_port {
            if self.mesh.wg_open {
                r.push(s(&[
                    "limit",
                    &format!("{port}/udp"),
                    "comment",
                    "kubeify: wireguard (peer without a known address)",
                ]));
            } else {
                for src in &self.mesh.wg_sources {
                    r.push(s(&[
                        "allow",
                        "proto",
                        "udp",
                        "from",
                        &src.to_string(),
                        "to",
                        "any",
                        "port",
                        &port.to_string(),
                        "comment",
                        "kubeify: wireguard peer",
                    ]));
                }
            }
        }
        r
    }

    /// firewalld changes (arguments after `firewall-cmd --permanent`).
    #[must_use]
    pub fn firewalld_rules(&self) -> Vec<Vec<String>> {
        let mut r = Vec::new();
        for p in &self.ssh_ports {
            r.push(vec![format!("--add-port={p}/tcp")]);
        }
        for p in &self.open_tcp() {
            r.push(vec![format!("--add-port={p}/tcp")]);
        }
        if let Some(o) = &self.origin_only {
            for p in &o.tcp {
                for (fam, list) in [("ipv4", &o.v4), ("ipv6", &o.v6)] {
                    for src in list {
                        r.push(vec![format!(
                            "--add-rich-rule=rule family=\"{fam}\" source address=\"{src}\" port port=\"{p}\" protocol=\"tcp\" accept"
                        )]);
                    }
                }
            }
        }
        for p in &self.public_udp {
            r.push(vec![format!("--add-port={p}/udp")]);
        }
        if let Some(i) = &self.mesh.interface {
            r.push(vec![
                "--zone=trusted".into(),
                format!("--add-interface={i}"),
            ]);
        }
        if let Some(port) = self.mesh.wg_port {
            if self.mesh.wg_open {
                r.push(vec![format!("--add-port={port}/udp")]);
            } else {
                for src in &self.mesh.wg_sources {
                    let fam = if src.is_ipv4() { "ipv4" } else { "ipv6" };
                    r.push(vec![format!(
                        "--add-rich-rule=rule family=\"{fam}\" source address=\"{src}\" port port=\"{port}\" protocol=\"udp\" accept"
                    )]);
                }
            }
        }
        r
    }

    /// The rule set as shown to the admin (and reported to the control
    /// plane) for `backend`.
    #[must_use]
    pub fn describe(&self, backend: Backend) -> String {
        match backend {
            Backend::Nftables => self.nft_table(),
            Backend::Ufw => {
                let mut o = String::new();
                for r in self.ufw_rules() {
                    let _ = writeln!(o, "ufw {}", shell_join(&r));
                }
                o.push_str(&self.nft_forward_table());
                o
            }
            Backend::Firewalld => {
                let mut o = String::new();
                for r in self.firewalld_rules() {
                    let _ = writeln!(o, "firewall-cmd --permanent {}", shell_join(&r));
                }
                o.push_str("firewall-cmd --reload\n");
                o.push_str(&self.nft_forward_table());
                o
            }
        }
    }
}

/// Quotes arguments for display.
#[must_use]
pub fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:=,".contains(c))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------ SSH ports

/// `sshd -T` output: `port N` lines.
#[must_use]
pub fn ssh_ports_from_sshd_t(text: &str) -> BTreeSet<u16> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "port").then(|| w.next()?.parse().ok())?
        })
        .collect()
}

/// `sshd_config`: `Port N` lines (comments ignored) and `ListenAddress
/// host:port`.
#[must_use]
pub fn ssh_ports_from_config(text: &str) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        let mut w = l.split_whitespace();
        match w.next().map(str::to_ascii_lowercase).as_deref() {
            Some("port") => {
                if let Some(p) = w.next().and_then(|p| p.parse().ok()) {
                    out.insert(p);
                }
            }
            Some("listenaddress") => {
                if let Some(a) = w.next()
                    && let Some((_, p)) = a.rsplit_once(':')
                    && !a.ends_with(']')
                    && let Ok(p) = p.parse()
                {
                    out.insert(p);
                }
            }
            _ => {}
        }
    }
    out
}

/// `ss -Hltnp`: ports of listening sockets owned by `sshd`.
#[must_use]
pub fn ssh_ports_from_ss(text: &str) -> BTreeSet<u16> {
    text.lines()
        .filter(|l| l.contains("\"sshd") || l.contains("\"sshd-session"))
        .filter_map(|l| {
            let local = l.split_whitespace().nth(3)?;
            local.rsplit_once(':')?.1.parse().ok()
        })
        .collect()
}

/// A port from a systemd socket listen address: `22`, `0.0.0.0:2222`,
/// `[::]:2222` (paths, `vsock:` and other families yield nothing).
fn socket_listen_port(addr: &str) -> Option<u16> {
    let a = addr.trim();
    if a.starts_with('/') || a.starts_with('@') || a.contains("vsock:") {
        return None;
    }
    let port = match a.rsplit_once(':') {
        Some((_, p)) => p,
        None => a,
    };
    port.trim().parse().ok().filter(|p| *p != 0)
}

/// `systemctl show -p Listen --value ssh.socket`: lines like
/// `[::]:2222 (Stream)`.
#[must_use]
pub fn ssh_ports_from_socket_listen(text: &str) -> BTreeSet<u16> {
    text.lines()
        .filter(|l| l.contains("(Stream)"))
        .filter_map(|l| socket_listen_port(l.split(" (").next().unwrap_or("")))
        .collect()
}

/// A systemd `.socket` unit or drop-in: every `ListenStream=` port
/// (resets with an empty value are ignored — keeping a port open too many
/// is the safe direction).
#[must_use]
pub fn ssh_ports_from_socket_unit(text: &str) -> BTreeSet<u16> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let v = l
                .strip_prefix("ListenStream")?
                .trim_start()
                .strip_prefix('=')?;
            socket_listen_port(v)
        })
        .collect()
}

/// ufw's default incoming policy from `ufw status verbose` (`Default: deny
/// (incoming), allow (outgoing), ...`).
#[must_use]
pub fn ufw_default_incoming(status_verbose: &str) -> Option<String> {
    let line = status_verbose
        .lines()
        .find_map(|l| l.trim().strip_prefix("Default:"))?;
    line.split(',').find_map(|part| {
        let part = part.trim();
        part.strip_suffix("(incoming)")
            .map(|p| p.trim().to_ascii_lowercase())
    })
}

/// The server port of `SSH_CONNECTION` (`client cport server sport`).
#[must_use]
pub fn ssh_port_from_connection(v: &str) -> Option<u16> {
    v.split_whitespace().nth(3)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            ssh_ports: [22, 2222].into(),
            public_tcp: [80, 443, 8443].into(),
            public_udp: BTreeSet::new(),
            mesh: MeshInputs {
                interface: Some("kubeify0".into()),
                wg_port: Some(51820),
                wg_sources: vec![
                    "203.0.113.5".parse().unwrap(),
                    "2a01:4f8::5".parse().unwrap(),
                    "203.0.113.5".parse().unwrap(),
                ],
                wg_open: false,
                overlay: Vec::new(),
            },
            bridges: ["docker0".to_owned(), "br-0123456789ab".to_owned()].into(),
            ..Policy::default()
        }
        .normalized()
    }

    #[test]
    fn nft_table_enforces_the_policy() {
        let t = policy().nft_table();
        assert!(t.starts_with("table inet kubeify {"));
        assert!(t.contains("type filter hook input priority filter - 5; policy drop;"));
        assert!(t.contains("ct state established,related accept"));
        assert!(t.contains("tcp dport { 22, 2222 } accept comment \"kubeify: ssh\""));
        assert!(t.contains("tcp dport { 80, 443, 8443 } accept comment \"kubeify: public\""));
        assert!(t.contains("iifname \"kubeify0\" accept"));
        assert!(t.contains("elements = { 203.0.113.5 }"));
        assert!(t.contains("elements = { 2a01:4f8::5 }"));
        assert!(t.contains("udp dport 51820 ip saddr @wg_peers4 accept"));
        assert!(!t.contains("limit rate"), "closed to unknown sources");
        // SSH is allowed before anything can drop it.
        let ssh = t.find("kubeify: ssh").unwrap();
        assert!(ssh < t.find("chain forward").unwrap());
        // Docker coexistence: DNATed connections limited to public ports,
        // in a forward chain that runs before Docker's (priority filter - 5).
        assert!(t.contains("type filter hook forward priority filter - 5; policy accept;"));
        assert!(t.contains(
            "ct status dnat meta l4proto tcp ct original proto-dst { 80, 443, 8443 } accept"
        ));
        assert!(t.contains("ct status dnat counter drop"));
        let script = Policy::nft_script(&t);
        assert!(script.starts_with("table inet kubeify\ndelete table inet kubeify\n"));
        // Docker's own tables are never referenced.
        assert!(!t.contains("DOCKER") && !t.contains("table ip "));
        // Only Docker's bridges are trusted, by exact name.
        assert!(t.contains(
            "iifname { \"br-0123456789ab\", \"docker0\" } accept comment \"kubeify: containers to host\""
        ));
        assert!(!t.contains("br-*"), "no wildcard bridge match");
    }

    /// Route from any server (n60): the edge's mesh entrypoints
    /// (`meshweb` 8450, `meshsecure` 8451) are Docker-published on the mesh
    /// address only. They are never public ports; connections to them are
    /// accepted from the mesh interface (before the drop of DNATed ports
    /// outside the policy), with every backend.
    #[test]
    fn edge_mesh_entrypoints_are_reachable_from_the_mesh_only() {
        use kubeify_core::routing::model::{MESH_WEB_PORT, MESH_WEBSECURE_PORT};
        let p = policy();
        for port in [MESH_WEB_PORT, MESH_WEBSECURE_PORT] {
            assert!(!p.public_tcp.contains(&port));
        }
        for t in [p.nft_table(), p.nft_forward_table()] {
            let fwd = &t[t.find("chain forward").unwrap()..];
            let mesh = fwd.find("iifname \"kubeify0\" accept").unwrap();
            let drop = fwd.find("ct status dnat counter drop").unwrap();
            assert!(mesh < drop, "{fwd}");
            assert!(!fwd.contains("8450") && !fwd.contains("8451"));
        }
        let ufw = p.ufw_rules();
        assert!(
            ufw.iter()
                .any(|r| r.join(" ") == "allow in on kubeify0 comment kubeify: mesh")
        );
        assert!(
            !ufw.iter()
                .any(|r| r.join(" ").contains("8450") || r.join(" ").contains("8451"))
        );
        assert!(
            p.firewalld_rules()
                .iter()
                .any(|r| r.join(" ") == "--zone=trusted --add-interface=kubeify0")
        );
    }

    #[test]
    fn runner_isolation_precedes_docker_and_public_port_trust_on_all_backends() {
        let mut p = policy();
        p.runner_bridges = ["br-ffffffffffff".into(), "bad\"name".into()].into();
        p.bridges.insert("br-ffffffffffff".into());
        p.runner_dns = ["10.0.0.2".parse().unwrap(), "fd00::2".parse().unwrap()].into();
        p.mesh.overlay = vec!["203.0.113.0/24".into()];
        p.cluster_service_cidrs.insert("10.43.0.0/16".into());
        let p = p.normalized();
        for table in [p.nft_table(), p.nft_forward_table()] {
            assert!(!table.contains("bad\"name"));
            let (input, forward) = table.split_once("chain forward").unwrap();
            let (before, _) = input
                .split_once("iifname { \"br-ffffffffffff\" } drop")
                .unwrap();
            assert!(!before.contains("kubeify: ssh"));
            assert!(!before.contains("containers to host"));
            let (guards, _) = forward.split_once("kubeify: from containers").unwrap();
            let (local, private) = guards.split_once("kubeify: runner DNS").unwrap();
            assert!(local.contains("ct status dnat drop"));
            assert!(local.contains("oifname"));
            assert!(local.contains("203.0.113.0/24 drop"));
            assert!(local.contains("10.43.0.0/16 drop"));
            assert!(
                local.contains("ip daddr 10.0.0.2 meta l4proto { tcp, udp } th dport 53 accept")
            );
            assert!(
                private.contains("ip6 daddr fd00::2 meta l4proto { tcp, udp } th dport 53 accept")
            );
            for dst in [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "168.63.129.16",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "ip6 daddr != 2000::/3 drop",
            ] {
                assert!(private.contains(dst), "missing {dst}");
            }
        }
    }

    #[test]
    fn policies_saved_before_runner_support_keep_their_rules() {
        let p = policy();
        let mut old = serde_json::to_value(&p).unwrap();
        let fields = old.as_object_mut().unwrap();
        fields.remove("runner_bridges");
        fields.remove("runner_dns");
        let restored: Policy = serde_json::from_value(old).unwrap();
        assert_eq!(restored, p);
        assert!(!restored.nft_table().contains("runner"));
        assert!(!restored.nft_forward_table().contains("runner"));
    }

    #[test]
    fn workloads_never_reach_the_mesh() {
        let mut p = policy();
        p.mesh.overlay = vec![
            "10.213.128.0/17".into(),
            "fd7a:115c:a1e0::/48".into(),
            "bad".into(),
        ];
        p.workload_bridges = ["br-0123456789ab".to_owned()].into();
        p.build_bridges = ["br-bbbbbbbbbbbb".to_owned()].into();
        p.registry_ports = BTreeSet::new();
        let p = p.normalized();
        assert_eq!(p.registry_ports, [DEFAULT_REGISTRY_PORT].into());
        let t = p.nft_table();
        let input = &t[t.find("chain input").unwrap()..t.find("chain forward").unwrap()];
        let forward = &t[t.find("chain forward").unwrap()..];
        for chain in [input, forward] {
            let drop = chain
                .find("iifname { \"br-0123456789ab\" } ct original ip daddr 10.213.128.0/17 drop")
                .unwrap_or_else(|| panic!("{chain}"));
            assert!(chain.contains(
                "iifname { \"br-0123456789ab\" } ct original ip6 daddr fd7a:115c:a1e0::/48 drop"
            ));
            // Before the bridges are trusted.
            assert!(
                drop < chain
                    .find("iifname { \"br-0123456789ab\", \"docker0\" } accept")
                    .unwrap()
            );
            // The build network: the registry port, nothing else.
            let push = chain
                .find("iifname { \"br-bbbbbbbbbbbb\" } ct original ip daddr 10.213.128.0/17 meta l4proto tcp ct original proto-dst { 8447 } accept")
                .unwrap();
            assert!(
                push < chain
                    .find(
                        "iifname { \"br-bbbbbbbbbbbb\" } ct original ip daddr 10.213.128.0/17 drop"
                    )
                    .unwrap()
            );
        }
        assert!(forward.contains("iifname { \"br-0123456789ab\" } oifname \"kubeify0\" drop"));
        assert!(!input.contains("oifname"));
        assert!(!t.contains("bad"));
        // ufw / firewalld: the same drops in the Kubeify table's input chain.
        let f = p.nft_forward_table();
        assert!(f.contains("type filter hook input priority filter - 5; policy accept;"));
        assert!(
            f.contains("iifname { \"br-0123456789ab\" } ct original ip daddr 10.213.128.0/17 drop")
        );
        // Without a mesh there is nothing to guard.
        let mut none = policy();
        none.workload_bridges = ["br-0123456789ab".to_owned()].into();
        let none = none.normalized();
        assert!(!none.nft_forward_table().contains("chain input"));
        assert_eq!(
            network_of("10.213.128.2/17").as_deref(),
            Some("10.213.128.0/17")
        );
        assert_eq!(network_of("fd00::5/64").as_deref(), Some("fd00::/64"));
        assert_eq!(network_of("10.0.0.1"), None);
    }

    /// DS F8: containers and pods never reach cloud metadata (forward
    /// chain, every backend), before the bridges are trusted.
    #[test]
    fn containers_and_pods_never_reach_metadata() {
        let mut p = policy();
        p.cluster_bridges = ["cni0".to_owned(), "flannel.1".to_owned()].into();
        let p = p.normalized();
        for table in [p.nft_table(), p.nft_forward_table()] {
            let forward = &table[table.find("chain forward").unwrap()..];
            let set = "{ \"br-0123456789ab\", \"cni0\", \"docker0\", \"flannel.1\" }";
            let imds = forward
                .find(&format!("iifname {set} ip daddr 169.254.0.0/16 drop"))
                .unwrap_or_else(|| panic!("{forward}"));
            for rule in [
                format!("iifname {set} ip daddr 100.100.100.200 drop"),
                format!("iifname {set} ip6 daddr fd00:ec2::254 drop"),
                format!("iifname {set} ip6 daddr fd20:ce::/48 drop"),
                format!(
                    "iifname {set} ip daddr 168.63.129.16 meta l4proto {{ tcp, udp }} th dport != 53 drop"
                ),
            ] {
                assert!(forward.contains(&rule), "{rule}\n{forward}");
            }
            assert!(imds < forward.find(&format!("iifname {set} accept")).unwrap());
        }
    }

    #[test]
    fn docker_bridge_names() {
        let none = std::collections::HashMap::new();
        assert_eq!(
            docker_bridge_name("0123456789AB0123456789ab", &none).as_deref(),
            Some("br-0123456789ab")
        );
        assert_eq!(docker_bridge_name("short", &none), None);
        assert_eq!(docker_bridge_name("zzzzzzzzzzzzzz", &none), None);
        let named: std::collections::HashMap<String, String> =
            [(BRIDGE_NAME_OPTION.to_owned(), "docker0".to_owned())].into();
        assert_eq!(docker_bridge_name("x", &named).as_deref(), Some("docker0"));
        let bad: std::collections::HashMap<String, String> =
            [(BRIDGE_NAME_OPTION.to_owned(), "br\"; drop".to_owned())].into();
        assert_eq!(docker_bridge_name("0123456789ab", &bad), None);
        // Unsafe names are dropped; docker0 is the fallback.
        let p = Policy {
            bridges: ["br-lan\"".to_owned()].into(),
            ..Policy::default()
        }
        .normalized();
        assert_eq!(p.bridges, ["docker0".to_owned()].into());
    }

    /// Phase 6: pods (k3s's CNI interfaces) are trusted like containers,
    /// reach the mesh only on the API server and kubelet ports, and their
    /// DNATed service traffic is not taken for a Docker-published port.
    #[test]
    fn k3s_pod_interfaces_reach_the_mesh_only_on_cluster_ports() {
        let mut p = policy();
        p.mesh.overlay = vec!["10.213.128.0/17".into()];
        p.cluster_bridges = [
            "cni0".to_owned(),
            "flannel.1".to_owned(),
            "bad\"".to_owned(),
        ]
        .into();
        p.cluster_mesh_ports = [6443, 10250].into();
        let p = p.normalized();
        assert!(p.bridges.contains("cni0") && p.bridges.contains("flannel.1"));
        assert!(!p.cluster_bridges.contains("bad\""));
        let t = p.nft_table();
        let allow = "iifname { \"cni0\", \"flannel.1\" } ct original ip daddr 10.213.128.0/17 meta l4proto tcp ct original proto-dst { 6443, 10250 } accept";
        let deny = "iifname { \"cni0\", \"flannel.1\" } ct original ip daddr 10.213.128.0/17 drop";
        let trust = "accept comment \"kubeify: from containers\"";
        for chain in ["chain input", "chain forward"] {
            let body = &t[t.find(chain).unwrap()..];
            let a = body.find(allow).unwrap_or_else(|| panic!("{chain}: {t}"));
            let d = body.find(deny).unwrap_or_else(|| panic!("{chain}: {t}"));
            assert!(a < d, "allow before drop in {chain}");
            if chain == "chain forward" {
                let tr = body.find(trust).unwrap();
                let dnat = body.find("ct status dnat counter drop").unwrap();
                assert!(
                    d < tr && tr < dnat,
                    "guard, then trust, then the DNAT drop: {body}"
                );
            }
        }
        // ufw/firewalld: the forward table carries the same guard.
        assert!(p.nft_forward_table().contains(deny));
    }

    /// Security review: on a k3s node, pods and Kubeify's Docker
    /// workloads (and builds) never open connections to each other (Docker
    /// before 28 routes to unpublished container addresses), except
    /// DNATed ones to public ports; the Docker side never reaches the
    /// cluster's Service network (`10.43.0.1:443` is DNATed to the API
    /// server on the mesh, past the mesh guard). All before the bridges
    /// are trusted, on every backend.
    #[test]
    fn pods_and_docker_workloads_never_meet() {
        let mut p = policy();
        p.mesh.overlay = vec!["10.213.128.0/17".into()];
        p.workload_bridges = ["br-0123456789ab".to_owned()].into();
        p.build_bridges = ["br-bbbbbbbbbbbb".to_owned()].into();
        p.cluster_bridges = ["cni0".to_owned(), "flannel.1".to_owned()].into();
        p.cluster_mesh_ports = [6443, 10250].into();
        p.public_udp = [31053].into();
        p.cluster_service_cidrs = [
            "10.43.0.0/16".to_owned(),
            "fd00:43::/112".to_owned(),
            "bad".to_owned(),
        ]
        .into();
        let p = p.normalized();
        assert!(!p.cluster_service_cidrs.contains("bad"));
        let docker = "{ \"br-0123456789ab\", \"br-bbbbbbbbbbbb\" }";
        let pods = "{ \"cni0\", \"flannel.1\" }";
        let svc4 = format!("iifname {docker} ct original ip daddr 10.43.0.0/16 drop");
        let svc6 = format!("iifname {docker} ct original ip6 daddr fd00:43::/112 drop");
        for table in [p.nft_table(), p.nft_forward_table()] {
            let input = &table[table
                .find("chain input")
                .unwrap_or_else(|| panic!("{table}"))
                ..table.find("chain forward").unwrap()];
            let forward = &table[table.find("chain forward").unwrap()..];
            // The Service network, in input (a local API server) and
            // forward.
            for chain in [input, forward] {
                assert!(chain.contains(&svc4), "{chain}");
                assert!(chain.contains(&svc6), "{chain}");
            }
            assert!(!input.contains("oifname"), "{input}");
            let trust = forward
                .find("accept comment \"kubeify: from containers\"")
                .unwrap();
            for (from, to, what) in [
                (docker, pods, "workloads never reach pods"),
                (pods, docker, "pods never reach workloads"),
            ] {
                let tcp = forward
                    .find(&format!(
                        "iifname {from} oifname {to} ct status dnat meta l4proto tcp ct original proto-dst {{ 80, 443, 8443 }} accept"
                    ))
                    .unwrap_or_else(|| panic!("{forward}"));
                assert!(forward.contains(&format!(
                    "iifname {from} oifname {to} ct status dnat meta l4proto udp ct original proto-dst {{ 31053 }} accept"
                )));
                let drop = forward
                    .find(&format!(
                        "iifname {from} oifname {to} drop comment \"kubeify: {what}\""
                    ))
                    .unwrap_or_else(|| panic!("{forward}"));
                assert!(tcp < drop && drop < trust, "{forward}");
            }
            // The Service drop comes before the public-port exception
            // (ClusterIP:80 is DNATed with a public original port).
            assert!(forward.find(&svc4).unwrap() < forward.find("ct status dnat meta").unwrap());
            // Established connections still pass first.
            assert!(
                forward.find("ct state established,related accept").unwrap()
                    < forward.find(&svc4).unwrap()
            );
        }
        // Without k3s nothing changes for Docker-only hosts.
        let mut plain = policy();
        plain.workload_bridges = ["br-0123456789ab".to_owned()].into();
        let t = plain.normalized().nft_table();
        assert!(
            !t.contains("Services") && !t.contains("never reach pods"),
            "{t}"
        );
        // A k3s node without Kubeify workloads: no Docker-side rules.
        let mut pods_only = policy();
        pods_only.cluster_bridges = ["cni0".to_owned()].into();
        pods_only.cluster_service_cidrs = ["10.43.0.0/16".to_owned()].into();
        let t = pods_only.normalized().nft_table();
        assert!(
            !t.contains("10.43.0.0/16") && !t.contains("never reach"),
            "{t}"
        );
    }

    #[test]
    fn open_wireguard_port_is_rate_limited() {
        let mut p = policy();
        p.mesh.wg_open = true;
        p.mesh.wg_sources.clear();
        let t = p.nft_table();
        assert!(t.contains(&format!("udp dport 51820 limit rate {WG_OPEN_RATE} accept")));
        assert!(!t.contains("elements"));
        let u = p.ufw_rules();
        assert!(u.iter().any(|r| r[0] == "limit" && r[1] == "51820/udp"));
    }

    #[test]
    fn ssh_is_never_empty_and_names_are_safe() {
        let p = Policy {
            mesh: MeshInputs {
                interface: Some("bad\"name".into()),
                ..MeshInputs::default()
            },
            ..Policy::default()
        }
        .normalized();
        assert_eq!(p.ssh_ports, [22].into());
        assert!(p.mesh.interface.is_none());
        let t = p.nft_table();
        assert!(!t.contains("wg_peers"));
        assert!(!t.contains("bad"));
    }

    #[test]
    fn ufw_and_firewalld_rules() {
        let p = policy();
        let u = p.ufw_rules();
        assert!(u.contains(&vec![
            "allow".to_owned(),
            "2222/tcp".to_owned(),
            "comment".to_owned(),
            "kubeify: ssh".to_owned()
        ]));
        assert!(
            u.iter()
                .any(|r| r.join(" ") == "allow in on kubeify0 comment kubeify: mesh")
        );
        assert!(u.iter().any(|r| {
            r.join(" ")
                .starts_with("allow proto udp from 203.0.113.5 to any port 51820")
        }));
        let f = p.firewalld_rules();
        assert!(f.contains(&vec!["--add-port=443/tcp".to_owned()]));
        assert!(f.contains(&vec![
            "--zone=trusted".to_owned(),
            "--add-interface=kubeify0".to_owned()
        ]));
        assert!(
            f.iter()
                .any(|r| r[0].contains("source address=\"2a01:4f8::5\"")
                    && r[0].contains("family=\"ipv6\""))
        );
        let d = p.describe(Backend::Ufw);
        assert!(d.contains("ufw allow 22/tcp comment 'kubeify: ssh'"));
        assert!(d.contains("chain forward"));
        assert!(!d.contains("chain input"));
        assert!(
            p.describe(Backend::Firewalld)
                .contains("firewall-cmd --reload")
        );
    }

    #[test]
    fn ufw_default_policy_parsing() {
        let v = "Status: active\nLogging: on (low)\nDefault: allow (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n";
        assert_eq!(ufw_default_incoming(v).as_deref(), Some("allow"));
        let v = "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n";
        assert_eq!(ufw_default_incoming(v).as_deref(), Some("deny"));
        assert_eq!(ufw_default_incoming("Status: inactive\n"), None);
    }

    #[test]
    fn ssh_port_detection() {
        assert_eq!(
            ssh_ports_from_sshd_t("port 22\nport 2222\naddressfamily any\n"),
            [22, 2222].into()
        );
        assert_eq!(
            ssh_ports_from_config(
                "# Port 99\nPort 2200 # custom\n  port 2201\nListenAddress 0.0.0.0:2202\nListenAddress [::1]\n"
            ),
            [2200, 2201, 2202].into()
        );
        let ss = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
                  LISTEN 0 128 [::]:2222 [::]:* users:((\"sshd\",pid=1,fd=4))\n\
                  LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=2,fd=5))\n";
        assert_eq!(ssh_ports_from_ss(ss), [22, 2222].into());
        assert_eq!(
            ssh_port_from_connection("198.51.100.9 51122 203.0.113.7 2222"),
            Some(2222)
        );
        assert_eq!(ssh_port_from_connection("garbage"), None);
        // Socket-activated sshd (ssh.socket / sshd.socket).
        assert_eq!(
            ssh_ports_from_socket_listen(
                "[::]:2200 (Stream)\n0.0.0.0:22 (Stream)\n/run/x (Datagram)\n"
            ),
            [22, 2200].into()
        );
        assert_eq!(
            ssh_ports_from_socket_unit(
                "[Socket]\nListenStream=\nListenStream=2201\nListenStream = 0.0.0.0:2202\n\
                 ListenStream=[::]:2203\nListenStream=/run/ssh.sock\nAccept=no\n"
            ),
            [2201, 2202, 2203].into()
        );
    }

    fn cloudflare_policy() -> Policy {
        use kubeify_core::routing::cloudflare_ips::{CLOUDFLARE_IPV4, CLOUDFLARE_IPV6};
        let mut p = policy();
        p.mesh.overlay = vec!["10.213.128.0/17".into()];
        p.workload_bridges = ["br-0123456789ab".to_owned()].into();
        p.origin_only = Some(OriginOnly {
            tcp: [80, 443].into(),
            v4: CLOUDFLARE_IPV4.iter().map(|c| (*c).to_owned()).collect(),
            v6: CLOUDFLARE_IPV6.iter().map(|c| (*c).to_owned()).collect(),
        });
        p.normalized()
    }

    /// Cloudflare only (n77), nftables: 80/443 leave the "public" set and
    /// are accepted from Cloudflare's ranges only, in `input` and for
    /// Docker-published connections in `forward` (the edge's ports are
    /// DNATed); SSH, the mesh, the bootstrap port and containers are
    /// accepted as before, ahead of the restriction.
    #[test]
    fn cloudflare_only_restricts_the_web_ports_with_nftables() {
        let p = cloudflare_policy();
        let t = p.nft_table();
        assert!(t.contains("\tset cloudflare4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n"));
        assert!(t.contains("\t\telements = { 103.21.244.0/22, "));
        assert!(t.contains("\tset cloudflare6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n"));
        assert!(t.contains("2400:cb00::/32"));
        let input = &t[t.find("chain input").unwrap()..t.find("chain forward").unwrap()];
        let forward = &t[t.find("chain forward").unwrap()..];
        // Everyone: SSH and the bootstrap port; Cloudflare: 80 and 443.
        assert!(input.contains("tcp dport { 22, 2222 } accept comment \"kubeify: ssh\""));
        assert!(input.contains("tcp dport { 8443 } accept comment \"kubeify: public\""));
        assert!(input.contains(
            "tcp dport { 80, 443 } ip saddr @cloudflare4 accept comment \"kubeify: web from Cloudflare only\""
        ));
        assert!(input.contains("tcp dport { 80, 443 } ip6 saddr @cloudflare6 accept"));
        assert!(!input.contains("tcp dport { 80, 443, 8443 } accept"));
        assert!(forward.contains(
            "ct status dnat meta l4proto tcp ct original proto-dst { 8443 } accept comment \"kubeify: public ports\""
        ));
        assert!(forward.contains(
            "ct status dnat meta l4proto tcp ct original proto-dst { 80, 443 } ip saddr @cloudflare4 accept"
        ));
        assert!(forward.contains(
            "ct status dnat meta l4proto tcp ct original proto-dst { 80, 443 } ip6 saddr @cloudflare6 accept"
        ));
        // Peers' edges (mesh) and local containers come first; the drop of
        // other DNATed connections last.
        for chain in [input, forward] {
            let cf = chain.find("@cloudflare4").unwrap();
            assert!(chain.find("iifname \"kubeify0\" accept").unwrap() < cf);
            assert!(chain.find("\"docker0\" } accept").unwrap() < cf);
            assert!(chain.find("ssh").is_none_or(|i| i < cf));
        }
        assert!(
            forward.find("@cloudflare6").unwrap()
                < forward.find("ct status dnat counter drop").unwrap()
        );
        // The workloads' mesh guard is untouched.
        assert!(input.contains("ct original ip daddr 10.213.128.0/17 drop"));
        // ufw / firewalld: the forward table declares the sets it uses.
        let ft = p.nft_forward_table();
        assert!(ft.contains("set cloudflare4") && ft.contains("set cloudflare6"));
        assert!(ft.contains("proto-dst { 80, 443 } ip saddr @cloudflare4 accept"));
        assert!(ft.contains("proto-dst { 8443 } accept"));
        // Without the restriction nothing changes.
        let open = policy().nft_table();
        assert!(!open.contains("cloudflare"));
        assert!(open.contains("tcp dport { 80, 443, 8443 } accept comment \"kubeify: public\""));
    }

    #[test]
    fn cloudflare_only_with_ufw_and_firewalld() {
        let p = cloudflare_policy();
        let ufw: Vec<String> = p.ufw_rules().iter().map(|r| r.join(" ")).collect();
        assert!(ufw.contains(&"allow 8443/tcp comment kubeify: public".to_owned()));
        assert!(ufw.contains(&"allow 22/tcp comment kubeify: ssh".to_owned()));
        for port in ["80", "443"] {
            assert!(!ufw.contains(&format!("allow {port}/tcp comment kubeify: public")));
            for src in ["173.245.48.0/20", "2a06:98c0::/29"] {
                let want = format!(
                    "allow proto tcp from {src} to any port {port} comment kubeify: web from Cloudflare only"
                );
                assert!(ufw.contains(&want), "{want}");
            }
        }
        assert_eq!(
            ufw.iter().filter(|r| r.contains("Cloudflare")).count(),
            2 * (kubeify_core::routing::cloudflare_ips::CLOUDFLARE_IPV4.len()
                + kubeify_core::routing::cloudflare_ips::CLOUDFLARE_IPV6.len())
        );
        let fw: Vec<String> = p.firewalld_rules().iter().map(|r| r.join(" ")).collect();
        assert!(fw.contains(&"--add-port=8443/tcp".to_owned()));
        assert!(!fw.contains(&"--add-port=80/tcp".to_owned()));
        assert!(!fw.contains(&"--add-port=443/tcp".to_owned()));
        assert!(fw.contains(
            &"--add-rich-rule=rule family=\"ipv4\" source address=\"104.16.0.0/13\" port port=\"443\" protocol=\"tcp\" accept"
                .to_owned()
        ));
        assert!(fw.contains(
            &"--add-rich-rule=rule family=\"ipv6\" source address=\"2606:4700::/32\" port port=\"80\" protocol=\"tcp\" accept"
                .to_owned()
        ));
        // Both describe the shared forward table with the restriction.
        for b in [Backend::Ufw, Backend::Firewalld] {
            assert!(
                p.describe(b).contains("ip saddr @cloudflare4 accept"),
                "{b:?}"
            );
        }
    }

    /// The restriction can never lock anyone out by accident: SSH ports and
    /// ports that are not public are never restricted, bad or special-use
    /// ranges are dropped, and without ranges of both families nothing is
    /// restricted at all.
    #[test]
    fn cloudflare_only_never_restricts_ssh_or_trusts_private_ranges() {
        let mut p = policy();
        p.ssh_ports = [22, 443].into();
        p.origin_only = Some(OriginOnly {
            tcp: [80, 443, 9999].into(),
            v4: vec![
                "173.245.48.0/20".into(),
                "10.0.0.0/8".into(),
                "0.0.0.0/0".into(),
                "bad".into(),
                "173.245.48.0/20".into(),
            ],
            v6: vec!["2400:cb00::/32".into(), "fd00::/8".into(), "::/0".into()],
        });
        let p = p.normalized();
        let o = p.origin_only.clone().unwrap();
        assert_eq!(
            o.tcp,
            BTreeSet::from([80]),
            "SSH (443 here) and non-public 9999 stay out"
        );
        assert_eq!(o.v4, ["173.245.48.0/20"]);
        assert_eq!(o.v6, ["2400:cb00::/32"]);
        let t = p.nft_table();
        assert!(t.contains("tcp dport { 22, 443 } accept comment \"kubeify: ssh\""));
        assert!(!t.contains("10.0.0.0/8") && !t.contains("0.0.0.0/0"));
        for (v4, v6) in [
            (vec![], vec!["2400:cb00::/32".to_owned()]),
            (vec!["173.245.48.0/20".to_owned()], vec![]),
            (
                vec!["10.0.0.0/8".to_owned()],
                vec!["2400:cb00::/32".to_owned()],
            ),
        ] {
            let mut q = policy();
            q.origin_only = Some(OriginOnly {
                tcp: [80, 443].into(),
                v4,
                v6,
            });
            let q = q.normalized();
            assert!(q.origin_only.is_none());
            assert!(q.nft_table().contains("tcp dport { 80, 443, 8443 } accept"));
        }
        let mut q = policy();
        q.origin_only = Some(OriginOnly {
            tcp: [9999].into(),
            ..o
        });
        assert!(
            q.normalized().origin_only.is_none(),
            "nothing public to restrict"
        );
    }
}
