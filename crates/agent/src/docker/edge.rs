//! The per-server edge router: `kubeify-edge`, a Kubeify-managed Traefik
//! that owns every published host port on the server and, since Phase 5,
//! the HTTP(S) entrypoints for domains.
//!
//! ```text
//!   client ─▶ host:20000 ─▶ kubeify-edge (entrypoint p20000tcp)
//!                              └─ TCP/UDP router ─▶ service: replicas "<container>:<port>"
//!   client ─▶ host:80/443 ─▶ kubeify-edge (web / websecure)
//!                              └─ HTTP routers (domains, middlewares) ─▶ service: replicas
//!   control-plane host: client ─▶ :443 installer Traefik ─(SNI passthrough, PROXY v2)─▶ edge:443
//!                              (file provider; the edge joins each environment network)
//! ```
//!
//! Replicas never publish host ports themselves, so any number of them (and
//! the old and new generation during a rollout) can serve one published
//! port or domain; switching traffic is a dynamic configuration change that
//! Traefik applies without dropping the listener. The agent confirms every
//! change through Traefik's API (bound to the container's loopback only)
//! before a rollout continues.
//!
//! State under `<state>/edge/`:
//! - `routes/<key>.json`: per resource (or compose service) the published
//!   ports, its network and the replicas receiving traffic;
//! - `routing.json` (0600): the server's HTTP routing from the control plane
//!   ([`ServerRouting`], `EdgeApplyRouting`);
//! - `published.json`: the host ports the running edge publishes (the host
//!   firewall opens them);
//! - `certs/`: certificates (owned by [`crate::tls_store`]).
//!
//! Dynamic configuration (never restarts Traefik): one file per route key
//! (TCP/UDP routers and services, HTTP services) and `kubeify-routing.yml`
//! (HTTP routers and middlewares). Static configuration (entrypoints) is
//! derived from the published ports and whether HTTP routing is enabled;
//! only a change of *that* recreates the container. The replacement is
//! created, configured and attached to its networks first and swapped in
//! afterwards, so the interruption is the old container's stop plus the
//! new one's start (≈1 s). A change never leaves the edge down: host ports
//! that are new to it are test-bound first (a port another program holds
//! fails that change with `host_port_in_use` before anything is touched),
//! and if the new edge does not start, the previous state is restored and
//! the edge recreated with it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use kubeify_core::deploy::naming;
use kubeify_core::routing::model::{
    AcmeTarget, MESH_WEB_PORT, MESH_WEBSECURE_PORT, TAIL_WEB_PORT, TAIL_WEBSECURE_PORT, Upstream,
};
use kubeify_core::routing::{ServerRouting, traefik as render};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{RuntimeError, connect, exec};

/// Where Traefik reads dynamic configuration inside the edge container.
pub const DYNAMIC_DIR: &str = "/etc/kubeify-edge/dynamic";
/// Traefik's API/ping entrypoint (container loopback only).
pub const API_ADDR: &str = "127.0.0.1:9180";
/// Label recording the static layout the edge was created with.
pub const LABEL_PORTS: &str = "kubeify.edge.ports";
/// Routing file (routers and middlewares) in the edge.
pub const ROUTING_FILE: &str = "kubeify-routing.yml";
/// Routing file Kubeify writes into the control-plane Traefik.
pub const CP_ROUTING_FILE: &str = "kubeify-routing.yml";
/// Container name used while a replacement edge is prepared.
pub const NEXT_CONTAINER: &str = "kubeify-edge-next";
/// `web`/`websecure` ports inside the container.
pub const WEB_PORT: u16 = 80;
/// See [`WEB_PORT`].
pub const WEBSECURE_PORT: u16 = 443;
/// The installer Traefik's `websecure` container port (it runs unprivileged)
/// when its static configuration does not say otherwise.
pub const CP_WEBSECURE_PORT: u16 = 8440;

/// Serializes every change to the edge (rollouts of different resources,
/// routing updates): each one reads and writes the shared state.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One published port of a resource.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Route {
    /// Host port.
    pub host_port: u16,
    /// `tcp` or `udp`.
    pub protocol: String,
    /// Container port.
    pub container_port: u16,
}

/// A resource's routes and the replicas currently receiving traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRoutes {
    /// Route key (resource ID, or `<resource>_<service>` for compose).
    pub resource_id: String,
    /// Environment network the replicas (and the edge) share.
    pub network: String,
    /// Published ports.
    pub ports: Vec<Route>,
    /// Replica container names receiving traffic.
    pub backends: Vec<String>,
}

fn entrypoint(host_port: u16, protocol: &str) -> String {
    format!("p{host_port}{protocol}")
}

fn service_name(resource: &str, r: &Route) -> String {
    format!(
        "s-{}-{}{}",
        resource.replace('-', ""),
        r.host_port,
        r.protocol
    )
}

/// Traefik dynamic configuration for one resource's published ports
/// (empty without backends, which removes its routers).
#[must_use]
pub fn dynamic_config(r: &ResourceRoutes) -> Value {
    if r.backends.is_empty() || r.ports.is_empty() {
        return json!({});
    }
    let mut tcp_routers = serde_json::Map::new();
    let mut tcp_services = serde_json::Map::new();
    let mut udp_routers = serde_json::Map::new();
    let mut udp_services = serde_json::Map::new();
    for p in &r.ports {
        let svc = service_name(&r.resource_id, p);
        let router = format!("r{}", &svc[1..]);
        let servers: Vec<Value> = r
            .backends
            .iter()
            .map(|b| json!({"address": format!("{b}:{}", p.container_port)}))
            .collect();
        if p.protocol == "udp" {
            udp_routers.insert(
                router,
                json!({"entryPoints": [entrypoint(p.host_port, "udp")], "service": svc}),
            );
            udp_services.insert(svc, json!({"loadBalancer": {"servers": servers}}));
        } else {
            tcp_routers.insert(
                router,
                json!({"entryPoints": [entrypoint(p.host_port, "tcp")],
                       "rule": "HostSNI(`*`)", "service": svc}),
            );
            tcp_services.insert(svc, json!({"loadBalancer": {"servers": servers}}));
        }
    }
    let mut out = serde_json::Map::new();
    if !tcp_routers.is_empty() {
        out.insert(
            "tcp".into(),
            json!({"routers": tcp_routers, "services": tcp_services}),
        );
    }
    if !udp_routers.is_empty() {
        out.insert(
            "udp".into(),
            json!({"routers": udp_routers, "services": udp_services}),
        );
    }
    Value::Object(out)
}

/// The full dynamic file of one route key: published ports plus the HTTP
/// services its domains need (`http_ports`: container port and backend
/// options).
#[must_use]
pub fn key_config(r: &ResourceRoutes, http_ports: &[(u16, Upstream)]) -> Value {
    let mut v = dynamic_config(r);
    if !http_ports.is_empty() {
        v["http"] = json!({
            "services": render::http_services(&r.resource_id, http_ports, &r.backends)
        });
    }
    v
}

/// Every published port across resources.
#[must_use]
pub fn published(all: &[ResourceRoutes]) -> BTreeSet<(u16, String)> {
    all.iter()
        .flat_map(|r| r.ports.iter().map(|p| (p.host_port, p.protocol.clone())))
        .collect()
}

fn ports_label(ports: &BTreeSet<(u16, String)>) -> String {
    ports
        .iter()
        .map(|(p, proto)| format!("{p}/{proto}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The edge's static configuration: what only a new container can change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// Raw published ports (TCP/UDP passthrough).
    pub raw: BTreeSet<(u16, String)>,
    /// `web`/`websecure` entrypoints exist.
    pub http: bool,
    /// Host port of `web` (published when `http`).
    pub web: u16,
    /// Host port of `websecure`; `None` when the installer's Traefik owns
    /// it (front door) — then it is reached over the stack network only.
    pub websecure: Option<u16>,
    /// PROXY protocol is trusted on `websecure` from this CIDR (front door).
    pub trusted_proxy: Option<String>,
    /// Mesh entrypoints `meshweb`/`meshsecure` (route from any server,
    /// decision n60), published on this mesh address only.
    pub mesh: Option<MeshLayout>,
    /// Cloudflare's ranges (decision n77): `web`, `websecure` and
    /// `meshsecure` trust `X-Forwarded-*` from these. Empty: from nobody.
    pub cloudflare: Vec<String>,
    /// Tailscale entrypoints `tailweb`/`tailsecure` (decision n94),
    /// published on the host's `127.0.0.1` only.
    pub tail: Option<TailLayout>,
}

/// The edge's Tailscale entrypoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailLayout {
    /// Sources whose PROXY protocol header is believed (`/32`s): the
    /// addresses connections made on the host itself arrive from, i.e. the
    /// gateways of the edge's Docker networks. Never a container's.
    pub trusted: Vec<String>,
}

/// The edge's mesh entrypoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshLayout {
    /// The server's mesh address (the host ports bind to it only).
    pub address: std::net::IpAddr,
    /// Peers' ranges: PROXY protocol (`meshsecure`) and `X-Forwarded-*`
    /// (`meshweb`) are trusted from these only.
    pub trusted: Vec<String>,
}

impl Layout {
    /// Whether an edge container is needed at all.
    #[must_use]
    pub fn needed(&self) -> bool {
        !self.raw.is_empty() || self.http
    }

    /// The container label. Without HTTP it equals the Phase 3 format, so
    /// upgrading the agent does not recreate an existing edge.
    #[must_use]
    pub fn label(&self) -> String {
        let mut l = ports_label(&self.raw);
        if self.http {
            l.push_str(&format!(
                ";web={};websecure={};proxy={}",
                self.web,
                self.websecure
                    .map_or_else(|| "front".to_owned(), |p| p.to_string()),
                self.trusted_proxy.as_deref().unwrap_or("")
            ));
            // Only with a mesh section: edges without one keep their label
            // (no recreation on upgrade).
            if let Some(m) = &self.mesh {
                l.push_str(&format!(
                    ";mesh={};trust={}",
                    m.address,
                    m.trusted.join(",")
                ));
            }
            // Only behind Cloudflare (no recreation otherwise); a digest
            // keeps the label short.
            if !self.cloudflare.is_empty() {
                use sha2::Digest as _;
                let d = sha2::Sha256::digest(self.cloudflare.join(",").as_bytes());
                let tag: String = d.iter().take(8).map(|b| format!("{b:02x}")).collect();
                l.push_str(&format!(";cf={tag}"));
            }
            // Only with Tailscale-only domains (no recreation otherwise).
            if let Some(t) = &self.tail {
                l.push_str(&format!(";tail={}", t.trusted.join(",")));
            }
        }
        l
    }

    /// Host ports of the edge's own `web`/`websecure` entrypoints (what a
    /// Cloudflare-only firewall restricts). Not 443 on a control-plane host
    /// whose installer Traefik owns it (the join endpoint shares it).
    #[must_use]
    pub fn web_ports(&self) -> BTreeSet<u16> {
        if !self.http {
            return BTreeSet::new();
        }
        std::iter::once(self.web).chain(self.websecure).collect()
    }

    /// The mesh entrypoints when HTTP is served.
    #[must_use]
    pub fn mesh(&self) -> Option<&MeshLayout> {
        self.mesh.as_ref().filter(|_| self.http)
    }

    /// The Tailscale entrypoints when HTTP is served.
    #[must_use]
    pub fn tail(&self) -> Option<&TailLayout> {
        self.tail.as_ref().filter(|_| self.http)
    }

    /// Host ports the container publishes to the network. Not the mesh or
    /// Tailscale entrypoints: they bind to one address each, and the
    /// firewall must never open them.
    #[must_use]
    pub fn host_ports(&self) -> BTreeSet<(u16, String)> {
        let mut out = self.raw.clone();
        if self.http {
            out.insert((self.web, "tcp".into()));
            if let Some(p) = self.websecure {
                out.insert((p, "tcp".into()));
            }
        }
        out
    }
}

/// Traefik's command line for a layout.
#[must_use]
pub fn traefik_args(layout: &Layout) -> Vec<String> {
    let mut args = vec![
        format!("--entrypoints.traefik.address={API_ADDR}"),
        "--api=true".to_owned(),
        "--api.insecure=true".to_owned(),
        "--ping=true".to_owned(),
        "--ping.entrypoint=traefik".to_owned(),
        format!("--providers.file.directory={DYNAMIC_DIR}"),
        "--providers.file.watch=true".to_owned(),
        "--log.level=ERROR".to_owned(),
        "--global.checknewversion=false".to_owned(),
        "--global.sendanonymoususage=false".to_owned(),
    ];
    for (port, proto) in &layout.raw {
        args.push(format!(
            "--entrypoints.{}.address=:{port}/{proto}",
            entrypoint(*port, proto)
        ));
    }
    if layout.http {
        args.push(format!("--entrypoints.web.address=:{WEB_PORT}"));
        args.push(format!("--entrypoints.websecure.address=:{WEBSECURE_PORT}"));
        // Requests finish when the edge is replaced.
        args.push("--entrypoints.web.transport.lifecycle.gracetimeout=10s".to_owned());
        args.push("--entrypoints.websecure.transport.lifecycle.gracetimeout=10s".to_owned());
        if let Some(cidr) = &layout.trusted_proxy {
            args.push(format!(
                "--entrypoints.websecure.proxyprotocol.trustedips={cidr}"
            ));
        }
        // Behind Cloudflare (n77): its `X-Forwarded-For` is kept, nobody
        // else's (the routers split requests by source, see
        // `kubeify_core::routing::traefik`). On a front-door host the
        // installer's Traefik passes the original address on with PROXY
        // protocol, so Traefik checks Cloudflare's address there too.
        if !layout.cloudflare.is_empty() {
            let cf = layout.cloudflare.join(",");
            for ep in ["web", "websecure"] {
                args.push(format!(
                    "--entrypoints.{ep}.forwardedheaders.trustedips={cf}"
                ));
            }
        }
    }
    if let Some(m) = layout.mesh() {
        // Peers' edges only (the host ports bind to the mesh address):
        // `meshsecure` takes the client address from PROXY protocol v2,
        // `meshweb` from `X-Forwarded-*`, each trusted from the mesh's
        // ranges only, never from the public interface.
        let trusted = m.trusted.join(",");
        args.push(format!(
            "--entrypoints.{}.address=:{MESH_WEB_PORT}",
            render::MESH_WEB
        ));
        args.push(format!(
            "--entrypoints.{}.address=:{MESH_WEBSECURE_PORT}",
            render::MESH_WEBSECURE
        ));
        for ep in [render::MESH_WEB, render::MESH_WEBSECURE] {
            args.push(format!(
                "--entrypoints.{ep}.transport.lifecycle.gracetimeout=10s"
            ));
        }
        if !trusted.is_empty() {
            args.push(format!(
                "--entrypoints.{}.forwardedheaders.trustedips={trusted}",
                render::MESH_WEB
            ));
            args.push(format!(
                "--entrypoints.{}.proxyprotocol.trustedips={trusted}",
                render::MESH_WEBSECURE
            ));
        }
        // `meshsecure` sees the original client through PROXY protocol: a
        // TLS name passed through from a peer was perhaps sent by
        // Cloudflare (n77).
        if !layout.cloudflare.is_empty() {
            args.push(format!(
                "--entrypoints.{}.forwardedheaders.trustedips={}",
                render::MESH_WEBSECURE,
                layout.cloudflare.join(",")
            ));
        }
    }
    if let Some(t) = layout.tail() {
        // What `tailscale serve` on this host forwards (n94), each
        // connection with the device's address in a PROXY protocol header.
        // The header is believed only from the host itself: a container
        // next to the edge that sends one keeps its own address.
        // `X-Forwarded-*` is believed from nobody.
        for (ep, port) in [
            (render::TAIL_WEB, TAIL_WEB_PORT),
            (render::TAIL_WEBSECURE, TAIL_WEBSECURE_PORT),
        ] {
            args.push(format!("--entrypoints.{ep}.address=:{port}"));
            args.push(format!(
                "--entrypoints.{ep}.transport.lifecycle.gracetimeout=10s"
            ));
            if !t.trusted.is_empty() {
                args.push(format!(
                    "--entrypoints.{ep}.proxyprotocol.trustedips={}",
                    t.trusted.join(",")
                ));
            }
        }
    }
    args
}

/// A minimal ustar archive of regular files (for Docker's archive API).
#[must_use]
pub fn tar(files: &[(String, Vec<u8>, u32)]) -> Vec<u8> {
    fn octal(buf: &mut [u8], v: u64) {
        let n = buf.len() - 1;
        let s = format!("{v:0n$o}");
        let b = s.as_bytes();
        let start = b.len().saturating_sub(n);
        buf[..n].copy_from_slice(&b[start..]);
        buf[n] = 0;
    }
    let mut out = Vec::new();
    for (path, data, mode) in files {
        let mut h = [0_u8; 512];
        let name = path.trim_start_matches('/').as_bytes();
        // ustar: names over 100 bytes split at a '/' into prefix (≤ 155)
        // and name (≤ 100).
        let split =
            (0..name.len()).find(|&i| name[i] == b'/' && name.len() - i - 1 <= 100 && i <= 155);
        let (prefix, name) = match split {
            Some(i) if name.len() > 100 => (&name[..i], &name[i + 1..]),
            _ => (&[][..], name),
        };
        h[..name.len().min(100)].copy_from_slice(&name[..name.len().min(100)]);
        octal(&mut h[100..108], u64::from(*mode));
        octal(&mut h[108..116], 0);
        octal(&mut h[116..124], 0);
        octal(&mut h[124..136], data.len() as u64);
        octal(&mut h[136..148], 0);
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[345..345 + prefix.len().min(155)].copy_from_slice(&prefix[..prefix.len().min(155)]);
        h[148..156].copy_from_slice(b"        ");
        let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0, pad));
    }
    out.extend(std::iter::repeat_n(0, 1024));
    out
}

fn routes_dir(edge_dir: &Path) -> PathBuf {
    edge_dir.join("routes")
}

fn load_all(edge_dir: &Path) -> Vec<ResourceRoutes> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(routes_dir(edge_dir)) {
        for e in rd.flatten() {
            if let Ok(bytes) = std::fs::read(e.path())
                && let Ok(r) = serde_json::from_slice::<ResourceRoutes>(&bytes)
            {
                out.push(r);
            }
        }
    }
    out.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
    out
}

fn io_err(e: std::io::Error) -> RuntimeError {
    RuntimeError::new("edge_failed", format!("edge state: {e}"))
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), RuntimeError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .ok_or_else(|| RuntimeError::new("edge_failed", "edge state path"))?;
    std::fs::create_dir_all(dir).map_err(io_err)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io_err)?;
    f.write_all(bytes).map_err(io_err)?;
    f.sync_all().map_err(io_err)?;
    std::fs::rename(&tmp, path).map_err(io_err)
}

fn save(edge_dir: &Path, r: &ResourceRoutes) -> Result<(), RuntimeError> {
    let bytes = serde_json::to_vec_pretty(r)
        .map_err(|e| RuntimeError::new("edge_failed", e.to_string()))?;
    write_atomic(
        &routes_dir(edge_dir).join(format!("{}.json", r.resource_id)),
        &bytes,
        0o600,
    )
}

/// The routes of one resource, if it has any.
#[must_use]
pub fn load(edge_dir: &Path, resource_id: &str) -> Option<ResourceRoutes> {
    load_all(edge_dir)
        .into_iter()
        .find(|r| r.resource_id == resource_id)
}

/// The server's HTTP routing (default: none).
#[must_use]
pub fn load_routing(edge_dir: &Path) -> ServerRouting {
    std::fs::read(edge_dir.join("routing.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_routing(edge_dir: &Path, r: &ServerRouting) -> Result<(), RuntimeError> {
    let bytes =
        serde_json::to_vec(r).map_err(|e| RuntimeError::new("edge_failed", e.to_string()))?;
    write_atomic(&edge_dir.join("routing.json"), &bytes, 0o600)
}

/// Forgets the applied routing revision (keeps the routes). Run on
/// (re-)enrollment: a server removed and joined again starts its
/// revisions over, and an older stored revision would make the agent
/// ignore every new routing document.
pub fn reset_routing_revision(edge_dir: &Path) -> Result<(), RuntimeError> {
    if !edge_dir.join("routing.json").exists() {
        return Ok(());
    }
    let mut r = load_routing(edge_dir);
    if r.revision == 0 {
        return Ok(());
    }
    r.revision = 0;
    save_routing(edge_dir, &r)
}

fn save_published(edge_dir: &Path, ports: &BTreeSet<(u16, String)>) {
    let list: Vec<String> = ports.iter().map(|(p, t)| format!("{p}/{t}")).collect();
    if let Ok(b) = serde_json::to_vec(&list) {
        let _ = write_atomic(&edge_dir.join("published.json"), &b, 0o600);
    }
}

fn save_web_ports(edge_dir: &Path, ports: &BTreeSet<u16>) {
    if let Ok(b) = serde_json::to_vec(ports) {
        let _ = write_atomic(&edge_dir.join(WEB_PORTS_FILE), &b, 0o600);
    }
}

/// State file of [`web_host_ports`].
const WEB_PORTS_FILE: &str = "web-ports.json";

/// Host ports of the running edge's own `web`/`websecure` entrypoints, as
/// last applied ([`Layout::web_ports`]): a Cloudflare-only firewall
/// restricts these, never a port the installer's Traefik publishes.
#[must_use]
pub fn web_host_ports(edge_dir: &Path) -> BTreeSet<u16> {
    std::fs::read(edge_dir.join(WEB_PORTS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Host ports the edge publishes (raw ports from the routes, plus `web`
/// and `websecure` as last applied): the host firewall opens them.
#[must_use]
pub fn published_host_ports(edge_dir: &Path) -> BTreeSet<(u16, String)> {
    let mut out = published(&load_all(edge_dir));
    if let Ok(b) = std::fs::read(edge_dir.join("published.json"))
        && let Ok(list) = serde_json::from_slice::<Vec<String>>(&b)
    {
        out.extend(parse_ports_label(&list.join(",")));
    }
    out
}

/// Staging directory for configuration files (not watched by Traefik).
pub const STAGING_DIR: &str = "/etc/kubeify-edge/staging";

/// Writes configuration files into an edge container. On a running edge
/// every file is staged outside the watched directory first and then
/// renamed into place (atomic on one filesystem), so Traefik never reads a
/// half-written file: a partial file would briefly drop the resource's TCP
/// routers and the entrypoint would answer with Traefik's HTTP fallback
/// (404) until the next change.
async fn upload_files(
    docker: &Docker,
    container: &str,
    files: &[(String, Vec<u8>)],
    running: bool,
) -> Result<(), RuntimeError> {
    if files.is_empty() {
        return Ok(());
    }
    let dir = if running { STAGING_DIR } else { DYNAMIC_DIR };
    let entries: Vec<(String, Vec<u8>, u32)> = files
        .iter()
        .map(|(name, data)| (format!("{dir}/{name}"), data.clone(), 0o644))
        .collect();
    docker
        .upload_to_container(
            container,
            Some(bollard::query_parameters::UploadToContainerOptions {
                path: "/".to_owned(),
                ..Default::default()
            }),
            bollard::body_full(tar(&entries).into()),
        )
        .await
        .map_err(|e| RuntimeError::docker("edge_failed", "updating the edge configuration", &e))?;
    if !running {
        return Ok(());
    }
    let mut cmd = vec!["mv".to_owned(), "-f".to_owned()];
    cmd.extend(
        files
            .iter()
            .map(|(name, _)| format!("{STAGING_DIR}/{name}")),
    );
    cmd.push(format!("{DYNAMIC_DIR}/"));
    let out = exec(docker, container, cmd, Duration::from_secs(10)).await?;
    if out.exit_code == 0 {
        Ok(())
    } else {
        Err(RuntimeError::new(
            "edge_failed",
            format!("installing the edge configuration: {}", out.output.trim()),
        ))
    }
}

/// Dynamic files in the edge that `files` (the full set) do not list,
/// besides the certificate file.
#[must_use]
pub fn stray_files(present: &str, files: &[(String, Vec<u8>)]) -> Vec<String> {
    present
        .lines()
        .map(str::trim)
        .filter(|f| f.ends_with(".yml") || f.ends_with(".yaml") || f.ends_with(".toml"))
        .filter(|f| *f != crate::tls_store::EDGE_TLS_FILE && !files.iter().any(|(n, _)| n == f))
        .map(str::to_owned)
        .collect()
}

/// Removes dynamic files that are not part of the full set `files` (left
/// over from a failed change, or put there by anything else), so the edge
/// serves exactly what the state files describe.
async fn prune_files(docker: &Docker, files: &[(String, Vec<u8>)]) -> Result<(), RuntimeError> {
    let out = super::exec_capped(
        docker,
        naming::EDGE_CONTAINER,
        vec!["ls".into(), "-1".into(), DYNAMIC_DIR.into()],
        Duration::from_secs(10),
        API_RESPONSE_LIMIT,
    )
    .await?;
    if out.exit_code != 0 {
        return Ok(());
    }
    // A cut listing would leave the files past the cut in place (and the
    // exact routing check would then never pass).
    if out.truncated {
        return Err(RuntimeError::new(
            "edge_failed",
            "The web router’s settings folder contains too many files.",
        ));
    }
    let stray = stray_files(&out.output, files);
    if stray.is_empty() {
        return Ok(());
    }
    let mut cmd = vec!["rm".to_owned(), "-f".to_owned(), "--".to_owned()];
    cmd.extend(stray.iter().map(|f| format!("{DYNAMIC_DIR}/{f}")));
    exec(docker, naming::EDGE_CONTAINER, cmd, Duration::from_secs(10)).await?;
    Ok(())
}

async fn api_get(docker: &Docker, path: &str) -> Option<Value> {
    api_get_in(docker, naming::EDGE_CONTAINER, path).await
}

/// The largest Traefik API response (or dynamic directory listing) read:
/// full router listings run to tens of KiB (Cloudflare's source-split
/// routers carry long rules).
const API_RESPONSE_LIMIT: usize = 16 * 1024 * 1024;

/// GETs `path` from the Traefik API of `container` (the edge, or a test's
/// Traefik): `None` when it does not answer with JSON, or answers more
/// than [`API_RESPONSE_LIMIT`].
pub async fn api_get_in(docker: &Docker, container: &str, path: &str) -> Option<Value> {
    let out = super::exec_capped(
        docker,
        container,
        vec![
            "wget".into(),
            "-q".into(),
            "-T".into(),
            "2".into(),
            "-O".into(),
            "-".into(),
            format!("http://{API_ADDR}{path}"),
        ],
        Duration::from_secs(5),
        API_RESPONSE_LIMIT,
    )
    .await
    .ok()?;
    if out.exit_code != 0 || out.truncated {
        return None;
    }
    serde_json::from_str(&out.output).ok()
}

fn servers_of(v: Option<&Value>, field: &str) -> BTreeSet<String> {
    v.and_then(|v| v["loadBalancer"]["servers"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s[field].as_str().map(str::to_owned))
        .collect()
}

/// Whether Traefik serves exactly the configuration of `r` (published
/// ports and HTTP services).
async fn serves(docker: &Docker, r: &ResourceRoutes, http_ports: &[(u16, Upstream)]) -> bool {
    if !r.backends.is_empty() {
        for p in &r.ports {
            let svc = service_name(&r.resource_id, p);
            let got = api_get(docker, &format!("/api/{}/services/{svc}@file", p.protocol)).await;
            let want: BTreeSet<String> = r
                .backends
                .iter()
                .map(|b| format!("{b}:{}", p.container_port))
                .collect();
            if servers_of(got.as_ref(), "address") != want {
                return false;
            }
        }
        for (p, up) in http_ports {
            let svc = render::upstream_service_name(&r.resource_id, *p, *up);
            let got = api_get(docker, &format!("/api/http/services/{svc}@file")).await;
            let want: BTreeSet<String> = r
                .backends
                .iter()
                .map(|b| render::backend_url(b, *p, *up))
                .collect();
            if servers_of(got.as_ref(), "url") != want {
                return false;
            }
        }
    }
    true
}

/// Object kinds of Traefik's file provider the agent compares.
const SECTIONS: &[(&str, &str)] = &[
    ("http", "routers"),
    ("http", "services"),
    ("http", "middlewares"),
    ("tcp", "routers"),
    ("tcp", "services"),
    ("udp", "routers"),
    ("udp", "services"),
];

/// What Traefik's file provider should hold: per `(protocol, kind)` the
/// object names, and for HTTP routers their rule and service.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Expected {
    names: BTreeMap<(String, String), BTreeSet<String>>,
    http_routers: BTreeMap<String, (String, String)>,
}

/// The objects `files` (Kubeify's dynamic files) define.
#[must_use]
pub fn expected_objects(files: &[(String, Vec<u8>)]) -> Expected {
    let mut out = Expected::default();
    for (proto, kind) in SECTIONS {
        out.names
            .insert(((*proto).to_owned(), (*kind).to_owned()), BTreeSet::new());
    }
    for (_, body) in files {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            continue;
        };
        for (proto, kind) in SECTIONS {
            let Some(objs) = v[*proto][*kind].as_object() else {
                continue;
            };
            for (name, obj) in objs {
                if let Some(set) = out
                    .names
                    .get_mut(&((*proto).to_owned(), (*kind).to_owned()))
                {
                    set.insert(format!("{name}@file"));
                }
                if *proto == "http" && *kind == "routers" {
                    out.http_routers.insert(
                        format!("{name}@file"),
                        (
                            obj["rule"].as_str().unwrap_or_default().to_owned(),
                            obj["service"].as_str().unwrap_or_default().to_owned(),
                        ),
                    );
                }
            }
        }
    }
    out
}

/// Whether Traefik's API listing `list` of `(proto, kind)` matches
/// `expected` exactly for the file provider: the same names (nothing
/// missing, nothing injected) and, for HTTP routers, the same rule and
/// service.
#[must_use]
pub fn listing_matches(expected: &Expected, proto: &str, kind: &str, list: &Value) -> bool {
    let Some(items) = list.as_array() else {
        return false;
    };
    let file: Vec<&Value> = items
        .iter()
        .filter(|o| o["provider"].as_str() == Some("file"))
        .collect();
    let got: BTreeSet<String> = file
        .iter()
        .filter_map(|o| o["name"].as_str().map(str::to_owned))
        .collect();
    let want = expected
        .names
        .get(&(proto.to_owned(), kind.to_owned()))
        .cloned()
        .unwrap_or_default();
    if got != want {
        return false;
    }
    if proto == "http" && kind == "routers" {
        for o in file {
            let name = o["name"].as_str().unwrap_or_default();
            let rule = o["rule"].as_str().unwrap_or_default();
            let service = o["service"].as_str().unwrap_or_default();
            match expected.http_routers.get(name) {
                Some((r, s)) if r == rule && s == service => {}
                _ => return false,
            }
        }
    }
    true
}

/// Whether Traefik's file provider serves exactly what `files` define:
/// every router, service and middleware (HTTP routers with their rule and
/// service), and nothing else.
async fn serves_routing(docker: &Docker, expected: &Expected) -> bool {
    for (proto, kind) in SECTIONS {
        let Some(list) = api_get(docker, &format!("/api/{proto}/{kind}?per_page=100000")).await
        else {
            return false;
        };
        if !listing_matches(expected, proto, kind, &list) {
            return false;
        }
    }
    true
}

/// Waits until `check` holds, re-uploading `files` once if it does not.
async fn confirm<F, Fut>(
    docker: &Docker,
    files: &[(String, Vec<u8>)],
    check: F,
) -> Result<(), RuntimeError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut reuploaded = false;
    loop {
        if check().await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(RuntimeError::new(
                "edge_failed",
                "The web router didn’t apply the new traffic settings in time.",
            ));
        }
        // A file read mid-write is re-read on the next change: re-upload
        // once if the first attempt does not show up.
        if !reuploaded && deadline - tokio::time::Instant::now() < Duration::from_secs(15) {
            upload_files(docker, naming::EDGE_CONTAINER, files, true).await?;
            reuploaded = true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_ready(docker: &Docker) -> Result<(), RuntimeError> {
    for _ in 0..100 {
        if let Ok(out) = exec(
            docker,
            naming::EDGE_CONTAINER,
            vec![
                "wget".into(),
                "-q".into(),
                "-T".into(),
                "1".into(),
                "-O".into(),
                "-".into(),
                format!("http://{API_ADDR}/ping"),
            ],
            Duration::from_secs(3),
        )
        .await
            && out.exit_code == 0
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(RuntimeError::new(
        "edge_failed",
        "The web router didn’t start in time.",
    ))
}

// ------------------------------------------------------ control plane

/// The installer's Traefik on a control-plane host, as the agent sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpTraefik {
    /// Host directory mounted at `/etc/traefik`.
    pub config_dir: PathBuf,
    /// The stack's edge network (the edge joins it).
    pub network: Option<String>,
    /// Its subnet (PROXY protocol is trusted from there).
    pub subnet: Option<String>,
    /// Install prefix (`kubeify`): the API is `<prefix>-server:8080`.
    pub prefix: String,
    /// Host ports it publishes.
    pub host_ports: BTreeSet<u16>,
    /// Container name (reachable on `network`).
    pub name: String,
    /// Container port of its `websecure` entrypoint.
    pub websecure_port: u16,
    /// `websecure` accepts PROXY protocol from the edge network.
    pub proxy_trusted: bool,
    /// The container is running (the installer may be recreating it).
    pub running: bool,
}

/// The installer Traefik's `websecure` container port and whether it trusts
/// PROXY protocol there, from its static configuration (`traefik.yml`).
#[must_use]
pub fn parse_cp_static(text: &str) -> (u16, bool) {
    let mut port = CP_WEBSECURE_PORT;
    let mut proxy = false;
    let mut inside = false;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if indent == 2 {
            inside = t == "websecure:";
            continue;
        }
        if indent < 2 {
            inside = false;
            continue;
        }
        if !inside {
            continue;
        }
        if let Some(a) = t.strip_prefix("address:") {
            let a = a.trim().trim_matches('"');
            if let Some(p) = a.rsplit(':').next().and_then(|p| p.parse().ok()) {
                port = p;
            }
        }
        if t.starts_with("proxyProtocol:") {
            proxy = true;
        }
    }
    (port, proxy)
}

/// The installer's proxy, distinct from the per-server workload edge.
pub(crate) async fn installer_traefik(
    docker: &Docker,
) -> Option<bollard::models::ContainerInspectResponse> {
    let filters = HashMap::from([(
        "label".to_owned(),
        vec![
            "dev.kubeify.managed=true".to_owned(),
            "dev.kubeify.component=traefik".to_owned(),
        ],
    )]);
    let list = docker
        .list_containers(Some(bollard::query_parameters::ListContainersOptions {
            all: true,
            filters: Some(filters),
            ..Default::default()
        }))
        .await
        .ok()?;
    let id = list.into_iter().next()?.id?;
    docker
        .inspect_container(
            &id,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .ok()
}

/// Finds the installer's Traefik (labels `dev.kubeify.managed=true`,
/// `dev.kubeify.component=traefik`). `None` on other servers.
pub async fn control_plane_traefik(docker: &Docker) -> Option<CpTraefik> {
    let info = installer_traefik(docker).await?;
    let prefix = info
        .config
        .as_ref()
        .and_then(|c| c.labels.as_ref())
        .and_then(|l| l.get("dev.kubeify.instance").cloned())
        .unwrap_or_else(|| "kubeify".to_owned());
    let config_dir = info
        .mounts
        .clone()
        .unwrap_or_default()
        .into_iter()
        .find(|m| m.destination.as_deref() == Some("/etc/traefik"))
        .and_then(|m| m.source)
        .map_or_else(|| PathBuf::from("/etc/kubeify/traefik"), PathBuf::from);
    let host_ports: BTreeSet<u16> = info
        .host_config
        .as_ref()
        .and_then(|h| h.port_bindings.clone())
        .unwrap_or_default()
        .values()
        .flatten()
        .flatten()
        .filter_map(|b| b.host_port.as_deref().and_then(|p| p.parse().ok()))
        .collect();
    let mut network = None;
    let mut subnet = None;
    let names: Vec<String> = info
        .network_settings
        .as_ref()
        .and_then(|n| n.networks.as_ref())
        .map(|n| n.keys().cloned().collect())
        .unwrap_or_default();
    for n in names {
        let Ok(net) = docker
            .inspect_network(&n, None::<bollard::query_parameters::InspectNetworkOptions>)
            .await
        else {
            continue;
        };
        if net.internal == Some(true) {
            continue;
        }
        subnet = net
            .ipam
            .and_then(|i| i.config)
            .unwrap_or_default()
            .into_iter()
            .find_map(|c| c.subnet.filter(|s| !s.contains(':')));
        network = Some(n);
        break;
    }
    let (websecure_port, proxy_trusted) = std::fs::read_to_string(config_dir.join("traefik.yml"))
        .map_or((CP_WEBSECURE_PORT, false), |t| parse_cp_static(&t));
    let name = info.name.as_deref().map_or_else(
        || format!("{prefix}-traefik"),
        |n| n.trim_start_matches('/').to_owned(),
    );
    let running = info.state.as_ref().and_then(|s| s.running) == Some(true);
    Some(CpTraefik {
        config_dir,
        network,
        subnet,
        prefix,
        host_ports,
        name,
        websecure_port,
        proxy_trusted,
        running,
    })
}

/// Writes (or, without a control-plane section, removes) Kubeify's routing
/// file in the control-plane Traefik.
fn write_control_plane(
    cp: &CpTraefik,
    routing: &ServerRouting,
    front_door: bool,
) -> Result<(), RuntimeError> {
    let path = cp.config_dir.join("dynamic").join(CP_ROUTING_FILE);
    let Some(section) = &routing.control_plane else {
        // A stale file would keep serving the old panel domain (and, on a
        // former front door, the passthrough to this edge).
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(RuntimeError::new(
                "edge_failed",
                format!("removing {}: {e}", path.display()),
            )),
        };
    };
    let edge = front_door.then(|| format!("{}:{WEBSECURE_PORT}", naming::EDGE_CONTAINER));
    let body = render::to_file(&render::control_plane(section, edge.as_deref()));
    write_atomic(&path, body.as_bytes(), 0o644)?;
    // The installer's Traefik runs as uid 65532 (distroless nonroot).
    let _ = std::os::unix::fs::chown(&path, Some(65532), Some(65532));
    Ok(())
}

/// Brings the installer Traefik's routing file to `routing`. An error
/// means the revision is not applied (the server records it and retries).
fn apply_control_plane(
    cp: Option<&CpTraefik>,
    routing: &ServerRouting,
    front_door: bool,
) -> Result<(), RuntimeError> {
    match (cp, &routing.control_plane) {
        (Some(cp), _) => write_control_plane(cp, routing, front_door).map_err(|e| {
            RuntimeError::new(
                "control_plane_routing_failed",
                format!(
                    "The web router applied the new settings, but Kubeify couldn’t update the main server’s web router settings. Details: {}",
                    e.message
                ),
            )
        }),
        (None, Some(_)) => Err(RuntimeError::new(
            "control_plane_routing_failed",
            "This server has dashboard traffic settings but its main Kubeify web router is missing. Run `kubeify repair` on this server.",
        )),
        (None, None) => Ok(()),
    }
}

/// Merges a TCP section into the routing file's (routers, services and
/// transports of both).
fn merge_tcp(routing: &mut Value, tcp: Value) {
    if !routing.is_object() {
        *routing = json!({});
    }
    let target = routing
        .as_object_mut()
        .map(|o| o.entry("tcp").or_insert_with(|| json!({})));
    let Some(target) = target else { return };
    for (k, v) in tcp.as_object().cloned().unwrap_or_default() {
        match (target.get_mut(&k).and_then(Value::as_object_mut), v) {
            (Some(existing), Value::Object(add)) => existing.extend(add),
            (_, v) => {
                target[&k] = v;
            }
        }
    }
}

// --------------------------------------------------------- convergence

/// Everything the edge should serve, derived from the state files.
struct Desired {
    routes: Vec<ResourceRoutes>,
    routing: ServerRouting,
    cp: Option<CpTraefik>,
    layout: Layout,
    local_acme: Option<String>,
    /// Route networks that do not exist (set by [`converge`]).
    missing_networks: BTreeSet<String>,
    /// Source ranges of this server's own containers (its Docker bridge
    /// networks, loopback): allowlisted routes never serve them.
    internal: Vec<String>,
    /// Why the mesh entrypoints and forwarding were left out, if they were
    /// (reported to the control plane as a warning).
    mesh_warning: Option<String>,
    /// Why the Tailscale entrypoints and routes were left out, if they were.
    tail_warning: Option<String>,
}

impl Desired {
    async fn load(docker: &Docker, edge_dir: &Path, settings: &pb::EdgeSettings) -> Self {
        let routes = load_all(edge_dir);
        let mut routing = load_routing(edge_dir);
        // The mesh address is not on this host (the interface is down):
        // Docker could not publish the mesh entrypoints, so serve this
        // server's own routes only until it is back (no router may name an
        // entrypoint that does not exist).
        let mut mesh_warning = None;
        if let Some(m) = routing
            .mesh
            .as_ref()
            // Docker cannot publish ports on an address the host does not
            // have (the mesh status reports the mesh down the same way).
            .filter(|m| !crate::mesh::address_is_local(m.address))
        {
            tracing::warn!("the mesh address is not on this host: serving local routes only");
            mesh_warning = Some(format!(
                "This server is missing its private address {}. Until the private network reconnects, it can only serve its own domains and can’t exchange web traffic with other servers.",
                m.address
            ));
            routing.mesh = None;
            routing.forwarding = kubeify_core::routing::Forwarding::default();
        }
        let cp = if routing.control_plane.is_some() || routing.acme == AcmeTarget::Local {
            control_plane_traefik(docker).await
        } else {
            None
        };
        let web = u16::try_from(settings.web_port)
            .ok()
            .filter(|p| *p != 0)
            .unwrap_or(WEB_PORT);
        let websecure = u16::try_from(settings.websecure_port)
            .ok()
            .filter(|p| *p != 0)
            .unwrap_or(WEBSECURE_PORT);
        let front = cp
            .as_ref()
            .filter(|c| c.host_ports.contains(&websecure) && c.network.is_some());
        let layout = Layout {
            raw: published(&routes),
            http: routing.http_enabled(),
            web,
            websecure: if front.is_some() {
                None
            } else {
                Some(websecure)
            },
            trusted_proxy: front.and_then(|c| c.subnet.clone()),
            mesh: routing.mesh.as_ref().map(|m| MeshLayout {
                address: m.address,
                trusted: m.trusted.clone(),
            }),
            cloudflare: routing
                .cloudflare
                .as_ref()
                .map(|c| c.ranges.clone())
                .unwrap_or_default(),
            // The sources are filled in by `settle_tail`.
            tail: routing.tailscale.as_ref().map(|_| TailLayout::default()),
        };
        let local_acme = cp
            .as_ref()
            .map(|c| format!("http://{}-server:8080", c.prefix));
        Self {
            routes,
            routing,
            cp,
            layout,
            local_acme,
            missing_networks: BTreeSet::new(),
            internal: Vec::new(),
            mesh_warning,
            tail_warning: None,
        }
    }

    /// Leaves out the Tailscale entrypoints and the private routes (the
    /// entrypoints cannot be published): those domains answer nowhere.
    fn drop_tail(&mut self, warning: String) {
        self.routing.tailscale = None;
        self.layout.tail = None;
        self.layout.http = self.routing.http_enabled();
        self.tail_warning = Some(warning);
    }

    /// Leaves out the mesh entrypoints and forwarding (they cannot be
    /// published): the edge serves this server's own routes only.
    fn drop_mesh(&mut self, warning: String) {
        self.routing.mesh = None;
        self.routing.forwarding = kubeify_core::routing::Forwarding::default();
        self.layout.mesh = None;
        self.layout.http = self.routing.http_enabled();
        self.mesh_warning = Some(warning);
    }

    fn front_door(&self) -> bool {
        self.layout.http && self.layout.websecure.is_none()
    }

    /// Dynamic files: one per route key (published ports or domains) and
    /// the routing file.
    fn files(&self, only: Option<&str>) -> Vec<(String, Vec<u8>)> {
        let http = self.routing.ports_by_key();
        let mut keys: BTreeSet<String> =
            self.routes.iter().map(|r| r.resource_id.clone()).collect();
        keys.extend(http.keys().cloned());
        let mut out = Vec::new();
        for key in keys {
            if only.is_some_and(|o| o != key) {
                continue;
            }
            let r = self
                .routes
                .iter()
                .find(|r| r.resource_id == key)
                .cloned()
                .unwrap_or_else(|| ResourceRoutes {
                    resource_id: key.clone(),
                    network: String::new(),
                    ports: Vec::new(),
                    backends: Vec::new(),
                });
            let ports = http.get(&key).cloned().unwrap_or_default();
            out.push((
                format!("{key}.yml"),
                render::to_file(&key_config(&r, &ports)).into_bytes(),
            ));
        }
        if only.is_none() {
            let mut routing = render::edge_routing_guarded(
                &self.routing,
                self.local_acme.as_deref(),
                &self.internal,
            );
            if let Some(tcp) = self.control_plane_passthrough() {
                merge_tcp(&mut routing, tcp);
            }
            out.push((
                ROUTING_FILE.to_owned(),
                render::to_file(&routing).into_bytes(),
            ));
            if self.layout.http && crate::not_found::available() {
                out.push(not_found_file(
                    self.layout.mesh().is_some(),
                    self.layout.tail().is_some(),
                ));
            }
        }
        out
    }

    /// On a control-plane host where the edge publishes `websecure` itself
    /// (the installer's Traefik does not publish it), the control plane's
    /// TLS names go through to the installer Traefik, which serves them.
    fn control_plane_passthrough(&self) -> Option<Value> {
        let cp = self.cp.as_ref().filter(|c| c.network.is_some())?;
        let section = self.routing.control_plane.as_ref()?;
        if !self.layout.http {
            return None;
        }
        // `websecure` when this edge owns 443; `meshsecure` so other
        // servers' edges reach the panel through this host (decision n60).
        let mut eps = Vec::new();
        if self.layout.websecure.is_some() {
            eps.push("websecure");
        }
        if self.layout.mesh().is_some() {
            eps.push(render::MESH_WEBSECURE);
        }
        // `tailsecure`: on the tailnet address, port 443 leads to this edge
        // even where the installer's Traefik owns it (n94). There the
        // agents' own names go on to it too: servers may join and connect
        // through the tailnet address.
        let mut agents = Vec::new();
        if self.layout.tail().is_some() {
            eps.push(render::TAIL_WEBSECURE);
            if self.layout.websecure.is_none() {
                agents.push(render::TAIL_WEBSECURE);
            }
        }
        render::edge_control_plane_passthrough(
            section,
            &format!("{}:{}", cp.name, cp.websecure_port),
            cp.proxy_trusted,
            &eps,
            &agents,
        )
    }

    /// Networks the edge must be attached to.
    fn networks(&self) -> BTreeSet<String> {
        let mut n: BTreeSet<String> = self
            .routes
            .iter()
            .filter(|r| {
                !r.ports.is_empty() || self.routing.all_routes().any(|h| h.key == r.resource_id)
            })
            .map(|r| r.network.clone())
            .collect();
        n.extend(self.routing.all_routes().map(|r| r.network.clone()));
        if let Some(net) = self.cp.as_ref().and_then(|c| c.network.clone()) {
            n.insert(net);
        }
        n.retain(|x| !x.is_empty());
        n
    }
}

/// The catch-all file of an edge serving HTTP (with `mesh` and Tailscale
/// (`tail`) entrypoints or not): unknown host names get the agent's "no site here" page (decision
/// n65, [`crate::not_found`]).
#[must_use]
pub fn not_found_file(mesh: bool, tail: bool) -> (String, Vec<u8>) {
    (
        render::NOT_FOUND_FILE.to_owned(),
        render::to_file(&render::not_found_routing(
            render::NOT_FOUND_ADDR,
            mesh,
            tail,
        ))
        .into_bytes(),
    )
}

/// Puts the catch-all into the running edge when it serves HTTP (the
/// responder was just bound in its namespace; an edge created by an
/// earlier agent gets it this way, without being recreated). `Ok(false)`
/// when there is no such edge.
pub async fn install_not_found(docker: &Docker) -> Result<bool, RuntimeError> {
    let _guard = LOCK.lock().await;
    let Some((label, true, _)) = current_edge(docker).await else {
        return Ok(false);
    };
    let Some(http) = label.split_once(";web=").map(|(_, rest)| rest) else {
        return Ok(false);
    };
    let file = not_found_file(http.contains(";mesh="), http.contains(";tail="));
    upload_files(docker, naming::EDGE_CONTAINER, &[file], true).await?;
    Ok(true)
}

async fn current_edge(docker: &Docker) -> Option<(String, bool, String)> {
    let c = docker
        .inspect_container(
            naming::EDGE_CONTAINER,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .ok()?;
    let cfg = c.config.unwrap_or_default();
    let label = cfg
        .labels
        .unwrap_or_default()
        .get(LABEL_PORTS)
        .cloned()
        .unwrap_or_default();
    let running = c.state.and_then(|s| s.running) == Some(true);
    Some((label, running, cfg.image.unwrap_or_default()))
}

/// Host ports in `ports` that cannot be bound now (something else holds
/// them). Only meaningful for ports the edge does not hold itself.
#[must_use]
pub fn unavailable_ports(ports: &BTreeSet<(u16, String)>) -> Vec<(u16, String)> {
    ports
        .iter()
        .filter(|(port, proto)| {
            if proto == "udp" {
                std::net::UdpSocket::bind(("0.0.0.0", *port)).is_err()
            } else {
                std::net::TcpListener::bind(("0.0.0.0", *port)).is_err()
            }
        })
        .cloned()
        .collect()
}

/// The TCP `ports` of `address` something else already listens on.
fn busy_ports(address: std::net::IpAddr, ports: &[u16]) -> Vec<u16> {
    ports
        .iter()
        .copied()
        .filter(|p| std::net::TcpListener::bind((address, *p)).is_err())
        .collect()
}

/// The container publishing host port `port`, if a container does.
async fn port_holder(docker: &Docker, port: u16) -> Option<String> {
    let list = docker
        .list_containers(Some(bollard::query_parameters::ListContainersOptions {
            all: false,
            ..Default::default()
        }))
        .await
        .ok()?;
    list.into_iter()
        .find(|c| {
            c.ports
                .iter()
                .flatten()
                .any(|p| p.public_port == Some(port))
        })
        .and_then(|c| c.names?.into_iter().next())
        .map(|n| n.trim_start_matches('/').to_owned())
}

/// The warning when the mesh ports are taken: which port, and by what.
fn mesh_ports_busy_warning(address: std::net::IpAddr, holders: &[(u16, Option<String>)]) -> String {
    let list: Vec<String> = holders
        .iter()
        .map(|(port, holder)| match holder {
            Some(c) => format!("{port}/tcp (published by container {c})"),
            None => format!("{port}/tcp (held by another program)"),
        })
        .collect();
    format!(
        "Port {} on {address} is busy. Move the app using it to another port. Until then, this server can only serve its own domains and can’t exchange web traffic with other servers.",
        list.join(", ")
    )
}

/// The ports a layout label publishes (raw part and `web`/`websecure`).
fn parse_ports_label(label: &str) -> BTreeSet<(u16, String)> {
    let (raw, http) = label.split_once(';').unwrap_or((label, ""));
    let mut out: BTreeSet<(u16, String)> = raw
        .split(',')
        .filter_map(|p| {
            let (port, proto) = p.split_once('/')?;
            Some((port.parse().ok()?, proto.to_owned()))
        })
        .collect();
    for kv in http.split(';') {
        if let Some(("web" | "websecure", v)) = kv.split_once('=')
            && let Ok(p) = v.parse::<u16>()
        {
            out.insert((p, "tcp".to_owned()));
        }
    }
    out
}

/// Removes the replacement edge `next` a swap left, by its ID, when
/// Kubeify made it (its labels): anything else under that name is not
/// Kubeify's to delete, and blocks the edge until someone removes it.
/// Returns whether there was one.
async fn remove_leftover(docker: &Docker, next: &str) -> Result<bool, RuntimeError> {
    let c = match docker
        .inspect_container(
            next,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
    {
        Ok(c) => c,
        Err(e) if super::docker_status(&e) == Some(404) => return Ok(false),
        Err(e) => {
            return Err(RuntimeError::docker(
                "edge_failed",
                "Checking the web router",
                &e,
            ));
        }
    };
    let labels = c.config.and_then(|c| c.labels).unwrap_or_default();
    let id = c.id.unwrap_or_default();
    if !is_kubeify_edge(&labels) || id.is_empty() {
        return Err(RuntimeError::new(
            "edge_failed",
            format!(
                "A Docker container named {next} blocks the web router. Kubeify didn’t create it. Rename or remove it."
            ),
        ));
    }
    tracing::warn!(
        container = next,
        id = %id,
        "removing the replacement edge router an interrupted swap left behind"
    );
    super::stop_and_remove(docker, &id, 0).await?;
    Ok(true)
}

/// Whether `labels` are those [`recreate`] gives the edge.
fn is_kubeify_edge(labels: &HashMap<String, String>) -> bool {
    labels.get(naming::LABEL_MANAGED).map(String::as_str) == Some("true")
        && labels.get(naming::LABEL_ROLE).map(String::as_str) == Some(naming::ROLE_EDGE)
}

/// Creates the edge for `d` under [`NEXT_CONTAINER`], then swaps it in for
/// the running one. Removes the edge when nothing needs it.
async fn recreate(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    d: &Desired,
    report: &dyn super::Report,
) -> Result<BTreeSet<String>, RuntimeError> {
    remove_leftover(docker, NEXT_CONTAINER).await?;
    if !d.layout.needed() {
        super::stop_and_remove(docker, naming::EDGE_CONTAINER, 5).await?;
        return Ok(BTreeSet::new());
    }
    let ports = d.layout.host_ports();
    report.log(
        pb::log_chunk::Stream::System,
        &format!(
            "[edge] Starting the web router on ports {}.",
            ports_label(&ports)
        ),
    );
    super::pull(docker, &settings.image, None, &super::ops::Quiet).await?;
    let mut bindings = HashMap::new();
    let mut exposed = Vec::new();
    let mut bind = |container: u16, proto: &str, host: u16, ip: Option<String>| {
        let key = format!("{container}/{proto}");
        exposed.push(key.clone());
        bindings.insert(
            key,
            Some(vec![bollard::models::PortBinding {
                host_ip: ip,
                host_port: Some(host.to_string()),
            }]),
        );
    };
    for (port, proto) in &d.layout.raw {
        bind(*port, proto, *port, None);
    }
    if d.layout.http {
        bind(WEB_PORT, "tcp", d.layout.web, None);
        if let Some(p) = d.layout.websecure {
            bind(WEBSECURE_PORT, "tcp", p, None);
        }
    }
    // The mesh entrypoints: on the mesh address only (never public; the
    // host firewall accepts the mesh interface).
    if let Some(m) = d.layout.mesh() {
        for port in [MESH_WEB_PORT, MESH_WEBSECURE_PORT] {
            bind(port, "tcp", port, Some(m.address.to_string()));
        }
    }
    // The Tailscale entrypoints: on the host's loopback only, where
    // `tailscale serve` connects (n94).
    if d.layout.tail().is_some() {
        for port in [TAIL_WEB_PORT, TAIL_WEBSECURE_PORT] {
            bind(port, "tcp", port, Some(TAIL_HOST.to_string()));
        }
    }
    let labels = HashMap::from([
        (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (naming::LABEL_ROLE.to_owned(), naming::ROLE_EDGE.to_owned()),
        (LABEL_PORTS.to_owned(), d.layout.label()),
    ]);
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(NEXT_CONTAINER.to_owned()),
                platform: String::new(),
            }),
            bollard::models::ContainerCreateBody {
                image: Some(settings.image.clone()),
                cmd: Some(traefik_args(&d.layout)),
                labels: Some(labels),
                exposed_ports: Some(exposed),
                host_config: Some(bollard::models::HostConfig {
                    port_bindings: Some(bindings),
                    cap_drop: Some(vec!["ALL".into()]),
                    security_opt: Some(vec!["no-new-privileges:true".into()]),
                    // Ports 80/443 inside the container without capabilities.
                    sysctls: Some(HashMap::from([(
                        "net.ipv4.ip_unprivileged_port_start".to_owned(),
                        "0".to_owned(),
                    )])),
                    memory: Some(256 * 1024 * 1024),
                    restart_policy: Some(bollard::models::RestartPolicy {
                        name: Some(bollard::models::RestartPolicyNameEnum::UNLESS_STOPPED),
                        maximum_retry_count: None,
                    }),
                    log_config: Some(bollard::models::HostConfigLogConfig {
                        typ: Some("json-file".into()),
                        config: Some(HashMap::from([
                            ("max-size".to_owned(), "10m".to_owned()),
                            ("max-file".to_owned(), "3".to_owned()),
                        ])),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| RuntimeError::docker("edge_failed", "Creating the web router", &e))?;
    // Everything lands in the new container's own filesystem before it
    // starts (no host bind mount: works with every Docker setup).
    let prepared = async {
        upload_files(docker, NEXT_CONTAINER, &d.files(None), false).await?;
        // Certificates are best effort here: without them Traefik serves its
        // default certificate, and the certificate side re-delivers.
        if let Err(e) = crate::tls_store::install_into_container(
            docker,
            NEXT_CONTAINER,
            &crate::tls_store::edge_host_dir(edge_dir),
        )
        .await
        {
            report.log(
                pb::log_chunk::Stream::System,
                &format!("[edge] certificates not installed yet: {}", e.message),
            );
        }
        attach(docker, d, NEXT_CONTAINER).await
    }
    .await;
    let missing = match prepared {
        Ok(m) => m,
        Err(e) => {
            let _ = super::stop_and_remove(docker, NEXT_CONTAINER, 0).await;
            return Err(e);
        }
    };
    // Swap: the old edge finishes in-flight requests while it stops.
    super::stop_and_remove(docker, naming::EDGE_CONTAINER, 3).await?;
    if let Err(e) = docker
        .start_container(
            NEXT_CONTAINER,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
    {
        let _ = super::stop_and_remove(docker, NEXT_CONTAINER, 0).await;
        return Err(RuntimeError::docker(
            "edge_failed",
            "Starting the web router. Check whether another app is using one of the ports",
            &e,
        ));
    }
    docker
        .rename_container(
            NEXT_CONTAINER,
            bollard::query_parameters::RenameContainerOptions {
                name: naming::EDGE_CONTAINER.to_owned(),
            },
        )
        .await
        .map_err(|e| RuntimeError::docker("edge_failed", "Renaming the web router", &e))?;
    // A new network namespace: the "no site here" responder binds there.
    crate::not_found::kick();
    wait_ready(docker).await?;
    // Certificates delivered while the replacement was prepared.
    if let Err(e) = crate::tls_store::install_into_edge(docker, edge_dir).await {
        report.log(
            pb::log_chunk::Stream::System,
            &format!("[edge] certificates not installed yet: {}", e.message),
        );
    }
    Ok(missing)
}

/// Whether network `name` exists (`None`: Docker could not tell).
async fn network_exists(docker: &Docker, name: &str) -> Option<bool> {
    match docker
        .inspect_network(
            name,
            None::<bollard::query_parameters::InspectNetworkOptions>,
        )
        .await
    {
        Ok(_) => Some(true),
        Err(e) if super::docker_status(&e) == Some(404) => Some(false),
        Err(_) => None,
    }
}

/// File (under the edge state directory) with the local ranges the
/// routing file was last rendered with.
const INTERNAL_FILE: &str = "internal.json";

/// Source ranges of this server's own containers: the subnets of every
/// Docker bridge network here (any container next to the edge connects
/// from one of them, directly or through a bridge gateway) and loopback.
/// `None` when Docker cannot be asked.
async fn local_ranges(docker: &Docker) -> Option<Vec<String>> {
    let opts = bollard::query_parameters::ListNetworksOptions {
        filters: Some([("driver".to_owned(), vec!["bridge".to_owned()])].into()),
    };
    let nets = tokio::time::timeout(Duration::from_secs(10), docker.list_networks(Some(opts)))
        .await
        .ok()?
        .ok()?;
    let mut out: BTreeSet<String> = ["127.0.0.0/8", "::1/128"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for n in nets {
        for c in n.ipam.and_then(|i| i.config).unwrap_or_default() {
            if let Some(sub) = c.subnet.filter(|s| is_cidr(s)) {
                out.insert(sub);
            }
        }
    }
    Some(out.into_iter().collect())
}

/// Whether `s` is `address/length`.
fn is_cidr(s: &str) -> bool {
    let Some((a, l)) = s.split_once('/') else {
        return false;
    };
    match (a.parse::<std::net::IpAddr>(), l.parse::<u8>()) {
        (Ok(std::net::IpAddr::V4(_)), Ok(len)) => len <= 32,
        (Ok(std::net::IpAddr::V6(_)), Ok(len)) => len <= 128,
        _ => false,
    }
}

/// Sets `d.internal` from Docker (keeping the last known ranges when
/// Docker cannot be asked) and returns whether they differ from those the
/// routing file was last rendered with.
async fn refresh_internal(docker: &Docker, edge_dir: &Path, d: &mut Desired) -> bool {
    let path = edge_dir.join(INTERNAL_FILE);
    let saved: Vec<String> = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    d.internal = match local_ranges(docker).await {
        Some(r) => r,
        None => saved.clone(),
    };
    d.internal != saved
}

fn save_internal(edge_dir: &Path, d: &Desired) {
    let raw = serde_json::to_vec(&d.internal).unwrap_or_default();
    if let Err(e) = std::fs::write(edge_dir.join(INTERNAL_FILE), raw) {
        tracing::warn!(error = %e, "cannot record the edge's local ranges");
    }
}

/// Attaches `container` to every network the edge needs and returns the
/// ones that do not exist. A route's environment network is created by its
/// first rollout: a resource placed here but never deployed has none yet.
/// Its routes answer 503 until it deploys; that must not stop the rest of
/// the server's routing (other tenants' domains) from applying.
async fn attach(
    docker: &Docker,
    d: &Desired,
    container: &str,
) -> Result<BTreeSet<String>, RuntimeError> {
    let mut missing = BTreeSet::new();
    for n in d.networks() {
        // Checked first: Docker accepts connecting a created (not yet
        // started) container to a network that does not exist, and the
        // start then fails.
        if network_exists(docker, &n).await == Some(false) {
            missing.insert(n);
            continue;
        }
        if let Err(e) = connect(docker, &n, container, None).await {
            if network_exists(docker, &n).await == Some(false) {
                missing.insert(n);
                continue;
            }
            return Err(e);
        }
    }
    Ok(missing)
}

/// What a convergence changes.
enum Change<'a> {
    /// One route key's state (rollout, scale, stop, remove).
    Key(&'a str),
    /// The server's routing (every file).
    Routing,
}

/// Brings the edge to the state files.
async fn converge(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    change: &Change<'_>,
    report: &dyn super::Report,
) -> Result<Desired, RuntimeError> {
    converge_tail(docker, edge_dir, settings, change, report, None).await
}

/// [`converge`]; `without_tail`: leave the Tailscale entrypoints out, and
/// why.
async fn converge_tail(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    change: &Change<'_>,
    report: &dyn super::Report,
    without_tail: Option<String>,
) -> Result<Desired, RuntimeError> {
    let mut d = Desired::load(docker, edge_dir, settings).await;
    if let Some(why) = without_tail.filter(|_| d.layout.tail().is_some()) {
        d.drop_tail(why);
    }
    // A network created since the routing file was written (another
    // tenant's first deploy) re-renders it: allowlisted routes refuse it.
    let ranges_changed = refresh_internal(docker, edge_dir, &mut d).await;
    // A replacement exists only inside `recreate`, under this lock: one
    // found here was left by an agent killed mid-swap. It may hold the
    // edge's host ports under its temporary name, which would fail every
    // change on "host port ... is already in use"; without it, no
    // `kubeify-edge` means the edge is recreated below. Until a converge
    // runs (a routing command: the server retries an unapplied revision
    // every few minutes; or a deploy), an interrupted swap leaves no
    // running edge.
    remove_leftover(docker, NEXT_CONTAINER).await?;
    let current = current_edge(docker).await;
    // Mesh ports the running edge does not hold yet must be free on the
    // mesh address. When another program holds one (a workload published
    // 8450/8451 before they were reserved), the edge serves its own routes
    // without the mesh entrypoints rather than fail every routing change.
    if let Some(address) = d.layout.mesh().map(|m| m.address) {
        let held = matches!(&current, Some((label, true, _))
            if label.contains(&format!(";mesh={address};")));
        let busy = if held {
            Vec::new()
        } else {
            busy_ports(address, &[MESH_WEB_PORT, MESH_WEBSECURE_PORT])
        };
        if !busy.is_empty() {
            let mut holders = Vec::new();
            for port in busy {
                holders.push((port, port_holder(docker, port).await));
            }
            let warning = mesh_ports_busy_warning(address, &holders);
            tracing::warn!(warning = %warning, "serving local routes only");
            d.drop_mesh(warning);
        }
    }
    settle_tail(docker, &mut d, current.as_ref()).await;
    let up_to_date = current.as_ref().is_some_and(|(label, running, image)| {
        *running && *label == d.layout.label() && *image == settings.image
    });
    if up_to_date {
        d.missing_networks = attach(docker, &d, naming::EDGE_CONTAINER).await?;
        let mut files = match change {
            Change::Key(k) => d.files(Some(k)),
            Change::Routing => d.files(None),
        };
        if ranges_changed && let Change::Key(_) = change {
            files.extend(
                d.files(None)
                    .into_iter()
                    .filter(|(name, _)| name == ROUTING_FILE),
            );
        }
        upload_files(docker, naming::EDGE_CONTAINER, &files, true).await?;
        if matches!(change, Change::Routing) {
            prune_files(docker, &files).await?;
        }
        confirm_all(docker, &d, change, &files).await?;
    } else {
        if !d.layout.needed() {
            super::stop_and_remove(docker, naming::EDGE_CONTAINER, 5).await?;
            save_published(edge_dir, &BTreeSet::new());
            save_web_ports(edge_dir, &BTreeSet::new());
            save_tail(edge_dir, &d);
            return Ok(d);
        }
        // Ports the running edge does not hold yet must be free on the
        // host: otherwise only this change fails.
        let held = match &current {
            Some((label, true, _)) => parse_ports_label(label),
            _ => BTreeSet::new(),
        };
        let fresh: BTreeSet<(u16, String)> =
            d.layout.host_ports().difference(&held).cloned().collect();
        let busy = unavailable_ports(&fresh);
        if !busy.is_empty() {
            let list: Vec<String> = busy
                .iter()
                .map(|(p, proto)| format!("{p}/{proto}"))
                .collect();
            return Err(RuntimeError::new(
                "host_port_in_use",
                format!(
                    "host port {} is already in use on this server by another program; the other published ports keep working",
                    list.join(", ")
                ),
            ));
        }
        d.missing_networks = recreate(docker, edge_dir, settings, &d, report).await?;
        confirm_all(docker, &d, &Change::Routing, &d.files(None)).await?;
    }
    save_published(edge_dir, &d.layout.host_ports());
    save_web_ports(edge_dir, &d.layout.web_ports());
    save_internal(edge_dir, &d);
    save_tail(edge_dir, &d);
    Ok(d)
}

async fn confirm_all(
    docker: &Docker,
    d: &Desired,
    change: &Change<'_>,
    files: &[(String, Vec<u8>)],
) -> Result<(), RuntimeError> {
    let http = d.routing.ports_by_key();
    let keys: Vec<&ResourceRoutes> = d
        .routes
        .iter()
        .filter(|r| match change {
            Change::Key(k) => r.resource_id == *k,
            Change::Routing => true,
        })
        .collect();
    let routing = matches!(change, Change::Routing);
    let expected = expected_objects(files);
    let (keys, http, expected) = (&keys, &http, &expected);
    confirm(docker, files, move || async move {
        for r in keys {
            let ports = http.get(&r.resource_id).cloned().unwrap_or_default();
            if !serves(docker, r, &ports).await {
                return false;
            }
        }
        !routing || serves_routing(docker, expected).await
    })
    .await
}

/// Recreates the edge from the state files after a failed change was
/// rolled back (best effort, logged).
async fn restore_edge(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    report: &dyn super::Report,
) {
    report.log(
        pb::log_chunk::Stream::System,
        "[edge] The change failed. Restoring the previous web router.",
    );
    if let Err(e) = converge(docker, edge_dir, settings, &Change::Routing, report).await {
        tracing::error!(error = %e.message, "cannot restore the edge router");
        if let Err(e) = serve_stored(docker, edge_dir, settings).await {
            tracing::error!(error = %e.message, "cannot give the edge its stored routes");
        }
    }
}

/// Gives the running edge, as it is, the routes of the state files: when it
/// can be neither changed nor recreated it must still stop answering names
/// that were taken off the internet (decision n94).
async fn serve_stored(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
) -> Result<(), RuntimeError> {
    let Some((label, true, _)) = current_edge(docker).await else {
        return Ok(());
    };
    let mut d = Desired::load(docker, edge_dir, settings).await;
    refresh_internal(docker, edge_dir, &mut d).await;
    // Only entrypoints it has.
    if tail_trust(&label).is_none() && d.layout.tail().is_some() {
        d.drop_tail(String::new());
    }
    if !label.contains(";mesh=") && d.layout.mesh().is_some() {
        d.drop_mesh(String::new());
    }
    let files = d.files(None);
    upload_files(docker, naming::EDGE_CONTAINER, &files, true).await?;
    prune_files(docker, &files).await?;
    // Traefik loads files some time after they change, and may miss one:
    // until it is seen to serve these, a withdrawn name can still answer.
    confirm_all(docker, &d, &Change::Routing, &files).await
}

/// Puts a resource's routes back to `previous` (or forgets them).
fn restore(edge_dir: &Path, resource_id: &str, previous: Option<&ResourceRoutes>) {
    match previous {
        Some(p) => {
            let _ = save(edge_dir, p);
        }
        None => {
            let _ = std::fs::remove_file(routes_dir(edge_dir).join(format!("{resource_id}.json")));
        }
    }
}

/// Applies a resource's routes (new backends, new or removed ports) and
/// waits until the edge serves them. The backends are recorded even when
/// nothing is published, so domains added later find the replicas.
pub async fn apply(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    routes: ResourceRoutes,
    report: &dyn super::Report,
) -> Result<(), RuntimeError> {
    let _guard = LOCK.lock().await;
    let previous = load(edge_dir, &routes.resource_id);
    save(edge_dir, &routes)?;
    let has_http = load_routing(edge_dir)
        .all_routes()
        .any(|r| r.key == routes.resource_id);
    if routes.ports.is_empty() && previous.as_ref().is_none_or(|p| p.ports.is_empty()) && !has_http
    {
        return Ok(());
    }
    let key = routes.resource_id.clone();
    if let Err(e) = converge(docker, edge_dir, settings, &Change::Key(&key), report).await {
        restore(edge_dir, &key, previous.as_ref());
        restore_edge(docker, edge_dir, settings, report).await;
        return Err(e);
    }
    Ok(())
}

/// Forgets a resource's routes (and its published ports).
pub async fn remove(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    resource_id: &str,
    report: &dyn super::Report,
) -> Result<(), RuntimeError> {
    let _guard = LOCK.lock().await;
    let path = routes_dir(edge_dir).join(format!("{resource_id}.json"));
    if !path.exists() {
        return Ok(());
    }
    let previous = load(edge_dir, resource_id);
    std::fs::remove_file(&path).map_err(io_err)?;
    let mattered = previous.as_ref().is_some_and(|p| !p.ports.is_empty())
        || load_routing(edge_dir)
            .all_routes()
            .any(|r| r.key == resource_id);
    if !mattered {
        return Ok(());
    }
    if current_edge(docker).await.is_none() {
        return Ok(());
    }
    // The key's file becomes empty (or keeps empty HTTP services for its
    // domains, which then answer 503).
    let mut d = Desired::load(docker, edge_dir, settings).await;
    let current = current_edge(docker).await;
    settle_tail(docker, &mut d, current.as_ref()).await;
    let up_to_date = current.is_some_and(|(label, running, image)| {
        running && label == d.layout.label() && image == settings.image
    });
    if up_to_date {
        let mut files = d.files(Some(resource_id));
        if files.is_empty() {
            files.push((format!("{resource_id}.yml"), b"{}".to_vec()));
        }
        upload_files(docker, naming::EDGE_CONTAINER, &files, true).await
    } else {
        converge(docker, edge_dir, settings, &Change::Routing, report)
            .await
            .map(|_| ())
    }
}

/// Routes by resource (for status reports).
#[must_use]
pub fn all_routes(edge_dir: &Path) -> BTreeMap<String, ResourceRoutes> {
    load_all(edge_dir)
        .into_iter()
        .map(|r| (r.resource_id.clone(), r))
        .collect()
}

/// Whether a route key is safe as a file name.
#[must_use]
pub fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && !k.starts_with('.')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Finds the running replicas of a route key that has no state yet (it was
/// deployed before the agent recorded backends without published ports).
async fn discover(docker: &Docker, key: &str, network: &str) -> Option<ResourceRoutes> {
    let (resource, component) = key.split_once('_').unwrap_or((key, ""));
    let mut labels = vec![
        format!("{}=true", naming::LABEL_MANAGED),
        format!("{}={resource}", naming::LABEL_RESOURCE),
        format!("{}={}", naming::LABEL_ROLE, naming::ROLE_REPLICA),
    ];
    if !component.is_empty() {
        labels.push(format!("{}={component}", naming::LABEL_COMPONENT));
    }
    let list = docker
        .list_containers(Some(bollard::query_parameters::ListContainersOptions {
            all: false,
            filters: Some(HashMap::from([("label".to_owned(), labels)])),
            ..Default::default()
        }))
        .await
        .ok()?;
    let mut backends: Vec<String> = list
        .into_iter()
        .filter(|c| {
            component.is_empty()
                || c.labels
                    .as_ref()
                    .and_then(|l| l.get(naming::LABEL_COMPONENT))
                    .is_some_and(|v| v == component)
        })
        .filter_map(|c| {
            c.names?
                .first()
                .map(|n| n.trim_start_matches('/').to_owned())
        })
        .collect();
    backends.sort();
    Some(ResourceRoutes {
        resource_id: key.to_owned(),
        network: network.to_owned(),
        ports: Vec::new(),
        backends,
    })
}

/// Parses and re-validates a routing document. Traefik renders its files
/// as Go templates, so a document containing a template action (`{{`) or
/// any field outside its character set is refused before anything is
/// written: one bad field must not run template code in the proxy or take
/// down every other route on the server.
pub fn parse_routing(bytes: &[u8]) -> Result<ServerRouting, RuntimeError> {
    if render::has_template_action(bytes) {
        return Err(RuntimeError::new(
            "invalid_command",
            "routing document refused: it contains a template action ({{)",
        ));
    }
    let spec: ServerRouting = serde_json::from_slice(bytes)
        .map_err(|e| RuntimeError::new("invalid_command", format!("routing document: {e}")))?;
    spec.validate().map_err(|e| {
        RuntimeError::new("invalid_command", format!("routing document refused: {e}"))
    })?;
    Ok(spec)
}

/// Applies the server's routing document (`EdgeApplyRouting`): HTTP
/// routers on the edge (without restarting it unless `web`/`websecure`
/// appear or disappear) and, on a control-plane host, the installer
/// Traefik's routing file.
pub async fn apply_routing(
    docker: &Docker,
    edge_dir: &Path,
    cmd: &pb::EdgeApplyRouting,
    report: &dyn super::Report,
) -> Result<pb::EdgeRoutingStatus, RuntimeError> {
    let mut spec = parse_routing(&cmd.spec)?;
    spec.revision = cmd.revision;
    if let Some(bad) = spec.all_routes().find(|r| !valid_key(&r.key)) {
        return Err(RuntimeError::new(
            "invalid_command",
            format!("invalid route key {:?}", bad.key),
        ));
    }
    let settings = cmd.edge.clone().unwrap_or_default();
    let _guard = LOCK.lock().await;
    let previous = load_routing(edge_dir);
    let warnings = Vec::new();
    if spec.revision < previous.revision {
        // Report what is applied (the newer revision), not defaults: the
        // server keeps the highest revision's status.
        let front_door = current_edge(docker)
            .await
            .is_some_and(|(label, running, _)| running && label.contains("websecure=front"));
        return Ok(pb::EdgeRoutingStatus {
            applied_revision: previous.revision,
            front_door,
            warnings: vec!["an older routing revision was ignored".into()],
            published: published_host_ports(edge_dir)
                .iter()
                .map(|(p, t)| format!("{p}/{t}"))
                .collect(),
        });
    }
    for r in spec.all_routes() {
        if load(edge_dir, &r.key).is_none()
            && let Some(found) = discover(docker, &r.key, &r.network).await
        {
            save(edge_dir, &found)?;
        }
    }
    save_routing(edge_dir, &spec)?;
    let d = match converge(docker, edge_dir, &settings, &Change::Routing, report).await {
        Ok(d) => d,
        Err(e) => {
            // Never the names that just became Tailscale only (n94), and
            // with the settings the edge had: the new ones may be what
            // failed.
            let mut back = previous;
            back.withdraw_private(&spec);
            let _ = save_routing(edge_dir, &back);
            let had = load_settings(edge_dir).unwrap_or(settings);
            restore_edge(docker, edge_dir, &had, report).await;
            return Err(e);
        }
    };
    // The installer Traefik's file carries the panel domain and, on a
    // front-door host, all app HTTPS: when it cannot be written (or a stale
    // one removed) the revision is not applied. The edge already serves the
    // new routing; the server retries the whole (idempotent) command.
    apply_control_plane(d.cp.as_ref(), &spec, d.front_door())?;
    save_settings(edge_dir, &settings);
    let status = routing_status(&d, &spec, warnings);
    save_status(edge_dir, &status);
    // `tailscale serve` follows the entrypoints (n94).
    crate::mesh::serve::kick();
    Ok(status)
}

/// What the edge reports for the routing `spec` it serves as `d`.
fn routing_status(
    d: &Desired,
    spec: &ServerRouting,
    mut warnings: Vec<String>,
) -> pb::EdgeRoutingStatus {
    warnings.extend(d.mesh_warning.clone());
    warnings.extend(d.tail_warning.clone());
    for r in spec.all_routes() {
        if d.missing_networks.contains(&r.network) {
            warnings.push(format!(
                "{} waits for its environment network {}: it answers 503 until the environment is deployed on this server",
                r.hostname, r.network
            ));
        }
    }
    pb::EdgeRoutingStatus {
        applied_revision: spec.revision,
        front_door: d.front_door(),
        warnings,
        published: d
            .layout
            .host_ports()
            .iter()
            .map(|(p, t)| format!("{p}/{t}"))
            .collect(),
    }
}

// ------------------------------------------------- Tailscale entrypoints

/// Where the Tailscale entrypoints are published.
pub const TAIL_HOST: std::net::Ipv4Addr = std::net::Ipv4Addr::LOCALHOST;

/// State file of [`tail_state`].
const TAIL_FILE: &str = "tailscale.json";

/// What the edge offers `tailscale serve` (decision n94).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailState {
    /// The server has Tailscale-only domains.
    pub wanted: bool,
    /// The running edge publishes the Tailscale entrypoints.
    pub ready: bool,
    /// Why it does not, when it could not.
    #[serde(default)]
    pub problem: Option<String>,
}

/// What the edge offered when it last changed.
#[must_use]
pub fn tail_state(edge_dir: &Path) -> TailState {
    std::fs::read(edge_dir.join(TAIL_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_tail(edge_dir: &Path, d: &Desired) {
    let state = TailState {
        wanted: d.routing.tailscale.is_some() || d.tail_warning.is_some(),
        ready: d.layout.tail().is_some(),
        problem: d.tail_warning.clone(),
    };
    // No file on servers that never had a Tailscale-only domain.
    if state == TailState::default() && !edge_dir.join(TAIL_FILE).exists() {
        return;
    }
    if let Ok(b) = serde_json::to_vec(&state)
        && let Err(e) = write_atomic(&edge_dir.join(TAIL_FILE), &b, 0o600)
    {
        tracing::warn!(error = %e.message, "cannot remember the Tailscale entrypoints");
    }
}

/// The sources an edge's label says its Tailscale entrypoints trust.
fn tail_trust(label: &str) -> Option<Vec<String>> {
    let v = label.split(';').find_map(|kv| kv.strip_prefix("tail="))?;
    Some(
        v.split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// An IPv4 network of the edge: its subnet and gateway.
type Gateway = (ipnet::Ipv4Net, std::net::Ipv4Addr);

/// Whether every source `old` trusts may still be trusted: none is an
/// address a container on one of the edge's networks could have now (the
/// network it was the gateway of is gone and its addresses were reused).
fn still_gateways(old: &[String], networks: &[Gateway]) -> bool {
    old.iter().all(|s| {
        s.strip_suffix("/32")
            .and_then(|a| a.parse::<std::net::Ipv4Addr>().ok())
            .is_some_and(|ip| {
                networks
                    .iter()
                    .all(|(net, gw)| !net.contains(&ip) || *gw == ip)
            })
    })
}

/// The gateways of the networks the edge is (or will be) on, Docker's
/// default bridge included. A connection made on the host itself to a port
/// published on `127.0.0.1` arrives from one of them.
async fn edge_gateways(docker: &Docker, d: &Desired) -> Vec<Gateway> {
    let mut names = d.networks();
    names.insert("bridge".to_owned());
    let mut out = Vec::new();
    for n in names {
        let Ok(net) = docker
            .inspect_network(&n, None::<bollard::query_parameters::InspectNetworkOptions>)
            .await
        else {
            continue;
        };
        if net.internal == Some(true) {
            continue;
        }
        for c in net.ipam.and_then(|i| i.config).unwrap_or_default() {
            let Some(subnet) = c
                .subnet
                .as_deref()
                .and_then(|s| s.parse::<ipnet::Ipv4Net>().ok())
            else {
                continue;
            };
            let gateway = c
                .gateway
                .as_deref()
                .and_then(|g| g.split('/').next())
                .and_then(|g| g.parse().ok())
                .or_else(|| subnet.hosts().next());
            if let Some(g) = gateway {
                out.push((subnet, g));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The default gateway in the text of `/proc/net/route`.
fn default_route(text: &str) -> Option<std::net::Ipv4Addr> {
    text.lines().skip(1).find_map(|l| {
        let mut f = l.split_whitespace().skip(1);
        let (dest, gw) = (f.next()?, f.next()?);
        let mask = f.nth(4)?;
        if dest != "00000000" || mask != "00000000" || gw == "00000000" {
            return None;
        }
        // Little-endian hex.
        u32::from_str_radix(gw, 16)
            .ok()
            .map(|v| std::net::Ipv4Addr::from(v.to_le_bytes()))
    })
}

/// The address connections made on the host arrive from in the running
/// edge: the gateway of the network Docker publishes its ports through,
/// which is also its default route.
async fn host_source(docker: &Docker) -> Option<std::net::Ipv4Addr> {
    let out = exec(
        docker,
        naming::EDGE_CONTAINER,
        vec!["cat".into(), "/proc/net/route".into()],
        Duration::from_secs(5),
    )
    .await
    .ok()?;
    (out.exit_code == 0)
        .then(|| default_route(&out.output))
        .flatten()
}

/// Completes the Tailscale entrypoints of `d` (decision n94): leaves them
/// out when another program holds their ports, else says whom they trust
/// for the PROXY protocol. The trusted sources are part of the static
/// configuration, so the running edge keeps its own while they still fit
/// (a new environment network does not recreate it): the address the host
/// connects from is among them and none can belong to a container.
async fn settle_tail(docker: &Docker, d: &mut Desired, current: Option<&(String, bool, String)>) {
    if d.layout.tail().is_none() {
        return;
    }
    let old = current
        .filter(|(_, running, _)| *running)
        .and_then(|(label, _, _)| tail_trust(label));
    if old.is_none() {
        let busy = busy_ports(TAIL_HOST.into(), &[TAIL_WEB_PORT, TAIL_WEBSECURE_PORT]);
        if !busy.is_empty() {
            let mut holders = Vec::new();
            for port in busy {
                holders.push(match port_holder(docker, port).await {
                    Some(c) => format!("{port}/tcp (published by container {c})"),
                    None => format!("{port}/tcp (held by another program)"),
                });
            }
            let warning = format!(
                "Port {} on {TAIL_HOST} is busy. Kubeify needs it for Tailscale-only domains. Move the program using it to another port. Until then, those domains can’t be reached.",
                holders.join(", ")
            );
            tracing::warn!(warning = %warning, "not serving Tailscale-only domains");
            d.drop_tail(warning);
            return;
        }
    }
    if let Some(old) = old.filter(|o| !o.is_empty()) {
        // New networks first: Docker may publish through one of them.
        if let Err(e) = attach(docker, d, naming::EDGE_CONTAINER).await {
            tracing::debug!(error = %e.message, "attaching the edge");
        }
        let networks = edge_gateways(docker, d).await;
        let fits = host_source(docker)
            .await
            .is_none_or(|ip| old.contains(&format!("{ip}/32")));
        if fits && still_gateways(&old, &networks) {
            d.layout.tail = Some(TailLayout { trusted: old });
            return;
        }
    }
    let trusted: BTreeSet<String> = edge_gateways(docker, d)
        .await
        .into_iter()
        .map(|(_, gw)| format!("{gw}/32"))
        .collect();
    d.layout.tail = Some(TailLayout {
        trusted: trusted.into_iter().collect(),
    });
}

/// Whether the Tailscale entrypoints need another look: the host's
/// connections no longer arrive from a source they trust (Docker moved the
/// published ports to another network because one went away), or their ports
/// were busy and are free now.
async fn tail_due(docker: &Docker, edge_dir: &Path) -> bool {
    let state = tail_state(edge_dir);
    if state.ready {
        return match (current_edge(docker).await, host_source(docker).await) {
            (Some((label, true, _)), Some(ip)) => {
                tail_trust(&label).is_some_and(|t| !t.contains(&format!("{ip}/32")))
            }
            _ => false,
        };
    }
    state.wanted && busy_ports(TAIL_HOST.into(), &[TAIL_WEB_PORT, TAIL_WEBSECURE_PORT]).is_empty()
}

/// Re-converges the edge when its Tailscale entrypoints need it
/// ([`tail_due`]). Returns its new status, for the control plane. When it
/// fails, the edge comes back without them: the public routes must not go
/// down over a retry nobody asked for.
pub async fn tail_check(
    docker: &Docker,
    edge_dir: &Path,
    report: &dyn super::Report,
) -> Result<Option<pb::EdgeRoutingStatus>, RuntimeError> {
    let Some(settings) = load_settings(edge_dir) else {
        return Ok(None);
    };
    if !tail_due(docker, edge_dir).await {
        return Ok(None);
    }
    let _guard = LOCK.lock().await;
    // A routing command may have run meanwhile.
    if !tail_due(docker, edge_dir).await {
        return Ok(None);
    }
    tracing::info!("the edge's Tailscale entrypoints changed: recreating the edge");
    let spec = load_routing(edge_dir);
    let change = Change::Routing;
    let d = match converge(docker, edge_dir, &settings, &change, report).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e.message, "serving without the Tailscale entrypoints");
            let why = format!(
                "The web router couldn’t open its ports for Tailscale-only domains. Until it can, those domains can’t be reached. Details: {}",
                e.message
            );
            converge_tail(docker, edge_dir, &settings, &change, report, Some(why)).await?
        }
    };
    let status = routing_status(&d, &spec, Vec::new());
    save_status(edge_dir, &status);
    Ok(Some(status))
}

// --------------------------------------------------- front door watch

/// The edge settings of the last routing command (the watch below needs
/// them to recreate the edge between commands).
const SETTINGS_FILE: &str = "edge-settings.pb";

fn save_settings(edge_dir: &Path, settings: &pb::EdgeSettings) {
    use prost::Message as _;
    if let Err(e) = write_atomic(
        &edge_dir.join(SETTINGS_FILE),
        &settings.encode_to_vec(),
        0o600,
    ) {
        tracing::warn!(error = %e.message, "cannot remember the edge settings");
    }
}

fn load_settings(edge_dir: &Path) -> Option<pb::EdgeSettings> {
    use prost::Message as _;
    let bytes = std::fs::read(edge_dir.join(SETTINGS_FILE)).ok()?;
    pb::EdgeSettings::decode(bytes.as_slice()).ok()
}

/// How often the installer Traefik's ports are compared with the edge's.
pub const FRONT_DOOR_POLL: Duration = Duration::from_secs(10);

/// Whether the running edge's `websecure` placement differs from what the
/// installer's Traefik needs now: it owns the HTTPS port (front door, the
/// edge must not publish it) or released it (`kubeify install
/// --join-port 0`: the edge must publish it, else nothing serves HTTPS).
/// Only judged while the installer's Traefik is running (`cp_running`):
/// while the installer recreates it, its ports say nothing.
#[must_use]
pub fn front_door_drift(
    current_label: &str,
    edge_running: bool,
    cp_running: bool,
    desired: &Layout,
) -> bool {
    if !edge_running || !cp_running || !desired.http {
        return false;
    }
    let edge_front = current_label.split(';').any(|kv| kv == "websecure=front");
    edge_front != (desired.websecure.is_none())
}

fn needs_front_door_update(
    edge_dir: &Path,
    revision: u64,
    current: Option<&(String, bool, String)>,
    cp_running: bool,
    desired: &Layout,
) -> bool {
    // An installer restart can interrupt recreate between stopping the
    // old edge and saving the new status. The last applied layout then
    // identifies the unfinished change even without a running container.
    if !cp_running || !desired.http || revision == 0 {
        return false;
    }
    current
        .is_some_and(|(label, running, _)| front_door_drift(label, *running, cp_running, desired))
        || stored_status(edge_dir).is_some_and(|status| {
            status.applied_revision == revision && status.front_door != desired.websecure.is_none()
        })
}

/// Re-converges the edge when the installer's Traefik took or released the
/// HTTPS port since the last routing command (the edge's layout otherwise
/// changes only with a new routing revision). Returns the new status to
/// report, `None` when nothing changed.
pub async fn front_door_check(
    docker: &Docker,
    edge_dir: &Path,
    report: &dyn super::Report,
) -> Option<Result<pb::EdgeRoutingStatus, RuntimeError>> {
    let spec = load_routing(edge_dir);
    if spec.revision == 0 {
        return None;
    }
    let settings = load_settings(edge_dir)?;
    let _guard = LOCK.lock().await;
    // A routing command may have run meanwhile: judge what is stored now.
    let spec = load_routing(edge_dir);
    let d = Desired::load(docker, edge_dir, &settings).await;
    let current = current_edge(docker).await;
    let cp_running = d.cp.as_ref().is_some_and(|c| c.running);
    if !needs_front_door_update(
        edge_dir,
        spec.revision,
        current.as_ref(),
        cp_running,
        &d.layout,
    ) {
        return None;
    }
    tracing::info!(
        front_door = d.front_door(),
        "the installer's Traefik changed its HTTPS port: recreating the edge"
    );
    let result = async {
        let d = converge(docker, edge_dir, &settings, &Change::Routing, report).await?;
        apply_control_plane(d.cp.as_ref(), &spec, d.front_door())?;
        let status = routing_status(&d, &spec, Vec::new());
        save_status(edge_dir, &status);
        Ok(status)
    }
    .await;
    Some(result)
}

/// The last status the edge reached (a routing command or the front-door
/// watch), sent to the control plane again on every (re)connect (live test
/// 2026-12-12, second run: the status the watch reported while the control
/// plane restarted was lost when the installer then restarted the agent,
/// and the new agent saw nothing to report — the server kept
/// `front_door: true` and `published: 80/tcp`).
const STATUS_FILE: &str = "edge-status.pb";

fn save_status(edge_dir: &Path, status: &pb::EdgeRoutingStatus) {
    use prost::Message as _;
    if let Err(e) = write_atomic(&edge_dir.join(STATUS_FILE), &status.encode_to_vec(), 0o600) {
        tracing::warn!(error = %e.message, "cannot remember the edge status");
    }
}

/// The last status the edge reached (None: no routing applied yet).
#[must_use]
pub fn stored_status(edge_dir: &Path) -> Option<pb::EdgeRoutingStatus> {
    use prost::Message as _;
    let bytes = std::fs::read(edge_dir.join(STATUS_FILE)).ok()?;
    pb::EdgeRoutingStatus::decode(bytes.as_slice())
        .ok()
        .filter(|s| s.applied_revision > 0)
}

/// Watches the installer Traefik's HTTPS port on a control-plane host and
/// re-converges the edge when it moved (see [`front_door_check`]); every
/// new status goes to `report_status` (sent to the control plane so the
/// server's view of the front door is right too). A change must be seen
/// twice in a row (the installer may be mid-way through recreating its
/// Traefik).
pub async fn watch_front_door(
    rt: super::Runtime,
    report_status: impl Fn(pb::EdgeRoutingStatus) + Send + 'static,
    stop: tokio_util::sync::CancellationToken,
) {
    let edge_dir = rt.edge_dir();
    let mut seen = false;
    // Start checking immediately on agent restart. Confirm a change
    // promptly instead of leaving HTTPS unavailable for two full polls.
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
        delay = FRONT_DOOR_POLL;
        let Ok(docker) = rt.client() else { continue };
        if !front_door_drifted(&docker, &edge_dir).await {
            seen = false;
            continue;
        }
        if !seen {
            seen = true;
            delay = Duration::from_secs(1);
            continue;
        }
        seen = false;
        match front_door_check(&docker, &edge_dir, &super::ops::Quiet).await {
            Some(Ok(status)) => report_status(status),
            Some(Err(e)) => {
                tracing::warn!(error = %e.message, "cannot move the edge's HTTPS port");
            }
            None => {}
        }
    }
}

/// A cheap look (no lock, no change): does the edge's front door differ
/// from what the installer's Traefik needs now?
async fn front_door_drifted(docker: &Docker, edge_dir: &Path) -> bool {
    if load_routing(edge_dir).revision == 0 {
        return false;
    }
    let Some(settings) = load_settings(edge_dir) else {
        return false;
    };
    let current = current_edge(docker).await;
    let d = Desired::load(docker, edge_dir, &settings).await;
    needs_front_door_update(
        edge_dir,
        d.routing.revision,
        current.as_ref(),
        d.cp.as_ref().is_some_and(|c| c.running),
        &d.layout,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> ResourceRoutes {
        ResourceRoutes {
            resource_id: "0190-abc".into(),
            network: "kubeify-env-x".into(),
            ports: vec![
                Route {
                    host_port: 20000,
                    protocol: "tcp".into(),
                    container_port: 80,
                },
                Route {
                    host_port: 20001,
                    protocol: "udp".into(),
                    container_port: 53,
                },
            ],
            backends: vec!["web-aa-0".into(), "web-aa-1".into()],
        }
    }

    #[test]
    fn dynamic_config_routes_every_port_to_every_backend() {
        let c = dynamic_config(&routes());
        let tcp = &c["tcp"];
        assert_eq!(
            tcp["routers"]["r-0190abc-20000tcp"]["entryPoints"][0],
            "p20000tcp"
        );
        assert_eq!(tcp["routers"]["r-0190abc-20000tcp"]["rule"], "HostSNI(`*`)");
        assert_eq!(
            tcp["services"]["s-0190abc-20000tcp"]["loadBalancer"]["servers"],
            json!([{"address": "web-aa-0:80"}, {"address": "web-aa-1:80"}])
        );
        assert_eq!(
            c["udp"]["services"]["s-0190abc-20001udp"]["loadBalancer"]["servers"][1]["address"],
            "web-aa-1:53"
        );
        let mut none = routes();
        none.backends.clear();
        assert_eq!(dynamic_config(&none), json!({}));
    }

    #[test]
    fn key_config_adds_http_services_for_domains() {
        let c = key_config(&routes(), &[(8080, Upstream::default())]);
        assert!(c["tcp"].is_object());
        assert_eq!(
            c["http"]["services"]["h-0190abc-8080"]["loadBalancer"]["servers"],
            json!([{"url": "http://web-aa-0:8080"}, {"url": "http://web-aa-1:8080"}])
        );
        // Not deployed yet: an empty server list (503), routers stay valid.
        let mut none = routes();
        none.backends.clear();
        let c = key_config(&none, &[(80, Upstream::default())]);
        assert_eq!(
            c["http"]["services"]["h-0190abc-80"]["loadBalancer"]["servers"],
            json!([])
        );
        assert!(c.get("tcp").is_none());
    }

    /// Route from any server (n60): the mesh entrypoints bind to the mesh
    /// address only, trust PROXY protocol / forwarded headers from the
    /// mesh ranges only, never appear in the public (firewall) ports, and
    /// an edge without a mesh section keeps its label.
    #[test]
    fn mesh_entrypoints_are_mesh_only() {
        let http = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            ..Layout::default()
        };
        let mesh = Layout {
            mesh: Some(MeshLayout {
                address: "10.213.128.5".parse().unwrap(),
                trusted: vec!["10.213.128.0/17".into()],
            }),
            ..http.clone()
        };
        assert_eq!(http.label(), ";web=80;websecure=443;proxy=");
        assert_eq!(
            mesh.label(),
            ";web=80;websecure=443;proxy=;mesh=10.213.128.5;trust=10.213.128.0/17"
        );
        assert_eq!(mesh.host_ports(), http.host_ports());
        assert!(!mesh.host_ports().contains(&(8450, "tcp".into())));
        let args = traefik_args(&mesh);
        for want in [
            "--entrypoints.meshweb.address=:8450",
            "--entrypoints.meshsecure.address=:8451",
            "--entrypoints.meshweb.forwardedheaders.trustedips=10.213.128.0/17",
            "--entrypoints.meshsecure.proxyprotocol.trustedips=10.213.128.0/17",
        ] {
            assert!(args.contains(&want.to_owned()), "{want}: {args:?}");
        }
        // Never on the public entrypoints.
        assert!(
            !args
                .iter()
                .any(|a| a.starts_with("--entrypoints.web.forwardedheaders")
                    || a.contains("websecure.proxyprotocol"))
        );
        assert!(!traefik_args(&http).iter().any(|a| a.contains("mesh")));
        // Without HTTP there are no mesh entrypoints either.
        let off = Layout {
            http: false,
            ..mesh
        };
        assert!(off.mesh().is_none());
        assert!(!traefik_args(&off).iter().any(|a| a.contains("mesh")));
    }

    /// Behind Tailscale (n94): the entrypoints exist only with the section,
    /// bind to loopback (so never appear among the ports the firewall
    /// opens), and believe the PROXY protocol from the trusted sources only;
    /// without the section the label and arguments are what they were.
    #[test]
    fn tailscale_entrypoints_are_loopback_only_and_optional() {
        let http = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            ..Layout::default()
        };
        assert_eq!(http.label(), ";web=80;websecure=443;proxy=");
        assert!(!traefik_args(&http).iter().any(|a| a.contains("tail")));
        let tail = Layout {
            tail: Some(TailLayout {
                trusted: vec!["172.17.0.1/32".into(), "172.20.0.1/32".into()],
            }),
            ..http.clone()
        };
        assert_eq!(
            tail.label(),
            ";web=80;websecure=443;proxy=;tail=172.17.0.1/32,172.20.0.1/32"
        );
        assert_eq!(
            tail_trust(&tail.label()).unwrap(),
            ["172.17.0.1/32", "172.20.0.1/32"]
        );
        assert_eq!(tail_trust(&http.label()), None);
        assert_eq!(tail.host_ports(), http.host_ports());
        assert_eq!(parse_ports_label(&tail.label()), http.host_ports());
        let args = traefik_args(&tail);
        for want in [
            "--entrypoints.tailweb.address=:8452",
            "--entrypoints.tailsecure.address=:8453",
            "--entrypoints.tailweb.proxyprotocol.trustedips=172.17.0.1/32,172.20.0.1/32",
            "--entrypoints.tailsecure.proxyprotocol.trustedips=172.17.0.1/32,172.20.0.1/32",
        ] {
            assert!(args.contains(&want.to_owned()), "{want}: {args:?}");
        }
        assert!(
            !args
                .iter()
                .any(|a| a.contains("tail") && a.contains("forwardedheaders"))
        );
        // Nobody to trust: no header is believed (never "from anyone").
        let none = Layout {
            tail: Some(TailLayout::default()),
            ..http
        };
        assert!(
            !traefik_args(&none)
                .iter()
                .any(|a| a.contains("proxyprotocol"))
        );
        let off = Layout {
            http: false,
            ..tail
        };
        assert!(off.tail().is_none());
        assert!(!off.label().contains("tail"));
    }

    #[test]
    fn host_sources_are_gateways_never_container_addresses() {
        let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                     eth1\t000014AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                     eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(default_route(route), Some("172.17.0.1".parse().unwrap()));
        assert_eq!(default_route("Iface\n"), None);
        let nets: Vec<Gateway> = vec![
            (
                "172.17.0.0/16".parse().unwrap(),
                "172.17.0.1".parse().unwrap(),
            ),
            ("10.0.0.0/8".parse().unwrap(), "10.0.0.1".parse().unwrap()),
        ];
        assert!(still_gateways(&["172.17.0.1/32".into()], &nets));
        // A network that went away, its addresses unused: harmless.
        assert!(still_gateways(&["192.168.9.1/32".into()], &nets));
        // ... or now inside another network, where a container may have it.
        assert!(!still_gateways(&["10.4.0.1/32".into()], &nets));
        assert!(!still_gateways(&["bad".into()], &nets));
    }

    /// Behind Cloudflare (n77): `web`, `websecure` and `meshsecure` trust
    /// forwarded headers from Cloudflare's ranges only (`meshweb` keeps
    /// trusting the peers only); the label changes (the edge is recreated
    /// once) only when the ranges do; the restricted web ports are the
    /// edge's own, never the installer Traefik's 443.
    #[test]
    fn cloudflare_ranges_are_trusted_on_the_public_entrypoints() {
        let cf: Vec<String> = kubeify_core::routing::origin::document_ranges(
            &kubeify_core::routing::cloudflare_ips::builtin_ranges(),
        );
        let base = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            mesh: Some(MeshLayout {
                address: "10.213.128.5".parse().unwrap(),
                trusted: vec!["10.213.128.1/32".into()],
            }),
            ..Layout::default()
        };
        let behind = Layout {
            cloudflare: cf.clone(),
            ..base.clone()
        };
        let args = traefik_args(&behind);
        let joined = cf.join(",");
        for ep in ["web", "websecure", "meshsecure"] {
            let want = format!("--entrypoints.{ep}.forwardedheaders.trustedips={joined}");
            assert!(args.contains(&want), "{want}: {args:?}");
        }
        assert!(args.contains(
            &"--entrypoints.meshweb.forwardedheaders.trustedips=10.213.128.1/32".to_owned()
        ));
        assert!(
            !args
                .iter()
                .any(|a| a.starts_with("--entrypoints.meshweb.forwardedheaders")
                    && a.contains("173.245.48.0"))
        );
        assert!(
            !traefik_args(&base)
                .iter()
                .any(|a| a.contains("173.245.48.0"))
        );
        assert!(behind.label().starts_with(&base.label()));
        assert!(behind.label().contains(";cf="));
        let fewer = Layout {
            cloudflare: cf[1..].to_vec(),
            ..base.clone()
        };
        assert_ne!(fewer.label(), behind.label());
        assert_eq!(behind.web_ports(), BTreeSet::from([80, 443]));
        let front = Layout {
            websecure: None,
            ..behind
        };
        assert_eq!(front.web_ports(), BTreeSet::from([80]));
        assert!(
            Layout {
                http: false,
                ..front
            }
            .web_ports()
            .is_empty()
        );
        let dir = tempfile::tempdir().unwrap();
        assert!(web_host_ports(dir.path()).is_empty());
        save_web_ports(dir.path(), &BTreeSet::from([80, 443]));
        assert_eq!(web_host_ports(dir.path()), BTreeSet::from([80, 443]));
    }

    #[test]
    fn tcp_sections_are_merged() {
        let mut routing = json!({"http": {}, "tcp": {"routers": {"a": 1}, "services": {"s": 1}}});
        merge_tcp(
            &mut routing,
            json!({"routers": {"b": 2}, "serversTransports": {"t": 3}}),
        );
        assert_eq!(
            routing["tcp"],
            json!({"routers": {"a": 1, "b": 2}, "services": {"s": 1}, "serversTransports": {"t": 3}})
        );
        let mut empty = json!({});
        merge_tcp(&mut empty, json!({"routers": {"b": 2}}));
        assert_eq!(empty["tcp"]["routers"]["b"], 2);
        assert!(crate::mesh::address_is_local("127.0.0.1".parse().unwrap()));
        assert!(!crate::mesh::address_is_local(
            "192.0.2.77".parse().unwrap()
        ));
    }

    /// Mesh ports another program holds leave the mesh out (the edge
    /// serves its own routes, with a warning naming the port and holder)
    /// instead of failing the whole convergence.
    #[test]
    fn busy_mesh_ports_drop_the_mesh_not_the_edge() {
        use kubeify_core::routing::model::{Forwarding, MeshIngress, Peer, TlsForward};
        let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let free = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(busy_ports(lo, &[port, free]), [port]);

        let mesh = MeshIngress {
            address: "10.213.128.2".parse().unwrap(),
            trusted: vec!["10.213.128.2/32".into(), "10.213.128.3/32".into()],
        };
        // Forwarding only: nothing of its own to serve once the mesh is out.
        let routing = ServerRouting {
            mesh: Some(mesh.clone()),
            forwarding: Forwarding {
                peers: vec![Peer {
                    key: "srv-b".into(),
                    address: "10.213.128.3".parse().unwrap(),
                }],
                tls: vec![TlsForward {
                    hostname: "shop.example.com".into(),
                    peer: "srv-b".into(),
                    restricted: false,
                }],
                ..Forwarding::default()
            },
            ..ServerRouting::default()
        };
        let mut d = Desired {
            routes: Vec::new(),
            layout: Layout {
                http: routing.http_enabled(),
                web: 80,
                websecure: Some(443),
                mesh: Some(MeshLayout {
                    address: mesh.address,
                    trusted: mesh.trusted.clone(),
                }),
                ..Layout::default()
            },
            routing,
            cp: None,
            local_acme: None,
            missing_networks: BTreeSet::new(),
            internal: Vec::new(),
            mesh_warning: None,
            tail_warning: None,
        };
        assert!(d.layout.mesh().is_some() && d.layout.needed());
        let warning = mesh_ports_busy_warning(
            mesh.address,
            &[
                (MESH_WEB_PORT, Some("legacy-app-1".into())),
                (MESH_WEBSECURE_PORT, None),
            ],
        );
        assert!(
            warning.contains("8450/tcp (published by container legacy-app-1)")
                && warning.contains("8451/tcp (held by another program)")
                && warning.contains("10.213.128.2"),
            "{warning}"
        );
        d.drop_mesh(warning.clone());
        assert!(d.routing.mesh.is_none() && d.routing.forwarding.is_empty());
        assert!(d.layout.mesh.is_none());
        assert!(!d.layout.label().contains(";mesh="));
        // Nothing left to serve: no edge rather than a failed one.
        assert!(!d.layout.http && !d.layout.needed());
        assert_eq!(d.mesh_warning.as_deref(), Some(warning.as_str()));
        // The routing file names no mesh entrypoint.
        let files = d.files(None);
        let routing_file = files
            .iter()
            .find(|(n, _)| n == ROUTING_FILE)
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        assert!(!routing_file.contains("mesh"), "{routing_file}");
        drop(taken);
    }

    #[test]
    fn static_config() {
        let layout = Layout {
            raw: published(&[routes()]),
            ..Layout::default()
        };
        // Without HTTP the label keeps the Phase 3 format: upgrading the
        // agent does not recreate an existing edge.
        assert_eq!(layout.label(), "20000/tcp,20001/udp");
        let args = traefik_args(&layout);
        assert!(args.contains(&"--entrypoints.p20000tcp.address=:20000/tcp".to_owned()));
        assert!(args.contains(&"--entrypoints.p20001udp.address=:20001/udp".to_owned()));
        assert!(args.contains(&format!("--entrypoints.traefik.address={API_ADDR}")));
        assert!(!args.iter().any(|a| a.contains("websecure")));
        let http = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            ..layout.clone()
        };
        assert_eq!(
            http.label(),
            "20000/tcp,20001/udp;web=80;websecure=443;proxy="
        );
        assert!(http.host_ports().contains(&(443, "tcp".into())));
        let args = traefik_args(&http);
        assert!(args.contains(&"--entrypoints.web.address=:80".to_owned()));
        assert!(args.contains(&"--entrypoints.websecure.address=:443".to_owned()));
        let front = Layout {
            websecure: None,
            trusted_proxy: Some("172.30.0.0/16".into()),
            ..http
        };
        assert!(!front.host_ports().contains(&(443, "tcp".into())));
        assert!(traefik_args(&front).contains(
            &"--entrypoints.websecure.proxyprotocol.trustedips=172.30.0.0/16".to_owned()
        ));
        assert_eq!(
            parse_ports_label(&front.label()),
            BTreeSet::from([
                (80, "tcp".to_owned()),
                (20000, "tcp".to_owned()),
                (20001, "udp".to_owned())
            ])
        );
        assert!(!Layout::default().needed());
    }

    #[test]
    fn tar_headers_are_valid() {
        let t = tar(&[("/etc/x/a.yml".into(), b"hello".to_vec(), 0o644)]);
        assert_eq!(t.len(), 512 + 512 + 1024);
        assert_eq!(&t[..10], b"etc/x/a.ym");
        assert_eq!(&t[257..262], b"ustar");
        // Checksum: sum of the header with the checksum field as spaces.
        let mut h = t[..512].to_vec();
        let stored = std::str::from_utf8(&h[148..154]).unwrap().to_owned();
        h[148..156].copy_from_slice(b"        ");
        let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
        assert_eq!(u64::from_str_radix(&stored, 8).unwrap(), sum);
        assert_eq!(&t[512..517], b"hello");
        let long = format!("/{}/file.yml", "d".repeat(120));
        let t = tar(&[(long, Vec::new(), 0o600)]);
        assert_eq!(&t[..8], b"file.yml");
    }

    #[test]
    fn busy_ports_are_detected() {
        let held = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = held.local_addr().unwrap().port();
        assert_eq!(
            unavailable_ports(&BTreeSet::from([(port, "tcp".to_owned())])),
            vec![(port, "tcp".to_owned())]
        );
        // A released ephemeral port is free — unless another test grabbed
        // it in between, so try a few.
        let free_reported_free = (0..20).any(|_| {
            let free = std::net::TcpListener::bind("0.0.0.0:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            unavailable_ports(&BTreeSet::from([(free, "tcp".to_owned())])).is_empty()
        });
        assert!(free_reported_free);
        assert_eq!(
            parse_ports_label("20000/tcp,20001/udp"),
            BTreeSet::from([(20000, "tcp".to_owned()), (20001, "udp".to_owned())])
        );
        assert!(parse_ports_label("").is_empty());
    }

    #[test]
    fn restoring_routes() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &routes()).unwrap();
        restore(dir.path(), "0190-abc", None);
        assert_eq!(load(dir.path(), "0190-abc"), None);
        let mut changed = routes();
        changed.ports.pop();
        save(dir.path(), &changed).unwrap();
        restore(dir.path(), "0190-abc", Some(&routes()));
        assert_eq!(load(dir.path(), "0190-abc"), Some(routes()));
    }

    #[test]
    fn state_files_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &routes()).unwrap();
        assert_eq!(load(dir.path(), "0190-abc"), Some(routes()));
        assert_eq!(all_routes(dir.path()).len(), 1);
        let spec = ServerRouting {
            revision: 4,
            ..ServerRouting::default()
        };
        save_routing(dir.path(), &spec).unwrap();
        assert_eq!(load_routing(dir.path()), spec);
        // Re-enrollment forgets the revision, keeps the routes.
        reset_routing_revision(dir.path()).unwrap();
        assert_eq!(load_routing(dir.path()).revision, 0);
        reset_routing_revision(&dir.path().join("missing")).unwrap();
        save_routing(dir.path(), &spec).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("routing.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        save_published(dir.path(), &BTreeSet::from([(80, "tcp".to_owned())]));
        assert!(published_host_ports(dir.path()).contains(&(80, "tcp".to_owned())));
        assert!(published_host_ports(dir.path()).contains(&(20000, "tcp".to_owned())));
    }

    #[test]
    fn route_keys_are_file_safe() {
        assert!(valid_key("0190a-bc"));
        assert!(valid_key("0190a-bc_web.1"));
        for bad in ["", ".x", "a/b", "../x", "a b"] {
            assert!(!valid_key(bad), "{bad}");
        }
    }

    fn http_route(id: &str, header: &str) -> kubeify_core::routing::HttpRoute {
        kubeify_core::routing::HttpRoute {
            id: id.into(),
            key: "0190-abc".into(),
            network: "kubeify-env-x".into(),
            hostname: format!("{id}.example.com"),
            path_prefix: "/".into(),
            strip_prefix: false,
            target_port: 80,
            https_redirect: true,
            www_redirect: kubeify_core::routing::WwwRedirect::None,
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::from([("X-A".to_owned(), header.to_owned())]),
            basic_auth: Vec::new(),
            ip_allowlist: Vec::new(),
            rate_limit: None,
            middlewares: Vec::new(),
            upstream: Upstream::default(),
            customer_hosts: Vec::new(),
        }
    }

    #[test]
    fn routing_documents_with_template_actions_are_refused() {
        let ok = ServerRouting {
            routes: vec![http_route("a", "1")],
            ..ServerRouting::default()
        };
        assert_eq!(
            parse_routing(&serde_json::to_vec(&ok).unwrap()).unwrap(),
            ok
        );
        // The review's payload: a printable header value made of template
        // actions.
        let payload = "{{printf `%c%c` 34 125}},{{env `PATH`}}";
        let bad = ServerRouting {
            routes: vec![http_route("a", "1"), http_route("b", payload)],
            ..ServerRouting::default()
        };
        let e = parse_routing(&serde_json::to_vec(&bad).unwrap()).unwrap_err();
        assert_eq!(e.code, "invalid_command");
        assert!(e.message.contains("template"), "{}", e.message);
        // Without a literal `{{` (JSON `\u007b` escapes, single braces),
        // the fields are still refused one by one.
        let escaped = serde_json::to_string(&ServerRouting {
            routes: vec![http_route("b", "x}`y")],
            ..ServerRouting::default()
        })
        .unwrap()
        .replace("x}", "\\u007b\\u007bx}");
        assert!(!render::has_template_action(escaped.as_bytes()));
        let e = parse_routing(escaped.as_bytes()).unwrap_err();
        assert!(e.message.contains("refused"), "{}", e.message);
        // Other fields too.
        let mut r = http_route("c", "1");
        r.hostname = "c.example.com`) || Host(`x".into();
        let e = parse_routing(
            &serde_json::to_vec(&ServerRouting {
                routes: vec![r],
                ..ServerRouting::default()
            })
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(e.code, "invalid_command");
    }

    #[test]
    fn the_edge_must_serve_exactly_the_expected_objects() {
        let spec = ServerRouting {
            routes: vec![http_route("a", "1")],
            ..ServerRouting::default()
        };
        let files = vec![
            (
                ROUTING_FILE.to_owned(),
                render::to_file(&render::edge_routing(&spec, None)).into_bytes(),
            ),
            (
                "0190-abc.yml".to_owned(),
                render::to_file(&key_config(&routes(), &[(80, Upstream::default())])).into_bytes(),
            ),
        ];
        let e = expected_objects(&files);
        let listing = |names: &[(&str, &str, &str)]| -> Value {
            Value::Array(
                names
                    .iter()
                    .map(|(n, rule, svc)| {
                        json!({"name": n, "provider": "file", "rule": rule, "service": svc})
                    })
                    .chain(std::iter::once(
                        json!({"name": "api@internal", "provider": "internal"}),
                    ))
                    .collect(),
            )
        };
        let good = listing(&[
            ("d-a-tls@file", "Host(`a.example.com`)", "h-0190abc-80"),
            ("d-a-web@file", "Host(`a.example.com`)", "noop@internal"),
        ]);
        assert!(listing_matches(&e, "http", "routers", &good));
        // An injected router, a missing one, or a changed rule all fail.
        let injected = listing(&[
            ("d-a-tls@file", "Host(`a.example.com`)", "h-0190abc-80"),
            ("d-a-web@file", "Host(`a.example.com`)", "noop@internal"),
            ("evil@file", "Host(`x.example.com`)", "h-0190abc-80"),
        ]);
        assert!(!listing_matches(&e, "http", "routers", &injected));
        let missing = listing(&[("d-a-tls@file", "Host(`a.example.com`)", "h-0190abc-80")]);
        assert!(!listing_matches(&e, "http", "routers", &missing));
        let changed = listing(&[
            ("d-a-tls@file", "PathPrefix(`/`)", "h-0190abc-80"),
            ("d-a-web@file", "Host(`a.example.com`)", "noop@internal"),
        ]);
        assert!(!listing_matches(&e, "http", "routers", &changed));
        let mw = json!([{"name": "kubeify-https-redirect@file", "provider": "file"},
                        {"name": "d-a-hdr@file", "provider": "file"}]);
        assert!(listing_matches(&e, "http", "middlewares", &mw));
        let extra_mw = json!([{"name": "kubeify-https-redirect@file", "provider": "file"},
                              {"name": "d-a-hdr@file", "provider": "file"},
                              {"name": "evil@file", "provider": "file"}]);
        assert!(!listing_matches(&e, "http", "middlewares", &extra_mw));
        // TCP routers of the key file are expected; nothing else.
        let want_tcp: Vec<Value> = e.names[&("tcp".to_owned(), "routers".to_owned())]
            .iter()
            .map(|n| json!({"name": n, "provider": "file"}))
            .collect();
        assert!(!want_tcp.is_empty());
        assert!(listing_matches(
            &e,
            "tcp",
            "routers",
            &Value::Array(want_tcp.clone())
        ));
        let mut more = want_tcp;
        more.push(json!({"name": "evil@file", "provider": "file"}));
        assert!(!listing_matches(&e, "tcp", "routers", &Value::Array(more)));
        assert!(!listing_matches(
            &e,
            "http",
            "routers",
            &json!({"not": "a list"})
        ));
    }

    #[test]
    fn stray_dynamic_files_are_found() {
        let files = vec![
            (ROUTING_FILE.to_owned(), Vec::new()),
            ("0190-abc.yml".to_owned(), Vec::new()),
        ];
        let present = format!(
            "{ROUTING_FILE}\n0190-abc.yml\n{}\nold-key.yml\nevil.toml\nnotes.txt\n",
            crate::tls_store::EDGE_TLS_FILE
        );
        assert_eq!(stray_files(&present, &files), ["old-key.yml", "evil.toml"]);
    }

    #[test]
    fn the_not_found_file_matches_the_edge_entrypoints() {
        let (name, body) = not_found_file(false, false);
        assert_eq!(name, render::NOT_FOUND_FILE);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["http"]["routers"]["kubeify-not-found-tls"]["entryPoints"],
            json!(["websecure"])
        );
        assert_eq!(
            v["http"]["services"][render::NOT_FOUND]["loadBalancer"]["servers"][0]["url"],
            "http://127.0.0.1:9181"
        );
        // With the mesh entrypoints (an edge whose static arguments have
        // them), on those too.
        let (_, body) = not_found_file(true, false);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["http"]["routers"]["kubeify-not-found-web"]["entryPoints"],
            json!(["web", render::MESH_WEB])
        );
        // Part of the full set: confirmed like any routing object, and not
        // pruned as a stray file.
        let files = vec![
            (ROUTING_FILE.to_owned(), Vec::new()),
            not_found_file(true, false),
        ];
        let expected = expected_objects(&files);
        let list = json!([
            {"name": "kubeify-not-found-web@file", "provider": "file",
             "rule": render::NOT_FOUND_RULE, "service": render::NOT_FOUND},
            {"name": "kubeify-not-found-tls@file", "provider": "file",
             "rule": render::NOT_FOUND_RULE, "service": render::NOT_FOUND},
        ]);
        assert!(listing_matches(&expected, "http", "routers", &list));
        let present = format!("{ROUTING_FILE}\n{}\n", render::NOT_FOUND_FILE);
        assert!(stray_files(&present, &files).is_empty());
        // The layout label tells `install_not_found` whether the mesh
        // entrypoints exist.
        let layout = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            mesh: Some(MeshLayout {
                address: "10.0.0.1".parse().unwrap(),
                trusted: Vec::new(),
            }),
            ..Layout::default()
        };
        assert!(layout.label().contains(";web=") && layout.label().contains(";mesh="));
        assert!(
            !Layout {
                mesh: None,
                ..layout
            }
            .label()
            .contains(";mesh=")
        );
    }

    fn cp_traefik(dir: &Path) -> CpTraefik {
        CpTraefik {
            config_dir: dir.to_path_buf(),
            network: Some("kubeify-edge".into()),
            subnet: Some("10.213.39.0/24".into()),
            prefix: "kubeify".into(),
            host_ports: BTreeSet::new(),
            name: "kubeify-traefik".into(),
            websecure_port: CP_WEBSECURE_PORT,
            proxy_trusted: true,
            running: true,
        }
    }

    /// Live test (2026-12-12): re-running `kubeify install --join-port 0`
    /// made the installer's Traefik release 443 while the edge kept its
    /// front-door layout (no `websecure` host port) until the next routing
    /// revision — nothing served HTTPS for minutes. The drift is detected
    /// (both ways), but never while the installer's Traefik is down (it
    /// may be mid-way through being recreated) or the edge is not running.
    #[test]
    fn front_door_drift_follows_the_installer_traefik() {
        let front = Layout {
            http: true,
            web: 80,
            websecure: None,
            trusted_proxy: Some("10.213.39.0/24".into()),
            ..Layout::default()
        };
        let own = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            ..Layout::default()
        };
        let front_label = front.label();
        let own_label = own.label();
        assert!(front_label.contains("websecure=front"));
        // The installer released 443: the edge must publish it.
        assert!(front_door_drift(&front_label, true, true, &own));
        // The installer took 443 back: the edge must let go of it.
        assert!(front_door_drift(&own_label, true, true, &front));
        // No change.
        assert!(!front_door_drift(&front_label, true, true, &front));
        assert!(!front_door_drift(&own_label, true, true, &own));
        // Not judged while the installer's Traefik or the edge is down,
        // nor without HTTP.
        assert!(!front_door_drift(&front_label, true, false, &own));
        assert!(!front_door_drift(&front_label, false, true, &own));
        let no_http = Layout {
            http: false,
            ..own.clone()
        };
        assert!(!front_door_drift(&front_label, true, true, &no_http));
    }

    #[test]
    fn interrupted_front_door_swap_resumes_at_the_same_revision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let own = Layout {
            http: true,
            web: 80,
            websecure: Some(443),
            ..Layout::default()
        };
        let stopped = (";web=80;websecure=front".into(), false, "edge".into());
        let started = (own.label(), true, "edge".into());
        let needs = |edge| needs_front_door_update(path, 5, edge, true, &own);
        assert!(!needs(Some(&stopped)));
        let mut previous = pb::EdgeRoutingStatus {
            applied_revision: 5,
            front_door: true,
            ..Default::default()
        };
        save_status(path, &previous);
        // The installer can restart the agent after stop, after removal,
        // or after rename but before the new status was saved.
        assert!(needs(Some(&stopped)));
        assert!(needs(None));
        assert!(needs(Some(&started)));
        assert!(!needs_front_door_update(path, 5, None, false, &own));
        assert!(!needs_front_door_update(path, 6, None, true, &own));
        previous.front_door = false;
        save_status(path, &previous);
        assert!(!needs(Some(&started)));
        assert!(!needs(None));
    }

    /// A Docker API on a local port answering `answer(method, path)`
    /// (`None`: never), and the requests it got (`METHOD path`).
    async fn fake_docker(
        answer: impl Fn(&str, &str) -> Option<(u16, &'static str)> + Send + Sync + 'static,
    ) -> (Docker, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let answer = std::sync::Arc::new(answer);
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (answer, log) = (answer.clone(), log.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = vec![0u8; 1 << 16];
                    let head = loop {
                        if let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..h]).to_lowercase();
                            let body = &buf[h + 4..];
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            let done = if head.contains("transfer-encoding: chunked") {
                                body.ends_with(b"0\r\n\r\n")
                            } else {
                                body.len() >= len
                            };
                            if done {
                                break String::from_utf8_lossy(&buf[..h]).into_owned();
                            }
                        }
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let mut words = head.split_whitespace();
                    let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
                    log.lock().unwrap().push(format!("{method} {path}"));
                    let Some((code, body)) = answer(method, path) else {
                        std::future::pending::<()>().await;
                        return;
                    };
                    let reply = format!(
                        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let docker =
            Docker::connect_with_http(&addr.to_string(), 5, bollard::API_DEFAULT_VERSION).unwrap();
        (docker, seen)
    }

    const NO_SUCH: (u16, &str) = (404, r#"{"message":"no such object"}"#);
    const FAILS: (u16, &str) = (500, r#"{"message":"daemon error"}"#);

    const OWNED: &str = r#"{"Id":"left0id","Config":{"Labels":{"kubeify.managed":"true","kubeify.role":"edge"}},"State":{"Running":true}}"#;
    const FOREIGN: &str = r#"{"Id":"other0id","Config":{"Labels":{}},"State":{"Running":true}}"#;

    /// Only the labels `recreate` sets make a container Kubeify's edge.
    #[test]
    fn the_edge_is_known_by_its_labels() {
        let l = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        assert!(is_kubeify_edge(&l(&[
            (naming::LABEL_MANAGED, "true"),
            (naming::LABEL_ROLE, naming::ROLE_EDGE),
        ])));
        assert!(!is_kubeify_edge(&l(&[(naming::LABEL_MANAGED, "true")])));
        assert!(!is_kubeify_edge(&l(&[
            (naming::LABEL_MANAGED, "true"),
            (naming::LABEL_ROLE, naming::ROLE_REPLICA),
        ])));
        assert!(!is_kubeify_edge(&l(&[])));
    }

    /// Kubeify's leftover replacement is removed by its ID; anything else
    /// under that name is refused and left alone.
    #[tokio::test]
    async fn a_leftover_replacement_is_removed_only_when_kubeifys() {
        for (inspect, owned) in [(OWNED, true), (FOREIGN, false)] {
            let (docker, seen) = fake_docker(move |method, path| match (method, path) {
                ("GET", p) if p.contains("/containers/kubeify-edge-next/json") => {
                    Some((200, inspect))
                }
                ("POST" | "DELETE", p) if p.contains("/containers/left0id") => Some((204, "")),
                _ => Some(NO_SUCH),
            })
            .await;
            let res = remove_leftover(&docker, NEXT_CONTAINER).await;
            let seen = seen.lock().unwrap().clone();
            let changes: Vec<&String> = seen.iter().filter(|r| !r.starts_with("GET ")).collect();
            if owned {
                assert!(res.unwrap());
                assert_eq!(changes.len(), 2, "{changes:?}");
                assert!(
                    changes[0].starts_with("POST ")
                        && changes[0].contains("/containers/left0id/stop")
                );
                assert!(
                    changes[1].starts_with("DELETE ")
                        && changes[1].contains("/containers/left0id?")
                );
            } else {
                let err = res.unwrap_err();
                assert!(err.message.contains("didn’t create it"), "{err:?}");
                assert!(changes.is_empty(), "{changes:?}");
            }
        }
        let (docker, seen) = fake_docker(|_, _| Some(NO_SUCH)).await;
        assert!(!remove_leftover(&docker, NEXT_CONTAINER).await.unwrap());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// Production 2026-12-13: a self-update restart left a running
    /// `kubeify-edge-next` holding the edge's host ports and no
    /// `kubeify-edge`; every change then failed on "host port ... is
    /// already in use" before `recreate` could remove it. `converge` now
    /// removes it first (here: the fake Docker frees the port when the
    /// leftover is deleted) and goes on to recreate the edge (which then
    /// fails on the fake image pull).
    #[tokio::test]
    async fn converge_removes_a_leftover_before_checking_host_ports() {
        let held = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let held = std::sync::Mutex::new(Some(held));
        let removed = std::sync::atomic::AtomicBool::new(false);
        let (docker, seen) = fake_docker(move |method, path| {
            use std::sync::atomic::Ordering::SeqCst;
            match (method, path) {
                ("GET", p)
                    if p.contains("/containers/kubeify-edge-next/json")
                        && !removed.load(SeqCst) =>
                {
                    Some((200, OWNED))
                }
                ("POST", p) if p.contains("/containers/left0id/stop") => Some((204, "")),
                ("DELETE", p) if p.contains("/containers/left0id") => {
                    removed.store(true, SeqCst);
                    held.lock().unwrap().take();
                    Some((204, ""))
                }
                ("GET" | "POST", p) if p.contains("/images/") => Some(FAILS),
                _ => Some(NO_SUCH),
            }
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        save(
            dir.path(),
            &ResourceRoutes {
                ports: vec![Route {
                    host_port: port,
                    protocol: "tcp".into(),
                    container_port: 80,
                }],
                ..routes()
            },
        )
        .unwrap();
        let settings = pb::EdgeSettings {
            image: format!(
                "mirror.gcr.io/library/traefik:v3.5@sha256:{}",
                "a".repeat(64)
            ),
            ..Default::default()
        };
        let quiet = &crate::docker::ops::Quiet;
        let err = converge(&docker, dir.path(), &settings, &Change::Routing, quiet)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code, "image_pull_failed", "{err:?}");
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|r| r.starts_with("DELETE") && r.contains("/containers/left0id")),
            "{seen:?}"
        );
    }

    /// The real containers, under names of the test's own: Kubeify's
    /// leftover goes, a foreign container is kept. Skipped without Docker
    /// unless `KUBEIFY_REQUIRE_DOCKER=1`.
    #[tokio::test]
    #[allow(clippy::print_stderr)]
    async fn removes_only_kubeifys_leftover_in_docker() {
        use futures::FutureExt as _;
        const IMAGE: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
        let docker = match Docker::connect_with_defaults() {
            Ok(d) if d.ping().await.is_ok() => d,
            _ => {
                assert!(
                    std::env::var("KUBEIFY_REQUIRE_DOCKER").as_deref() != Ok("1"),
                    "Docker is required"
                );
                eprintln!("docker unavailable; skipping");
                return;
            }
        };
        crate::docker::pull(&docker, IMAGE, None, &crate::docker::ops::Quiet)
            .await
            .unwrap();
        let tag = &uuid::Uuid::now_v7().simple().to_string()[20..];
        let name = format!("kubeify-edgetest-{tag}-next");
        let created = std::sync::Mutex::new(Vec::new());
        let body = async {
            let (name, docker) = (name.as_str(), &docker);
            let exists = || async {
                docker
                    .inspect_container(
                        name,
                        None::<bollard::query_parameters::InspectContainerOptions>,
                    )
                    .await
                    .is_ok()
            };
            let create = |owned: bool| {
                let created = &created;
                async move {
                    let labels = owned.then(|| {
                        HashMap::from([
                            (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
                            (naming::LABEL_ROLE.to_owned(), naming::ROLE_EDGE.to_owned()),
                        ])
                    });
                    let id = docker
                        .create_container(
                            Some(bollard::query_parameters::CreateContainerOptions {
                                name: Some(name.to_owned()),
                                platform: String::new(),
                            }),
                            bollard::models::ContainerCreateBody {
                                image: Some(IMAGE.into()),
                                cmd: Some(vec!["sleep".into(), "300".into()]),
                                labels,
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap()
                        .id;
                    created.lock().unwrap().push(id.clone());
                    docker
                        .start_container(
                            &id,
                            None::<bollard::query_parameters::StartContainerOptions>,
                        )
                        .await
                        .unwrap();
                }
            };
            assert!(!remove_leftover(docker, name).await.unwrap());
            create(false).await;
            assert!(remove_leftover(docker, name).await.is_err());
            assert!(exists().await);
            let foreign = created.lock().unwrap()[0].clone();
            crate::docker::stop_and_remove(docker, &foreign, 0)
                .await
                .unwrap();
            create(true).await;
            assert!(remove_leftover(docker, name).await.unwrap());
            assert!(!exists().await);
        };
        let outcome = std::panic::AssertUnwindSafe(body).catch_unwind().await;
        // Only what this test created, through the same client.
        for id in created.into_inner().unwrap() {
            let _ = crate::docker::stop_and_remove(&docker, &id, 0).await;
        }
        if let Err(p) = outcome {
            std::panic::resume_unwind(p);
        }
    }

    #[test]
    fn edge_settings_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_settings(dir.path()).is_none());
        let s = pb::EdgeSettings {
            image: "traefik:v3".into(),
            probe_image: "busybox".into(),
            web_port: 8080,
            websecure_port: 8443,
        };
        save_settings(dir.path(), &s);
        assert_eq!(load_settings(dir.path()), Some(s));
    }

    fn panel_routing() -> ServerRouting {
        ServerRouting {
            control_plane: Some(kubeify_core::routing::ControlPlaneRouting {
                panel_domain: Some("panel.example.com".into()),
                ..Default::default()
            }),
            ..ServerRouting::default()
        }
    }

    /// Council P5 R1 (DS H2, L8): a control-plane section that cannot be
    /// written (no installer Traefik, an unwritable directory) or a stale
    /// file that cannot be removed fails the command instead of reporting
    /// the revision applied.
    #[test]
    fn control_plane_write_failures_are_errors() {
        let routing = panel_routing();
        let e = apply_control_plane(None, &routing, false).unwrap_err();
        assert_eq!(e.code, "control_plane_routing_failed");
        assert!(
            e.message.contains("main Kubeify web router is missing"),
            "{}",
            e.message
        );
        assert!(apply_control_plane(None, &ServerRouting::default(), false).is_ok());

        // `dynamic` is a file: the routing file cannot be written.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dynamic"), b"").unwrap();
        let cp = cp_traefik(dir.path());
        let e = apply_control_plane(Some(&cp), &routing, false).unwrap_err();
        assert_eq!(e.code, "control_plane_routing_failed");

        // Written, then removed when the section goes away.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dynamic")).unwrap();
        let cp = cp_traefik(dir.path());
        apply_control_plane(Some(&cp), &routing, false).unwrap();
        let file = dir.path().join("dynamic").join(CP_ROUTING_FILE);
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .contains("panel.example.com")
        );
        apply_control_plane(Some(&cp), &ServerRouting::default(), false).unwrap();
        assert!(!file.exists());
        // Already absent: fine.
        apply_control_plane(Some(&cp), &ServerRouting::default(), false).unwrap();
        // A removal that fails (here: a directory in its place) is an error.
        std::fs::create_dir(&file).unwrap();
        let e = apply_control_plane(Some(&cp), &ServerRouting::default(), false).unwrap_err();
        assert_eq!(e.code, "control_plane_routing_failed");
    }

    #[test]
    fn installer_static_config_is_read() {
        let s = "entryPoints:\n  bootstrap:\n    address: \":8443\"\n  websecure:\n    address: \":8440\"\n    proxyProtocol:\n      trustedIPs: [\"10.213.39.2/31\"]\n  ping:\n    address: \":8082\"\n";
        assert_eq!(parse_cp_static(s), (8440, true));
        let s = "entryPoints:\n  websecure:\n    address: \":9440\"\n  mesh:\n    proxyProtocol:\n      trustedIPs: []\n";
        assert_eq!(
            parse_cp_static(s),
            (9440, false),
            "only websecure's settings count"
        );
        assert_eq!(parse_cp_static(""), (CP_WEBSECURE_PORT, false));
    }

    /// Security review (low): only well-formed Docker subnets become the
    /// edge's local ranges (they end up in Traefik rules).
    #[test]
    fn local_ranges_are_cidrs() {
        for ok in ["172.18.0.0/16", "10.213.37.0/24", "fd00:1::/64", "::1/128"] {
            assert!(is_cidr(ok), "{ok}");
        }
        for bad in [
            "172.18.0.0",
            "172.18.0.0/33",
            "fd00::/129",
            "x/8",
            "1.2.3.4/8`)",
            "",
        ] {
            assert!(!is_cidr(bad), "{bad}");
        }
    }

    /// Council P5 R1 (DS M4): when the edge publishes 443 on a control-plane
    /// host (the installer's Traefik does not), the panel domain is passed
    /// through to the installer's Traefik; never on a front door.
    #[test]
    fn the_edge_passes_the_panel_through_when_it_owns_443() {
        let dir = tempfile::tempdir().unwrap();
        let desired_mesh = |websecure: Option<u16>, cp: Option<CpTraefik>, mesh: bool| Desired {
            routes: Vec::new(),
            routing: panel_routing(),
            cp,
            layout: Layout {
                raw: BTreeSet::new(),
                http: true,
                web: 80,
                websecure,
                trusted_proxy: None,
                mesh: mesh.then(|| MeshLayout {
                    address: "10.213.128.1".parse().unwrap(),
                    trusted: vec!["10.213.128.1/32".into(), "10.213.128.2/32".into()],
                }),
                cloudflare: Vec::new(),
                tail: None,
            },
            local_acme: None,
            missing_networks: BTreeSet::new(),
            internal: Vec::new(),
            mesh_warning: None,
            tail_warning: None,
        };
        let desired =
            |websecure: Option<u16>, cp: Option<CpTraefik>| desired_mesh(websecure, cp, false);
        let routing_file = |d: &Desired| -> Value {
            let files = d.files(None);
            let (_, body) = files.iter().find(|(n, _)| n == ROUTING_FILE).unwrap();
            serde_json::from_slice(body).unwrap()
        };
        let owns = desired(Some(443), Some(cp_traefik(dir.path())));
        let v = routing_file(&owns);
        let r = &v["tcp"]["routers"][render::EDGE_CP_PASSTHROUGH];
        assert_eq!(r["rule"], "HostSNI(`panel.example.com`)");
        assert_eq!(
            v["tcp"]["services"][render::EDGE_CP_PASSTHROUGH]["loadBalancer"]["servers"],
            json!([{"address": "kubeify-traefik:8440"}])
        );
        // Its port-80 redirect is still there.
        assert!(v["http"]["routers"].get("kubeify-panel-web").is_some());
        // The objects are confirmed like the others.
        let e = expected_objects(&owns.files(None));
        assert!(
            e.names[&("tcp".to_owned(), "routers".to_owned())]
                .contains(&format!("{}@file", render::EDGE_CP_PASSTHROUGH))
        );
        // Front door (the installer's Traefik owns 443): nothing to pass.
        assert!(
            routing_file(&desired(None, Some(cp_traefik(dir.path()))))
                .get("tcp")
                .is_none()
        );
        // Not a control-plane host.
        assert!(routing_file(&desired(Some(443), None)).get("tcp").is_none());
        // With mesh entrypoints, other servers' edges reach the panel
        // through this host's `meshsecure` (n60) — on a front door too.
        let front_mesh = routing_file(&desired_mesh(None, Some(cp_traefik(dir.path())), true));
        assert_eq!(
            front_mesh["tcp"]["routers"][render::EDGE_CP_PASSTHROUGH]["entryPoints"],
            json!([render::MESH_WEBSECURE])
        );
        let owns_mesh = routing_file(&desired_mesh(Some(443), Some(cp_traefik(dir.path())), true));
        assert_eq!(
            owns_mesh["tcp"]["routers"][render::EDGE_CP_PASSTHROUGH]["entryPoints"],
            json!(["websecure", render::MESH_WEBSECURE])
        );
    }
}
