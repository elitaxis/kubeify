//! The per-server edge router: `kubeify-edge`, a Kubeify-managed Traefik
//! that owns every published host port on the server.
//!
//! ```text
//!   client ─▶ host:20000 ─▶ kubeify-edge (entrypoint p20000tcp)
//!                              └─ TCP/UDP router ─▶ service: replicas "<container>:<port>"
//!                                 (file provider; edge is attached to each environment network)
//! ```
//!
//! Replicas never publish host ports themselves, so any number of them (and
//! the old and new generation during a rollout) can serve one published
//! port; switching traffic is a dynamic configuration change that Traefik
//! applies without dropping the listener. The agent confirms every change
//! through Traefik's API (bound to the container's loopback only) before a
//! rollout continues.
//!
//! State: one JSON file per resource under `<state>/edge/routes/` (ports,
//! network, current backends). The Traefik static configuration
//! (entrypoints) is derived from all of them; when the set of published
//! ports changes, the edge container is recreated with the new port
//! bindings (a short interruption of the server's other published ports —
//! the documented limit until Phase 5 moves raw ports to long-lived
//! entrypoints). Phase 5 adds the `web`/`websecure` entrypoints, HTTP
//! routers for domains and certificates to the same container and
//! configuration directory.
//!
//! A change never leaves the edge down: host ports that are new to it are
//! test-bound first (a port another program holds fails that change with
//! `host_port_in_use` before anything is touched), and if the recreated
//! edge still does not start, the changed resource's routes go back to
//! what they were and the edge is recreated with the last working set.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration;

use bollard::Docker;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{RuntimeError, connect, exec};

/// Where Traefik reads dynamic configuration inside the edge container.
pub const DYNAMIC_DIR: &str = "/etc/kubeify-edge/dynamic";
/// Traefik's API/ping entrypoint (container loopback only).
pub const API_ADDR: &str = "127.0.0.1:9180";
/// Label recording the published ports the edge was created with.
pub const LABEL_PORTS: &str = "kubeify.edge.ports";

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
    /// Resource ID.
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

/// Traefik dynamic configuration for one resource (empty without
/// backends, which removes its routers).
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

/// Traefik's command line for a set of published ports.
#[must_use]
pub fn traefik_args(ports: &BTreeSet<(u16, String)>) -> Vec<String> {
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
    for (port, proto) in ports {
        args.push(format!(
            "--entrypoints.{}.address=:{port}/{proto}",
            entrypoint(*port, proto)
        ));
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

fn routes_dir(edge_dir: &Path) -> std::path::PathBuf {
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

fn save(edge_dir: &Path, r: &ResourceRoutes) -> Result<(), RuntimeError> {
    let dir = routes_dir(edge_dir);
    let io = |e: std::io::Error| RuntimeError::new("edge_failed", format!("edge state: {e}"));
    std::fs::create_dir_all(&dir).map_err(io)?;
    let tmp = dir.join(format!(".{}.json.tmp", r.resource_id));
    let bytes = serde_json::to_vec_pretty(r)
        .map_err(|e| RuntimeError::new("edge_failed", e.to_string()))?;
    std::fs::write(&tmp, bytes).map_err(io)?;
    std::fs::rename(&tmp, dir.join(format!("{}.json", r.resource_id))).map_err(io)
}

/// The routes of one resource, if it has any.
#[must_use]
pub fn load(edge_dir: &Path, resource_id: &str) -> Option<ResourceRoutes> {
    load_all(edge_dir)
        .into_iter()
        .find(|r| r.resource_id == resource_id)
}

/// Staging directory for configuration files (not watched by Traefik).
pub const STAGING_DIR: &str = "/etc/kubeify-edge/staging";

/// Writes resource configuration files into the edge container. On a
/// running edge every file is staged outside the watched directory first
/// and then renamed into place (atomic on one filesystem), so Traefik never
/// reads a half-written file: a partial file would briefly drop the
/// resource's TCP routers and the entrypoint would answer with Traefik's
/// HTTP fallback (404) until the next change.
async fn upload(
    docker: &Docker,
    routes: &[ResourceRoutes],
    blank: &[&str],
    running: bool,
) -> Result<(), RuntimeError> {
    let mut files: Vec<(String, Vec<u8>)> = routes
        .iter()
        .map(|r| {
            (
                format!("{}.yml", r.resource_id),
                dynamic_config(r).to_string().into_bytes(),
            )
        })
        .collect();
    files.extend(blank.iter().map(|id| (format!("{id}.yml"), b"{}".to_vec())));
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
            naming::EDGE_CONTAINER,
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
    let out = exec(docker, naming::EDGE_CONTAINER, cmd, Duration::from_secs(10)).await?;
    if out.exit_code == 0 {
        Ok(())
    } else {
        Err(RuntimeError::new(
            "edge_failed",
            format!("installing the edge configuration: {}", out.output.trim()),
        ))
    }
}

async fn api_get(docker: &Docker, path: &str) -> Option<Value> {
    let out = exec(
        docker,
        naming::EDGE_CONTAINER,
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
    )
    .await
    .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    serde_json::from_str(&out.output).ok()
}

/// Waits until Traefik serves exactly the configuration of `r`.
async fn confirm(docker: &Docker, r: &ResourceRoutes) -> Result<(), RuntimeError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut reuploaded = false;
    loop {
        let mut ok = true;
        for p in &r.ports {
            let svc = service_name(&r.resource_id, p);
            let got = api_get(docker, &format!("/api/{}/services/{svc}@file", p.protocol)).await;
            let servers: BTreeSet<String> = got
                .as_ref()
                .and_then(|v| v["loadBalancer"]["servers"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|s| s["address"].as_str().map(str::to_owned))
                .collect();
            let want: BTreeSet<String> = r
                .backends
                .iter()
                .map(|b| format!("{b}:{}", p.container_port))
                .collect();
            if servers != want {
                ok = false;
                break;
            }
        }
        if ok {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(RuntimeError::new(
                "edge_failed",
                "the edge router did not apply the new routes in time",
            ));
        }
        // A file read mid-write is re-read on the next change: re-upload
        // once if the first attempt does not show up.
        if !reuploaded && deadline - tokio::time::Instant::now() < Duration::from_secs(15) {
            upload(docker, std::slice::from_ref(r), &[], true).await?;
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
        "the edge router did not become ready",
    ))
}

/// (Re)creates the edge for `ports`, attached to `networks`, loaded with
/// `routes`. Removes it when `ports` is empty.
async fn recreate(
    docker: &Docker,
    settings: &pb::EdgeSettings,
    ports: &BTreeSet<(u16, String)>,
    routes: &[ResourceRoutes],
    report: &dyn super::Report,
) -> Result<(), RuntimeError> {
    super::stop_and_remove(docker, naming::EDGE_CONTAINER, 5).await?;
    if ports.is_empty() {
        return Ok(());
    }
    report.log(
        pb::log_chunk::Stream::System,
        &format!(
            "[edge] (re)starting the edge router for ports {}",
            ports_label(ports)
        ),
    );
    super::pull(docker, &settings.image, None, &super::ops::Quiet).await?;
    let mut bindings = HashMap::new();
    let mut exposed = Vec::new();
    for (port, proto) in ports {
        let key = format!("{port}/{proto}");
        exposed.push(key.clone());
        bindings.insert(
            key,
            Some(vec![bollard::models::PortBinding {
                host_ip: None,
                host_port: Some(port.to_string()),
            }]),
        );
    }
    let labels = HashMap::from([
        (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (naming::LABEL_ROLE.to_owned(), naming::ROLE_EDGE.to_owned()),
        (LABEL_PORTS.to_owned(), ports_label(ports)),
    ]);
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(naming::EDGE_CONTAINER.to_owned()),
                platform: String::new(),
            }),
            bollard::models::ContainerCreateBody {
                image: Some(settings.image.clone()),
                cmd: Some(traefik_args(ports)),
                labels: Some(labels),
                exposed_ports: Some(exposed),
                host_config: Some(bollard::models::HostConfig {
                    port_bindings: Some(bindings),
                    cap_drop: Some(vec!["ALL".into()]),
                    security_opt: Some(vec!["no-new-privileges:true".into()]),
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
        .map_err(|e| RuntimeError::docker("edge_failed", "creating the edge router", &e))?;
    // Configuration lands in the container's own filesystem before start
    // (no host bind mount: works with every Docker setup).
    upload(docker, routes, &[], false).await?;
    let networks: BTreeSet<&str> = routes.iter().map(|r| r.network.as_str()).collect();
    for n in networks {
        connect(docker, n, naming::EDGE_CONTAINER, None).await?;
    }
    docker
        .start_container(
            naming::EDGE_CONTAINER,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
        .map_err(|e| {
            RuntimeError::docker(
                "edge_failed",
                "starting the edge router (is a published port already in use on the host?)",
                &e,
            )
        })?;
    wait_ready(docker).await
}

async fn current_ports(docker: &Docker) -> Option<(String, bool, String)> {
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

/// The ports the running edge was created with (its label).
fn parse_ports_label(label: &str) -> BTreeSet<(u16, String)> {
    label
        .split(',')
        .filter_map(|p| {
            let (port, proto) = p.split_once('/')?;
            Some((port.parse().ok()?, proto.to_owned()))
        })
        .collect()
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
/// waits until the edge serves them.
pub async fn apply(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    routes: ResourceRoutes,
    report: &dyn super::Report,
) -> Result<(), RuntimeError> {
    let previous = load(edge_dir, &routes.resource_id);
    if routes.ports.is_empty() && previous.is_none() {
        return Ok(());
    }
    save(edge_dir, &routes)?;
    let all: Vec<ResourceRoutes> = load_all(edge_dir)
        .into_iter()
        .filter(|r| !r.ports.is_empty())
        .collect();
    let ports = published(&all);
    let current = current_ports(docker).await;
    let up_to_date = current.as_ref().is_some_and(|(label, running, image)| {
        *running && *label == ports_label(&ports) && *image == settings.image
    });
    if !up_to_date {
        // Ports the running edge does not hold yet must be free on the
        // host: otherwise only this change fails.
        let held = match &current {
            Some((label, true, _)) => parse_ports_label(label),
            _ => BTreeSet::new(),
        };
        let fresh: BTreeSet<(u16, String)> = ports.difference(&held).cloned().collect();
        let busy = unavailable_ports(&fresh);
        if !busy.is_empty() {
            restore(edge_dir, &routes.resource_id, previous.as_ref());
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
        if let Err(e) = recreate(docker, settings, &ports, &all, report).await {
            // Never leave the edge down: back to the last working set.
            restore(edge_dir, &routes.resource_id, previous.as_ref());
            let last: Vec<ResourceRoutes> = load_all(edge_dir)
                .into_iter()
                .filter(|r| !r.ports.is_empty())
                .collect();
            let last_ports = published(&last);
            report.log(
                pb::log_chunk::Stream::System,
                "[edge] the new port set did not start; restoring the previous edge router",
            );
            if let Err(e2) = recreate(docker, settings, &last_ports, &last, report).await {
                tracing::error!(error = %e2.message, "cannot restore the edge router");
            }
            return Err(e);
        }
        if ports.is_empty() {
            return Ok(());
        }
    } else {
        connect(docker, &routes.network, naming::EDGE_CONTAINER, None).await?;
        upload(docker, std::slice::from_ref(&routes), &[], true).await?;
    }
    if routes.ports.is_empty() {
        return Ok(());
    }
    confirm(docker, &routes).await
}

/// Forgets a resource's routes (and its published ports).
pub async fn remove(
    docker: &Docker,
    edge_dir: &Path,
    settings: &pb::EdgeSettings,
    resource_id: &str,
    report: &dyn super::Report,
) -> Result<(), RuntimeError> {
    let path = routes_dir(edge_dir).join(format!("{resource_id}.json"));
    if !path.exists() {
        return Ok(());
    }
    std::fs::remove_file(&path)
        .map_err(|e| RuntimeError::new("edge_failed", format!("edge state: {e}")))?;
    let all: Vec<ResourceRoutes> = load_all(edge_dir)
        .into_iter()
        .filter(|r| !r.ports.is_empty())
        .collect();
    let ports = published(&all);
    match current_ports(docker).await {
        Some((label, true, image)) if label == ports_label(&ports) && image == settings.image => {
            upload(docker, &[], &[resource_id], true).await
        }
        Some(_) | None if !ports.is_empty() => {
            recreate(docker, settings, &ports, &all, report).await
        }
        _ => super::stop_and_remove(docker, naming::EDGE_CONTAINER, 5).await,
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
    fn static_config() {
        let ports = published(&[routes()]);
        assert_eq!(ports_label(&ports), "20000/tcp,20001/udp");
        let args = traefik_args(&ports);
        assert!(args.contains(&"--entrypoints.p20000tcp.address=:20000/tcp".to_owned()));
        assert!(args.contains(&"--entrypoints.p20001udp.address=:20001/udp".to_owned()));
        assert!(args.contains(&format!("--entrypoints.traefik.address={API_ADDR}")));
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
    }
}
