//! Routing (Phase 5): from domains and settings to each server's edge.
//!
//! ```text
//!  API (domains, settings, resource/environment/project delete+restore,
//!       resource moved to another server)
//!                         ──commit──▶ kick(server) / kick_all
//!  deployment succeeded ──▶ kick_after_deploy(server)
//!  agent (re)connects ──▶ kick(server) on the instance holding its stream
//!  agent starts/stops announcing `routing_mesh_ingress` ──▶ every server
//!  mesh change (a mesh address included), mesh status change,
//!  `admin open-bootstrap`, `kubeify restore` host adoption
//!  (NOTIFY, any instance) ──▶ kick_all
//!  `routing` leader (on every kick on any instance via `wake`, after a
//!                   deployment, at least every 60 s)
//!                                  ──▶ generated / preview domains, preview
//!                                      URLs (kick the servers they touched)
//!                   (every 3 min)  ──▶ sync_server(every server that routes)
//!  sync_server: lock server_routing row, build the document
//!               (kubeify_core::routing::ServerRouting), bump the revision when its
//!               hash changed, certs::hosts::set_routed_hosts (same transaction),
//!               commit, then EdgeApplyRouting (sealed) to the agent and record
//!               the applied revision / error (a confirmed revision wakes the
//!               certificates leader: HTTP-01 orders of newly routed names wait
//!               for it, `certs::issue::route_pending`)
//! ```
//!
//! The document holds everything the agent needs except the replicas: it
//! renders routers and middlewares from it and keeps the services pointing
//! at whatever replicas currently serve (the Phase 3 atomic switch), so a
//! domain change never needs a deploy and a deploy never needs a routing
//! push. Pushes are idempotent and revisioned; the agent ignores older
//! revisions, so concurrent pushes from the loop and the API are harmless.

pub mod dns;
pub mod domains;
pub mod origin;

use std::net::IpAddr;
use std::time::Duration;

use kubeify_core::deploy::naming;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::routing::middleware::MiddlewareConfig;
use kubeify_core::routing::model::{
    AcmeTarget, Forwarding, MESH_INGRESS_CAPABILITY, MeshIngress, PanelForward, Peer,
    TAILSCALE_INGRESS_CAPABILITY, TailscaleIngress, UpstreamScheme, WwwRedirect, parse_cidr,
};
use kubeify_core::routing::names::{self, Base};
use kubeify_core::routing::{
    ControlPlaneRouting, HttpRoute, RateLimit, ServerRouting, Upstream, forward,
};
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::routing as db;
use kubeify_db::{LeaderConfig, LeaderElection, Leadership};
use kubeify_proto::agent::v1 as pb;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, AuditTarget};
use crate::certs::hosts::{EdgeTarget, RoutedHost};
use crate::secrets::SecretContext;
use crate::state::AppState;
use kubeify_db::servers::CommandState;

/// Leader role of the routing reconciler.
pub const ROLE: &str = "routing";
/// Longest the leader waits before naming new generated / preview
/// domains. Changes that can create candidates (resources created, moved,
/// restored or deployed, a container port found, environments restored,
/// pull request previews activated) wake it
/// on any instance ([`wake_generated`], [`crate::wake`]); this is the
/// backstop for a lost notification or a change without a wake-up.
pub const INTERVAL: Duration = Duration::from_secs(60);

fn generated_wake() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// Wakes this instance's generated-domain pass (when it leads `routing`).
pub fn wake_generated() {
    generated_wake().notify_one();
}

/// Something that may need a generated or preview domain changed (after
/// commit): wakes the `routing` leader's pass on whichever instance holds
/// it.
pub fn generated_changed(state: &AppState) {
    crate::wake::changed(state, crate::wake::Scheduler::Routing);
}
/// How often the leader re-syncs every server (a backstop: changes kick
/// the servers they affect at once).
pub const BACKSTOP_INTERVAL: Duration = Duration::from_secs(180);
/// Bursts of routing events within this window cause one re-sync.
const EVENT_DEBOUNCE: Duration = Duration::from_secs(1);
/// Secret purpose of sealed basic-auth lines.
pub const BASIC_AUTH_PURPOSE: &str = "routing.basic_auth";
/// Secret purpose of a basic-auth middleware's sealed lines.
pub const MIDDLEWARE_BASIC_AUTH_PURPOSE: &str = "routing.middleware.basic_auth";

/// The sealing context of a basic-auth middleware's `user:hash` lines.
#[must_use]
pub fn middleware_auth_context(org: kubeify_core::OrgId, middleware: Uuid) -> SecretContext {
    SecretContext::org(org, MIDDLEWARE_BASIC_AUTH_PURPOSE).for_object(middleware)
}

/// A stored middleware as a routing document carries it: its typed
/// configuration, basic auth with the decrypted `user:hash` lines. `None`
/// when the stored row does not parse or validate (the routes using it are
/// left out: never served without their middleware).
pub async fn document_middleware(
    state: &AppState,
    m: &kubeify_db::middlewares::Middleware,
) -> Result<Option<MiddlewareConfig>, CoreError> {
    let Ok(mut cfg) = serde_json::from_value::<MiddlewareConfig>(m.config.clone()) else {
        return Ok(None);
    };
    if let MiddlewareConfig::BasicAuth { users } = &mut cfg {
        let Some(sealed) = &m.secret_sealed else {
            return Ok(None);
        };
        let plain = state
            .keyring
            .decrypt(&middleware_auth_context(m.org_id, m.id), sealed)
            .await
            .map_err(internal)?;
        *users = String::from_utf8_lossy(plain.expose())
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
    }
    Ok(cfg.validate().is_ok().then_some(cfg))
}

fn internal(e: impl std::error::Error + Send + Sync + 'static) -> CoreError {
    CoreError::internal(e)
}

/// The sealing context of a domain's basic-auth lines.
#[must_use]
pub fn basic_auth_context(org: kubeify_core::OrgId, domain: Uuid) -> SecretContext {
    SecretContext::org(org, BASIC_AUTH_PURPOSE).for_object(domain)
}

/// Decrypts a domain's `user:hash` lines.
pub async fn basic_auth_lines(state: &AppState, d: &db::Domain) -> Result<Vec<String>, CoreError> {
    let Some(sealed) = &d.basic_auth_sealed else {
        return Ok(Vec::new());
    };
    let plain = state
        .keyring
        .decrypt(&basic_auth_context(d.org_id, d.id), sealed)
        .await
        .map_err(internal)?;
    let text = String::from_utf8_lossy(plain.expose()).into_owned();
    Ok(text
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// A stored domain as the agent renders it.
pub async fn http_route(state: &AppState, d: &db::Domain) -> Result<HttpRoute, CoreError> {
    let headers = |v: &serde_json::Value| {
        serde_json::from_value::<std::collections::BTreeMap<String, String>>(v.clone())
            .unwrap_or_default()
    };
    Ok(HttpRoute {
        id: d.id.to_string(),
        key: naming::route_key(&d.resource_id.to_string(), &d.component),
        network: naming::environment_network(d.environment_id.as_uuid()),
        hostname: d.hostname.clone(),
        path_prefix: d.path_prefix.clone(),
        strip_prefix: d.strip_prefix,
        target_port: u16::try_from(d.target_port).unwrap_or(80),
        https_redirect: d.https_redirect,
        www_redirect: WwwRedirect::parse(&d.www_redirect),
        request_headers: headers(&d.request_headers),
        response_headers: headers(&d.response_headers),
        basic_auth: basic_auth_lines(state, d).await?,
        ip_allowlist: d.ip_allowlist.clone(),
        rate_limit: match (d.rate_limit_average, d.rate_limit_burst) {
            (Some(a), Some(b)) => Some(RateLimit {
                average: u32::try_from(a).unwrap_or(1),
                burst: u32::try_from(b).unwrap_or(1),
            }),
            _ => None,
        },
        middlewares: Vec::new(),
        upstream: Upstream {
            scheme: UpstreamScheme::parse(&d.upstream_scheme),
            insecure_skip_verify: d.upstream_insecure,
        },
        customer_hosts: Vec::new(),
    })
}

/// Customer domains (Cloudflare for SaaS, decision n79) by the resource and
/// origin domain they ride on.
type CustomerHosts = std::collections::BTreeMap<(kubeify_core::ResourceId, String), Vec<String>>;

/// The customer domains the edges route, by resource and origin domain
/// (exact names that pass the document's validation, at most
/// `MAX_CUSTOMER_HOSTS` each).
async fn customer_hosts(conn: &mut PgConnection) -> Result<CustomerHosts, CoreError> {
    let mut out = CustomerHosts::new();
    for r in kubeify_db::custom_hostnames::routed(conn).await? {
        if !kubeify_core::routing::model::valid_stored_hostname(&r.hostname)
            || r.hostname.starts_with("*.")
            || r.hostname == r.origin_hostname
        {
            continue;
        }
        let v = out.entry((r.resource_id, r.origin_hostname)).or_default();
        if v.len() < kubeify_core::routing::model::MAX_CUSTOMER_HOSTS {
            v.push(r.hostname);
        }
    }
    Ok(out)
}

/// A server's mesh address as the mesh allocator stored it
/// (`servers.mesh`: WireGuard's `overlay_ip`, Tailscale's `address`).
#[must_use]
pub fn mesh_ip(mesh: &serde_json::Value) -> Option<IpAddr> {
    ["overlay_ip", "address"]
        .iter()
        .find_map(|k| mesh[*k].as_str())
        .and_then(|a| a.split('/').next())
        .and_then(|a| a.trim().parse().ok())
}

/// Route from any server (decision n60): who forwards, to whom.
#[derive(Debug, Default)]
pub struct Ingress {
    /// The instance setting is on and there is a mesh.
    pub enabled: bool,
    /// Servers whose edges have mesh entrypoints (eligible, capable, with
    /// a mesh address), by ID.
    pub peers: std::collections::BTreeMap<ServerId, IpAddr>,
    /// The peers' exact mesh addresses (`/32`, `/128`): the only sources
    /// whose PROXY protocol header (`meshsecure`) or `X-Forwarded-*`
    /// headers (`meshweb`) an edge trusts. Not the mesh's whole range: on
    /// Tailscale that is every device of the tailnet, which could
    /// otherwise claim any client address past allowlists and rate limits.
    pub trusted: Vec<String>,
}

/// The servers whose edges forward every domain (route from any server on,
/// a mesh, an app server with a capable agent and a mesh address).
///
/// # Errors
///
/// Database errors.
pub async fn ingress_servers(state: &AppState) -> Result<Vec<ServerId>, CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let settings = db::settings(&mut *conn).await?;
    Ok(ingress(&mut conn, &settings)
        .await?
        .peers
        .into_keys()
        .collect())
}

/// Builds the [`Ingress`] view (one pass over servers and mesh settings).
pub async fn ingress(
    conn: &mut PgConnection,
    settings: &db::RoutingSettings,
) -> Result<Ingress, CoreError> {
    if !settings.route_from_any_server {
        return Ok(Ingress::default());
    }
    let Some(mesh) = kubeify_db::mesh::settings(&mut *conn).await? else {
        return Ok(Ingress::default());
    };
    if !matches!(mesh.provider.as_str(), "wireguard" | "tailscale") {
        return Ok(Ingress::default());
    }
    let capable: std::collections::BTreeSet<ServerId> =
        kubeify_db::servers::with_capability(&mut *conn, MESH_INGRESS_CAPABILITY)
            .await?
            .into_iter()
            .collect();
    let nodes: std::collections::BTreeSet<ServerId> = db::cluster_node_servers(&mut *conn)
        .await?
        .into_iter()
        .collect();
    let mut peers = std::collections::BTreeMap::new();
    for s in kubeify_db::servers::list_servers(&mut *conn, false).await? {
        if s.purpose == kubeify_core::deploy::build::ServerPurpose::Builds
            || nodes.contains(&s.id)
            || !capable.contains(&s.id)
        {
            continue;
        }
        if let Some(ip) = mesh_ip(&s.mesh) {
            peers.insert(s.id, ip);
        }
    }
    let trusted = peers
        .values()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|ip| parse_cidr(&ip.to_string()))
        .collect();
    Ok(Ingress {
        enabled: true,
        peers,
        trusted,
    })
}

/// The host of `server.public_base_url` when it is a name (webhooks sent
/// there must stay on the installer's Traefik).
#[must_use]
pub fn public_base_host(state: &AppState) -> Option<String> {
    let url = state.config.server.public_base_url.as_deref()?;
    let host = url::Url::parse(url).ok()?.host_str()?.to_ascii_lowercase();
    host.parse::<IpAddr>().is_err().then_some(host)
}

/// HTTP-01 upstreams of non-control-plane edges: every control-plane host's
/// working mesh address on the control-plane Traefik's `mesh` entrypoint.
/// A host whose mesh status does not show a working address right now
/// (a status report pending, a transient error) keeps its last address
/// that worked: dropping the challenge route would fail every HTTP-01
/// order from the other servers.
pub async fn acme_mesh_urls(conn: &mut PgConnection) -> Result<Vec<String>, CoreError> {
    let mut urls = Vec::new();
    for cp in db::control_plane_servers(&mut *conn).await? {
        let working = kubeify_db::mesh::network_status(&mut *conn, cp)
            .await?
            .and_then(|s| s.mesh_status)
            .and_then(|status| {
                let field = |k: &str| status[k].as_str().unwrap_or_default().to_owned();
                crate::agents::mesh::working_address(&field("overlay_address"), &field("error"))
            });
        match working {
            Some(ip) => {
                let url = format!("http://{ip}:{}", kubeify_core::mesh::MESH_CONTROL_PORT);
                db::set_mesh_last_good(&mut *conn, cp, &url).await?;
                urls.push(url);
            }
            None => urls.extend(db::mesh_last_good(&mut *conn, cp).await?),
        }
    }
    urls.sort();
    urls.dedup();
    Ok(urls)
}

/// Why names routed only on `server` (not a control-plane host) cannot be
/// validated over HTTP-01, if they cannot: no control-plane host has ever
/// had a working mesh address, so the edge has no challenge route.
pub async fn http01_blocked(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<Option<String>, CoreError> {
    let srv = kubeify_db::servers::get_server(&mut *conn, server).await?;
    if srv.as_ref().is_none_or(|s| s.is_control_plane) {
        return Ok(None);
    }
    // Without any control-plane host enrolled the topology is unknown
    // (development setups): let the CA tell.
    if db::control_plane_servers(&mut *conn).await?.is_empty()
        || !acme_mesh_urls(conn).await?.is_empty()
    {
        return Ok(None);
    }
    let name = srv.map_or_else(|| server.to_string(), |s| s.name);
    Ok(Some(format!(
        "The certificate provider can’t reach Kubeify through {name}. Restore the private network on a main Kubeify server or verify by DNS record at your domain provider."
    )))
}

/// A server's routing document and the TLS names of each Traefik.
#[derive(Debug)]
pub struct Document {
    /// What the agent receives (revision 0).
    pub spec: ServerRouting,
    /// Names `kubeify-edge` serves over TLS.
    pub edge_hosts: Vec<RoutedHost>,
    /// Names the installer's Traefik serves (panel domain).
    pub control_plane_hosts: Vec<RoutedHost>,
    /// Origin protection behind Cloudflare (decision n77): the decision
    /// behind [`ServerRouting::cloudflare`] and what reveals the server.
    pub origin: origin::ServerOrigin,
}

/// Builds the routing document of `server` from the database.
pub async fn document(
    state: &AppState,
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<Document, CoreError> {
    let srv = kubeify_db::servers::get_server(&mut *conn, server)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "server",
            id: server.to_string(),
        })?;
    let settings = db::settings(&mut *conn).await?;
    // Agents of earlier releases ignore named middlewares, backend options
    // and forwarding: a route needing them is left out (never served
    // without its forward-auth), and nothing is forwarded.
    let capable_servers: std::collections::BTreeSet<ServerId> =
        kubeify_db::servers::with_capability(&mut *conn, MESH_INGRESS_CAPABILITY)
            .await?
            .into_iter()
            .collect();
    let capable = capable_servers.contains(&server);
    let rows = db::routed_on_server(&mut *conn, server)
        .await?
        .into_iter()
        .map(|d| (server, d))
        .collect();
    let attached = kubeify_db::middlewares::for_server(&mut *conn, Some(server)).await?;
    let customers = customer_hosts(&mut *conn).await?;
    let served = served_routes(state, rows, attached, &capable_servers, &customers).await?;
    let mut edge_hosts = Vec::new();
    for (_, d, r) in &served.routes {
        for host in r.tls_names() {
            edge_hosts.push(RoutedHost {
                hostname: host,
                org_id: Some(d.org_id),
                domain_id: Some(d.id),
            });
        }
    }
    let mut middlewares = served.middlewares;
    // Tailscale-only domains (decision n94) travel in their own section,
    // which an agent that does not know it ignores; without the capability
    // they are left out altogether. Never among the public routes.
    let (private, public): (Vec<_>, Vec<_>) = served
        .routes
        .into_iter()
        .partition(|(_, d, _)| d.tailscale());
    let routes: Vec<HttpRoute> = public.into_iter().map(|(_, _, r)| r).collect();
    let mut private: Vec<HttpRoute> = private.into_iter().map(|(_, _, r)| r).collect();
    if !private.is_empty()
        && !kubeify_db::servers::with_capability(&mut *conn, TAILSCALE_INGRESS_CAPABILITY)
            .await?
            .contains(&server)
    {
        tracing::warn!(server = %server, domains = private.len(),
            "not routing Tailscale-only domains: the server's agent is too old");
        private.clear();
    }
    middlewares.retain(|k, _| {
        routes
            .iter()
            .chain(&private)
            .any(|r| r.middlewares.contains(k))
    });
    let tailscale = (!private.is_empty()).then(|| TailscaleIngress {
        routes: private,
        clients: crate::tailscale::clients(state),
    });
    // Public databases' domains: no HTTP route (the edge forwards their
    // public port as TCP), but a TLS name, so the certificates leader
    // orders and renews their certificate (HTTP-01 reaches the challenge
    // route on port 80, which serves every name) and the database installs
    // it (`ops::database_tls`).
    for (domain, org, _, hostname) in db::database_domains_on_server(&mut *conn, server).await? {
        edge_hosts.push(RoutedHost {
            hostname,
            org_id: Some(org),
            domain_id: Some(domain),
        });
    }
    let (acme, control_plane, control_plane_hosts) = if srv.is_control_plane {
        let mut keep: Vec<String> = public_base_host(state).into_iter().collect();
        keep.retain(|h| {
            Some(h) != settings.panel_domain.as_ref()
                && Some(h) != settings.panel_domain_pending.as_ref()
        });
        (
            AcmeTarget::Local,
            Some(ControlPlaneRouting {
                panel_domain: settings.panel_domain.clone(),
                panel_pending: settings.panel_domain_pending.clone(),
                bootstrap_disabled: settings.bootstrap_disabled,
                keep_sni: keep,
            }),
            settings
                .panel_domain
                .iter()
                .chain(settings.panel_domain_pending.iter())
                .map(|p| RoutedHost {
                    hostname: p.clone(),
                    org_id: None,
                    domain_id: None,
                })
                .collect(),
        )
    } else {
        let urls = acme_mesh_urls(conn).await?;
        (
            if urls.is_empty() {
                AcmeTarget::None
            } else {
                AcmeTarget::Mesh { urls }
            },
            None,
            Vec::new(),
        )
    };
    let (mesh, forwarding) = if capable {
        forwarding(state, conn, &srv, &settings, &capable_servers).await?
    } else {
        (None, Forwarding::default())
    };
    let mut spec = ServerRouting {
        revision: 0,
        routes,
        acme,
        control_plane,
        middlewares,
        mesh,
        forwarding,
        cloudflare: None,
        tailscale,
    };
    // Behind Cloudflare: from every name the edge answers (decision n77).
    let origin = origin::server_origin(state, conn, &srv, &settings, &spec).await?;
    spec.cloudflare.clone_from(&origin.section);
    Ok(Document {
        spec,
        edge_hosts,
        control_plane_hosts,
        origin,
    })
}

/// The routes some servers' edges serve, from their stored domains.
#[derive(Debug, Default)]
struct Served {
    /// `(owner, domain, route)`, in the order of the rows.
    routes: Vec<(ServerId, db::Domain, HttpRoute)>,
    /// The named middlewares these routes use, by key.
    middlewares: std::collections::BTreeMap<String, MiddlewareConfig>,
}

/// The routes each owner's edge serves (`rows`: live HTTP domains with
/// their owner; `attached`: their middlewares). A domain is left out when
/// one of its middlewares fails validation (never served without it), when
/// it needs named middlewares or HTTPS backends and its owner's agent is
/// too old (not in `capable`), and when it fails validation itself (rows
/// written before a rule existed, or behind the API's back): the agent
/// refuses a whole document over one bad route.
///
/// The owner's document ([`document`]) and every other server's forwarding
/// ([`forwarding`]) both go through this, so no edge forwards a name its
/// owner does not serve, and no bad row reaches another server's document.
async fn served_routes(
    state: &AppState,
    rows: Vec<(ServerId, db::Domain)>,
    attached: Vec<(Uuid, i32, kubeify_db::middlewares::Middleware)>,
    capable: &std::collections::BTreeSet<ServerId>,
    customers: &CustomerHosts,
) -> Result<Served, CoreError> {
    let mut by_domain: std::collections::BTreeMap<Uuid, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut middlewares = std::collections::BTreeMap::new();
    let mut broken = std::collections::BTreeSet::new();
    for (domain, _, m) in attached {
        let key = m.id.to_string();
        if !middlewares.contains_key(&key) && !broken.contains(&key) {
            match document_middleware(state, &m).await? {
                Some(cfg) => {
                    middlewares.insert(key.clone(), cfg);
                }
                None => {
                    tracing::warn!(middleware = %m.id, "skipping a middleware that fails validation");
                    broken.insert(key.clone());
                }
            }
        }
        by_domain.entry(domain).or_default().push(key);
    }
    let mut routes = Vec::new();
    for (owner, d) in rows {
        let mut r = http_route(state, &d).await?;
        r.middlewares = by_domain.remove(&d.id).unwrap_or_default();
        // Customer domains ride on every path of their origin domain (which
        // is public: visitors reach them from everywhere).
        if !d.tailscale()
            && let Some(c) = customers.get(&(d.resource_id, d.hostname.clone()))
        {
            r.customer_hosts.clone_from(c);
        }
        if r.middlewares.iter().any(|m| broken.contains(m)) {
            tracing::warn!(domain = %d.id, "not routing a domain whose middleware is invalid");
            continue;
        }
        if !capable.contains(&owner)
            && (!r.middlewares.is_empty() || r.upstream != Upstream::default())
        {
            tracing::warn!(domain = %d.id, server = %owner,
                "not routing a domain with middlewares or an HTTPS backend: the server's agent is too old");
            continue;
        }
        if let Err(e) = r.validate() {
            tracing::warn!(domain = %d.id, error = %e, "skipping a domain that fails validation");
            continue;
        }
        routes.push((owner, d, r));
    }
    // Only the middlewares some route uses travel.
    middlewares.retain(|k, _| routes.iter().any(|(_, _, r)| r.middlewares.contains(k)));
    Ok(Served {
        routes,
        middlewares,
    })
}

/// The mesh entrypoints and forwarding of `srv` (decision n60): nothing
/// when route from any server is off, there is no mesh, or the server is
/// not an app server with a mesh address (build servers and Kubernetes
/// nodes never forward). A server dedicated to an org forwards only that
/// org's names (and the control plane's).
async fn forwarding(
    state: &AppState,
    conn: &mut PgConnection,
    srv: &kubeify_db::servers::Server,
    settings: &db::RoutingSettings,
    capable: &std::collections::BTreeSet<ServerId>,
) -> Result<(Option<MeshIngress>, Forwarding), CoreError> {
    let ing = ingress(conn, settings).await?;
    let Some(address) = ing.peers.get(&srv.id).copied().filter(|_| ing.enabled) else {
        return Ok((None, Forwarding::default()));
    };
    let key = |s: ServerId| s.to_string();
    // Exactly the routes their owners serve (`served_routes`): a name its
    // owner leaves out is not forwarded either, and one bad row on one
    // server never makes every other server's document invalid.
    let rows: Vec<(ServerId, db::Domain)> = db::routed_everywhere(&mut *conn)
        .await?
        .into_iter()
        .filter(|(owner, d)| srv.dedicated_org_id.is_none_or(|o| o == d.org_id) || *owner == srv.id)
        // Only the owner's own tailnet address serves a Tailscale-only name
        // (decision n94): no other edge ever forwards it.
        .filter(|(_, d)| !d.tailscale())
        .collect();
    let attached = kubeify_db::middlewares::for_server(&mut *conn, None).await?;
    let customers = customer_hosts(&mut *conn).await?;
    let served = served_routes(state, rows, attached, capable, &customers).await?;
    let owned: Vec<forward::OwnedRoute> = served
        .routes
        .into_iter()
        .map(|(owner, _, r)| forward::OwnedRoute {
            owner: key(owner),
            restricted: !r.ip_allowlist.is_empty()
                || r.middlewares.iter().any(|m| {
                    matches!(
                        served.middlewares.get(m),
                        Some(MiddlewareConfig::IpAllowList { .. })
                    )
                }),
            hostname: r.hostname,
            path_prefix: r.path_prefix,
            https_redirect: r.https_redirect,
            www_redirect: r.www_redirect,
            customer_hosts: r.customer_hosts,
        })
        .collect();
    let reachable: std::collections::BTreeSet<String> = ing.peers.keys().map(|s| key(*s)).collect();
    let plan = forward::plan(&key(srv.id), &owned, &reachable);
    let mut used: std::collections::BTreeSet<String> =
        plan.peers().into_iter().map(str::to_owned).collect();
    // The control plane's names, from servers that are not control-plane
    // hosts (`*.example.com` may point anywhere, the panel included).
    let panel = if srv.is_control_plane {
        None
    } else {
        let mut names: Vec<String> = settings
            .panel_domain
            .iter()
            .chain(settings.panel_domain_pending.iter())
            .cloned()
            .chain(public_base_host(state))
            .collect();
        names.sort();
        names.dedup();
        let cps: Vec<String> = db::control_plane_servers(&mut *conn)
            .await?
            .into_iter()
            .filter(|c| ing.peers.contains_key(c))
            .map(key)
            .collect();
        (!names.is_empty() && !cps.is_empty()).then(|| {
            used.extend(cps.iter().cloned());
            PanelForward { names, peers: cps }
        })
    };
    let peers = ing
        .peers
        .iter()
        .filter(|(s, _)| used.contains(&key(**s)))
        .map(|(s, ip)| Peer {
            key: key(*s),
            address: *ip,
        })
        .collect();
    Ok((
        Some(MeshIngress {
            address,
            trusted: ing.trusted,
        }),
        Forwarding {
            peers,
            tls: plan.tls,
            http: plan.http,
            relay: plan.relay,
            panel,
        },
    ))
}

/// SHA-256 of a document (revision excluded).
#[must_use]
pub fn hash(spec: &ServerRouting) -> String {
    let mut s = spec.clone();
    s.revision = 0;
    let bytes = serde_json::to_vec(&s).unwrap_or_default();
    Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What [`record_document`] stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// The server's current revision (bumped when the document changed).
    pub revision: i64,
    /// The document differed from the stored one.
    pub changed: bool,
    /// The agent already confirmed this revision without error.
    pub applied: bool,
}

/// Stores `doc` as `server`'s routing under the row lock, bumping the
/// revision when its hash changed. `seen` is the revision read *before*
/// the document was built: when another instance bumped it since, `doc`
/// may be older than what that instance stored, so nothing is written and
/// `None` asks the caller to rebuild (a stale document must never go out
/// under a newer revision).
pub async fn record_document(
    pool: &kubeify_db::PgPool,
    server: ServerId,
    seen: i64,
    doc: &Document,
) -> Result<Option<Recorded>, CoreError> {
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    let row = db::lock_server_routing(&mut tx, server).await?;
    if row.revision != seen {
        return Ok(None);
    }
    let h = hash(&doc.spec);
    let changed = h != row.spec_hash;
    let revision = if changed {
        row.revision + 1
    } else {
        row.revision
    };
    // Until the server confirms this document, it may still answer the
    // names of the ones before it (`tailscale::with_problems`). First: the
    // database refuses a revision without them (`refuse_unaware_routing`).
    db::set_public_names(&mut tx, &row, revision, &doc.spec.public_names()).await?;
    if changed {
        db::set_revision(&mut tx, server, revision, &h).await?;
        crate::certs::hosts::set_routed_hosts(&mut tx, server, EdgeTarget::Edge, &doc.edge_hosts)
            .await?;
        crate::certs::hosts::set_routed_hosts(
            &mut tx,
            server,
            EdgeTarget::ControlPlane,
            &doc.control_plane_hosts,
        )
        .await?;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(Some(Recorded {
        revision,
        changed,
        applied: row.applied_revision >= revision && row.last_error.is_none(),
    }))
}

/// Brings a server's routing up to date: bumps the revision when the
/// document changed and pushes it unless the agent already has it.
pub async fn sync_server(state: &AppState, server: ServerId) -> Result<(), CoreError> {
    // One sync per server at a time on this instance (API kicks and the
    // leader loop); waiting holds no database connection. The document is
    // built before the row lock is taken, so a transaction never waits on
    // the pool (decrypting basic-auth lines needs connections of its own);
    // another instance may bump the revision meanwhile, which
    // `record_document` detects (then the document is rebuilt).
    let gate = sync_gate(server);
    let guard = gate.lock().await;
    for _ in 0..5 {
        let seen = db::server_routing(&state.pool, server)
            .await?
            .map_or(0, |r| r.revision);
        let doc = {
            let mut conn = state
                .pool
                .acquire()
                .await
                .map_err(kubeify_db::DbError::from)?;
            document(state, &mut conn, server).await?
        };
        let Some(rec) = record_document(&state.pool, server, seen, &doc).await? else {
            continue;
        };
        drop(guard);
        if !rec.changed && rec.applied {
            return Ok(());
        }
        // Pushes may overlap: the agent applies only growing revisions.
        return push(state, server, rec.revision, &doc.spec, false).await;
    }
    // Other instances keep bumping: the newest of them pushes.
    tracing::debug!(server = %server, "routing changed concurrently; leaving the push to the newer sync");
    Ok(())
}

/// Pushes a server's current routing again even when the agent already
/// has this revision, so its edge converges to the pinned image and
/// settings (host maintenance's Traefik update). The agent recreates the
/// edge only when the image or layout differ.
///
/// # Errors
///
/// Database errors or an unsuccessful push (also recorded on the routing row).
pub async fn repush(state: &AppState, server: ServerId) -> Result<(), CoreError> {
    push_current(state, server, true).await
}

async fn push_current(state: &AppState, server: ServerId, force: bool) -> Result<(), CoreError> {
    let seen = db::server_routing(&state.pool, server)
        .await?
        .map_or(0, |r| r.revision);
    let doc = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        document(state, &mut conn, server).await?
    };
    let revision = record_document(&state.pool, server, seen, &doc)
        .await?
        .map_or(seen, |r| r.revision);
    push(state, server, revision, &doc.spec, force).await
}

/// The per-server sync lock of this instance. Gates nobody holds or waits
/// on are forgotten (clones are only taken under the map lock), so the map
/// never outlives removed servers.
fn sync_gate(server: ServerId) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static GATES: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<ServerId, std::sync::Arc<tokio::sync::Mutex<()>>>,
        >,
    > = std::sync::OnceLock::new();
    let map = GATES.get_or_init(Default::default);
    let mut m = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    m.retain(|k, g| *k == server || std::sync::Arc::strong_count(g) > 1);
    m.entry(server).or_default().clone()
}

async fn push(
    state: &AppState,
    server: ServerId,
    revision: i64,
    spec: &ServerRouting,
    force: bool,
) -> Result<(), CoreError> {
    let Some(hub) = state.agents.as_ref() else {
        if force {
            return Err(CoreError::Unavailable(
                "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
            ));
        }
        return Ok(());
    };
    let mut spec = spec.clone();
    spec.revision = u64::try_from(revision).unwrap_or(0);
    let cmd = AgentCommand::EdgeApplyRouting(Box::new(pb::EdgeApplyRouting {
        revision: spec.revision,
        spec: serde_json::to_vec(&spec).map_err(internal)?,
        edge: Some(crate::deploy::edge_settings(&state.config.deploy)),
    }));
    // A new command every two minutes at most per revision: pushes in the
    // same window share one command; later retries get a fresh one.
    let bucket = time::OffsetDateTime::now_utc().unix_timestamp() / 120;
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(60),
        timeout: Some(Duration::from_secs(180)),
        // An explicit repush must reach the agent even if this revision
        // was already delivered with an earlier edge image.
        idempotency_key: (!force).then(|| format!("routing:{server}:{revision}:{bucket}")),
        requested_by: "routing".to_owned(),
    };
    match hub.run(server, &cmd, &opts).await {
        Ok(o) if o.state == CommandState::Succeeded => {
            if let Some(CommandOutput::EdgeRouting(s)) = &o.output
                && records_status(revision, s.applied_revision)
            {
                record_applied(
                    &state.pool,
                    server,
                    i64::try_from(s.applied_revision).unwrap_or(revision),
                    s.front_door,
                    &s.warnings,
                    &s.published,
                )
                .await?;
            }
            Ok(())
        }
        Ok(o) => {
            let msg = o.error_message.unwrap_or_else(|| {
                format!(
                    "The server finished the command with this result: {}",
                    o.state.as_str()
                )
            });
            db::record_error(&state.pool, server, &msg).await?;
            if force {
                return Err(CoreError::Unavailable(msg));
            }
            Ok(())
        }
        Err(e) => {
            db::record_error(&state.pool, server, &e.to_string()).await?;
            if force {
                return Err(CoreError::Unavailable(e.to_string()));
            }
            Ok(())
        }
    }
}

/// Records a revision the agent confirmed (its edge router serves it) and
/// wakes the certificate reconciler: HTTP-01 orders for names this
/// revision routes wait for exactly this (`certs::issue::route_pending`).
///
/// # Errors
///
/// Database errors.
pub async fn record_applied(
    pool: &kubeify_db::PgPool,
    server: ServerId,
    applied_revision: i64,
    front_door: bool,
    warnings: &[String],
    published: &[String],
) -> Result<(), CoreError> {
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    db::record_applied(
        &mut *tx,
        server,
        applied_revision,
        front_door,
        warnings,
        published,
    )
    .await?;
    kubeify_db::certs::notify_changed(&mut tx).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(())
}

/// Whether the agent's answer to the push of `pushed` is recorded: not
/// when it ignored that revision because it already applied a newer one
/// (the push of the newer one records its own status, front door and
/// warnings included).
#[must_use]
pub fn records_status(pushed: i64, applied: u64) -> bool {
    i64::try_from(applied).is_ok_and(|a| a <= pushed)
}

/// Syncs a server in the background (after an API change). It does not
/// wake the generated-domain pass: a change that can create a candidate
/// also calls [`generated_changed`], once (not once per server kicked).
pub fn kick(state: &AppState, server: ServerId) {
    sync_in_background(state, server);
    peers_changed();
    // Managed DNS records follow domains and servers (decision n78).
    crate::cloudflare::dns::changed(state);
}

fn peers_wake() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// A change that may move a name between servers (a domain written or
/// removed, a resource moved, deleted or restored): every server's
/// forwarding may differ (decision n60). Bursts within a second cause one
/// re-sync of every server on this instance; a server whose document did
/// not change gets no push (its hash is the same).
pub fn peers_changed() {
    peers_wake().notify_one();
}

/// Every instance: re-syncs every server after [`peers_changed`].
async fn on_peers_changed(state: AppState, stop: CancellationToken) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = peers_wake().notified() => {}
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(EVENT_DEBOUNCE) => {}
        }
        let on = db::settings(&state.pool)
            .await
            .is_ok_and(|s| s.route_from_any_server);
        if on {
            sync_all(&state).await;
        }
    }
}

/// Syncs `server` in the background (no generated-domain wake-up).
fn sync_in_background(state: &AppState, server: ServerId) {
    let s = state.clone();
    tokio::spawn(async move {
        if let Err(e) = sync_server(&s, server).await {
            tracing::warn!(server = %server, error = %e, "routing sync failed");
        }
    });
}

/// After a deployment on `server` succeeded: syncs it in the background,
/// and pushes its routing again when the agent last reported a route
/// waiting for this environment's network (the deploy created the network
/// and attached the edge; the push refreshes the stored warnings).
pub fn kick_after_deploy(
    state: &AppState,
    server: ServerId,
    environment: kubeify_core::EnvironmentId,
) {
    generated_changed(state);
    let s = state.clone();
    tokio::spawn(async move {
        if let Err(e) = sync_server(&s, server).await {
            tracing::warn!(server = %server, error = %e, "routing sync failed");
            return;
        }
        let network = naming::environment_network(environment.as_uuid());
        let waiting = db::server_routing(&s.pool, server)
            .await
            .ok()
            .flatten()
            .is_some_and(|r| r.warnings.iter().any(|w| w.contains(&network)));
        if waiting && let Err(e) = push_current(&s, server, false).await {
            tracing::warn!(server = %server, error = %e, "routing push failed");
        }
    });
}

/// Syncs every control-plane server in the background (panel settings).
pub fn kick_control_plane(state: &AppState) {
    let s = state.clone();
    tokio::spawn(async move {
        match db::control_plane_servers(&s.pool).await {
            Ok(list) => {
                for server in list {
                    if let Err(e) = sync_server(&s, server).await {
                        tracing::warn!(server = %server, error = %e, "routing sync failed");
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "routing sync failed"),
        }
    });
}

/// The public address of a server for DNS hints and sslip.io-style names:
/// the override, else what Kubeify observed.
pub async fn public_address(state: &AppState, server: ServerId) -> Option<IpAddr> {
    if let Ok(Some(r)) = db::server_routing(&state.pool, server).await
        && let Some(a) = r.public_address.and_then(|a| a.parse().ok())
    {
        return Some(a);
    }
    crate::ops::databases::server_address(state, server)
        .await
        .parse()
        .ok()
}

/// Where generated names of `org` go, if anywhere.
pub async fn generated_base(
    state: &AppState,
    org: kubeify_core::OrgId,
    server: ServerId,
) -> Result<Option<Base>, CoreError> {
    let settings = db::settings(&state.pool).await?;
    if let Some(b) = db::org_base(&state.pool, org)
        .await?
        .or(settings.preview_base_domain)
    {
        return Ok(Some(Base::Wildcard(b)));
    }
    if settings.sslip_enabled
        && let Some(ip) = public_address(state, server)
            .await
            .filter(|ip| names::sslip_usable(*ip))
    {
        return Ok(Some(Base::Sslip {
            ip,
            suffix: settings.sslip_suffix,
        }));
    }
    Ok(None)
}

/// A setting that gives generated names a base, for [`would_publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishScope {
    /// Turning on sslip.io-style names (instance-wide).
    Sslip,
    /// Setting the instance's wildcard base.
    InstanceBase,
    /// Setting this org's own wildcard base.
    Org(kubeify_core::OrgId),
}

/// What turning on `scope` would publish within seconds: the resources
/// [`ensure_generated`] is waiting to name (apps of environments that
/// publish every app, apps and services of active pull request previews,
/// with a TCP port and no name yet) that have no base now and would have
/// one after the change. At most 200 (the pass's own batch).
pub async fn would_publish(
    state: &AppState,
    scope: PublishScope,
) -> Result<Vec<db::GeneratedCandidate>, CoreError> {
    let settings = db::settings(&state.pool).await?;
    let mut out = Vec::new();
    for c in db::generated_candidates(&state.pool).await? {
        if matches!(scope, PublishScope::Org(o) if o != c.org_id) {
            continue;
        }
        let Ok(spec) = serde_json::from_value::<ResourceSpec>(c.spec.clone()) else {
            continue;
        };
        // Names in a Tailscale-only project are not public (n94).
        if c.tailscale_only
            || generated_port(&spec).is_none()
            || generated_base(state, c.org_id, c.server_id)
                .await?
                .is_some()
        {
            continue;
        }
        // No base now: neither an org base nor the instance's, and no
        // usable sslip.io-style name.
        let after = match scope {
            PublishScope::Org(_) => true,
            PublishScope::InstanceBase => db::org_base(&state.pool, c.org_id).await?.is_none(),
            PublishScope::Sslip => {
                db::org_base(&state.pool, c.org_id).await?.is_none()
                    && settings.preview_base_domain.is_none()
                    && public_address(state, c.server_id)
                        .await
                        .is_some_and(names::sslip_usable)
            }
        };
        if after {
            out.push(c);
        }
    }
    Ok(out)
}

/// The container port a generated name routes to: the first TCP port.
/// `None` without one (nothing to route to, so no name).
#[must_use]
pub fn generated_port(spec: &ResourceSpec) -> Option<u16> {
    if matches!(spec.source, Some(kubeify_core::deploy::Source::Compose(_))) {
        return None;
    }
    spec.ports
        .iter()
        .find(|p| p.protocol == "tcp")
        .map(|p| p.container_port)
}

/// A generated name just inserted ([`insert_generated`]).
#[derive(Debug, Clone)]
pub struct Generated {
    /// Domain ID.
    pub id: Uuid,
    /// Its host name.
    pub host: String,
    /// `generated` or `preview`.
    pub kind: &'static str,
    /// An sslip.io-style name (served over plain HTTP too).
    pub sslip: bool,
}

/// Inserts the generated (or preview) name of `c` under `base` in `tx`,
/// routing to `port`: `<resource>-<environment>-<project>`, with the
/// resource ID's tail when that is taken. `None` when both are taken or
/// the resource already has a generated or preview name.
/// The caller audits, sets the preview URL and commits.
pub async fn insert_generated(
    state: &AppState,
    tx: &mut PgConnection,
    c: &db::GeneratedCandidate,
    base: &Base,
    port: u16,
) -> Result<Option<Generated>, CoreError> {
    let sslip = matches!(base, Base::Sslip { .. });
    // The project first (the same order as every domain write). An
    // sslip.io-style name always leads to the public address, so it cannot
    // exist in a Tailscale-only project (decision n94).
    if kubeify_db::tailscale::share_project(&mut *tx, c.project_id).await? && sslip {
        return Ok(None);
    }
    let mut label = names::label(&[&c.resource_slug, &c.environment_slug, &c.project_slug]);
    let mut host = names::hostname(&label, base);
    db::lock_hostname(&mut *tx, &host).await?;
    // Under the first name's lock (every generation of this resource takes
    // it): the routing leader or a request may have just made one.
    if db::list_for_resource(&mut *tx, c.resource_id)
        .await?
        .iter()
        .any(|d| d.kind != "custom")
    {
        return Ok(None);
    }
    let instance = db::settings(&mut *tx).await?;
    let public_host = public_base_host(state);
    let reserved =
        |h: &str| domains::instance_names(&instance, public_host.as_deref()).contains(&h);
    if reserved(&host) || !db::by_hostname(&mut *tx, &host).await?.is_empty() {
        let id = c.resource_id.to_string();
        label = names::label(&[
            &c.resource_slug,
            &c.environment_slug,
            &c.project_slug,
            &id[id.len() - 8..],
        ]);
        host = names::hostname(&label, base);
        db::lock_hostname(&mut *tx, &host).await?;
        if reserved(&host) || !db::by_hostname(&mut *tx, &host).await?.is_empty() {
            return Ok(None);
        }
    }
    let id = Uuid::now_v7();
    let kind = if c.preview { "preview" } else { "generated" };
    db::insert(
        &mut *tx,
        id,
        c.org_id,
        c.project_id,
        c.environment_id,
        c.resource_id,
        kind,
        &db::DomainWrite {
            component: String::new(),
            hostname: host.clone(),
            path_prefix: "/".into(),
            strip_prefix: false,
            target_port: i32::from(port),
            // sslip.io-style names often cannot get a certificate (shared
            // rate limits): serve them over plain HTTP too.
            https_redirect: !sslip,
            www_redirect: "none".into(),
            request_headers: serde_json::json!({}),
            response_headers: serde_json::json!({}),
            ip_allowlist: Vec::new(),
            rate_limit_average: None,
            rate_limit_burst: None,
            basic_auth_users: Vec::new(),
            basic_auth_sealed: None,
            upstream_scheme: "http".into(),
            upstream_insecure: false,
            access: "public".into(),
        },
        None,
    )
    .await?;
    if c.preview {
        db::set_preview_url(&mut *tx, c.environment_id).await?;
    }
    Ok(Some(Generated {
        id,
        host,
        kind,
        sslip,
    }))
}

/// Creates generated domains for the apps of environments with generated
/// domains (and the resources of active pull request previews) that have
/// none yet, and fills the previews' URLs. Returns the servers whose
/// routing changed.
pub async fn ensure_generated(state: &AppState) -> Result<Vec<ServerId>, CoreError> {
    let mut touched = Vec::new();
    for c in db::generated_candidates(&state.pool).await? {
        let Ok(spec) = serde_json::from_value::<ResourceSpec>(c.spec.clone()) else {
            continue;
        };
        let Some(port) = generated_port(&spec) else {
            continue;
        };
        let Some(base) = generated_base(state, c.org_id, c.server_id).await? else {
            continue;
        };
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let Some(g) = insert_generated(state, &mut tx, &c, &base, port).await? else {
            continue;
        };
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "domain.generate",
                AuditTarget::org(c.org_id, "domain", g.id, &g.host)
                    .in_project(c.project_id)
                    .in_environment(c.environment_id),
            )
            .metadata(serde_json::json!({
                "resource_id": c.resource_id, "hostname": g.host, "kind": g.kind,
            })),
        )
        .await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        if !touched.contains(&c.server_id) {
            touched.push(c.server_id);
        }
    }
    Ok(touched)
}

/// Serves the dashboard on the bootstrap port again (recovery when the
/// panel domain broke: `kubeify-server admin open-bootstrap`). Every running
/// instance is told to re-sync, so the change reaches every control-plane
/// host within seconds.
/// Returns whether anything changed.
pub async fn open_bootstrap(pool: &kubeify_db::PgPool) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    let mut s = db::settings(&mut *tx).await?;
    if !s.bootstrap_disabled {
        return Ok(false);
    }
    s.bootstrap_disabled = false;
    db::put_settings(&mut tx, &s, None).await?;
    // Running instances re-sync every server (this runs in another
    // process: the CLI).
    kubeify_db::servers::notify(
        &mut *tx,
        kubeify_db::servers::CHANNEL_SERVERS,
        kubeify_db::servers::ROUTING_CHANGED,
    )
    .await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new(
            "instance.routing.open_bootstrap",
            AuditTarget::instance("routing_settings", None, "routing"),
        ),
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(true)
}

/// An offline server whose document an earlier release wrote: which names it
/// may still answer is not recorded, so every Tailscale-only name would say
/// that it may still be public there. When the document is still the same one
/// they are known (it is pushed when the server is back).
async fn learn_public_names(state: &AppState, server: ServerId) -> Result<(), CoreError> {
    let Some(row) = db::server_routing(&state.pool, server).await? else {
        return Ok(());
    };
    if row.revision == 0 || row.names_revision == Some(row.revision) {
        return Ok(());
    }
    let doc = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        document(state, &mut conn, server).await?
    };
    if hash(&doc.spec) == row.spec_hash {
        record_document(&state.pool, server, row.revision, &doc).await?;
    }
    Ok(())
}

/// Syncs every online server that routes (or may need routing).
async fn sync_all(state: &AppState) {
    match db::servers_to_sync(&state.pool).await {
        Ok(list) => {
            let mut set = tokio::task::JoinSet::new();
            for server in list {
                let online = kubeify_db::servers::get_server(&state.pool, server)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|s| s.status == kubeify_db::servers::ServerStatus::Online);
                if !online {
                    if let Err(e) = learn_public_names(state, server).await {
                        tracing::warn!(server = %server, error = %e, "reading the routing document");
                    }
                    continue;
                }
                let s = state.clone();
                set.spawn(async move {
                    if let Err(e) = sync_server(&s, server).await {
                        tracing::warn!(server = %server, error = %e, "routing sync failed");
                    }
                });
            }
            while set.join_next().await.is_some() {}
        }
        Err(e) => tracing::warn!(error = %e, "routing: listing servers"),
    }
}

/// Syncs every server in the background (changes whose servers are not
/// known at hand: a project or environment deleted or restored).
pub fn kick_all(state: &AppState) {
    generated_changed(state);
    crate::cloudflare::dns::changed(state);
    let s = state.clone();
    tokio::spawn(async move { sync_all(&s).await });
}

/// The leader loop.
async fn run(state: AppState, leadership: Leadership) {
    let mut next_full = tokio::time::Instant::now();
    loop {
        if leadership.is_lost() {
            return;
        }
        match ensure_generated(&state).await {
            Ok(touched) => {
                for server in touched {
                    sync_in_background(&state, server);
                }
            }
            Err(e) => tracing::warn!(error = %e, "generated domains"),
        }
        if tokio::time::Instant::now() >= next_full {
            sync_all(&state).await;
            next_full = tokio::time::Instant::now() + BACKSTOP_INTERVAL;
        }
        tokio::select! {
            () = leadership.lost() => return,
            () = generated_wake().notified() => {}
            () = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

/// Every instance: syncs a server whose agent (re)connected here, and
/// every server after a mesh change or a re-sync request.
async fn on_events(state: AppState, stop: CancellationToken) {
    let Some(hub) = state.agents.clone() else {
        return;
    };
    let mut events = hub.routing_events();
    loop {
        let ev = tokio::select! {
            () = stop.cancelled() => return,
            ev = events.recv() => ev,
        };
        match ev {
            Ok(crate::agents::RoutingEvent::Connected(server)) => {
                sync_in_background(&state, server);
            }
            // The addresses managed DNS records of Tailscale-only domains
            // name may have changed (decision n94).
            Ok(crate::agents::RoutingEvent::Tailscale) => {
                crate::cloudflare::dns::changed(&state);
            }
            Ok(crate::agents::RoutingEvent::Changed)
            | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                // Coalesce a burst into one re-sync.
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(EVENT_DEBOUNCE) => {}
                }
                events = events.resubscribe();
                sync_all(&state).await;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// Starts the leader-elected reconciler.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| run(s.clone(), leadership),
        )),
        tokio::spawn(on_events(state.clone(), stop.clone())),
        tokio::spawn(on_peers_changed(state.clone(), stop.clone())),
        origin::start(state, stop),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ignored_older_push_records_nothing() {
        assert!(records_status(5, 5));
        assert!(records_status(5, 3));
        assert!(!records_status(5, 6), "the agent already has revision 6");
        assert!(!records_status(5, u64::MAX));
    }

    #[test]
    fn hash_ignores_the_revision() {
        let a = ServerRouting::default();
        let b = ServerRouting {
            revision: 9,
            ..ServerRouting::default()
        };
        assert_eq!(hash(&a), hash(&b));
        let c = ServerRouting {
            acme: AcmeTarget::Local,
            ..ServerRouting::default()
        };
        assert_ne!(hash(&a), hash(&c));
        assert_eq!(hash(&a).len(), 64);
    }
}
