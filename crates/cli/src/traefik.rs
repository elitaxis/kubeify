//! Traefik configuration written by the CLI (file provider only).
//!
//! Traefik gets **no Docker socket**: routes are static files the CLI writes,
//! so a Traefik compromise cannot take over the Docker host. Later phases
//! (D12) have the control plane write additional files into the same dynamic
//! directory.
//!
//! Inside the container:
//! - `/etc/traefik/traefik.yml`: static config (entrypoints, providers).
//! - `/etc/traefik/dynamic/*.yml`: routers/services/TLS (watched).
//! - `/etc/traefik/certs/`: bootstrap certificate and key.
//!
//! Agent endpoints (decision D7): two TCP routers with **TLS passthrough**
//! on the `websecure` (host 443) and `bootstrap` entrypoints route only the
//! SNI names `join.kubeify.internal` (enrollment, join tokens only) and
//! `control.kubeify.internal` (mTLS agent stream) to the server's gRPC
//! listeners. Traefik never terminates that TLS, so agents verify the
//! internal CA end to end (the join token pins its fingerprint) and
//! Traefik sees neither tokens nor CSRs. Every other SNI falls through to
//! the HTTP routers (dashboard/API on the bootstrap port; nothing yet on
//! 443). A PROXY protocol v2 header tells the server the agent's real
//! address (rate limiting, audit).
//!
//! **Once the mesh is up** ([`AgentRouting::Mesh`]), the control route
//! moves to the `mesh` entrypoint, which is published only on this host's
//! mesh address (`<overlay-ip>:8445`), and the public
//! `control.kubeify.internal` route disappears. The join route stays
//! public, and the WireGuard mesh adds `relay.kubeify.internal` (mTLS,
//! relay fallback for NAT'd nodes, D7).
//!
//! Every public passthrough router — join, the bootstrap-time control
//! route and the relay — limits concurrent connections per client address
//! (`inFlightConn`), so one address cannot exhaust the server's listeners
//! (the TLS handshake and mTLS happen behind Traefik).

/// Port of the bootstrap HTTPS entrypoint inside the container.
pub const BOOTSTRAP_PORT: u16 = 8443;
/// Port of the `websecure` entrypoint inside the container (published on
/// the host's 443; unprivileged inside so Traefik needs no capability).
pub const WEBSECURE_PORT: u16 = 8440;
/// Server port of the enrollment endpoint (internal network).
pub const ENROLL_PORT: u16 = 8444;
/// Server port of the agent control endpoint (internal network).
pub const CONTROL_PORT: u16 = 8445;
/// Port of the internal health (`ping`) entrypoint; never published.
pub const PING_PORT: u16 = 8082;
/// Port of the `mesh` entrypoint inside the container (published only on
/// the host's mesh address, as [`kubeify_core::mesh::MESH_CONTROL_PORT`]).
pub const MESH_PORT: u16 = 8441;
/// Server port of the mesh relay endpoint (internal network).
pub const RELAY_PORT: u16 = 8446;

/// Where the agent endpoints are routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentRouting {
    /// No mesh (yet): control on the public entrypoints by SNI.
    Public,
    /// Control only on the mesh entrypoint; `relay` adds the relay route.
    Mesh {
        /// Route `relay.kubeify.internal` (WireGuard mesh).
        relay: bool,
    },
    /// Switching to the mesh: control on the mesh entrypoint **and** still
    /// on the public ones, until the mesh endpoint is proven to work
    /// (then [`Self::Mesh`]; on failure back to [`Self::Public`]).
    Transition {
        /// Route `relay.kubeify.internal` (WireGuard mesh).
        relay: bool,
    },
}
/// Mount point of the config directory inside the container.
pub const CONFIG_DIR: &str = "/etc/traefik";

/// Where Traefik sends traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstreams {
    /// API base URL on the internal network (e.g. `http://server:8080`).
    pub server: String,
    /// Dashboard base URL on the internal network (e.g. `http://web:3000`).
    pub web: String,
}

/// Static configuration.
#[must_use]
pub fn static_config() -> String {
    format!(
        "# Written by `kubeify install`. Manual edits are overwritten on repair/upgrade.
global:
  checkNewVersion: false
  sendAnonymousUsage: false
entryPoints:
  bootstrap:
    address: \":{BOOTSTRAP_PORT}\"
    http:
      tls: {{}}
  websecure:
    address: \":{WEBSECURE_PORT}\"
  ping:
    address: \":{PING_PORT}\"
  mesh:
    address: \":{MESH_PORT}\"
ping:
  entryPoint: ping
providers:
  file:
    directory: {CONFIG_DIR}/dynamic
    watch: true
api:
  dashboard: false
log:
  level: INFO
  format: json
"
    )
}

/// Dynamic configuration for the bootstrap entrypoint: `/api` goes to the
/// server, everything else to the web app, on one origin over HTTPS.
#[must_use]
pub fn bootstrap_routes(up: &Upstreams) -> String {
    format!(
        "# Written by `kubeify install`. Manual edits are overwritten on repair/upgrade.
http:
  routers:
    kubeify-api:
      entryPoints: [bootstrap]
      rule: \"PathPrefix(`/api`)\"
      priority: 100
      service: kubeify-server
      middlewares: [kubeify-headers]
      tls: {{}}
    kubeify-web:
      entryPoints: [bootstrap]
      rule: \"PathPrefix(`/`)\"
      priority: 1
      service: kubeify-web
      middlewares: [kubeify-headers]
      tls: {{}}
    # GitHub webhooks on 443 (Phase 4): only this path, rate limited. The
    # server verifies each delivery's HMAC signature.
    kubeify-github-webhooks:
      entryPoints: [websecure]
      rule: \"Method(`POST`) && PathPrefix(`/api/v1/github/webhooks/`)\"
      priority: 100
      service: kubeify-server
      middlewares: [kubeify-webhook-limit]
      tls: {{}}
  middlewares:
    kubeify-headers:
      headers:
        frameDeny: true
        contentTypeNosniff: true
        referrerPolicy: same-origin
    kubeify-webhook-limit:
      rateLimit:
        average: 20
        burst: 100
  services:
    kubeify-server:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: \"{server}\"
    kubeify-web:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: \"{web}\"
tls:
  options:
    default:
      minVersion: VersionTLS12
      sniStrict: false
  stores:
    default:
      defaultCertificate:
        certFile: {CONFIG_DIR}/certs/bootstrap.crt
        keyFile: {CONFIG_DIR}/certs/bootstrap.key
",
        server = up.server,
        web = up.web,
    )
}

/// Dynamic configuration of the agent endpoints: SNI-routed TLS
/// passthrough to the server's enrollment and control listeners, with a
/// PROXY v2 header carrying the client address. `server_host` is the
/// server's name on the internal network.
#[must_use]
pub fn agent_routes(server_host: &str, routing: AgentRouting) -> String {
    let join = kubeify_core::node::JOIN_SERVER_NAME;
    let control = kubeify_core::node::CONTROL_SERVER_NAME;
    let relay_name = kubeify_core::mesh::RELAY_SERVER_NAME;
    let (control_entry, note) = match routing {
        AgentRouting::Public => ("websecure, bootstrap", "public until the mesh is up"),
        AgentRouting::Mesh { .. } => ("mesh", "only on this host's mesh address"),
        AgentRouting::Transition { .. } => (
            "websecure, bootstrap, mesh",
            "public and on this host's mesh address while switching to the mesh",
        ),
    };
    // The public (bootstrap-time) control route gets the same per-address
    // connection cap as the join route.
    let public_control = matches!(
        routing,
        AgentRouting::Public | AgentRouting::Transition { .. }
    );
    let control_middlewares = if public_control {
        "\n      middlewares: [kubeify-agent-conns]"
    } else {
        ""
    };
    let relay = matches!(
        routing,
        AgentRouting::Mesh { relay: true } | AgentRouting::Transition { relay: true }
    );
    let agent_conns = if public_control || relay {
        "    # Concurrent agent stream connections per client address.
    kubeify-agent-conns:
      inFlightConn:
        amount: 20
"
    } else {
        ""
    };
    let relay_router = if relay {
        format!(
            "    kubeify-mesh-relay:
      entryPoints: [websecure, bootstrap]
      rule: \"HostSNI(`{relay_name}`)\"
      middlewares: [kubeify-agent-conns]
      service: kubeify-mesh-relay
      tls:
        passthrough: true
"
        )
    } else {
        String::new()
    };
    let relay_service = if relay {
        format!(
            "    kubeify-mesh-relay:
      loadBalancer:
        serversTransport: kubeify-proxy-v2
        servers:
          - address: \"{server_host}:{RELAY_PORT}\"
"
        )
    } else {
        String::new()
    };
    format!(
        "# Written by `kubeify install`. Manual edits are overwritten on repair/upgrade.
# Agent endpoints (D7): TLS passthrough by SNI. Join is public; control is {note}.
tcp:
  routers:
    kubeify-join:
      entryPoints: [websecure, bootstrap]
      rule: \"HostSNI(`{join}`)\"
      middlewares: [kubeify-join-conns]
      service: kubeify-enroll
      tls:
        passthrough: true
    kubeify-agent-control:
      entryPoints: [{control_entry}]
      rule: \"HostSNI(`{control}`)\"{control_middlewares}
      service: kubeify-agent-control
      tls:
        passthrough: true
{relay_router}  middlewares:
    # At most this many concurrent enrollment connections per client address.
    kubeify-join-conns:
      inFlightConn:
        amount: 20
{agent_conns}  services:
    kubeify-enroll:
      loadBalancer:
        serversTransport: kubeify-proxy-v2
        servers:
          - address: \"{server_host}:{ENROLL_PORT}\"
    kubeify-agent-control:
      loadBalancer:
        serversTransport: kubeify-proxy-v2
        servers:
          - address: \"{server_host}:{CONTROL_PORT}\"
{relay_service}  serversTransports:
    kubeify-proxy-v2:
      proxyProtocol:
        version: 2
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_api_and_web_on_one_origin() {
        let y = bootstrap_routes(&Upstreams {
            server: "http://server:8080".into(),
            web: "http://web:3000".into(),
        });
        assert!(y.contains("PathPrefix(`/api`)"));
        // On 443 only the GitHub webhook path is routed over HTTP.
        let hook = y.split("kubeify-github-webhooks:").nth(1).unwrap();
        assert!(hook.contains("entryPoints: [websecure]"));
        assert!(hook.contains("PathPrefix(`/api/v1/github/webhooks/`)"));
        assert!(hook.contains("middlewares: [kubeify-webhook-limit]"));
        assert_eq!(y.matches("[websecure]").count(), 1);
        assert!(y.contains("url: \"http://server:8080\""));
        assert!(y.contains("url: \"http://web:3000\""));
        assert!(y.contains("certFile: /etc/traefik/certs/bootstrap.crt"));
        let s = static_config();
        assert!(s.contains("address: \":8443\""));
        assert!(s.contains("address: \":8440\""));
        assert!(!s.contains("docker"), "no docker provider");
    }

    /// While switching, the control route is on the public entrypoints and
    /// the mesh one at once (capped like the public route).
    #[test]
    fn transition_routes_keep_the_public_control_route() {
        let y = agent_routes("server", AgentRouting::Transition { relay: true });
        let control = y.split("kubeify-agent-control:").nth(1).unwrap();
        let router = control.split("service:").next().unwrap();
        assert!(
            router.contains("entryPoints: [websecure, bootstrap, mesh]"),
            "{y}"
        );
        assert!(router.contains("middlewares: [kubeify-agent-conns]"), "{y}");
        assert!(y.contains("HostSNI(`relay.kubeify.internal`)"));
        assert_eq!(y.matches("kubeify-agent-conns:").count(), 1, "{y}");
        let y = agent_routes("server", AgentRouting::Transition { relay: false });
        assert!(!y.contains("relay"));
    }

    #[test]
    fn agent_routes_pass_through_only_the_two_names() {
        let y = agent_routes("server", AgentRouting::Public);
        assert!(y.contains("HostSNI(`join.kubeify.internal`)"));
        assert!(y.contains("HostSNI(`control.kubeify.internal`)"));
        assert_eq!(y.matches("passthrough: true").count(), 2);
        assert!(y.contains("address: \"server:8444\""));
        assert!(y.contains("address: \"server:8445\""));
        assert!(y.contains("version: 2"));
        assert!(!y.contains("HostSNI(`*`)"));
        assert!(!y.contains("relay"));
        // The public control route is capped per address like the join one.
        let control = y.split("kubeify-agent-control:").nth(1).unwrap();
        assert!(
            control
                .split("service:")
                .next()
                .unwrap()
                .contains("middlewares: [kubeify-agent-conns]"),
            "{y}"
        );
        assert!(y.contains("kubeify-agent-conns:\n      inFlightConn:\n        amount: 20"));
    }

    #[test]
    fn mesh_routing_removes_the_public_control_route() {
        let y = agent_routes("server", AgentRouting::Mesh { relay: true });
        // Control only on the mesh entrypoint.
        let control = y.split("kubeify-agent-control:").nth(1).unwrap();
        assert!(
            control.trim_start().starts_with("entryPoints: [mesh]"),
            "{y}"
        );
        // Join stays public; the relay is public with mTLS.
        let join = y.split("kubeify-join:").nth(1).unwrap();
        assert!(
            join.trim_start()
                .starts_with("entryPoints: [websecure, bootstrap]")
        );
        assert!(y.contains("HostSNI(`relay.kubeify.internal`)"));
        assert!(y.contains("address: \"server:8446\""));
        // The relay is public: capped per address; the mesh-only control
        // route needs no cap.
        let relay = y.split("kubeify-mesh-relay:").nth(1).unwrap();
        assert!(
            relay
                .split("service:")
                .next()
                .unwrap()
                .contains("kubeify-agent-conns")
        );
        let control = y.split("kubeify-agent-control:").nth(1).unwrap();
        assert!(
            !control
                .split("service:")
                .next()
                .unwrap()
                .contains("middlewares")
        );
        assert_eq!(y.matches("passthrough: true").count(), 3);
        let t = agent_routes("server", AgentRouting::Mesh { relay: false });
        assert!(!t.contains("relay"));
        assert!(static_config().contains("address: \":8441\""));
    }

    #[test]
    fn dynamic_files_contain_no_template_actions() {
        // Traefik renders dynamic files as Go templates; the installer's
        // files are constants and must never contain an action.
        let mut files = vec![bootstrap_routes(&Upstreams {
            server: "http://server:8080".into(),
            web: "http://web:3000".into(),
        })];
        for r in [
            AgentRouting::Public,
            AgentRouting::Mesh { relay: true },
            AgentRouting::Mesh { relay: false },
            AgentRouting::Transition { relay: true },
            AgentRouting::Transition { relay: false },
        ] {
            files.push(agent_routes("server", r));
        }
        for f in files {
            assert!(!f.contains("{{"), "{f}");
        }
    }
}
