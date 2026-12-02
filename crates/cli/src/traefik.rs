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

/// Port of the bootstrap HTTPS entrypoint inside the container.
pub const BOOTSTRAP_PORT: u16 = 8443;
/// Port of the internal health (`ping`) entrypoint; never published.
pub const PING_PORT: u16 = 8082;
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
  ping:
    address: \":{PING_PORT}\"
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
  middlewares:
    kubeify-headers:
      headers:
        frameDeny: true
        contentTypeNosniff: true
        referrerPolicy: same-origin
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
        assert!(y.contains("url: \"http://server:8080\""));
        assert!(y.contains("url: \"http://web:3000\""));
        assert!(y.contains("certFile: /etc/traefik/certs/bootstrap.crt"));
        let s = static_config();
        assert!(s.contains("address: \":8443\""));
        assert!(!s.contains("docker"), "no docker provider");
    }
}
