//! Who can reach a resource from outside its environment (decision n56):
//! a domain, a published host port (`server-ip:port`, no domain needed) or
//! the host's network (every port it listens on). Without any of them it
//! is private: only the other resources of its environment reach it.
//!
//! A compose stack is public the same ways through its services: one on
//! the host's network (`network_mode: host`) or one with a host side to a
//! port (`"8080:80"`, `published`). What it runs is read from its current
//! release; before the first deploy, from its inline compose file.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::spec::ResourceSpec;

/// How a resource is reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExposureKind {
    /// At a domain (its own or a generated one).
    PublicDomain,
    /// Only at domains the server's tailnet reaches (decision n94).
    TailscaleDomain,
    /// At the server's address on published host ports.
    PublicPort,
    /// On the host's network: every port it listens on, at the server's
    /// address.
    PublicHostNetwork,
    /// Only by the resources of its environment.
    Private,
}

/// What the services of a compose stack publish.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComposeReach {
    /// Services on the host's network.
    pub host_network: Vec<String>,
    /// Services with a published port.
    pub published_services: Vec<String>,
    /// Their known host ports (a published port without a number gets one
    /// from the server's range at deploy, or comes from a variable).
    pub published_ports: Vec<u16>,
}

impl ComposeReach {
    /// From a release's recorded stack (`deployments.config.compose`): its
    /// services' specs as they were deployed. `None` when the config has no
    /// stack.
    #[must_use]
    pub fn from_release_config(config: &Value) -> Option<Self> {
        let services = config["compose"]["services"].as_array()?;
        let mut out = Self::default();
        for s in services {
            let name = s["name"].as_str().unwrap_or_default().to_owned();
            let Ok(spec) = serde_json::from_value::<ResourceSpec>(s["spec"].clone()) else {
                continue;
            };
            if spec.host_network {
                out.host_network.push(name.clone());
            }
            let published: Vec<_> = spec
                .ports
                .iter()
                .filter_map(|p| p.publish.as_ref())
                .collect();
            if !published.is_empty() {
                out.published_services.push(name);
                out.published_ports
                    .extend(published.iter().filter_map(|p| p.host_port));
            }
        }
        Some(out.normalized())
    }

    /// From a compose file's text, without interpolating variables: a
    /// service with `network_mode: host`, or a port with a host side, even
    /// one whose number comes from a variable. A file that is not valid
    /// YAML publishes nothing (it cannot deploy).
    #[must_use]
    pub fn from_compose_text(text: &str) -> Self {
        let mut out = Self::default();
        let Ok(root) = super::compose::yaml_to_json(text) else {
            return out;
        };
        let Some(services) = root.get("services").and_then(Value::as_object) else {
            return out;
        };
        for (name, svc) in services {
            if svc.get("network_mode").and_then(Value::as_str) == Some("host") {
                out.host_network.push(name.clone());
            }
            let mut published = false;
            for p in svc
                .get("ports")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let (is_published, port) = match p {
                    Value::String(s) => short_port_host(s),
                    Value::Number(n) => short_port_host(&n.to_string()),
                    Value::Object(o) => match o.get("published") {
                        None | Some(Value::Null) => (false, None),
                        Some(Value::String(s)) => (true, s.parse::<u16>().ok()),
                        Some(Value::Number(n)) => {
                            (true, n.as_u64().and_then(|n| u16::try_from(n).ok()))
                        }
                        Some(_) => (true, None),
                    },
                    _ => (false, None),
                };
                if is_published {
                    published = true;
                    out.published_ports.extend(port.filter(|p| *p > 0));
                }
            }
            if published {
                out.published_services.push(name.clone());
            }
        }
        out.normalized()
    }

    fn normalized(mut self) -> Self {
        for v in [&mut self.host_network, &mut self.published_services] {
            v.sort();
            v.dedup();
        }
        self.published_ports.sort_unstable();
        self.published_ports.dedup();
        self
    }
}

/// Whether a short port mapping (`"8080:80"`, `"80"`, `"${PORT}:80/tcp"`)
/// has a host side, and its number when it is a literal one.
fn short_port_host(s: &str) -> (bool, Option<u16>) {
    let spec = s.rsplit_once('/').map_or(s, |(p, _)| p);
    // `${...}` may hold `:` (`${PORT:-8080}`): look at the mapping with
    // variables taken out.
    let mut plain = String::new();
    let mut rest = spec;
    while let Some(i) = rest.find("${") {
        plain.push_str(&rest[..i]);
        plain.push('$');
        rest = rest[i..].find('}').map_or("", |j| &rest[i + j + 1..]);
    }
    plain.push_str(rest);
    let parts: Vec<&str> = plain.split(':').collect();
    match parts.as_slice() {
        [_] => (false, None),
        [.., host, _] => (true, host.trim().parse::<u16>().ok()),
        [] => (false, None),
    }
}

/// Who can reach a resource, with what the UI shows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// How.
    pub kind: ExposureKind,
    /// Known published host ports (public-port; may be empty when a port
    /// is published but its number is assigned at deploy).
    pub ports: Vec<u16>,
    /// Compose services that make the stack public this way (empty for a
    /// single workload).
    pub services: Vec<String>,
}

/// Resolves the exposure of a resource from what makes it reachable:
/// `has_domain` (any public routed name, a wildcard included),
/// `has_tailscale_domain` (any name only the tailnet reaches), its spec, the
/// host ports allocated on its server, and, for a compose stack, what its
/// services publish. What is public wins over a Tailscale-only name.
#[must_use]
pub fn resolve(
    has_domain: bool,
    has_tailscale_domain: bool,
    spec: &ResourceSpec,
    allocated: &[u16],
    compose: Option<&ComposeReach>,
) -> Reach {
    let reach = |kind, ports: Vec<u16>, services: Vec<String>| Reach {
        kind,
        ports,
        services,
    };
    if has_domain {
        return reach(ExposureKind::PublicDomain, Vec::new(), Vec::new());
    }
    if spec.host_network {
        return reach(ExposureKind::PublicHostNetwork, Vec::new(), Vec::new());
    }
    if let Some(c) = compose
        && !c.host_network.is_empty()
    {
        return reach(
            ExposureKind::PublicHostNetwork,
            Vec::new(),
            c.host_network.clone(),
        );
    }
    let allocated: BTreeSet<u16> = allocated.iter().copied().collect();
    let requested: Vec<_> = spec
        .ports
        .iter()
        .filter_map(|p| p.publish.as_ref())
        .collect();
    let compose_published = compose.is_some_and(|c| !c.published_services.is_empty());
    if !allocated.is_empty() || !requested.is_empty() || compose_published {
        let ports: BTreeSet<u16> = if allocated.is_empty() {
            requested
                .iter()
                .filter_map(|p| p.host_port)
                .chain(
                    compose
                        .map(|c| c.published_ports.clone())
                        .unwrap_or_default(),
                )
                .collect()
        } else {
            allocated
        };
        let services = compose
            .map(|c| c.published_services.clone())
            .unwrap_or_default();
        return reach(
            ExposureKind::PublicPort,
            ports.into_iter().collect(),
            services,
        );
    }
    if has_tailscale_domain {
        return reach(ExposureKind::TailscaleDomain, Vec::new(), Vec::new());
    }
    reach(ExposureKind::Private, Vec::new(), Vec::new())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn spec(v: Value) -> ResourceSpec {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn a_domain_wins_then_host_network_then_ports() {
        let plain = spec(json!({"ports": [{"container_port": 80}]}));
        assert_eq!(
            resolve(false, false, &plain, &[], None).kind,
            ExposureKind::Private
        );
        assert_eq!(
            resolve(true, false, &plain, &[], None).kind,
            ExposureKind::PublicDomain
        );
        let host = spec(json!({"host_network": true}));
        assert_eq!(
            resolve(false, false, &host, &[8080], None).kind,
            ExposureKind::PublicHostNetwork
        );
        let published = spec(json!({"ports": [
            {"container_port": 80, "publish": {"host_port": 8080}},
            {"container_port": 81, "publish": {}},
        ]}));
        let r = resolve(false, false, &published, &[], None);
        assert_eq!(r.kind, ExposureKind::PublicPort);
        assert_eq!(r.ports, vec![8080]);
        // Allocated ports are what the server really published.
        assert_eq!(
            resolve(false, false, &published, &[30001, 8080], None).ports,
            vec![8080, 30001]
        );
        // A Tailscale-only name: the kind of its own, unless something is
        // public too.
        assert_eq!(
            resolve(false, true, &plain, &[], None).kind,
            ExposureKind::TailscaleDomain
        );
        assert_eq!(
            resolve(true, true, &plain, &[], None).kind,
            ExposureKind::PublicDomain
        );
        assert_eq!(
            resolve(false, true, &published, &[], None).kind,
            ExposureKind::PublicPort
        );
        // A publish without a number before placement: public, port unknown.
        let unknown = spec(json!({"ports": [{"container_port": 80, "publish": {}}]}));
        let r = resolve(false, false, &unknown, &[], None);
        assert_eq!(r.kind, ExposureKind::PublicPort);
        assert!(r.ports.is_empty());
    }

    #[test]
    fn compose_text_host_network_and_published_ports() {
        let text = "
services:
  web:
    image: nginx
    ports: ['80', '8080:80', '${ADMIN_PORT:-9000}:9000/tcp']
  db:
    image: postgres
    expose: ['5432']
  agent:
    image: agent
    network_mode: host
  api:
    image: api
    ports:
      - target: 3000
        published: 3001
      - target: 3002
";
        let c = ComposeReach::from_compose_text(text);
        assert_eq!(c.host_network, vec!["agent".to_owned()]);
        assert_eq!(
            c.published_services,
            vec!["api".to_owned(), "web".to_owned()]
        );
        assert_eq!(c.published_ports, vec![3001, 8080]);
        let stack = spec(json!({"source": {"type": "compose", "inline": text}}));
        let r = resolve(false, false, &stack, &[], Some(&c));
        assert_eq!(r.kind, ExposureKind::PublicHostNetwork);
        assert_eq!(r.services, vec!["agent".to_owned()]);
        // A domain on one of its services still names it.
        assert_eq!(
            resolve(true, false, &stack, &[], Some(&c)).kind,
            ExposureKind::PublicDomain
        );
    }

    #[test]
    fn compose_short_ports_stay_internal() {
        let c = ComposeReach::from_compose_text(
            "services:\n  web:\n    image: nginx\n    ports: ['80', 443]\n    expose: ['81']\n",
        );
        assert_eq!(c, ComposeReach::default());
        let stack = spec(json!({"source": {"type": "compose", "inline": "x"}}));
        assert_eq!(
            resolve(false, false, &stack, &[], Some(&c)).kind,
            ExposureKind::Private
        );
        // Not YAML: nothing (it cannot deploy).
        assert_eq!(
            ComposeReach::from_compose_text("services: [:"),
            ComposeReach::default()
        );
        // A published port from a variable, or picked from the range.
        let c = ComposeReach::from_compose_text(
            "services:\n  web:\n    image: nginx\n    ports: ['${P}:80', ':81']\n",
        );
        assert_eq!(c.published_services, vec!["web".to_owned()]);
        assert!(c.published_ports.is_empty());
        let r = resolve(false, false, &stack, &[], Some(&c));
        assert_eq!(r.kind, ExposureKind::PublicPort);
        assert!(r.ports.is_empty());
    }

    #[test]
    fn compose_release_config() {
        let config = json!({"compose": {"services": [
            {"name": "web", "spec": {"ports": [{"container_port": 80}]}},
            {"name": "edge", "spec": {"host_network": true}},
            {"name": "api", "spec": {"ports": [{"container_port": 3000,
                                                "publish": {"host_port": 3001}}]}},
        ]}});
        let c = ComposeReach::from_release_config(&config).unwrap();
        assert_eq!(c.host_network, vec!["edge".to_owned()]);
        assert_eq!(c.published_services, vec!["api".to_owned()]);
        assert_eq!(c.published_ports, vec![3001]);
        assert_eq!(ComposeReach::from_release_config(&json!({})), None);
        // The release's allocated ports win over the file's numbers.
        let stack = spec(json!({"source": {"type": "compose", "inline": "x"}}));
        let without_host = ComposeReach {
            host_network: Vec::new(),
            ..c
        };
        let r = resolve(false, false, &stack, &[30005], Some(&without_host));
        assert_eq!(r.kind, ExposureKind::PublicPort);
        assert_eq!(r.ports, vec![30005]);
        assert_eq!(r.services, vec!["api".to_owned()]);
    }
}
