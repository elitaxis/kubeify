//! Checks of an imported cluster that need its API (council round 2):
//!
//! - its pod and Service networks, which the tenant egress NetworkPolicy
//!   excludes (GLM 6 N1): detected from the nodes' `podCIDR(s)`, the
//!   `ServiceCIDR` objects and the `kubernetes` Service, defaulting to the
//!   k3s networks only for a detected k3s; otherwise they must be given;
//! - a kept Traefik's ingress class and entry points (DS 6 N4): read from
//!   its container arguments when it is configured by flags.

use std::net::IpAddr;

use ipnet::IpNet;
use kubeify_core::cluster::k3s;

/// Field errors (`field`, `code`, `message`) for the import request.
#[derive(Debug, Default)]
pub struct Fields(pub Vec<(&'static str, &'static str, String)>);

impl Fields {
    fn push(&mut self, field: &'static str, code: &'static str, message: impl Into<String>) {
        self.0.push((field, code, message.into()));
    }
}

/// What the cluster's API tells about its networks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probed {
    /// The nodes' pod ranges (`spec.podCIDRs`, else `spec.podCIDR`).
    pub node_pod_cidrs: Vec<IpNet>,
    /// `ServiceCIDR` objects' ranges (Kubernetes 1.33+).
    pub service_cidrs: Vec<IpNet>,
    /// ClusterIP of `default/kubernetes` (the Service range's first address).
    pub kubernetes_ip: Option<IpAddr>,
    /// Every node's kubelet is a k3s build (`+k3s`).
    pub k3s: bool,
}

/// Reads [`Probed`]; parts the credentials cannot read stay empty.
pub async fn probe(client: &kube::Client) -> Probed {
    use k8s_openapi::api::core::v1::{Node, Service};
    use k8s_openapi::api::networking::v1::ServiceCIDR;
    let mut p = Probed::default();
    if let Ok(nodes) = kube::Api::<Node>::all(client.clone())
        .list(&kube::api::ListParams::default())
        .await
    {
        p.k3s = !nodes.items.is_empty()
            && nodes.items.iter().all(|n| {
                n.status
                    .as_ref()
                    .and_then(|s| s.node_info.as_ref())
                    .is_some_and(|i| i.kubelet_version.contains("+k3s"))
            });
        for n in &nodes.items {
            let Some(spec) = &n.spec else { continue };
            let list = match &spec.pod_cidrs {
                Some(l) if !l.is_empty() => l.clone(),
                _ => spec.pod_cidr.clone().into_iter().collect(),
            };
            p.node_pod_cidrs
                .extend(list.iter().filter_map(|c| c.parse::<IpNet>().ok()));
        }
    }
    if let Ok(l) = kube::Api::<ServiceCIDR>::all(client.clone())
        .list(&kube::api::ListParams::default())
        .await
    {
        for s in &l.items {
            if let Some(spec) = &s.spec {
                p.service_cidrs.extend(
                    spec.cidrs
                        .iter()
                        .flatten()
                        .filter_map(|c| c.parse::<IpNet>().ok()),
                );
            }
        }
    }
    p.kubernetes_ip = kube::Api::<Service>::namespaced(client.clone(), "default")
        .get_opt("kubernetes")
        .await
        .ok()
        .flatten()
        .and_then(|s| s.spec)
        .and_then(|s| s.cluster_ip)
        .and_then(|ip| ip.parse().ok());
    p
}

fn parse_list(fields: &mut Fields, field: &'static str, v: &str) -> Option<Vec<IpNet>> {
    let mut out = Vec::new();
    for part in v.split(',').map(str::trim) {
        match part.parse::<IpNet>() {
            Ok(n) if n.prefix_len() <= 24 || n.addr().is_ipv6() => out.push(n.trunc()),
            _ => {
                fields.push(
                    field,
                    "invalid_cidr",
                    "networks in CIDR notation (/24 or larger), comma-separated for dual-stack",
                );
                return None;
            }
        }
    }
    Some(out)
}

fn given(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|v| !v.is_empty())
}

fn join(nets: &[IpNet]) -> String {
    nets.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn covers(nets: &[IpNet], n: &IpNet) -> bool {
    nets.iter().any(|c| c.contains(n))
}

/// The pod and Service networks to record for an imported cluster
/// (comma-separated for dual-stack), from the request's fields, else what
/// the API showed, else the k3s defaults for a detected k3s. A network that
/// cannot be told is required as a field (`cluster_networks_required`); a
/// given one that does not contain what the API shows is refused.
pub fn resolve_networks(
    fields: &mut Fields,
    cluster_cidr: Option<&str>,
    service_cidr: Option<&str>,
    p: &Probed,
) -> (Option<String>, Option<String>) {
    let hint = || {
        if p.node_pod_cidrs.is_empty() {
            String::new()
        } else {
            format!(" (its servers use {})", join(&p.node_pod_cidrs))
        }
    };
    let k3s_pods: Option<IpNet> = k3s::DEFAULT_CLUSTER_CIDR.parse().ok();
    let k3s_services: Option<IpNet> = k3s::DEFAULT_SERVICE_CIDR.parse().ok();
    let pods = match given(cluster_cidr) {
        Some(v) => parse_list(fields, "cluster_cidr", v).and_then(|nets| {
            if p.node_pod_cidrs.iter().all(|n| covers(&nets, n)) {
                Some(join(&nets))
            } else {
                fields.push(
                    "cluster_cidr",
                    "cidr_mismatch",
                    format!(
                        "The range doesn’t include all addresses for app copies on every server{}.",
                        hint()
                    ),
                );
                None
            }
        }),
        None => match k3s_pods {
            Some(d) if p.k3s && p.node_pod_cidrs.iter().all(|n| d.contains(n)) => {
                Some(d.to_string())
            }
            _ => {
                fields.push(
                    "cluster_cidr",
                    "cluster_networks_required",
                    format!(
                        "Enter the cluster’s address range for app copies{}. Kubeify needs it to restrict outgoing traffic.",
                        hint()
                    ),
                );
                None
            }
        },
    };
    let ip_ok = |nets: &[IpNet]| {
        p.kubernetes_ip
            .is_none_or(|ip| nets.iter().any(|n| n.contains(&ip)))
    };
    let services = match given(service_cidr) {
        Some(v) => parse_list(fields, "service_cidr", v).and_then(|nets| {
            if ip_ok(&nets) && p.service_cidrs.iter().all(|n| covers(&nets, n)) {
                Some(join(&nets))
            } else {
                fields.push(
                    "service_cidr",
                    "cidr_mismatch",
                    "does not contain the cluster's Service range (the kubernetes Service's \
                     address or its ServiceCIDRs)",
                );
                None
            }
        }),
        None if !p.service_cidrs.is_empty() && ip_ok(&p.service_cidrs) => {
            Some(join(&p.service_cidrs))
        }
        None => match k3s_services {
            Some(d) if p.k3s && ip_ok(&[d]) => Some(d.to_string()),
            _ => {
                fields.push(
                    "service_cidr",
                    "cluster_networks_required",
                    "Enter the cluster’s service address range so Kubeify can restrict outgoing traffic.",
                );
                None
            }
        },
    };
    (pods, services)
}

/// Why a kept Traefik configured by these container arguments cannot serve
/// Kubeify's routes (`None`: it can, or it is configured by a file Kubeify
/// cannot read). Flag names are case-insensitive in Traefik.
pub fn traefik_args_problem(args: &[String], class: &str) -> Option<String> {
    let mut entrypoints = Vec::new();
    for a in args {
        let (key, value) = a.split_once('=').unwrap_or((a.as_str(), ""));
        let key = key.trim_start_matches('-').to_ascii_lowercase();
        if key == "providers.kubernetescrd.ingressclass" && !value.is_empty() && value != class {
            return Some(format!(
                "its Kubernetes CRD provider serves the ingress class {value}, not {class}"
            ));
        }
        if let Some(rest) = key.strip_prefix("entrypoints.")
            && let Some((name, _)) = rest.split_once('.')
        {
            entrypoints.push(name.to_owned());
        }
    }
    if !entrypoints.is_empty() {
        for want in ["web", "websecure"] {
            if !entrypoints.iter().any(|e| e == want) {
                return Some(format!(
                    "it has no entry point named {want} (Kubeify's routes use web and websecure)"
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(v: &[&str]) -> Vec<IpNet> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn codes(f: Fields) -> Vec<(String, String)> {
        f.0.into_iter()
            .map(|(field, code, _)| (field.to_owned(), code.to_owned()))
            .collect()
    }

    #[test]
    fn k3s_defaults_only_for_a_detected_k3s() {
        let k3s = Probed {
            node_pod_cidrs: nets(&["10.42.0.0/24"]),
            service_cidrs: Vec::new(),
            kubernetes_ip: "10.43.0.1".parse().ok(),
            k3s: true,
        };
        let mut f = Fields::default();
        assert_eq!(
            resolve_networks(&mut f, None, None, &k3s),
            (Some("10.42.0.0/16".into()), Some("10.43.0.0/16".into()))
        );
        assert!(codes(f).is_empty());

        // Another distribution: nothing is guessed.
        let other = Probed {
            node_pod_cidrs: nets(&["10.244.0.0/24", "10.244.1.0/24"]),
            k3s: false,
            kubernetes_ip: "10.96.0.1".parse().ok(),
            ..Probed::default()
        };
        let mut f = Fields::default();
        assert_eq!(resolve_networks(&mut f, None, None, &other), (None, None));
        let c = codes(f);
        assert!(
            c.contains(&("cluster_cidr".into(), "cluster_networks_required".into())),
            "{c:?}"
        );
        assert!(
            c.contains(&("service_cidr".into(), "cluster_networks_required".into())),
            "{c:?}"
        );

        // Given, and consistent with what the API shows.
        let mut f = Fields::default();
        assert_eq!(
            resolve_networks(&mut f, Some("10.244.0.0/16"), Some("10.96.0.0/12"), &other),
            (Some("10.244.0.0/16".into()), Some("10.96.0.0/12".into()))
        );
        assert!(codes(f).is_empty());
        // Given, but not containing the nodes' ranges / the Service IP.
        let mut f = Fields::default();
        resolve_networks(&mut f, Some("10.42.0.0/16"), Some("10.43.0.0/16"), &other);
        let c = codes(f);
        assert!(c.contains(&("cluster_cidr".into(), "cidr_mismatch".into())));
        assert!(c.contains(&("service_cidr".into(), "cidr_mismatch".into())));

        // ServiceCIDR objects answer the Service network (dual-stack).
        let svc = Probed {
            service_cidrs: nets(&["10.96.0.0/12", "fd00:10:96::/112"]),
            ..other
        };
        let mut f = Fields::default();
        assert_eq!(
            resolve_networks(&mut f, Some("10.244.0.0/16"), None, &svc).1,
            Some("10.96.0.0/12,fd00:10:96::/112".into())
        );
        assert!(codes(f).is_empty());
    }

    #[test]
    fn kept_traefik_class_and_entry_points() {
        let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(traefik_args_problem(&[], "edge").is_none());
        assert!(
            traefik_args_problem(
                &args(&[
                    "--entryPoints.web.address=:8000/tcp",
                    "--entryPoints.websecure.address=:8443/tcp",
                    "--providers.kubernetesCRD.ingressClass=edge",
                ]),
                "edge"
            )
            .is_none()
        );
        let p = traefik_args_problem(
            &args(&["--providers.kubernetescrd.ingressclass=other"]),
            "edge",
        )
        .unwrap();
        assert!(p.contains("other"), "{p}");
        let p = traefik_args_problem(
            &args(&[
                "--entrypoints.http.address=:80",
                "--entrypoints.https.address=:443",
            ]),
            "edge",
        )
        .unwrap();
        assert!(p.contains("web"), "{p}");
    }
}
