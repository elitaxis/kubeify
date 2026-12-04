//! The canary error-rate source: the cluster Traefik's Prometheus metrics.
//!
//! Kubeify reads `traefik_service_requests_total` from every Traefik pod in
//! the ingress namespace through the API server's pod proxy
//! (`/api/v1/namespaces/<ns>/pods/<pod>:9100/proxy/metrics`; k3s' bundled
//! Traefik serves Prometheus metrics on port 9100 by default) and sums the
//! series of the canary's Traefik service (`<namespace>-<service>-<port>@kubernetescrd`).
//! "Error rate" = answers with a 5xx status ÷ all answers of the canary
//! service between the start and the end of a step. When no series can be
//! read (metrics disabled, another port, no permission to proxy) the gate
//! is skipped and the step passes on pod health alone; the deployment log
//! says so.

use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, ListParams};
use kubeify_core::deploy::kubernetes::RequestCounters;

/// Port of Traefik's metrics entry point.
pub const METRICS_PORT: u16 = 9100;
/// Pod selector of the cluster's Traefik.
pub const TRAEFIK_SELECTOR: &str = "app.kubernetes.io/name=traefik";

/// The Traefik service name of a Kubernetes Service port in a namespace.
#[must_use]
pub fn traefik_service(namespace: &str, service: &str, port: u16) -> String {
    format!("{namespace}-{service}-{port}@kubernetescrd")
}

/// Sums `traefik_service_requests_total` of `service` in a Prometheus
/// text exposition (`None` when the service has no series).
#[must_use]
pub fn parse_counters(text: &str, service: &str) -> Option<RequestCounters> {
    let needle = format!("service=\"{service}\"");
    let mut found = false;
    let mut c = RequestCounters::default();
    for line in text.lines() {
        if !line.starts_with("traefik_service_requests_total{") || !line.contains(&needle) {
            continue;
        }
        let Some((labels, value)) = line.rsplit_once(' ') else {
            continue;
        };
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "Prometheus counters are non-negative integers written as floats"
        )]
        let Ok(v) = value.trim().parse::<f64>().map(|v| v.max(0.0) as u64) else {
            continue;
        };
        found = true;
        c.total += v;
        let is_5xx = labels
            .split("code=\"")
            .nth(1)
            .is_some_and(|rest| rest.starts_with('5'));
        if is_5xx {
            c.errors += v;
        }
    }
    found.then_some(c)
}

/// The Traefik services of a Kubernetes Service for every port its routes
/// target (each port is its own Traefik service; sorted, no duplicates).
#[must_use]
pub fn traefik_services(namespace: &str, service: &str, ports: &[u16]) -> Vec<String> {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    ports
        .into_iter()
        .map(|p| traefik_service(namespace, service, p))
        .collect()
}

/// Reads the counters of `services` (summed) from every Traefik pod:
/// `None` when no pod's metrics could be read; zero counters when they
/// were read but no service has a series yet (no request reached it).
pub async fn read(
    client: &kube::Client,
    ingress_namespace: &str,
    services: &[String],
) -> Option<RequestCounters> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), ingress_namespace);
    let list = pods
        .list(&ListParams::default().labels(TRAEFIK_SELECTOR))
        .await
        .ok()?;
    let mut total: Option<RequestCounters> = None;
    for p in list.items {
        let Some(name) = p.metadata.name else {
            continue;
        };
        let path = format!(
            "/api/v1/namespaces/{ingress_namespace}/pods/{name}:{METRICS_PORT}/proxy/metrics"
        );
        let Ok(req) = http::Request::get(path).body(Vec::new()) else {
            continue;
        };
        let Ok(text) = client.request_text(req).await else {
            continue;
        };
        if !text.contains("traefik_") {
            continue;
        }
        let t = total.get_or_insert_with(RequestCounters::default);
        for service in services {
            if let Some(c) = parse_counters(&text, service) {
                t.total += c.total;
                t.errors += c.errors;
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_the_service_series() {
        let svc = traefik_service("shop-prod-abc", "web-canary", 8080);
        let text = format!(
            "# HELP traefik_service_requests_total How many HTTP requests processed\n\
             # TYPE traefik_service_requests_total counter\n\
             traefik_service_requests_total{{code=\"200\",method=\"GET\",protocol=\"http\",service=\"{svc}\"}} 90\n\
             traefik_service_requests_total{{code=\"503\",method=\"GET\",protocol=\"http\",service=\"{svc}\"}} 7\n\
             traefik_service_requests_total{{code=\"500\",method=\"POST\",protocol=\"http\",service=\"{svc}\"}} 3\n\
             traefik_service_requests_total{{code=\"404\",method=\"GET\",protocol=\"http\",service=\"{svc}\"}} 2e0\n\
             traefik_service_requests_total{{code=\"500\",method=\"GET\",protocol=\"http\",service=\"shop-prod-abc-web-8080@kubernetescrd\"}} 50\n\
             traefik_service_request_duration_seconds_count{{code=\"500\",service=\"{svc}\"}} 99\n"
        );
        assert_eq!(
            parse_counters(&text, &svc),
            Some(RequestCounters {
                total: 102,
                errors: 10
            })
        );
        assert_eq!(parse_counters(&text, "other@kubernetescrd"), None);
        assert_eq!(svc, "shop-prod-abc-web-canary-8080@kubernetescrd");
    }

    /// Routes on two ports of the canary: both Traefik services count.
    #[test]
    fn every_routed_port_counts() {
        let names = traefik_services("ns", "web-canary", &[9090, 8080, 8080]);
        assert_eq!(
            names,
            vec![
                "ns-web-canary-8080@kubernetescrd",
                "ns-web-canary-9090@kubernetescrd"
            ]
        );
        let text = format!(
            "traefik_service_requests_total{{code=\"500\",service=\"{}\"}} 4\n\
             traefik_service_requests_total{{code=\"200\",service=\"{}\"}} 6\n",
            names[0], names[1]
        );
        let mut sum = RequestCounters::default();
        for n in &names {
            let c = parse_counters(&text, n).unwrap();
            sum.total += c.total;
            sum.errors += c.errors;
        }
        assert_eq!(
            sum,
            RequestCounters {
                total: 10,
                errors: 4
            }
        );
    }
}
