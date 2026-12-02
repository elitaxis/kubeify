//! Prometheus metrics.
//!
//! Each server instance owns its own [`Registry`] (no global recorder), so
//! several instances can run in one process (tests) without mixing series.
//! Exposed at `GET /metrics` in the Prometheus text format.

use std::sync::Arc;
use std::time::Duration;

use prometheus_client::encoding::{EncodeLabelSet, EncodeLabelValue};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;

use crate::build_info;

/// Labels of HTTP request series.
#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
pub struct HttpLabels {
    /// HTTP method.
    pub method: String,
    /// Matched route template (e.g. `/api/v1/jobs/{id}`), or `unmatched`.
    pub route: String,
    /// Response status code.
    pub status: u16,
}

/// Labels of job execution series.
#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
pub struct JobLabels {
    /// Job kind.
    pub kind: String,
    /// How the attempt ended.
    pub outcome: JobOutcome,
}

/// How a job attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EncodeLabelValue)]
#[allow(non_camel_case_types)]
pub enum JobOutcome {
    /// Handler returned `Ok`.
    succeeded,
    /// Retryable error.
    retryable_error,
    /// Permanent error.
    permanent_error,
    /// Handler stopped on cancellation.
    cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct StateLabels {
    state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct RoleLabels {
    role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct TaskLabels {
    task: String,
    outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, EncodeLabelSet)]
struct BuildLabels {
    version: String,
    commit: String,
}

type HistogramFamily<L> = Family<L, Histogram, fn() -> Histogram>;

/// All metrics of one server instance.
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    http_requests: Family<HttpLabels, Counter>,
    http_duration: HistogramFamily<HttpLabels>,
    http_in_flight: Gauge,
    rate_limited: Counter,
    ws_connections: Gauge,
    jobs_by_state: Family<StateLabels, Gauge>,
    jobs_executed: Family<JobLabels, Counter>,
    job_duration: HistogramFamily<JobLabels>,
    leader: Family<RoleLabels, Gauge>,
    maintenance_runs: Family<TaskLabels, Counter>,
    jobs_pruned: Counter,
    jobs_reaped: Counter,
}

fn http_histogram() -> Histogram {
    // 1 ms .. ~16 s
    Histogram::new(exponential_buckets(0.001, 2.0, 15))
}

fn job_histogram() -> Histogram {
    // 10 ms .. ~45 min
    Histogram::new(exponential_buckets(0.01, 3.0, 13))
}

impl Metrics {
    /// Creates and registers every metric.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let mut registry = Registry::with_prefix("kubeify");

        let build_info: Family<BuildLabels, Gauge> = Family::default();
        build_info
            .get_or_create(&BuildLabels {
                version: build_info::VERSION.to_owned(),
                commit: build_info::GIT_COMMIT.to_owned(),
            })
            .set(1);
        registry.register("build_info", "Build information (always 1)", build_info);

        let http_requests = Family::<HttpLabels, Counter>::default();
        registry.register(
            "http_requests",
            "HTTP requests handled, by matched route and status",
            http_requests.clone(),
        );
        let http_duration: HistogramFamily<HttpLabels> =
            Family::new_with_constructor(http_histogram);
        registry.register(
            "http_request_duration_seconds",
            "HTTP request latency, by matched route and status",
            http_duration.clone(),
        );
        let http_in_flight = Gauge::default();
        registry.register(
            "http_requests_in_flight",
            "HTTP requests currently being handled",
            http_in_flight.clone(),
        );
        let rate_limited = Counter::default();
        registry.register(
            "http_rate_limited",
            "Requests rejected by the rate limiter",
            rate_limited.clone(),
        );
        let ws_connections = Gauge::default();
        registry.register(
            "websocket_connections",
            "Open WebSocket connections",
            ws_connections.clone(),
        );
        let jobs_by_state = Family::<StateLabels, Gauge>::default();
        registry.register(
            "jobs",
            "Jobs in the queue by state (cluster-wide, sampled at scrape time)",
            jobs_by_state.clone(),
        );
        let jobs_executed = Family::<JobLabels, Counter>::default();
        registry.register(
            "job_executions",
            "Job attempts executed by this instance, by kind and outcome",
            jobs_executed.clone(),
        );
        let job_duration: HistogramFamily<JobLabels> = Family::new_with_constructor(job_histogram);
        registry.register(
            "job_execution_duration_seconds",
            "Duration of job attempts executed by this instance",
            job_duration.clone(),
        );
        let leader = Family::<RoleLabels, Gauge>::default();
        registry.register(
            "leader",
            "1 if this instance currently leads the role",
            leader.clone(),
        );
        let maintenance_runs = Family::<TaskLabels, Counter>::default();
        registry.register(
            "maintenance_runs",
            "Leader-only maintenance task runs, by task and outcome",
            maintenance_runs.clone(),
        );
        let jobs_pruned = Counter::default();
        registry.register(
            "jobs_pruned",
            "Finished jobs deleted by retention",
            jobs_pruned.clone(),
        );
        let jobs_reaped = Counter::default();
        registry.register(
            "jobs_reaped",
            "Jobs recovered from expired leases by maintenance",
            jobs_reaped.clone(),
        );

        Arc::new(Self {
            registry,
            http_requests,
            http_duration,
            http_in_flight,
            rate_limited,
            ws_connections,
            jobs_by_state,
            jobs_executed,
            job_duration,
            leader,
            maintenance_runs,
            jobs_pruned,
            jobs_reaped,
        })
    }

    /// Records one finished HTTP request.
    pub fn observe_http(&self, labels: &HttpLabels, elapsed: Duration) {
        self.http_requests.get_or_create(labels).inc();
        self.http_duration
            .get_or_create(labels)
            .observe(elapsed.as_secs_f64());
    }

    /// Tracks in-flight requests; decrements when the guard drops.
    #[must_use]
    pub fn in_flight(self: &Arc<Self>) -> GaugeGuard {
        GaugeGuard::new(self.http_in_flight.clone())
    }

    /// Tracks an open WebSocket.
    #[must_use]
    pub fn websocket(self: &Arc<Self>) -> GaugeGuard {
        GaugeGuard::new(self.ws_connections.clone())
    }

    /// Counts a rate-limited request.
    pub fn rate_limited(&self) {
        self.rate_limited.inc();
    }

    /// Records one job attempt.
    pub fn observe_job(&self, kind: &str, outcome: JobOutcome, elapsed: Duration) {
        let labels = JobLabels {
            kind: kind.to_owned(),
            outcome,
        };
        self.jobs_executed.get_or_create(&labels).inc();
        self.job_duration
            .get_or_create(&labels)
            .observe(elapsed.as_secs_f64());
    }

    /// Sets the queue depth gauges. States not listed are set to 0.
    pub fn set_job_counts(&self, counts: &[(String, i64)]) {
        for state in ["queued", "running", "succeeded", "failed", "cancelled"] {
            let n = counts
                .iter()
                .find(|(s, _)| s == state)
                .map_or(0, |(_, n)| *n);
            self.jobs_by_state
                .get_or_create(&StateLabels {
                    state: state.to_owned(),
                })
                .set(n);
        }
    }

    /// Sets whether this instance leads `role`.
    pub fn set_leader(&self, role: &str, leading: bool) {
        self.leader
            .get_or_create(&RoleLabels {
                role: role.to_owned(),
            })
            .set(i64::from(leading));
    }

    /// Records a maintenance task run.
    pub fn maintenance_run(&self, task: &str, ok: bool) {
        self.maintenance_runs
            .get_or_create(&TaskLabels {
                task: task.to_owned(),
                outcome: if ok { "ok" } else { "error" }.to_owned(),
            })
            .inc();
    }

    /// Adds pruned jobs.
    pub fn jobs_pruned(&self, n: u64) {
        self.jobs_pruned.inc_by(n);
    }

    /// Adds reaped jobs.
    pub fn jobs_reaped(&self, n: u64) {
        self.jobs_reaped.inc_by(n);
    }

    /// Renders the Prometheus text exposition.
    pub fn encode(&self) -> Result<String, std::fmt::Error> {
        let mut out = String::new();
        prometheus_client::encoding::prometheus_text::encode(&mut out, &self.registry)?;
        Ok(out)
    }
}

/// Increments a gauge on creation and decrements it on drop.
#[derive(Debug)]
pub struct GaugeGuard(Gauge);

impl GaugeGuard {
    fn new(g: Gauge) -> Self {
        g.inc();
        Self(g)
    }
}

impl Drop for GaugeGuard {
    fn drop(&mut self) {
        self.0.dec();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_expected_series() {
        let m = Metrics::new();
        m.observe_http(
            &HttpLabels {
                method: "GET".into(),
                route: "/api/v1/health".into(),
                status: 200,
            },
            Duration::from_millis(3),
        );
        m.observe_job("dev.demo", JobOutcome::succeeded, Duration::from_secs(1));
        m.set_job_counts(&[("queued".into(), 3)]);
        m.set_leader("maintenance", true);
        let text = m.encode().unwrap();
        for needle in [
            "kubeify_build_info{",
            r#"kubeify_http_requests_total{method="GET",route="/api/v1/health",status="200"} 1"#,
            "kubeify_http_request_duration_seconds_bucket{",
            r#"kubeify_job_executions_total{kind="dev.demo",outcome="succeeded"} 1"#,
            r#"kubeify_jobs{state="queued"} 3"#,
            r#"kubeify_jobs{state="failed"} 0"#,
            r#"kubeify_leader{role="maintenance"} 1"#,
        ] {
            assert!(text.contains(needle), "missing {needle} in\n{text}");
        }
    }
}
