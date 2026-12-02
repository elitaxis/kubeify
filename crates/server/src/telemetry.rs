//! Logging and trace export.
//!
//! - JSON lines (production) or human-readable output (development) on
//!   stdout, filtered by `log.level`.
//! - Optional OTLP/HTTP trace export when `telemetry.otlp_endpoint` is set.
//!
//! Call [`init`] **before** starting the Tokio runtime: the OTLP exporter
//! uses a blocking HTTP client on the batch processor's own thread, and
//! building that client inside a runtime is not allowed.
//!
//! Nothing here logs request bodies, headers or secrets; request spans carry
//! only method, route, path, status, latency and request ID.

use std::io::IsTerminal;

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use crate::build_info;
use crate::config::{LogConfig, LogFormat, TelemetryConfig};

/// Telemetry initialization errors.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// Invalid `log.level`.
    #[error("invalid log filter: {0}")]
    Filter(String),
    /// The OTLP exporter could not be built.
    #[error("cannot set up OTLP export: {0}")]
    Otlp(String),
    /// A global subscriber was already installed.
    #[error("cannot install the log subscriber: {0}")]
    Install(String),
}

/// Flushes and stops trace export on [`TelemetryGuard::shutdown`].
#[derive(Debug, Default)]
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl TelemetryGuard {
    /// Flushes pending spans and stops the exporter.
    pub fn shutdown(self) {
        if let Some(provider) = self.provider
            && let Err(e) = provider.shutdown()
        {
            tracing::warn!(error = %e, "flushing traces failed");
        }
    }
}

/// Where log lines go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTarget {
    /// Standard output (the long-running service).
    Stdout,
    /// Standard error (one-shot commands whose stdout is machine-read, e.g.
    /// `admin ... --json`, `agent issue-join-token --json`).
    Stderr,
}

/// Installs the global subscriber.
pub fn init(
    log: &LogConfig,
    telemetry: &TelemetryConfig,
    instance_id: &str,
    target: LogTarget,
) -> Result<TelemetryGuard, TelemetryError> {
    let filter = EnvFilter::builder()
        .parse(&log.level)
        .map_err(|e| TelemetryError::Filter(e.to_string()))?;
    let json = match log.format {
        LogFormat::Json => true,
        LogFormat::Pretty => false,
        LogFormat::Auto => match target {
            LogTarget::Stdout => !std::io::stdout().is_terminal(),
            LogTarget::Stderr => !std::io::stderr().is_terminal(),
        },
    };
    let writer = move || -> Box<dyn std::io::Write + Send> {
        match target {
            LogTarget::Stdout => Box::new(std::io::stdout()),
            LogTarget::Stderr => Box::new(std::io::stderr()),
        }
    };

    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = Vec::new();
    if json {
        layers.push(
            tracing_subscriber::fmt::layer()
                .json()
                .flatten_event(true)
                .with_current_span(true)
                .with_span_list(false)
                .with_writer(writer)
                .boxed(),
        );
    } else {
        layers.push(tracing_subscriber::fmt::layer().with_writer(writer).boxed());
    }

    let mut provider = None;
    if let Some(endpoint) = &telemetry.otlp_endpoint {
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(endpoint.clone())
            .build()
            .map_err(|e| TelemetryError::Otlp(e.to_string()))?;
        let resource = Resource::builder()
            .with_service_name("kubeify-server")
            .with_attributes([
                KeyValue::new("service.version", build_info::VERSION),
                KeyValue::new("service.instance.id", instance_id.to_owned()),
            ])
            .build();
        let p = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(resource)
            .build();
        let tracer = p.tracer("kubeify-server");
        layers.push(tracing_opentelemetry::layer().with_tracer(tracer).boxed());
        provider = Some(p);
    }

    tracing_subscriber::registry()
        .with(layers.with_filter(filter))
        .try_init()
        .map_err(|e| TelemetryError::Install(e.to_string()))?;
    Ok(TelemetryGuard { provider })
}
