//! Job handlers run by this server.
//!
//! [`DemoJob`] (`dev.demo`) proves the queue end to end (enqueue → progress
//! → terminal state → WebSocket); `mail.send` delivers queued mail
//! ([`crate::mail::SendMailJob`]).
//! Every handler is wrapped in [`Instrumented`] for spans and metrics.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kubeify_db::DbError;
use kubeify_db::queue::{Job, JobContext, JobError, JobHandler, JobRegistry};
use serde::{Deserialize, Serialize};
use tracing::Instrument;

use crate::mail::{MailService, SendMailHandler};
use crate::metrics::{JobOutcome, Metrics};

/// A demo job: reports progress `steps` times, sleeping `step_ms` between
/// steps, then succeeds (or fails permanently if `fail`). Cancellable at
/// every step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoJob {
    /// Number of progress steps.
    pub steps: u32,
    /// Delay per step in milliseconds.
    pub step_ms: u64,
    /// Fail permanently after the last step.
    #[serde(default)]
    pub fail: bool,
}

impl Job for DemoJob {
    const KIND: &'static str = "dev.demo";
    const MAX_ATTEMPTS: u32 = 1;
}

/// Handler for [`DemoJob`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DemoHandler;

impl JobHandler for DemoHandler {
    type Job = DemoJob;

    async fn handle(&self, job: DemoJob, ctx: JobContext) -> Result<(), JobError> {
        let steps = job.steps.max(1);
        for i in 1..=steps {
            tokio::select! {
                () = ctx.cancelled() => return Err(JobError::Cancelled),
                () = tokio::time::sleep(Duration::from_millis(job.step_ms)) => {}
            }
            let percent = u8::try_from(u64::from(i) * 100 / u64::from(steps)).unwrap_or(100);
            ctx.progress(Some(percent), format!("step {i} of {steps}"))
                .await?;
        }
        if job.fail {
            return Err(JobError::permanent("demo job failed as requested"));
        }
        Ok(())
    }
}

/// Wraps a handler with a tracing span and execution metrics.
#[derive(Debug)]
pub struct Instrumented<H> {
    inner: H,
    metrics: Arc<Metrics>,
}

impl<H> Instrumented<H> {
    /// Wraps `inner`.
    pub fn new(inner: H, metrics: Arc<Metrics>) -> Self {
        Self { inner, metrics }
    }
}

impl<H: JobHandler> JobHandler for Instrumented<H> {
    type Job = H::Job;

    fn handle(
        &self,
        job: H::Job,
        ctx: JobContext,
    ) -> impl Future<Output = Result<(), JobError>> + Send {
        let span = tracing::info_span!(
            "job",
            job.id = %ctx.id(),
            job.kind = %ctx.kind(),
            job.attempt = ctx.attempt(),
        );
        let kind = ctx.kind().to_owned();
        async move {
            let start = Instant::now();
            let result = self.inner.handle(job, ctx).await;
            let elapsed = start.elapsed();
            let outcome = match &result {
                Ok(()) => JobOutcome::succeeded,
                Err(JobError::Cancelled) => JobOutcome::cancelled,
                Err(JobError::Retryable { .. }) => JobOutcome::retryable_error,
                Err(_) => JobOutcome::permanent_error,
            };
            self.metrics.observe_job(&kind, outcome, elapsed);
            match &result {
                Ok(()) => tracing::info!(elapsed_ms = elapsed.as_millis(), "job attempt succeeded"),
                Err(e) => tracing::warn!(
                    elapsed_ms = elapsed.as_millis(),
                    error = %e,
                    "job attempt did not succeed"
                ),
            }
            result
        }
        .instrument(span)
    }
}

/// The registry of every job kind this server executes.
pub fn registry(metrics: &Arc<Metrics>, mail: &MailService) -> Result<JobRegistry, DbError> {
    let mut registry = JobRegistry::new();
    registry.register(Instrumented::new(DemoHandler, metrics.clone()))?;
    registry.register(Instrumented::new(
        SendMailHandler {
            service: mail.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(registry)
}
