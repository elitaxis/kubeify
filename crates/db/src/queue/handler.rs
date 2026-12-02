//! Typed job definitions, handlers and the handler registry.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures::future::BoxFuture;
use kubeify_core::JobId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};
use uuid::Uuid;

use super::JobQueue;
use crate::DbError;

/// A job payload type.
///
/// ```ignore
/// #[derive(Serialize, Deserialize)]
/// struct DeployApp { deployment_id: DeploymentId }
///
/// impl Job for DeployApp {
///     const KIND: &'static str = "deploy.app";
/// }
/// ```
pub trait Job: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Stable kind name stored in the `jobs.kind` column. Never rename a kind
    /// that may still have rows; add a new one and migrate.
    const KIND: &'static str;
    /// Default attempt budget (overridable per enqueue).
    const MAX_ATTEMPTS: u32 = 5;
}

/// How a handler failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JobError {
    /// Transient failure: retry with backoff while attempts remain.
    #[error("{message}")]
    Retryable {
        /// Human-readable error (stored in `last_error`; no secrets).
        message: String,
        /// Overrides the computed backoff delay.
        retry_after: Option<Duration>,
    },
    /// Permanent failure: dead-letter immediately.
    #[error("{message}")]
    Permanent {
        /// Human-readable error (stored in `last_error`; no secrets).
        message: String,
    },
    /// The handler observed cancellation and stopped.
    #[error("job cancelled")]
    Cancelled,
}

impl JobError {
    /// A transient failure.
    pub fn retryable(err: impl fmt::Display) -> Self {
        Self::Retryable {
            message: err.to_string(),
            retry_after: None,
        }
    }

    /// A transient failure with an explicit retry delay.
    pub fn retry_after(err: impl fmt::Display, delay: Duration) -> Self {
        Self::Retryable {
            message: err.to_string(),
            retry_after: Some(delay),
        }
    }

    /// A permanent failure.
    pub fn permanent(err: impl fmt::Display) -> Self {
        Self::Permanent {
            message: err.to_string(),
        }
    }
}

impl From<DbError> for JobError {
    fn from(err: DbError) -> Self {
        Self::retryable(err)
    }
}

/// Why a job's cancellation token fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    /// A user/API requested cancellation. The job ends `cancelled`.
    Requested,
    /// The worker is shutting down. The job is put back in the queue.
    Shutdown,
    /// The worker lost its lease (e.g. long DB outage); another worker may
    /// already be running the job. Stop and do not write results.
    LeaseLost,
}

pub(crate) struct ContextInner {
    pub(crate) id: JobId,
    pub(crate) kind: String,
    pub(crate) attempt: u32,
    pub(crate) max_attempts: u32,
    pub(crate) lease_id: Uuid,
    pub(crate) token: CancellationToken,
    pub(crate) reason: OnceLock<CancelReason>,
    pub(crate) queue: JobQueue,
}

impl ContextInner {
    /// Records the reason (first one wins) and trips the token.
    pub(crate) fn cancel(&self, reason: CancelReason) {
        let _ = self.reason.set(reason);
        self.token.cancel();
    }
}

/// Everything a handler can know about and do with its running job.
#[derive(Clone)]
pub struct JobContext {
    pub(crate) inner: Arc<ContextInner>,
}

impl fmt::Debug for JobContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobContext")
            .field("id", &self.inner.id)
            .field("kind", &self.inner.kind)
            .field("attempt", &self.inner.attempt)
            .field("max_attempts", &self.inner.max_attempts)
            .field("cancelled", &self.inner.token.is_cancelled())
            .finish()
    }
}

impl JobContext {
    /// The job ID.
    #[must_use]
    pub fn id(&self) -> JobId {
        self.inner.id
    }

    /// The job kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.inner.kind
    }

    /// 1-based attempt number.
    #[must_use]
    pub fn attempt(&self) -> u32 {
        self.inner.attempt
    }

    /// Attempt budget.
    #[must_use]
    pub fn max_attempts(&self) -> u32 {
        self.inner.max_attempts
    }

    /// Whether a retryable failure now would dead-letter the job.
    #[must_use]
    pub fn is_final_attempt(&self) -> bool {
        self.inner.attempt >= self.inner.max_attempts
    }

    /// Token that fires on cancellation, shutdown or lease loss. Pass child
    /// tokens to sub-tasks.
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.token.clone()
    }

    /// Whether the job should stop.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.token.is_cancelled()
    }

    /// Resolves when the job should stop (use in `tokio::select!`).
    pub fn cancelled(&self) -> WaitForCancellationFuture<'_> {
        self.inner.token.cancelled()
    }

    /// Why the job is being stopped, once it is.
    #[must_use]
    pub fn cancel_reason(&self) -> Option<CancelReason> {
        self.inner.reason.get().copied()
    }

    /// `Err(JobError::Cancelled)` if the job should stop; use with `?` at
    /// safe points.
    pub fn check_cancelled(&self) -> Result<(), JobError> {
        if self.is_cancelled() {
            Err(JobError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Persists and publishes progress (`percent` is clamped to 100).
    /// Returns `false` if the job no longer belongs to this worker.
    pub async fn progress(
        &self,
        percent: Option<u8>,
        message: impl AsRef<str>,
    ) -> Result<bool, DbError> {
        self.inner
            .queue
            .progress(
                self.inner.id,
                self.inner.lease_id,
                &self.inner.kind,
                percent,
                message.as_ref(),
            )
            .await
    }
}

/// Executes jobs of one kind.
///
/// Handlers must be idempotent: a job may run more than once (retries, a
/// worker dying after doing the work but before recording success).
pub trait JobHandler: Send + Sync + 'static {
    /// The payload type (and therefore kind) this handler runs.
    type Job: Job;

    /// Runs one attempt. Should observe `ctx` cancellation at safe points.
    fn handle(
        &self,
        job: Self::Job,
        ctx: JobContext,
    ) -> impl Future<Output = Result<(), JobError>> + Send;
}

/// Adapts an async closure into a [`JobHandler`].
pub struct FnHandler<J, F> {
    f: F,
    _job: PhantomData<fn(J)>,
}

impl<J, F, Fut> JobHandler for FnHandler<J, F>
where
    J: Job,
    F: Fn(J, JobContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send,
{
    type Job = J;

    fn handle(&self, job: J, ctx: JobContext) -> impl Future<Output = Result<(), JobError>> + Send {
        (self.f)(job, ctx)
    }
}

pub(crate) trait ErasedHandler: Send + Sync {
    fn call(
        self: Arc<Self>,
        payload: serde_json::Value,
        ctx: JobContext,
    ) -> BoxFuture<'static, Result<(), JobError>>;
}

struct Erased<H>(H);

impl<H: JobHandler> ErasedHandler for Erased<H> {
    fn call(
        self: Arc<Self>,
        payload: serde_json::Value,
        ctx: JobContext,
    ) -> BoxFuture<'static, Result<(), JobError>> {
        Box::pin(async move {
            let job: H::Job = serde_json::from_value(payload).map_err(|e| {
                JobError::permanent(format!(
                    "invalid payload for job kind '{}': {e}",
                    H::Job::KIND
                ))
            })?;
            self.0.handle(job, ctx).await
        })
    }
}

/// Maps job kinds to handlers.
#[derive(Default, Clone)]
pub struct JobRegistry {
    handlers: HashMap<&'static str, Arc<dyn ErasedHandler>>,
}

impl fmt::Debug for JobRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobRegistry")
            .field("kinds", &self.kinds())
            .finish()
    }
}

impl JobRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a handler for `H::Job::KIND`.
    pub fn register<H: JobHandler>(&mut self, handler: H) -> Result<&mut Self, DbError> {
        let kind = H::Job::KIND;
        if self.handlers.contains_key(kind) {
            return Err(DbError::DuplicateKind(kind.to_owned()));
        }
        self.handlers.insert(kind, Arc::new(Erased(handler)));
        Ok(self)
    }

    /// Registers an async closure as the handler for `J::KIND`.
    pub fn register_fn<J, F, Fut>(&mut self, f: F) -> Result<&mut Self, DbError>
    where
        J: Job,
        F: Fn(J, JobContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), JobError>> + Send + 'static,
    {
        self.register(FnHandler {
            f,
            _job: PhantomData,
        })
    }

    /// Registered kinds, sorted.
    #[must_use]
    pub fn kinds(&self) -> Vec<String> {
        let mut kinds: Vec<String> = self.handlers.keys().map(|k| (*k).to_owned()).collect();
        kinds.sort();
        kinds
    }

    /// Whether `kind` has a handler.
    #[must_use]
    pub fn contains(&self, kind: &str) -> bool {
        self.handlers.contains_key(kind)
    }

    pub(crate) fn get(&self, kind: &str) -> Option<Arc<dyn ErasedHandler>> {
        self.handlers.get(kind).cloned()
    }
}

impl<J, F> fmt::Debug for FnHandler<J, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FnHandler")
            .field("kind", &std::any::type_name::<J>())
            .finish()
    }
}
