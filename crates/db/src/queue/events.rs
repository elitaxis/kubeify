//! `LISTEN`/`NOTIFY` channels and job events.

use kubeify_core::JobId;
use serde::{Deserialize, Serialize};
use sqlx::{Executor, PgPool, Postgres};

use super::JobState;
use crate::DbError;

/// Wakes idle workers. Payload: job kind (may be empty).
pub const CHANNEL_AVAILABLE: &str = "kubeify_jobs_available";
/// Asks the worker running a job to cancel it. Payload: job ID.
pub const CHANNEL_CANCEL: &str = "kubeify_jobs_cancel";
/// State changes and progress. Payload: JSON [`JobEvent`].
pub const CHANNEL_EVENTS: &str = "kubeify_jobs_events";

/// A job lifecycle event, published on [`CHANNEL_EVENTS`].
///
/// Delivery is best-effort (NOTIFY is not durable); consumers that need the
/// truth re-read the job row. Messages are truncated to fit NOTIFY's 8 KB
/// payload limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobEvent {
    /// The job entered `state`.
    State {
        /// Job ID.
        job_id: JobId,
        /// Job kind.
        kind: String,
        /// New state.
        state: JobState,
        /// Attempt counter after the transition.
        attempt: i32,
        /// Error that caused the transition, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// The handler reported progress.
    Progress {
        /// Job ID.
        job_id: JobId,
        /// Job kind.
        kind: String,
        /// 0–100 if known.
        percent: Option<u8>,
        /// Status message.
        message: String,
    },
}

impl JobEvent {
    /// The job this event is about.
    #[must_use]
    pub fn job_id(&self) -> JobId {
        match self {
            Self::State { job_id, .. } | Self::Progress { job_id, .. } => *job_id,
        }
    }
}

pub(crate) async fn notify<'e, E>(exec: E, event: &JobEvent) -> Result<(), DbError>
where
    E: Executor<'e, Database = Postgres>,
{
    let payload = serde_json::to_string(event)?;
    sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL_EVENTS, payload)
        .execute(exec)
        .await?;
    Ok(())
}

/// Subscribes to [`JobEvent`]s (e.g. to stream progress to API clients).
#[derive(Debug)]
pub struct JobEventListener {
    listener: crate::listen::Listener,
}

impl JobEventListener {
    /// Subscribes on the process's shared `LISTEN` connection.
    pub async fn connect(pool: &PgPool) -> Result<Self, DbError> {
        let mut listener = crate::pool::listener(pool).await?;
        listener.listen(CHANNEL_EVENTS).await?;
        Ok(Self { listener })
    }

    /// Waits for the next event. Malformed payloads are skipped. After a
    /// connection loss the listener reconnects transparently; events sent
    /// meanwhile (or dropped because this subscriber fell more than
    /// [`SUBSCRIBER_BUFFER`](crate::listen::SUBSCRIBER_BUFFER) behind) are
    /// lost.
    pub async fn recv(&mut self) -> Result<JobEvent, DbError> {
        loop {
            let n = self.listener.recv().await?;
            match serde_json::from_str(n.payload()) {
                Ok(event) => return Ok(event),
                Err(e) => tracing::warn!(error = %e, "ignoring malformed job event"),
            }
        }
    }
}
