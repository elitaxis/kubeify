//! Job handlers run by this server.
//!
//! [`DemoJob`] (`dev.demo`) proves the queue end to end (enqueue → progress
//! → terminal state → WebSocket); `mail.send` delivers queued mail
//! ([`crate::mail::SendMailJob`]).
//! Every handler is wrapped in [`Instrumented`] for spans and metrics.
//!
//! [`CLASSES`] groups every job kind into a concurrency class (Phase 10, job
//! fairness): each class has its own worker slots, so slow kinds (deploys to
//! an unreachable server, certificate distribution, backups) can never take
//! the slots short "control" kinds need (certificate renewals, mail,
//! notifications). Tenant-scoped long kinds carry a fairness key
//! ([`org_key`]) and their class caps how many jobs of one key run at once
//! across the cluster. `jobs.classes` / `jobs.class_kinds` override the
//! table (see `docs/architecture.md`, "Job concurrency classes").

use std::sync::Arc;
use std::time::{Duration, Instant};

use kubeify_db::DbError;
use kubeify_db::queue::{ClassSpec, Job, JobContext, JobError, JobHandler, JobRegistry};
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

/// A built-in concurrency class.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinClass {
    /// Class name.
    pub name: &'static str,
    /// Kinds in the class.
    pub kinds: &'static [&'static str],
    /// Slots per instance.
    pub concurrency: usize,
    /// Cluster-wide cap per fairness key (`None`: no cap).
    pub per_key: Option<u32>,
}

/// Every job kind's default class. Kinds missing here run in the general
/// class (`jobs.concurrency` slots); a test keeps this table complete.
pub const CLASSES: &[BuiltinClass] = &[
    // Short, latency-sensitive work that must never wait behind deploys.
    BuiltinClass {
        name: "control",
        kinds: &[
            "mail.send",
            "auth.account_mail",
            "notify.deliver",
            "github.webhook",
            "github.deploy_later",
            "dev.demo",
        ],
        concurrency: 4,
        per_key: None,
    },
    // Backup retention: a prune waits on an agent for each copy it
    // deletes (serially, minutes when one is slow or offline), so it never
    // holds the short control slots; a small class of its own.
    BuiltinClass {
        name: "retention",
        kinds: &["backup.prune"],
        concurrency: 2,
        per_key: None,
    },
    // Tenant workloads: at most 2 jobs per organization at once.
    BuiltinClass {
        name: "workload",
        kinds: &[
            "deploy.run",
            "deploy.image_update",
            "deploy.upload",
            "resource.teardown",
            "k8s.teardown",
            "cron.run",
        ],
        concurrency: 4,
        per_key: Some(2),
    },
    // Backups and restores: at most 2 per organization at once.
    BuiltinClass {
        name: "backup",
        kinds: &[
            "backup.run",
            "backup.restore",
            "backup.restore_test",
            "self_backup.run",
        ],
        concurrency: 2,
        per_key: Some(2),
    },
    // ACME orders: an order can wait minutes on DNS propagation (an org's
    // own slow DNS provider), so they never share the control slots, and
    // one runs per fairness key at once (`acme:<owner>` for new orders,
    // `acme-renew:<owner>` for scheduled renewals, which come first;
    // `acme:unlinked` for the page of unknown names, which come last).
    BuiltinClass {
        name: "acme",
        kinds: &["cert.issue", "cert.issue_page"],
        concurrency: 3,
        per_key: Some(1),
    },
    // Certificate delivery to servers: one job per server at once (a
    // server that is down holds one slot, not all of them).
    BuiltinClass {
        name: "delivery",
        kinds: &["cert.distribute"],
        concurrency: 2,
        per_key: Some(1),
    },
    // Host and cluster maintenance (their schedulers already limit how many
    // run per server group or cluster).
    BuiltinClass {
        name: "maintenance",
        kinds: &[
            "host_update.run",
            "host_update.guarded",
            "self_update.run",
            "cluster.operation",
            "registry.gc",
        ],
        concurrency: 2,
        per_key: None,
    },
];

/// The fairness key of an organization's jobs.
#[must_use]
pub fn org_key(org: uuid::Uuid) -> String {
    format!("org:{org}")
}

/// The default classes as worker class specs.
#[must_use]
pub fn default_classes() -> Vec<ClassSpec> {
    CLASSES
        .iter()
        .map(|c| ClassSpec {
            name: c.name.to_owned(),
            kinds: c.kinds.iter().map(|k| (*k).to_owned()).collect(),
            concurrency: c.concurrency,
            per_key_limit: c.per_key,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every job kind this server registers has a class: a new kind must be
    /// placed deliberately (a slow kind in "control" would bring the
    /// starvation back).
    #[test]
    fn every_kind_has_a_class() {
        let kinds = [
            DemoJob::KIND,
            crate::mail::SendMailJob::KIND,
            crate::auth::account_mail::AccountMailJob::KIND,
            crate::deploy::job::DeployJob::KIND,
            crate::deploy::job::ImageUpdateDeployJob::KIND,
            crate::deploy::job::UploadDeployJob::KIND,
            crate::deploy::job::TeardownJob::KIND,
            crate::k8s::TeardownJob::KIND,
            crate::ops::cron::CronRunJob::KIND,
            crate::backup::run::BackupJob::KIND,
            crate::backup::restore::RestoreJob::KIND,
            crate::backup::restore::RestoreTestJob::KIND,
            crate::backup::schedule::PruneJob::KIND,
            crate::certs::reconcile::DistributeJob::KIND,
            crate::certs::issue::IssueJob::KIND,
            crate::certs::unlinked::IssuePageJob::KIND,
            crate::notify::dispatch::DeliverJob::KIND,
            crate::github::webhook::WebhookJob::KIND,
            crate::github::trigger::DeployLaterJob::KIND,
            crate::hostmaint::run::HostUpdateJob::KIND,
            crate::hostmaint::run::GuardedHostUpdateJob::KIND,
            crate::selfupdate::run::SelfUpdateJob::KIND,
            crate::selfbackup::SelfBackupJob::KIND,
            crate::clusters::OperationJob::KIND,
            crate::deploy::registry::RegistryGcJob::KIND,
        ];
        let mut listed: Vec<&str> = CLASSES
            .iter()
            .flat_map(|c| c.kinds.iter().copied())
            .collect();
        for k in kinds {
            assert!(listed.contains(&k), "job kind {k} has no class");
        }
        listed.sort_unstable();
        let n = listed.len();
        listed.dedup();
        assert_eq!(n, listed.len(), "a kind is listed twice");
        assert_eq!(n, kinds.len(), "CLASSES lists a kind that no longer exists");
    }

    /// Kinds that can wait on an agent or a remote service for minutes
    /// never take the short `control` slots (mail and notifications would
    /// wait behind them): backup retention has a small class of its own.
    #[test]
    fn slow_kinds_stay_out_of_control() {
        let class = |name: &str| CLASSES.iter().find(|c| c.name == name).unwrap();
        let control = class("control");
        for k in [
            crate::backup::schedule::PruneJob::KIND,
            crate::backup::run::BackupJob::KIND,
            crate::certs::issue::IssueJob::KIND,
            crate::deploy::job::DeployJob::KIND,
            crate::deploy::job::ImageUpdateDeployJob::KIND,
            crate::deploy::job::UploadDeployJob::KIND,
        ] {
            assert!(!control.kinds.contains(&k), "{k} is in the control class");
        }
        let retention = class("retention");
        assert_eq!(retention.kinds, [crate::backup::schedule::PruneJob::KIND]);
        assert!(retention.concurrency <= 2, "retention is a small class");
        assert!(
            default_classes()
                .iter()
                .any(|c| c.name == "retention" && c.kinds == ["backup.prune"])
        );
    }
}
