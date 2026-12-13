//! On-demand repository runners. GitHub selects the job, Kubeify selects
//! the server. Only an encrypted single-use configuration goes to the agent.
use std::time::Duration;

use kubeify_core::Error;
use kubeify_db::github_runner_jobs::{self as db, Lease};
use kubeify_db::{DbError, github, github_runners as settings};
use kubeify_proto::agent::v1 as pb;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::client;
use crate::agents::commands::{self, AgentCommand, DispatchOptions};
use crate::state::AppState;

/// Match one dedicated label only. Service jobs must never land on
/// ordinary runners or on workers with a remote BuildKit builder.
pub(super) fn pool(labels: &Value) -> Option<&'static str> {
    let [Value::String(label)] = labels.as_array()?.as_slice() else {
        return None;
    };
    ["kubeify", "kubeify-docker", "kubeify-services"]
        .into_iter()
        .find(|name| label.eq_ignore_ascii_case(name))
}

pub(super) fn label(lease: &Lease) -> &'static str {
    if lease.services {
        "kubeify-services"
    } else if lease.docker_build {
        "kubeify-docker"
    } else {
        "kubeify"
    }
}

async fn maintain(state: &AppState) -> Result<(), Error> {
    settings::finish_maintenance(&state.pool).await?;
    for _ in 0..4 {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        let Some(m) = settings::maintenance_target(&mut tx).await? else {
            break;
        };
        let keep = if m.probe || m.purge {
            Vec::new()
        } else {
            settings::retained_caches(&mut tx, m.server_id).await?
        };
        let command = AgentCommand::GithubRunnerMaintenance(pb::GithubRunnerMaintenance {
            keep,
            probe_buildkit: m.probe && !m.services,
            probe_services: m.services,
        });
        let (record, _) =
            commands::queue_in(&mut tx, m.server_id, &command, &DispatchOptions::default())
                .await
                .map_err(Error::internal)?;
        settings::attach_maintenance(&mut tx, &m, record.id).await?;
        tx.commit().await.map_err(DbError::from)?;
    }
    Ok(())
}

async fn launch(state: &AppState, lease: &Lease) -> Result<(), Error> {
    let Some(app) = github::get_app(&state.pool, lease.app_ref).await? else {
        db::release(&state.pool, lease, true, None).await?;
        return Ok(());
    };
    let name = format!("kubeify-{}", lease.id);
    let jit = match client::register_runner(state, &app, lease, &name).await {
        Ok(Some(jit)) => jit,
        Ok(None) => {
            db::release(&state.pool, lease, true, None).await?;
            return Ok(());
        }
        Err(client::GithubError::RunnerRepositoryChanged) => {
            db::release(&state.pool, lease, false, Some("Repository visibility, identity or archive status changed. Sync GitHub repositories and review the server grants.")).await?;
            return Ok(());
        }
        Err(client::GithubError::InvalidRunnerRepository) => {
            db::release(
                &state.pool,
                lease,
                false,
                Some("GitHub returned incomplete repository details. Kubeify will retry."),
            )
            .await?;
            return Ok(());
        }
        Err(client::GithubError::InvalidRunnerJob) => {
            db::release(
                &state.pool,
                lease,
                false,
                Some("GitHub returned incomplete job details. Kubeify will retry."),
            )
            .await?;
            return Ok(());
        }
        Err(e) => {
            // Never log a response body from the registration endpoint.
            let status = match e {
                client::GithubError::Status { status, .. } => Some(status),
                _ => None,
            };
            tracing::warn!(server = %lease.server_id, job = lease.job_id, ?status,
                "GitHub runner registration failed; check App permissions and connectivity");
            db::release(&state.pool, lease, false, Some(
                "Registration failed. Check the GitHub App permissions, sync repositories, and verify visibility and connectivity."
            )).await?;
            return Ok(());
        }
    };
    if !dispatch(state, lease, name, &jit).await? {
        db::release(&state.pool, lease, false, None).await?;
    }
    Ok(())
}

async fn dispatch(
    state: &AppState,
    lease: &Lease,
    name: String,
    jit: &client::Registration,
) -> Result<bool, Error> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let Some(cache) = db::lock_for_dispatch(&mut tx, lease, jit.private).await? else {
        tx.rollback().await.map_err(DbError::from)?;
        return Ok(false);
    };
    let shared_cache = jit.private && db::bind_shared_cache(&mut tx, lease).await?;
    let cache = cache && !shared_cache;
    let command = AgentCommand::GithubRunner(Box::new(pb::GithubRunner {
        org_id: lease.org_id.to_string(),
        slot: u32::try_from(lease.slot).unwrap_or_default(),
        runner_name: name.clone(),
        services: lease.services,
        shared_cache,
        jit_config: jit.config.to_string(),
        docker_cache_key: if lease.docker_build {
            db::cache_key(&mut tx, lease, true).await?
        } else {
            String::new()
        },
        cache_key: if shared_cache {
            lease.id.to_string()
        } else if cache {
            db::cache_key(&mut tx, lease, false).await?
        } else {
            String::new()
        },
    }));
    let (record, _) = commands::queue_sealed_in(
        &mut tx,
        Some(&state.keyring),
        lease.server_id,
        &command,
        &DispatchOptions {
            deliver_within: Duration::from_secs(60),
            timeout: Some(commands::MAX_LONG_COMMAND_TIMEOUT),
            idempotency_key: Some(name),
            requested_by: format!("github:job:{}", lease.job_id),
        },
    )
    .await
    .map_err(Error::internal)?;
    db::attach(&mut tx, lease.id, record.id, jit.id, cache, jit.private).await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(true)
}

/// A failed or interrupted DELETE remains eligible for a bounded retry.
async fn remove_unused(state: AppState, r: db::UnusedRunner) {
    let Ok(Some(app)) = github::get_app(&state.pool, r.app_ref).await else {
        return;
    };
    if client::remove_runner(
        &state,
        &app,
        r.installation_id,
        r.repository_id,
        &r.full_name,
        r.runner_id,
    )
    .await
    .is_err()
    {
        tracing::warn!(
            runner = r.runner_id,
            "will retry unused GitHub runner cleanup"
        );
    } else if let Err(error) = db::forget(&state.pool, r.lease_id).await {
        tracing::warn!(%error, "cannot acknowledge GitHub runner cleanup");
    }
}

/// Bound simultaneous registrations per control plane. Jobs themselves
/// run via the durable command channel, independently of this process.
pub(crate) async fn run(state: AppState, stop: CancellationToken) {
    let mut launches = tokio::task::JoinSet::new();
    let mut cleanup = tokio::task::JoinSet::new();
    let mut prune = tokio::time::interval(Duration::from_secs(60));
    prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            Some(result) = cleanup.join_next(), if !cleanup.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "GitHub runner cleanup task stopped");
                }
            }
            Some(result) = launches.join_next(), if !launches.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "GitHub runner registration task stopped");
                }
            }
            _ = prune.tick() => {
                if let Err(error) = kubeify_db::github_runner_analytics::prune(&state.pool).await {
                    tracing::warn!(%error, "cannot prune GitHub runner analytics");
                }
                if let Err(error) = db::expire_snapshots(&state.pool).await {
                    tracing::warn!(%error, "cannot expire runner snapshots");
                }
            }
            _ = tick.tick() => {
                if let Err(error) = db::reap(&state.pool).await {
                    tracing::warn!(%error, "cannot reap GitHub runner leases");
                    continue;
                }
                if let Err(error) = maintain(&state).await {
                    tracing::warn!(%error, "cannot reconcile GitHub runner caches");
                }
                if cleanup.is_empty() {
                    match db::cleanup_due(&state.pool).await {
                        Ok(due) => for registration in due {
                            cleanup.spawn(remove_unused(state.clone(), registration));
                        },
                        Err(error) => tracing::warn!(%error, "cannot claim GitHub runner cleanup"),
                    }
                }
                for _ in launches.len()..8 {
                    let lease = match db::reserve(&state.pool).await {
                        Ok(Some(lease)) => lease,
                        Ok(None) => break,
                        Err(error) => {
                            tracing::warn!(%error, "cannot reserve GitHub runner slot");
                            break;
                        }
                    };
                    let state = state.clone();
                    launches.spawn(async move {
                        if let Err(error) = launch(&state, &lease).await {
                            tracing::warn!(%error, server = %lease.server_id, "cannot dispatch GitHub runner");
                            if let Err(error) = db::release(&state.pool, &lease, false, Some("Could not dispatch the runner to this server.")).await {
                                tracing::warn!(%error, "cannot release GitHub runner slot");
                            }
                        }
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_dedicated_label_matches() {
        assert_eq!(pool(&json!(["Kubeify"])), Some("kubeify"));
        assert_eq!(pool(&json!(["Kubeify-Docker"])), Some("kubeify-docker"));
        assert_eq!(pool(&json!(["Kubeify-Services"])), Some("kubeify-services"));
        for labels in [
            json!(["self-hosted"]),
            json!(["kubeify", "gpu"]),
            json!([]),
            Value::Null,
        ] {
            assert!(pool(&labels).is_none());
        }
    }
}
