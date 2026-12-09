//! The plan of an update: what changes, in which order, and what blocks it.
//! Shown before starting ("Update now" preview) and stored with the run.

use std::collections::BTreeSet;

use kubeify_core::Error;
use kubeify_db::servers::ServerStatus;
use kubeify_release::manifest::{
    DEP_POSTGRES, DEP_TRAEFIK, IMAGE_SERVER, IMAGE_WEB, Manifest, MigrationPhase,
};
use kubeify_release::update::{self, AgentPolicy, AgentTarget};
use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::current_version;
use crate::state::AppState;

/// One image of the release, pinned by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlanImage {
    /// `server`, `postgres`, `traefik` (and `web` for a release up to 1.1,
    /// which ran the dashboard as its own image).
    pub name: String,
    /// `repository@sha256:…` (after the registry mirror, if any).
    pub reference: String,
}

/// A migration the update runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlanMigration {
    /// Version (timestamp).
    pub version: i64,
    /// Description.
    pub description: String,
}

/// A control-plane host, replaced one at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlanHost {
    /// Server ID.
    pub server_id: Uuid,
    /// Name.
    pub name: String,
    /// Its agent is connected (required).
    pub online: bool,
}

/// An agent in the rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlanAgent {
    /// Server ID.
    pub server_id: Uuid,
    /// Name.
    pub name: String,
    /// Agent version now.
    pub version: String,
}

/// The agent part of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
pub struct PlanAgents {
    /// Batches in order (the first is a single canary).
    pub batches: Vec<Vec<PlanAgent>>,
    /// Already on the target.
    pub up_to_date: usize,
    /// Behind but offline (not updated by this run).
    pub offline: Vec<PlanAgent>,
    /// Batch size, pause and failure threshold.
    pub batch_size: i32,
    /// Seconds between batches.
    pub pause_seconds: i32,
    /// Stop after more failures than this.
    pub failure_threshold: i32,
}

/// Self-backup state for the pre-flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlanBackup {
    /// Settings require a recent self-backup.
    pub required: bool,
    /// How recent (hours).
    pub max_age_hours: i32,
    /// Newest successful self-backup.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
    /// It is recent enough.
    pub fresh: bool,
}

/// What an update to a release does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpdatePlan {
    /// Version now.
    pub from_version: String,
    /// Target.
    pub to_version: String,
    /// The release's channel.
    pub channel: String,
    /// Release time.
    #[serde(with = "time::serde::rfc3339")]
    pub released_at: OffsetDateTime,
    /// Release notes.
    pub release_notes_url: String,
    /// Source commit.
    pub git_commit: String,
    /// Images of the release by digest.
    pub images: Vec<PlanImage>,
    /// Expand migrations (run while the current release serves).
    pub expand_migrations: Vec<PlanMigration>,
    /// Contract migrations (run after every instance is updated; a
    /// rollback is impossible after them).
    pub contract_migrations: Vec<PlanMigration>,
    /// Control-plane hosts in order.
    pub control_plane: Vec<PlanHost>,
    /// Agents.
    pub agents: PlanAgents,
    /// Self-backup pre-flight.
    pub backup: PlanBackup,
    /// Why the update cannot run (empty: it can).
    pub blockers: Vec<String>,
    /// Things to know.
    pub warnings: Vec<String>,
}

fn applied_set(applied: &BTreeSet<i64>, m: &Manifest, phase: MigrationPhase) -> Vec<PlanMigration> {
    m.pending_migrations(applied, phase)
        .into_iter()
        .map(|x| PlanMigration {
            version: x.version,
            description: x.description.clone(),
        })
        .collect()
}

/// Builds the plan for `m` (a verified manifest).
pub async fn build(state: &AppState, m: &Manifest) -> Result<UpdatePlan, Error> {
    let current = current_version();
    let settings = kubeify_db::self_update::settings(&state.pool).await?;
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();
    let install = kubeify_db::self_backup::settings(&state.pool)
        .await
        .ok()
        .and_then(|s| s.install_settings)
        .and_then(|v| serde_json::from_value::<kubeify_core::selfbackup::InstallSettings>(v).ok());
    let pg_major = install
        .as_ref()
        .filter(|i| i.database != "external")
        .map(|i| i.postgres_major)
        .filter(|m| *m > 0);
    if let Err(e) = update::check_upgrade(&current, m, pg_major) {
        blockers.push(e.to_string());
    }
    if kubeify_release::trust::embedded().kind == kubeify_release::trust::BuildKind::Development {
        warnings.push(
            "this control plane is a development build: releases verify only with the \
             configured development key"
                .into(),
        );
    }
    let mirror = super::registry_mirror(state).await;
    let mut images = Vec::new();
    let server = m.image(IMAGE_SERVER).ok();
    // Releases since the server serves the dashboard repeat the server image
    // as `web` (for 1.1's manifest checks): listed once.
    let web = m.image(IMAGE_WEB).ok().filter(|w| Some(*w) != server);
    for (name, r) in [
        (IMAGE_SERVER, server),
        (IMAGE_WEB, web),
        (DEP_POSTGRES, m.dependency(DEP_POSTGRES).ok()),
        (DEP_TRAEFIK, m.dependency(DEP_TRAEFIK).ok()),
    ] {
        if let Some(r) = r {
            let pinned = match &mirror {
                Some(mirror) => r.with_registry(mirror).pinned(),
                None => r.pinned(),
            };
            images.push(PlanImage {
                name: name.to_owned(),
                reference: pinned,
            });
        }
    }
    let applied = kubeify_db::migrate::applied(&state.pool).await?;
    let expand_migrations = applied_set(&applied, m, MigrationPhase::Expand);
    let contract_migrations = applied_set(&applied, m, MigrationPhase::Contract);
    if m.migrations.is_empty() {
        warnings.push(
            "this release's manifest does not list its migrations (built before Phase 8)".into(),
        );
    }

    let servers = kubeify_db::servers::list_servers(&state.pool, false).await?;
    let control_plane: Vec<PlanHost> = {
        let mut hosts: Vec<&kubeify_db::servers::Server> =
            servers.iter().filter(|s| s.is_control_plane).collect();
        hosts.sort_by(|a, b| a.name.cmp(&b.name));
        hosts
            .into_iter()
            .map(|s| PlanHost {
                server_id: s.id.as_uuid(),
                name: s.name.clone(),
                online: s.status == ServerStatus::Online,
            })
            .collect()
    };
    if control_plane.is_empty() {
        blockers.push(
            "no control-plane host is enrolled (its agent runs the update); use `kubeify \
             update` on the host instead"
                .into(),
        );
    }
    for h in control_plane.iter().filter(|h| !h.online) {
        blockers.push(format!(
            "the agent of control-plane host {} is offline",
            h.name
        ));
    }
    if control_plane.len() > 1 {
        let live = kubeify_db::self_update::live_instances(
            &state.pool,
            OffsetDateTime::now_utc() - time::Duration::seconds(30),
        )
        .await?;
        if live.len() < 2 {
            warnings.push(
                "several control-plane hosts but fewer than two live instances: the dashboard \
                 is unavailable while a host is replaced"
                    .into(),
            );
        }
    }

    let policy = AgentPolicy {
        batch_size: u32::try_from(settings.agent_batch_size).unwrap_or(5),
        pause_seconds: u32::try_from(settings.agent_batch_pause_seconds).unwrap_or(30),
        failure_threshold: u32::try_from(settings.agent_failure_threshold).unwrap_or(0),
    };
    let targets: Vec<AgentTarget<Uuid>> = servers
        .iter()
        .map(|s| AgentTarget {
            id: s.id.as_uuid(),
            name: s.name.clone(),
            version: s.agent_version.parse().ok(),
            online: s.status == ServerStatus::Online,
            control_plane: s.is_control_plane,
        })
        .collect();
    let rollout = update::plan_agents(&targets, &m.version, policy);
    let agent = |id: &Uuid| {
        servers
            .iter()
            .find(|s| s.id.as_uuid() == *id)
            .map(|s| PlanAgent {
                server_id: *id,
                name: s.name.clone(),
                version: s.agent_version.clone(),
            })
    };
    let agents = PlanAgents {
        batches: rollout
            .batches
            .iter()
            .map(|b| b.iter().filter_map(agent).collect())
            .collect(),
        up_to_date: rollout.up_to_date.len(),
        offline: rollout.offline.iter().filter_map(agent).collect(),
        batch_size: settings.agent_batch_size,
        pause_seconds: settings.agent_batch_pause_seconds,
        failure_threshold: settings.agent_failure_threshold,
    };
    if !agents.offline.is_empty() {
        warnings.push(format!(
            "{} agent(s) are offline and will not be updated by this run",
            agents.offline.len()
        ));
    }

    let last = kubeify_db::self_backup::last_outcome(&state.pool).await?;
    let max_age = time::Duration::hours(i64::from(settings.backup_max_age_hours.max(1)));
    let fresh = last
        .last_success_at
        .is_some_and(|t| OffsetDateTime::now_utc() - t <= max_age);
    let backup = PlanBackup {
        required: settings.require_backup,
        max_age_hours: settings.backup_max_age_hours,
        last_success_at: last.last_success_at,
        fresh,
    };
    if !fresh && !settings.require_backup {
        warnings.push("no recent Kubeify self-backup (recommended before updating)".into());
    }

    Ok(UpdatePlan {
        from_version: current.to_string(),
        to_version: m.version.to_string(),
        channel: m.channel.as_str().to_owned(),
        released_at: m.released_at,
        release_notes_url: m.notes_url(),
        git_commit: m.git_commit.clone(),
        images,
        expand_migrations,
        contract_migrations,
        control_plane,
        agents,
        backup,
        blockers,
        warnings,
    })
}

/// Parses a stored plan.
#[must_use]
pub fn from_json(v: &serde_json::Value) -> Option<UpdatePlan> {
    serde_json::from_value(v.clone()).ok()
}

/// Whether `v` is newer than what runs.
#[must_use]
pub fn newer(v: &Version) -> bool {
    *v > current_version()
}
