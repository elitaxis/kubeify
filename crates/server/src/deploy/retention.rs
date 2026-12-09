//! Which releases a rollback can still use.
//!
//! After every successful release the deploy job removes, from the app
//! server, the images of releases outside the resource's rollback window
//! (`keep_images`, newest first), and the registry collector deletes the
//! managed registry's images of the same releases. Both record it on the
//! release (`images_retired_at`): a retired release stays unavailable even
//! when `keep_images` is raised later (its images are gone). A release is
//! available for rollback when it is not retired and inside the window, or
//! when every image it runs is still kept (a release that is not retired
//! runs it too) or can be pulled again by digest from a registry Kubeify
//! does not collect.

use std::collections::BTreeSet;

use kubeify_core::DeploymentId;
use kubeify_core::deploy::spec::{DEFAULT_KEEP_IMAGES, ResourceSpec};
use kubeify_core::validate::ImageRef;
use kubeify_db::DbError;
use kubeify_db::deploy::{self as db, Deployment, Resource};

use crate::state::AppState;

/// The releases considered (newest first); older ones count as retired
/// when they used the managed registry.
const SCAN: i64 = 1000;

/// Every image a release runs (compose releases run several).
fn images(d: &Deployment) -> Vec<String> {
    let mut v: Vec<String> = d.image_digest.iter().cloned().collect();
    for s in d.config["compose"]["services"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(i) = s["image"].as_str() {
            v.push(i.to_owned());
        }
    }
    v
}

/// The available releases of `releases` (successful releases, newest
/// first) with `keep` kept, given which were retired and the managed
/// registry's address.
#[must_use]
pub fn available(
    releases: &[Deployment],
    keep: usize,
    retired: &BTreeSet<DeploymentId>,
    managed: Option<&str>,
) -> BTreeSet<DeploymentId> {
    let in_window = |i: usize, d: &Deployment| i < keep && !retired.contains(&d.id);
    let kept: BTreeSet<String> = releases
        .iter()
        .enumerate()
        .filter(|(i, d)| in_window(*i, d))
        .flat_map(|(_, d)| images(d))
        .collect();
    let collected = |image: &str| {
        managed.is_some_and(|m| ImageRef::parse(image).is_ok_and(|r| r.registry() == m))
    };
    releases
        .iter()
        .enumerate()
        .filter(|(i, d)| {
            in_window(*i, d)
                || images(d)
                    .iter()
                    .all(|img| kept.contains(img) || !collected(img))
        })
        .map(|(_, d)| d.id)
        .collect()
}

/// The releases of `resource` a rollback can still use.
pub async fn rollback_available(
    state: &AppState,
    resource: &Resource,
) -> Result<BTreeSet<DeploymentId>, DbError> {
    let keep = serde_json::from_value::<ResourceSpec>(resource.spec.clone())
        .map_or(DEFAULT_KEEP_IMAGES, |s| s.keep_images);
    let releases = db::successful_releases(&state.pool, resource.id, SCAN).await?;
    let retired: BTreeSet<DeploymentId> = db::retired_releases(&state.pool, resource.id)
        .await?
        .into_iter()
        .collect();
    let managed = kubeify_db::builds::managed_registry(&state.pool)
        .await?
        .address;
    Ok(available(
        &releases,
        usize::try_from(keep).unwrap_or(usize::MAX),
        &retired,
        managed.as_deref(),
    ))
}

/// The releases (newest first) whose images retiring with `keep` removes:
/// outside the window and running an image no release in it runs.
#[must_use]
pub fn to_retire(releases: &[Deployment], keep: usize) -> (Vec<DeploymentId>, Vec<String>) {
    let kept: BTreeSet<String> = releases.iter().take(keep).flat_map(images).collect();
    let mut ids = Vec::new();
    let mut old = BTreeSet::new();
    for d in releases.iter().skip(keep) {
        let gone: Vec<String> = images(d)
            .into_iter()
            .filter(|i| !kept.contains(i))
            .collect();
        if !gone.is_empty() {
            ids.push(d.id);
            old.extend(gone);
        }
    }
    (ids, old.into_iter().collect())
}

/// Per release outside the window, the images only it uses (the same
/// choice as [`to_retire`], kept per release so the outcome can be mapped
/// back).
#[must_use]
pub fn retire_plan(releases: &[Deployment], keep: usize) -> Vec<(DeploymentId, Vec<String>)> {
    let kept: BTreeSet<String> = releases.iter().take(keep).flat_map(images).collect();
    releases
        .iter()
        .skip(keep)
        .filter_map(|d| {
            let gone: Vec<String> = images(d)
                .into_iter()
                .filter(|i| !kept.contains(i))
                .collect();
            (!gone.is_empty()).then_some((d.id, gone))
        })
        .collect()
}

/// Releases of `plan` whose images are all in `removed` (what the agent
/// reported as no longer on the host): only those leave the rollback
/// window for good.
#[must_use]
pub fn fully_removed(
    plan: &[(DeploymentId, Vec<String>)],
    removed: &BTreeSet<String>,
) -> Vec<DeploymentId> {
    plan.iter()
        .filter(|(_, imgs)| imgs.iter().all(|i| removed.contains(i)))
        .map(|(id, _)| *id)
        .collect()
}

/// The images an agent reported gone after `requested` were removed.
/// Agents from before the `removed_images` list report a count only: all
/// of `requested` when it matches (the registry GC's fallback), nothing
/// otherwise — releases stay available rather than be recorded retired.
#[must_use]
pub fn reported_removed(
    requested: &BTreeSet<String>,
    removed_images: Vec<String>,
    removed_count: u32,
) -> BTreeSet<String> {
    if removed_images.is_empty()
        && !requested.is_empty()
        && usize::try_from(removed_count).ok() == Some(requested.len())
    {
        return requested.clone();
    }
    removed_images
        .into_iter()
        .filter(|i| requested.contains(i))
        .collect()
}

/// Deployments kept per resource regardless of age (history, logs).
pub const KEEP_DEPLOYMENTS: i64 = 20;
/// Deployments outside the newest [`KEEP_DEPLOYMENTS`] that are kept as
/// rollback targets lose their logs after this many days.
pub const DEPLOYMENT_LOG_DAYS: i32 = 90;
/// Deployments deleted (or log sets dropped) per statement.
const PRUNE_BATCH: i64 = 50;
/// Statements per resource and pass (the rest waits for the next pass).
const PRUNE_ROUNDS: usize = 10;

/// Deployment history retention (maintenance leader): per resource, the
/// newest [`KEEP_DEPLOYMENTS`] stay, and so does every deployment that is
/// in flight, current, a release a rollback can still use, or referred to
/// by a workload, an open request, a pending commit status or uncollected
/// registry images ([`kubeify_db::deploy::prune_deployments`]). The others
/// are deleted with their logs; the logs of kept old ones go after
/// [`DEPLOYMENT_LOG_DAYS`]. Returns (deployments, log lines) removed.
pub async fn prune_history(state: &AppState) -> Result<(u64, u64), DbError> {
    let mut deleted = 0;
    let mut logs = 0;
    for id in db::resources_over_deployment_cap(&state.pool, KEEP_DEPLOYMENTS).await? {
        let Some(resource) = db::get_resource(&state.pool, id).await? else {
            continue;
        };
        let protect: Vec<DeploymentId> = rollback_available(state, &resource)
            .await?
            .into_iter()
            .collect();
        for _ in 0..PRUNE_ROUNDS {
            let n = db::prune_deployments(&state.pool, id, KEEP_DEPLOYMENTS, &protect, PRUNE_BATCH)
                .await?;
            deleted += n;
            if n < u64::try_from(PRUNE_BATCH).unwrap_or(0) {
                break;
            }
        }
        for _ in 0..PRUNE_ROUNDS {
            let n = db::prune_old_deployment_logs(
                &state.pool,
                id,
                KEEP_DEPLOYMENTS,
                DEPLOYMENT_LOG_DAYS,
                PRUNE_BATCH,
            )
            .await?;
            logs += n;
            if n == 0 {
                break;
            }
        }
    }
    Ok((deleted, logs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::{EnvironmentId, OrgId, ProjectId, ResourceId, ServerId};

    fn release(n: i32, image: &str) -> Deployment {
        Deployment {
            id: DeploymentId::generate(),
            org_id: OrgId::generate(),
            project_id: ProjectId::generate(),
            environment_id: EnvironmentId::generate(),
            resource_id: ResourceId::generate(),
            server_id: ServerId::generate(),
            number: n,
            trigger: "deploy".into(),
            state: "succeeded".into(),
            stages: serde_json::json!([]),
            release_id: None,
            source_deployment_id: None,
            image: Some(image.into()),
            image_digest: Some(image.into()),
            config: serde_json::json!({}),
            config_hash: String::new(),
            secrets_ciphertext: None,
            replicas: 1,
            job_id: None,
            agent_command_id: None,
            idempotency_key: None,
            error_code: None,
            error_message: None,
            kept_previous: false,
            result: None,
            requested_by: None,
            requested_label: String::new(),
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            started_at: None,
            finished_at: None,
        }
    }

    #[test]
    fn retired_releases_stay_unavailable_when_keep_grows() {
        let m = "10.0.0.1:5000";
        let img = |n: i32| {
            format!(
                "{m}/kubeify/o/r@sha256:{}",
                format!("{n:x}").repeat(64)[..64].to_owned()
            )
        };
        // Newest first: #5 .. #1, keep 2.
        let releases: Vec<Deployment> = (1..=5).rev().map(|n| release(n, &img(n))).collect();
        let (ids, old) = to_retire(&releases, 2);
        assert_eq!(ids, vec![releases[2].id, releases[3].id, releases[4].id]);
        assert_eq!(old.len(), 3);
        let retired: BTreeSet<DeploymentId> = ids.into_iter().collect();
        let a = available(&releases, 2, &retired, Some(m));
        assert_eq!(a, [releases[0].id, releases[1].id].into_iter().collect());
        // keep_images raised to 10 later: the retired ones' images are gone.
        let a = available(&releases, 10, &retired, Some(m));
        assert_eq!(a, [releases[0].id, releases[1].id].into_iter().collect());
        // Before any retirement (nothing recorded), the window decides.
        let a = available(&releases, 10, &BTreeSet::new(), Some(m));
        assert_eq!(a.len(), 5);
        // Images from a registry Kubeify does not collect stay pullable.
        let ext: Vec<Deployment> = (1..=3)
            .rev()
            .map(|n| release(n, &format!("ghcr.io/a/b:{n}")))
            .collect();
        let all: BTreeSet<DeploymentId> = ext.iter().map(|d| d.id).collect();
        assert_eq!(available(&ext, 1, &all, Some(m)), all);
    }

    #[test]
    fn only_releases_whose_images_were_removed_are_retired() {
        let releases: Vec<Deployment> = (1..=4)
            .rev()
            .map(|n| release(n, &format!("ghcr.io/a/b:{n}")))
            .collect();
        let plan = retire_plan(&releases, 1);
        let (ids, old) = to_retire(&releases, 1);
        assert_eq!(plan.iter().map(|(id, _)| *id).collect::<Vec<_>>(), ids);
        assert_eq!(
            plan.iter()
                .flat_map(|(_, i)| i.clone())
                .collect::<BTreeSet<_>>(),
            old.into_iter().collect::<BTreeSet<_>>()
        );
        // #2's image is still in use on the host (not removed): it stays in
        // the rollback window; #3 and #1 leave it.
        let removed: BTreeSet<String> = ["ghcr.io/a/b:3".to_owned(), "ghcr.io/a/b:1".to_owned()]
            .into_iter()
            .collect();
        assert_eq!(
            fully_removed(&plan, &removed),
            vec![releases[1].id, releases[3].id]
        );
        assert!(fully_removed(&plan, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn old_agents_report_a_count_only() {
        let req: BTreeSet<String> = ["a:1", "b:1"].iter().map(|s| (*s).to_owned()).collect();
        // New agents: the list (filtered to what was asked).
        assert_eq!(
            reported_removed(&req, vec!["a:1".into(), "x:9".into()], 1),
            ["a:1".to_owned()].into_iter().collect()
        );
        // Old agents: a matching count means all of them.
        assert_eq!(reported_removed(&req, Vec::new(), 2), req);
        // A count that does not match (an image in use): none.
        assert!(reported_removed(&req, Vec::new(), 1).is_empty());
        assert!(reported_removed(&BTreeSet::new(), Vec::new(), 0).is_empty());
        let plan = vec![(
            DeploymentId::generate(),
            vec!["a:1".to_owned(), "b:1".to_owned()],
        )];
        assert_eq!(
            fully_removed(&plan, &reported_removed(&req, Vec::new(), 2)).len(),
            1
        );
    }
}
