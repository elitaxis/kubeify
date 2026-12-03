//! Which releases a rollback can still use.
//!
//! After every successful release the deploy job removes, from the app
//! server, the images of releases outside the resource's rollback window
//! (`keep_images`, newest first), and the registry collector deletes the
//! managed registry's images of the same releases. A release outside the
//! window is therefore available for rollback only when every image it
//! runs is still kept (a newer release in the window runs it too) or can
//! be pulled again by digest from a registry Kubeify does not collect.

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
/// first) with `keep` kept, given the managed registry's address.
#[must_use]
pub fn available(
    releases: &[Deployment],
    keep: usize,
    managed: Option<&str>,
) -> BTreeSet<DeploymentId> {
    let kept: BTreeSet<String> = releases.iter().take(keep).flat_map(images).collect();
    let collected = |image: &str| {
        managed.is_some_and(|m| ImageRef::parse(image).is_ok_and(|r| r.registry() == m))
    };
    releases
        .iter()
        .enumerate()
        .filter(|(i, d)| {
            *i < keep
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
    let managed = kubeify_db::builds::managed_registry(&state.pool)
        .await?
        .address;
    Ok(available(
        &releases,
        usize::try_from(keep).unwrap_or(usize::MAX),
        managed.as_deref(),
    ))
}
