//! Runner cache lifecycle. A cache is disposable data, but its volume must
//! never be confused with an app volume or removed during runner startup.
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use bollard::Docker;
use bollard::models::{Volume, VolumeScopeEnum};
use bollard::query_parameters as q;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use tokio::sync::{Mutex as VolumeLock, OwnedMutexGuard};
use uuid::Uuid;

use super::{Runtime, RuntimeError, check_space};
use crate::docker::{docker_status, label_filter};

const PACKAGE: &str = "kubeify-actions-cache-";
const LAYERS: &str = "kubeify-actions-layers-";
const MAX_IDLE: Duration = Duration::from_secs(7 * 24 * 3600);
const MARKERS: &str = "github-runner-caches";

// Docker refuses to delete a mounted volume, but the volume is also needed
// between create and mount. Cover that gap for both the worker and builder.
fn volume_lock(name: &str) -> Arc<VolumeLock<()>> {
    static LOCKS: Mutex<BTreeMap<String, Weak<VolumeLock<()>>>> = Mutex::new(BTreeMap::new());
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(name).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(VolumeLock::new(()));
    locks.insert(name.to_owned(), Arc::downgrade(&lock));
    lock
}

fn valid_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}

fn keep_names(keys: &[String]) -> Result<HashSet<String>, RuntimeError> {
    keys.iter()
        .map(|key| {
            let (kind, id) = key.split_once(':').unwrap_or_default();
            let invalid =
                || RuntimeError::new("invalid_command", "invalid GitHub runner cache key");
            let prefix = match kind {
                "package" => PACKAGE,
                "layers" => LAYERS,
                _ => return Err(invalid()),
            };
            if !valid_id(id) {
                return Err(invalid());
            }
            Ok(format!("{prefix}{id}"))
        })
        .collect()
}

// Require exactly the ownership metadata created by volume_mount. A role
// alone is insufficient, especially when purging caches from older agents.
fn owner(volume: &Volume) -> Option<&str> {
    let labels = &volume.labels;
    let prefix = match labels.get(naming::LABEL_ROLE)?.as_str() {
        "github_runner_cache" => PACKAGE,
        "github_runner_buildkit_cache" => LAYERS,
        _ => return None,
    };
    let org = labels.get(naming::LABEL_ORG)?;
    (valid_id(volume.name.strip_prefix(prefix)?)
        && labels.len() == 3
        && labels.get(naming::LABEL_MANAGED)? == "true"
        && valid_id(org)
        && volume.driver == "local"
        && volume.options.is_empty()
        && volume.scope == Some(VolumeScopeEnum::LOCAL)
        && volume.cluster_volume.is_none())
    .then_some(org.as_str())
}

/// A marker records ownership and last use outside the untrusted cache.
/// Neither the job nor its Dockerfile can change it to avoid expiration.
pub(super) async fn pin(
    rt: &Runtime,
    cmd: &pb::GithubRunner,
) -> Result<Vec<OwnedMutexGuard<()>>, RuntimeError> {
    let mut guards = Vec::new();
    let dir = rt.state_dir().join(MARKERS);
    for (prefix, key) in [(PACKAGE, &cmd.cache_key), (LAYERS, &cmd.docker_cache_key)] {
        if !key.is_empty() {
            let name = format!("{prefix}{key}");
            guards.push(volume_lock(&name).lock_owned().await);
            let path = dir.join(name);
            crate::config::ensure_private_dir(&dir)
                .and_then(|()| crate::config::write_private(&path, cmd.org_id.as_bytes()))
                .map_err(|_| {
                    RuntimeError::new("volume_failed", "cannot record runner cache use")
                })?;
        }
    }
    Ok(guards)
}

/// A missing marker is allowed only during explicit reconciliation of
/// pre-upgrade volumes. Treat a damaged marker or a different owner as foreign.
fn last_use(path: &Path, org: &str, explicit: bool) -> Option<SystemTime> {
    match std::fs::read_to_string(path) {
        Ok(owner) if owner == org => std::fs::metadata(path).ok()?.modified().ok(),
        Err(e) if explicit && e.kind() == std::io::ErrorKind::NotFound => {
            Some(SystemTime::UNIX_EPOCH)
        }
        _ => None,
    }
}

fn pressure(root: Option<&str>) -> bool {
    root.is_some_and(|path| check_space(crate::facts::disk(Path::new(path))).is_err())
}

async fn collect(
    rt: &Runtime,
    docker: &Docker,
    keep: Option<&HashSet<String>>,
    root: Option<&str>,
) -> Result<(), RuntimeError> {
    let dir = rt.state_dir().join(MARKERS);
    let listed = docker
        .list_volumes(Some(q::ListVolumesOptions {
            filters: Some(label_filter(&[])),
        }))
        .await
        .map_err(|e| RuntimeError::docker("volume_failed", "listing runner caches", &e))?;
    let mut candidates = Vec::new();
    for volume in listed.volumes.unwrap_or_default() {
        let Some(org) = owner(&volume) else { continue };
        if keep.is_some_and(|saved| saved.contains(&volume.name)) {
            continue;
        }
        let marker = dir.join(&volume.name);
        if let Some(used) = last_use(&marker, org, keep.is_some()) {
            candidates.push((used, marker, volume));
        }
    }
    // Oldest first. Recheck free space after each deletion and stop as
    // soon as the remaining stores are fresh and the host has headroom.
    candidates.sort_unstable_by_key(|(used, _, _)| *used);
    for (used, marker, volume) in candidates {
        if keep.is_none() && used.elapsed().unwrap_or_default() < MAX_IDLE && !pressure(root) {
            break;
        }
        let Ok(_guard) = volume_lock(&volume.name).try_lock_owned() else {
            if keep.is_some() {
                return Err(RuntimeError::new(
                    "busy",
                    "A GitHub Actions cache is in use",
                ));
            }
            continue;
        };
        // A job could have started and finished between listing the
        // volume and acquiring its lock. Honor the newer marker.
        if owner(&volume).and_then(|org| last_use(&marker, org, keep.is_some())) == Some(used) {
            remove(docker, &volume, &marker).await?;
        }
    }
    Ok(())
}

/// Shared snapshots always use a fresh, lease-specific volume. The caller
/// still holds the volume pin. A failed deletion is retried by normal GC.
pub(super) async fn discard_workspace(rt: &Runtime, docker: &Docker, name: &str, org: &str) {
    if let Ok(volume) = docker.inspect_volume(name).await
        && owner(&volume) == Some(org)
        && let Err(error) = remove(docker, &volume, &rt.state_dir().join(MARKERS).join(name)).await
    {
        tracing::warn!(%error,"could not discard runner snapshot workspace");
    }
}

async fn remove(docker: &Docker, volume: &Volume, marker: &Path) -> Result<(), RuntimeError> {
    match docker.inspect_volume(&volume.name).await {
        Ok(current)
            if owner(&current) != owner(volume) || current.created_at != volume.created_at =>
        {
            return Err(RuntimeError::new(
                "volume_failed",
                "runner cache ownership changed during cleanup",
            ));
        }
        Ok(_) => {
            // Never force removal. Docker checks attachment atomically,
            // including containers left behind by an earlier agent.
            match docker
                .remove_volume(&volume.name, None::<q::RemoveVolumeOptions>)
                .await
            {
                Ok(()) => {}
                Err(e) if docker_status(&e) == Some(404) => {}
                Err(e) => {
                    return Err(RuntimeError::docker(
                        "volume_failed",
                        "removing runner cache",
                        &e,
                    ));
                }
            }
        }
        Err(e) if docker_status(&e) == Some(404) => {}
        Err(e) => {
            return Err(RuntimeError::docker(
                "volume_failed",
                "checking runner cache",
                &e,
            ));
        }
    }
    let _ = std::fs::remove_file(marker);
    Ok(())
}

/// An empty keep list explicitly clears all unused runner caches. Parse
/// the complete request before taking action, including on partial errors.
pub(crate) async fn reconcile_caches(rt: &Runtime, keep: &[String]) -> Result<(), RuntimeError> {
    let keep = keep_names(keep)?;
    let docker = rt.client()?.with_timeout(Duration::from_secs(20));
    collect(rt, &docker, Some(&keep), None).await
}

pub(super) async fn sweep(rt: &Runtime, docker: &Docker) -> Result<(), RuntimeError> {
    if !rt.state_dir().join(MARKERS).is_dir() {
        return Ok(());
    }
    let docker = docker.clone().with_timeout(Duration::from_secs(10));
    let root = docker.info().await.ok().and_then(|i| i.docker_root_dir);
    collect(rt, &docker, None, root.as_deref()).await
}

/// A free-space check is a safety margin, not a filesystem quota. Signal
/// the normal cancellation path so BuildKit, the worker and their socket
/// are all torn down before relinquishing the server slot.
pub(super) async fn monitor(
    cancel: &tokio_util::sync::CancellationToken,
    check: impl Fn() -> Result<(), RuntimeError>,
    work: impl Future<Output = Result<(), RuntimeError>>,
) -> Result<(), RuntimeError> {
    check()?;
    tokio::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return result,
            () = tokio::time::sleep(Duration::from_secs(1)) => {
                if let Err(error) = check() {
                    cancel.cancel();
                    let _ = work.await;
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::sync::CancellationToken;

    #[test]
    fn keep_list_separates_layers_and_packages_and_rejects_invalid_entries() {
        let id = Uuid::now_v7();
        let key = format!("package:{id}");
        assert_eq!(
            keep_names(std::slice::from_ref(&key)).unwrap(),
            HashSet::from([format!("{PACKAGE}{id}")])
        );
        let both = keep_names(&[key.clone(), format!("layers:{id}")]).unwrap();
        assert_eq!(both.len(), 2);
        assert!(both.contains(&format!("{LAYERS}{id}")));
        for invalid in ["package:", "layers:/other", "foo:1", ""] {
            assert!(keep_names(&[key.clone(), invalid.into()]).is_err());
        }
        assert!(keep_names(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_unrelated_and_mislabeled_volumes() {
        let org = Uuid::now_v7().to_string();
        let mut volume = Volume {
            name: format!("{PACKAGE}{}", Uuid::now_v7()),
            driver: "local".into(),
            scope: Some(VolumeScopeEnum::LOCAL),
            labels: [
                (naming::LABEL_ORG.into(), org.clone()),
                (naming::LABEL_ROLE.into(), "github_runner_cache".into()),
                (naming::LABEL_MANAGED.into(), "true".into()),
            ]
            .into(),
            ..Default::default()
        };
        assert_eq!(owner(&volume), Some(org.as_str()));
        volume.name = format!("{LAYERS}{}", Uuid::now_v7());
        assert!(owner(&volume).is_none());
        volume.labels.insert(
            naming::LABEL_ROLE.into(),
            "github_runner_buildkit_cache".into(),
        );
        assert_eq!(owner(&volume), Some(org.as_str()));
        volume.options.insert("type".into(), "bind".into());
        assert!(owner(&volume).is_none());
        volume.options.clear();
        volume.driver = "other".into();
        assert!(owner(&volume).is_none());
        volume.driver = "local".into();
        volume
            .labels
            .insert(naming::LABEL_RESOURCE.into(), Uuid::now_v7().to_string());
        assert!(owner(&volume).is_none());
        volume.labels.remove(naming::LABEL_RESOURCE);
        volume.labels.remove(naming::LABEL_MANAGED);
        assert!(owner(&volume).is_none());
    }

    #[test]
    fn only_explicit_reconciliation_accepts_missing_markers_and_never_a_wrong_org() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("volume");
        let org = Uuid::now_v7().to_string();
        assert!(last_use(&marker, &org, false).is_none());
        assert!(last_use(&marker, &org, true).is_some());
        std::fs::write(&marker, &org).unwrap();
        assert!(last_use(&marker, &org, false).is_some());
        assert!(last_use(&marker, &Uuid::now_v7().to_string(), true).is_none());
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn idle_collection_respects_the_create_to_mount_gap() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Runtime::new("/var/run/docker.sock", tmp.path());
        let docker = rt.client().unwrap();
        let cmd = pb::GithubRunner {
            cache_key: Uuid::now_v7().to_string(),
            org_id: Uuid::now_v7().to_string(),
            ..Default::default()
        };
        let name = format!("{PACKAGE}{}", cmd.cache_key);
        let marker = tmp.path().join(MARKERS).join(&name);
        let guard = pin(&rt, &cmd).await.unwrap();
        let labels = [
            (naming::LABEL_ORG.into(), cmd.org_id.clone()),
            (naming::LABEL_ROLE.into(), "github_runner_cache".into()),
            (naming::LABEL_MANAGED.into(), "true".into()),
        ]
        .into();
        super::super::volume_mount(&docker, name.clone(), labels, super::super::CACHE)
            .await
            .unwrap();
        // Automatic mode considers only this test's private marker directory.
        let result = async {
            std::fs::File::open(&marker)
                .unwrap()
                .set_modified(SystemTime::now() - MAX_IDLE)
                .unwrap();
            collect(&rt, &docker, None, None).await?;
            let pinned = docker.inspect_volume(&name).await.is_ok();
            // A different slot stays busy throughout the second sweep.
            let _busy = pin(
                &rt,
                &pb::GithubRunner {
                    cache_key: Uuid::now_v7().to_string(),
                    org_id: cmd.org_id.clone(),
                    ..Default::default()
                },
            )
            .await?;
            drop(guard);
            collect(&rt, &docker, None, None).await?;
            let gone = docker
                .inspect_volume(&name)
                .await
                .err()
                .as_ref()
                .and_then(docker_status)
                == Some(404);
            Ok::<_, RuntimeError>((pinned, gone, marker.exists()))
        }
        .await;
        let _ = docker
            .remove_volume(&name, None::<q::RemoveVolumeOptions>)
            .await;
        assert_eq!(result.unwrap(), (true, true, false));
    }

    #[tokio::test(start_paused = true)]
    async fn pressure_cancels_and_awaits_cleanup_without_signalling_parent() {
        let parent = CancellationToken::new();
        let mut stopped = false;
        let started = tokio::time::Instant::now();
        let check = || {
            if started.elapsed() >= Duration::from_secs(2) {
                check_space((16 << 30, 1))
            } else {
                Ok(())
            }
        };
        let token = parent.child_token();
        let result = monitor(&token, check, async {
            token.cancelled().await;
            tokio::time::sleep(Duration::from_secs(3)).await;
            stopped = true;
            Ok(())
        })
        .await;
        assert_eq!(result.unwrap_err().code, "low_disk_space");
        assert!(stopped);
        assert!(!parent.is_cancelled());
    }
}
