//! Reports the high and critical image findings of GitHub-sourced releases
//! to their repository (a pull request or an issue: [`remediation`]).
//!
//! An installation's saved policy replaces its initial repository list
//! (`deploy.vulnerability_remediation`). The vulnerability scans leader
//! runs [`run`] in the background; nothing is queued: every attempt reads
//! the current releases and stored scans again, so a retry never sends
//! outdated findings. A claim in `github_remediations` keeps a set of
//! findings from being reported twice to a repository, whichever scan,
//! server or control-plane instance finds it, and bounds the retries.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use kubeify_core::Error as CoreError;
use kubeify_core::vulnscan::{Finding, Severity, Summary};
use kubeify_db::github as gdb;
use kubeify_db::vulnscan::{self as vdb, CurrentRelease};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use super::remediation;
use crate::state::AppState;
use crate::vulnscan::{ReleaseImage, is_kubernetes, release_images};

/// Longest attempt (well within the claim's 15 minutes).
const TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// One pass over the opted-in repositories.
pub(crate) async fn run(state: &AppState) {
    let targets =
        vdb::remediation_targets(&state.pool, &state.config.deploy.vulnerability_remediation).await;
    let targets = match targets {
        Ok(targets) => targets,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list repositories for vulnerability remediation");
            return;
        }
    };
    for (installation, repository) in targets {
        if let Err(e) = report(state, installation, repository).await {
            tracing::warn!(%installation, repository, error = %e, "cannot report image vulnerabilities to GitHub");
        }
    }
}

async fn report(state: &AppState, installation: Uuid, repository: i64) -> Result<(), CoreError> {
    let pool = &state.pool;
    let Some(inst) = gdb::get_installation(pool, installation)
        .await?
        .filter(|i| !i.suspended)
    else {
        return Ok(());
    };
    let Some(app) = gdb::get_app(pool, inst.app_ref)
        .await?
        .filter(|a| a.state == "active" && a.org_id == inst.org_id)
    else {
        return Ok(());
    };
    let Some(repo) = gdb::repository_by_id(pool, inst.id, repository)
        .await?
        .filter(|r| !r.archived)
    else {
        return Ok(());
    };
    let releases = vdb::releases_of_repository(
        pool,
        inst.org_id.as_uuid(),
        inst.id,
        repository,
        &repo.full_name,
    )
    .await?;
    let current = current_findings(state, &releases).await?;
    if current.is_empty() {
        return Ok(());
    }
    // A large installation can take several minutes to process. Don't
    // spend a claim on a repository excluded since this pass started.
    if !enabled(state, &repo).await? {
        return Ok(());
    }
    let reported = gdb::reported_findings(pool, inst.id, repository)
        .await?
        .into_iter()
        .collect();
    let mut batches = batches(&current, &reported).into_iter();
    // At most one publication per repository per pass.
    let set = loop {
        let Some(mut batch) = batches.next() else {
            return Ok(());
        };
        if let Some(previous) =
            gdb::claim_remediation(pool, inst.id, repository, &batch.key, &batch.hashes).await?
        {
            batch.previous = previous;
            break batch;
        }
    };
    let sent = tokio::time::timeout(
        TIMEOUT,
        remediation::publish(state, &app, inst.installation_id, &repo, &set, &current),
    )
    .await;
    let (error, transient) = match sent {
        Ok(Ok((kind, number, key))) => {
            // A recovered earlier attempt covers only its original hashes.
            // The next pass will pick up any remaining new findings.
            gdb::remediation_delivered(pool, inst.id, repository, &key, kind, number).await?;
            tracing::info!(%installation, repository, kind, number, "reported image vulnerabilities to GitHub");
            return Ok(());
        }
        Ok(Err(super::client::GithubError::RemediationPaused)) => {
            gdb::release_remediation(pool, inst.id, repository, &set.key).await?;
            return Ok(());
        }
        Ok(Err(e)) => (e.to_string(), e.is_transient()),
        Err(_) => ("GitHub took too long to answer".to_owned(), true),
    };
    gdb::remediation_failed(pool, inst.id, repository, &set.key, &error, transient).await?;
    Err(CoreError::Conflict(error))
}

/// Re-read the policy for a pending delivery. A saved policy, even an
/// empty one, supersedes the server configuration for its installation.
pub(super) async fn enabled(state: &AppState, repo: &gdb::Repository) -> Result<bool, CoreError> {
    let installation = repo.installation_ref;
    Ok(
        match gdb::remediation_policy(&state.pool, installation).await? {
            Some(policy) => policy.allows(repo.repository_id),
            None => state
                .config
                .deploy
                .vulnerability_remediation
                .contains(&(installation, repo.repository_id)),
        },
    )
}

/// The images of a release built from its repository: not the ones a
/// compose file only pulls.
fn built_images(r: &CurrentRelease) -> Vec<ReleaseImage> {
    let pulled: HashSet<&str> = r.config["compose"]["services"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["built"].as_bool() != Some(true))
        .filter_map(|s| s["name"].as_str())
        .collect();
    release_images(r.image_digest.as_deref(), &r.config)
        .into_iter()
        .filter(|i| !pulled.contains(i.component.as_str()))
        .collect()
}

/// The high and critical findings, fixable or not, of the images the
/// releases run. Skip individual missing, pending, failed or stale scans
/// so an offline server cannot block reports from the other servers.
async fn current_findings(
    state: &AppState,
    releases: &[CurrentRelease],
) -> Result<Vec<(Finding, bool)>, CoreError> {
    let policy = vdb::policy(&state.pool).await?;
    if !policy.enabled {
        return Ok(Vec::new());
    }
    let interval = i64::from(policy.interval_hours);
    let oldest = OffsetDateTime::now_utc() - time::Duration::hours(2 * interval);
    let mut out = Vec::new();
    for r in releases.iter().filter(|r| !is_kubernetes(&r.config)) {
        // Compose snapshots record which services were built, but not
        // their build contexts. Only a known root build warrants a root edit.
        let source = &r.config["source"];
        let root = source["type"] == "dockerfile"
            && matches!(source["context"].as_str(), Some("." | "./"));
        let mut digests: Vec<String> = built_images(r).into_iter().map(|i| i.digest).collect();
        digests.sort_unstable();
        digests.dedup();
        let scans = vdb::scans(&state.pool, r.server_id, &digests).await?;
        for s in scans {
            if s.state != "ok"
                || s.requested_at.is_some()
                || s.scanned_at.is_none_or(|t| t < oldest)
            {
                continue;
            }
            let summary: Summary =
                serde_json::from_value(s.summary).map_err(CoreError::internal)?;
            out.extend(
                summary
                    .findings
                    .into_iter()
                    .filter(|f| f.severity >= Severity::High)
                    .map(|f| (f, root)),
            );
        }
    }
    Ok(out)
}

/// One bounded report. Keep manual-only builds separate from candidates
/// for a root manifest change, even when they have the same package names.
pub(super) struct FindingSet {
    pub(super) key: String,
    hashes: Vec<String>,
    pub(super) previous: Vec<String>,
    pub(super) findings: Vec<Finding>,
    pub(super) root: bool,
}

fn batches(current: &[(Finding, bool)], reported: &HashSet<String>) -> Vec<FindingSet> {
    let mut distinct = BTreeMap::new();
    for (f, root) in current {
        let identity = json!([f.id, f.package, f.installed, f.fixed, f.source]).to_string();
        let hash = hex::encode(Sha256::digest(identity.as_bytes()));
        if !reported.contains(&hash) {
            let entry = distinct.entry(hash).or_insert((f, false));
            entry.1 |= root;
        }
    }
    let mut out = Vec::new();
    for root in [true, false] {
        let mut pins = BTreeMap::new();
        for (hash, (f, _)) in distinct.iter().filter(|(_, (_, r))| *r == root) {
            pins.entry(remediation::pin(f))
                .or_insert_with(Vec::new)
                .push((hash, *f));
        }
        // Never propose the same pin in two reports. A pin with more
        // advisories than fit in one report needs manual review.
        let mut groups: Vec<_> = pins.into_values().collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.iter().map(|(_, f)| f.severity).max()));
        let mut chunks: Vec<(bool, Vec<_>)> = Vec::new();
        for group in groups {
            let editable = root && group.len() <= remediation::MAX_ROWS;
            for part in group.chunks(remediation::MAX_ROWS) {
                match chunks.last_mut() {
                    Some((mode, chunk))
                        if *mode == editable
                            && chunk.len() + part.len() <= remediation::MAX_ROWS =>
                    {
                        chunk.extend_from_slice(part)
                    }
                    _ => chunks.push((editable, part.to_vec())),
                }
            }
        }
        for (editable, chunk) in chunks {
            let mut hashes: Vec<_> = chunk.iter().map(|(h, _)| (*h).clone()).collect();
            hashes.sort_unstable();
            out.push(FindingSet {
                key: hex::encode(Sha256::digest(hashes.join("\n").as_bytes())),
                hashes,
                previous: Vec::new(),
                findings: chunk.into_iter().map(|(_, f)| f.clone()).collect(),
                root: editable,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, severity: Severity, fixed: Option<&str>) -> Finding {
        Finding {
            id: id.into(),
            severity,
            package: "p".into(),
            installed: "1".into(),
            fixed: fixed.map(Into::into),
            source: "npm".into(),
            title: None,
            url: None,
        }
    }

    #[test]
    fn only_new_findings_are_batched_and_root_edits_stay_separate() {
        let a = finding("CVE-1", Severity::High, Some("2"));
        let b = finding("CVE-2", Severity::Critical, None);
        let all = [(a.clone(), true), (b.clone(), false), (a, false)];
        let reports = batches(&all, &HashSet::new());
        assert_eq!(reports.len(), 2);
        assert!(reports[0].root);
        assert!(!reports[1].root);
        let reported = reports.into_iter().flat_map(|r| r.hashes).collect();
        assert!(batches(&all, &reported).is_empty());
        let updated = Finding {
            fixed: Some("3".into()),
            ..b
        };
        assert_eq!(batches(&[(updated, true)], &reported).len(), 1);
    }

    #[test]
    fn only_images_built_from_the_repository_are_reported() {
        let image = |c: char| format!("reg/x@sha256:{}", c.to_string().repeat(64));
        let mut r = CurrentRelease {
            resource_id: Uuid::nil(),
            slug: "app".into(),
            org_id: Uuid::nil(),
            project_id: Uuid::nil(),
            environment_id: Uuid::nil(),
            deployment_id: Uuid::nil(),
            server_id: Uuid::nil(),
            arch: "x86_64".into(),
            image_digest: Some(image('1')),
            config: json!({"compose": {"services": [
                {"name": "web", "image": image('1'), "built": true},
                {"name": "db", "image": image('2'), "built": false},
            ]}}),
        };
        let names = |r: &CurrentRelease| -> Vec<String> {
            built_images(r).into_iter().map(|i| i.component).collect()
        };
        assert_eq!(names(&r), ["web"]);
        r.config = json!({});
        assert_eq!(names(&r), [""]);
    }
}
