//! Image vulnerability scanning (decisions n71, n72).
//!
//! ```text
//!  request   after a successful deploy (`after_deploy`), on schedule (every
//!            running image older than the policy's interval), or from the
//!            API → image_vuln_scans.requested_at
//!  scan      leader, every minute: per server with requests, one scan at a
//!            time: agent ImageScan (pinned Trivy, offline scan, database
//!            refreshed daily) → summary per image digest
//!  announce  fixable critical/high vulnerabilities that were not announced
//!            for that image → `vulnerability.found` on every resource whose
//!            current release runs it
//!  retain    one row per digest; digests no current release runs are
//!            deleted 30 days after their last scan
//! ```
//!
//! Docker mode only: Kubernetes-mode images live in the cluster's
//! container runtime, not in a Docker Engine the agent can save from.
//! A server that cannot scan (agent too old, no database, no disk) gives
//! `unavailable` — never a deploy failure.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kubeify_core::ServerId;
use kubeify_core::authz::{self, Actor, Permission, Target};
use kubeify_core::id::{EnvironmentId, OrgId, ProjectId, ResourceId};
use kubeify_core::vulnscan::{self, Counts, Summary};
use kubeify_db::vulnscan as db;
use kubeify_db::{LeaderConfig, LeaderElection, Leadership};
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// Leader role of the scan scheduler.
pub const ROLE: &str = "vulnerability_scans";
/// How often the leader looks for requested scans.
const TICK: Duration = Duration::from_secs(60);
/// How often running images are checked for a due rescan.
const SCHEDULE_EVERY: Duration = Duration::from_secs(30 * 60);
/// Scans of images no current release runs are kept this long.
pub const RETENTION_DAYS: i64 = 30;
/// Images per agent command.
const BATCH: i64 = 4;
/// The vulnerability database is refreshed when older than this.
const DB_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// A redeploy of an image scanned this recently is not scanned again.
const FRESH: time::Duration = time::Duration::hours(1);

fn wake_signal() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// One image of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseImage {
    /// Compose service (`""` for the main image).
    pub component: String,
    /// Pinned reference (`repo@sha256:…`).
    pub reference: String,
    /// `sha256:…`.
    pub digest: String,
}

/// The digest of a pinned reference.
#[must_use]
pub fn digest_of(reference: &str) -> Option<String> {
    let (_, d) = reference.rsplit_once('@')?;
    let hex = d.strip_prefix("sha256:")?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| d.to_owned())
}

/// Whether a release runs in a Kubernetes cluster (not scanned).
#[must_use]
pub fn is_kubernetes(config: &Value) -> bool {
    config.get("kubernetes").is_some_and(|k| !k.is_null())
}

/// The pinned images of a release: the main image and compose services'.
#[must_use]
pub fn release_images(image_digest: Option<&str>, config: &Value) -> Vec<ReleaseImage> {
    let mut out: Vec<ReleaseImage> = Vec::new();
    let mut push = |component: &str, reference: &str| {
        if let Some(digest) = digest_of(reference)
            && !out
                .iter()
                .any(|i| i.component == component && i.digest == digest)
        {
            out.push(ReleaseImage {
                component: component.to_owned(),
                reference: reference.to_owned(),
                digest,
            });
        }
    };
    if let Some(r) = image_digest {
        push("", r);
    }
    for s in config["compose"]["services"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let (Some(name), Some(image)) = (s["name"].as_str(), s["image"].as_str()) {
            push(name, image);
        }
    }
    out
}

/// Asks for scans of a release that just succeeded (Docker mode; skipped
/// when scanning is off). Runs in the background: never delays or fails
/// the deploy.
pub fn after_deploy(state: &AppState, deployment: kubeify_core::DeploymentId) {
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = request_release(&state, deployment).await {
            tracing::info!(deployment = %deployment, error = %e, "cannot request an image scan");
        }
    });
}

async fn request_release(
    state: &AppState,
    deployment: kubeify_core::DeploymentId,
) -> Result<(), kubeify_core::Error> {
    if !db::policy(&state.pool).await?.enabled {
        return Ok(());
    }
    let Some(d) = kubeify_db::deploy::get_deployment(&state.pool, deployment).await? else {
        return Ok(());
    };
    if is_kubernetes(&d.config) {
        return Ok(());
    }
    let since = OffsetDateTime::now_utc() - FRESH;
    let mut any = false;
    for img in release_images(d.image_digest.as_deref(), &d.config) {
        any |= db::request(
            &state.pool,
            &img.digest,
            &img.reference,
            d.server_id.as_uuid(),
            Some(since),
        )
        .await?;
    }
    if any {
        wake_signal().notify_one();
    }
    Ok(())
}

/// Asks for scans of a resource's current release now (API).
///
/// # Errors
///
/// Database errors; `412` when scanning is off, the resource has no
/// release or runs in Kubernetes.
pub async fn request_resource(
    state: &AppState,
    resource: Uuid,
) -> Result<usize, kubeify_core::Error> {
    if !db::policy(&state.pool).await?.enabled {
        return Err(kubeify_core::Error::PreconditionFailed(
            "vulnerability scanning is turned off for this instance".into(),
        ));
    }
    let releases = db::current_releases(&state.pool, None, Some(resource)).await?;
    let Some(r) = releases.first() else {
        return Err(kubeify_core::Error::PreconditionFailed(
            "the resource has no release to scan; deploy it first".into(),
        ));
    };
    if is_kubernetes(&r.config) {
        return Err(kubeify_core::Error::PreconditionFailed(
            "images of Kubernetes deployments are not scanned".into(),
        ));
    }
    let images = release_images(r.image_digest.as_deref(), &r.config);
    for img in &images {
        db::request(&state.pool, &img.digest, &img.reference, r.server_id, None).await?;
    }
    wake_signal().notify_one();
    Ok(images.len())
}

/// Starts the scheduler (leader-elected).
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    tasks.push(election);
    let s = state.clone();
    tasks.push(tokio::spawn(kubeify_db::leader::run_singleton(
        leader,
        stop.clone(),
        move |leadership| run(s.clone(), leadership),
    )));
    tasks
}

async fn run(state: AppState, leadership: Leadership) {
    tracing::info!(
        term = leadership.term(),
        "vulnerability scans leader: starting"
    );
    let busy: Arc<Mutex<HashSet<Uuid>>> = Arc::default();
    let mut last_schedule: Option<tokio::time::Instant> = None;
    loop {
        let enabled = db::policy(&state.pool).await.map(|p| p.enabled);
        if let Ok(true) = enabled {
            if last_schedule.is_none_or(|t| t.elapsed() >= SCHEDULE_EVERY) {
                last_schedule = Some(tokio::time::Instant::now());
                if let Err(e) = schedule(&state).await {
                    tracing::warn!(error = %e, "vulnerability scans: scheduling failed");
                }
            }
            match db::servers_with_requests(&state.pool).await {
                Ok(servers) => {
                    for server in servers {
                        if !busy.lock().map(|mut b| b.insert(server)).unwrap_or(false) {
                            continue;
                        }
                        let state = state.clone();
                        let busy = busy.clone();
                        let lost = leadership.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                r = scan_server(&state, server) => if let Err(e) = r {
                                    tracing::info!(server = %server, error = %e, "image scan failed");
                                },
                                () = lost.lost() => {}
                            }
                            if let Ok(mut b) = busy.lock() {
                                b.remove(&server);
                            }
                        });
                    }
                }
                Err(e) => tracing::warn!(error = %e, "vulnerability scans: cannot list requests"),
            }
        }
        tokio::select! {
            () = leadership.lost() => break,
            () = wake_signal().notified() => {}
            () = tokio::time::sleep(TICK) => {}
        }
    }
    tracing::info!(
        term = leadership.term(),
        "vulnerability scans leader: stopping"
    );
}

/// Requests rescans of running images older than the interval and drops
/// scans of images nothing runs any more.
async fn schedule(state: &AppState) -> Result<(), kubeify_core::Error> {
    let policy = db::policy(&state.pool).await?;
    let before =
        OffsetDateTime::now_utc() - time::Duration::hours(i64::from(policy.interval_hours));
    let mut current = BTreeSet::new();
    for r in db::current_releases(&state.pool, None, None).await? {
        if is_kubernetes(&r.config) {
            continue;
        }
        for img in release_images(r.image_digest.as_deref(), &r.config) {
            db::request(
                &state.pool,
                &img.digest,
                &img.reference,
                r.server_id,
                Some(before),
            )
            .await?;
            current.insert(img.digest);
        }
    }
    let current: Vec<String> = current.into_iter().collect();
    let gone = db::delete_stale(
        &state.pool,
        &current,
        OffsetDateTime::now_utc() - time::Duration::days(RETENTION_DAYS),
    )
    .await?;
    if gone > 0 {
        tracing::info!(
            gone,
            "vulnerability scans: dropped scans of images no release runs"
        );
    }
    Ok(())
}

/// Scans the requested images of one server, a batch at a time.
async fn scan_server(state: &AppState, server: Uuid) -> Result<(), kubeify_core::Error> {
    let sid = ServerId::from_uuid(server);
    let capable = kubeify_db::servers::with_capability(&state.pool, vulnscan::CAPABILITY)
        .await?
        .contains(&sid);
    let online = kubeify_db::servers::get_server(&state.pool, sid)
        .await?
        .is_some_and(|s| s.removed_at.is_none() && s.status.as_str() == "online");
    for _ in 0..64 {
        let batch = db::requested(&state.pool, server, BATCH).await?;
        if batch.is_empty() {
            return Ok(());
        }
        let started = OffsetDateTime::now_utc();
        if !capable || !online {
            let why = if online {
                "the agent on this server is too old to scan images; update it"
            } else {
                "the server is offline"
            };
            for (digest, _) in &batch {
                store(state, digest, started, "unavailable", Some(why), None, None).await?;
            }
            continue;
        }
        let Some(hub) = state.agents.clone() else {
            return Ok(());
        };
        let cmd = AgentCommand::ImageScan(Box::new(pb::ImageScan {
            images: batch.iter().map(|(_, r)| r.clone()).collect(),
            scanner_image: vulnscan::TRIVY_IMAGE.to_owned(),
            db_max_age_seconds: u32::try_from(DB_MAX_AGE.as_secs()).unwrap_or(u32::MAX),
            top_findings: u32::try_from(vulnscan::TOP_FINDINGS).unwrap_or(50),
            cpu_millis: 1000,
            memory_mib: 2048,
        }));
        let opts = DispatchOptions {
            deliver_within: Duration::from_secs(60),
            timeout: Some(Duration::from_secs(3 * 3600)),
            idempotency_key: Some(format!(
                "vulnscan:{server}:{}",
                started.unix_timestamp() / 60
            )),
            requested_by: "vulnerability_scans".into(),
        };
        let outcome = hub.run(sid, &cmd, &opts).await;
        let result = match outcome {
            Ok(o) => match o.output {
                Some(CommandOutput::ImageScan(r)) => Ok(*r),
                _ => Err(o
                    .error_message
                    .unwrap_or_else(|| format!("the scan ended {}", o.state.as_str()))),
            },
            Err(e) => Err(format!("cannot reach the agent: {e}")),
        };
        match result {
            Err(msg) => {
                for (digest, _) in &batch {
                    store(state, digest, started, "failed", Some(&msg), None, None).await?;
                }
            }
            Ok(r) => {
                let db_updated = time::OffsetDateTime::parse(
                    &r.db_updated_at,
                    &time::format_description::well_known::Rfc3339,
                )
                .ok();
                let meta = (r.scanner_version.as_str(), db_updated);
                for (digest, reference) in &batch {
                    let rep = r.reports.iter().find(|x| &x.image == reference);
                    match rep {
                        Some(x) if x.status == "ok" => {
                            match serde_json::from_str::<Summary>(&x.summary_json) {
                                Ok(s) => {
                                    store(state, digest, started, "ok", None, Some(&s), Some(meta))
                                        .await?;
                                    announce(state, digest, reference, &s).await;
                                }
                                Err(e) => {
                                    let m = format!("unreadable scan summary: {e}");
                                    store(
                                        state,
                                        digest,
                                        started,
                                        "failed",
                                        Some(&m),
                                        None,
                                        Some(meta),
                                    )
                                    .await?;
                                }
                            }
                        }
                        Some(x) => {
                            let st = if x.status == "unavailable" {
                                "unavailable"
                            } else {
                                "failed"
                            };
                            store(state, digest, started, st, Some(&x.error), None, Some(meta))
                                .await?;
                        }
                        None => {
                            store(
                                state,
                                digest,
                                started,
                                "failed",
                                Some("the agent did not report this image"),
                                None,
                                Some(meta),
                            )
                            .await?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn store(
    state: &AppState,
    digest: &str,
    started: OffsetDateTime,
    st: &str,
    error: Option<&str>,
    summary: Option<&Summary>,
    meta: Option<(&str, Option<OffsetDateTime>)>,
) -> Result<(), kubeify_core::Error> {
    let summary_v = summary.and_then(|s| serde_json::to_value(s).ok());
    let c = summary.map(|s| (s.counts, s.fixable)).unwrap_or_default();
    let n = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
    db::put_outcome(
        &state.pool,
        digest,
        started,
        &db::Outcome {
            state: st,
            error,
            scanner_version: meta.map(|m| m.0).filter(|v| !v.is_empty()),
            db_updated_at: meta.and_then(|m| m.1),
            critical: n(c.0.critical),
            high: n(c.0.high),
            fixable_critical: n(c.1.critical),
            fixable_high: n(c.1.high),
            summary: summary_v.as_ref(),
        },
    )
    .await?;
    Ok(())
}

/// Fixable critical/high findings, as a stable fingerprint.
#[must_use]
pub fn actionable_fingerprint(s: &Summary) -> String {
    let mut ids: Vec<&str> = s
        .findings
        .iter()
        .filter(|f| f.fixed.is_some() && f.severity >= vulnscan::Severity::High)
        .map(|f| f.id.as_str())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    format!(
        "{}:{}:{}",
        s.fixable.critical,
        s.fixable.high,
        ids.join(",")
    )
}

/// `vulnerability.found` on each resource running `digest`, once per new
/// set of fixable critical/high vulnerabilities.
async fn announce(state: &AppState, digest: &str, reference: &str, s: &Summary) {
    let actionable = s.fixable.critical_high();
    let fp = if actionable == 0 {
        String::new()
    } else {
        actionable_fingerprint(s)
    };
    let changed = db::set_announced(&state.pool, digest, &fp)
        .await
        .unwrap_or(false);
    if !changed || actionable == 0 {
        return;
    }
    let Ok(releases) = db::current_releases(&state.pool, None, None).await else {
        return;
    };
    let top: Vec<&str> = s
        .findings
        .iter()
        .filter(|f| f.fixed.is_some() && f.severity >= vulnscan::Severity::High)
        .map(|f| f.id.as_str())
        .take(5)
        .collect();
    for r in releases {
        let Some(img) = release_images(r.image_digest.as_deref(), &r.config)
            .into_iter()
            .find(|i| i.digest == digest)
        else {
            continue;
        };
        let target = AuditTarget::org(
            OrgId::from_uuid(r.org_id),
            "resource",
            r.resource_id,
            &r.slug,
        )
        .in_project(ProjectId::from_uuid(r.project_id))
        .in_environment(EnvironmentId::from_uuid(r.environment_id));
        let meta = json!({
            "image": reference,
            "image_digest": digest,
            "component": (!img.component.is_empty()).then_some(&img.component),
            "fixable_critical": s.fixable.critical,
            "fixable_high": s.fixable.high,
            "critical": s.counts.critical,
            "high": s.counts.high,
            "top": top,
        });
        let event = crate::notify::sources::vulnerability_found(&target, &r.slug, &meta);
        let res = async {
            let mut tx = state.pool.begin().await?;
            record_system(
                &mut tx,
                AuditEntry::new("vulnerability.found", target.clone()).metadata(meta.clone()),
            )
            .await?;
            crate::notify::emit(&mut tx, event).await?;
            tx.commit().await?;
            Ok::<(), kubeify_db::DbError>(())
        }
        .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, resource = %r.resource_id, "cannot record vulnerability.found");
        }
    }
}

// ------------------------------------------------------------ attention

/// Fixable critical/high vulnerabilities of one resource's current
/// release (images whose latest scan is `ok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceExposure {
    /// Resource.
    pub resource_id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Server the release runs on.
    pub server_id: Uuid,
    /// Fixable critical + high, summed over the release's images.
    pub fixable: Counts,
}

/// Every resource the actor may read (`resource:read`) whose current
/// release has fixable critical or high vulnerabilities. Counts per org or
/// per server are sums over this list. For an attention indicator.
///
/// # Errors
///
/// Database errors.
pub async fn fixable_critical_high(
    state: &AppState,
    actor: &Actor,
    environment: Option<Uuid>,
) -> Result<Vec<ResourceExposure>, kubeify_core::Error> {
    let releases = db::current_releases(&state.pool, environment, None).await?;
    let mut digests: BTreeSet<String> = BTreeSet::new();
    let mut per: Vec<(db::CurrentRelease, Vec<String>)> = Vec::new();
    for r in releases {
        if is_kubernetes(&r.config) {
            continue;
        }
        let target = Target::Resource {
            org_id: OrgId::from_uuid(r.org_id),
            project_id: ProjectId::from_uuid(r.project_id),
            environment_id: EnvironmentId::from_uuid(r.environment_id),
            resource_id: ResourceId::from_uuid(r.resource_id),
        };
        if authz::authorize(actor, Permission::ResourceRead, &target).is_err() {
            continue;
        }
        let ds: Vec<String> = release_images(r.image_digest.as_deref(), &r.config)
            .into_iter()
            .map(|i| i.digest)
            .collect();
        digests.extend(ds.iter().cloned());
        per.push((r, ds));
    }
    let list: Vec<String> = digests.into_iter().collect();
    let scans: BTreeMap<String, db::Scan> = db::scans(&state.pool, &list)
        .await?
        .into_iter()
        .map(|s| (s.image_digest.clone(), s))
        .collect();
    let mut out = Vec::new();
    for (r, ds) in per {
        let mut fixable = Counts::default();
        for d in ds {
            if let Some(s) = scans.get(&d).filter(|s| s.scanned_at.is_some()) {
                fixable.critical += u32::try_from(s.fixable_critical).unwrap_or(0);
                fixable.high += u32::try_from(s.fixable_high).unwrap_or(0);
            }
        }
        if fixable.critical_high() > 0 {
            out.push(ResourceExposure {
                resource_id: r.resource_id,
                org_id: r.org_id,
                project_id: r.project_id,
                environment_id: r.environment_id,
                server_id: r.server_id,
                fixable,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::vulnscan::{Finding, Severity};

    const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn images_of_a_release() {
        assert_eq!(digest_of(&format!("ghcr.io/a/b@{D1}")).as_deref(), Some(D1));
        assert_eq!(digest_of("ghcr.io/a/b:1.2"), None);
        assert_eq!(digest_of("x@sha256:ABC"), None);
        let config = json!({"compose": {"services": [
            {"name": "web", "image": format!("reg/web@{D2}")},
            {"name": "redis", "image": "redis:7"},
            {"name": "same", "image": format!("reg/app@{D1}")},
        ]}});
        let imgs = release_images(Some(&format!("reg/app@{D1}")), &config);
        let got: Vec<(&str, &str)> = imgs
            .iter()
            .map(|i| (i.component.as_str(), i.digest.as_str()))
            .collect();
        assert_eq!(got, [("", D1), ("web", D2), ("same", D1)]);
        assert!(release_images(None, &json!({})).is_empty());
        assert!(is_kubernetes(&json!({"kubernetes": {"overrides": []}})));
        assert!(!is_kubernetes(&json!({})));
    }

    #[test]
    fn fingerprint_follows_fixable_critical_and_high() {
        let f = |id: &str, sev, fixed: bool| Finding {
            id: id.into(),
            severity: sev,
            package: "p".into(),
            installed: "1".into(),
            fixed: fixed.then(|| "2".into()),
            source: "os".into(),
            title: None,
            url: None,
        };
        let mut s = Summary {
            fixable: Counts {
                critical: 1,
                high: 1,
                ..Counts::default()
            },
            findings: vec![
                f("CVE-2", Severity::High, true),
                f("CVE-1", Severity::Critical, true),
                f("CVE-3", Severity::Critical, false),
                f("CVE-4", Severity::Medium, true),
            ],
            ..Summary::default()
        };
        assert_eq!(actionable_fingerprint(&s), "1:1:CVE-1,CVE-2");
        s.findings.swap(0, 1);
        assert_eq!(actionable_fingerprint(&s), "1:1:CVE-1,CVE-2");
        s.findings.push(f("CVE-5", Severity::High, true));
        s.fixable.high = 2;
        assert_ne!(actionable_fingerprint(&s), "1:1:CVE-1,CVE-2");
    }
}
