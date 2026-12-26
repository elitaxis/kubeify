//! Image vulnerability scanning (decisions n71, n72).
//!
//! ```text
//!  request   after a successful deploy (`after_deploy`), on schedule (every
//!            running image older than the policy's interval), or from the
//!            API → image_scan_targets (digest × server).requested_at; each
//!            new request (or one under another reference) is a new
//!            generation
//!  scan      leader, every minute: per server with requests, one batch at a
//!            time. A batch's members (digest, reference, generation) are
//!            stored when it is claimed: a new leader resumes the same
//!            command (its ID is the command's key) with the same members,
//!            and an outcome clears only the generation it claimed.
//!            Agent ImageScan (pinned Trivy, offline scan, database
//!            refreshed daily): the platform image the server's containers
//!            use, exported alone → results per platform image
//!            (`image_vuln_scans`, keyed by its manifest digest or image ID)
//!  announce  fixable critical/high vulnerabilities that were not announced
//!            for that platform image → `vulnerability.found` on every
//!            resource whose current release runs it (with its own
//!            reference)
//!  remediate every five minutes: high/critical findings (fixable or not)
//!            of running releases enabled by the GitHub installation's
//!            remediation policy → a pull request or
//!            issue there (`github::remediation_delivery`)
//!  retain    images no current release runs are deleted 30 days after
//!            their last scan, with results nothing points at
//! ```
//!
//! `deploy.auto_image_scans=false` (test harnesses) keeps only the API's
//! requests: nothing is requested after deploys or on schedule.
//!
//! Docker mode only: Kubernetes-mode images live in the cluster's
//! container runtime, not in a Docker Engine the agent can save from.
//! A server that cannot scan (agent without `image_scan_platform`: "needs a
//! newer agent"; no database, no disk) gives `unavailable` — never a deploy
//! failure.

use std::collections::{BTreeSet, HashSet};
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
/// How often stored findings are reported to opted-in GitHub repositories.
const REMEDIATE_EVERY: Duration = Duration::from_secs(5 * 60);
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

/// The pinned images of a release: its compose services', else its main
/// image (a compose release's main image is its first service's).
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
    let services = config["compose"]["services"]
        .as_array()
        .filter(|s| !s.is_empty());
    if services.is_none()
        && let Some(r) = image_digest
    {
        push("", r);
    }
    for s in services.into_iter().flatten() {
        if let (Some(name), Some(image)) = (s["name"].as_str(), s["image"].as_str()) {
            push(name, image);
        }
    }
    out
}

/// Asks for scans of a release that just succeeded (Docker mode; skipped
/// when scanning is off, or automatic scans are off in the configuration:
/// `deploy.auto_image_scans`). Runs in the background: never delays or
/// fails the deploy.
pub fn after_deploy(state: &AppState, deployment: kubeify_core::DeploymentId) {
    if !state.config.deploy.auto_image_scans {
        return;
    }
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
            "Vulnerability scanning is off for this Kubeify.".into(),
        ));
    }
    let releases = db::current_releases(&state.pool, None, Some(resource)).await?;
    let Some(r) = releases.first() else {
        return Err(kubeify_core::Error::PreconditionFailed(
            "Deploy this resource before scanning it.".into(),
        ));
    };
    if is_kubernetes(&r.config) {
        return Err(kubeify_core::Error::PreconditionFailed(
            "Kubeify doesn’t scan images deployed to Kubernetes.".into(),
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
    let mut last_remediation: Option<tokio::time::Instant> = None;
    let mut remediation: Option<JoinHandle<()>> = None;
    loop {
        let enabled = db::policy(&state.pool).await.map(|p| p.enabled);
        if let Ok(true) = enabled {
            if last_schedule.is_none_or(|t| t.elapsed() >= SCHEDULE_EVERY) {
                last_schedule = Some(tokio::time::Instant::now());
                if let Err(e) = schedule(&state).await {
                    tracing::warn!(error = %e, "vulnerability scans: scheduling failed");
                }
            }
            // On its own task, one at a time: GitHub never delays scans.
            if last_remediation.is_none_or(|t| t.elapsed() >= REMEDIATE_EVERY)
                && remediation.as_ref().is_none_or(JoinHandle::is_finished)
            {
                last_remediation = Some(tokio::time::Instant::now());
                let state = state.clone();
                let lost = leadership.clone();
                remediation = Some(tokio::spawn(async move {
                    tokio::select! {
                        () = crate::github::remediation_delivery::run(&state) => {}
                        () = lost.lost() => {}
                    }
                }));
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

/// Requests rescans of running images older than the interval (unless
/// automatic scans are off: `deploy.auto_image_scans`) and drops scans of
/// images nothing runs any more.
async fn schedule(state: &AppState) -> Result<(), kubeify_core::Error> {
    let policy = db::policy(&state.pool).await?;
    let before =
        OffsetDateTime::now_utc() - time::Duration::hours(i64::from(policy.interval_hours));
    let auto = state.config.deploy.auto_image_scans;
    let mut current: BTreeSet<(String, Uuid)> = BTreeSet::new();
    for r in db::current_releases(&state.pool, None, None).await? {
        if is_kubernetes(&r.config) {
            continue;
        }
        for img in release_images(r.image_digest.as_deref(), &r.config) {
            if auto {
                db::request(
                    &state.pool,
                    &img.digest,
                    &img.reference,
                    r.server_id,
                    Some(before),
                )
                .await?;
            }
            current.insert((img.digest, r.server_id));
        }
    }
    let current: Vec<(String, Uuid)> = current.into_iter().collect();
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let gone = db::delete_stale(
        &mut conn,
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

/// Why a server does not scan now (`reason`, message), if it does not.
fn not_scanning(
    capable: bool,
    verified: bool,
    online: bool,
) -> Option<(&'static str, &'static str)> {
    if !online {
        return Some(("server_offline", "The server is offline."));
    }
    if !capable || !verified {
        return Some((
            "agent_outdated",
            "Scanning needs a newer Kubeify agent on this server. Update the agent.",
        ));
    }
    None
}

/// Scans the requested images of one server, a batch at a time.
async fn scan_server(state: &AppState, server: Uuid) -> Result<(), kubeify_core::Error> {
    let sid = ServerId::from_uuid(server);
    let capable = kubeify_db::servers::with_capability(&state.pool, vulnscan::CAPABILITY)
        .await?
        .contains(&sid);
    // Agents from before the platform check report results that cannot be
    // keyed by the platform image they scanned.
    let verified = kubeify_db::servers::with_capability(&state.pool, vulnscan::VERIFIED_CAPABILITY)
        .await?
        .contains(&sid);
    let host = kubeify_db::servers::get_server(&state.pool, sid).await?;
    let online = host
        .as_ref()
        .is_some_and(|s| s.removed_at.is_none() && s.status.as_str() == "online");
    let arch = host.map(|s| s.arch).unwrap_or_default();
    for _ in 0..64 {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let Some(batch) = db::claim_batch(&mut conn, server, BATCH).await? else {
            return Ok(());
        };
        drop(conn);
        if let Some((reason, why)) = not_scanning(capable, verified, online) {
            for w in &batch.items {
                let o = Stored::problem("unavailable", Some(reason), why);
                store(state, server, batch.id, w, &o, None).await?;
            }
            db::end_batch(&state.pool, batch.id).await?;
            continue;
        }
        let Some(hub) = state.agents.clone() else {
            return Ok(());
        };
        let platform = vulnscan::docker_platform(&arch).unwrap_or_default();
        let cmd = AgentCommand::ImageScan(Box::new(pb::ImageScan {
            images: batch.items.iter().map(|w| w.image_ref.clone()).collect(),
            scanner_image: vulnscan::TRIVY_IMAGE.to_owned(),
            db_max_age_seconds: u32::try_from(DB_MAX_AGE.as_secs()).unwrap_or(u32::MAX),
            top_findings: u32::try_from(vulnscan::TOP_FINDINGS).unwrap_or(50),
            cpu_millis: 1000,
            memory_mib: 2048,
            platform: platform.to_owned(),
            // Twice the image's size plus 1 GiB (the agent's default).
            export_max_bytes: 0,
        }));
        // The batch's ID: a new leader resuming the same batch gets the
        // command (and result) of the first; another batch never does.
        let opts = DispatchOptions {
            deliver_within: Duration::from_secs(60),
            timeout: Some(Duration::from_secs(3 * 3600)),
            idempotency_key: Some(batch_key(batch.id)),
            requested_by: "vulnerability_scans".into(),
        };
        let outcome = hub.run(sid, &cmd, &opts).await;
        let result = match outcome {
            Ok(o) => match o.output {
                Some(CommandOutput::ImageScan(r)) => Ok(*r),
                _ => Err(o.error_message.unwrap_or_else(|| {
                    format!("The scan ended with this result: {}", o.state.as_str())
                })),
            },
            Err(e) => Err(format!("Kubeify couldn’t reach the server. Details: {e}")),
        };
        match result {
            Err(msg) => {
                for w in &batch.items {
                    let o = Stored::problem("failed", None, &msg);
                    store(state, server, batch.id, w, &o, None).await?;
                }
            }
            Ok(r) => {
                let db_updated = time::OffsetDateTime::parse(
                    &r.db_updated_at,
                    &time::format_description::well_known::Rfc3339,
                )
                .ok();
                let meta = (r.scanner_version.as_str(), db_updated);
                for w in &batch.items {
                    // The member as claimed: the reference the command named.
                    let rep = r.reports.iter().find(|x| x.image == w.image_ref);
                    match rep.map(|x| scanned(x, platform)) {
                        Some(Ok((x, s))) => {
                            store_ok(state, server, batch.id, w, x, &s, meta).await?;
                        }
                        Some(Err((st, msg))) => {
                            let o = Stored::problem(st, None, &msg);
                            store(state, server, batch.id, w, &o, Some(meta)).await?;
                        }
                        None => {
                            let o = Stored::problem(
                                "failed",
                                None,
                                "The server didn’t report this image.",
                            );
                            store(state, server, batch.id, w, &o, Some(meta)).await?;
                        }
                    }
                }
            }
        }
        db::end_batch(&state.pool, batch.id).await?;
    }
    Ok(())
}

/// The agent command key of a scan batch.
#[must_use]
pub fn batch_key(batch: Uuid) -> String {
    format!("vulnscan:{batch}")
}

/// A report's summary when it is `ok` and names the platform image it
/// scanned (the results' key) of the expected platform; else the state
/// and message to store.
fn scanned<'a>(
    x: &'a pb::ImageScanReport,
    platform: &str,
) -> Result<(&'a pb::ImageScanReport, Summary), (&'static str, String)> {
    match x.status.as_str() {
        "ok" => {}
        "unavailable" => return Err(("unavailable", x.error.clone())),
        _ => return Err(("failed", x.error.clone())),
    }
    let sha = |v: &str| {
        v.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    };
    if !sha(&x.platform_digest)
        || !matches!(x.platform_digest_kind.as_str(), "manifest" | "image_id")
        || !x.image_id.starts_with("sha256:")
    {
        return Err((
            "failed",
            "The server didn’t say which platform image it scanned.".to_owned(),
        ));
    }
    let base = |p: &str| p.split('/').take(2).collect::<Vec<_>>().join("/");
    if !platform.is_empty() && base(&x.platform) != base(platform) {
        return Err((
            "failed",
            format!(
                "The server scanned an image for {} instead of {platform}.",
                x.platform
            ),
        ));
    }
    serde_json::from_str::<Summary>(&x.summary_json)
        .map(|s| (x, s))
        .map_err(|e| {
            (
                "failed",
                format!("Kubeify couldn’t read the scan summary. Details: {e}"),
            )
        })
}

/// An outcome to store.
struct Stored<'a> {
    state: &'a str,
    reason: Option<&'a str>,
    error: Option<&'a str>,
    /// `ok`: the summary and the report naming the platform image.
    found: Option<(&'a Summary, &'a pb::ImageScanReport)>,
}

impl<'a> Stored<'a> {
    fn problem(state: &'a str, reason: Option<&'a str>, error: &'a str) -> Self {
        Self {
            state,
            reason,
            error: Some(error),
            found: None,
        }
    }
}

/// Stores an `ok` scan of `w` (report `x`, summary `s`, scanner version
/// and database build time `meta`) and announces its findings, only when
/// its results were stored: a result made with an older vulnerability
/// database than the stored one is ignored (Sol R4 L6), neither replacing
/// the summary nor clearing anything. The image is linked to the stored
/// results either way, so resources that run it hear of the stored
/// results' findings (Sol R5: a server that scans an image another server
/// scanned first with a newer database; each resource is told once).
/// Returns whether it was stored.
///
/// # Errors
///
/// Database errors.
pub async fn store_ok(
    state: &AppState,
    server: Uuid,
    batch: Uuid,
    w: &db::Wanted,
    x: &pb::ImageScanReport,
    s: &Summary,
    meta: (&str, Option<OffsetDateTime>),
) -> Result<bool, kubeify_core::Error> {
    let o = Stored {
        state: "ok",
        reason: None,
        error: None,
        found: Some((s, x)),
    };
    let accepted = store(state, server, batch, w, &o, Some(meta)).await?;
    if accepted {
        announce(state, &x.platform_digest, s).await;
    } else {
        tracing::info!(
            scan_key = %x.platform_digest,
            %server,
            "Kubeify kept the earlier results because this scan used an older vulnerability database."
        );
        announce_stored(state, &x.platform_digest).await;
    }
    Ok(accepted)
}

/// Announces the stored results of `scan_key` to the resources that run
/// it and were not told yet (never clears anything: the stored results
/// did that when they were stored).
async fn announce_stored(state: &AppState, scan_key: &str) {
    let stored = match db::stored_summary(&state.pool, scan_key).await {
        Ok(Some(v)) => serde_json::from_value::<Summary>(v),
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(error = %e, scan_key, "cannot read the stored scan results");
            return;
        }
    };
    match stored {
        Ok(s) if s.fixable.critical_high() > 0 => announce(state, scan_key, &s).await,
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, scan_key, "unreadable stored scan summary"),
    }
}

async fn store(
    state: &AppState,
    server: Uuid,
    batch: Uuid,
    w: &db::Wanted,
    o: &Stored<'_>,
    meta: Option<(&str, Option<OffsetDateTime>)>,
) -> Result<bool, kubeify_core::Error> {
    let n = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
    let summary_v = o.found.and_then(|(s, _)| serde_json::to_value(s).ok());
    let found = match (o.found, &summary_v) {
        (Some((s, x)), Some(v)) => Some(db::Found {
            scan_key: &x.platform_digest,
            key_kind: &x.platform_digest_kind,
            platform: &x.platform,
            image_id: &x.image_id,
            critical: n(s.counts.critical),
            high: n(s.counts.high),
            fixable_critical: n(s.fixable.critical),
            fixable_high: n(s.fixable.high),
            summary: v,
        }),
        _ => None,
    };
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    db::put_outcome(
        &mut conn,
        server,
        batch,
        w,
        &db::Outcome {
            state: o.state,
            reason: o.reason,
            error: o.error,
            scanner_version: meta.map(|m| m.0).filter(|v| !v.is_empty()),
            db_updated_at: meta.and_then(|m| m.1),
            found,
        },
    )
    .await
    .map_err(Into::into)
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

/// `vulnerability.found` on each resource whose current release runs the
/// platform image `scan_key` (its image's latest scan on its server found
/// it), once per resource and new set of fixable critical/high
/// vulnerabilities: a resource on a server that runs the platform image
/// later (its own scan finds the same results) hears of them too (Sol R3
/// F2). Each resource's entry names the image as that resource references
/// it (the same digest can be pulled through another org's private
/// repository name).
pub async fn announce(state: &AppState, scan_key: &str, s: &Summary) {
    let actionable = s.fixable.critical_high();
    if actionable == 0 {
        if let Err(e) = db::clear_announcements(&state.pool, scan_key).await {
            tracing::warn!(error = %e, scan_key, "cannot reset vulnerability announcements");
        }
        return;
    }
    let fp = actionable_fingerprint(s);
    let Ok(runs) = db::targets_of(&state.pool, scan_key).await else {
        return;
    };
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
    for r in releases.iter().filter(|r| !is_kubernetes(&r.config)) {
        let Some(img) = release_images(r.image_digest.as_deref(), &r.config)
            .into_iter()
            .find(|i| runs.contains(&(i.digest.clone(), r.server_id)))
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
            "image": img.reference,
            "image_digest": img.digest,
            "platform_digest": scan_key,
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
            // Claimed with the notification: told once, or again after a
            // failure here.
            if !db::claim_announcement(&mut *tx, r.resource_id, scan_key, &fp).await? {
                return Ok(());
            }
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

/// Every resource of `org` (optionally of one environment) the actor may
/// read (`resource:read`) whose current release has fixable critical or
/// high vulnerabilities. Counts per org or per server are sums over this
/// list. For an attention indicator: one org-scoped query that returns
/// only the counts.
///
/// # Errors
///
/// Database errors.
pub async fn fixable_critical_high(
    state: &AppState,
    actor: &Actor,
    org: OrgId,
    environment: Option<Uuid>,
) -> Result<Vec<ResourceExposure>, kubeify_core::Error> {
    let rows = db::exposures(&state.pool, org.as_uuid(), environment).await?;
    let count = |v: i64| u32::try_from(v.max(0)).unwrap_or(u32::MAX);
    Ok(rows
        .into_iter()
        .filter(|r| {
            let target = Target::Resource {
                org_id: org,
                project_id: ProjectId::from_uuid(r.project_id),
                environment_id: EnvironmentId::from_uuid(r.environment_id),
                resource_id: ResourceId::from_uuid(r.resource_id),
            };
            authz::authorize(actor, Permission::ResourceRead, &target).is_ok()
        })
        .map(|r| ResourceExposure {
            resource_id: r.resource_id,
            org_id: org.as_uuid(),
            project_id: r.project_id,
            environment_id: r.environment_id,
            server_id: r.server_id,
            fixable: Counts {
                critical: count(r.fixable_critical),
                high: count(r.fixable_high),
                ..Counts::default()
            },
        })
        .collect())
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
        // A compose release's main image is its first service's: its
        // services are its images.
        let imgs = release_images(Some(&format!("reg/web@{D2}")), &config);
        let got: Vec<(&str, &str)> = imgs
            .iter()
            .map(|i| (i.component.as_str(), i.digest.as_str()))
            .collect();
        assert_eq!(got, [("web", D2), ("same", D1)]);
        let single = release_images(Some(&format!("reg/app@{D1}")), &json!({}));
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].component, "");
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
