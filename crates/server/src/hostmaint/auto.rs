//! Automatic security updates (decision n70).
//!
//! ```text
//!  policy    instance-wide, overridden per cluster, then per server (each
//!            field inherits when unset); off by default
//!  when      the leader, every minute: a server whose policy is on, whose
//!            maintenance window is open now, with no run active, and whose
//!            last detection lists security updates
//!  what      detect again (fresh package lists), then a run of security
//!            packages only: OS, kernel (staged: never a reboot), WireGuard
//!            tools, Tailscale; Docker and containerd only when the policy
//!            also opts into them (their update is a planned outage)
//!  once      a set of packages is tried once: a run that failed, was
//!            rolled back or cancelled is not repeated for the same set
//!  record    `host_update.auto_request` (system audit) and
//!            `update.automatic` (notification); the run itself ends with
//!            `update.succeeded` / `update.failed` like any other
//! ```
//!
//! A server without a maintenance window (its own or its cluster's) never
//! updates automatically.
//!
//! A queued run is checked again when it is dispatched and once more by the
//! worker right before its first host change ([`revalidate`]): if the
//! policy was turned off, Docker was taken out of it, a package is no
//! longer a security update, the window closed or the agent cannot run a
//! guarded update, the run is cancelled with the reason ([`invalidate`],
//! audited as `host_update.invalidated`) instead of going ahead. What that
//! last check decided goes into the agent command ([`Decision`]: refuse a
//! runtime change, begin no write after the window's end). A run that
//! started changing the host is never interrupted (n31 (6)).
//!
//! Only servers whose agent advertises
//! [`kubeify_core::hostmaint::GUARDED_APPLY_CAPABILITY`] update
//! automatically: an older agent would ignore the refusal and the deadline.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

use kubeify_core::ServerId;
use kubeify_core::hostmaint::Component;
use kubeify_db::hostmaint::{self as db, Override, Policy};
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::items::{ItemAction, ScanReport, UpdateItemView};
use super::plan::{self, DrainPlan, Pick, RunItem};
use super::run::{Step, update_steps};
use super::{effective_windows, membership, scan, weekly, window};
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// Where an effective setting comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PolicySource)]
pub enum Source {
    /// The server's own override.
    Server,
    /// Its cluster's override.
    Cluster,
    /// The instance policy.
    Instance,
}

/// The automatic security updates setting that applies to a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = EffectiveAutoSecurity)]
pub struct Effective {
    /// Security updates install automatically in maintenance windows.
    pub enabled: bool,
    /// Docker and containerd updates are included (a planned outage).
    pub include_docker: bool,
    /// Where `enabled` comes from.
    pub source: Source,
}

/// Resolves server → cluster → instance, field by field.
#[must_use]
pub fn effective(policy: &Policy, server: Override, cluster: Override) -> Effective {
    let (enabled, source) = match (server.auto_security_updates, cluster.auto_security_updates) {
        (Some(v), _) => (v, Source::Server),
        (None, Some(v)) => (v, Source::Cluster),
        (None, None) => (policy.auto_security_updates, Source::Instance),
    };
    let include_docker = server
        .auto_security_include_docker
        .or(cluster.auto_security_include_docker)
        .unwrap_or(policy.auto_security_include_docker);
    Effective {
        enabled,
        include_docker,
        source,
    }
}

/// The effective setting of one server.
///
/// # Errors
///
/// Database errors.
pub async fn effective_for(
    state: &AppState,
    server: Uuid,
    cluster: Option<Uuid>,
) -> Result<Effective, kubeify_core::Error> {
    let policy = db::policy(&state.pool).await?;
    let s = db::policy_override(&state.pool, Some(server), None).await?;
    let c = match cluster {
        Some(c) => db::policy_override(&state.pool, None, Some(c)).await?,
        None => Override::default(),
    };
    Ok(effective(&policy, s, c))
}

/// Components automatic updates may touch without a planned outage.
const QUIET: [Component; 4] = [
    Component::Os,
    Component::Kernel,
    Component::Wireguard,
    Component::Tailscale,
];

/// What an automatic run updates: per item, its security packages (Docker
/// and containerd, when included, in full: Docker's repository does not
/// mark security releases). Empty: nothing to do.
#[must_use]
pub fn select(list: &[UpdateItemView], include_docker: bool) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for item in list {
        if item.action != ItemAction::Update {
            continue;
        }
        let Some(c) = Component::parse(&item.component) else {
            continue;
        };
        let packages: Vec<String> = if QUIET.contains(&c) {
            item.packages
                .iter()
                .filter(|p| p.security)
                .map(|p| p.name.clone())
                .collect()
        } else if include_docker && matches!(c, Component::Docker | Component::Containerd) {
            item.packages.iter().map(|p| p.name.clone()).collect()
        } else {
            Vec::new()
        };
        if !packages.is_empty() {
            out.push((item.component.clone(), packages));
        }
    }
    out
}

/// A stable fingerprint of a selection with its target versions.
#[must_use]
pub fn fingerprint(list: &[UpdateItemView], selection: &[(String, Vec<String>)]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (component, names) in selection {
        let Some(item) = list.iter().find(|i| &i.component == component) else {
            continue;
        };
        for p in item.packages.iter().filter(|p| names.contains(&p.name)) {
            parts.push(format!("{component}:{}={}", p.name, p.latest));
        }
    }
    parts.sort();
    parts.join(";")
}

/// The state an automatic run waits in (Sol R3 B4): the previous release's
/// host-maintenance leader starts only `scheduled` and `queued` runs (as
/// `host_update.run` jobs an older worker may claim), so it never starts
/// one of these. Shown as `queued` by the API.
pub const QUEUED_GUARDED: &str = "queued_guarded";

/// A run state as the API shows it (`queued_guarded` is `queued`).
#[must_use]
pub fn shown_state(state: String) -> String {
    if state == QUEUED_GUARDED {
        "queued".into()
    } else {
        state
    }
}

/// Security updates a stored report lists (cheap check before planning).
#[must_use]
pub fn pending_security(report: &ScanReport) -> u32 {
    u32::try_from(report.packages.iter().filter(|p| p.security).count()).unwrap_or(u32::MAX)
}

/// Servers whose agent runs guarded updates
/// ([`kubeify_core::hostmaint::GUARDED_APPLY_CAPABILITY`]: it honours the
/// runtime refusal, the runtime drain and the write deadline).
///
/// # Errors
///
/// Database errors.
pub async fn guarded_agents(state: &AppState) -> Result<HashSet<Uuid>, kubeify_core::Error> {
    Ok(kubeify_db::servers::with_capability(
        &state.pool,
        kubeify_core::hostmaint::GUARDED_APPLY_CAPABILITY,
    )
    .await?
    .into_iter()
    .map(|s| s.as_uuid())
    .collect())
}

fn in_flight() -> &'static Mutex<HashSet<Uuid>> {
    static S: std::sync::OnceLock<Mutex<HashSet<Uuid>>> = std::sync::OnceLock::new();
    S.get_or_init(Mutex::default)
}

/// Starts automatic runs on servers whose window is open now.
pub async fn tick(state: &AppState, now: OffsetDateTime) {
    let Ok(policy) = db::policy(&state.pool).await else {
        return;
    };
    let Ok(overrides) = db::policy_overrides(&state.pool).await else {
        return;
    };
    let mut by_server: HashMap<Uuid, Override> = HashMap::new();
    let mut by_cluster: HashMap<Uuid, Override> = HashMap::new();
    for (s, c, o) in overrides {
        if let Some(s) = s {
            by_server.insert(s, o);
        }
        if let Some(c) = c {
            by_cluster.insert(c, o);
        }
    }
    // Nothing can be on: no work.
    if !policy.auto_security_updates
        && !by_server
            .values()
            .chain(by_cluster.values())
            .any(|o| o.auto_security_updates == Some(true))
    {
        return;
    }
    let Ok(scans) = db::all_scans(&state.pool).await else {
        return;
    };
    // An older agent would drop the safeguards: its server waits (the
    // Updates tab says to update the agent).
    let Ok(guarded) = guarded_agents(state).await else {
        return;
    };
    for (server, report) in scans {
        if !guarded.contains(&server) {
            continue;
        }
        let report: ScanReport = serde_json::from_value(report).unwrap_or_default();
        if report.packages.is_empty() {
            continue;
        }
        let Ok(m) = membership(state, ServerId::from_uuid(server)).await else {
            continue;
        };
        let e = effective(
            &policy,
            by_server.get(&server).copied().unwrap_or_default(),
            m.cluster_id
                .and_then(|c| by_cluster.get(&c).copied())
                .unwrap_or_default(),
        );
        if !e.enabled {
            continue;
        }
        let docker_pending = e.include_docker
            && report.packages.iter().any(|p| {
                matches!(
                    kubeify_core::hostmaint::packages::classify(&p.name),
                    Component::Docker | Component::Containerd
                )
            });
        if pending_security(&report) == 0 && !docker_pending {
            continue;
        }
        if !matches!(db::active_run(&state.pool, server).await, Ok(None)) {
            continue;
        }
        let Ok((stored, _)) = effective_windows(state, server, m.cluster_id).await else {
            continue;
        };
        let Some((start, end)) = window::open_at(&weekly(&stored), now) else {
            continue;
        };
        if !in_flight()
            .lock()
            .map(|mut f| f.insert(server))
            .unwrap_or(false)
        {
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = start_run(&state, server, e.include_docker, start, end).await {
                tracing::info!(server = %server, error = %e, "automatic security update not started");
            }
            if let Ok(mut f) = in_flight().lock() {
                f.remove(&server);
            }
        });
    }
}

/// Detects again and, when security updates remain that were not tried
/// for the same set, queues a security-only run in the open window.
async fn start_run(
    state: &AppState,
    server: Uuid,
    include_docker: bool,
    window_start: OffsetDateTime,
    window_end: OffsetDateTime,
) -> Result<(), kubeify_core::Error> {
    let Some(s) = kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(server))
        .await?
        .filter(|s| s.removed_at.is_none())
    else {
        return Ok(());
    };
    let report = scan::detect(state, &s, true, "host_maintenance:auto").await?;
    let list = scan::items_for(state, &s, &report).await?;
    let selection = select(&list, include_docker);
    if selection.is_empty() {
        return Ok(());
    }
    let fp = fingerprint(&list, &selection);
    if let Some((last, _)) = db::auto_update(&state.pool, server).await?
        && last == fp
    {
        // Tried for exactly this set (failed, rolled back, cancelled or
        // still listed after succeeding): a person decides now.
        return Ok(());
    }
    let m = membership(state, s.id).await?;
    let picks: Vec<Pick<'_>> = selection
        .iter()
        .filter_map(|(component, names)| {
            let item = list.iter().find(|i| &i.component == component)?;
            Some(Pick {
                item,
                only: Some(names.iter().cloned().collect::<BTreeSet<String>>()),
            })
        })
        .collect();
    let (items, mut drain) = plan::build(state, &s, &m, &picks).await?;
    drain.automatic = true;
    drain.confirm_required = false;
    drain.notes.insert(
        0,
        "Only security updates will be installed automatically. The server won’t restart automatically."
            .into(),
    );
    let steps = update_steps(&items);
    let security: usize = selection.iter().map(|(_, p)| p.len()).sum();
    let id = Uuid::now_v7();
    let items_v = serde_json::to_value(&items).map_err(kubeify_core::Error::internal)?;
    let plan_v = serde_json::to_value(&drain).map_err(kubeify_core::Error::internal)?;
    let steps_v = serde_json::to_value(&steps).map_err(kubeify_core::Error::internal)?;
    let meta = json!({
        "run_id": id,
        "automatic": true,
        "security_updates": security,
        "restarts_docker": drain.restarts_docker,
        "items": items.iter().map(|i| json!({
            "component": i.component,
            "packages": i.packages.iter().map(|p| format!("{} {} → {}", p.name, p.from, p.to)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "affected_resources": drain.stop_order.iter().map(|r| &r.slug).collect::<Vec<_>>(),
        "window_start": window_start.unix_timestamp(),
    });
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let inserted = db::insert_run(
        &mut tx,
        &db::NewRun {
            id,
            server_id: server,
            group_key: &m.group_key,
            kind: "update",
            items: &items_v,
            plan: &plan_v,
            timing: "window",
            state: QUEUED_GUARDED,
            window_start: Some(window_start),
            window_end: Some(window_end),
            steps: &steps_v,
            requested_by: None,
        },
    )
    .await?;
    if !inserted {
        // Someone started a run meanwhile.
        return Ok(());
    }
    db::set_auto_update(&mut *tx, server, &fp, id).await?;
    record_system(
        &mut tx,
        AuditEntry::new(
            "host_update.auto_request",
            AuditTarget::instance("server", Some(server.to_string()), s.name.clone()),
        )
        .metadata(meta.clone()),
    )
    .await?;
    if let Some(ev) = crate::notify::sources::host("update.automatic", server, &s.name, &meta) {
        crate::notify::emit(&mut tx, ev).await?;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    super::scheduler::wake();
    Ok(())
}

// ------------------------------------------------------------ revalidation

/// Why an automatic run's items no longer match the policy that applies to
/// its server now (`None`: they still do). `report` is the server's latest
/// detection: every OS, kernel, WireGuard or Tailscale package must still
/// be listed there as a security update.
#[must_use]
pub fn mismatch(items: &[RunItem], e: Effective, report: &ScanReport) -> Option<String> {
    if !e.enabled {
        return Some("Automatic security updates are off for this server".into());
    }
    let runtime = |c: Component| matches!(c, Component::Docker | Component::Containerd);
    for item in items {
        let Some(c) = Component::parse(&item.component) else {
            return Some(format!("{} is never updated automatically", item.label));
        };
        if runtime(c) {
            if !e.include_docker {
                return Some(
                    "Docker and containerd are no longer included in automatic updates".into(),
                );
            }
            continue;
        }
        if !QUIET.contains(&c) {
            return Some(format!("{} is never updated automatically", item.label));
        }
        for p in &item.packages {
            if runtime(kubeify_core::hostmaint::packages::classify(&p.name)) && !e.include_docker {
                return Some(format!(
                    "{} is part of Docker or the software that runs apps, which automatic updates no longer include",
                    p.name
                ));
            }
            if !report
                .packages
                .iter()
                .any(|s| s.name == p.name && s.security)
            {
                return Some(format!(
                    "{} is no longer listed as a security update",
                    p.name
                ));
            }
        }
    }
    None
}

/// Whether `run` was started by the automatic security updates policy.
#[must_use]
pub fn is_automatic(run: &db::Run) -> bool {
    serde_json::from_value::<DrainPlan>(run.plan.clone()).is_ok_and(|p| p.automatic)
}

/// What the latest check decided for a run about to change the host; it
/// goes into the agent command, never an earlier capture (Sol R2 #2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Decision {
    /// The agent refuses a package transaction that changes the Docker
    /// Engine or container runtime (an automatic run without the Docker
    /// opt-in).
    pub refuse_runtime: bool,
    /// The agent begins no write after this (a window run: the open
    /// window's end; `None`: a run started by hand outside a window).
    pub write_deadline: Option<OffsetDateTime>,
}

/// The outcome of [`revalidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revalidation {
    /// Must not go ahead: `(code, reason)`.
    Stop(&'static str, String),
    /// May go ahead, as decided.
    Go(Decision),
}

/// A waiting run (or one about to change the host) checked again. Window
/// runs need their window open now (an automatic run: the very window it
/// was planned for); automatic runs need an agent that runs guarded
/// updates and the policy that applies now to still select every item and
/// package.
///
/// # Errors
///
/// Database errors.
pub async fn revalidate(
    state: &AppState,
    run: &db::Run,
    now: OffsetDateTime,
) -> Result<Revalidation, kubeify_core::Error> {
    let automatic = is_automatic(run);
    let mut d = Decision::default();
    if run.timing != "window" && !automatic {
        return Ok(Revalidation::Go(d));
    }
    let m = membership(state, ServerId::from_uuid(run.server_id)).await?;
    if run.timing == "window" {
        let (stored, _) = effective_windows(state, run.server_id, m.cluster_id).await?;
        let open = window::open_at(&weekly(&stored), now);
        let same = match (open, run.window_start) {
            (None, _) => false,
            (Some((start, _)), Some(planned)) if automatic => start == planned,
            (Some(_), _) => true,
        };
        if !same {
            return Ok(Revalidation::Stop(
                "window_closed",
                "The maintenance window ended before the update started. Nothing changed.".into(),
            ));
        }
        d.write_deadline = open.map(|(_, end)| end);
    }
    if automatic {
        if !guarded_agents(state).await?.contains(&run.server_id) {
            return Ok(Revalidation::Stop(
                "agent_outdated",
                "Kubeify cancelled the automatic update without making changes. Update the Kubeify agent on this server first.".into(),
            ));
        }
        let e = effective_for(state, run.server_id, m.cluster_id).await?;
        let items: Vec<RunItem> = serde_json::from_value(run.items.clone()).unwrap_or_default();
        let report: ScanReport = db::scan(&state.pool, run.server_id)
            .await?
            .and_then(|s| serde_json::from_value(s.report).ok())
            .unwrap_or_default();
        if let Some(why) = mismatch(&items, e, &report) {
            return Ok(Revalidation::Stop(
                "policy_changed",
                format!("{why}. Kubeify cancelled the automatic update without making changes."),
            ));
        }
        d.refuse_runtime = !e.include_docker;
    }
    Ok(Revalidation::Go(d))
}

/// Cancels a run that no longer matches ([`revalidate`]) before it changed
/// anything: its remaining steps say why, the reason is the run's error (the
/// server's Updates tab shows it) and `host_update.invalidated` is audited.
/// An automatic run's package set may be tried again in a later window.
/// `false`: the run had ended already.
///
/// # Errors
///
/// Database errors.
pub async fn invalidate(
    state: &AppState,
    run: &db::Run,
    steps: &mut [Step],
    code: &str,
    reason: &str,
) -> Result<bool, kubeify_core::Error> {
    let at = OffsetDateTime::now_utc();
    for s in steps.iter_mut() {
        if matches!(s.state.as_str(), "pending" | "running") {
            s.state = "cancelled".into();
            s.detail = format!("Skipped. {reason}");
            s.finished_at = Some(at);
        }
    }
    let steps_v = serde_json::to_value(&*steps).map_err(kubeify_core::Error::internal)?;
    let automatic = is_automatic(run);
    let name = kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(run.server_id))
        .await?
        .map(|s| s.name)
        .unwrap_or_default();
    let stamp = at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    if !db::finish_run(
        &mut *tx,
        run.id,
        "cancelled",
        Some(code),
        Some(reason),
        run.reboot_required,
    )
    .await?
    {
        return Ok(false);
    }
    db::set_steps(&mut *tx, run.id, &steps_v).await?;
    db::append_log(&mut *tx, run.id, &format!("{stamp} cancelled: {reason}\n")).await?;
    if automatic
        && let Some((fp, last)) = db::auto_update(&mut *tx, run.server_id).await?
        && last == run.id
        && !fp.is_empty()
    {
        // Not tried: the same set may run in a later window.
        db::set_auto_update(&mut *tx, run.server_id, "", run.id).await?;
    }
    record_system(
        &mut tx,
        AuditEntry::new(
            "host_update.invalidated",
            AuditTarget::instance("server", Some(run.server_id.to_string()), name),
        )
        .metadata(json!({
            "run_id": run.id,
            "automatic": automatic,
            "code": code,
            "reason": reason,
        })),
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    crate::wake::changed(state, crate::wake::Scheduler::HostMaint);
    Ok(true)
}

// ------------------------------------------------------------ attention

/// Pending host security updates of one server (from its last detection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSecurity {
    /// Server.
    pub server_id: Uuid,
    /// When it was detected.
    pub scanned_at: OffsetDateTime,
    /// Security updates listed (the packages [`pending_security`] counts).
    pub security_updates: u32,
    /// Upgradable packages in all.
    pub packages: u32,
    /// A reboot is pending (a staged kernel or libraries).
    pub reboot_required: bool,
}

/// Servers whose last detection lists security updates or a pending
/// reboot. Servers are an install-wide pool: callers check pool read
/// access (`instance:servers` or an org-level `server:read`) first. The
/// attention list reads it, so the dashboard and automatic updates count
/// the same packages (those whose `security` flag is set).
///
/// # Errors
///
/// Database errors.
pub async fn pending_security_updates(
    state: &AppState,
) -> Result<Vec<PendingSecurity>, kubeify_core::Error> {
    let clamp = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
    Ok(kubeify_db::attention::host_update_summaries(&state.pool)
        .await?
        .into_iter()
        .filter(|s| s.security > 0 || s.reboot_required)
        .map(|s| PendingSecurity {
            server_id: s.server_id,
            scanned_at: s.scanned_at,
            security_updates: clamp(s.security),
            packages: clamp(s.packages),
            reboot_required: s.reboot_required,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostmaint::items::{Context, ScanPackage, build};

    fn policy(on: bool, docker: bool) -> Policy {
        Policy {
            concurrency: 1,
            detect_interval_minutes: 360,
            disk_low_percent: 10,
            auto_security_updates: on,
            auto_security_include_docker: docker,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn ov(a: Option<bool>, d: Option<bool>) -> Override {
        Override {
            auto_security_updates: a,
            auto_security_include_docker: d,
        }
    }

    #[test]
    fn server_then_cluster_then_instance() {
        let p = policy(false, false);
        let e = effective(&p, Override::default(), Override::default());
        assert!(!e.enabled && !e.include_docker);
        assert_eq!(e.source, Source::Instance);
        let e = effective(&p, Override::default(), ov(Some(true), Some(true)));
        assert!(e.enabled && e.include_docker);
        assert_eq!(e.source, Source::Cluster);
        let e = effective(&p, ov(Some(false), None), ov(Some(true), Some(true)));
        assert!(!e.enabled, "the server's own setting wins");
        assert!(e.include_docker, "fields inherit one by one");
        assert_eq!(e.source, Source::Server);
        let e = effective(&policy(true, false), Override::default(), ov(None, None));
        assert!(e.enabled && !e.include_docker);
    }

    fn pkg(name: &str, sec: bool) -> ScanPackage {
        ScanPackage {
            name: name.into(),
            current: "1".into(),
            candidate: "2".into(),
            origin: if sec { "trixie-security" } else { "trixie" }.into(),
            security: sec,
            advisories: Vec::new(),
        }
    }

    fn list() -> Vec<UpdateItemView> {
        let report = ScanReport {
            package_manager: "apt".into(),
            packages: vec![
                pkg("libssl3t64", true),
                pkg("openssl", true),
                pkg("base-files", false),
                pkg("linux-image-amd64", true),
                pkg("docker-ce", false),
                pkg("containerd.io", false),
                pkg("wireguard-tools", false),
            ],
            installed: [("docker-ce".to_owned(), "1".to_owned())].into(),
            running_kernel: "6.12".into(),
            os_id: "debian".into(),
            ..ScanReport::default()
        };
        build(&report, &Context::default())
    }

    #[test]
    fn security_packages_only_and_docker_only_when_included() {
        let l = list();
        let s = select(&l, false);
        assert_eq!(
            s,
            vec![
                (
                    "os".to_owned(),
                    vec!["libssl3t64".to_owned(), "openssl".to_owned()]
                ),
                ("kernel".to_owned(), vec!["linux-image-amd64".to_owned()]),
            ]
        );
        let with = select(&l, true);
        let comps: Vec<&str> = with.iter().map(|(c, _)| c.as_str()).collect();
        assert!(comps.contains(&"docker") && comps.contains(&"containerd"));
        // WireGuard has only a non-security update: not touched.
        assert!(!comps.contains(&"wireguard"));
        // The fingerprint names packages and target versions, in a stable order.
        assert_eq!(
            fingerprint(&l, &s),
            "kernel:linux-image-amd64=2;os:libssl3t64=2;os:openssl=2"
        );
        assert_ne!(fingerprint(&l, &s), fingerprint(&l, &with));
        // Nothing security-related: nothing to do.
        let quiet = build(
            &ScanReport {
                package_manager: "apt".into(),
                packages: vec![pkg("base-files", false)],
                os_id: "debian".into(),
                ..ScanReport::default()
            },
            &Context::default(),
        );
        assert!(select(&quiet, true).is_empty());
    }

    fn run_item(component: &str, names: &[&str]) -> RunItem {
        RunItem {
            component: component.into(),
            label: component.into(),
            packages: names
                .iter()
                .map(|n| plan::PackageTarget {
                    name: (*n).into(),
                    from: "1".into(),
                    to: "2".into(),
                })
                .collect(),
            from: None,
            to: None,
        }
    }

    /// Sol R1 #1: a queued automatic run is checked against the policy and
    /// the latest detection that apply now.
    #[test]
    fn queued_runs_must_still_match_the_policy() {
        let report = ScanReport {
            package_manager: "apt".into(),
            packages: vec![
                pkg("libssl3t64", true),
                pkg("base-files", false),
                pkg("docker-ce", false),
            ],
            os_id: "debian".into(),
            ..ScanReport::default()
        };
        let on = |docker| Effective {
            enabled: true,
            include_docker: docker,
            source: Source::Instance,
        };
        let os = [run_item("os", &["libssl3t64"])];
        let with_docker = [
            run_item("os", &["libssl3t64"]),
            run_item("docker", &["docker-ce"]),
        ];
        assert_eq!(mismatch(&os, on(false), &report), None);
        assert_eq!(mismatch(&with_docker, on(true), &report), None);
        // Turned off.
        let off = Effective {
            enabled: false,
            ..on(true)
        };
        assert!(
            mismatch(&os, off, &report)
                .unwrap()
                .contains("Automatic security updates are off")
        );
        // Docker taken out of the policy after the run was queued.
        assert!(
            mismatch(&with_docker, on(false), &report)
                .unwrap()
                .contains("Docker and containerd")
        );
        // Not (or no longer) a security update.
        assert!(
            mismatch(&[run_item("os", &["base-files"])], on(true), &report)
                .unwrap()
                .contains("no longer listed as a security update")
        );
        assert!(
            mismatch(&os, on(false), &ScanReport::default())
                .unwrap()
                .contains("libssl3t64")
        );
        // Items automatic runs never touch.
        assert!(mismatch(&[run_item("k3s", &[])], on(true), &report).is_some());
        assert!(mismatch(&[run_item("reboot", &[])], on(true), &report).is_some());
    }

    /// Sol R1 #2: the Docker Engine as Debian packages it (`docker.io`) is
    /// the Docker item, so a security update of it is left out without the
    /// opt-in instead of passing as an OS package.
    #[test]
    fn distribution_docker_packages_need_the_docker_opt_in() {
        let report = ScanReport {
            package_manager: "apt".into(),
            packages: vec![
                pkg("docker.io", true),
                pkg("runc", true),
                pkg("containerd", true),
                pkg("libssl3t64", true),
            ],
            installed: [("docker.io".to_owned(), "1".to_owned())].into(),
            os_id: "debian".into(),
            ..ScanReport::default()
        };
        let l = build(&report, &Context::default());
        assert_eq!(
            select(&l, false),
            vec![("os".to_owned(), vec!["libssl3t64".to_owned()])]
        );
        let with = select(&l, true);
        let docker = with.iter().find(|(c, _)| c == "docker").unwrap();
        assert_eq!(docker.1, vec!["docker.io".to_owned()]);
        let containerd = with.iter().find(|(c, _)| c == "containerd").unwrap();
        assert!(containerd.1.contains(&"runc".to_owned()));
        let item = l.iter().find(|i| i.component == "docker").unwrap();
        assert!(item.affects_workloads);
        assert_eq!(item.current.as_deref(), Some("1"));
        // A runtime package inside a quiet item needs the opt-in too.
        let off = Effective {
            enabled: true,
            include_docker: false,
            source: Source::Instance,
        };
        let os = [RunItem {
            component: "os".into(),
            label: "OS packages".into(),
            packages: vec![plan::PackageTarget {
                name: "runc".into(),
                from: "1".into(),
                to: "2".into(),
            }],
            from: None,
            to: None,
        }];
        assert!(mismatch(&os, off, &report).unwrap().contains("runc"));
    }
}
