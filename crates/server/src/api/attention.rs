//! "Needs attention": one list of the things the caller should look at in an
//! org and, with instance permissions, in the instance. The dashboard marks
//! its sidebar from it and the Overview lists it.
//!
//! Every signal is a small database read or in-memory state (no agent round
//! trips, no `docker system df`), so the dashboard can poll it. Each item is
//! filtered by the permission of the page that shows it: what a caller can't
//! open never appears.

use std::collections::HashMap;

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::{self, InstancePermission, Permission, Target};
use kubeify_core::{EnvironmentId, OrgId, ProjectId, ResourceId};
use kubeify_db::servers::ServerStatus;
use kubeify_db::{attention as db, tenancy};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::load_org;
use crate::actor::Caller;
use crate::error::{ApiError, ApiPath, Problem};
use crate::state::AppState;

/// What needs attention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttentionKind {
    /// A resource reports `failed` (or its only deploy failed).
    ResourceFailed,
    /// A resource reports `degraded` (some replicas unhealthy).
    ResourceDegraded,
    /// The latest deploy of a running resource failed; the previous
    /// release still runs.
    DeployFailed,
    /// A resource's running images have vulnerabilities with a fix
    /// (`count`: fixable critical + high; `detail`: `critical` or `high`,
    /// the worst of them).
    ImageVulnerabilities,
    /// A resource's image update watch could not check or start an update.
    ImageUpdateFailed,
    /// Deployment requests wait for the caller's decision (`count`).
    ApprovalsWaiting,
    /// A server's agent is not connected.
    ServerOffline,
    /// A cluster is `degraded`, `unreachable` or `failed` (`detail`).
    ClusterUnhealthy,
    /// A server has security updates pending (`count`; `total` packages).
    SecurityUpdates,
    /// A server needs a reboot to finish updating.
    RebootRequired,
    /// A server's last update or reboot run failed or was rolled back
    /// (`detail`: `update` or `reboot`).
    HostUpdateFailed,
    /// A server's last run was an automatic security update that failed or
    /// was rolled back; the same packages are not tried again
    /// automatically.
    AutoSecurityUpdateFailed,
    /// A resource's newest backup failed.
    BackupFailed,
    /// A resource's newest backup is stored on some destinations only.
    BackupPartial,
    /// Kubeify's own backup failed more recently than it succeeded.
    SelfBackupFailed,
    /// No mail provider: invites, verification and resets can't be sent.
    MailNotConfigured,
    /// A certificate has expired.
    CertificateExpired,
    /// A certificate has none to serve and its last order failed.
    CertificateFailed,
    /// A certificate expires soon (renewal late or failing).
    CertificateExpiring,
    /// A certificate's renewal fails; the current one is still valid.
    CertificateRenewalFailing,
    /// A newer Kubeify release is available (`detail`: the version).
    KubeifyUpdate,
}

/// How bad it is: a `warning` should be looked at, a `problem` is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttentionSeverity {
    /// Broken now.
    Problem,
    /// Should be looked at.
    Warning,
}

/// The dashboard section it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttentionSection {
    /// Projects (resources, deploys, approvals).
    Projects,
    /// Servers and clusters.
    Servers,
    /// Backups.
    Backups,
    /// Settings (organization and instance).
    Settings,
}

/// An object an item is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AttentionRef {
    /// ID.
    pub id: Uuid,
    /// Display name.
    pub name: String,
}

/// One thing to look at.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AttentionItem {
    /// What it is.
    pub kind: AttentionKind,
    /// How bad.
    pub severity: AttentionSeverity,
    /// Where the dashboard shows it.
    pub section: AttentionSection,
    /// It belongs to the instance (instance settings, the server pool,
    /// Kubeify's own backup), not to the org.
    pub instance: bool,
    /// The object: resource, server, cluster or certificate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<AttentionRef>,
    /// The resource's project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<AttentionRef>,
    /// The resource's environment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<AttentionRef>,
    /// How many (security updates, waiting requests).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    /// Out of how many (all pending packages).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
    /// A short qualifier (a cluster's status, a run's kind, a version).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// When it happened or was last seen (RFC 3339): a server's last
    /// heartbeat, a certificate's expiry, a backup's or run's end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
}

/// Everything that needs attention, problems first.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AttentionList {
    /// Items.
    pub items: Vec<AttentionItem>,
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl AttentionItem {
    fn new(kind: AttentionKind, severity: AttentionSeverity, section: AttentionSection) -> Self {
        Self {
            kind,
            severity,
            section,
            instance: false,
            subject: None,
            project: None,
            environment: None,
            count: None,
            total: None,
            detail: None,
            at: None,
        }
    }

    fn instance(mut self) -> Self {
        self.instance = true;
        self
    }

    fn subject(mut self, id: Uuid, name: impl Into<String>) -> Self {
        self.subject = Some(AttentionRef {
            id,
            name: name.into(),
        });
        self
    }

    fn at(mut self, at: Option<OffsetDateTime>) -> Self {
        self.at = at.map(rfc3339);
        self
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

use AttentionKind as K;
use AttentionSection as S;
use AttentionSeverity::{Problem as P, Warning as W};

/// What needs attention in an org (and the instance, for its admins).
///
/// Every item is filtered by the permission of the page that shows it:
/// resources (states, image vulnerabilities, image update checks) and
/// backups by `resource:read` / `backup:read` on each resource, approvals by who may decide them, servers and clusters by
/// `instance:servers` or an org-wide `server:read`, org certificates by
/// `org:read`, and the instance's items by `instance:mail` (mail),
/// `instance:settings` (instance certificates, Kubeify's own backup) and
/// `instance:update` (releases). Cheap enough to poll: database reads
/// only.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/attention", tag = "orgs", operation_id = "listAttention",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "What needs attention, problems first.", body = AttentionList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_attention(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<AttentionList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let mut items = Vec::new();
    projects(&state, &caller, org.id, &mut items).await?;
    approvals(&state, &caller, org.id, &mut items).await?;
    servers(&state, &caller, &mut items).await?;
    backups(&state, &caller, org.id, &mut items).await?;
    settings(&state, &caller, org.id, &mut items).await?;
    items.sort_by(|a, b| {
        (a.severity, a.kind)
            .cmp(&(b.severity, b.kind))
            .then_with(|| b.at.cmp(&a.at))
            .then_with(|| {
                let name = |i: &AttentionItem| i.subject.as_ref().map(|s| s.name.clone());
                name(a).cmp(&name(b))
            })
    });
    Ok(Json(AttentionList { items }))
}

fn resource_target(
    org: OrgId,
    project: ProjectId,
    environment: EnvironmentId,
    resource: ResourceId,
) -> Target {
    Target::Resource {
        org_id: org,
        project_id: project,
        environment_id: environment,
        resource_id: resource,
    }
}

/// Failed, degraded and failed-deploy resources (`resource:read` each).
async fn projects(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    items: &mut Vec<AttentionItem>,
) -> Result<(), ApiError> {
    let rows = tenancy::project_resource_states(&state.pool, org).await?;
    let names: HashMap<ProjectId, String> = tenancy::list_projects(&state.pool, org, false)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    for r in &rows {
        let target = resource_target(org, r.project_id, r.environment_id, r.resource_id);
        if authz::authorize(&caller.actor, Permission::ResourceRead, &target).is_err() {
            continue;
        }
        let Some((kind, severity)) = resource_attention(r) else {
            continue;
        };
        let mut item = AttentionItem::new(kind, severity, S::Projects)
            .subject(r.resource_id.as_uuid(), r.resource_name.clone());
        item.project = Some(AttentionRef {
            id: r.project_id.as_uuid(),
            name: names.get(&r.project_id).cloned().unwrap_or_default(),
        });
        item.environment = Some(AttentionRef {
            id: r.environment_id.as_uuid(),
            name: r.environment_name.clone(),
        });
        items.push(item);
    }
    let by_id: HashMap<Uuid, &tenancy::ProjectResourceState> =
        rows.iter().map(|r| (r.resource_id.as_uuid(), r)).collect();
    let about = |item: AttentionItem, resource: Uuid| -> Option<AttentionItem> {
        let r = by_id.get(&resource)?;
        let mut item = item.subject(resource, r.resource_name.clone());
        item.project = Some(AttentionRef {
            id: r.project_id.as_uuid(),
            name: names.get(&r.project_id).cloned().unwrap_or_default(),
        });
        item.environment = Some(AttentionRef {
            id: r.environment_id.as_uuid(),
            name: r.environment_name.clone(),
        });
        Some(item)
    };
    // `resource:read` each (checked by `fixable_critical_high`).
    for e in crate::vulnscan::fixable_critical_high(state, &caller.actor, org, None).await? {
        let (severity, worst) = if e.fixable.critical > 0 {
            (P, "critical")
        } else {
            (W, "high")
        };
        let mut item = AttentionItem::new(K::ImageVulnerabilities, severity, S::Projects);
        item.count = Some(i64::from(e.fixable.critical_high()));
        if let Some(item) = about(item.detail(worst), e.resource_id) {
            items.push(item);
        }
    }
    for w in db::failed_image_updates(&state.pool, org).await? {
        let target = resource_target(
            org,
            ProjectId::from_uuid(w.project_id),
            EnvironmentId::from_uuid(w.environment_id),
            ResourceId::from_uuid(w.resource_id),
        );
        if authz::authorize(&caller.actor, Permission::ResourceRead, &target).is_err() {
            continue;
        }
        let item = AttentionItem::new(K::ImageUpdateFailed, W, S::Projects).at(w.at);
        if let Some(item) = about(item, w.resource_id) {
            items.push(item);
        }
    }
    Ok(())
}

/// The project list's reading of a resource's state (`projects::summary_state`),
/// plus a failed latest deploy on a resource that still runs.
fn resource_attention(
    r: &tenancy::ProjectResourceState,
) -> Option<(AttentionKind, AttentionSeverity)> {
    if matches!(r.kind.as_str(), "volume" | "cron") {
        return None;
    }
    let latest_failed = r.latest_state.as_deref() == Some("failed");
    if !r.deployed {
        return latest_failed.then_some((K::ResourceFailed, P));
    }
    if r.desired_state == "stopped"
        || !r.reachable
        || matches!(
            r.latest_state.as_deref(),
            Some("queued" | "building" | "pushing" | "deploying")
        )
    {
        // Stopped on purpose, its server is offline (reported there), or a
        // deploy is on its way.
        return None;
    }
    match r.status_state.as_deref() {
        Some("failed") => Some((K::ResourceFailed, P)),
        Some("degraded") => Some((K::ResourceDegraded, W)),
        _ if latest_failed => Some((K::DeployFailed, W)),
        _ => None,
    }
}

/// The most approvals waiting the count shows (`100+` reads as 100).
const MAX_APPROVALS: usize = 100;
/// Pending requests looked at.
const APPROVAL_CANDIDATES: i64 = 400;

/// Deployment requests the caller can decide now: one query of the
/// pending requests the caller neither made nor decided, then the
/// permission checks in memory. A caller without `deploy:approve` in the
/// org (or not a user) has none, without a query.
async fn approvals(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    items: &mut Vec<AttentionItem>,
) -> Result<(), ApiError> {
    let Some(user) = caller.user_id() else {
        return Ok(());
    };
    let may_approve = caller
        .actor
        .held_anywhere()
        .contains(Permission::DeployApprove)
        && caller
            .actor
            .grants_in(org)
            .any(|g| g.permissions.contains(Permission::DeployApprove));
    if !may_approve {
        return Ok(());
    }
    let rows =
        kubeify_db::deploy_controls::awaiting_decision(&state.pool, org, user, APPROVAL_CANDIDATES)
            .await?;
    let waiting = rows
        .iter()
        .filter(|r| {
            let readable = authz::authorize(
                &caller.actor,
                Permission::ResourceRead,
                &resource_target(
                    org,
                    r.resource_project_id,
                    r.resource_environment_id,
                    r.resource_id,
                ),
            )
            .is_ok();
            readable
                && crate::deploy::controls::approvals::eligible(
                    &caller.actor,
                    &Target::Environment {
                        org_id: org,
                        project_id: r.project_id,
                        environment_id: r.environment_id,
                    },
                    r.approver_role_id.map(kubeify_core::RoleId::from_uuid),
                    r.requested_by,
                )
                .is_ok()
        })
        .take(MAX_APPROVALS)
        .count();
    if waiting > 0 {
        let mut item = AttentionItem::new(K::ApprovalsWaiting, W, S::Projects);
        item.count = Some(i64::try_from(waiting).unwrap_or(i64::MAX));
        items.push(item);
    }
    Ok(())
}

/// Offline servers, unhealthy clusters and host maintenance (the pool:
/// `instance:servers` or an org-wide `server:read`).
async fn servers(
    state: &AppState,
    caller: &Caller,
    items: &mut Vec<AttentionItem>,
) -> Result<(), ApiError> {
    if authz::authorize_pool_read(&caller.actor).is_err() {
        return Ok(());
    }
    let servers = kubeify_db::servers::list_servers(&state.pool, false).await?;
    let names: HashMap<Uuid, String> = servers
        .iter()
        .map(|s| (s.id.as_uuid(), s.name.clone()))
        .collect();
    for s in &servers {
        if s.status == ServerStatus::Offline {
            items.push(
                AttentionItem::new(K::ServerOffline, P, S::Servers)
                    .instance()
                    .subject(s.id.as_uuid(), s.name.clone())
                    .at(s.last_seen_at),
            );
        }
    }
    for c in kubeify_db::clusters::list_clusters(&state.pool).await? {
        let severity = match c.status.as_str() {
            "unreachable" | "failed" => P,
            "degraded" => W,
            _ => continue,
        };
        items.push(
            AttentionItem::new(K::ClusterUnhealthy, severity, S::Servers)
                .instance()
                .subject(c.id.as_uuid(), c.name.clone())
                .detail(c.status.clone()),
        );
    }
    // The same reading automatic security updates use (decision n70).
    for u in crate::hostmaint::auto::pending_security_updates(state).await? {
        let Some(name) = names.get(&u.server_id) else {
            continue;
        };
        if u.security_updates > 0 {
            let mut item = AttentionItem::new(K::SecurityUpdates, W, S::Servers)
                .instance()
                .subject(u.server_id, name.clone())
                .at(Some(u.scanned_at));
            item.count = Some(i64::from(u.security_updates));
            item.total = Some(i64::from(u.packages));
            items.push(item);
        }
        if u.reboot_required {
            items.push(
                AttentionItem::new(K::RebootRequired, W, S::Servers)
                    .instance()
                    .subject(u.server_id, name.clone())
                    .at(Some(u.scanned_at)),
            );
        }
    }
    for run in db::failed_host_runs(&state.pool).await? {
        let Some(name) = names.get(&run.server_id) else {
            continue;
        };
        let kind = if run.automatic {
            K::AutoSecurityUpdateFailed
        } else {
            K::HostUpdateFailed
        };
        items.push(
            AttentionItem::new(kind, P, S::Servers)
                .instance()
                .subject(run.server_id, name.clone())
                .detail(run.kind)
                .at(Some(run.at)),
        );
    }
    Ok(())
}

/// Resources whose newest backup failed or is partial (`backup:read`
/// each), and Kubeify's own backup (`instance:settings`).
async fn backups(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    items: &mut Vec<AttentionItem>,
) -> Result<(), ApiError> {
    for b in db::unhealthy_backups(&state.pool, org).await? {
        let target = resource_target(
            org,
            ProjectId::from_uuid(b.project_id),
            EnvironmentId::from_uuid(b.environment_id),
            ResourceId::from_uuid(b.resource_id),
        );
        if authz::authorize(&caller.actor, Permission::BackupRead, &target).is_err() {
            continue;
        }
        let (kind, severity) = if b.status == "failed" {
            (K::BackupFailed, P)
        } else {
            (K::BackupPartial, W)
        };
        items.push(
            AttentionItem::new(kind, severity, S::Backups)
                .subject(b.resource_id, b.resource_name)
                .at(Some(b.at)),
        );
    }
    if caller
        .actor
        .instance_permissions()
        .contains(InstancePermission::Settings)
    {
        let settings = kubeify_db::self_backup::settings(&state.pool).await?;
        let outcome = kubeify_db::self_backup::last_outcome(&state.pool).await?;
        if settings.enabled
            && let Some(failed) = outcome.last_failure_at
            && outcome.last_success_at.is_none_or(|ok| failed > ok)
        {
            items.push(
                AttentionItem::new(K::SelfBackupFailed, P, S::Backups)
                    .instance()
                    .at(Some(failed)),
            );
        }
    }
    Ok(())
}

/// Mail (`instance:mail`), certificates (org: `org:read`; instance:
/// `instance:settings`) and Kubeify releases (`instance:update`).
async fn settings(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    items: &mut Vec<AttentionItem>,
) -> Result<(), ApiError> {
    let instance = caller.actor.instance_permissions();
    if instance.contains(InstancePermission::Mail)
        && kubeify_db::mail::get(&state.pool).await?.is_none()
    {
        items.push(AttentionItem::new(K::MailNotConfigured, W, S::Settings).instance());
    }
    let now = OffsetDateTime::now_utc();
    let mut owners = Vec::new();
    // As the certificate lists check: `org:read` on the org, `instance:settings` for the instance's.
    if authz::authorize(
        &caller.actor,
        Permission::OrgRead,
        &Target::Org { org_id: org },
    )
    .is_ok()
    {
        owners.push(Some(org));
    }
    if instance.contains(InstancePermission::Settings) {
        owners.push(None);
    }
    for owner in owners {
        for c in kubeify_db::certs::list_certificates(&state.pool, owner).await? {
            let (kind, severity) = match super::certs::cert_state(&c, now) {
                "expired" => (K::CertificateExpired, P),
                "failed" => (K::CertificateFailed, P),
                "expiring" => (K::CertificateExpiring, W),
                "valid" if c.issue_state == "failed" => (K::CertificateRenewalFailing, W),
                _ => continue,
            };
            let mut item = AttentionItem::new(kind, severity, S::Settings)
                .subject(c.id, c.name.clone())
                .at(c.not_after);
            item.instance = owner.is_none();
            items.push(item);
        }
    }
    if instance.contains(InstancePermission::Update) {
        match crate::selfupdate::discovery::available(state).await {
            Ok(Some((_, release))) => items.push(
                AttentionItem::new(K::KubeifyUpdate, W, S::Settings)
                    .instance()
                    .detail(release.version),
            ),
            Ok(None) => {}
            // Not worth failing the list over: Settings → Updates says why.
            Err(e) => tracing::debug!(error = %e, "attention: release discovery failed"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(
        kind: &str,
        status: Option<&str>,
        deployed: bool,
        latest: Option<&str>,
    ) -> tenancy::ProjectResourceState {
        tenancy::ProjectResourceState {
            resource_id: ResourceId::from_uuid(Uuid::nil()),
            project_id: ProjectId::from_uuid(Uuid::nil()),
            environment_id: EnvironmentId::from_uuid(Uuid::nil()),
            environment_name: "production".into(),
            resource_name: "api".into(),
            kind: kind.into(),
            desired_state: "running".into(),
            status_state: status.map(Into::into),
            deployed,
            deployed_at: None,
            latest_state: latest.map(Into::into),
            reachable: true,
        }
    }

    #[test]
    fn reads_resource_states_like_the_project_list() {
        assert_eq!(
            resource_attention(&state("app", Some("failed"), true, Some("succeeded"))),
            Some((K::ResourceFailed, P))
        );
        assert_eq!(
            resource_attention(&state("app", Some("degraded"), true, Some("succeeded"))),
            Some((K::ResourceDegraded, W))
        );
        assert_eq!(
            resource_attention(&state("app", Some("running"), true, Some("failed"))),
            Some((K::DeployFailed, W))
        );
        assert_eq!(
            resource_attention(&state("app", None, false, Some("failed"))),
            Some((K::ResourceFailed, P))
        );
        assert_eq!(resource_attention(&state("app", None, false, None)), None);
        assert_eq!(
            resource_attention(&state("app", Some("failed"), true, Some("building"))),
            None
        );
        assert_eq!(
            resource_attention(&state("volume", Some("failed"), true, None)),
            None
        );
        assert_eq!(
            resource_attention(&state("app", Some("running"), true, Some("succeeded"))),
            None
        );
        let mut stopped = state("app", Some("stopped"), true, Some("failed"));
        stopped.desired_state = "stopped".into();
        assert_eq!(resource_attention(&stopped), None);
        let mut unreachable = state("app", Some("failed"), true, None);
        unreachable.reachable = false;
        assert_eq!(resource_attention(&unreachable), None);
    }
}
