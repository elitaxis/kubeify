//! Events of each source, built from the source's own rows. Sources call
//! one of these and pass the result to [`super::emit`] in the transaction
//! that records the change (and its audit entry).

use kubeify_core::deploy::DeploymentState;
use kubeify_db::backups::{Backup, Restore};
use kubeify_db::deploy::Deployment;
use kubeify_db::deploy_controls::DeploymentRequest;
use serde_json::{Value, json};
use uuid::Uuid;

use super::event::{Event, Severity};
use crate::audit::AuditTarget;

impl Event {
    /// Takes the org, project, environment and (for `resource` targets)
    /// resource of an audit target.
    #[must_use]
    pub fn scope_of(mut self, t: &AuditTarget) -> Self {
        self.org_id = t.org_id.map(|o| o.as_uuid());
        self.project_id = t.project_id.map(|p| p.as_uuid());
        self.environment_id = t.environment_id.map(|e| e.as_uuid());
        if t.kind == "resource" {
            self.resource_id = t.id.as_deref().and_then(|s| s.parse().ok());
        }
        self
    }
}

fn deployments_link(resource: Uuid) -> String {
    format!("/resources/{resource}/deployments")
}

/// What a deployment is called in notifications: its trigger, or "image
/// update" for a deploy an image update started.
fn what(d: &Deployment) -> &str {
    if d.config["origin"]["kind"] == "image_update" {
        "image update"
    } else {
        trigger_name(d)
    }
}

/// The trigger's name (a build-only `kubeify build` is stored as
/// `restart`, n88).
fn trigger_name(d: &Deployment) -> &str {
    d.trigger().map_or(d.trigger.as_str(), |t| t.as_str())
}

/// `deploy.started` for a queued deploy, redeploy or rollback (other
/// operations are not announced when they start).
#[must_use]
pub fn deploy_started(d: &Deployment, slug: &str) -> Option<Event> {
    if !matches!(d.trigger.as_str(), "deploy" | "redeploy" | "rollback") {
        return None;
    }
    Some(
        Event::new(
            "deploy.started",
            format!("{slug}: {} #{} started", what(d), d.number),
        )
        .org(d.org_id.as_uuid())
        .project(d.project_id.as_uuid())
        .environment(d.environment_id.as_uuid())
        .resource(d.resource_id.as_uuid())
        .actor(&d.requested_label)
        .link(deployments_link(d.resource_id.as_uuid()))
        .meta(json!({
            "deployment_id": d.id,
            "number": d.number,
            "trigger": trigger_name(d),
            "origin": d.config["origin"]["kind"],
            "image": d.image,
        })),
    )
}

/// `deploy.succeeded` (deploy, redeploy, rollback) or `deploy.failed`
/// (any operation) for a finished deployment. `message` is already
/// scrubbed of secret values.
#[must_use]
pub fn deploy_finished(
    d: &Deployment,
    slug: &str,
    state: DeploymentState,
    code: Option<&str>,
    message: Option<&str>,
    kept_previous: bool,
) -> Option<Event> {
    let (kind, title) = match state {
        DeploymentState::Succeeded
            if matches!(d.trigger.as_str(), "deploy" | "redeploy" | "rollback") =>
        {
            (
                "deploy.succeeded",
                format!("{slug}: {} #{} succeeded", what(d), d.number),
            )
        }
        DeploymentState::Failed => (
            "deploy.failed",
            format!("{slug}: {} #{} failed", what(d), d.number),
        ),
        _ => return None,
    };
    let mut detail = message.unwrap_or_default().to_owned();
    if state == DeploymentState::Failed && kept_previous {
        detail.push_str(if detail.is_empty() {
            "The previous release keeps serving."
        } else {
            " The previous release keeps serving."
        });
    }
    Some(
        Event::new(kind, title)
            .org(d.org_id.as_uuid())
            .project(d.project_id.as_uuid())
            .environment(d.environment_id.as_uuid())
            .resource(d.resource_id.as_uuid())
            .actor(&d.requested_label)
            .detail(detail)
            .link(deployments_link(d.resource_id.as_uuid()))
            .meta(json!({
                "deployment_id": d.id,
                "number": d.number,
                "trigger": trigger_name(d),
                "origin": d.config["origin"]["kind"],
                "error_code": code,
                "kept_previous": kept_previous,
            })),
    )
}

/// `approval.requested` for a new deployment request.
#[must_use]
pub fn approval_requested(r: &DeploymentRequest, slug: &str) -> Event {
    let needs = if r.required_approvals == 1 {
        "1 approval".to_owned()
    } else {
        format!("{} approvals", r.required_approvals)
    };
    let mut detail = format!(
        "{} asked to {} {slug}; it needs {needs}.",
        r.requested_label, r.trigger
    );
    if !r.reason.trim().is_empty() {
        detail.push_str(&format!(" Reason: {}", r.reason.trim()));
    }
    Event::new(
        "approval.requested",
        format!("{slug}: {} #{} waits for approval", r.trigger, r.number),
    )
    .org(r.org_id.as_uuid())
    .project(r.project_id.as_uuid())
    .environment(r.environment_id.as_uuid())
    .resource(r.resource_id.as_uuid())
    .actor(&r.requested_label)
    .detail(detail)
    .link(format!("/projects/approvals/{}", r.id))
    .meta(json!({
        "request_id": r.id,
        "number": r.number,
        "trigger": r.trigger,
        "required_approvals": r.required_approvals,
        "approver_role_id": r.approver_role_id,
        "requested_by": r.requested_by,
        "expires_at": r.expires_at.unix_timestamp(),
    }))
}

fn text(meta: &Value, key: &str) -> Option<String> {
    meta.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// What a backup or restore failure was, without its raw text: the
/// agent's or destination's message can name hosts, buckets, paths and
/// dump output, and a channel may reach people without `backup:read`.
/// Uses the Activity feed's codes; the full text stays on the backup's
/// page and in the audit log.
fn failure_summary(raw: &str) -> (&'static str, &'static str) {
    let code = crate::api::activity::error_category(raw);
    (code, summary_of(code))
}

/// The sentence for a failure code (`It failed.` for unknown ones).
fn summary_of(code: &str) -> &'static str {
    match code {
        "cancelled" => "It was cancelled.",
        "timeout" => "It did not finish in time.",
        "interrupted" => "It was interrupted.",
        "resource_deleted" => "The resource was deleted.",
        "integrity_failed" => "An integrity check failed (checksum or encryption).",
        "destination_refused" => "A destination's address is not allowed.",
        "destination_auth" => "A destination refused the credentials.",
        "destination_unreachable" => "A destination could not be reached.",
        "destination_failed" => "A destination failed.",
        "source_failed" => "Reading the data from the resource failed.",
        "verification_failed" => "The restored data did not pass its verification.",
        _ => "It failed.",
    }
}

/// A destination failure code recorded with a partial backup (the known
/// ones only; anything else is `destination_failed`).
fn destination_code(code: Option<&str>) -> &'static str {
    match code {
        Some("destination_refused") => "destination_refused",
        Some("destination_auth") => "destination_auth",
        Some("destination_unreachable") => "destination_unreachable",
        Some("integrity_failed") => "integrity_failed",
        Some("timeout") => "timeout",
        _ => "destination_failed",
    }
}

/// The notification detail of a failure (`None`: nothing failed).
fn failure_detail(meta: &Value, keys: &[&str]) -> Option<(&'static str, String)> {
    let raw = keys.iter().find_map(|k| text(meta, k))?;
    if raw.trim().is_empty() {
        return None;
    }
    let (code, summary) = failure_summary(&raw);
    Some((
        code,
        format!("{summary} The backup's page has the full error ({code})."),
    ))
}

/// The failure part of a backup event: code and safe detail.
fn backup_failure(action: &str, meta: &Value) -> Option<(&'static str, String)> {
    match action {
        "backup.partial" => {
            let total = meta
                .get("destinations")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ok = meta
                .get("destinations_ok")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let code = destination_code(text(meta, "error_code").as_deref());
            let summary = summary_of(code);
            Some((
                code,
                format!(
                    "{} of {total} destinations failed. {summary} The backup's page has the full \
                     error ({code}).",
                    total.saturating_sub(ok)
                ),
            ))
        }
        "backup.restore_test_failed" => match text(meta, "message") {
            Some(m) if m.starts_with("the verification exited with status ") => Some((
                "verification_failed",
                format!("{} ({m}.)", summary_of("verification_failed")),
            )),
            _ => failure_detail(meta, &["error", "message"]),
        },
        _ => failure_detail(meta, &["error", "message"]),
    }
}

/// The event of a backup audit action (`backup.succeeded`, ...); `None`
/// for actions that are not notified (`backup.pruned`, passed restore
/// tests).
#[must_use]
pub fn backup(action: &str, b: &Backup, target: &AuditTarget, meta: &Value) -> Option<Event> {
    let name = &b.resource_name;
    let (kind, title): (&'static str, String) = match action {
        "backup.succeeded" => ("backup.succeeded", format!("{name}: backup succeeded")),
        "backup.partial" => (
            "backup.partial",
            format!("{name}: backup reached only some destinations"),
        ),
        "backup.failed" => ("backup.failed", format!("{name}: backup failed")),
        "backup.missed" => (
            "backup.missed",
            format!("{name}: a scheduled backup was missed"),
        ),
        "backup.restore_test_failed" => (
            "backup.restore_test_failed",
            format!("{name}: restore test failed"),
        ),
        _ => return None,
    };
    // A missed slot's reason is Kubeify's own text; failures are reduced
    // to a code. A partial backup tells how many destinations failed and
    // their category (DS 9 D); a restore test whose verification exited
    // non-zero keeps Kubeify's own text (it carries no secret).
    let failure = backup_failure(action, meta);
    let detail = match &failure {
        Some((_, d)) => d.clone(),
        None => text(meta, "reason").unwrap_or_default(),
    };
    Some(
        Event::new(kind, title)
            .scope_of(target)
            .detail(detail)
            .link(format!("/backups/{}", b.id))
            .meta(json!({
                "backup_id": b.id,
                "policy_id": b.policy_id,
                "trigger": meta.get("trigger"),
                "error_code": failure.map(|(c, _)| c),
            })),
    )
}

/// The event of a finished restore (`restore.succeeded` / `restore.failed`;
/// cancellations are not notified).
#[must_use]
pub fn restore(
    action: &str,
    r: &Restore,
    b: &Backup,
    target: &AuditTarget,
    meta: &Value,
) -> Option<Event> {
    let name = &r.target_resource_name;
    let (kind, title): (&'static str, String) = match action {
        "restore.succeeded" => ("restore.succeeded", format!("{name}: restore finished")),
        "restore.failed" => ("restore.failed", format!("{name}: restore failed")),
        _ => return None,
    };
    let failure = failure_detail(meta, &["error"]);
    Some(
        Event::new(kind, title)
            .scope_of(target)
            .detail(failure.as_ref().map(|(_, d)| d.clone()).unwrap_or_default())
            .link(format!("/backups/{}", b.id))
            .meta(json!({
                "restore_id": r.id,
                "backup_id": b.id,
                "mode": r.mode,
                "error_code": failure.map(|(c, _)| c),
            })),
    )
}

/// `certificate.issue_failed`: a first issuance keeps failing.
#[must_use]
pub fn certificate_issue_failed(
    c: &kubeify_db::certs::Certificate,
    error: &str,
    next_attempt_at: time::OffsetDateTime,
) -> Event {
    let names = c.domains.join(", ");
    let link = match c.org_id {
        Some(_) => format!("/settings/certificates/{}", c.id),
        None => "/settings/instance/certificates".to_owned(),
    };
    let mut e = Event::new(
        "certificate.issue_failed",
        format!("No certificate for {names} yet"),
    )
    .severity(Severity::Error)
    .detail(format!(
        "The order failed {} times; HTTPS uses a default certificate until it succeeds. Last error: {error}",
        c.failures + 1
    ))
    .link(link)
    .coalesce(format!("certificate.issue_failed:{}", c.id))
    .meta(json!({
        "certificate_id": c.id,
        "domains": c.domains,
        "failures": c.failures + 1,
        "next_attempt_at": next_attempt_at.unix_timestamp(),
    }));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

/// `certificate.expiring`.
#[must_use]
pub fn certificate_expiring(
    c: &kubeify_db::certs::Certificate,
    days_left: i64,
    reason: &str,
) -> Event {
    let names = c.domains.join(", ");
    let when = match days_left {
        0 => "has expired".to_owned(),
        1 => "expires within a day".to_owned(),
        n => format!("expires in {n} days"),
    };
    let severity = if days_left <= 3 || reason.contains("fail") {
        Severity::Error
    } else {
        Severity::Warning
    };
    let link = match c.org_id {
        Some(_) => format!("/settings/certificates/{}", c.id),
        None => "/settings/instance/certificates".to_owned(),
    };
    let mut e = Event::new(
        "certificate.expiring",
        format!("Certificate for {names} {when}"),
    )
    .severity(severity)
    .detail(format!("{}.", capitalize(reason)))
    .link(link)
    .coalesce(format!("certificate.expiring:{}", c.id))
    .meta(json!({
        "certificate_id": c.id,
        "domains": c.domains,
        "days_left": days_left,
        "source": c.source,
    }));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

fn cloudflare_link(c: &kubeify_db::cloudflare::Connection) -> String {
    match c.org_id {
        Some(_) => "/settings/cloudflare".to_owned(),
        None => "/settings/instance/cloudflare".to_owned(),
    }
}

/// `cloudflare.zone_not_active`: names of `zone` wait for the zone to
/// become active at Cloudflare.
#[must_use]
pub fn cloudflare_zone_not_active(
    c: &kubeify_db::cloudflare::Connection,
    zone: &str,
    status: Option<&str>,
    names: &[String],
) -> Event {
    let shown: Vec<&str> = names.iter().take(10).map(String::as_str).collect();
    let more = if names.len() > 10 {
        format!(" and {} more", names.len() - 10)
    } else {
        String::new()
    };
    let mut e = Event::new(
        "cloudflare.zone_not_active",
        format!("{zone} is not active at Cloudflare yet"),
    )
    .severity(Severity::Warning)
    .detail(format!(
        "Kubeify publishes {}{more} proxied only once Cloudflare proxies the zone (status: {}). Point the domain's nameservers at the ones Cloudflare shows for {zone}; Kubeify continues on its own once the zone is active.",
        shown.join(", "),
        status.unwrap_or("not active")
    ))
    .link(cloudflare_link(c))
    .coalesce(format!("cloudflare.zone_not_active:{}:{zone}", c.id))
    .meta(json!({"connection_id": c.id, "name": c.name, "zone": zone, "hostnames": names}));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

/// `cloudflare.ssl_strict_blocked`: names of `zone` wait for Full
/// (strict) that Kubeify cannot set up through `c`.
#[must_use]
pub fn cloudflare_strict_blocked(
    c: &kubeify_db::cloudflare::Connection,
    zone: &str,
    mode: Option<&str>,
    names: &[String],
) -> Event {
    let shown: Vec<&str> = names.iter().take(10).map(String::as_str).collect();
    let more = if names.len() > 10 {
        format!(" and {} more", names.len() - 10)
    } else {
        String::new()
    };
    let mut e = Event::new(
        "cloudflare.ssl_strict_blocked",
        format!("Names in {zone} are not published"),
    )
    .severity(Severity::Warning)
    .detail(if mode == Some("strict") {
        format!(
            "Kubeify publishes {}{more} only once Cloudflare verifiably checks the origin's certificate (SSL Full (strict)). The zone is Full (strict), but the token of the connection {} cannot read its Configuration Rules, so Kubeify cannot verify that no rule overrides that for these names. Add \"Zone → Config Rules → Edit\" (or at least \"→ Read\") to the token (Cloudflare dashboard → My Profile → API Tokens).",
            shown.join(", "),
            c.name,
        )
    } else {
        format!(
            "Kubeify publishes {}{more} only once Cloudflare checks the origin's certificate (SSL Full (strict)). The token of the connection {} cannot write Configuration Rules and the zone's SSL mode is {}. Add \"Zone → Config Rules → Edit\" to the token (Cloudflare dashboard → My Profile → API Tokens). Setting the zone's SSL mode to Full (strict) from the connection's page (this changes it for every site in the zone) is enough only together with \"Zone → Config Rules → Read\", so Kubeify can verify no rule overrides it.",
            shown.join(", "),
            c.name,
            mode.unwrap_or("unknown")
        )
    })
    .link(cloudflare_link(c))
    .coalesce(format!("cloudflare.ssl_strict_blocked:{}:{zone}", c.id))
    .meta(json!({"connection_id": c.id, "name": c.name, "zone": zone, "hostnames": names}));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

/// `cloudflare.policy_conflict`: a name Cloudflare proxies with Kubeify's
/// SSL Full (strict) rule or origin-pull association has a conflict
/// (records, names under its wildcard, or another origin-pull
/// certificate). Kubeify keeps what it set up (removing it from a live
/// name would break it) and says how to resolve it (Opus N-1, Sol H3, H4,
/// H7).
#[must_use]
pub fn cloudflare_policy_conflict(
    c: &kubeify_db::cloudflare::Connection,
    host: &str,
    why: &str,
) -> Event {
    let mut e = Event::new(
        "cloudflare.policy_conflict",
        format!("{host} needs a decision at Cloudflare"),
    )
    .severity(Severity::Warning)
    .detail(why)
    .link(cloudflare_link(c))
    .coalesce(format!("cloudflare.policy_conflict:{}:{host}", c.id))
    .meta(json!({"connection_id": c.id, "name": c.name, "hostname": host}));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

/// `cloudflare.connection_failing`.
#[must_use]
pub fn cloudflare_connection_failing(c: &kubeify_db::cloudflare::Connection, why: &str) -> Event {
    let mut e = Event::new(
        "cloudflare.connection_failing",
        format!("Cloudflare connection {} stopped working", c.name),
    )
    .severity(Severity::Error)
    .detail(format!(
        "{}. Create a new token in Cloudflare and replace it on the connection.",
        capitalize(why.trim_end_matches('.'))
    ))
    .link(cloudflare_link(c))
    .coalesce(format!("cloudflare.connection_failing:{}", c.id))
    .meta(json!({"connection_id": c.id, "name": c.name}));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

/// `cloudflare.custom_hostname_failed` (validation) or
/// `cloudflare.custom_hostname_certificate` (`certificate`).
#[must_use]
pub fn custom_hostname_failed(
    h: &kubeify_db::custom_hostnames::CustomHostname,
    certificate: bool,
) -> Event {
    let (kind, title, what) = if certificate {
        (
            "cloudflare.custom_hostname_certificate",
            format!("Customer domain {} has a certificate problem", h.hostname),
            format!(
                "Cloudflare reports the certificate as {}.",
                h.ssl_status.as_deref().unwrap_or("failing")
            ),
        )
    } else {
        (
            "cloudflare.custom_hostname_failed",
            format!("Customer domain {} is not validated", h.hostname),
            format!(
                "Cloudflare reports it as {}: the customer's CNAME (or ownership record) was missing for too long, or Cloudflare blocked the name.",
                h.cf_status.as_deref().unwrap_or("failed")
            ),
        )
    };
    let errors = if h.errors.is_empty() {
        String::new()
    } else {
        format!(
            " Cloudflare said: {}.",
            h.errors.join("; ").trim_end_matches('.')
        )
    };
    let mut e = Event::new(kind, title)
        .severity(Severity::Error)
        .detail(format!(
            "{what}{errors} Check the records the customer must add (resource → Domains → Customer domains), then use \"Check now\"."
        ))
        .org(h.org_id.as_uuid())
        .coalesce(format!("{kind}:{}", h.id))
        .meta(json!({"custom_hostname_id": h.id, "hostname": h.hostname,
                     "status": h.cf_status, "ssl_status": h.ssl_status}));
    if let Some(r) = h.resource_id {
        e = e
            .resource(r.as_uuid())
            .link(format!("/resources/{r}/domains"));
    }
    e
}

/// `cloudflare.custom_hostnames_ssl_full`: a customer domain got
/// Cloudflare's own `526` under Full (strict) twice, so Kubeify set SSL Full
/// for that customer domain only with its own configuration rule.
#[must_use]
pub fn custom_hostnames_ssl_full(s: &kubeify_db::custom_hostnames::Settings, host: &str) -> Event {
    let kind = "cloudflare.custom_hostnames_ssl_full";
    Event::new(kind, format!("Customer domain {host} uses SSL Full"))
        .severity(Severity::Warning)
        .detail(format!(
            "Cloudflare answered its own 526 for {host} on two checks at least 10 minutes apart: its Full (strict) mode refuses this customer domain, which reaches Kubeify through a custom origin ({}). Kubeify added its own configuration rule setting SSL Full for {host} only; the zone's SSL mode, its other names and the other customer domains are unchanged. You can remove the exception on the customer domain (Domains tab).",
            s.origin_hostname
        ))
        .org(s.org_id.as_uuid())
        .resource(s.resource_id.as_uuid())
        .link(format!("/resources/{}/domains", s.resource_id))
        .coalesce(format!("{kind}:{}:{host}", s.zone_id))
        .meta(json!({"zone": s.zone_name, "zone_id": s.zone_id, "hostname": host,
                     "origin_hostname": s.origin_hostname}))
}

/// `cloudflare.token_expiring`.
#[must_use]
pub fn cloudflare_token_expiring(c: &kubeify_db::cloudflare::Connection, days_left: i64) -> Event {
    let when = match days_left {
        ..=0 => "today".to_owned(),
        1 => "within a day".to_owned(),
        n => format!("in {n} days"),
    };
    let mut e = Event::new(
        "cloudflare.token_expiring",
        format!("Cloudflare token of connection {} expires {when}", c.name),
    )
    .severity(Severity::Warning)
    .detail(
        "Create a new token in Cloudflare (or extend this one) and replace it on the connection.",
    )
    .link(cloudflare_link(c))
    .coalesce(format!("cloudflare.token_expiring:{}", c.id))
    .meta(json!({"connection_id": c.id, "name": c.name, "days_left": days_left}));
    if let Some(o) = c.org_id {
        e = e.org(o.as_uuid());
    }
    e
}

/// `certificate.expiring` for a public database whose certificate renewal
/// or delivery keeps failing (the same event as other certificates, so the
/// same subscriptions receive it).
#[must_use]
pub fn database_certificate_failing(
    r: &kubeify_db::deploy::Resource,
    days_left: i64,
    error: &str,
) -> Event {
    let when = match days_left {
        0 => "has expired".to_owned(),
        1 => "expires within a day".to_owned(),
        n => format!("expires in {n} days"),
    };
    Event::new(
        "certificate.expiring",
        format!("TLS certificate of database {} {when}", r.slug),
    )
    .severity(Severity::Error)
    .detail(format!(
        "Renewing or delivering its certificate keeps failing; Kubeify retries automatically. Last error: {error}"
    ))
    .org(r.org_id.as_uuid())
    .project(r.project_id.as_uuid())
    .environment(r.environment_id.as_uuid())
    .resource(r.id.as_uuid())
    .link(format!("/resources/{}", r.id))
    .coalesce(format!("certificate.expiring:database:{}", r.id))
    .meta(json!({
        "resource_id": r.id,
        "days_left": days_left,
        "source": "database",
    }))
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// `server.offline`.
#[must_use]
pub fn server_offline(server: Uuid, name: &str) -> Event {
    Event::new("server.offline", format!("Server {name} is offline"))
        .server(server)
        .detail("No heartbeat from its agent. Workloads on it may be unreachable.")
        .link(format!("/servers/{server}"))
        .coalesce(format!("server.offline:{server}"))
        .meta(json!({"server_id": server, "server_name": name}))
}

/// Announces servers that stayed offline for longer than `grace` (once per
/// outage; a server that reconnects within the grace period is never
/// announced) and forgets the announcement of servers back online. Run by
/// the agents leader after its offline sweep.
pub async fn announce_offline_servers(pool: &kubeify_db::PgPool, grace: std::time::Duration) {
    let r = async {
        let before = time::OffsetDateTime::now_utc()
            - time::Duration::try_from(grace).unwrap_or(time::Duration::MINUTE);
        // One transaction for both (fewer round trips on every sweep).
        let mut tx = pool.begin().await?;
        kubeify_db::notify::clear_online_servers(&mut *tx).await?;
        let due = kubeify_db::notify::claim_offline_servers(&mut *tx, before).await?;
        for (id, name) in &due {
            tracing::info!(server = %id, %name, "announcing server offline");
            super::emit(&mut tx, server_offline(*id, name)).await?;
        }
        tx.commit().await?;
        Ok::<(), kubeify_db::DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot announce offline servers");
    }
}

/// The event of a host maintenance action (`disk.low`, `update.*`).
#[must_use]
pub fn host(action: &str, server: Uuid, name: &str, meta: &Value) -> Option<Event> {
    let e = match action {
        "disk.low" => {
            let free = meta.get("free_percent").and_then(Value::as_f64).unwrap_or(0.0);
            Event::new("disk.low", format!("Server {name} is low on disk space"))
                .detail(format!(
                    "{free:.1}% of the root filesystem is free (threshold {}%).",
                    meta.get("threshold_percent").and_then(Value::as_i64).unwrap_or(0)
                ))
                .link(format!("/servers/{server}/updates"))
                .coalesce(format!("disk.low:{server}"))
                .meta(json!({
                    "free_percent": meta.get("free_percent"),
                    "available_bytes": meta.get("available_bytes"),
                    "total_bytes": meta.get("total_bytes"),
                }))
        }
        "update.available" => {
            let security = meta.get("security_updates").and_then(Value::as_u64).unwrap_or(0);
            let items = meta.get("items").and_then(Value::as_array).map_or(0, Vec::len);
            let mut e = Event::new("update.available", format!("Updates available for server {name}"))
                .detail(if security > 0 {
                    format!("{items} components can be updated, with {security} security updates.")
                } else {
                    format!("{items} components can be updated.")
                })
                .link(format!("/servers/{server}/updates"))
                .meta(json!({"items": meta.get("items"), "security_updates": security}));
            if security > 0 {
                e = e.severity(Severity::Warning);
            }
            e
        }
        "update.succeeded" => Event::new("update.succeeded", format!("Server {name} was updated"))
            .link(format!("/servers/{server}/updates"))
            .meta(json!({"run_id": meta.get("run_id"), "kind": meta.get("kind"), "reboot_required": meta.get("reboot_required")})),
        "update.failed" => {
            let rolled_back = meta.get("rolled_back").and_then(Value::as_bool).unwrap_or(false);
            Event::new("update.failed", format!("Update of server {name} failed"))
                .detail(format!(
                    "{}{}",
                    text(meta, "error_message").unwrap_or_default(),
                    if rolled_back { " It was rolled back." } else { "" }
                ))
                .link(format!("/servers/{server}/updates"))
                .meta(json!({"run_id": meta.get("run_id"), "kind": meta.get("kind"), "rolled_back": rolled_back, "error_code": meta.get("error_code")}))
        }
        "update.automatic" => {
            let security = meta.get("security_updates").and_then(Value::as_u64).unwrap_or(0);
            Event::new(
                "update.automatic",
                format!("Security updates started on server {name}"),
            )
            .detail(format!(
                "{security} security update{} install automatically in the maintenance window{}. Nothing reboots automatically.",
                if security == 1 { "" } else { "s" },
                if meta.get("restarts_docker").and_then(Value::as_bool) == Some(true) {
                    "; Docker restarts, so the server's workloads stop and start again"
                } else {
                    ""
                }
            ))
            .link(format!("/servers/{server}/updates"))
            .meta(json!({"run_id": meta.get("run_id"), "security_updates": security}))
        }
        _ => return None,
    };
    Some(
        e.server(server)
            .meta_merge(json!({"server_id": server, "server_name": name})),
    )
}

impl Event {
    fn meta_merge(mut self, extra: Value) -> Self {
        if let (Some(m), Value::Object(x)) = (self.metadata.as_object_mut(), extra) {
            for (k, v) in x {
                m.entry(k).or_insert(v);
            }
        }
        self
    }
}

/// `vulnerability.found` on a resource (`target`) whose current release
/// runs an image with fixable critical or high vulnerabilities.
#[must_use]
pub fn vulnerability_found(target: &AuditTarget, slug: &str, meta: &Value) -> Event {
    let n = |k: &str| meta.get(k).and_then(Value::as_u64).unwrap_or(0);
    let (critical, high) = (n("fixable_critical"), n("fixable_high"));
    let count = critical + high;
    let ids: Vec<&str> = meta
        .get("top")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let image = meta
        .get("image")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let resource = target.id.clone().unwrap_or_default();
    let mut e = Event::new(
        "vulnerability.found",
        format!(
            "{slug}: {count} fixable critical or high vulnerabilit{}",
            if count == 1 { "y" } else { "ies" }
        ),
    )
    .scope_of(target)
    .detail(format!(
        "{critical} critical and {high} high in {image} have a fixed version{}. Rebuild or redeploy to pick up the fixes.",
        if ids.is_empty() {
            String::new()
        } else {
            format!(" ({})", ids.join(", "))
        }
    ))
    .link(format!("/resources/{resource}/security"))
    .meta(meta.clone());
    if critical > 0 {
        e = e.severity(Severity::Error);
    }
    e
}

/// `kubeify.update_available`.
#[must_use]
pub fn kubeify_update_available(version: &str, current: &str) -> Event {
    Event::new(
        "kubeify.update_available",
        format!("Kubeify {version} is available"),
    )
    .detail(format!("This installation runs {current}."))
    .link("/settings/instance/updates")
    .meta(json!({"version": version, "current_version": current}))
}

/// A security event about `user`'s account (emailed to them directly by
/// the sign-in flows; routed to org channels by rules).
#[must_use]
pub fn security(
    kind: &'static str,
    user: Uuid,
    email: &str,
    title: &str,
    detail: &str,
    meta: Value,
) -> Event {
    Event::new(kind, format!("{title}: {email}"))
        .subject(user)
        .actor(email)
        .detail(detail)
        .link("/settings/audit")
        .meta(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Council R2 (DS 9 D): partial backups and failed restore tests keep
    /// their safe, useful detail.
    #[test]
    fn backup_failures_keep_safe_detail() {
        let (code, d) = backup_failure(
            "backup.partial",
            &json!({"destinations": 3, "destinations_ok": 1, "error_code": "destination_auth"}),
        )
        .unwrap();
        assert_eq!(code, "destination_auth");
        assert!(d.starts_with("2 of 3 destinations failed."), "{d}");
        let (code, _) = backup_failure(
            "backup.partial",
            &json!({"destinations": 2, "destinations_ok": 1, "error_code": "whatever"}),
        )
        .unwrap();
        assert_eq!(code, "destination_failed");
        let (code, d) = backup_failure(
            "backup.restore_test_failed",
            &json!({"message": "the verification exited with status 3", "output": "secret?"}),
        )
        .unwrap();
        assert_eq!(code, "verification_failed");
        assert!(d.contains("exited with status 3"), "{d}");
        assert!(!d.contains("secret"), "{d}");
        // Anything else is still reduced to a code.
        let (code, d) = backup_failure(
            "backup.restore_test_failed",
            &json!({"message": "pg_restore: password=hunter2 rejected"}),
        )
        .unwrap();
        assert_ne!(code, "verification_failed");
        assert!(!d.contains("hunter2"), "{d}");
    }

    #[test]
    fn host_events_map() {
        let s = Uuid::now_v7();
        let e = host(
            "disk.low",
            s,
            "db-1",
            &json!({"free_percent": 4.25, "threshold_percent": 10}),
        )
        .unwrap();
        assert_eq!(e.kind, "disk.low");
        assert_eq!(
            e.coalesce_key.as_deref(),
            Some(format!("disk.low:{s}").as_str())
        );
        assert!(
            e.detail
                .as_deref()
                .unwrap()
                .contains("4.2% of the root filesystem")
        );
        assert_eq!(e.metadata["server_name"], "db-1");
        let u = host(
            "update.available",
            s,
            "db-1",
            &json!({"items": [{}, {}], "security_updates": 3}),
        )
        .unwrap();
        assert_eq!(u.severity, Severity::Warning);
        assert!(host("docker.prune", s, "x", &json!({})).is_none());
    }

    #[test]
    fn server_offline_coalesces() {
        let s = Uuid::now_v7();
        let e = server_offline(s, "web-1");
        assert_eq!(e.coalesce_key, Some(format!("server.offline:{s}")));
        assert_eq!(e.server_id, Some(s));
        assert_eq!(e.org_id, None);
    }

    /// Raw backup/restore errors become the Activity feed's codes.
    #[test]
    fn backup_failures_are_summarised() {
        let (code, d) = failure_detail(
            &json!({"error": "destination 7f3c: unreachable: s3.internal.corp:9000/x connect failed"}),
            &["error"],
        )
        .unwrap();
        assert_eq!(code, "destination_unreachable");
        assert!(d.contains("could not be reached") && !d.contains("internal.corp"));
        let (code, d) = failure_detail(
            &json!({"message": "pg_dump: connection to /var/run/postgresql failed"}),
            &["error", "message"],
        )
        .unwrap();
        assert_eq!(code, "source_failed");
        assert!(!d.contains("/var/run"));
        assert!(failure_detail(&json!({"reason": "slot skipped"}), &["error"]).is_none());
        assert!(failure_detail(&json!({"error": "  "}), &["error"]).is_none());
    }

    #[test]
    fn security_events_carry_the_subject() {
        let u = Uuid::now_v7();
        let e = security(
            "security.token_created",
            u,
            "a@b.c",
            "API token created",
            "Token “ci”",
            json!({"token_name": "ci"}),
        );
        assert_eq!(e.subject_user_id, Some(u));
        assert_eq!(e.title, "API token created: a@b.c");
    }
}
