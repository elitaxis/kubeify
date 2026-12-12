//! The event model and catalogue (version [`VERSION`]).
//!
//! An [`Event`] is what happened, with its scope (org, project,
//! environment, resource, server, or a person's account), a severity, a
//! one-line title, an optional detail, a dashboard link and metadata that
//! never holds secrets (it goes through the audit redaction). Sources build
//! one with [`Event::new`] and hand it to [`super::emit`] inside their own
//! transaction.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// Version of the event schema (webhook payloads carry it).
pub const VERSION: i16 = 1;

/// How serious an event is (ordered).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = NotificationSeverity)]
pub enum Severity {
    /// Something happened.
    Info,
    /// Worth a look.
    Warning,
    /// Something failed.
    Error,
    /// Act now.
    Critical,
}

impl Severity {
    /// Wire/database form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// Parses the wire form (unknown: `None`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Self::Info,
            "warning" => Self::Warning,
            "error" => Self::Error,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

/// Who may hear about an event personally (and see it in their own
/// delivery log). Org channels are routed by the org's rules instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// Readers of the resource (`resource:read`), or of the project or
    /// environment (`project:read`) when the event has no resource.
    Resource,
    /// People who may approve the request (`deploy:approve`, the approver
    /// role, not the requester).
    Approvers,
    /// Org members (`org:read`); instance-owned objects: instance admins.
    Org,
    /// Readers of the server pool (`instance:servers` or an org-level
    /// `server:read`).
    ServerPool,
    /// Instance admins who manage Kubeify updates (`instance:update`).
    InstanceUpdate,
    /// The org's notification managers (`notification:manage`).
    NotificationManagers,
    /// Only the account it is about (emailed directly by the sign-in
    /// flows; never a personal delivery here).
    Subject,
}

/// One kind of event in the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindInfo {
    /// Kind (`deploy.failed`).
    pub kind: &'static str,
    /// Group (`deploy`); rules may name `deploy.*`.
    pub group: &'static str,
    /// Short label for settings screens.
    pub label: &'static str,
    /// When it is emitted.
    pub description: &'static str,
    /// Usual severity (sources may raise it).
    pub severity: Severity,
    /// Who may hear about it personally.
    pub audience: Audience,
}

const fn kind(
    kind: &'static str,
    group: &'static str,
    label: &'static str,
    description: &'static str,
    severity: Severity,
    audience: Audience,
) -> KindInfo {
    KindInfo {
        kind,
        group,
        label,
        description,
        severity,
        audience,
    }
}

/// Every event kind Kubeify emits.
pub const CATALOGUE: &[KindInfo] = &[
    kind(
        "deploy.started",
        "deploy",
        "Deploy started",
        "A deploy, redeploy or rollback was queued.",
        Severity::Info,
        Audience::Resource,
    ),
    kind(
        "deploy.succeeded",
        "deploy",
        "Deploy succeeded",
        "A deploy, redeploy or rollback finished and the new release is serving.",
        Severity::Info,
        Audience::Resource,
    ),
    kind(
        "deploy.failed",
        "deploy",
        "Deploy failed",
        "A deployment (or a restart, stop, start or scale) failed.",
        Severity::Error,
        Audience::Resource,
    ),
    kind(
        "approval.requested",
        "approval",
        "Approval requested",
        "A deploy to a protected environment waits for approval.",
        Severity::Warning,
        Audience::Approvers,
    ),
    kind(
        "backup.succeeded",
        "backup",
        "Backup succeeded",
        "Every destination has the backup.",
        Severity::Info,
        Audience::Resource,
    ),
    kind(
        "backup.partial",
        "backup",
        "Backup partly failed",
        "Some destinations have the backup, some failed.",
        Severity::Warning,
        Audience::Resource,
    ),
    kind(
        "backup.failed",
        "backup",
        "Backup failed",
        "No destination has the backup (or the source failed).",
        Severity::Error,
        Audience::Resource,
    ),
    kind(
        "backup.missed",
        "backup",
        "Backup missed",
        "A scheduled backup slot was skipped.",
        Severity::Warning,
        Audience::Resource,
    ),
    kind(
        "backup.restore_test_failed",
        "backup",
        "Restore test failed",
        "The automatic restore test of a backup failed.",
        Severity::Error,
        Audience::Resource,
    ),
    kind(
        "restore.succeeded",
        "backup",
        "Restore succeeded",
        "A restore finished.",
        Severity::Info,
        Audience::Resource,
    ),
    kind(
        "restore.failed",
        "backup",
        "Restore failed",
        "A restore failed.",
        Severity::Error,
        Audience::Resource,
    ),
    kind(
        "certificate.expiring",
        "certificate",
        "Certificate expiring",
        "A certificate in use expires within 21 days and has not been renewed.",
        Severity::Warning,
        Audience::Org,
    ),
    kind(
        "certificate.issue_failed",
        "certificate",
        "Certificate not issued",
        "A routed name still has no certificate: its first order failed three times in a row.",
        Severity::Error,
        Audience::Org,
    ),
    kind(
        "cloudflare.connection_failing",
        "cloudflare",
        "Cloudflare connection failing",
        "Cloudflare refused a connection's API token (invalid, disabled or expired): DNS-01 certificates and everything else that uses it stop working.",
        Severity::Error,
        Audience::Org,
    ),
    kind(
        "cloudflare.token_expiring",
        "cloudflare",
        "Cloudflare token expiring",
        "A Cloudflare connection's API token expires within 14 days.",
        Severity::Warning,
        Audience::Org,
    ),
    kind(
        "cloudflare.zone_not_active",
        "cloudflare",
        "Cloudflare zone not active",
        "Names meant to be proxied wait in a Cloudflare zone that is not active yet (its nameservers do not point at Cloudflare): nothing is published there until it is.",
        Severity::Warning,
        Audience::Org,
    ),
    kind(
        "cloudflare.policy_conflict",
        "cloudflare",
        "Cloudflare name needs a decision",
        "A name Cloudflare proxies with Kubeify's SSL Full (strict) rule or origin-pull certificate got a conflict (records Kubeify did not create, names under its wildcard, or another origin-pull certificate): Kubeify keeps what it set up and waits for a decision.",
        Severity::Warning,
        Audience::Org,
    ),
    kind(
        "cloudflare.ssl_strict_blocked",
        "cloudflare",
        "Cloudflare names not published",
        "Kubeify cannot make Cloudflare check the origin's certificate for names meant to be proxied (the token lacks Config Rules Edit, and the zone is not Full (strict) or its rules cannot be read): they are not published until that is fixed.",
        Severity::Warning,
        Audience::Org,
    ),
    kind(
        "cloudflare.custom_hostname_failed",
        "cloudflare",
        "Customer domain not validated",
        "Cloudflare stopped validating a customer domain (its CNAME or ownership record is missing for too long, or Cloudflare blocked it).",
        Severity::Error,
        Audience::Org,
    ),
    kind(
        "cloudflare.custom_hostname_certificate",
        "cloudflare",
        "Customer domain certificate problem",
        "Cloudflare could not issue, validate or renew a customer domain's certificate.",
        Severity::Error,
        Audience::Org,
    ),
    kind(
        "cloudflare.custom_hostnames_ssl_full",
        "cloudflare",
        "Customer domains set to SSL Full",
        "Cloudflare refused Full (strict) for a customer domain (526), so Kubeify set SSL Full for the zone's customer domains with its own configuration rule.",
        Severity::Warning,
        Audience::Org,
    ),
    kind(
        "server.offline",
        "server",
        "Server offline",
        "A server's agent stopped reporting.",
        Severity::Error,
        Audience::ServerPool,
    ),
    kind(
        "disk.low",
        "server",
        "Disk space low",
        "A server's root filesystem is below the free-space threshold.",
        Severity::Warning,
        Audience::ServerPool,
    ),
    kind(
        "update.available",
        "update",
        "Host updates available",
        "New OS packages, Docker, k3s or agent versions are available for a server.",
        Severity::Info,
        Audience::ServerPool,
    ),
    kind(
        "update.succeeded",
        "update",
        "Host update succeeded",
        "A host update or reboot finished and was verified.",
        Severity::Info,
        Audience::ServerPool,
    ),
    kind(
        "update.failed",
        "update",
        "Host update failed",
        "A host update failed (and may have been rolled back).",
        Severity::Error,
        Audience::ServerPool,
    ),
    kind(
        "update.automatic",
        "update",
        "Automatic security update",
        "Security updates of a server's packages started automatically in its maintenance window.",
        Severity::Info,
        Audience::ServerPool,
    ),
    kind(
        "vulnerability.found",
        "vulnerability",
        "Fixable vulnerabilities found",
        "A scan found critical or high vulnerabilities with a fix in an image a resource runs.",
        Severity::Warning,
        Audience::Resource,
    ),
    kind(
        "kubeify.update_available",
        "update",
        "Kubeify update available",
        "A newer signed Kubeify release is available.",
        Severity::Info,
        Audience::InstanceUpdate,
    ),
    kind(
        "security.new_sign_in",
        "security",
        "New sign-in",
        "Someone signed in to an account from a new device.",
        Severity::Warning,
        Audience::Subject,
    ),
    kind(
        "security.two_factor_disabled",
        "security",
        "Two-factor turned off",
        "Two-factor authentication was turned off for an account.",
        Severity::Warning,
        Audience::Subject,
    ),
    kind(
        "security.factor_added",
        "security",
        "Sign-in factor added",
        "An authenticator app or passkey was added to an account.",
        Severity::Info,
        Audience::Subject,
    ),
    kind(
        "security.token_created",
        "security",
        "API token created",
        "An API token was created for an account.",
        Severity::Info,
        Audience::Subject,
    ),
    kind(
        "security.brute_force",
        "security",
        "Repeated failed sign-ins",
        "Repeated failed sign-ins on an account (possible brute force).",
        Severity::Critical,
        Audience::Subject,
    ),
    kind(
        "notification.channel_disabled",
        "notification",
        "Channel turned off",
        "Kubeify turned a notification channel off after repeated delivery failures.",
        Severity::Error,
        Audience::NotificationManagers,
    ),
];

/// Groups, in display order.
pub const GROUPS: &[(&str, &str)] = &[
    ("deploy", "Deploys"),
    ("approval", "Approvals"),
    ("backup", "Backups and restores"),
    ("certificate", "Certificates"),
    ("cloudflare", "Cloudflare"),
    ("server", "Servers"),
    ("update", "Updates"),
    ("vulnerability", "Vulnerabilities"),
    ("security", "Security"),
    ("notification", "Notifications"),
];

/// The catalogue entry of `kind`.
#[must_use]
pub fn info(kind: &str) -> Option<&'static KindInfo> {
    CATALOGUE.iter().find(|k| k.kind == kind)
}

/// Whether `selector` (a kind, `group.*` or `*`) names a known kind or
/// group.
#[must_use]
pub fn valid_selector(selector: &str) -> bool {
    if selector == "*" {
        return true;
    }
    if let Some(group) = selector.strip_suffix(".*") {
        return GROUPS.iter().any(|(g, _)| *g == group);
    }
    info(selector).is_some()
}

/// Whether one of `selectors` matches `kind`.
#[must_use]
pub fn selected(selectors: &[String], kind: &str) -> bool {
    let group = info(kind).map(|k| k.group);
    selectors.iter().any(|s| {
        s == "*"
            || s == kind
            || s.strip_suffix(".*")
                .is_some_and(|g| Some(g) == group && !g.is_empty())
    })
}

/// An event to emit.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// ID (also the webhook payload's `id`).
    pub id: Uuid,
    /// Kind from [`CATALOGUE`].
    pub kind: &'static str,
    /// Severity.
    pub severity: Severity,
    /// Org (`None`: instance-wide, or about a person's account).
    pub org_id: Option<Uuid>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// Resource.
    pub resource_id: Option<Uuid>,
    /// Server.
    pub server_id: Option<Uuid>,
    /// Whose account (security events).
    pub subject_user_id: Option<Uuid>,
    /// Who caused it (a label: an email, `system`).
    pub actor: Option<String>,
    /// One line, plain text.
    pub title: String,
    /// More detail, plain text.
    pub detail: Option<String>,
    /// Dashboard path (`/resources/<id>/deployments`).
    pub link: Option<String>,
    /// Safe metadata (secret-looking keys are redacted).
    pub metadata: Value,
    /// Bursts with the same key coalesce per target.
    pub coalesce_key: Option<String>,
    /// When.
    pub occurred_at: OffsetDateTime,
}

/// Longest title and detail stored.
const MAX_TITLE: usize = 300;
const MAX_DETAIL: usize = 2000;

fn clip(s: &str, max: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.chars().count() <= max {
        return clean.to_owned();
    }
    let mut out: String = clean.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

impl Event {
    /// A new event of `kind` (from [`CATALOGUE`]) with its usual severity.
    #[must_use]
    pub fn new(kind: &'static str, title: impl AsRef<str>) -> Self {
        debug_assert!(info(kind).is_some(), "unknown event kind {kind}");
        Self {
            id: Uuid::now_v7(),
            kind,
            severity: info(kind).map_or(Severity::Info, |k| k.severity),
            org_id: None,
            project_id: None,
            environment_id: None,
            resource_id: None,
            server_id: None,
            subject_user_id: None,
            actor: None,
            title: clip(title.as_ref(), MAX_TITLE).replace('\n', " "),
            detail: None,
            link: None,
            metadata: Value::Object(Map::new()),
            coalesce_key: None,
            occurred_at: OffsetDateTime::now_utc(),
        }
    }

    /// Sets the severity.
    #[must_use]
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    /// Scopes to an org.
    #[must_use]
    pub fn org(mut self, org: Uuid) -> Self {
        self.org_id = Some(org);
        self
    }

    /// Scopes to a project.
    #[must_use]
    pub fn project(mut self, project: Uuid) -> Self {
        self.project_id = Some(project);
        self
    }

    /// Scopes to an environment.
    #[must_use]
    pub fn environment(mut self, env: Uuid) -> Self {
        self.environment_id = Some(env);
        self
    }

    /// Scopes to a resource.
    #[must_use]
    pub fn resource(mut self, resource: Uuid) -> Self {
        self.resource_id = Some(resource);
        self
    }

    /// Scopes to a server.
    #[must_use]
    pub fn server(mut self, server: Uuid) -> Self {
        self.server_id = Some(server);
        self
    }

    /// About a person's account.
    #[must_use]
    pub fn subject(mut self, user: Uuid) -> Self {
        self.subject_user_id = Some(user);
        self
    }

    /// Who caused it.
    #[must_use]
    pub fn actor(mut self, label: impl AsRef<str>) -> Self {
        self.actor = Some(clip(label.as_ref(), 200));
        self
    }

    /// More detail.
    #[must_use]
    pub fn detail(mut self, d: impl AsRef<str>) -> Self {
        let d = clip(d.as_ref(), MAX_DETAIL);
        self.detail = (!d.is_empty()).then_some(d);
        self
    }

    /// Dashboard path (must start with `/`).
    #[must_use]
    pub fn link(mut self, path: impl Into<String>) -> Self {
        let p = path.into();
        self.link = p.starts_with('/').then_some(p);
        self
    }

    /// Metadata (secret-looking keys are redacted).
    #[must_use]
    pub fn meta(mut self, v: Value) -> Self {
        self.metadata = crate::audit::redact(v);
        self
    }

    /// Coalescing key for bursts (`server.offline:<id>`).
    #[must_use]
    pub fn coalesce(mut self, key: impl Into<String>) -> Self {
        self.coalesce_key = Some(key.into());
        self
    }

    /// The outbox row.
    #[must_use]
    pub fn to_stored(&self) -> kubeify_db::notify::StoredEvent {
        kubeify_db::notify::StoredEvent {
            id: self.id,
            version: VERSION,
            kind: self.kind.to_owned(),
            severity: self.severity.as_str().to_owned(),
            org_id: self.org_id,
            project_id: self.project_id,
            environment_id: self.environment_id,
            resource_id: self.resource_id,
            server_id: self.server_id,
            subject_user_id: self.subject_user_id,
            actor: self.actor.clone(),
            title: self.title.clone(),
            detail: self.detail.clone(),
            link: self.link.clone(),
            metadata: self.metadata.clone(),
            coalesce_key: self.coalesce_key.clone(),
            occurred_at: self.occurred_at,
            dispatched_at: None,
        }
    }
}

/// A catalogue entry for the API.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = NotificationEventKind)]
pub struct EventKindView {
    /// Kind (`deploy.failed`).
    pub kind: String,
    /// Group (`deploy`).
    pub group: String,
    /// Short label.
    pub label: String,
    /// When it is emitted.
    pub description: String,
    /// Usual severity.
    pub severity: Severity,
    /// Security alerts about the reader's own account are always emailed
    /// and cannot be turned off; this kind cannot be chosen for personal
    /// email.
    pub personal: bool,
}

/// A group for the API.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = NotificationEventGroup)]
pub struct EventGroupView {
    /// Group (`deploy`).
    pub group: String,
    /// Label.
    pub label: String,
}

/// The catalogue for the API.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = NotificationCatalog)]
pub struct CatalogueView {
    /// Schema version of events and webhook payloads.
    pub version: i16,
    /// Groups.
    pub groups: Vec<EventGroupView>,
    /// Kinds.
    pub kinds: Vec<EventKindView>,
}

/// The catalogue for the API.
#[must_use]
pub fn catalogue_view() -> CatalogueView {
    CatalogueView {
        version: VERSION,
        groups: GROUPS
            .iter()
            .map(|(g, l)| EventGroupView {
                group: (*g).to_owned(),
                label: (*l).to_owned(),
            })
            .collect(),
        kinds: CATALOGUE
            .iter()
            .map(|k| EventKindView {
                kind: k.kind.to_owned(),
                group: k.group.to_owned(),
                label: k.label.to_owned(),
                description: k.description.to_owned(),
                severity: k.severity,
                personal: k.audience != Audience::Subject,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalogue_is_consistent() {
        let mut seen = std::collections::HashSet::new();
        for k in CATALOGUE {
            assert!(seen.insert(k.kind), "duplicate {}", k.kind);
            assert!(GROUPS.iter().any(|(g, _)| *g == k.group), "{}", k.kind);
            assert!(valid_selector(k.kind));
        }
        for (g, _) in GROUPS {
            assert!(CATALOGUE.iter().any(|k| k.group == *g), "empty group {g}");
        }
    }

    #[test]
    fn selectors() {
        let s = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(selected(&s(&["deploy.*"]), "deploy.failed"));
        assert!(selected(&s(&["*"]), "server.offline"));
        assert!(
            selected(&s(&["backup.*"]), "restore.failed"),
            "restores are in the backup group"
        );
        assert!(selected(&s(&["server.*"]), "disk.low"));
        assert!(!selected(&s(&["deploy.succeeded"]), "deploy.failed"));
        assert!(!selected(&s(&[]), "deploy.failed"));
        assert!(!selected(&s(&[".*"]), "deploy.failed"));
        assert!(valid_selector("deploy.*") && valid_selector("*") && valid_selector("disk.low"));
        assert!(
            !valid_selector("deploy.exploded") && !valid_selector("nope.*") && !valid_selector("")
        );
    }

    #[test]
    fn severity_order_and_parse() {
        assert!(Severity::Info < Severity::Warning && Severity::Error < Severity::Critical);
        for s in [
            Severity::Info,
            Severity::Warning,
            Severity::Error,
            Severity::Critical,
        ] {
            assert_eq!(Severity::parse(s.as_str()), Some(s));
        }
        assert_eq!(Severity::parse("fatal"), None);
    }

    #[test]
    fn builder_cleans_text_and_redacts_metadata() {
        let e = Event::new("deploy.failed", "web\r\nfailed\u{7}")
            .detail("  ")
            .link("https://evil.example/x")
            .meta(json!({"password": "hunter2", "number": 3}));
        assert_eq!(e.title, "web  failed");
        assert_eq!(e.severity, Severity::Error);
        assert_eq!(e.detail, None);
        assert_eq!(e.link, None, "only dashboard paths");
        assert_eq!(e.metadata["number"], 3);
        assert!(!e.metadata.to_string().contains("hunter2"));
        let long = Event::new("deploy.failed", "x".repeat(1000));
        assert_eq!(long.title.chars().count(), MAX_TITLE);
    }

    /// The string literal right after `at` (whitespace skipped), if any.
    fn literal_at(text: &str, at: usize) -> Option<&str> {
        let rest = text[at..].trim_start();
        let rest = rest.strip_prefix('"')?;
        rest.find('"').map(|end| &rest[..end])
    }

    fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Every kind a source can emit is in the catalogue (a typo would
    /// otherwise only trip a `debug_assert!` at run time and route
    /// nowhere): the literal kinds passed to `Event::new` and
    /// `sources::security` anywhere in the server, and the kinds the
    /// sources pick in `match`es (`("backup.failed", title)`). Calls with
    /// a kind variable are only allowed in `sources.rs`, whose literals are
    /// all checked.
    #[test]
    fn every_emitted_kind_is_in_the_catalogue() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        let mut checked = 0;
        let mut unknown = Vec::new();
        let mut variable_calls = Vec::new();
        for file in &files {
            let full = std::fs::read_to_string(file).unwrap();
            // Production code only (tests build events of their own).
            let text = full.split("#[cfg(test)]").next().unwrap_or_default();
            let name = file.strip_prefix(&src).unwrap().display().to_string();
            for call in ["Event::new(", "sources::security("] {
                for (at, _) in text.match_indices(call) {
                    match literal_at(text, at + call.len()) {
                        Some(kind) => {
                            checked += 1;
                            if info(kind).is_none() {
                                unknown.push(format!("{name}: {kind}"));
                            }
                        }
                        None => variable_calls.push(name.clone()),
                    }
                }
            }
            if name.ends_with("notify/sources.rs") {
                // `("kind", title)` tuples and `security("kind", ...)`.
                for (at, _) in text.match_indices('(') {
                    let Some(lit) = literal_at(text, at + 1) else {
                        continue;
                    };
                    let after = text[at + 1..].trim_start()[lit.len() + 2..].trim_start();
                    let looks_like_kind = lit.split_once('.').is_some_and(|(g, k)| {
                        !g.is_empty()
                            && !k.is_empty()
                            && lit
                                .chars()
                                .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.')
                    });
                    if looks_like_kind && after.starts_with(',') {
                        checked += 1;
                        if info(lit).is_none() {
                            unknown.push(format!("{name}: {lit}"));
                        }
                    }
                }
            }
        }
        assert!(
            unknown.is_empty(),
            "kinds missing from CATALOGUE: {unknown:?}"
        );
        assert!(
            checked >= 20,
            "only {checked} kinds found: is the scan broken?"
        );
        assert!(
            variable_calls
                .iter()
                .all(|f| f.ends_with("notify/sources.rs")),
            "Event::new with a non-literal kind outside notify/sources.rs: {variable_calls:?}"
        );
    }
}
