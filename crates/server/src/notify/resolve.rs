//! Who hears about an event.
//!
//! **Org channels** follow the org's rules: for each channel, a project
//! rule (when the event is in that project) replaces the org default; the
//! rule must select the event's kind (`deploy.failed`, `deploy.*`, `*`)
//! at or above its minimum severity, and the channel must be on.
//! Instance-wide events (servers, host updates, Kubeify releases,
//! instance certificates) go through every org's defaults; security events
//! about an account through the defaults of the orgs that person belongs
//! to.
//!
//! **Personal email** goes to people who chose the kind in their settings
//! (default: `approval.requested` and `notification.channel_disabled`),
//! did not mute the project, and are
//! **allowed to read** the event's scope ([`may_receive`]). Security alerts
//! about one's own account are emailed by the sign-in flows themselves
//! (always on), so they never become personal deliveries here.

use std::collections::BTreeMap;

use kubeify_core::authz::{self, Actor, InstancePermission, Permission, Target};
use kubeify_core::{EnvironmentId, OrgId, ProjectId, ResourceId, RoleId, UserId};
use kubeify_db::notify::{CandidateRule, StoredEvent};
use serde_json::Value;
use uuid::Uuid;

use super::event::{Audience, Severity, info, selected};

/// Personal email kinds for people without stored settings.
pub const DEFAULT_PERSONAL: &[&str] = &["approval.requested", "notification.channel_disabled"];

fn severity_ok(event: Severity, min: &str) -> bool {
    Severity::parse(min).is_none_or(|m| event >= m)
}

/// The channels that get `ev` under `rules` (org defaults and the rules of
/// the event's project), deduplicated and sorted.
#[must_use]
pub fn channels_for(ev: &StoredEvent, rules: &[CandidateRule]) -> Vec<Uuid> {
    let severity = Severity::parse(&ev.severity).unwrap_or(Severity::Info);
    // channel -> (project rule, org default)
    let mut by_channel: BTreeMap<Uuid, (Option<&CandidateRule>, Option<&CandidateRule>)> =
        BTreeMap::new();
    for r in rules {
        if !r.channel_enabled {
            continue;
        }
        if ev.org_id.is_some_and(|o| o != r.org_id) {
            continue;
        }
        let entry = by_channel.entry(r.channel_id).or_default();
        match r.project_id {
            Some(p) if Some(p) == ev.project_id => entry.0 = Some(r),
            Some(_) => {}
            None => entry.1 = Some(r),
        }
    }
    by_channel
        .into_iter()
        .filter_map(|(channel, (project, default))| {
            let rule = project.or(default)?;
            (selected(&rule.events, &ev.kind) && severity_ok(severity, &rule.min_severity))
                .then_some(channel)
        })
        .collect()
}

/// A person's settings as they apply (stored or default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Personal {
    /// Kinds or groups.
    pub events: Vec<String>,
    /// Lowest severity.
    pub min_severity: String,
    /// Muted projects.
    pub muted: Vec<Uuid>,
}

impl Personal {
    /// From stored settings (`None`: defaults).
    #[must_use]
    pub fn from_stored(
        events: Option<Vec<String>>,
        min: Option<String>,
        muted: Option<Vec<Uuid>>,
    ) -> Self {
        Self {
            events: events
                .unwrap_or_else(|| DEFAULT_PERSONAL.iter().map(|s| (*s).to_owned()).collect()),
            min_severity: min.unwrap_or_else(|| "info".to_owned()),
            muted: muted.unwrap_or_default(),
        }
    }

    /// Whether this person wants `ev` emailed (before authorization).
    #[must_use]
    pub fn wants(&self, ev: &StoredEvent) -> bool {
        let severity = Severity::parse(&ev.severity).unwrap_or(Severity::Info);
        selected(&self.events, &ev.kind)
            && severity_ok(severity, &self.min_severity)
            && !ev.project_id.is_some_and(|p| self.muted.contains(&p))
    }
}

fn uuid_meta(meta: &Value, key: &str) -> Option<Uuid> {
    meta.get(key)
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
}

/// The most specific authorization target of an event in an org.
#[must_use]
pub fn target_of(ev: &StoredEvent) -> Option<Target> {
    let org_id = OrgId::from_uuid(ev.org_id?);
    let Some(project) = ev.project_id else {
        return Some(Target::Org { org_id });
    };
    let project_id = ProjectId::from_uuid(project);
    let Some(env) = ev.environment_id else {
        return Some(Target::Project { org_id, project_id });
    };
    let environment_id = EnvironmentId::from_uuid(env);
    Some(match ev.resource_id {
        Some(r) => Target::Resource {
            org_id,
            project_id,
            environment_id,
            resource_id: ResourceId::from_uuid(r),
        },
        None => Target::Environment {
            org_id,
            project_id,
            environment_id,
        },
    })
}

/// Whether `actor` may hear about `ev` personally: they must be allowed
/// to read what it is about.
#[must_use]
pub fn may_receive(actor: &Actor, ev: &StoredEvent) -> bool {
    let Some(k) = info(&ev.kind) else {
        return false;
    };
    match k.audience {
        Audience::Subject => false,
        Audience::Resource => match target_of(ev) {
            Some(t @ Target::Resource { .. }) => {
                authz::authorize(actor, Permission::ResourceRead, &t).is_ok()
            }
            Some(t @ (Target::Environment { .. } | Target::Project { .. })) => {
                authz::authorize(actor, Permission::ProjectRead, &t).is_ok()
            }
            _ => false,
        },
        Audience::Approvers => {
            let Some(Target::Environment { .. } | Target::Resource { .. }) = target_of(ev) else {
                return false;
            };
            let (Some(o), Some(p), Some(e)) = (ev.org_id, ev.project_id, ev.environment_id) else {
                return false;
            };
            let env = Target::Environment {
                org_id: OrgId::from_uuid(o),
                project_id: ProjectId::from_uuid(p),
                environment_id: EnvironmentId::from_uuid(e),
            };
            let role = uuid_meta(&ev.metadata, "approver_role_id").map(RoleId::from_uuid);
            let requester = uuid_meta(&ev.metadata, "requested_by").map(UserId::from_uuid);
            crate::deploy::controls::approvals::eligible(actor, &env, role, requester).is_ok()
        }
        Audience::Org => match ev.org_id {
            Some(o) => authz::authorize(
                actor,
                Permission::OrgRead,
                &Target::Org {
                    org_id: OrgId::from_uuid(o),
                },
            )
            .is_ok(),
            None => authz::authorize_instance(actor, InstancePermission::Settings).is_ok(),
        },
        Audience::ServerPool => authz::authorize_pool_read(actor).is_ok(),
        Audience::InstanceUpdate => {
            authz::authorize_instance(actor, InstancePermission::Update).is_ok()
        }
        Audience::NotificationManagers => ev.org_id.is_some_and(|o| {
            authz::authorize(
                actor,
                Permission::NotificationManage,
                &Target::Org {
                    org_id: OrgId::from_uuid(o),
                },
            )
            .is_ok()
        }),
    }
}

#[cfg(test)]
mod tests {
    use kubeify_core::authz::{BuiltinRole, Grant, Identity, Scope};
    use serde_json::json;
    use time::OffsetDateTime;

    use super::*;

    struct World {
        org: Uuid,
        project: Uuid,
        other_project: Uuid,
        env: Uuid,
    }

    fn world() -> World {
        World {
            org: Uuid::now_v7(),
            project: Uuid::now_v7(),
            other_project: Uuid::now_v7(),
            env: Uuid::now_v7(),
        }
    }

    fn event(kind: &str, severity: &str, w: &World) -> StoredEvent {
        StoredEvent {
            id: Uuid::now_v7(),
            version: 1,
            kind: kind.into(),
            severity: severity.into(),
            org_id: Some(w.org),
            project_id: Some(w.project),
            environment_id: Some(w.env),
            resource_id: Some(Uuid::now_v7()),
            server_id: None,
            subject_user_id: None,
            actor: None,
            title: "t".into(),
            detail: None,
            link: None,
            metadata: json!({}),
            coalesce_key: None,
            occurred_at: OffsetDateTime::now_utc(),
            dispatched_at: None,
        }
    }

    fn rule(
        w: &World,
        channel: Uuid,
        project: Option<Uuid>,
        events: &[&str],
        min: &str,
    ) -> CandidateRule {
        CandidateRule {
            org_id: w.org,
            project_id: project,
            channel_id: channel,
            events: events.iter().map(|s| (*s).to_owned()).collect(),
            min_severity: min.into(),
            channel_enabled: true,
        }
    }

    #[test]
    fn org_defaults_and_project_overrides() {
        let w = world();
        let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let rules = vec![
            rule(&w, a, None, &["deploy.*"], "info"),
            // Project rule mutes channel a for this project.
            rule(&w, a, Some(w.project), &[], "info"),
            rule(&w, b, None, &["deploy.failed"], "info"),
            rule(&w, c, None, &["*"], "error"),
            // Another project's rule does not apply.
            rule(&w, b, Some(w.other_project), &[], "info"),
        ];
        let ev = event("deploy.failed", "error", &w);
        let mut want = vec![b, c];
        want.sort();
        assert_eq!(channels_for(&ev, &rules), want);
        let ok = event("deploy.succeeded", "info", &w);
        assert_eq!(
            channels_for(&ok, &rules),
            Vec::<Uuid>::new(),
            "c wants errors only"
        );
        let mut other = event("deploy.started", "info", &w);
        other.project_id = Some(w.other_project);
        assert_eq!(channels_for(&other, &rules), vec![a]);
    }

    #[test]
    fn disabled_channels_and_other_orgs_are_skipped() {
        let w = world();
        let ch = Uuid::now_v7();
        let mut r = rule(&w, ch, None, &["*"], "info");
        r.channel_enabled = false;
        let ev = event("deploy.failed", "error", &w);
        assert!(channels_for(&ev, &[r]).is_empty());
        let mut foreign = rule(&w, ch, None, &["*"], "info");
        foreign.org_id = Uuid::now_v7();
        assert!(channels_for(&ev, &[foreign]).is_empty());
        // Instance-wide events (no org) use every org's defaults.
        let mut server = event("server.offline", "error", &w);
        server.org_id = None;
        server.project_id = None;
        let mut foreign = rule(&w, ch, None, &["server.*"], "info");
        foreign.org_id = Uuid::now_v7();
        assert_eq!(channels_for(&server, &[foreign]), vec![ch]);
    }

    #[test]
    fn personal_defaults_and_mutes() {
        let w = world();
        let p = Personal::from_stored(None, None, None);
        assert!(p.wants(&event("approval.requested", "warning", &w)));
        assert!(!p.wants(&event("deploy.failed", "error", &w)));
        let p = Personal::from_stored(
            Some(vec!["deploy.*".into()]),
            Some("error".into()),
            Some(vec![w.project]),
        );
        assert!(
            !p.wants(&event("deploy.failed", "error", &w)),
            "muted project"
        );
        let mut elsewhere = event("deploy.failed", "error", &w);
        elsewhere.project_id = Some(w.other_project);
        assert!(p.wants(&elsewhere));
        elsewhere.severity = "info".into();
        assert!(!p.wants(&elsewhere), "below the minimum");
    }

    fn actor(grants: Vec<Grant>) -> Actor {
        Actor::new(
            Identity::User {
                user_id: UserId::generate(),
            },
            false,
            grants,
        )
    }

    #[test]
    fn people_only_hear_about_what_they_can_read() {
        let w = world();
        let org = OrgId::from_uuid(w.org);
        let viewer_of_project = actor(vec![Grant::builtin(
            Scope::Project {
                org_id: org,
                project_id: ProjectId::from_uuid(w.project),
            },
            BuiltinRole::Viewer,
        )]);
        let viewer_elsewhere = actor(vec![Grant::builtin(
            Scope::Project {
                org_id: org,
                project_id: ProjectId::from_uuid(w.other_project),
            },
            BuiltinRole::Viewer,
        )]);
        let admin = actor(vec![Grant::builtin(
            Scope::Org { org_id: org },
            BuiltinRole::Admin,
        )]);
        let stranger = actor(vec![]);

        let deploy = event("deploy.failed", "error", &w);
        assert!(may_receive(&viewer_of_project, &deploy));
        assert!(may_receive(&admin, &deploy));
        assert!(
            !may_receive(&viewer_elsewhere, &deploy),
            "no access to the project"
        );
        assert!(!may_receive(&stranger, &deploy));

        // Approvals: only people who may approve (not viewers, not the requester).
        let mut approval = event("approval.requested", "warning", &w);
        assert!(!may_receive(&viewer_of_project, &approval));
        assert!(may_receive(&admin, &approval));
        approval.metadata = json!({"requested_by": admin.user_id().unwrap().as_uuid().to_string()});
        assert!(
            !may_receive(&admin, &approval),
            "the requester can't approve"
        );

        // Servers: org-level server:read.
        let mut offline = event("server.offline", "error", &w);
        offline.org_id = None;
        offline.project_id = None;
        offline.environment_id = None;
        offline.resource_id = None;
        assert!(may_receive(&admin, &offline));
        assert!(
            !may_receive(&viewer_of_project, &offline),
            "project grants don't show the pool"
        );

        // Security events are never personal deliveries (emailed directly).
        let mut sec = event("security.new_sign_in", "warning", &w);
        sec.org_id = None;
        assert!(!may_receive(&admin, &sec));

        // Channel turned off: notification managers only.
        let mut disabled = event("notification.channel_disabled", "error", &w);
        disabled.project_id = None;
        assert!(may_receive(&admin, &disabled));
        assert!(!may_receive(&viewer_of_project, &disabled));

        // Kubeify releases: instance admins only.
        let mut release = event("kubeify.update_available", "info", &w);
        release.org_id = None;
        assert!(!may_receive(&admin, &release));
        let instance_admin = Actor::new(
            Identity::User {
                user_id: UserId::generate(),
            },
            true,
            vec![],
        );
        assert!(may_receive(&instance_admin, &release));
    }
}
