//! The fixed list of permission strings.
//!
//! Permissions are `noun:verb` strings. They are part of the public API
//! contract (custom roles and API token scopes store them): never rename or
//! reuse one. Add new ones at the end of [`Permission::ALL`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The narrowest scope at which a permission is checked. A grant only
/// matches targets at or below its own scope, so e.g. `project:create`
/// (checked against the org) only works when held at org scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeLevel {
    /// Organization.
    Org,
    /// Project.
    Project,
    /// Environment.
    Environment,
    /// Resource (app, database, service, cron, volume).
    Resource,
}

macro_rules! permissions {
    ($( $(#[$m:meta])* $variant:ident = $s:literal, $level:ident, $desc:literal; )+) => {
        /// An org-level permission (granted through roles).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Permission {
            $( $(#[$m])* $variant, )+
        }

        impl Permission {
            /// Every permission, in catalogue order.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            /// The stable permission string (e.g. `deploy:create`).
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $s, )+ }
            }

            /// The narrowest scope the permission is checked at.
            #[must_use]
            pub const fn level(self) -> ScopeLevel {
                match self { $( Self::$variant => ScopeLevel::$level, )+ }
            }

            /// One-line description for UIs and docs.
            #[must_use]
            pub const fn description(self) -> &'static str {
                match self { $( Self::$variant => $desc, )+ }
            }
        }

        impl FromStr for Permission {
            type Err = UnknownPermission;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $( $s => Ok(Self::$variant), )+
                    other => Err(UnknownPermission(other.to_owned())),
                }
            }
        }
    };
}

permissions! {
    // Organization
    /// See the organization.
    OrgRead = "org:read", Org, "View the organization and its settings.";
    /// Rename the organization / change its slug.
    OrgManage = "org:manage", Org, "Rename the organization and change its profile.";
    /// Delete the organization (owner-only).
    OrgDelete = "org:delete", Org, "Delete the organization and everything in it (owners only).";
    /// Grant or revoke the Owner role (owner-only).
    OwnerManage = "owner:manage", Org, "Grant, change or revoke the Owner role (owners only).";
    /// See members, roles and invites.
    MemberRead = "member:read", Org, "View members, their roles and pending invites.";
    /// Add/remove members, change roles, invite.
    MemberManage = "member:manage", Org, "Add, remove and invite members and change their roles (never beyond the caller's own permissions).";
    /// Custom roles.
    RoleManage = "role:manage", Org, "Create, edit and delete custom roles.";
    /// Read the org audit log.
    AuditRead = "audit:read", Org, "View and export the organization's audit log.";
    /// Notification channels.
    NotificationManage = "notification:manage", Org, "Manage notification channels and org-wide notification rules.";
    /// Deploy controls and org settings.
    SettingsManage = "settings:manage", Org, "Manage deploy controls: runtime policies, quotas, protected environments, approvals, freeze windows and allowed sources.";
    /// Integrations with stored credentials.
    ProviderManage = "provider:manage", Org, "Manage integrations and their credentials: GitHub App installations, registries, DNS providers and backup destinations.";
    /// See servers.
    ServerRead = "server:read", Org, "View servers available to the organization and their health.";
    /// Manage servers.
    ServerManage = "server:manage", Org, "Manage servers used by the organization: labels, maintenance, updates, prune.";
    /// Host shell.
    HostShellOpen = "host_shell:open", Org, "Open a root shell on a server's host (recorded in the audit log).";

    // Projects and environments
    /// Create projects.
    ProjectCreate = "project:create", Org, "Create projects.";
    /// See projects.
    ProjectRead = "project:read", Project, "View the project and its environments.";
    /// Edit projects.
    ProjectUpdate = "project:update", Project, "Rename and edit the project.";
    /// Delete/restore projects.
    ProjectDelete = "project:delete", Project, "Delete the project (soft delete) and restore it within the recovery window.";
    /// Create environments.
    EnvironmentCreate = "environment:create", Project, "Create environments in the project.";
    /// Edit environments.
    EnvironmentUpdate = "environment:update", Environment, "Rename and edit the environment (protection needs settings:manage).";
    /// Delete/restore environments.
    EnvironmentDelete = "environment:delete", Environment, "Delete the environment (soft delete) and restore it within the recovery window.";

    // Resources
    /// See resources.
    ResourceRead = "resource:read", Resource, "View apps, databases, services, cron jobs and volumes, their status and deployment history.";
    /// Create resources.
    ResourceCreate = "resource:create", Environment, "Create apps, databases, services, cron jobs and volumes.";
    /// Edit resources.
    ResourceUpdate = "resource:update", Resource, "Change resource configuration (source, build, health checks, limits, replicas).";
    /// Delete resources.
    ResourceDelete = "resource:delete", Resource, "Delete resources (soft delete) and restore them.";
    /// Start/stop/restart/scale.
    ResourceOperate = "resource:operate", Resource, "Start, stop, restart and scale resources.";
    /// Read env vars (secrets masked).
    EnvRead = "env:read", Resource, "View environment variables; secret values are masked.";
    /// Reveal secret values.
    EnvReadSecret = "env:read_secret", Resource, "Reveal secret environment variable values and credentials (every read is audited).";
    /// Change env vars.
    EnvWrite = "env:write", Resource, "Create, change and delete environment variables and variable groups.";
    /// Deploy.
    DeployCreate = "deploy:create", Resource, "Trigger deploys and redeploys.";
    /// Approve deploys to protected environments.
    DeployApprove = "deploy:approve", Environment, "Approve deploys into protected environments (never one's own).";
    /// Roll back.
    DeployRollback = "deploy:rollback", Resource, "Roll back to a previous successful deployment.";
    /// Cancel deploys.
    DeployCancel = "deploy:cancel", Resource, "Cancel running or queued deploys.";
    /// Domains.
    DomainManage = "domain:manage", Resource, "Manage domains, redirects, middlewares and certificates.";
    /// Customer domains (Cloudflare for SaaS).
    CustomHostnameManage = "custom_hostname:manage", Resource, "Add and remove the customer domains of a resource (Cloudflare for SaaS); what an app's own API token needs to let its customers bring their domains.";
    /// Logs.
    LogRead = "log:read", Resource, "View live and historical logs.";
    /// Container terminal.
    TerminalOpen = "terminal:open", Resource, "Open a terminal in a container or pod (recorded in the audit log).";
    /// Browse volumes.
    VolumeRead = "volume:read", Resource, "Browse volume files (read-only).";
    /// Write volume files.
    VolumeWrite = "volume:write", Resource, "Upload, edit and delete volume files.";
    /// See backups.
    BackupRead = "backup:read", Resource, "View backups and their status.";
    /// Run backups.
    BackupCreate = "backup:create", Resource, "Run backups on demand.";
    /// Restore backups.
    BackupRestore = "backup:restore", Resource, "Restore backups, including over live data.";
    /// Backup schedules and retention.
    BackupManage = "backup:manage", Resource, "Manage backup schedules and retention, and delete backups.";

    // Deploy controls (Phase 4)
    /// Deploy during a freeze window.
    DeployOverrideFreeze = "deploy:override_freeze", Environment, "Deploy during a freeze window (a reason is required; recorded in the audit log).";
    /// Roll back a protected environment without approval.
    DeployEmergencyRollback = "deploy:emergency_rollback", Environment, "Roll back without waiting for approval and despite freeze windows (a reason is required; recorded in the audit log).";
}

impl Permission {
    /// Permissions only the Owner role can hold; custom roles can't include
    /// them.
    pub const OWNER_ONLY: &'static [Self] = &[Self::OrgDelete, Self::OwnerManage];

    /// Whether only owners can hold this permission.
    #[must_use]
    pub fn is_owner_only(self) -> bool {
        Self::OWNER_ONLY.contains(&self)
    }

    /// Bit index in a [`PermissionSet`].
    fn bit(self) -> u128 {
        // Variants are declared in `ALL` order with implicit discriminants
        // 0..n; a test pins n <= 128.
        1_u128 << (self as u32)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Permission {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Permission {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A string that is not a known permission.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown permission '{0}'")]
pub struct UnknownPermission(pub String);

impl crate::error::ValidationFailure for UnknownPermission {
    fn code(&self) -> &'static str {
        "unknown_permission"
    }
}

/// A set of [`Permission`]s (a bitset; cheap to copy).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PermissionSet(u128);

impl PermissionSet {
    /// No permissions.
    pub const EMPTY: Self = Self(0);

    /// Every permission.
    #[must_use]
    pub fn all() -> Self {
        Self::from_slice(Permission::ALL)
    }

    /// Builds a set.
    #[must_use]
    pub fn from_slice(perms: &[Permission]) -> Self {
        perms.iter().fold(Self::EMPTY, |s, p| s.with(*p))
    }

    /// Adds one.
    #[must_use]
    pub fn with(self, p: Permission) -> Self {
        Self(self.0 | p.bit())
    }

    /// Removes one.
    #[must_use]
    pub fn without(self, p: Permission) -> Self {
        Self(self.0 & !p.bit())
    }

    /// Membership.
    #[must_use]
    pub fn contains(self, p: Permission) -> bool {
        self.0 & p.bit() != 0
    }

    /// Union.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Intersection.
    #[must_use]
    pub fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether every permission of `other` is in `self`.
    #[must_use]
    pub fn is_superset(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// Permissions of `self` missing from `other`.
    #[must_use]
    pub fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterates in catalogue order.
    pub fn iter(self) -> impl Iterator<Item = Permission> {
        Permission::ALL
            .iter()
            .copied()
            .filter(move |p| self.contains(*p))
    }

    /// The permission strings, in catalogue order.
    #[must_use]
    pub fn to_strings(self) -> Vec<String> {
        self.iter().map(|p| p.as_str().to_owned()).collect()
    }

    /// Parses strings, collecting unknown ones separately (stored data
    /// written by a newer release may contain permissions this binary does
    /// not know; they are ignored, never granted).
    #[must_use]
    pub fn parse_lenient<S: AsRef<str>>(strings: &[S]) -> (Self, Vec<String>) {
        let mut set = Self::EMPTY;
        let mut unknown = Vec::new();
        for s in strings {
            match s.as_ref().parse::<Permission>() {
                Ok(p) => set = set.with(p),
                Err(e) => unknown.push(e.0),
            }
        }
        (set, unknown)
    }
}

impl FromIterator<Permission> for PermissionSet {
    fn from_iter<I: IntoIterator<Item = Permission>>(iter: I) -> Self {
        iter.into_iter().fold(Self::EMPTY, Self::with)
    }
}

impl fmt::Debug for PermissionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set()
            .entries(self.iter().map(Permission::as_str))
            .finish()
    }
}

impl Serialize for PermissionSet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for PermissionSet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Vec::<Permission>::deserialize(d)?;
        Ok(v.into_iter().collect())
    }
}

/// Install-wide permissions, held only by instance admins (D4). They are
/// separate from org roles: being an instance admin grants nothing inside
/// an org, and no org role grants any of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InstancePermission {
    /// General instance settings: registration mode, recovery window, audit retention.
    #[serde(rename = "instance:settings")]
    Settings,
    /// Sign-in providers (password policy, passkeys, OAuth/OIDC).
    #[serde(rename = "instance:auth_providers")]
    AuthProviders,
    /// Mail provider configuration and test sends.
    #[serde(rename = "instance:mail")]
    Mail,
    /// Kubeify self-update and update channel.
    #[serde(rename = "instance:update")]
    Update,
    /// The server pool: join tokens, adding and removing servers.
    #[serde(rename = "instance:servers")]
    Servers,
    /// Create organizations and list every organization.
    #[serde(rename = "instance:orgs")]
    Orgs,
    /// Manage user accounts (disable, delete, grant instance admin).
    #[serde(rename = "instance:users")]
    Users,
    /// Read and export instance-level audit events.
    #[serde(rename = "instance:audit")]
    Audit,
    /// Rotate encryption keys.
    #[serde(rename = "instance:keys")]
    Keys,
}

impl InstancePermission {
    /// Every instance permission.
    pub const ALL: &'static [Self] = &[
        Self::Settings,
        Self::AuthProviders,
        Self::Mail,
        Self::Update,
        Self::Servers,
        Self::Orgs,
        Self::Users,
        Self::Audit,
        Self::Keys,
    ];

    /// The stable string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Settings => "instance:settings",
            Self::AuthProviders => "instance:auth_providers",
            Self::Mail => "instance:mail",
            Self::Update => "instance:update",
            Self::Servers => "instance:servers",
            Self::Orgs => "instance:orgs",
            Self::Users => "instance:users",
            Self::Audit => "instance:audit",
            Self::Keys => "instance:keys",
        }
    }

    /// One-line description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Settings => {
                "Change instance settings: registration mode, recovery window, audit retention."
            }
            Self::AuthProviders => "Configure sign-in providers (password, passkeys, OAuth/OIDC).",
            Self::Mail => "Configure the mail provider and send test mail.",
            Self::Update => "Update Kubeify and choose the update channel.",
            Self::Servers => "Manage the server pool: join tokens, adding and removing servers.",
            Self::Orgs => "Create organizations and see every organization.",
            Self::Users => "Manage user accounts and instance admins.",
            Self::Audit => "View and export instance-level audit events.",
            Self::Keys => "Rotate encryption keys.",
        }
    }
}

impl fmt::Display for InstancePermission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InstancePermission {
    type Err = UnknownPermission;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| UnknownPermission(s.to_owned()))
    }
}
