//! Built-in roles and custom-role validation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::permission::{Permission, PermissionSet};
use crate::RoleId;

/// The five built-in roles (spec §4). Their permission sets are defined
/// here, in code, and are the single source of truth: the database only
/// stores a row per built-in role (fixed ID) so memberships can reference
/// every role the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinRole {
    /// Everything, including deleting the org and managing owners.
    Owner,
    /// Everything except the owner-only permissions: members, servers,
    /// providers, settings.
    Admin,
    /// Create and edit resources, env vars and domains; deploy.
    Maintainer,
    /// Read-only plus deploys and rollbacks.
    Deployer,
    /// Read-only; secrets masked.
    Viewer,
}

/// Read access shared by every built-in role (secrets stay masked:
/// `env:read_secret` is not included).
const READ: &[Permission] = &[
    Permission::OrgRead,
    Permission::MemberRead,
    Permission::ServerRead,
    Permission::ProjectRead,
    Permission::ResourceRead,
    Permission::EnvRead,
    Permission::LogRead,
    Permission::BackupRead,
];

const DEPLOY: &[Permission] = &[
    Permission::DeployCreate,
    Permission::DeployRollback,
    Permission::DeployCancel,
];

const MAINTAIN: &[Permission] = &[
    Permission::ProjectUpdate,
    Permission::EnvironmentCreate,
    Permission::EnvironmentUpdate,
    Permission::EnvironmentDelete,
    Permission::ResourceCreate,
    Permission::ResourceUpdate,
    Permission::ResourceDelete,
    Permission::ResourceOperate,
    Permission::EnvReadSecret,
    Permission::EnvWrite,
    Permission::DeployApprove,
    Permission::DomainManage,
    Permission::CustomHostnameManage,
    Permission::TerminalOpen,
    Permission::VolumeRead,
    Permission::BackupCreate,
];

impl BuiltinRole {
    /// Every built-in role, most privileged first.
    pub const ALL: &'static [Self] = &[
        Self::Owner,
        Self::Admin,
        Self::Maintainer,
        Self::Deployer,
        Self::Viewer,
    ];

    /// Stable key (`owner`, `admin`, ...).
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Maintainer => "maintainer",
            Self::Deployer => "deployer",
            Self::Viewer => "viewer",
        }
    }

    /// Display name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Owner => "Owner",
            Self::Admin => "Admin",
            Self::Maintainer => "Maintainer",
            Self::Deployer => "Deployer",
            Self::Viewer => "Viewer",
        }
    }

    /// One-line description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Owner => "Everything, including deleting the organization and managing owners.",
            Self::Admin => {
                "Manage members, servers, providers and settings and do everything else except actions reserved for owners."
            }
            Self::Maintainer => {
                "Create and edit resources, manage variables and domains, and deploy."
            }
            Self::Deployer => "Deploy and roll back, with read-only access to everything else.",
            Self::Viewer => "View resources with secrets hidden.",
        }
    }

    /// The fixed database ID of this role's row
    /// (`00000000-0000-7000-8000-00000000000N`, seeded by migration).
    #[must_use]
    pub const fn id(self) -> RoleId {
        let n: u128 = match self {
            Self::Owner => 1,
            Self::Admin => 2,
            Self::Maintainer => 3,
            Self::Deployer => 4,
            Self::Viewer => 5,
        };
        RoleId::from_uuid(Uuid::from_u128(
            0x0000_0000_0000_7000_8000_0000_0000_0000 | n,
        ))
    }

    /// The built-in role with this ID, if any.
    #[must_use]
    pub fn from_id(id: RoleId) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.id() == id)
    }

    /// The role's permissions.
    #[must_use]
    pub fn permissions(self) -> PermissionSet {
        match self {
            Self::Owner => PermissionSet::all(),
            Self::Admin => Permission::OWNER_ONLY
                .iter()
                .fold(PermissionSet::all(), |s, p| s.without(*p)),
            Self::Maintainer => PermissionSet::from_slice(READ)
                .union(PermissionSet::from_slice(DEPLOY))
                .union(PermissionSet::from_slice(MAINTAIN)),
            Self::Deployer => {
                PermissionSet::from_slice(READ).union(PermissionSet::from_slice(DEPLOY))
            }
            Self::Viewer => PermissionSet::from_slice(READ),
        }
    }
}

impl fmt::Display for BuiltinRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

impl FromStr for BuiltinRole {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        Self::ALL.iter().copied().find(|r| r.key() == s).ok_or(())
    }
}

/// Why a custom role's permission list was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CustomRoleError {
    /// No permissions.
    #[error("Choose at least one permission for this role.")]
    Empty,
    /// An owner-only permission was included.
    #[error("Only owners can have “{0}”. Remove it from this custom role.")]
    OwnerOnly(Permission),
}

impl crate::error::ValidationFailure for CustomRoleError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "role_empty",
            Self::OwnerOnly(_) => "role_owner_only_permission",
        }
    }
}

/// Validates the permission set of a custom role: any non-empty subset of
/// the catalogue except the owner-only permissions.
pub fn validate_custom_role(perms: PermissionSet) -> Result<(), CustomRoleError> {
    if perms.is_empty() {
        return Err(CustomRoleError::Empty);
    }
    if let Some(p) = perms.iter().find(|p| p.is_owner_only()) {
        return Err(CustomRoleError::OwnerOnly(p));
    }
    Ok(())
}
