//! Typed identifiers.
//!
//! Every entity gets its own newtype over a UUIDv7 so IDs of different kinds
//! can't be mixed up at compile time. UUIDv7 is time-ordered, which keeps
//! B-tree indexes compact and makes IDs roughly sortable by creation time.
//!
//! IDs serialize as the canonical hyphenated UUID string (serde-transparent)
//! and, with the `sqlx` feature, map to the Postgres `uuid` type.

use uuid::Uuid;

/// Error returned when parsing an ID from a string fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} id: expected a UUID")]
pub struct ParseIdError {
    /// Human-readable kind of ID that failed to parse (e.g. `"job"`).
    pub kind: &'static str,
}

/// Defines a UUIDv7 newtype ID.
///
/// The `sqlx::Type` derive is gated on a `sqlx` cargo feature **of the calling
/// crate**, so crates outside `kubeify-core` that want DB-mappable IDs must
/// declare their own `sqlx` feature (or define IDs here instead).
///
/// ```
/// kubeify_core::define_id!(
///     /// Identifier of a widget.
///     WidgetId, "widget"
/// );
/// let id = WidgetId::generate();
/// assert_eq!(id, id.to_string().parse().unwrap());
/// ```
#[macro_export]
macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident, $kind:literal) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash,
            ::serde::Serialize, ::serde::Deserialize,
        )]
        #[serde(transparent)]
        #[cfg_attr(feature = "sqlx", derive(::sqlx::Type), sqlx(transparent))]
        pub struct $name(::uuid::Uuid);

        impl $name {
            /// Short, stable name of this ID kind (used in error messages).
            pub const KIND: &'static str = $kind;

            /// Generates a fresh time-ordered (UUIDv7) ID.
            #[must_use]
            pub fn generate() -> Self {
                Self(::uuid::Uuid::now_v7())
            }

            /// Wraps an existing UUID (e.g. one read from the database).
            #[must_use]
            pub const fn from_uuid(uuid: ::uuid::Uuid) -> Self {
                Self(uuid)
            }

            /// Returns the underlying UUID.
            #[must_use]
            pub const fn as_uuid(&self) -> ::uuid::Uuid {
                self.0
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                ::std::fmt::Display::fmt(&self.0, f)
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::id::ParseIdError;

            fn from_str(s: &str) -> ::std::result::Result<Self, Self::Err> {
                ::uuid::Uuid::parse_str(s)
                    .map(Self)
                    .map_err(|_| $crate::id::ParseIdError { kind: $kind })
            }
        }

        impl ::std::convert::From<::uuid::Uuid> for $name {
            fn from(uuid: ::uuid::Uuid) -> Self {
                Self(uuid)
            }
        }

        impl ::std::convert::From<$name> for ::uuid::Uuid {
            fn from(id: $name) -> Self {
                id.0
            }
        }
    };
}

define_id!(
    /// A durable background job.
    JobId,
    "job"
);
define_id!(
    /// An organization (tenant).
    OrgId,
    "organization"
);
define_id!(
    /// A user account.
    UserId,
    "user"
);
define_id!(
    /// A project inside an organization.
    ProjectId,
    "project"
);
define_id!(
    /// An environment inside a project (e.g. `production`).
    EnvironmentId,
    "environment"
);
define_id!(
    /// A deployable resource (app, database, service, cron, volume).
    ResourceId,
    "resource"
);
define_id!(
    /// A single deployment of a resource.
    DeploymentId,
    "deployment"
);
define_id!(
    /// A managed server (node running `kubeify-agent`).
    ServerId,
    "server"
);
define_id!(
    /// A `kubeify-server` control-plane process instance.
    InstanceId,
    "instance"
);

define_id!(
    /// A role (built-in or custom).
    RoleId,
    "role"
);
define_id!(
    /// A role assignment of a user at a scope.
    MembershipId,
    "membership"
);
define_id!(
    /// A pending invitation.
    InviteId,
    "invite"
);
define_id!(
    /// An audit log entry.
    AuditEventId,
    "audit event"
);
define_id!(
    /// An API token (issued by the authentication layer).
    ApiTokenId,
    "API token"
);
define_id!(
    /// A data encryption key (envelope encryption).
    DataKeyId,
    "data key"
);

define_id!(
    /// A sign-in session.
    SessionId,
    "session"
);
define_id!(
    /// A registered passkey (WebAuthn credential).
    PasskeyId,
    "passkey"
);
define_id!(
    /// A single-use server join token.
    JoinTokenId,
    "join token"
);
define_id!(
    /// A command sent to an agent over its control channel.
    AgentCommandId,
    "agent command"
);
define_id!(
    /// A CA certificate of the internal Kubeify CA (root or intermediate).
    CaCertificateId,
    "CA certificate"
);
define_id!(
    /// A configured sign-in provider (OAuth / OpenID Connect).
    AuthProviderId,
    "sign-in provider"
);
define_id!(
    /// A user's linked external identity.
    IdentityId,
    "identity"
);

define_id!(
    /// An environment variable (of an environment, resource or group).
    VariableId,
    "variable"
);
define_id!(
    /// A shared variable group (org- or project-level).
    VariableGroupId,
    "variable group"
);

/// Returns `true` if `uuid` is a version-7 (time-ordered) UUID.
#[must_use]
pub fn is_v7(uuid: &Uuid) -> bool {
    uuid.get_version_num() == 7
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_v7_and_ordered() {
        let a = JobId::generate();
        let b = JobId::generate();
        assert!(is_v7(&a.as_uuid()));
        assert!(a < b, "v7 ids must be monotonically increasing");
    }

    #[test]
    fn roundtrip_string_and_serde() {
        let id = OrgId::generate();
        let parsed: OrgId = id.to_string().parse().unwrap();
        assert_eq!(id, parsed);

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        let back: OrgId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn parse_error_names_kind() {
        let err = "nope".parse::<ProjectId>().unwrap_err();
        assert_eq!(err.kind, "project");
        assert_eq!(err.to_string(), "invalid project id: expected a UUID");
    }
}
