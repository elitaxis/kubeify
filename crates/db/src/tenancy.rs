//! Tenancy data access: instance settings, users, orgs, projects,
//! environments, roles, memberships and invites.
//!
//! This module is a thin, typed layer over SQL. Authorization, validation,
//! auditing and invariants that span several rows (last owner, escalation)
//! live in `kubeify-server`; functions that must run inside the caller's
//! transaction take `&mut PgConnection`.

use kubeify_core::authz::{BuiltinRole, Grant, PermissionSet, Scope};
use kubeify_core::registration::RegistrationMode;
use kubeify_core::{
    ApiTokenId, EnvironmentId, InviteId, MembershipId, OrgId, ProjectId, RoleId, SessionId, UserId,
};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::DbError;

fn decode_err(what: &str, value: &str) -> DbError {
    DbError::Decode(format!("unexpected {what} '{value}' in database"))
}

// ---------------------------------------------------------------- settings

/// Install-wide settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSettings {
    /// Who may sign up.
    pub registration_mode: RegistrationMode,
    /// Allowed domains for `email_domain` mode (lowercase).
    pub registration_domains: Vec<String>,
    /// Recovery window for soft-deleted projects/environments, in days.
    pub soft_delete_retention_days: i32,
    /// Audit retention in days (0 = forever).
    pub audit_retention_days: i32,
    /// Last change.
    pub updated_at: OffsetDateTime,
    /// Who changed it last.
    pub updated_by: Option<UserId>,
}

/// Reads the instance settings.
pub async fn get_instance_settings<'e>(
    e: impl PgExecutor<'e>,
) -> Result<InstanceSettings, DbError> {
    let r = sqlx::query!(
        r#"SELECT registration_mode, registration_domains, soft_delete_retention_days,
                  audit_retention_days, updated_at, updated_by AS "updated_by: UserId"
           FROM instance_settings"#
    )
    .fetch_one(e)
    .await?;
    Ok(InstanceSettings {
        registration_mode: r
            .registration_mode
            .parse()
            .map_err(|_| decode_err("registration mode", &r.registration_mode))?,
        registration_domains: r.registration_domains,
        soft_delete_retention_days: r.soft_delete_retention_days,
        audit_retention_days: r.audit_retention_days,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
    })
}

/// Replaces the instance settings (callers merge partial updates first).
pub async fn update_instance_settings<'e>(
    e: impl PgExecutor<'e>,
    s: &InstanceSettings,
    by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE instance_settings
           SET registration_mode = $1, registration_domains = $2,
               soft_delete_retention_days = $3, audit_retention_days = $4,
               updated_at = now(), updated_by = $5"#,
        s.registration_mode.as_str(),
        &s.registration_domains,
        s.soft_delete_retention_days,
        s.audit_retention_days,
        by as Option<UserId>,
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------- users

/// Account status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    /// May sign in.
    Active,
    /// Signed out everywhere and may not sign in.
    Disabled,
}

impl UserStatus {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }

    fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            other => Err(decode_err("user status", other)),
        }
    }
}

/// A user (identity-independent fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// ID.
    pub id: UserId,
    /// Primary email.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Status.
    pub status: UserStatus,
    /// Instance admin (D4).
    pub instance_admin: bool,
    /// When the primary email was verified.
    pub email_verified_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Soft-deleted.
    pub deleted_at: Option<OffsetDateTime>,
}

/// Input of [`create_user`].
#[derive(Debug, Clone)]
pub struct NewUser {
    /// Primary email (validated by the caller).
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Instance admin.
    pub instance_admin: bool,
    /// Mark the email verified now.
    pub email_verified: bool,
}

macro_rules! user_from_row {
    ($r:expr) => {{
        let r = $r;
        User {
            id: r.id,
            email: r.email,
            display_name: r.display_name,
            status: UserStatus::parse(&r.status)?,
            instance_admin: r.instance_admin,
            email_verified_at: r.email_verified_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
            deleted_at: r.deleted_at,
        }
    }};
}

/// Creates a user. Fails with a unique violation on `users_email_key` if a
/// non-deleted user has the same email (case-insensitive).
pub async fn create_user<'e>(e: impl PgExecutor<'e>, new: &NewUser) -> Result<User, DbError> {
    let r = sqlx::query!(
        r#"INSERT INTO users (id, email, display_name, instance_admin, email_verified_at)
           VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN now() END)
           RETURNING id AS "id: UserId", email, display_name, status, instance_admin,
                     email_verified_at, created_at, updated_at, deleted_at"#,
        UserId::generate() as UserId,
        new.email.trim(),
        new.display_name.trim(),
        new.instance_admin,
        new.email_verified,
    )
    .fetch_one(e)
    .await?;
    Ok(user_from_row!(r))
}

/// A non-deleted user by ID.
pub async fn get_user<'e>(e: impl PgExecutor<'e>, id: UserId) -> Result<Option<User>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: UserId", email, display_name, status, instance_admin,
                  email_verified_at, created_at, updated_at, deleted_at
           FROM users WHERE id = $1 AND deleted_at IS NULL"#,
        id as UserId,
    )
    .fetch_optional(e)
    .await?;
    Ok(match r {
        Some(r) => Some(user_from_row!(r)),
        None => None,
    })
}

/// A non-deleted user by email (case-insensitive).
pub async fn find_user_by_email<'e>(
    e: impl PgExecutor<'e>,
    email: &str,
) -> Result<Option<User>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: UserId", email, display_name, status, instance_admin,
                  email_verified_at, created_at, updated_at, deleted_at
           FROM users WHERE lower(email) = lower($1) AND deleted_at IS NULL"#,
        email.trim(),
    )
    .fetch_optional(e)
    .await?;
    Ok(match r {
        Some(r) => Some(user_from_row!(r)),
        None => None,
    })
}

/// Number of non-deleted users.
pub async fn count_users<'e>(e: impl PgExecutor<'e>) -> Result<i64, DbError> {
    Ok(
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM users WHERE deleted_at IS NULL"#)
            .fetch_one(e)
            .await?,
    )
}

/// Sets a user's status.
pub async fn set_user_status<'e>(
    e: impl PgExecutor<'e>,
    id: UserId,
    status: UserStatus,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE users SET status = $2, updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
        id as UserId,
        status.as_str(),
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Sets or clears the instance-admin flag.
pub async fn set_instance_admin<'e>(
    e: impl PgExecutor<'e>,
    id: UserId,
    admin: bool,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE users SET instance_admin = $2, updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
        id as UserId,
        admin,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Marks the user's primary email verified.
pub async fn mark_email_verified<'e>(e: impl PgExecutor<'e>, id: UserId) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE users SET email_verified_at = now(), updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
        id as UserId,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Every grant a user holds, across all orgs, with role permissions
/// resolved (built-in from code, custom from the database).
pub async fn load_grants<'e>(e: impl PgExecutor<'e>, user: UserId) -> Result<Vec<Grant>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT m.org_id AS "org_id: OrgId", m.project_id AS "project_id: ProjectId",
                  m.environment_id AS "environment_id: EnvironmentId",
                  m.role_id AS "role_id: RoleId", r.builtin, r.permissions
           FROM memberships m JOIN roles r ON r.id = m.role_id
           WHERE m.user_id = $1"#,
        user as UserId,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            grant_of(
                r.org_id,
                r.project_id,
                r.environment_id,
                r.role_id,
                r.builtin,
                &r.permissions,
            )
        })
        .collect())
}

/// One membership row as a [`Grant`] (`None`: an invalid scope, or a
/// built-in role added by a newer release, which grants nothing here).
fn grant_of(
    org_id: OrgId,
    project_id: Option<ProjectId>,
    environment_id: Option<EnvironmentId>,
    role_id: RoleId,
    builtin: bool,
    permissions: &[String],
) -> Option<Grant> {
    let scope = scope_of(org_id, project_id, environment_id)?;
    if builtin {
        let role = BuiltinRole::from_id(role_id);
        if role.is_none() {
            tracing::warn!(role_id = %role_id, "unknown built-in role; ignoring grant");
        }
        role.map(|role| Grant::builtin(scope, role))
    } else {
        let (perms, unknown) = PermissionSet::parse_lenient(permissions);
        if !unknown.is_empty() {
            tracing::debug!(role_id = %role_id, ?unknown, "ignoring unknown permissions");
        }
        Some(Grant::custom(scope, role_id, perms))
    }
}

/// What a long-lived stream (terminal, live logs, deployment events)
/// re-checks on its tick, in one query: whether `user` is still active
/// and the browser `session` or API `token` it authenticated with (when
/// given) is still live — not revoked, not expired, not idle-expired.
/// `Some((instance_admin, grants))` while it is, `None` once it is not.
pub async fn live_principal<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    session: Option<SessionId>,
    token: Option<ApiTokenId>,
) -> Result<Option<(bool, Vec<Grant>)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT u.instance_admin,
                  m.org_id AS "org_id?: OrgId", m.project_id AS "project_id?: ProjectId",
                  m.environment_id AS "environment_id?: EnvironmentId",
                  m.role_id AS "role_id?: RoleId", r.builtin AS "builtin?",
                  r.permissions AS "permissions?"
           FROM users u
           LEFT JOIN memberships m ON m.user_id = u.id
           LEFT JOIN roles r ON r.id = m.role_id
           WHERE u.id = $1 AND u.status = 'active' AND u.deleted_at IS NULL
             AND ($2::uuid IS NULL OR EXISTS (
                   SELECT 1 FROM sessions s
                   WHERE s.id = $2 AND s.user_id = u.id AND s.revoked_at IS NULL
                     AND s.expires_at > now() AND s.idle_expires_at > now()))
             AND ($3::uuid IS NULL OR EXISTS (
                   SELECT 1 FROM api_tokens t
                   WHERE t.id = $3 AND t.user_id = u.id AND t.revoked_at IS NULL
                     AND t.expires_at > now()))"#,
        user as UserId,
        session.map(|s| s.as_uuid()),
        token.map(|t| t.as_uuid()),
    )
    .fetch_all(e)
    .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let instance_admin = first.instance_admin;
    let grants = rows
        .iter()
        .filter_map(|r| {
            grant_of(
                r.org_id?,
                r.project_id,
                r.environment_id,
                r.role_id?,
                r.builtin?,
                r.permissions.as_deref().unwrap_or_default(),
            )
        })
        .collect();
    Ok(Some((instance_admin, grants)))
}

/// Builds a [`Scope`] from nullable scope columns.
#[must_use]
pub fn scope_of(
    org_id: OrgId,
    project_id: Option<ProjectId>,
    environment_id: Option<EnvironmentId>,
) -> Option<Scope> {
    match (project_id, environment_id) {
        (None, None) => Some(Scope::Org { org_id }),
        (Some(project_id), None) => Some(Scope::Project { org_id, project_id }),
        (Some(project_id), Some(environment_id)) => Some(Scope::Environment {
            org_id,
            project_id,
            environment_id,
        }),
        (None, Some(_)) => None,
    }
}

// -------------------------------------------------------------------- orgs

/// An organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Org {
    /// ID.
    pub id: OrgId,
    /// URL slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// The default org created at setup.
    pub is_default: bool,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Creates an org.
pub async fn create_org<'e>(
    e: impl PgExecutor<'e>,
    slug: &str,
    name: &str,
    is_default: bool,
) -> Result<Org, DbError> {
    Ok(sqlx::query_as!(
        Org,
        r#"INSERT INTO orgs (id, slug, name, is_default) VALUES ($1, $2, $3, $4)
           RETURNING id AS "id: OrgId", slug, name, is_default, created_at, updated_at"#,
        OrgId::generate() as OrgId,
        slug,
        name,
        is_default,
    )
    .fetch_one(e)
    .await?)
}

/// An org by ID.
pub async fn get_org<'e>(e: impl PgExecutor<'e>, id: OrgId) -> Result<Option<Org>, DbError> {
    Ok(sqlx::query_as!(
        Org,
        r#"SELECT id AS "id: OrgId", slug, name, is_default, created_at, updated_at
           FROM orgs WHERE id = $1"#,
        id as OrgId,
    )
    .fetch_optional(e)
    .await?)
}

/// Locks an org row for the rest of the transaction (serializes membership
/// changes so the last-owner rule can't be raced).
pub async fn lock_org(conn: &mut PgConnection, id: OrgId) -> Result<Option<Org>, DbError> {
    Ok(sqlx::query_as!(
        Org,
        r#"SELECT id AS "id: OrgId", slug, name, is_default, created_at, updated_at
           FROM orgs WHERE id = $1 FOR UPDATE"#,
        id as OrgId,
    )
    .fetch_optional(conn)
    .await?)
}

/// Every org (instance admins).
pub async fn list_all_orgs<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Org>, DbError> {
    Ok(sqlx::query_as!(
        Org,
        r#"SELECT id AS "id: OrgId", slug, name, is_default, created_at, updated_at
           FROM orgs ORDER BY created_at, id"#,
    )
    .fetch_all(e)
    .await?)
}

/// Orgs in which the user holds any role.
pub async fn list_orgs_for_user<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<Org>, DbError> {
    Ok(sqlx::query_as!(
        Org,
        r#"SELECT o.id AS "id: OrgId", o.slug, o.name, o.is_default, o.created_at, o.updated_at
           FROM orgs o
           WHERE EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = o.id AND m.user_id = $1)
           ORDER BY o.created_at, o.id"#,
        user as UserId,
    )
    .fetch_all(e)
    .await?)
}

/// Number of orgs.
pub async fn count_orgs<'e>(e: impl PgExecutor<'e>) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM orgs"#)
        .fetch_one(e)
        .await?)
}

/// Renames an org.
pub async fn update_org<'e>(
    e: impl PgExecutor<'e>,
    id: OrgId,
    slug: &str,
    name: &str,
) -> Result<Option<Org>, DbError> {
    Ok(sqlx::query_as!(
        Org,
        r#"UPDATE orgs SET slug = $2, name = $3, updated_at = now() WHERE id = $1
           RETURNING id AS "id: OrgId", slug, name, is_default, created_at, updated_at"#,
        id as OrgId,
        slug,
        name,
    )
    .fetch_optional(e)
    .await?)
}

/// Outcome of [`set_default_org`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetDefaultOrg {
    /// `id` is the default now.
    Changed,
    /// No such org (nothing changed).
    NoSuchOrg,
    /// Another transaction moved the default while this one waited for
    /// the locks (nothing changed).
    ChangedConcurrently,
}

/// Makes `id` the default org (the one OIDC group mappings apply to);
/// clears the flag on the previous default.
pub async fn set_default_org(conn: &mut PgConnection, id: OrgId) -> Result<SetDefaultOrg, DbError> {
    // Lock the new and the current default together, ordered by ID (the
    // order every multi-org lock uses), so two concurrent changes cannot
    // deadlock locking them in opposite orders.
    let locked = sqlx::query_scalar!(
        r#"SELECT id AS "id: OrgId" FROM orgs WHERE id = $1 OR is_default
           ORDER BY id FOR UPDATE"#,
        id as OrgId
    )
    .fetch_all(&mut *conn)
    .await?;
    if !locked.contains(&id) {
        return Ok(SetDefaultOrg::NoSuchOrg);
    }
    // A default that is not among the locked rows was set by a change that
    // committed while this one waited: report it instead of overriding it.
    let current = sqlx::query_scalar!(r#"SELECT id AS "id: OrgId" FROM orgs WHERE is_default"#)
        .fetch_all(&mut *conn)
        .await?;
    if current.iter().any(|c| !locked.contains(c)) {
        return Ok(SetDefaultOrg::ChangedConcurrently);
    }
    sqlx::query!(
        "UPDATE orgs SET is_default = FALSE, updated_at = now() WHERE is_default AND id <> $1",
        id as OrgId
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "UPDATE orgs SET is_default = TRUE, updated_at = now() WHERE id = $1 AND NOT is_default",
        id as OrgId
    )
    .execute(&mut *conn)
    .await?;
    Ok(SetDefaultOrg::Changed)
}

/// Hard-deletes an org and (by cascade) everything in it, including its
/// data keys.
pub async fn delete_org<'e>(e: impl PgExecutor<'e>, id: OrgId) -> Result<bool, DbError> {
    let n = sqlx::query!("DELETE FROM orgs WHERE id = $1", id as OrgId)
        .execute(e)
        .await?
        .rows_affected();
    Ok(n == 1)
}

/// Number of live (not soft-deleted) projects of an org.
pub async fn count_live_projects<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM projects WHERE org_id = $1 AND deleted_at IS NULL"#,
        org as OrgId,
    )
    .fetch_one(e)
    .await?)
}

// ---------------------------------------------------------------- projects

/// A project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// ID.
    pub id: ProjectId,
    /// Org.
    pub org_id: OrgId,
    /// Slug (unique per org among live projects).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Every domain is Tailscale only and nothing may be published to the
    /// internet (decision n94).
    pub tailscale_only: bool,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Soft-deleted at.
    pub deleted_at: Option<OffsetDateTime>,
    /// Hard-deleted after.
    pub purge_after: Option<OffsetDateTime>,
}

/// Creates a project.
pub async fn create_project<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    slug: &str,
    name: &str,
    description: &str,
) -> Result<Project, DbError> {
    Ok(sqlx::query_as!(
        Project,
        r#"INSERT INTO projects (id, org_id, slug, name, description) VALUES ($1, $2, $3, $4, $5)
           RETURNING id AS "id: ProjectId", org_id AS "org_id: OrgId", slug, name, description,
                     tailscale_only, created_at, updated_at, deleted_at, purge_after"#,
        ProjectId::generate() as ProjectId,
        org as OrgId,
        slug,
        name,
        description,
    )
    .fetch_one(e)
    .await?)
}

/// A project by ID (including soft-deleted ones; check `deleted_at`).
pub async fn get_project<'e>(
    e: impl PgExecutor<'e>,
    id: ProjectId,
) -> Result<Option<Project>, DbError> {
    Ok(sqlx::query_as!(
        Project,
        r#"SELECT id AS "id: ProjectId", org_id AS "org_id: OrgId", slug, name, description,
                  tailscale_only, created_at, updated_at, deleted_at, purge_after
           FROM projects WHERE id = $1"#,
        id as ProjectId,
    )
    .fetch_optional(e)
    .await?)
}

/// Projects of an org: live ones, or soft-deleted ones when `deleted`.
pub async fn list_projects<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    deleted: bool,
) -> Result<Vec<Project>, DbError> {
    Ok(sqlx::query_as!(
        Project,
        r#"SELECT id AS "id: ProjectId", org_id AS "org_id: OrgId", slug, name, description,
                  tailscale_only, created_at, updated_at, deleted_at, purge_after
           FROM projects WHERE org_id = $1 AND (deleted_at IS NOT NULL) = $2
           ORDER BY name, id"#,
        org as OrgId,
        deleted,
    )
    .fetch_all(e)
    .await?)
}

/// Updates a live project.
pub async fn update_project<'e>(
    e: impl PgExecutor<'e>,
    id: ProjectId,
    slug: &str,
    name: &str,
    description: &str,
) -> Result<Option<Project>, DbError> {
    Ok(sqlx::query_as!(
        Project,
        r#"UPDATE projects SET slug = $2, name = $3, description = $4, updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id AS "id: ProjectId", org_id AS "org_id: OrgId", slug, name, description,
                     tailscale_only, created_at, updated_at, deleted_at, purge_after"#,
        id as ProjectId,
        slug,
        name,
        description,
    )
    .fetch_optional(e)
    .await?)
}

/// Soft-deletes a live project; it is purged after `retention_days`.
pub async fn soft_delete_project<'e>(
    e: impl PgExecutor<'e>,
    id: ProjectId,
    by: Option<UserId>,
    retention_days: i32,
) -> Result<Option<Project>, DbError> {
    Ok(sqlx::query_as!(
        Project,
        r#"UPDATE projects
           SET deleted_at = now(), deleted_by = $2,
               purge_after = now() + make_interval(days => $3), updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id AS "id: ProjectId", org_id AS "org_id: OrgId", slug, name, description,
                     tailscale_only, created_at, updated_at, deleted_at, purge_after"#,
        id as ProjectId,
        by as Option<UserId>,
        retention_days,
    )
    .fetch_optional(e)
    .await?)
}

/// Restores a soft-deleted project (fails with a unique violation on
/// `projects_slug_key` if its slug was reused meanwhile).
pub async fn restore_project<'e>(
    e: impl PgExecutor<'e>,
    id: ProjectId,
) -> Result<Option<Project>, DbError> {
    Ok(sqlx::query_as!(
        Project,
        r#"UPDATE projects
           SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL, updated_at = now()
           WHERE id = $1 AND deleted_at IS NOT NULL
           RETURNING id AS "id: ProjectId", org_id AS "org_id: OrgId", slug, name, description,
                     tailscale_only, created_at, updated_at, deleted_at, purge_after"#,
        id as ProjectId,
    )
    .fetch_optional(e)
    .await?)
}

/// A purged (hard-deleted) row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purged {
    /// Row ID.
    pub id: uuid::Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Project (the row itself for projects).
    pub project_id: ProjectId,
    /// Slug at deletion.
    pub slug: String,
}

/// Hard-deletes up to `limit` projects whose recovery window has passed.
pub async fn purge_projects<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<Purged>, DbError> {
    let rows = sqlx::query!(
        r#"DELETE FROM projects WHERE id IN (
               SELECT id FROM projects WHERE deleted_at IS NOT NULL AND purge_after <= now()
               ORDER BY purge_after LIMIT $1)
           RETURNING id, org_id AS "org_id: OrgId", slug"#,
        limit,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Purged {
            id: r.id,
            org_id: r.org_id,
            project_id: ProjectId::from_uuid(r.id),
            slug: r.slug,
        })
        .collect())
}

// ------------------------------------------------------------ environments

/// An environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// ID.
    pub id: EnvironmentId,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Slug (unique per project among live environments).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Deploys need approval (Phase 4).
    pub protected: bool,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Soft-deleted at.
    pub deleted_at: Option<OffsetDateTime>,
    /// Hard-deleted after.
    pub purge_after: Option<OffsetDateTime>,
}

/// Creates an environment.
pub async fn create_environment<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    project: ProjectId,
    slug: &str,
    name: &str,
    protected: bool,
) -> Result<Environment, DbError> {
    Ok(sqlx::query_as!(
        Environment,
        r#"INSERT INTO environments (id, org_id, project_id, slug, name, protected)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId", slug, name, protected,
                     created_at, updated_at, deleted_at, purge_after"#,
        EnvironmentId::generate() as EnvironmentId,
        org as OrgId,
        project as ProjectId,
        slug,
        name,
        protected,
    )
    .fetch_one(e)
    .await?)
}

/// An environment by ID (including soft-deleted; check `deleted_at`).
pub async fn get_environment<'e>(
    e: impl PgExecutor<'e>,
    id: EnvironmentId,
) -> Result<Option<Environment>, DbError> {
    Ok(sqlx::query_as!(
        Environment,
        r#"SELECT id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId", slug, name, protected,
                  created_at, updated_at, deleted_at, purge_after
           FROM environments WHERE id = $1"#,
        id as EnvironmentId,
    )
    .fetch_optional(e)
    .await?)
}

/// Environments by ID (deleted ones included; missing ones are left out).
pub async fn get_environments<'e>(
    e: impl PgExecutor<'e>,
    ids: &[EnvironmentId],
) -> Result<Vec<Environment>, DbError> {
    let ids: Vec<uuid::Uuid> = ids.iter().map(|i| i.as_uuid()).collect();
    Ok(sqlx::query_as!(
        Environment,
        r#"SELECT id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId", slug, name, protected,
                  created_at, updated_at, deleted_at, purge_after
           FROM environments WHERE id = ANY($1)"#,
        &ids,
    )
    .fetch_all(e)
    .await?)
}

/// Environments of a project: live ones, or soft-deleted ones.
pub async fn list_environments<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
    deleted: bool,
) -> Result<Vec<Environment>, DbError> {
    Ok(sqlx::query_as!(
        Environment,
        r#"SELECT id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId", slug, name, protected,
                  created_at, updated_at, deleted_at, purge_after
           FROM environments WHERE project_id = $1 AND (deleted_at IS NOT NULL) = $2
           ORDER BY created_at, id"#,
        project as ProjectId,
        deleted,
    )
    .fetch_all(e)
    .await?)
}

/// Updates a live environment.
pub async fn update_environment<'e>(
    e: impl PgExecutor<'e>,
    id: EnvironmentId,
    slug: &str,
    name: &str,
    protected: bool,
) -> Result<Option<Environment>, DbError> {
    Ok(sqlx::query_as!(
        Environment,
        r#"UPDATE environments SET slug = $2, name = $3, protected = $4, updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId", slug, name, protected,
                     created_at, updated_at, deleted_at, purge_after"#,
        id as EnvironmentId,
        slug,
        name,
        protected,
    )
    .fetch_optional(e)
    .await?)
}

/// Soft-deletes a live environment.
pub async fn soft_delete_environment<'e>(
    e: impl PgExecutor<'e>,
    id: EnvironmentId,
    by: Option<UserId>,
    retention_days: i32,
) -> Result<Option<Environment>, DbError> {
    Ok(sqlx::query_as!(
        Environment,
        r#"UPDATE environments
           SET deleted_at = now(), deleted_by = $2,
               purge_after = now() + make_interval(days => $3), updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId", slug, name, protected,
                     created_at, updated_at, deleted_at, purge_after"#,
        id as EnvironmentId,
        by as Option<UserId>,
        retention_days,
    )
    .fetch_optional(e)
    .await?)
}

/// Restores a soft-deleted environment.
pub async fn restore_environment<'e>(
    e: impl PgExecutor<'e>,
    id: EnvironmentId,
) -> Result<Option<Environment>, DbError> {
    Ok(sqlx::query_as!(
        Environment,
        r#"UPDATE environments
           SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL, updated_at = now()
           WHERE id = $1 AND deleted_at IS NOT NULL
           RETURNING id AS "id: EnvironmentId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId", slug, name, protected,
                     created_at, updated_at, deleted_at, purge_after"#,
        id as EnvironmentId,
    )
    .fetch_optional(e)
    .await?)
}

/// Hard-deletes up to `limit` environments whose recovery window has passed.
pub async fn purge_environments<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<Purged>, DbError> {
    let rows = sqlx::query!(
        r#"DELETE FROM environments WHERE id IN (
               SELECT id FROM environments WHERE deleted_at IS NOT NULL AND purge_after <= now()
               ORDER BY purge_after LIMIT $1)
           RETURNING id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId", slug"#,
        limit,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Purged {
            id: r.id,
            org_id: r.org_id,
            project_id: r.project_id,
            slug: r.slug,
        })
        .collect())
}

// ------------------------------------------------------------------- roles

/// A role row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    /// ID (fixed for built-ins).
    pub id: RoleId,
    /// Org of a custom role (`None` for built-ins).
    pub org_id: Option<OrgId>,
    /// Built-in?
    pub builtin: bool,
    /// Key (built-in key or custom slug).
    pub key: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Permissions (built-ins: from code).
    pub permissions: PermissionSet,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

macro_rules! role_from_row {
    ($r:expr) => {{
        let r = $r;
        let permissions = if r.builtin {
            BuiltinRole::from_id(r.id).map_or(PermissionSet::EMPTY, BuiltinRole::permissions)
        } else {
            PermissionSet::parse_lenient(&r.permissions).0
        };
        let (name, description) = match BuiltinRole::from_id(r.id) {
            Some(b) if r.builtin => (b.name().to_owned(), b.description().to_owned()),
            _ => (r.name, r.description),
        };
        Role {
            id: r.id,
            org_id: r.org_id,
            builtin: r.builtin,
            key: r.key,
            name,
            description,
            permissions,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }};
}

/// Built-in roles plus the org's custom roles.
pub async fn list_roles<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<Vec<Role>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: RoleId", org_id AS "org_id: OrgId", builtin, key, name, description,
                  permissions, created_at, updated_at
           FROM roles WHERE org_id IS NULL OR org_id = $1
           ORDER BY builtin DESC, id"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| role_from_row!(r)).collect())
}

/// A role by ID.
pub async fn get_role<'e>(e: impl PgExecutor<'e>, id: RoleId) -> Result<Option<Role>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: RoleId", org_id AS "org_id: OrgId", builtin, key, name, description,
                  permissions, created_at, updated_at
           FROM roles WHERE id = $1"#,
        id as RoleId,
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| role_from_row!(r)))
}

/// Creates a custom role.
pub async fn create_role<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    key: &str,
    name: &str,
    description: &str,
    permissions: PermissionSet,
) -> Result<Role, DbError> {
    let r = sqlx::query!(
        r#"INSERT INTO roles (id, org_id, builtin, key, name, description, permissions)
           VALUES ($1, $2, FALSE, $3, $4, $5, $6)
           RETURNING id AS "id: RoleId", org_id AS "org_id: OrgId", builtin, key, name,
                     description, permissions, created_at, updated_at"#,
        RoleId::generate() as RoleId,
        org as OrgId,
        key,
        name,
        description,
        &permissions.to_strings(),
    )
    .fetch_one(e)
    .await?;
    Ok(role_from_row!(r))
}

/// Updates a custom role.
pub async fn update_role<'e>(
    e: impl PgExecutor<'e>,
    id: RoleId,
    key: &str,
    name: &str,
    description: &str,
    permissions: PermissionSet,
) -> Result<Option<Role>, DbError> {
    let r = sqlx::query!(
        r#"UPDATE roles SET key = $2, name = $3, description = $4, permissions = $5, updated_at = now()
           WHERE id = $1 AND NOT builtin
           RETURNING id AS "id: RoleId", org_id AS "org_id: OrgId", builtin, key, name,
                     description, permissions, created_at, updated_at"#,
        id as RoleId,
        key,
        name,
        description,
        &permissions.to_strings(),
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| role_from_row!(r)))
}

/// Deletes a custom role (fails with a foreign-key violation while
/// memberships use it).
pub async fn delete_role<'e>(e: impl PgExecutor<'e>, id: RoleId) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "DELETE FROM roles WHERE id = $1 AND NOT builtin",
        id as RoleId
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// How many memberships and pending invites use a role.
pub async fn role_usage<'e>(e: impl PgExecutor<'e>, id: RoleId) -> Result<(i64, i64), DbError> {
    let r = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM memberships WHERE role_id = $1) AS "members!",
                  (SELECT count(*) FROM invites WHERE role_id = $1 AND accepted_at IS NULL
                       AND revoked_at IS NULL AND expires_at > now()) AS "invites!""#,
        id as RoleId,
    )
    .fetch_one(e)
    .await?;
    Ok((r.members, r.invites))
}

// ------------------------------------------------------------- memberships

/// A membership with the member's user fields (for listings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// ID.
    pub id: MembershipId,
    /// User.
    pub user_id: UserId,
    /// User email.
    pub user_email: String,
    /// User display name.
    pub user_display_name: String,
    /// User status.
    pub user_status: UserStatus,
    /// Where the role is held.
    pub scope: Scope,
    /// Role.
    pub role_id: RoleId,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

macro_rules! membership_from_row {
    ($r:expr) => {{
        let r = $r;
        Membership {
            id: r.id,
            user_id: r.user_id,
            user_email: r.email,
            user_display_name: r.display_name,
            user_status: UserStatus::parse(&r.status)?,
            scope: scope_of(r.org_id, r.project_id, r.environment_id)
                .ok_or_else(|| decode_err("membership scope", "environment without project"))?,
            role_id: r.role_id,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }};
}

/// Every membership in an org (all scopes), for live users.
pub async fn list_memberships<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<Membership>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT m.id AS "id: MembershipId", m.user_id AS "user_id: UserId", u.email,
                  u.display_name, u.status, m.org_id AS "org_id: OrgId",
                  m.project_id AS "project_id: ProjectId",
                  m.environment_id AS "environment_id: EnvironmentId",
                  m.role_id AS "role_id: RoleId", m.created_at, m.updated_at
           FROM memberships m JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1 AND u.deleted_at IS NULL
           ORDER BY lower(u.email), m.project_id NULLS FIRST, m.environment_id NULLS FIRST"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(membership_from_row!(r));
    }
    Ok(out)
}

/// A membership by ID.
pub async fn get_membership<'e>(
    e: impl PgExecutor<'e>,
    id: MembershipId,
) -> Result<Option<Membership>, DbError> {
    let r = sqlx::query!(
        r#"SELECT m.id AS "id: MembershipId", m.user_id AS "user_id: UserId", u.email,
                  u.display_name, u.status, m.org_id AS "org_id: OrgId",
                  m.project_id AS "project_id: ProjectId",
                  m.environment_id AS "environment_id: EnvironmentId",
                  m.role_id AS "role_id: RoleId", m.created_at, m.updated_at
           FROM memberships m JOIN users u ON u.id = m.user_id
           WHERE m.id = $1 AND u.deleted_at IS NULL"#,
        id as MembershipId,
    )
    .fetch_optional(e)
    .await?;
    Ok(match r {
        Some(r) => Some(membership_from_row!(r)),
        None => None,
    })
}

/// Creates a membership (unique per user and scope:
/// `memberships_scope_key`).
pub async fn create_membership<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
    scope: &Scope,
    role: RoleId,
    by: Option<UserId>,
) -> Result<MembershipId, DbError> {
    let id = MembershipId::generate();
    sqlx::query!(
        r#"INSERT INTO memberships (id, user_id, org_id, project_id, environment_id, role_id, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
        id as MembershipId,
        user as UserId,
        scope.org_id() as OrgId,
        scope.project_id() as Option<ProjectId>,
        scope.environment_id() as Option<EnvironmentId>,
        role as RoleId,
        by as Option<UserId>,
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// Changes a membership's role.
pub async fn update_membership_role<'e>(
    e: impl PgExecutor<'e>,
    id: MembershipId,
    role: RoleId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        // A manual change takes the membership over from a provider's
        // group mapping.
        "UPDATE memberships SET role_id = $2, managed_by_provider = NULL, updated_at = now() WHERE id = $1",
        id as MembershipId,
        role as RoleId,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Deletes a membership.
pub async fn delete_membership<'e>(
    e: impl PgExecutor<'e>,
    id: MembershipId,
) -> Result<bool, DbError> {
    let n = sqlx::query!("DELETE FROM memberships WHERE id = $1", id as MembershipId)
        .execute(e)
        .await?
        .rows_affected();
    Ok(n == 1)
}

/// Active, non-deleted users holding Owner at org scope.
pub async fn count_org_owners<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM memberships m JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1 AND m.project_id IS NULL AND m.role_id = $2
             AND u.status = 'active' AND u.deleted_at IS NULL"#,
        org as OrgId,
        BuiltinRole::Owner.id() as RoleId,
    )
    .fetch_one(e)
    .await?)
}

/// Active org-scope owners of `org` other than the membership `except`:
/// the owners that remain if that membership is removed or demoted.
pub async fn count_org_owners_except<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    except: MembershipId,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM memberships m JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1 AND m.project_id IS NULL AND m.role_id = $2 AND m.id <> $3
             AND u.status = 'active' AND u.deleted_at IS NULL"#,
        org as OrgId,
        BuiltinRole::Owner.id() as RoleId,
        except as MembershipId,
    )
    .fetch_one(e)
    .await?)
}

/// Orgs in which `user` is the only active org-scope owner (the auth layer
/// must refuse to disable or delete such a user).
pub async fn orgs_where_sole_owner<'e>(
    e: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Vec<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT m.org_id AS "org_id: OrgId" FROM memberships m
           WHERE m.user_id = $1 AND m.project_id IS NULL AND m.role_id = $2
             AND NOT EXISTS (
                 SELECT 1 FROM memberships o JOIN users u ON u.id = o.user_id
                 WHERE o.org_id = m.org_id AND o.project_id IS NULL AND o.role_id = $2
                   AND o.user_id <> $1 AND u.status = 'active' AND u.deleted_at IS NULL)"#,
        user as UserId,
        BuiltinRole::Owner.id() as RoleId,
    )
    .fetch_all(e)
    .await?)
}

// ----------------------------------------------------------------- invites

/// An invite (the token itself is never stored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// ID.
    pub id: InviteId,
    /// Scope the role will be granted at.
    pub scope: Scope,
    /// Role.
    pub role_id: RoleId,
    /// Invited email.
    pub email: String,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Inviter.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Accepted at.
    pub accepted_at: Option<OffsetDateTime>,
    /// Accepted by.
    pub accepted_by: Option<UserId>,
    /// Revoked at.
    pub revoked_at: Option<OffsetDateTime>,
}

macro_rules! invite_from_row {
    ($r:expr) => {{
        let r = $r;
        Invite {
            id: r.id,
            scope: scope_of(r.org_id, r.project_id, r.environment_id)
                .ok_or_else(|| decode_err("invite scope", "environment without project"))?,
            role_id: r.role_id,
            email: r.email,
            expires_at: r.expires_at,
            created_by: r.created_by,
            created_at: r.created_at,
            accepted_at: r.accepted_at,
            accepted_by: r.accepted_by,
            revoked_at: r.revoked_at,
        }
    }};
}

/// Creates an invite with the SHA-256 of its token.
pub async fn create_invite<'e>(
    e: impl PgExecutor<'e>,
    scope: &Scope,
    role: RoleId,
    email: &str,
    token_hash: &[u8],
    expires_at: OffsetDateTime,
    by: Option<UserId>,
) -> Result<Invite, DbError> {
    let r = sqlx::query!(
        r#"INSERT INTO invites (id, org_id, project_id, environment_id, role_id, email, token_hash,
                                expires_at, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           RETURNING id AS "id: InviteId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId",
                     environment_id AS "environment_id: EnvironmentId",
                     role_id AS "role_id: RoleId", email, expires_at,
                     created_by AS "created_by: UserId", created_at, accepted_at,
                     accepted_by AS "accepted_by: UserId", revoked_at"#,
        InviteId::generate() as InviteId,
        scope.org_id() as OrgId,
        scope.project_id() as Option<ProjectId>,
        scope.environment_id() as Option<EnvironmentId>,
        role as RoleId,
        email.trim(),
        token_hash,
        expires_at,
        by as Option<UserId>,
    )
    .fetch_one(e)
    .await?;
    Ok(invite_from_row!(r))
}

/// Invites of an org: pending ones only, or all.
pub async fn list_invites<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    pending_only: bool,
) -> Result<Vec<Invite>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: InviteId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId",
                  role_id AS "role_id: RoleId", email, expires_at,
                  created_by AS "created_by: UserId", created_at, accepted_at,
                  accepted_by AS "accepted_by: UserId", revoked_at
           FROM invites
           WHERE org_id = $1
             AND (NOT $2 OR (accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()))
           ORDER BY created_at DESC, id DESC"#,
        org as OrgId,
        pending_only,
    )
    .fetch_all(e)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(invite_from_row!(r));
    }
    Ok(out)
}

/// An invite by ID.
pub async fn get_invite<'e>(
    e: impl PgExecutor<'e>,
    id: InviteId,
) -> Result<Option<Invite>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: InviteId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId",
                  role_id AS "role_id: RoleId", email, expires_at,
                  created_by AS "created_by: UserId", created_at, accepted_at,
                  accepted_by AS "accepted_by: UserId", revoked_at
           FROM invites WHERE id = $1"#,
        id as InviteId,
    )
    .fetch_optional(e)
    .await?;
    Ok(match r {
        Some(r) => Some(invite_from_row!(r)),
        None => None,
    })
}

/// Locks an invite by token hash (for acceptance).
pub async fn lock_invite_by_token_hash(
    conn: &mut PgConnection,
    token_hash: &[u8],
) -> Result<Option<Invite>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: InviteId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId",
                  role_id AS "role_id: RoleId", email, expires_at,
                  created_by AS "created_by: UserId", created_at, accepted_at,
                  accepted_by AS "accepted_by: UserId", revoked_at
           FROM invites WHERE token_hash = $1 FOR UPDATE"#,
        token_hash,
    )
    .fetch_optional(conn)
    .await?;
    Ok(match r {
        Some(r) => Some(invite_from_row!(r)),
        None => None,
    })
}

/// Locks an invite by ID (for acceptance or declining from the account).
pub async fn lock_invite(conn: &mut PgConnection, id: InviteId) -> Result<Option<Invite>, DbError> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: InviteId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId",
                  role_id AS "role_id: RoleId", email, expires_at,
                  created_by AS "created_by: UserId", created_at, accepted_at,
                  accepted_by AS "accepted_by: UserId", revoked_at
           FROM invites WHERE id = $1 FOR UPDATE"#,
        id as InviteId,
    )
    .fetch_optional(conn)
    .await?;
    Ok(match r {
        Some(r) => Some(invite_from_row!(r)),
        None => None,
    })
}

/// A pending invite addressed to someone, with what the account page
/// shows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvite {
    /// The invite.
    pub invite: Invite,
    /// Org name.
    pub org_name: String,
    /// Org slug.
    pub org_slug: String,
    /// Project name (project and environment scopes).
    pub project_name: Option<String>,
    /// Environment name (environment scope).
    pub environment_name: Option<String>,
    /// Role key.
    pub role_key: String,
    /// Role name.
    pub role_name: String,
    /// The inviter's email (if the account still exists).
    pub inviter_email: Option<String>,
}

/// Pending, unexpired invites addressed to `email` (case-insensitive) in
/// live orgs, newest first.
pub async fn pending_invites_for_email<'e>(
    e: impl PgExecutor<'e>,
    email: &str,
) -> Result<Vec<PendingInvite>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT i.id AS "id: InviteId", i.org_id AS "org_id: OrgId",
                  i.project_id AS "project_id: ProjectId",
                  i.environment_id AS "environment_id: EnvironmentId",
                  i.role_id AS "role_id: RoleId", i.email, i.expires_at,
                  i.created_by AS "created_by: UserId", i.created_at, i.accepted_at,
                  i.accepted_by AS "accepted_by: UserId", i.revoked_at,
                  o.name AS org_name, o.slug AS org_slug,
                  p.name AS "project_name?", env.name AS "environment_name?",
                  r.key AS role_key, r.name AS role_name, u.email AS "inviter_email?"
           FROM invites i
           JOIN orgs o ON o.id = i.org_id
           JOIN roles r ON r.id = i.role_id
           LEFT JOIN projects p ON p.id = i.project_id
           LEFT JOIN environments env ON env.id = i.environment_id
           LEFT JOIN users u ON u.id = i.created_by
           WHERE lower(i.email) = lower($1)
             AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > now()
           ORDER BY i.created_at DESC, i.id DESC
           LIMIT 100"#,
        email.trim(),
    )
    .fetch_all(e)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let org_name = r.org_name.clone();
        let org_slug = r.org_slug.clone();
        let project_name = r.project_name.clone();
        let environment_name = r.environment_name.clone();
        let role_key = r.role_key.clone();
        let role_name = r.role_name.clone();
        let inviter_email = r.inviter_email.clone();
        out.push(PendingInvite {
            invite: invite_from_row!(r),
            org_name,
            org_slug,
            project_name,
            environment_name,
            role_key,
            role_name,
            inviter_email,
        });
    }
    Ok(out)
}

/// Pending invites an org member created there (to re-check when their
/// own role changes).
pub async fn pending_invites_created_by<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    user: UserId,
) -> Result<Vec<Invite>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: InviteId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId",
                  role_id AS "role_id: RoleId", email, expires_at,
                  created_by AS "created_by: UserId", created_at, accepted_at,
                  accepted_by AS "accepted_by: UserId", revoked_at
           FROM invites
           WHERE org_id = $1 AND created_by = $2
             AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
           ORDER BY created_at, id
           FOR UPDATE"#,
        org as OrgId,
        user as UserId,
    )
    .fetch_all(e)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(invite_from_row!(r));
    }
    Ok(out)
}

/// Revokes a pending invite.
pub async fn revoke_invite<'e>(
    e: impl PgExecutor<'e>,
    id: InviteId,
    by: Option<UserId>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE invites SET revoked_at = now(), revoked_by = $2
           WHERE id = $1 AND accepted_at IS NULL AND revoked_at IS NULL"#,
        id as InviteId,
        by as Option<UserId>,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Marks a pending invite accepted.
pub async fn mark_invite_accepted<'e>(
    e: impl PgExecutor<'e>,
    id: InviteId,
    by: UserId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE invites SET accepted_at = now(), accepted_by = $2
           WHERE id = $1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()"#,
        id as InviteId,
        by as UserId,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// ------------------------------------------------- project status summary

/// One live resource of an org as the project list summarizes it
/// ([`project_resource_states`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectResourceState {
    /// Resource.
    pub resource_id: kubeify_core::ResourceId,
    /// Its project.
    pub project_id: ProjectId,
    /// Its environment.
    pub environment_id: EnvironmentId,
    /// The environment's display name.
    pub environment_name: String,
    /// The resource's display name.
    pub resource_name: String,
    /// Kind (`app`, `service`, `database`, `cron`, `volume`).
    pub kind: String,
    /// `running` or `stopped`.
    pub desired_state: String,
    /// The last reported `status.state` (`running`, `degraded`, `failed`,
    /// `stopped`), if any.
    pub status_state: Option<String>,
    /// It has a current release.
    pub deployed: bool,
    /// When the current release finished deploying.
    pub deployed_at: Option<OffsetDateTime>,
    /// State of the latest deployment of any kind.
    pub latest_state: Option<String>,
    /// What runs it can report: its server is online (Docker mode) and
    /// its environment's cluster is not unreachable (Kubernetes mode).
    /// When false, `status_state` is the last report from before it went
    /// away, not what runs now.
    pub reachable: bool,
}

/// Every live resource of `org` in live projects and environments, with
/// what a project list needs to summarize it, in one query. Ordered by
/// environment age, then resource name, so the first resource of a state
/// is stable. Authorization is the caller's (per resource).
pub async fn project_resource_states<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<ProjectResourceState>, DbError> {
    Ok(sqlx::query_as!(
        ProjectResourceState,
        r#"SELECT r.id AS "resource_id: kubeify_core::ResourceId",
                  r.project_id AS "project_id: ProjectId",
                  r.environment_id AS "environment_id: EnvironmentId",
                  en.name AS environment_name, r.name AS resource_name, r.kind,
                  r.desired_state, r.status ->> 'state' AS status_state,
                  (r.current_deployment_id IS NOT NULL) AS "deployed!",
                  cur.finished_at AS "deployed_at?",
                  lat.state AS "latest_state?",
                  ((r.server_id IS NULL OR srv.status = 'online')
                   AND (en.cluster_id IS NULL OR cl.status IS DISTINCT FROM 'unreachable'))
                      AS "reachable!"
           FROM resources r
           JOIN environments en ON en.id = r.environment_id AND en.deleted_at IS NULL
           JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
           LEFT JOIN servers srv ON srv.id = r.server_id
           LEFT JOIN clusters cl ON cl.id = en.cluster_id
           LEFT JOIN deployments cur ON cur.id = r.current_deployment_id
           LEFT JOIN LATERAL (
               SELECT d.state FROM deployments d WHERE d.resource_id = r.id
               ORDER BY d.number DESC LIMIT 1
           ) lat ON TRUE
           WHERE r.org_id = $1 AND r.deleted_at IS NULL
           ORDER BY en.created_at, en.id, r.name, r.id"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?)
}
