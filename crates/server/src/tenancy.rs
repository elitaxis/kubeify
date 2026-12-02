//! Tenancy operations that span several tables and are called from more
//! than one place: first-owner bootstrap and invite acceptance (both called
//! by the authentication layer), invite tokens, and the leader-only purge
//! of soft-deleted rows and expired audit entries.

use base64::Engine as _;
use kubeify_core::authz::{BuiltinRole, Identity, Principal, Scope};
use kubeify_core::validate::{DisplayName, Slug};
use kubeify_core::{Error as CoreError, MembershipId, SecretString};
use kubeify_db::tenancy::{self, Org, User};
use kubeify_db::{DbError, PgPool};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;

use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};

/// Prefix of invite tokens (recognizable in logs and secret scanners).
pub const INVITE_TOKEN_PREFIX: &str = "kbi_";

/// Slug used for the default org when none can be derived from its name.
pub const FALLBACK_ORG_SLUG: &str = "main";

/// A new invite token (shown once) and its SHA-256 (stored).
pub fn generate_invite_token() -> Result<(SecretString, [u8; 32]), CoreError> {
    let mut raw = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::fill(raw.as_mut())
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let token = SecretString::new(format!(
        "{INVITE_TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_ref())
    ));
    let hash = hash_invite_token(token.expose());
    Ok((token, hash))
}

/// SHA-256 of an invite token. Tokens carry 256 bits of entropy, so a fast
/// hash is sufficient (no brute force is feasible).
#[must_use]
pub fn hash_invite_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.trim().as_bytes()).into()
}

fn user_principal(user: &User) -> Principal {
    Principal::Identity(Identity::User { user_id: user.id })
}

/// First-admin setup (called by the authentication layer in the same
/// transaction that creates the first user): creates the default org,
/// makes `user` its Owner and an instance admin (D4), and audits it.
///
/// Fails with `conflict` if an org already exists, so it can never run
/// twice.
pub async fn bootstrap_first_owner(
    conn: &mut PgConnection,
    user: &User,
    org_name: &str,
    meta: &RequestMeta,
) -> Result<Org, CoreError> {
    if tenancy::count_orgs(&mut *conn).await? > 0 {
        return Err(CoreError::Conflict(
            "setup has already been completed".to_owned(),
        ));
    }
    let name = DisplayName::parse(org_name).map_err(|e| CoreError::invalid("org_name", &e))?;
    let slug = Slug::suggest(name.as_str())
        .map_or_else(|| FALLBACK_ORG_SLUG.to_owned(), |s| s.as_str().to_owned());
    let org = tenancy::create_org(&mut *conn, &slug, name.as_str(), true)
        .await
        .map_err(|e| match e.unique_violation() {
            Some(_) => CoreError::Conflict("setup has already been completed".to_owned()),
            None => e.into(),
        })?;
    let scope = Scope::Org { org_id: org.id };
    let membership = tenancy::create_membership(
        &mut *conn,
        user.id,
        &scope,
        BuiltinRole::Owner.id(),
        Some(user.id),
    )
    .await?;
    tenancy::set_instance_admin(&mut *conn, user.id, true).await?;
    let principal = user_principal(user);
    audit::record(
        conn,
        &principal,
        &user.email,
        meta,
        AuditEntry::new(
            "org.create",
            AuditTarget::org(org.id, "org", org.id, &org.slug),
        )
        .diff::<(), _>(
            None,
            Some(&json!({"slug": org.slug, "name": org.name, "is_default": true})),
        ),
    )
    .await?;
    audit::record(
        conn,
        &principal,
        &user.email,
        meta,
        AuditEntry::new(
            "member.add",
            AuditTarget::org(org.id, "membership", membership, &user.email),
        )
        .metadata(
            json!({"user_id": user.id, "role": "owner", "scope": "org", "reason": "first_owner"}),
        ),
    )
    .await?;
    audit::record(
        conn,
        &principal,
        &user.email,
        meta,
        AuditEntry::new(
            "user.instance_admin_grant",
            AuditTarget::instance("user", Some(user.id.to_string()), &user.email),
        )
        .metadata(json!({"reason": "first_owner"})),
    )
    .await?;
    Ok(org)
}

/// What accepting an invite granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedInvite {
    /// The new membership.
    pub membership_id: MembershipId,
    /// Where.
    pub scope: Scope,
    /// Role.
    pub role_id: kubeify_core::RoleId,
}

/// Accepts an invite for `user` (called by the authentication layer, after
/// sign-in or sign-up, in its transaction). The invite must be pending and
/// addressed to the user's primary email (case-insensitive).
pub async fn accept_invite(
    conn: &mut PgConnection,
    token: &str,
    user: &User,
    meta: &RequestMeta,
) -> Result<AcceptedInvite, CoreError> {
    accept_invite_by_hash(conn, &hash_invite_token(token), user, meta).await
}

/// Whether `token_hash` names a pending, unexpired invite addressed to
/// `email` (sign-up registration policy check; locks the invite row).
pub async fn valid_invite_for(
    conn: &mut PgConnection,
    token_hash: &[u8],
    email: &str,
) -> Result<bool, CoreError> {
    let Some(invite) = tenancy::lock_invite_by_token_hash(&mut *conn, token_hash).await? else {
        return Ok(false);
    };
    Ok(invite.accepted_at.is_none()
        && invite.revoked_at.is_none()
        && invite.expires_at > OffsetDateTime::now_utc()
        && invite.email.eq_ignore_ascii_case(email.trim()))
}

/// [`accept_invite`] with the token's hash (flows that keep only the hash
/// between requests, e.g. OAuth sign-up).
pub async fn accept_invite_by_hash(
    conn: &mut PgConnection,
    hash: &[u8],
    user: &User,
    meta: &RequestMeta,
) -> Result<AcceptedInvite, CoreError> {
    let invite = tenancy::lock_invite_by_token_hash(&mut *conn, hash)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "invite",
            id: "token".to_owned(),
        })?;
    if invite.accepted_at.is_some()
        || invite.revoked_at.is_some()
        || invite.expires_at <= OffsetDateTime::now_utc()
    {
        return Err(CoreError::PreconditionFailed(
            "this invite is no longer valid".to_owned(),
        ));
    }
    if !invite.email.eq_ignore_ascii_case(user.email.trim()) {
        return Err(CoreError::PreconditionFailed(
            "this invite was sent to a different email address".to_owned(),
        ));
    }
    let membership = tenancy::create_membership(
        &mut *conn,
        user.id,
        &invite.scope,
        invite.role_id,
        invite.created_by,
    )
    .await
    .map_err(|e| match e.unique_violation() {
        Some(_) => CoreError::AlreadyExists {
            kind: "membership",
            key: "you already have a role at this scope".to_owned(),
        },
        None => e.into(),
    })?;
    tenancy::mark_invite_accepted(&mut *conn, invite.id, user.id).await?;
    let org = invite.scope.org_id();
    let mut target = AuditTarget::org(org, "invite", invite.id, &invite.email);
    if let Some(p) = invite.scope.project_id() {
        target = target.in_project(p);
    }
    if let Some(e) = invite.scope.environment_id() {
        target = target.in_environment(e);
    }
    audit::record(
        conn,
        &user_principal(user),
        &user.email,
        meta,
        AuditEntry::new("invite.accept", target).metadata(json!({
            "membership_id": membership,
            "role_id": invite.role_id,
            "user_id": user.id,
        })),
    )
    .await?;
    Ok(AcceptedInvite {
        membership_id: membership,
        scope: invite.scope,
        role_id: invite.role_id,
    })
}

/// What one purge pass removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Projects hard-deleted.
    pub projects: usize,
    /// Environments hard-deleted.
    pub environments: usize,
    /// Audit entries removed by retention.
    pub audit_entries: i64,
}

const PURGE_BATCH: i64 = 100;
const AUDIT_PURGE_BATCH: i32 = 5000;

/// Hard-deletes soft-deleted projects/environments past their recovery
/// window and audit entries past retention. Idempotent; run by the
/// maintenance leader.
pub async fn purge_expired(pool: &PgPool) -> Result<PurgeReport, DbError> {
    let mut report = PurgeReport::default();
    let mut tx = pool.begin().await?;
    for p in tenancy::purge_projects(&mut *tx, PURGE_BATCH).await? {
        report.projects += 1;
        audit::record_system(
            &mut tx,
            AuditEntry::new(
                "project.purge",
                AuditTarget::org(p.org_id, "project", p.project_id, &p.slug)
                    .in_project(p.project_id),
            ),
        )
        .await?;
    }
    for e in tenancy::purge_environments(&mut *tx, PURGE_BATCH).await? {
        report.environments += 1;
        let env = kubeify_core::EnvironmentId::from_uuid(e.id);
        audit::record_system(
            &mut tx,
            AuditEntry::new(
                "environment.purge",
                AuditTarget::org(e.org_id, "environment", env, &e.slug)
                    .in_project(e.project_id)
                    .in_environment(env),
            ),
        )
        .await?;
    }
    tx.commit().await?;

    let settings = tenancy::get_instance_settings(pool).await?;
    if settings.audit_retention_days > 0 {
        let cutoff = OffsetDateTime::now_utc()
            - time::Duration::days(i64::from(settings.audit_retention_days));
        // Bounded per pass; the next pass continues.
        for _ in 0..10 {
            let n = kubeify_db::audit::purge_older_than(pool, cutoff, AUDIT_PURGE_BATCH).await?;
            report.audit_entries += n;
            if n < i64::from(AUDIT_PURGE_BATCH) {
                break;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_tokens_are_random_and_hash_stably() {
        let (a, ha) = generate_invite_token().unwrap();
        let (b, hb) = generate_invite_token().unwrap();
        assert_ne!(a, b);
        assert_ne!(ha, hb);
        assert!(a.expose().starts_with(INVITE_TOKEN_PREFIX));
        assert_eq!(a.expose().len(), INVITE_TOKEN_PREFIX.len() + 43);
        assert_eq!(hash_invite_token(a.expose()), ha);
        assert_eq!(hash_invite_token(&format!(" {} ", a.expose())), ha);
    }
}
