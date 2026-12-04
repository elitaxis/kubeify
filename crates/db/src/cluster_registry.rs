//! Node credentials of provisioned clusters for the managed registry
//! (Phase 6): what the token endpoint checks, what the clusters leader
//! rotates, and which repositories a cluster may pull.
//!
//! Passwords are stored as a SHA-256 hash (they are random 256-bit
//! secrets) and as a ciphertext the server's keyring produced (sent to the
//! nodes again on reconfiguration); this module never sees plaintext.

use kubeify_core::cluster::ClusterId;
use kubeify_core::{OrgId, ResourceId};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// A cluster's credential (for sending to its nodes).
#[derive(Clone)]
pub struct Credential {
    /// ID.
    pub id: Uuid,
    /// The cluster.
    pub cluster_id: ClusterId,
    /// Basic-auth user name.
    pub username: String,
    /// The password, encrypted (instance data key, bound to the cluster).
    pub secret_ciphertext: Vec<u8>,
    /// Created.
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .field("cluster_id", &self.cluster_id)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// What the token endpoint needs to check a login.
#[derive(Clone)]
pub struct Login {
    /// Credential ID.
    pub id: Uuid,
    /// The cluster.
    pub cluster_id: ClusterId,
    /// SHA-256 of the password.
    pub secret_hash: Vec<u8>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("id", &self.id)
            .field("cluster_id", &self.cluster_id)
            .finish_non_exhaustive()
    }
}

/// The cluster's current credential (`None`: none yet).
pub async fn current<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Option<Credential>, DbError> {
    Ok(sqlx::query_as!(
        Credential,
        r#"SELECT id, cluster_id AS "cluster_id: ClusterId", username, secret_ciphertext, created_at
           FROM cluster_registry_credentials
           WHERE cluster_id = $1 AND expires_at IS NULL"#,
        cluster as ClusterId
    )
    .fetch_optional(e)
    .await?)
}

/// Makes `id` the cluster's current credential. The previous current one
/// (if any) stays valid until `previous_until` (nodes not yet rewritten
/// keep pulling); call it inside a transaction.
#[allow(clippy::too_many_arguments)]
pub async fn rotate(
    conn: &mut PgConnection,
    cluster: ClusterId,
    id: Uuid,
    username: &str,
    secret_hash: &[u8],
    secret_ciphertext: &[u8],
    previous_until: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_registry_credentials SET expires_at = $2
         WHERE cluster_id = $1 AND expires_at IS NULL",
        cluster as ClusterId,
        previous_until
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "INSERT INTO cluster_registry_credentials
             (id, cluster_id, username, secret_hash, secret_ciphertext)
         VALUES ($1, $2, $3, $4, $5)",
        id,
        cluster as ClusterId,
        username,
        secret_hash,
        secret_ciphertext
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Every node has the current credential: earlier ones expire at `at` (at
/// the latest), and long-expired rows are deleted.
pub async fn retire_previous(
    conn: &mut PgConnection,
    cluster: ClusterId,
    at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_registry_credentials SET expires_at = LEAST(expires_at, $2)
         WHERE cluster_id = $1 AND expires_at IS NOT NULL",
        cluster as ClusterId,
        at
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "DELETE FROM cluster_registry_credentials
         WHERE cluster_id = $1 AND expires_at < now() - interval '1 day'",
        cluster as ClusterId
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A live login by user name (current, or previous and not yet expired, of
/// a cluster that was not deleted).
pub async fn login<'e>(e: impl PgExecutor<'e>, username: &str) -> Result<Option<Login>, DbError> {
    Ok(sqlx::query_as!(
        Login,
        r#"SELECT c.id, c.cluster_id AS "cluster_id: ClusterId", c.secret_hash
           FROM cluster_registry_credentials c
           JOIN clusters k ON k.id = c.cluster_id
           WHERE c.username = $1 AND k.deleted_at IS NULL AND k.kind = 'k3s'
             AND (c.expires_at IS NULL OR c.expires_at > now())"#,
        username
    )
    .fetch_optional(e)
    .await?)
}

/// Records a use (at most once a minute per credential).
pub async fn touch<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_registry_credentials SET last_used_at = now()
         WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Revokes every credential of a cluster (deletion, uninstall).
pub async fn revoke_all<'e>(e: impl PgExecutor<'e>, cluster: ClusterId) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM cluster_registry_credentials WHERE cluster_id = $1",
        cluster as ClusterId
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// The (org, resource) pairs whose repositories a cluster may pull: live
/// resources of environments bound to it.
pub async fn bound_resources<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Vec<(OrgId, ResourceId)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT r.org_id AS "org_id: OrgId", r.id AS "id: ResourceId"
           FROM resources r JOIN environments e ON e.id = r.environment_id
           WHERE e.cluster_id = $1 AND r.deleted_at IS NULL"#,
        cluster as ClusterId
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.org_id, r.id)).collect())
}

/// The digest of what the cluster's nodes were last configured with.
pub async fn node_config_hash<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT node_config_hash FROM clusters WHERE id = $1",
        cluster as ClusterId
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Records what every node was configured with.
pub async fn set_node_config_hash<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    hash: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET node_config_hash = $2 WHERE id = $1",
        cluster as ClusterId,
        hash
    )
    .execute(e)
    .await?;
    Ok(())
}
