//! Storage of wrapped data encryption keys (envelope encryption). The
//! cryptography lives in `kubeify-server` (`secrets`); this module only
//! persists opaque wrapped keys.

use kubeify_core::{DataKeyId, OrgId};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::DbError;

/// A stored data key (still wrapped by a master key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDataKey {
    /// ID (also embedded in every ciphertext it produced).
    pub id: DataKeyId,
    /// Owner org (None: the instance key).
    pub org_id: Option<OrgId>,
    /// Version within its owner (1, 2, ...).
    pub version: i32,
    /// Which master key wrapped it.
    pub master_key_id: String,
    /// The wrapped key bytes.
    pub wrapped_key: Vec<u8>,
    /// Whether new data is encrypted with it.
    pub active: bool,
    /// Created.
    pub created_at: OffsetDateTime,
}

/// The active key of an owner, if one exists.
pub async fn active_key<'e>(
    e: impl PgExecutor<'e>,
    org: Option<OrgId>,
) -> Result<Option<StoredDataKey>, DbError> {
    Ok(sqlx::query_as!(
        StoredDataKey,
        r#"SELECT id AS "id: DataKeyId", org_id AS "org_id: OrgId", version, master_key_id,
                  wrapped_key, active, created_at
           FROM data_keys WHERE org_id IS NOT DISTINCT FROM $1 AND active"#,
        org as Option<OrgId>,
    )
    .fetch_optional(e)
    .await?)
}

/// A key by ID.
pub async fn get_key<'e>(
    e: impl PgExecutor<'e>,
    id: DataKeyId,
) -> Result<Option<StoredDataKey>, DbError> {
    Ok(sqlx::query_as!(
        StoredDataKey,
        r#"SELECT id AS "id: DataKeyId", org_id AS "org_id: OrgId", version, master_key_id,
                  wrapped_key, active, created_at
           FROM data_keys WHERE id = $1"#,
        id as DataKeyId,
    )
    .fetch_optional(e)
    .await?)
}

/// Every key (for master-key rotation).
pub async fn all_keys<'e>(e: impl PgExecutor<'e>) -> Result<Vec<StoredDataKey>, DbError> {
    Ok(sqlx::query_as!(
        StoredDataKey,
        r#"SELECT id AS "id: DataKeyId", org_id AS "org_id: OrgId", version, master_key_id,
                  wrapped_key, active, created_at
           FROM data_keys ORDER BY created_at, id"#,
    )
    .fetch_all(e)
    .await?)
}

/// Serializes key creation/rotation for one owner within the transaction.
pub async fn lock_owner(conn: &mut PgConnection, org: Option<OrgId>) -> Result<(), DbError> {
    let name = match org {
        Some(id) => format!("kubeify.data_key.{id}"),
        None => "kubeify.data_key.instance".to_owned(),
    };
    sqlx::query!(
        "SELECT pg_advisory_xact_lock($1, hashtext($2))",
        crate::lock::NAMESPACE,
        name
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Retires the active key of an owner and inserts a new active one with the
/// next version. Call after [`lock_owner`] in the same transaction.
pub async fn insert_active_key(
    conn: &mut PgConnection,
    id: DataKeyId,
    org: Option<OrgId>,
    master_key_id: &str,
    wrapped_key: &[u8],
) -> Result<StoredDataKey, DbError> {
    sqlx::query!(
        r#"UPDATE data_keys SET active = FALSE, retired_at = now()
           WHERE org_id IS NOT DISTINCT FROM $1 AND active"#,
        org as Option<OrgId>,
    )
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_as!(
        StoredDataKey,
        r#"INSERT INTO data_keys (id, org_id, version, master_key_id, wrapped_key)
           VALUES ($1, $2,
                   COALESCE((SELECT max(version) FROM data_keys
                             WHERE org_id IS NOT DISTINCT FROM $2), 0) + 1,
                   $3, $4)
           RETURNING id AS "id: DataKeyId", org_id AS "org_id: OrgId", version, master_key_id,
                     wrapped_key, active, created_at"#,
        id as DataKeyId,
        org as Option<OrgId>,
        master_key_id,
        wrapped_key,
    )
    .fetch_one(conn)
    .await?)
}

/// Replaces a key's wrapping (master-key rotation; the data key itself and
/// therefore every ciphertext stay unchanged).
pub async fn rewrap<'e>(
    e: impl PgExecutor<'e>,
    id: DataKeyId,
    master_key_id: &str,
    wrapped_key: &[u8],
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE data_keys SET master_key_id = $2, wrapped_key = $3, rewrapped_at = now()
           WHERE id = $1"#,
        id as DataKeyId,
        master_key_id,
        wrapped_key,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}
