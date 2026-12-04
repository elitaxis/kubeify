//! The secrets master key wrapped by an external KMS (`master_key_wraps`).
//! The cryptography and the KMS client live in `kubeify-server` (`kms`);
//! this module only persists the opaque KMS ciphertext.

use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::DbError;

/// The stored wrapping of the master key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterKeyWrap {
    /// KMS provider (`vault_transit`).
    pub provider: String,
    /// The KMS key that wrapped it (`<mount>/<key>` for Transit).
    pub kms_key: String,
    /// ID of the wrapped master key (`mk-…`).
    pub master_key_id: String,
    /// The KMS ciphertext.
    pub ciphertext: String,
    /// Stored.
    pub created_at: OffsetDateTime,
    /// Last re-wrapped with a newer KMS key version.
    pub rewrapped_at: Option<OffsetDateTime>,
}

/// The stored wrapping, if any.
pub async fn get<'e>(e: impl PgExecutor<'e>) -> Result<Option<MasterKeyWrap>, DbError> {
    Ok(sqlx::query_as!(
        MasterKeyWrap,
        r#"SELECT provider, kms_key, master_key_id, ciphertext, created_at, rewrapped_at
           FROM master_key_wraps WHERE id = 1"#,
    )
    .fetch_optional(e)
    .await?)
}

/// Serializes master-key bootstrap and migration across control-plane
/// instances within the transaction.
pub async fn lock(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock($1, hashtext('kubeify.master_key'))",
        crate::lock::NAMESPACE,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Stores (or replaces) the wrapping.
pub async fn put<'e>(
    e: impl PgExecutor<'e>,
    provider: &str,
    kms_key: &str,
    master_key_id: &str,
    ciphertext: &str,
) -> Result<MasterKeyWrap, DbError> {
    Ok(sqlx::query_as!(
        MasterKeyWrap,
        r#"INSERT INTO master_key_wraps (id, provider, kms_key, master_key_id, ciphertext)
           VALUES (1, $1, $2, $3, $4)
           ON CONFLICT (id) DO UPDATE
               SET provider = EXCLUDED.provider, kms_key = EXCLUDED.kms_key,
                   master_key_id = EXCLUDED.master_key_id,
                   ciphertext = EXCLUDED.ciphertext, created_at = now(), rewrapped_at = NULL
           RETURNING provider, kms_key, master_key_id, ciphertext, created_at, rewrapped_at"#,
        provider,
        kms_key,
        master_key_id,
        ciphertext,
    )
    .fetch_one(e)
    .await?)
}

/// Replaces the ciphertext after a KMS re-wrap, only if it is still
/// `previous` (another instance may have re-wrapped meanwhile).
pub async fn rewrap<'e>(
    e: impl PgExecutor<'e>,
    previous: &str,
    ciphertext: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE master_key_wraps SET ciphertext = $2, rewrapped_at = now()
           WHERE id = 1 AND ciphertext = $1"#,
        previous,
        ciphertext,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Deletes the wrapping (after migrating back to a key file).
pub async fn delete<'e>(e: impl PgExecutor<'e>) -> Result<bool, DbError> {
    let n = sqlx::query!("DELETE FROM master_key_wraps WHERE id = 1")
        .execute(e)
        .await?
        .rows_affected();
    Ok(n == 1)
}

/// Whether any data key exists (a database that already encrypted
/// something cannot get a freshly generated master key).
pub async fn any_data_key<'e>(e: impl PgExecutor<'e>) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar!(r#"SELECT EXISTS (SELECT 1 FROM data_keys) AS "e!""#)
            .fetch_one(e)
            .await?,
    )
}
