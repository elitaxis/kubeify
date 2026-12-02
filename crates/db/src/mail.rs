//! Storage of the instance mail provider settings. The secret column holds
//! ciphertext produced by `kubeify-server`'s keyring; this module never sees
//! plaintext.

use kubeify_core::UserId;
use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::DbError;

/// The stored mail settings.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredMailSettings {
    /// `smtp` or `resend`.
    pub provider: String,
    /// Sender address.
    pub from_address: String,
    /// Sender name.
    pub from_name: String,
    /// Non-secret provider settings.
    pub settings: serde_json::Value,
    /// Encrypted provider secret.
    pub secret: Option<Vec<u8>>,
    /// Last change.
    pub updated_at: OffsetDateTime,
    /// Who changed it.
    pub updated_by: Option<UserId>,
}

/// The configured provider, if any.
pub async fn get<'e>(e: impl PgExecutor<'e>) -> Result<Option<StoredMailSettings>, DbError> {
    Ok(sqlx::query_as!(
        StoredMailSettings,
        r#"SELECT provider, from_address, from_name, settings, secret, updated_at,
                  updated_by AS "updated_by: UserId"
           FROM mail_settings"#,
    )
    .fetch_optional(e)
    .await?)
}

/// Inserts or replaces the provider.
pub async fn put<'e>(
    e: impl PgExecutor<'e>,
    provider: &str,
    from_address: &str,
    from_name: &str,
    settings: &serde_json::Value,
    secret: Option<&[u8]>,
    by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO mail_settings (singleton, provider, from_address, from_name, settings, secret,
                                      updated_at, updated_by)
           VALUES (TRUE, $1, $2, $3, $4, $5, now(), $6)
           ON CONFLICT (singleton) DO UPDATE
           SET provider = EXCLUDED.provider, from_address = EXCLUDED.from_address,
               from_name = EXCLUDED.from_name, settings = EXCLUDED.settings,
               secret = EXCLUDED.secret, updated_at = now(), updated_by = EXCLUDED.updated_by"#,
        provider,
        from_address,
        from_name,
        settings,
        secret,
        by as Option<UserId>,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Removes the provider (mail is then disabled).
pub async fn delete<'e>(e: impl PgExecutor<'e>) -> Result<bool, DbError> {
    let n = sqlx::query!("DELETE FROM mail_settings")
        .execute(e)
        .await?
        .rows_affected();
    Ok(n == 1)
}
