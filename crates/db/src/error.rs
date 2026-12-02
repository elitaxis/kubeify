//! Database-layer errors.

use std::time::Duration;

/// Errors from the database layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DbError {
    /// A query or connection failed.
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),

    /// Applying migrations failed.
    #[error("migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    /// Another process held the migration lock for too long.
    #[error("timed out after {0:?} waiting for the migration lock")]
    MigrationLockTimeout(Duration),

    /// Invalid configuration (pool, worker or election settings).
    #[error("invalid configuration: {0}")]
    Config(String),

    /// A job payload could not be (de)serialized.
    #[error("invalid job payload: {0}")]
    Payload(#[from] serde_json::Error),

    /// Two handlers were registered for the same job kind.
    #[error("a handler for job kind '{0}' is already registered")]
    DuplicateKind(String),
}

impl From<DbError> for kubeify_core::Error {
    fn from(err: DbError) -> Self {
        match &err {
            DbError::Sqlx(
                sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_),
            ) => Self::Unavailable("database".to_owned()),
            _ => Self::internal(err),
        }
    }
}
