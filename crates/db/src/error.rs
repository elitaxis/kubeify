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

    /// A stored value could not be decoded (e.g. an unknown state string).
    #[error("{0}")]
    Decode(String),

    /// Two handlers were registered for the same job kind.
    #[error("a handler for job kind '{0}' is already registered")]
    DuplicateKind(String),

    /// The write conflicts with a row another owner holds (e.g. a mesh
    /// address still in use by another server).
    #[error("conflict: {0}")]
    Conflict(String),
}

impl DbError {
    /// The violated constraint, if this is a unique violation.
    #[must_use]
    pub fn unique_violation(&self) -> Option<&str> {
        self.constraint_violation(sqlx::error::ErrorKind::UniqueViolation)
    }

    /// The violated constraint, if this is a foreign-key violation.
    #[must_use]
    pub fn foreign_key_violation(&self) -> Option<&str> {
        self.constraint_violation(sqlx::error::ErrorKind::ForeignKeyViolation)
    }

    fn constraint_violation(&self, kind: sqlx::error::ErrorKind) -> Option<&str> {
        match self {
            Self::Sqlx(sqlx::Error::Database(db)) if db.kind() == kind => {
                Some(db.constraint().unwrap_or(""))
            }
            _ => None,
        }
    }
}

impl From<DbError> for kubeify_core::Error {
    fn from(err: DbError) -> Self {
        match &err {
            DbError::Sqlx(
                sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_),
            ) => Self::Unavailable("database".to_owned()),
            // SQLSTATE class 53, "insufficient resources" (Phase 10 chaos
            // test: a full Postgres volume made every write a bare 500).
            // The database recovers on its own once space is freed, so this
            // is a 503 that says what to fix, not an internal error.
            DbError::Sqlx(sqlx::Error::Database(db))
                if db.code().is_some_and(|c| c.starts_with("53")) =>
            {
                Self::Unavailable(resource_message(db.code().as_deref().unwrap_or("")))
            }
            DbError::Conflict(m) => Self::Conflict(m.clone()),
            _ => Self::internal(err),
        }
    }
}

/// The public message for a SQLSTATE of class 53.
fn resource_message(code: &str) -> String {
    match code {
        "53100" => {
            "the database is out of disk space; writes fail until space is freed on its volume"
                .to_owned()
        }
        "53200" => "the database is out of memory".to_owned(),
        "53300" => "the database has no free connections".to_owned(),
        _ => "the database is out of resources".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_messages() {
        assert!(resource_message("53100").contains("out of disk space"));
        assert!(resource_message("53300").contains("connections"));
        assert_eq!(
            resource_message("53400"),
            "the database is out of resources"
        );
    }
}
