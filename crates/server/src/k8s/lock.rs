//! The per-resource lock between a Kubernetes deploy run and the drift
//! reconciler.
//!
//! Both render the resource's desired state and apply it. Without a lock a
//! reconciler pass that read the recorded state just before a deploy
//! started could apply the old release over the new one (or prune the new
//! color). The deploy run holds the lock from before its first apply until
//! it recorded the outcome; the reconciler only *tries* it and skips the
//! resource when it is held, and holds it for its whole pass.
//!
//! The lock is a session-level Postgres advisory lock on a connection taken
//! out of the pool for the purpose: closing that connection (also when the
//! holder is dropped, e.g. a panic or a cancelled task) releases it, so a
//! lost holder never leaves the resource locked.

use sha2::{Digest, Sha256};
use sqlx::{Connection as _, PgConnection, PgPool};
use uuid::Uuid;

/// The advisory lock key of a resource (64 bits of a domain-separated
/// hash; a collision only serializes two resources).
#[must_use]
pub fn key(resource: Uuid) -> i64 {
    let mut h = Sha256::new();
    h.update(b"kubeify.k8s.resource\0");
    h.update(resource.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    i64::from_be_bytes(b)
}

/// A held resource lock. Dropping it closes its connection, which releases
/// the lock; [`ResourceLock::release`] does so explicitly.
#[derive(Debug)]
pub struct ResourceLock {
    conn: Option<PgConnection>,
    key: i64,
}

impl ResourceLock {
    /// Waits for the lock of `resource`.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn acquire(pool: &PgPool, resource: Uuid) -> Result<Self, sqlx::Error> {
        let mut conn = pool.acquire().await?.detach();
        let key = key(resource);
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(key)
            .execute(&mut conn)
            .await?;
        Ok(Self {
            conn: Some(conn),
            key,
        })
    }

    /// Takes the lock of `resource` when it is free (`None`: held
    /// elsewhere).
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn try_acquire(pool: &PgPool, resource: Uuid) -> Result<Option<Self>, sqlx::Error> {
        let mut conn = pool.acquire().await?.detach();
        let key = key(resource);
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut conn)
            .await?;
        if got {
            Ok(Some(Self {
                conn: Some(conn),
                key,
            }))
        } else {
            let _ = conn.close().await;
            Ok(None)
        }
    }

    /// Releases the lock and closes its connection.
    pub async fn release(mut self) {
        if let Some(mut conn) = self.conn.take() {
            let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(self.key)
                .execute(&mut conn)
                .await;
            let _ = conn.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_stable_and_distinct() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        assert_eq!(key(a), key(a));
        assert_ne!(key(a), key(b));
    }
}
