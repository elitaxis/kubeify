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
//! Volume claims have locks of their own ([`ResourceLock::claims`]): a CSI
//! snapshot restore holds a claim's lock while it reads the claim and
//! records its plan to replace it, and every apply of rendered objects
//! (rollouts, stops, the reconciler) holds the locks of the claims it
//! renders from its restore check until its apply returned. An apply
//! therefore either finished before the plan was recorded or sees it, so
//! none can create an empty claim under the name of one a restore deleted
//! (final council round 4, Sol). A claim is keyed by environment and name,
//! not by resource: a volume resource's claim is also rendered by every
//! resource that mounts it.
//!
//! The locks are session-level Postgres advisory locks on a connection
//! taken out of the pool for the purpose: closing that connection (also
//! when the holder is dropped, e.g. a panic or a cancelled task) releases
//! them, so a lost holder never leaves anything locked.

use std::time::Duration;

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

/// The advisory lock key of the volume claim `claim` of `environment`
/// (domain-separated from [`key`]).
#[must_use]
pub fn claim_key(environment: Uuid, claim: &str) -> i64 {
    let mut h = Sha256::new();
    h.update(b"kubeify.k8s.claim\0");
    h.update(environment.as_bytes());
    h.update(claim.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    i64::from_be_bytes(b)
}

/// How long a rollout, a stop or a restore waits for the locks of the
/// claims it touches (their holders hold them for a single apply, or while
/// a restore records its plan).
pub const CLAIM_WAIT: Duration = Duration::from_secs(300);

/// How often [`ResourceLock::claims`] tries again while a claim is locked.
const CLAIM_POLL: Duration = Duration::from_millis(200);

/// A held resource lock (or claim locks). Dropping it closes its
/// connection, which releases the lock; [`ResourceLock::release`] does so
/// explicitly.
#[derive(Debug)]
pub struct ResourceLock {
    conn: Option<PgConnection>,
    keys: Vec<i64>,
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
            keys: vec![key],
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
                keys: vec![key],
            }))
        } else {
            let _ = conn.close().await;
            Ok(None)
        }
    }

    /// Takes the locks of the volume claims `claims` of `environment`,
    /// waiting up to `wait` for their holders (`None`: still held then).
    /// All or none: while one is held, the others are let go before the
    /// next try, so two holders never wait for each other. No claims: an
    /// empty lock without a connection.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn claims(
        pool: &PgPool,
        environment: Uuid,
        claims: &[&str],
        wait: Duration,
    ) -> Result<Option<Self>, sqlx::Error> {
        let mut keys: Vec<i64> = claims.iter().map(|c| claim_key(environment, c)).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() {
            return Ok(Some(Self { conn: None, keys }));
        }
        let mut conn = pool.acquire().await?.detach();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match try_all(&mut conn, &keys).await {
                Ok(true) => {
                    return Ok(Some(Self {
                        conn: Some(conn),
                        keys,
                    }));
                }
                Ok(false) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(CLAIM_POLL).await;
                }
                Ok(false) => {
                    let _ = conn.close().await;
                    return Ok(None);
                }
                Err(e) => {
                    let _ = conn.close().await;
                    return Err(e);
                }
            }
        }
    }

    /// Releases the lock and closes its connection.
    pub async fn release(mut self) {
        if let Some(mut conn) = self.conn.take() {
            for k in &self.keys {
                let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
                    .bind(k)
                    .execute(&mut conn)
                    .await;
            }
            let _ = conn.close().await;
        }
    }
}

/// Tries every key; when one is held, lets go of the ones it took.
async fn try_all(conn: &mut PgConnection, keys: &[i64]) -> Result<bool, sqlx::Error> {
    for (i, k) in keys.iter().enumerate() {
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(k)
            .fetch_one(&mut *conn)
            .await?;
        if !got {
            for t in &keys[..i] {
                sqlx::query("SELECT pg_advisory_unlock($1)")
                    .bind(t)
                    .execute(&mut *conn)
                    .await?;
            }
            return Ok(false);
        }
    }
    Ok(true)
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
        assert_eq!(claim_key(a, "web-data"), claim_key(a, "web-data"));
        assert_ne!(claim_key(a, "web-data"), claim_key(b, "web-data"));
        assert_ne!(claim_key(a, "web-data"), claim_key(a, "web-cache"));
    }
}
