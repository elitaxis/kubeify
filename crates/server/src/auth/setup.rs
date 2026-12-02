//! First-admin setup (spec §2, D4).
//!
//! The installer generates a one-time setup token, prints it once and
//! writes only its SHA-256 (64 lowercase hex characters) to a root-owned
//! file mounted into the server container (`setup.token_hash_file`,
//! `KUBEIFY_SETUP_TOKEN_HASH_FILE`). The file is read on every setup
//! request, so `kubeify install --new-setup-token` takes effect at once.
//!
//! Setup is available until it has completed once (recorded in
//! `instance_settings.setup_completed_at`) and while no org and no Owner
//! exist. Completing it, in
//! one transaction under an advisory lock: creates the user (password,
//! email unverified), makes them instance admin and Owner of the new
//! default org (`tenancy::bootstrap_first_owner`), audits it and signs the
//! user in. Once an owner exists the route answers `409` forever, whatever
//! the token file says (enforced by the database: the check runs under the
//! lock, and the default org is unique).

use std::path::Path;

use kubeify_core::Error as CoreError;
use kubeify_db::LockKey;
use kubeify_db::auth as db;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use crate::state::AppState;

/// Advisory lock serializing org deletions, so two concurrent deletions
/// cannot both pass the "not the last org" check.
pub const ORG_COUNT_LOCK: LockKey = LockKey::named("kubeify.org_count");

/// Advisory lock serializing default-org changes (`PUT
/// /instance/default-org` and deleting the default org with a successor).
/// Taken after the providers and before any org row: each change locks
/// two org rows (the new default and the old one) in an order the request
/// decides, so two unserialized changes could deadlock.
pub const DEFAULT_ORG_LOCK: LockKey = LockKey::named("kubeify.default_org");

/// Advisory lock serializing setup attempts.
pub const LOCK: LockKey = LockKey::named("kubeify.setup");

/// Whether setup can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Waiting for the first admin.
    Available,
    /// An owner exists; setup is permanently disabled.
    Completed,
    /// No setup token is configured (or the file is unreadable/invalid).
    NoToken,
}

impl Status {
    /// Wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Completed => "completed",
            Self::NoToken => "no_token",
        }
    }
}

/// Reads the expected token hash (64 hex characters) from `path`.
#[must_use]
pub fn read_hash(path: &Path) -> Option<[u8; 32]> {
    let text = std::fs::read_to_string(path).ok()?;
    let bytes = hex::decode(text.trim()).ok()?;
    bytes.try_into().ok()
}

/// Constant-time check of a presented token against the stored hash.
#[must_use]
pub fn token_matches(presented: &str, expected: &[u8; 32]) -> bool {
    let got: [u8; 32] = Sha256::digest(presented.trim().as_bytes()).into();
    kubeify_core::secret::constant_time_eq(&got, expected)
}

/// The current setup status.
pub async fn status(state: &AppState) -> Result<Status, CoreError> {
    if db::any_owner_exists(&state.pool).await? {
        return Ok(Status::Completed);
    }
    Ok(match expected_hash(state) {
        Some(_) => Status::Available,
        None => Status::NoToken,
    })
}

/// The configured token hash, if readable.
#[must_use]
pub fn expected_hash(state: &AppState) -> Option<[u8; 32]> {
    state
        .config
        .auth
        .setup_token_hash_file
        .as_deref()
        .and_then(read_hash)
}

/// Takes the setup lock and re-checks that no owner exists (call inside
/// the setup transaction).
pub async fn lock_and_check(conn: &mut PgConnection) -> Result<(), CoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(LOCK.namespace)
        .bind(LOCK.id)
        .execute(&mut *conn)
        .await
        .map_err(kubeify_db::DbError::from)?;
    if db::any_owner_exists(&mut *conn).await? {
        return Err(CoreError::Conflict(
            "setup has already been completed".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_file_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("setup-token-hash");
        let token = "kubeify_setup_abc";
        let hex_hash = hex::encode(Sha256::digest(token.as_bytes()));
        std::fs::write(&path, &hex_hash).unwrap();
        let expected = read_hash(&path).unwrap();
        assert!(token_matches(token, &expected));
        assert!(token_matches(" kubeify_setup_abc\n", &expected));
        assert!(!token_matches("kubeify_setup_abd", &expected));
        std::fs::write(&path, format!("{hex_hash}\n")).unwrap();
        assert!(read_hash(&path).is_some());
        std::fs::write(&path, "nothex").unwrap();
        assert!(read_hash(&path).is_none());
        assert!(read_hash(&dir.path().join("missing")).is_none());
    }
}
