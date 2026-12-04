//! External KMS for the secrets master key (spec §5 "master key from a
//! file, env var, or external KMS"; decision n44 in `docs/decisions.md`).
//!
//! ```text
//! Vault/OpenBao Transit key (never leaves Vault; versions rotate there)
//!   └─wraps─▶ master key            master_key_wraps row (`vault:vN:…`), unwrapped
//!               │                    in memory by every instance at start-up
//!               └─wraps─▶ data keys  (unchanged: `crate::secrets`)
//! ```
//!
//! With `secrets.master_key_provider = vault_transit` Kubeify still has one
//! 32-byte master key, but it exists in plaintext only in memory: the
//! database holds it wrapped by a Transit key and each control-plane
//! instance asks Vault to unwrap it at start-up. Start-up **fails closed**
//! when Vault is unreachable, denies the request or returns a different
//! key; there is no fallback.
//!
//! Wrapping the master key (rather than each data key) keeps everything
//! else unchanged: data keys still carry the master key ID, moving between
//! `file` and `vault_transit` never re-encrypts a secret, Vault is
//! contacted once per start instead of once per data key, and Kubeify
//! self-backups still seal the master key to the offline recovery key, so
//! a disaster recovery needs the recovery key, not Vault.
//!
//! Operations (`kubeify-server admin master-key …`, audited as `system`):
//! - [`migrate_to_kms`]: wrap the configured file/env key with Transit and
//!   store it; then switch the provider and delete the key file.
//! - [`migrate_to_file`]: unwrap and hand the key back for a key file; then
//!   switch the provider and [`forget_kms`].
//! - [`rewrap`]: Transit `rewrap` to the key's latest version (after
//!   rotating the Transit key); the master key itself does not change.
//! - On a database without data keys and without a stored wrapping, the
//!   first instance to start generates the master key ([`load_master_key`]).

pub mod vault;

use kubeify_core::{SecretBytes, SecretString};
use kubeify_db::PgPool;
use kubeify_db::master_key as db;
use serde::Serialize;
use time::OffsetDateTime;

use crate::audit::{AuditEntry, AuditTarget};
use crate::config::{MasterKeyProviderKind, SecretsConfig, VaultTransitConfig};
use crate::secrets::{CryptoError, Keyring, LocalMasterKey, MasterKeyProvider, master_key_id};
pub use vault::{KmsError, TransitClient, ciphertext_version};

/// `master_key_wraps.provider` of Transit wrappings.
pub const PROVIDER_VAULT_TRANSIT: &str = "vault_transit";

fn db_err(e: impl Into<kubeify_db::DbError>) -> CryptoError {
    CryptoError::Db(e.into())
}

fn misconfigured(msg: impl Into<String>) -> CryptoError {
    CryptoError::MasterKey(msg.into())
}

/// Unwraps a stored wrapping, checking it belongs to the configured key
/// and yields the recorded master key.
async fn unwrap_row(
    client: &TransitClient,
    row: &db::MasterKeyWrap,
) -> Result<SecretBytes, CryptoError> {
    if row.provider != PROVIDER_VAULT_TRANSIT {
        return Err(misconfigured(format!(
            "the stored master key is wrapped by provider '{}', not vault_transit",
            row.provider
        )));
    }
    if row.kms_key != client.kms_key() {
        return Err(misconfigured(format!(
            "the stored master key is wrapped by Transit key '{}', but secrets.vault_transit \
             names '{}' (fix secrets.vault_transit.mount / .key)",
            row.kms_key,
            client.kms_key()
        )));
    }
    let key = client.decrypt(&row.ciphertext).await?;
    if key.len() != crate::config::MASTER_KEY_LEN
        || master_key_id(key.expose()) != row.master_key_id
    {
        return Err(misconfigured(format!(
            "Vault returned a different key than the stored master key {} (the ciphertext or \
             the Transit key was replaced)",
            row.master_key_id
        )));
    }
    Ok(key)
}

/// The master key of the `vault_transit` provider: the stored wrapping,
/// unwrapped by Vault. On a fresh database (no wrapping and no data keys)
/// a new master key is generated, wrapped and stored; concurrent instances
/// serialize on an advisory lock and all end up with the same key.
pub async fn load_master_key(
    pool: &PgPool,
    cfg: &VaultTransitConfig,
) -> Result<SecretBytes, CryptoError> {
    let client = TransitClient::new(cfg)?;
    if let Some(row) = db::get(pool).await? {
        return unwrap_row(&client, &row).await;
    }
    let mut tx = pool.begin().await.map_err(db_err)?;
    db::lock(&mut tx).await?;
    if let Some(row) = db::get(&mut *tx).await? {
        tx.commit().await.map_err(db_err)?;
        return unwrap_row(&client, &row).await;
    }
    if db::any_data_key(&mut *tx).await? {
        return Err(misconfigured(
            "this database already holds secrets encrypted with a master key that is not \
             stored for vault_transit. Start with the previous provider (file/env) and run \
             `kubeify-server admin master-key migrate --to kms` first",
        ));
    }
    let mut raw = zeroize::Zeroizing::new([0_u8; crate::config::MASTER_KEY_LEN]);
    getrandom::fill(raw.as_mut()).map_err(|_| CryptoError::Rng)?;
    let key = SecretBytes::new(raw.to_vec());
    let id = master_key_id(key.expose());
    let ciphertext = wrap_verified(&client, &key).await?;
    db::put(
        &mut *tx,
        PROVIDER_VAULT_TRANSIT,
        &client.kms_key(),
        &id,
        &ciphertext,
    )
    .await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new("instance.master_key_create", target(&id)).metadata(serde_json::json!({
            "provider": PROVIDER_VAULT_TRANSIT,
            "kms_key": client.kms_key(),
            "kms_key_version": ciphertext_version(&ciphertext),
        })),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    tracing::info!(
        master_key = %id,
        kms_key = %client.kms_key(),
        "generated the secrets master key and stored it wrapped by Vault Transit"
    );
    Ok(key)
}

/// Wraps `key` and checks that Vault unwraps the result to the same key
/// (so a misbehaving Vault cannot leave an unusable wrapping behind).
async fn wrap_verified(client: &TransitClient, key: &SecretBytes) -> Result<String, CryptoError> {
    let ciphertext = client.encrypt(key.expose()).await?;
    let back = client.decrypt(&ciphertext).await?;
    if back.expose() != key.expose() {
        return Err(misconfigured(
            "Vault Transit did not decrypt its own ciphertext to the same key",
        ));
    }
    Ok(ciphertext)
}

fn target(master_key_id: &str) -> AuditTarget {
    AuditTarget::instance(
        "master_key",
        Some(master_key_id.to_owned()),
        "secrets master key",
    )
}

fn vault_cfg(cfg: &SecretsConfig) -> Result<&VaultTransitConfig, CryptoError> {
    cfg.vault_transit.as_ref().ok_or_else(|| {
        misconfigured(
            "secrets.vault_transit is not configured (address, key, and a token or AppRole)",
        )
    })
}

/// `admin master-key status`.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// Configured provider (`file`, `env`, `vault_transit`, or `none`).
    pub provider: &'static str,
    /// The master key ID data keys are wrapped with (file/env: of the
    /// configured key; vault_transit: of the stored wrapping).
    pub master_key_id: Option<String>,
    /// Data keys in the database.
    pub data_keys: usize,
    /// The stored Transit wrapping, if any.
    pub wrapping: Option<WrapStatus>,
}

/// A stored wrapping.
#[derive(Debug, Clone, Serialize)]
pub struct WrapStatus {
    /// `vault_transit`.
    pub provider: String,
    /// `<mount>/<key>`.
    pub kms_key: String,
    /// The wrapped master key's ID.
    pub master_key_id: String,
    /// Transit key version of the ciphertext.
    pub kms_key_version: Option<u32>,
    /// Stored.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last re-wrapped.
    #[serde(with = "time::serde::rfc3339::option")]
    pub rewrapped_at: Option<OffsetDateTime>,
}

/// What is configured and stored (does not contact Vault).
pub async fn status(pool: &PgPool, cfg: &SecretsConfig) -> Result<Status, CryptoError> {
    let row = db::get(pool).await?;
    let data_keys = kubeify_db::keys::all_keys(pool).await?.len();
    let master = match cfg.provider {
        Some(MasterKeyProviderKind::VaultTransit) => row.as_ref().map(|r| r.master_key_id.clone()),
        _ => cfg.master_key.as_ref().map(|k| master_key_id(k.expose())),
    };
    Ok(Status {
        provider: cfg.provider.map_or("none", MasterKeyProviderKind::as_str),
        master_key_id: master,
        data_keys,
        wrapping: row.map(|r| WrapStatus {
            kms_key_version: ciphertext_version(&r.ciphertext),
            provider: r.provider,
            kms_key: r.kms_key,
            master_key_id: r.master_key_id,
            created_at: r.created_at,
            rewrapped_at: r.rewrapped_at,
        }),
    })
}

/// Result of a migration.
#[derive(Debug, Clone, Serialize)]
pub struct Migrated {
    /// `file`/`env` → `vault_transit`, or back.
    pub from: &'static str,
    /// Target provider.
    pub to: &'static str,
    /// The master key (unchanged by a migration).
    pub master_key_id: String,
    /// The Transit key.
    pub kms_key: String,
    /// Its version that wrapped the master key.
    pub kms_key_version: Option<u32>,
    /// Data keys checked (all unwrap with the master key).
    pub data_keys: usize,
    /// Data keys re-wrapped from a previous master key on the way.
    pub rewrapped: usize,
}

/// `migrate --to kms`: wraps the configured `file`/`env` master key with
/// Transit and stores the wrapping (replacing an older one), after checking
/// every data key unwraps with it. Atomic: the wrapping and its audit entry
/// commit together. Afterwards set `secrets.master_key_provider =
/// vault_transit`, remove the key file and restart every instance.
pub async fn migrate_to_kms(pool: &PgPool, cfg: &SecretsConfig) -> Result<Migrated, CryptoError> {
    let from = match cfg.provider {
        Some(p @ (MasterKeyProviderKind::File | MasterKeyProviderKind::Env)) => p.as_str(),
        Some(MasterKeyProviderKind::VaultTransit) => {
            return Err(misconfigured(
                "the master key provider already is vault_transit (use `rewrap` to move to a \
                 new Transit key version)",
            ));
        }
        None => return Err(CryptoError::NotConfigured),
    };
    let key = cfg.master_key.clone().ok_or(CryptoError::NotConfigured)?;
    let client = TransitClient::new(vault_cfg(cfg)?)?;
    // Every data key must open with the configured keys (and ends up
    // wrapped by the current one): the key being moved is the one in use.
    let keyring = Keyring::from_config(pool.clone(), cfg)?;
    let report = keyring.verify_and_rewrap().await?;
    let id = master_key_id(key.expose());
    let ciphertext = wrap_verified(&client, &key).await?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    db::lock(&mut tx).await?;
    db::put(
        &mut *tx,
        PROVIDER_VAULT_TRANSIT,
        &client.kms_key(),
        &id,
        &ciphertext,
    )
    .await?;
    let out = Migrated {
        from,
        to: PROVIDER_VAULT_TRANSIT,
        master_key_id: id.clone(),
        kms_key: client.kms_key(),
        kms_key_version: ciphertext_version(&ciphertext),
        data_keys: report.data_keys,
        rewrapped: report.rewrapped,
    };
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new("instance.master_key_migrate", target(&id))
            .metadata(serde_json::to_value(&out).unwrap_or_default()),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    tracing::info!(master_key = %id, kms_key = %out.kms_key, "master key wrapped by Vault Transit");
    Ok(out)
}

/// `migrate --to file`: unwraps the stored master key (provider
/// `vault_transit`), checks every data key opens with it, records the
/// migration and returns the key-file body (base64 and a newline). The
/// stored wrapping stays until [`forget_kms`] (run once the instances use
/// the key file), so an interrupted migration can still start with Vault.
pub async fn migrate_to_file(
    pool: &PgPool,
    cfg: &SecretsConfig,
) -> Result<(Migrated, SecretString), CryptoError> {
    if cfg.provider != Some(MasterKeyProviderKind::VaultTransit) {
        return Err(misconfigured(
            "the master key provider is not vault_transit; there is nothing to migrate",
        ));
    }
    let client = TransitClient::new(vault_cfg(cfg)?)?;
    let row = db::get(pool).await?.ok_or_else(|| {
        misconfigured("no master key wrapped by Vault Transit is stored in the database")
    })?;
    let key = unwrap_row(&client, &row).await?;
    let provider = LocalMasterKey::new(SecretBytes::new(key.expose().to_vec()))?;
    let mut previous = Vec::new();
    for k in &cfg.previous_master_keys {
        previous.push(std::sync::Arc::new(LocalMasterKey::new(k.clone())?)
            as std::sync::Arc<dyn MasterKeyProvider>);
    }
    let keyring = Keyring::new(pool.clone(), Some(std::sync::Arc::new(provider)), previous);
    let report = keyring.verify_and_rewrap().await?;
    let out = Migrated {
        from: PROVIDER_VAULT_TRANSIT,
        to: "file",
        master_key_id: row.master_key_id.clone(),
        kms_key: row.kms_key.clone(),
        kms_key_version: ciphertext_version(&row.ciphertext),
        data_keys: report.data_keys,
        rewrapped: report.rewrapped,
    };
    let mut tx = pool.begin().await.map_err(db_err)?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new("instance.master_key_migrate", target(&row.master_key_id))
            .metadata(serde_json::to_value(&out).unwrap_or_default()),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    let body = {
        use base64::Engine as _;
        SecretString::new(format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode(key.expose())
        ))
    };
    Ok((out, body))
}

/// Result of [`forget_kms`].
#[derive(Debug, Clone, Serialize)]
pub struct Forgotten {
    /// Whether a wrapping was deleted.
    pub deleted: bool,
}

/// Deletes the stored Transit wrapping once the instances run with a key
/// file again. Refused while the provider is `vault_transit`, and unless
/// the configured key is the one that was wrapped.
pub async fn forget_kms(pool: &PgPool, cfg: &SecretsConfig) -> Result<Forgotten, CryptoError> {
    let key = match cfg.provider {
        Some(MasterKeyProviderKind::File | MasterKeyProviderKind::Env) => {
            cfg.master_key.as_ref().ok_or(CryptoError::NotConfigured)?
        }
        Some(MasterKeyProviderKind::VaultTransit) => {
            return Err(misconfigured(
                "the master key provider is vault_transit: the stored wrapping is the only \
                 copy of the master key (migrate --to file first)",
            ));
        }
        None => return Err(CryptoError::NotConfigured),
    };
    let id = master_key_id(key.expose());
    let mut tx = pool.begin().await.map_err(db_err)?;
    db::lock(&mut tx).await?;
    let Some(row) = db::get(&mut *tx).await? else {
        return Ok(Forgotten { deleted: false });
    };
    if row.master_key_id != id {
        return Err(misconfigured(format!(
            "the stored wrapping holds master key {}, but the configured key is {id}: refusing \
             to delete the only copy of another key",
            row.master_key_id
        )));
    }
    db::delete(&mut *tx).await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new("instance.master_key_forget_kms", target(&id))
            .metadata(serde_json::json!({ "kms_key": row.kms_key })),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Forgotten { deleted: true })
}

/// Result of [`rewrap`].
#[derive(Debug, Clone, Serialize)]
pub struct Rewrapped {
    /// The master key (unchanged).
    pub master_key_id: String,
    /// `<mount>/<key>`.
    pub kms_key: String,
    /// Transit key version before.
    pub from_version: Option<u32>,
    /// Transit key version now (the key's latest).
    pub to_version: Option<u32>,
}

/// Transit `rewrap` of the stored wrapping to the Transit key's latest
/// version (run after `transit/keys/<key>/rotate`; then the old versions
/// can be retired with `min_decryption_version`). Checked (the new
/// ciphertext unwraps to the same master key), atomic and audited.
pub async fn rewrap(pool: &PgPool, cfg: &SecretsConfig) -> Result<Rewrapped, CryptoError> {
    let client = TransitClient::new(vault_cfg(cfg)?)?;
    let row = db::get(pool).await?.ok_or_else(|| {
        misconfigured("no master key wrapped by Vault Transit is stored in the database")
    })?;
    // Checks provider, key name and master key ID.
    unwrap_row(&client, &row).await?;
    let ciphertext = client.rewrap(&row.ciphertext).await?;
    let check = db::MasterKeyWrap {
        ciphertext: ciphertext.clone(),
        ..row.clone()
    };
    unwrap_row(&client, &check).await?;
    let out = Rewrapped {
        master_key_id: row.master_key_id.clone(),
        kms_key: row.kms_key.clone(),
        from_version: ciphertext_version(&row.ciphertext),
        to_version: ciphertext_version(&ciphertext),
    };
    let mut tx = pool.begin().await.map_err(db_err)?;
    if !db::rewrap(&mut *tx, &row.ciphertext, &ciphertext).await? {
        return Err(misconfigured(
            "the stored wrapping changed meanwhile (another rewrap or migration); run it again",
        ));
    }
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new("instance.master_key_rewrap", target(&row.master_key_id))
            .metadata(serde_json::to_value(&out).unwrap_or_default()),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrated_never_serializes_key_material() {
        let m = Migrated {
            from: "file",
            to: PROVIDER_VAULT_TRANSIT,
            master_key_id: "mk-0011223344556677".into(),
            kms_key: "transit/kubeify".into(),
            kms_key_version: Some(1),
            data_keys: 2,
            rewrapped: 0,
        };
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["kms_key_version"], 1);
        assert_eq!(v.as_object().unwrap().len(), 7);
    }
}
