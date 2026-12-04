//! Envelope encryption of stored secrets (spec §5 "Secrets encryption").
//!
//! ```text
//! master key (file/env, or wrapped by     plaintext never stored in the database
//!   Vault/OpenBao Transit: crate::kms)
//!   └─wraps─▶ data keys (DEKs)             data_keys table, one active per owner
//!               ├─ instance DEK            SMTP password, Resend key, OAuth client secrets
//!               └─ per-org DEKs            org secrets (env vars, registry creds, ...)
//!                    └─encrypt─▶ ciphertexts stored next to the data they protect
//! ```
//!
//! - **Cipher**: XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`), 256-bit
//!   keys, random 192-bit nonces (safe to generate randomly at any volume).
//! - **Ciphertext format v1**: `0x01 ‖ DEK id (16 bytes) ‖ nonce (24) ‖
//!   ciphertext+tag`. The header names the DEK, so rotated keys keep
//!   decrypting old data.
//! - **Associated data** binds every ciphertext to its header, its owner and
//!   its purpose ([`SecretContext`]): a ciphertext copied to another org,
//!   another field or another row fails to decrypt, as does any bit flip.
//! - **DEK wrapping**: the DEK is encrypted with the master key under
//!   associated data naming the DEK ID and owner; the wrapping records the
//!   master key's ID ([`master_key_id`]) so master keys can rotate.
//! - **Rotation**: [`Keyring::rotate_data_key`] adds a new DEK version for
//!   new data (old versions keep decrypting). Master-key rotation: configure
//!   the new key as `secrets.master_key_file` and the old one in
//!   `secrets.previous_master_key_files`; start-up ([`Keyring::verify_and_rewrap`])
//!   re-wraps every DEK with the new key, after which the old key can go.
//! - **External KMS** (`secrets.master_key_provider = vault_transit`,
//!   [`crate::kms`]): the master key is stored wrapped by a Transit key and
//!   unwrapped in memory at start-up ([`Keyring::load`]); it is the same
//!   kind of key, so DEKs and self-backups do not change.
//! - Decrypted values are [`SecretBytes`]/[`SecretString`]: zeroed on drop,
//!   never printed or serialized.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use kubeify_core::{DataKeyId, OrgId, SecretBytes, SecretString};
use kubeify_db::PgPool;
use kubeify_db::keys::{self, StoredDataKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::SecretsConfig;

/// Ciphertext format version.
const FORMAT_V1: u8 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 1 + 16;
/// Minimum ciphertext length (header + nonce + tag).
const MIN_LEN: usize = HEADER_LEN + NONCE_LEN + 16;

/// Encryption failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// No master key is configured.
    #[error(
        "secrets encryption is not configured: set secrets.master_key_file (KUBEIFY_SECRETS_MASTER_KEY_FILE) or secrets.master_key_provider = vault_transit"
    )]
    NotConfigured,
    /// Authentication failed: wrong key, wrong context or tampered data.
    #[error(
        "decryption failed: the data was tampered with or belongs to a different owner/purpose"
    )]
    Decrypt,
    /// The ciphertext is not in a known format.
    #[error("malformed ciphertext")]
    Format,
    /// The DEK named by a ciphertext does not exist.
    #[error("unknown data key {0}")]
    UnknownKey(DataKeyId),
    /// A DEK was wrapped by a master key that is not configured.
    #[error(
        "data key {key} is wrapped by master key {master_key_id}, which is not configured \
         (add it to secrets.previous_master_key_files)"
    )]
    MasterKeyMissing {
        /// The DEK.
        key: DataKeyId,
        /// The master key ID it needs.
        master_key_id: String,
    },
    /// Random number generation failed.
    #[error("random number generator failed")]
    Rng,
    /// The master key provider never releases its key (KMS), so it cannot
    /// be sealed into a Kubeify self-backup.
    #[error("the master key cannot be exported from its provider (self-backups need a local key)")]
    NotExportable,
    /// The external KMS failed (unreachable, denied, ...).
    #[error("master key provider vault_transit: {0}")]
    Kms(#[from] crate::kms::KmsError),
    /// The master key configuration does not fit the stored state.
    #[error("secrets master key: {0}")]
    MasterKey(String),
    /// Database error.
    #[error(transparent)]
    Db(#[from] kubeify_db::DbError),
}

impl From<CryptoError> for kubeify_core::Error {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::NotConfigured | CryptoError::Kms(_) | CryptoError::MasterKey(_) => {
                Self::Unavailable(e.to_string())
            }
            CryptoError::Db(db) => db.into(),
            other => Self::internal(other),
        }
    }
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut buf = Zeroizing::new([0_u8; N]);
    getrandom::fill(buf.as_mut()).map_err(|_| CryptoError::Rng)?;
    Ok(buf)
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, CryptoError> {
    let mut k = Zeroizing::new([0_u8; KEY_LEN]);
    if key.len() != KEY_LEN {
        return Err(CryptoError::Format);
    }
    k.copy_from_slice(key);
    Ok(XChaCha20Poly1305::new(&Key::from(*k)))
}

fn seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = cipher(key)?;
    let nonce = random::<NONCE_LEN>()?;
    let ct = cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8], aad: &[u8], sealed: &[u8]) -> Result<SecretBytes, CryptoError> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(CryptoError::Format);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Format)?;
    cipher(key)?
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map(SecretBytes::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// The ID of a master key: `mk-` + 16 hex chars of a domain-separated
/// SHA-256 of the key. Identifies the key without revealing it.
#[must_use]
pub fn master_key_id(key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"kubeify/master-key-id/v1\0");
    h.update(key);
    let digest = h.finalize();
    format!("mk-{}", hex::encode(&digest[..8]))
}

/// Generates a new master key file body (base64 of 32 random bytes and a
/// newline): what the installer writes to `/etc/kubeify/secrets/master.key`.
pub fn generate_master_key() -> Result<SecretString, CryptoError> {
    use base64::Engine as _;
    let key = random::<KEY_LEN>()?;
    Ok(SecretString::new(format!(
        "{}\n",
        base64::engine::general_purpose::STANDARD.encode(key.as_ref())
    )))
}

/// Wraps and unwraps data keys. Implemented by [`LocalMasterKey`] (from a
/// file, an environment variable, or unwrapped by Vault Transit at start-up:
/// [`crate::kms`]). A KMS that must wrap every data key itself (AWS KMS,
/// GCP KMS, ...) would implement it directly.
#[async_trait]
pub trait MasterKeyProvider: Send + Sync + fmt::Debug {
    /// Stable ID recorded with every DEK it wraps.
    fn key_id(&self) -> &str;
    /// Encrypts a DEK.
    async fn wrap(&self, dek: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>;
    /// Decrypts a DEK.
    async fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<SecretBytes, CryptoError>;
    /// The raw key, for providers that hold it locally: Kubeify
    /// self-backups seal it to the offline recovery key (never anything
    /// else). `None` for providers that never release their key (KMS).
    fn export(&self) -> Option<SecretBytes> {
        None
    }
}

/// A master key held in memory (from a file or an environment variable).
pub struct LocalMasterKey {
    id: String,
    key: SecretBytes,
}

impl LocalMasterKey {
    /// Wraps 32 key bytes.
    pub fn new(key: SecretBytes) -> Result<Self, CryptoError> {
        if key.len() != KEY_LEN {
            return Err(CryptoError::Format);
        }
        Ok(Self {
            id: master_key_id(key.expose()),
            key,
        })
    }
}

impl fmt::Debug for LocalMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalMasterKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl MasterKeyProvider for LocalMasterKey {
    fn key_id(&self) -> &str {
        &self.id
    }

    async fn wrap(&self, dek: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        seal(self.key.expose(), aad, dek)
    }

    async fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<SecretBytes, CryptoError> {
        open(self.key.expose(), aad, wrapped)
    }

    fn export(&self) -> Option<SecretBytes> {
        Some(SecretBytes::new(self.key.expose().to_vec()))
    }
}

/// Who owns a ciphertext (selects the DEK).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyOwner {
    /// Instance-level secrets (mail provider, sign-in providers).
    Instance,
    /// One org's secrets.
    Org(OrgId),
}

impl KeyOwner {
    fn org(self) -> Option<OrgId> {
        match self {
            Self::Instance => None,
            Self::Org(id) => Some(id),
        }
    }

    fn label(self) -> String {
        match self {
            Self::Instance => "instance".to_owned(),
            Self::Org(id) => format!("org:{id}"),
        }
    }
}

/// What a ciphertext is for. Becomes associated data: decrypting with a
/// different context fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretContext {
    /// Owner (and therefore DEK).
    pub owner: KeyOwner,
    /// Purpose, e.g. `mail.provider_secret`.
    pub purpose: &'static str,
    /// The object the secret belongs to (row ID), if any.
    pub object: Option<String>,
}

impl SecretContext {
    /// An instance-level secret.
    #[must_use]
    pub fn instance(purpose: &'static str) -> Self {
        Self {
            owner: KeyOwner::Instance,
            purpose,
            object: None,
        }
    }

    /// An org secret.
    #[must_use]
    pub fn org(org: OrgId, purpose: &'static str) -> Self {
        Self {
            owner: KeyOwner::Org(org),
            purpose,
            object: None,
        }
    }

    /// Binds to a specific object (row) as well.
    #[must_use]
    pub fn for_object(mut self, object: impl fmt::Display) -> Self {
        self.object = Some(object.to_string());
        self
    }

    fn aad(&self, header: &[u8]) -> Vec<u8> {
        let mut aad = header.to_vec();
        aad.extend_from_slice(b"|kubeify/v1|");
        aad.extend_from_slice(self.owner.label().as_bytes());
        aad.push(b'|');
        aad.extend_from_slice(self.purpose.as_bytes());
        aad.push(b'|');
        aad.extend_from_slice(self.object.as_deref().unwrap_or("").as_bytes());
        aad
    }
}

fn dek_aad(id: DataKeyId, owner: Option<OrgId>) -> Vec<u8> {
    let owner = owner.map_or(KeyOwner::Instance, KeyOwner::Org);
    format!("kubeify/dek/v1|{id}|{}", owner.label()).into_bytes()
}

struct DataKey {
    owner: Option<OrgId>,
    key: SecretBytes,
}

/// `NOTIFY` channel of cross-instance key eviction (payload: the org ID, or
/// `instance`).
pub const KEYS_CHANNEL: &str = "kubeify_keys";

/// Tells every instance to drop `owner`'s cached data keys (delivered when
/// the caller's transaction commits).
///
/// # Errors
///
/// Database errors.
pub async fn notify_eviction(
    conn: &mut sqlx::PgConnection,
    owner: KeyOwner,
) -> Result<(), kubeify_db::DbError> {
    let payload = owner
        .org()
        .map_or_else(|| "instance".to_owned(), |o| o.to_string());
    kubeify_db::servers::notify(&mut *conn, KEYS_CHANNEL, &payload).await
}

/// The owner named by a [`KEYS_CHANNEL`] payload (`None`: unreadable, so
/// the listener drops everything).
fn parse_eviction(payload: &str) -> Option<KeyOwner> {
    if payload == "instance" {
        return Some(KeyOwner::Instance);
    }
    payload
        .parse::<Uuid>()
        .ok()
        .map(|u| KeyOwner::Org(OrgId::from_uuid(u)))
}

/// Encrypts and decrypts secrets with per-owner data keys. Cheap to clone.
#[derive(Clone)]
pub struct Keyring {
    inner: Arc<KeyringInner>,
}

struct KeyringInner {
    pool: PgPool,
    current: Option<Arc<dyn MasterKeyProvider>>,
    previous: Vec<Arc<dyn MasterKeyProvider>>,
    cache: Mutex<HashMap<DataKeyId, Arc<DataKey>>>,
    /// The eviction listener is connected and listening.
    listening: std::sync::atomic::AtomicBool,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field(
                "master_key",
                &self.inner.current.as_ref().map(|k| k.key_id()),
            )
            .field("previous", &self.inner.previous.len())
            .finish_non_exhaustive()
    }
}

/// Result of [`Keyring::verify_and_rewrap`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyringReport {
    /// DEKs in the database.
    pub data_keys: usize,
    /// DEKs re-wrapped with the current master key.
    pub rewrapped: usize,
}

impl Keyring {
    /// A keyring over explicit master key providers.
    #[must_use]
    pub fn new(
        pool: PgPool,
        current: Option<Arc<dyn MasterKeyProvider>>,
        previous: Vec<Arc<dyn MasterKeyProvider>>,
    ) -> Self {
        Self {
            inner: Arc::new(KeyringInner {
                pool,
                current,
                previous,
                cache: Mutex::new(HashMap::new()),
                listening: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    /// A keyring from configuration, for every provider: the
    /// `vault_transit` master key is unwrapped by Vault (or generated on a
    /// fresh database) — fails closed when Vault cannot be used.
    pub async fn load(pool: PgPool, cfg: &SecretsConfig) -> Result<Self, CryptoError> {
        if cfg.provider != Some(crate::config::MasterKeyProviderKind::VaultTransit) {
            return Self::from_config(pool, cfg);
        }
        let vault = cfg.vault_transit.as_ref().ok_or_else(|| {
            CryptoError::MasterKey("secrets.vault_transit is not configured".to_owned())
        })?;
        let key = crate::kms::load_master_key(&pool, vault).await?;
        let current = Arc::new(LocalMasterKey::new(key)?) as Arc<dyn MasterKeyProvider>;
        let mut previous = Vec::new();
        for k in &cfg.previous_master_keys {
            previous.push(Arc::new(LocalMasterKey::new(k.clone())?) as Arc<dyn MasterKeyProvider>);
        }
        Ok(Self::new(pool, Some(current), previous))
    }

    /// A keyring from a `file`/`env` configuration (no I/O). The
    /// `vault_transit` provider needs [`Self::load`].
    pub fn from_config(pool: PgPool, cfg: &SecretsConfig) -> Result<Self, CryptoError> {
        if cfg.provider == Some(crate::config::MasterKeyProviderKind::VaultTransit) {
            return Err(CryptoError::MasterKey(
                "the vault_transit provider is loaded asynchronously (Keyring::load)".to_owned(),
            ));
        }
        let current = match &cfg.master_key {
            Some(k) => {
                Some(Arc::new(LocalMasterKey::new(k.clone())?) as Arc<dyn MasterKeyProvider>)
            }
            None => None,
        };
        let mut previous = Vec::new();
        for k in &cfg.previous_master_keys {
            previous.push(Arc::new(LocalMasterKey::new(k.clone())?) as Arc<dyn MasterKeyProvider>);
        }
        Ok(Self::new(pool, current, previous))
    }

    /// Whether a master key is configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.inner.current.is_some()
    }

    /// ID of the current master key.
    #[must_use]
    pub fn master_key_id(&self) -> Option<&str> {
        self.inner.current.as_deref().map(MasterKeyProvider::key_id)
    }

    /// The current master key's raw bytes, only for sealing them into a
    /// Kubeify self-backup for the offline recovery key
    /// (`crate::selfbackup`). Never log, store or return them.
    pub fn export_master_key(&self) -> Result<SecretBytes, CryptoError> {
        self.current()?.export().ok_or(CryptoError::NotExportable)
    }

    fn current(&self) -> Result<&Arc<dyn MasterKeyProvider>, CryptoError> {
        self.inner
            .current
            .as_ref()
            .ok_or(CryptoError::NotConfigured)
    }

    fn provider_for(&self, master_key_id: &str) -> Option<&Arc<dyn MasterKeyProvider>> {
        self.inner
            .current
            .iter()
            .chain(self.inner.previous.iter())
            .find(|p| p.key_id() == master_key_id)
    }

    fn cached(&self, id: DataKeyId) -> Option<Arc<DataKey>> {
        self.inner
            .cache
            .lock()
            .ok()
            .and_then(|c| c.get(&id).cloned())
    }

    fn remember(&self, id: DataKeyId, key: Arc<DataKey>) {
        if let Ok(mut c) = self.inner.cache.lock() {
            c.insert(id, key);
        }
    }

    async fn unwrap_stored(&self, stored: &StoredDataKey) -> Result<Arc<DataKey>, CryptoError> {
        if let Some(k) = self.cached(stored.id) {
            return Ok(k);
        }
        let provider = self.provider_for(&stored.master_key_id).ok_or_else(|| {
            CryptoError::MasterKeyMissing {
                key: stored.id,
                master_key_id: stored.master_key_id.clone(),
            }
        })?;
        let key = provider
            .unwrap(&stored.wrapped_key, &dek_aad(stored.id, stored.org_id))
            .await?;
        if key.len() != KEY_LEN {
            return Err(CryptoError::Format);
        }
        let dk = Arc::new(DataKey {
            owner: stored.org_id,
            key,
        });
        self.remember(stored.id, dk.clone());
        Ok(dk)
    }

    async fn load_data_key(&self, id: DataKeyId) -> Result<Arc<DataKey>, CryptoError> {
        if let Some(k) = self.cached(id) {
            return Ok(k);
        }
        let stored = keys::get_key(&self.inner.pool, id)
            .await?
            .ok_or(CryptoError::UnknownKey(id))?;
        self.unwrap_stored(&stored).await
    }

    /// The owner's active DEK, created on first use.
    async fn active(&self, owner: KeyOwner) -> Result<(DataKeyId, Arc<DataKey>), CryptoError> {
        let master = self.current()?;
        if let Some(stored) = keys::active_key(&self.inner.pool, owner.org()).await? {
            let k = self.unwrap_stored(&stored).await?;
            return Ok((stored.id, k));
        }
        let mut tx = self
            .inner
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        keys::lock_owner(&mut tx, owner.org()).await?;
        // Another instance may have created it while we waited.
        if let Some(stored) = keys::active_key(&mut *tx, owner.org()).await? {
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            let k = self.unwrap_stored(&stored).await?;
            return Ok((stored.id, k));
        }
        let stored = self.create_key(&mut tx, master, owner).await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        let k = self.unwrap_stored(&stored).await?;
        Ok((stored.id, k))
    }

    async fn create_key(
        &self,
        conn: &mut sqlx::PgConnection,
        master: &Arc<dyn MasterKeyProvider>,
        owner: KeyOwner,
    ) -> Result<StoredDataKey, CryptoError> {
        let id = DataKeyId::generate();
        let dek = random::<KEY_LEN>()?;
        let wrapped = master.wrap(dek.as_ref(), &dek_aad(id, owner.org())).await?;
        let stored =
            keys::insert_active_key(conn, id, owner.org(), master.key_id(), &wrapped).await?;
        tracing::info!(
            data_key = %id,
            owner = %owner.label(),
            version = stored.version,
            "created data encryption key"
        );
        Ok(stored)
    }

    /// Encrypts `plaintext` for `ctx`.
    pub async fn encrypt(
        &self,
        ctx: &SecretContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (id, key) = self.active(ctx.owner).await?;
        let mut out = Vec::with_capacity(MIN_LEN + plaintext.len());
        out.push(FORMAT_V1);
        out.extend_from_slice(id.as_uuid().as_bytes());
        let sealed = seal(key.key.expose(), &ctx.aad(&out), plaintext)?;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Encrypts a string.
    pub async fn encrypt_str(
        &self,
        ctx: &SecretContext,
        s: &SecretString,
    ) -> Result<Vec<u8>, CryptoError> {
        self.encrypt(ctx, s.expose().as_bytes()).await
    }

    /// Decrypts a ciphertext produced by [`Self::encrypt`] with the same
    /// context.
    pub async fn decrypt(
        &self,
        ctx: &SecretContext,
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CryptoError> {
        if ciphertext.len() < MIN_LEN || ciphertext[0] != FORMAT_V1 {
            return Err(CryptoError::Format);
        }
        let (header, sealed) = ciphertext.split_at(HEADER_LEN);
        let id =
            DataKeyId::from_uuid(Uuid::from_slice(&header[1..]).map_err(|_| CryptoError::Format)?);
        let key = self.load_data_key(id).await?;
        if key.owner != ctx.owner.org() {
            return Err(CryptoError::Decrypt);
        }
        open(key.key.expose(), &ctx.aad(header), sealed)
    }

    /// Decrypts a UTF-8 secret.
    pub async fn decrypt_str(
        &self,
        ctx: &SecretContext,
        ciphertext: &[u8],
    ) -> Result<SecretString, CryptoError> {
        self.decrypt(ctx, ciphertext)
            .await?
            .into_secret_string()
            .ok_or(CryptoError::Format)
    }

    /// Creates a new active DEK version for `owner`; previous versions keep
    /// decrypting existing data.
    pub async fn rotate_data_key(&self, owner: KeyOwner) -> Result<StoredDataKey, CryptoError> {
        let mut tx = self
            .inner
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let stored = self.rotate_data_key_in(&mut tx, owner).await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        Ok(stored)
    }

    /// [`Self::rotate_data_key`] inside the caller's transaction (so the
    /// rotation commits or rolls back together with its audit entry).
    pub async fn rotate_data_key_in(
        &self,
        conn: &mut sqlx::PgConnection,
        owner: KeyOwner,
    ) -> Result<StoredDataKey, CryptoError> {
        let master = self.current()?.clone();
        keys::lock_owner(&mut *conn, owner.org()).await?;
        let stored = self.create_key(conn, &master, owner).await?;
        // The cache holds unwrapped keys by ID and stays valid; drop the
        // owner's entries anyway so nothing outlives the rotation in memory
        // (here, and on every other instance once the rotation commits).
        notify_eviction(&mut *conn, owner).await?;
        self.forget_owner(owner);
        Ok(stored)
    }

    /// Drops every cached (unwrapped) data key: what the eviction listener
    /// does when it (re)connects, since notifications sent while it was
    /// not listening are lost.
    pub fn forget_all(&self) {
        if let Ok(mut c) = self.inner.cache.lock() {
            c.clear();
        }
    }

    fn set_listening(&self, on: bool) {
        self.inner
            .listening
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the cross-instance eviction listener is connected (tests and
    /// diagnostics).
    #[must_use]
    pub fn eviction_listening(&self) -> bool {
        self.inner
            .listening
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Number of `owner`'s cached (unwrapped) data keys (tests and
    /// diagnostics).
    #[must_use]
    pub fn cached_keys(&self, owner: KeyOwner) -> usize {
        let org = owner.org();
        self.inner
            .cache
            .lock()
            .map_or(0, |c| c.values().filter(|k| k.owner == org).count())
    }

    /// Cross-instance eviction: listens on [`KEYS_CHANNEL`] and drops the
    /// named owner's cached data keys (org deletion, data-key rotation on
    /// any instance). On every (re)connect the whole cache is cleared first,
    /// and on a lost connection too, because notifications sent meanwhile
    /// are lost. Runs until `stop`.
    pub async fn run_eviction_listener(self, stop: tokio_util::sync::CancellationToken) {
        let mut backoff = std::time::Duration::from_millis(500);
        loop {
            let connected = async {
                let mut l = sqlx::postgres::PgListener::connect_with(&self.inner.pool).await?;
                l.listen(KEYS_CHANNEL).await?;
                Ok::<_, sqlx::Error>(l)
            };
            let mut listener = tokio::select! {
                () = stop.cancelled() => return,
                r = connected => match r {
                    Ok(l) => l,
                    Err(e) => {
                        tracing::warn!(error = %e, "keyring: cannot LISTEN for key evictions; retrying");
                        self.forget_all();
                        tokio::select! {
                            () = stop.cancelled() => return,
                            () = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
                        continue;
                    }
                },
            };
            backoff = std::time::Duration::from_millis(500);
            // Anything evicted while not listening.
            self.forget_all();
            self.set_listening(true);
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    n = listener.try_recv() => match n {
                        Ok(Some(n)) => match parse_eviction(n.payload()) {
                            Some(owner) => self.forget_owner(owner),
                            None => self.forget_all(),
                        },
                        // Connection lost: notifications may be missed.
                        Ok(None) | Err(_) => {
                            self.set_listening(false);
                            self.forget_all();
                            break;
                        }
                    },
                }
            }
        }
    }

    /// Evicts every cached (unwrapped) data key of `owner` from memory: on
    /// org deletion (crypto-shredding: the rows are gone, so must the
    /// plaintext keys be) and on rotation. They are reloaded from the
    /// database on demand while they still exist.
    pub fn forget_owner(&self, owner: KeyOwner) {
        let org = owner.org();
        if let Ok(mut c) = self.inner.cache.lock() {
            c.retain(|_, k| k.owner != org);
        }
    }

    /// Start-up check: every DEK must be unwrappable with a configured master
    /// key (fail fast on a wrong or missing key instead of failing on first
    /// use), and DEKs wrapped by a previous master key are re-wrapped with
    /// the current one.
    pub async fn verify_and_rewrap(&self) -> Result<KeyringReport, CryptoError> {
        let all = keys::all_keys(&self.inner.pool).await?;
        let mut report = KeyringReport {
            data_keys: all.len(),
            rewrapped: 0,
        };
        if all.is_empty() {
            return Ok(report);
        }
        let current = self.current()?.clone();
        for stored in &all {
            let dk = self.unwrap_stored(stored).await?;
            if stored.master_key_id != current.key_id() {
                let wrapped = current
                    .wrap(dk.key.expose(), &dek_aad(stored.id, stored.org_id))
                    .await?;
                keys::rewrap(&self.inner.pool, stored.id, current.key_id(), &wrapped).await?;
                report.rewrapped += 1;
            }
        }
        if report.rewrapped > 0 {
            tracing::info!(
                count = report.rewrapped,
                master_key = current.key_id(),
                "re-wrapped data keys with the current master key"
            );
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper_detection() {
        let key = [7_u8; 32];
        let sealed = seal(&key, b"aad", b"secret").unwrap();
        assert_eq!(open(&key, b"aad", &sealed).unwrap().expose(), b"secret");
        assert!(matches!(
            open(&key, b"other", &sealed),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            open(&[8_u8; 32], b"aad", &sealed),
            Err(CryptoError::Decrypt)
        ));
        for i in 0..sealed.len() {
            let mut t = sealed.clone();
            t[i] ^= 0x01;
            assert!(open(&key, b"aad", &t).is_err(), "flip at {i} undetected");
        }
        // Nonces are random: same input, different ciphertext.
        assert_ne!(sealed, seal(&key, b"aad", b"secret").unwrap());
    }

    #[test]
    fn master_key_ids_are_stable_and_distinct() {
        let a = master_key_id(&[1_u8; 32]);
        assert_eq!(a, master_key_id(&[1_u8; 32]));
        assert_ne!(a, master_key_id(&[2_u8; 32]));
        assert!(a.starts_with("mk-") && a.len() == 19);
        // Pinned: `kubeify install` computes the same ID (crates/cli/src/kms.rs).
        assert_eq!(master_key_id(&[1_u8; 32]), "mk-de78406f1e60a60c");
    }

    #[test]
    fn generated_master_keys_decode() {
        let k = generate_master_key().unwrap();
        let decoded = crate::config::decode_master_key(k.expose()).unwrap();
        assert_eq!(decoded.len(), 32);
        assert!(crate::config::decode_master_key("dG9vIHNob3J0").is_err());
        assert!(crate::config::decode_master_key("!!!").is_err());
    }

    #[test]
    fn context_aad_differs_by_owner_purpose_and_object() {
        let org = OrgId::generate();
        let h = [1_u8; HEADER_LEN];
        let a = SecretContext::instance("mail").aad(&h);
        assert_ne!(a, SecretContext::org(org, "mail").aad(&h));
        assert_ne!(a, SecretContext::instance("oauth").aad(&h));
        assert_ne!(a, SecretContext::instance("mail").for_object("x").aad(&h));
    }

    #[test]
    fn debug_never_shows_keys() {
        let mk = LocalMasterKey::new(SecretBytes::new(vec![9; 32])).unwrap();
        let dbg = format!("{mk:?}");
        assert!(dbg.contains("mk-") && !dbg.contains("9, 9"));
    }
}
