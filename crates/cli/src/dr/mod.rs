//! Disaster recovery: `kubeify restore --from <destination>` rebuilds a
//! control plane from a Kubeify self-backup on a fresh machine.
//!
//! The pure parts live here (choosing a backup, compatibility rules,
//! unsealing with the recovery key, the restore marker, the install state
//! a restore starts from) and the orchestration runs against the [`Host`]
//! trait, so every refusal path and the step order are unit-tested with
//! fakes. `commands::restore` implements [`Host`] on a real machine.
//!
//! Algorithm ([`restore`]):
//!
//! 1. Refuse over an existing installation unless `--force` (checked
//!    again, with the typed confirmation, only after step 3); a restore
//!    marker of the *same* backup means "resume" (safe to re-run).
//! 2. List `self/` on the destination and take `--backup`, or the newest
//!    backup that passes step 3 (older ones are tried in turn; the skipped
//!    ones are reported).
//! 3. Verify the manifest signature with the verify key that came with
//!    the recovery key, unwrap the backup's content key, verify the
//!    manifest MAC and every stored object's SHA-256, open the sealed
//!    master key and install settings; then check compatibility from the
//!    (now authenticated) labels (newer Kubeify or schema → refuse).
//!    Only then, after the plan is confirmed and the typed confirmation,
//!    does `--force` remove an existing installation.
//! 4. Write the master key, an install state rebuilt from the backup's
//!    install settings (so `kubeify install` repairs "the same" install:
//!    same prefix, ports, mode, mesh; refuses a downgrade, a too-old
//!    upgrade path or another Postgres major) and the marker.
//! 5. Run the installer with a hook: after the images are pulled, the
//!    bundled Postgres (alone) starts and the dump is loaded into an empty
//!    schema — the server only ever starts on the restored database (and
//!    migrates it when this release is newer).
//! 6. The new host's agent enrolls (installer step 9); `restore-fixup`
//!    marks the backup restored, recomputes the schedule and lets the new
//!    host take over the lost one (placements move, old record removed).
//! 7. Marker → done.

pub mod source;

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use kubeify_backup::artifact::{self, Cek, KeyWrap, Manifest};
use kubeify_backup::destination::{Destination, ObjectReader};
use kubeify_backup::recovery::{self, RecoveryPrivateKey};
use kubeify_core::selfbackup::{self as core_sb, InstallSettings, Labels};
use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::state::{DatabaseState, InstallState, STATE_SCHEMA, Status};

/// Newest migration this binary's release ships (build time).
pub const SCHEMA_VERSION: &str = env!("KUBEIFY_SCHEMA_VERSION");

/// A self-backup found on a destination.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Directory (`self/<id>`).
    pub dir: String,
    /// Its manifest (not verified yet).
    pub manifest: Manifest,
    /// Parsed labels.
    pub labels: Labels,
}

impl Candidate {
    /// Backup ID.
    #[must_use]
    pub fn id(&self) -> Uuid {
        self.manifest.meta.backup_id
    }
    /// When it was taken.
    #[must_use]
    pub fn created_at(&self) -> OffsetDateTime {
        self.manifest.meta.created_at
    }
}

/// Self-backups among `list` (newest first) and why others were skipped.
#[must_use]
pub fn candidates(list: Vec<(String, Manifest)>) -> (Vec<Candidate>, Vec<(String, String)>) {
    let mut ok = Vec::new();
    let mut skipped = Vec::new();
    for (dir, manifest) in list {
        if manifest.meta.scope != core_sb::SCOPE {
            skipped.push((dir, format!("scope is '{}'", manifest.meta.scope)));
            continue;
        }
        if dir != core_sb::backup_dir(manifest.meta.backup_id) {
            skipped.push((dir, "directory does not match the backup ID".into()));
            continue;
        }
        match Labels::from_map(&manifest.meta.labels) {
            Ok(labels) => ok.push(Candidate {
                dir,
                manifest,
                labels,
            }),
            Err(e) => skipped.push((dir, e.to_string())),
        }
    }
    ok.sort_by(|a, b| {
        b.created_at()
            .cmp(&a.created_at())
            .then(b.id().cmp(&a.id()))
    });
    (ok, skipped)
}

/// Picks `wanted` or the newest.
pub fn choose(candidates: &[Candidate], wanted: Option<Uuid>) -> Result<Candidate> {
    match wanted {
        Some(id) => candidates
            .iter()
            .find(|c| c.id() == id)
            .cloned()
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "backup {id} is not on this destination (or is not a Kubeify self-backup); \
                 `kubeify restore --from … --list` shows what is there"
                ))
            }),
        None => candidates.first().cloned().ok_or_else(|| {
            Error::Invalid(
                "no Kubeify self-backup was found on this destination (looked in self/)".into(),
            )
        }),
    }
}

/// This binary, for [`check_compat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binary {
    /// Kubeify version.
    pub version: Version,
    /// Newest migration it ships.
    pub schema: i64,
}

impl Binary {
    /// This binary.
    pub fn current() -> Result<Self> {
        Ok(Self {
            version: crate::VERSION
                .parse()
                .map_err(|e| Error::Invalid(format!("this binary has an invalid version: {e}")))?,
            schema: SCHEMA_VERSION.parse().unwrap_or(0),
        })
    }
}

/// How a backup relates to this binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compat {
    /// Same version.
    Same,
    /// This release is newer: the server migrates the restored database.
    Upgrade {
        /// The backup's version.
        from: Version,
    },
}

/// Refuses backups from a newer Kubeify (version or schema): a restore
/// can only go to the same or a newer release.
pub fn check_compat(labels: &Labels, binary: &Binary) -> Result<Compat> {
    let from: Version = labels.kubeify_version.parse().map_err(|e| {
        Error::Invalid(format!(
            "the backup names an invalid Kubeify version '{}': {e}",
            shown(&labels.kubeify_version)
        ))
    })?;
    if from > binary.version {
        return Err(Error::Conflict(format!(
            "the backup was taken by Kubeify {from}, which is newer than this kubeify ({}); \
             restore with kubeify {from} or newer",
            binary.version
        )));
    }
    if binary.schema > 0 && labels.schema_version > binary.schema {
        return Err(Error::Conflict(format!(
            "the backup's database schema ({}) is newer than this release knows ({}); restore \
             with a newer kubeify",
            labels.schema_version, binary.schema
        )));
    }
    Ok(if from == binary.version {
        Compat::Same
    } else {
        Compat::Upgrade { from }
    })
}

/// What only the recovery key opens.
pub struct Unsealed {
    /// The content key.
    pub cek: Cek,
    /// The secrets master key (32 bytes).
    pub master_key: Zeroizing<Vec<u8>>,
    /// The control-plane host's install settings.
    pub install: InstallSettings,
}

impl fmt::Debug for Unsealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unsealed")
            .field("install", &self.install)
            .finish_non_exhaustive()
    }
}

fn sealed<'a>(m: &'a Manifest, name: &str) -> Result<&'a str> {
    m.recovery_sealed.get(name).map(String::as_str).ok_or_else(|| {
        Error::Invalid(format!(
            "the backup has no '{name}' sealed to the recovery key; it cannot rebuild a control \
             plane"
        ))
    })
}

fn b64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| Error::Invalid("the backup manifest is damaged (base64)".into()))
}

/// Checks the manifest signature with the verify key that came with the
/// recovery key (never with anything read from the destination).
pub fn check_signature(c: &Candidate, key: &RecoveryPrivateKey) -> Result<()> {
    let id = c.id();
    let vk = key.verify_key().ok_or_else(|| {
        Error::Invalid(
            "this recovery key has no manifest verify key (a KUBEIFY-RECOVERY-1-… key from an \
             earlier pre-release): add the `kubeify-sv1-…` line the dashboard shows under \
             Backups → Kubeify itself to the key file, or export a new key with `kubeify backup \
             recovery-key export --rotate` and take a new self-backup"
                .into(),
        )
    })?;
    if c.manifest.signature.is_none() {
        return Err(Error::Invalid(format!(
            "backup {id} has no manifest signature: it was written by an earlier Kubeify \
             pre-release (an older backup format) or by someone else, and cannot be \
             authenticated; restore a newer backup"
        )));
    }
    c.manifest.verify_signature(vk).map_err(|e| {
        Error::Invalid(format!(
            "backup {id} failed signature verification ({e}): it was not written by the \
             control plane this recovery key belongs to, or it was changed"
        ))
    })
}

/// Checks the signature, unwraps the CEK with the recovery key, verifies
/// the manifest MAC and opens the sealed master key and install settings.
pub fn unseal(c: &Candidate, key: &RecoveryPrivateKey) -> Result<Unsealed> {
    let m = &c.manifest;
    let id = c.id();
    let have = key.public().key_id();
    let wrap: &KeyWrap = m
        .key_wraps
        .iter()
        .find(|w| w.kind == KeyWrap::RECOVERY && w.key_id == have)
        .ok_or_else(|| {
            let sealed_to: Vec<&str> = m
                .key_wraps
                .iter()
                .filter(|w| w.kind == KeyWrap::RECOVERY)
                .map(|w| w.key_id.as_str())
                .collect();
            Error::Invalid(format!(
                "this recovery key ({have}) does not open backup {id}; it is sealed to {}",
                if sealed_to.is_empty() {
                    "no recovery key at all".to_owned()
                } else {
                    sealed_to.join(", ")
                }
            ))
        })?;
    // Before anything from the backup is used (the wrap lookup above only
    // compares key IDs, for a clear "wrong key" message).
    check_signature(c, key)?;
    let cek = recovery::unwrap_cek(key, id, wrap).map_err(|e| {
        Error::Invalid(format!(
            "cannot open backup {id} with this recovery key: {e}"
        ))
    })?;
    artifact::verify_manifest(m, &cek).map_err(|e| {
        Error::Invalid(format!(
            "backup {id} failed verification (its manifest was changed or damaged): {e}"
        ))
    })?;
    let open = |name: &str| -> Result<Zeroizing<Vec<u8>>> {
        let raw = b64(sealed(m, name)?)?;
        recovery::open(key, &core_sb::sealed_label(name, id), &raw)
            .map_err(|e| Error::Invalid(format!("cannot open '{name}' of backup {id}: {e}")))
    };
    let master_key = open(core_sb::SEALED_MASTER_KEY)?;
    if master_key.len() != 32 {
        return Err(Error::Invalid(format!(
            "backup {id}: the sealed master key has {} bytes instead of 32",
            master_key.len()
        )));
    }
    let install_raw = open(core_sb::SEALED_INSTALL)?;
    let install: InstallSettings = serde_json::from_slice(&install_raw)
        .map_err(|e| Error::Invalid(format!("backup {id}: install settings unreadable: {e}")))?;
    if m.artifacts
        .iter()
        .all(|a| a.name != core_sb::ARTIFACT_POSTGRES)
    {
        return Err(Error::Invalid(format!("backup {id} has no database dump")));
    }
    Ok(Unsealed {
        cek,
        master_key,
        install,
    })
}

/// Checks every stored object of a backup against its SHA-256 (no key
/// needed): a damaged or incomplete copy is found before anything changes.
pub async fn verify_objects(dest: &dyn Destination, c: &Candidate) -> Result<()> {
    for a in &c.manifest.artifacts {
        artifact::verify_stored(dest, &c.dir, a)
            .await
            .map_err(|e| {
                Error::Invalid(format!(
                    "backup {}: '{}' is damaged or incomplete on the destination: {e}",
                    c.id(),
                    a.name
                ))
            })?;
    }
    Ok(())
}

/// Everything [`restore`] checks before it changes anything: signature,
/// key, MAC, sealed payloads, every stored object — and the database dump
/// end to end (decrypted, decompressed and its plaintext SHA-256 checked),
/// so `--force` never removes an installation for a dump that cannot be
/// read (DS R1 F8).
pub async fn verify_candidate(
    dest: &dyn Destination,
    c: &Candidate,
    key: &RecoveryPrivateKey,
) -> Result<Unsealed> {
    let unsealed = unseal(c, key)?;
    verify_objects(dest, c).await?;
    let dump = c
        .manifest
        .artifacts
        .iter()
        .find(|a| a.name == core_sb::ARTIFACT_POSTGRES)
        .ok_or_else(|| Error::Invalid(format!("backup {}: it has no database dump", c.id())))?;
    artifact::verify_artifact(dest, &c.dir, dump, c.id(), &unsealed.cek)
        .await
        .map_err(|e| {
            Error::Invalid(format!(
                "backup {}: the database dump does not decrypt and verify: {e}",
                c.id()
            ))
        })?;
    Ok(unsealed)
}

/// `wanted`, or the newest candidate that passes [`verify_candidate`]
/// (each skipped one is reported through `say`).
pub async fn choose_verified(
    dest: &dyn Destination,
    candidates: &[Candidate],
    wanted: Option<Uuid>,
    key: &RecoveryPrivateKey,
    say: &dyn Fn(&str),
) -> Result<(Candidate, Unsealed)> {
    if let Some(id) = wanted {
        let c = choose(candidates, Some(id))?;
        let u = verify_candidate(dest, &c, key).await?;
        return Ok((c, u));
    }
    if candidates.is_empty() {
        return Err(Error::Invalid(
            "no Kubeify self-backup was found on this destination (looked in self/)".into(),
        ));
    }
    let mut why = Vec::new();
    for c in candidates {
        match verify_candidate(dest, c, key).await {
            Ok(u) => return Ok((c.clone(), u)),
            Err(e) => {
                say(&format!("skipped backup {}: {e}", c.id()));
                why.push(format!("{}: {e}", c.id()));
            }
        }
    }
    Err(Error::Invalid(format!(
        "no Kubeify self-backup on this destination opens with this recovery key and verifies:\n  {}",
        why.join("\n  ")
    )))
}

/// Opens the database dump (decrypting; the reader fails at the end if the
/// plaintext SHA-256 does not match).
pub async fn open_dump(dest: &dyn Destination, c: &Candidate, cek: &Cek) -> Result<ObjectReader> {
    let a = c
        .manifest
        .artifacts
        .iter()
        .find(|a| a.name == core_sb::ARTIFACT_POSTGRES)
        .ok_or_else(|| Error::Invalid("the backup has no database dump".into()))?;
    artifact::open_artifact(dest, &c.dir, a, c.id(), cek)
        .await
        .map_err(|e| Error::Invalid(format!("cannot read the database dump: {e}")))
}

// ---------------------------------------------------------------- marker

/// File name of the restore marker in the state directory.
pub const MARKER_FILE: &str = "restore.json";

/// How far a restore got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Master key and install state written; the database is not loaded.
    Prepared,
    /// The dump is loaded into the database.
    DatabaseLoaded,
    /// The installer finished (stack up, new agent enrolled).
    Installed,
    /// Fix-up done: the restore is complete.
    Done,
}

/// `/etc/kubeify/restore.json`: which backup is being restored and how
/// far it got. While it exists and is not `done`, `kubeify install`
/// refuses (it would start the server on an empty database) and
/// `kubeify restore` resumes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    /// Backup ID.
    pub backup_id: Uuid,
    /// Destination (redacted description).
    pub source: String,
    /// Stage reached.
    pub stage: Stage,
    /// The lost control-plane host's server ID (from the backup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_host: Option<String>,
    /// Kubeify version of the backup.
    pub backup_version: String,
    /// Started.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// The message `kubeify install` gives while a restore is unfinished.
#[must_use]
pub fn unfinished_restore_message(m: &Marker) -> String {
    format!(
        "a restore of backup {} (from {}) is not finished (stage: {:?}); run `kubeify restore` \
         again with the same --from and recovery key to complete it. `kubeify install` would \
         start Kubeify on an empty database",
        m.backup_id, m.source, m.stage
    )
}

// --------------------------------------------------- install state

/// Mode/mesh text → the CLI's enums (defaults for unknown values).
fn parse_mode(s: &str) -> crate::preflight::Mode {
    match s {
        "k8s" | "kubernetes" => crate::preflight::Mode::K8s,
        _ => crate::preflight::Mode::Docker,
    }
}

fn parse_mesh(s: &str) -> crate::preflight::Mesh {
    match s {
        "tailscale" => crate::preflight::Mesh::Tailscale,
        _ => crate::preflight::Mesh::Wireguard,
    }
}

/// Install settings from an install state (what `kubeify install` records
/// in the database for future self-backups; no secrets).
#[must_use]
pub fn install_settings(st: &InstallState, postgres_image: Option<String>) -> InstallSettings {
    InstallSettings {
        format: core_sb::INSTALL_SETTINGS_FORMAT,
        version: st.version.to_string(),
        prefix: st.prefix.clone(),
        port: st.port,
        bind: st.bind.to_string(),
        host: st.host.clone(),
        extra_sans: st.extra_sans.clone(),
        registry: st.registry.clone(),
        internal_subnet: st.internal_subnet.clone(),
        download_url: st.download_url.clone(),
        join_port: st.join_port,
        mode: st.mode.as_str().to_owned(),
        mesh: st.mesh.as_str().to_owned(),
        mesh_cidr: st.mesh_cidr.clone(),
        mesh_port: st.mesh_port,
        tailscale_login_server: st.tailscale_login_server.clone(),
        panel_domain: st.panel_domain.clone(),
        public_url: st.public_url.clone(),
        database: match st.database {
            DatabaseState::Bundled => "bundled".into(),
            DatabaseState::External { .. } => "external".into(),
        },
        postgres_major: st.postgres_major,
        postgres_image,
        firewall: st.firewall,
        local_agent: st.local_agent.clone(),
        jobs_classes: st.jobs_classes.clone(),
        jobs_class_kinds: st.jobs_class_kinds.clone(),
    }
}

/// Host-specific overrides for a restore on a new machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    /// `--host`: the new machine's dashboard host (default: its primary IP
    /// when the backup's host was an IP address, else the same name).
    pub host: Option<String>,
    /// `--download-url`.
    pub download_url: Option<String>,
    /// `--registry`.
    pub registry: Option<String>,
    /// `--port`.
    pub port: Option<u16>,
    /// The external database URL's redacted form (external databases).
    pub external_redacted: Option<String>,
}

/// The install state a restore starts from: "Kubeify <backup version> is
/// installed" with the backup's settings, so the installer repairs or
/// upgrades it (and applies its version rules) instead of installing a
/// new instance. Host-specific state (certificate, mesh address, firewall
/// answer, local agent) starts empty; the installer recreates it.
pub fn restored_state(
    install: &InstallSettings,
    labels: &Labels,
    o: &Overrides,
    primary_ip: Option<String>,
    now: OffsetDateTime,
) -> Result<InstallState> {
    let version: Version = labels
        .kubeify_version
        .parse()
        .map_err(|e| Error::Invalid(format!("backup version: {e}")))?;
    let host = match (&o.host, primary_ip) {
        (Some(h), _) => h.clone(),
        // The old machine's address is gone with it.
        (None, Some(ip))
            if install.host.is_empty() || install.host.parse::<std::net::IpAddr>().is_ok() =>
        {
            ip
        }
        (None, _) if !install.host.is_empty() => install.host.clone(),
        (None, None) => {
            return Err(Error::Invalid(
                "cannot tell this machine's address; pass --host".into(),
            ));
        }
        (None, Some(ip)) => ip,
    };
    let port = o.port.unwrap_or(if install.port == 0 {
        crate::stack::DEFAULT_PORT
    } else {
        install.port
    });
    let bind = install
        .bind
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let url_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    // The public URL names the dashboard, not the lost machine: kept (its
    // host is the passkeys' relying party ID). Point its DNS at this one.
    let public_url = match install.public_url.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(u) => Some(crate::commands::install::parse_public_url(u)?),
    };
    let database = match (&o.external_redacted, install.database.as_str()) {
        (Some(r), _) => DatabaseState::External {
            redacted_url: r.clone(),
        },
        (None, "external") => {
            return Err(Error::Invalid(
                "the backup comes from an install with an external database: pass \
                 --database-url-file (the database to restore into)"
                    .into(),
            ));
        }
        (None, _) => DatabaseState::Bundled,
    };
    Ok(InstallState {
        schema: STATE_SCHEMA,
        status: Status::Installed,
        failed_step: None,
        error: None,
        version,
        previous_version: None,
        prefix: if install.prefix.is_empty() {
            crate::stack::DEFAULT_PREFIX.to_owned()
        } else {
            install.prefix.clone()
        },
        port,
        bind,
        host,
        extra_sans: Vec::new(),
        registry: o.registry.clone().or_else(|| install.registry.clone()),
        internal_subnet: install.internal_subnet.clone(),
        // A new machine: the default edge subnet.
        edge_subnet: None,
        download_url: o
            .download_url
            .clone()
            .unwrap_or_else(|| install.download_url.clone()),
        dashboard_url: format!("https://{url_host}:{port}"),
        tls: None,
        postgres_major: if labels.postgres_major > 0 {
            u64::from(labels.postgres_major)
        } else {
            install.postgres_major
        },
        mode: parse_mode(&install.mode),
        mesh: parse_mesh(&install.mesh),
        panel_domain: install.panel_domain.clone(),
        public_url,
        database,
        kubeconfig: None,
        master_key_created_at: Some(now),
        vault_transit: None,
        setup_token_issued_at: Some(now),
        join_port: install.join_port,
        local_agent: None,
        mesh_cidr: install.mesh_cidr.clone(),
        mesh_address: None,
        mesh_joined: false,
        tailscale_login_server: install.tailscale_login_server.clone(),
        mesh_port: install.mesh_port,
        firewall: None,
        firewall_pending: false,
        firewall_skip: None,
        firewall_remove_pending: false,
        jobs_classes: install.jobs_classes.clone(),
        jobs_class_kinds: install.jobs_class_kinds.clone(),
        database_allow_insecure_tls: false,
        prerequisites_installed: Vec::new(),
        installed_at: now,
        updated_at: now,
    })
}

// ------------------------------------------------------------- the host

/// An existing installation found on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Existing {
    /// What was found (for the message).
    pub what: Vec<String>,
    /// Its prefix.
    pub prefix: String,
    /// Its dashboard host (what `--force` asks to type).
    pub host: String,
}

/// Everything a restore does to the machine.
#[async_trait(?Send)]
pub trait Host: Send + Sync {
    /// The restore marker, if any.
    fn marker(&self) -> Result<Option<Marker>>;
    /// Writes the marker.
    fn save_marker(&self, m: &Marker) -> Result<()>;
    /// An installation (state file, master key, containers, database
    /// volume) that is not this restore's.
    async fn existing(&self) -> Result<Option<Existing>>;
    /// Removes the existing installation's containers and database
    /// (`--force`, after the typed confirmation).
    async fn remove_existing(&self, e: &Existing) -> Result<()>;
    /// The current master key file, if any.
    fn master_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Writes the master key (0400, server uid).
    fn write_master_key(&self, key: &[u8]) -> Result<()>;
    /// Writes the install state.
    fn write_state(&self, st: &InstallState) -> Result<()>;
    /// Runs the installer; `load` is called once, after the images are
    /// pulled and before the server starts. Returns the new install state.
    async fn install(&self, load: &dyn DatabaseLoad) -> Result<InstallState>;
    /// Runs `kubeify-server backup restore-fixup` (JSON result).
    async fn fixup(
        &self,
        prefix: &str,
        backup: Uuid,
        hosts: Option<(String, String)>,
    ) -> Result<serde_json::Value>;
    /// Asks a yes/no question (`--yes` answers yes).
    fn confirm(&self, question: &str) -> Result<bool>;
    /// Asks to type `expected` (`--force`'s confirmation).
    fn typed(&self, prompt: &str, expected: &str) -> Result<bool>;
    /// Progress output.
    fn say(&self, line: &str);
}

/// Loads the dump into the (empty) database. Called by the installer hook.
#[async_trait]
pub trait DatabaseLoad: Send + Sync {
    /// Loads it; `Ok(false)` when it was already loaded (resume).
    async fn load(&self) -> Result<bool>;
}

/// Options of [`restore`].
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// `--backup`.
    pub backup: Option<Uuid>,
    /// `--force`.
    pub force: bool,
    /// Host overrides.
    pub overrides: Overrides,
    /// This machine's primary IP.
    pub primary_ip: Option<String>,
}

/// What [`restore`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// Backup restored.
    pub backup_id: Uuid,
    /// Its Kubeify version.
    pub backup_version: String,
    /// Compatibility.
    pub compat: Compat,
    /// The new install state (`None` when nothing was done).
    pub state: Option<InstallState>,
    /// Fix-up result (moved resources, ...).
    pub fixup: serde_json::Value,
    /// Nothing to do: this backup was already restored here.
    pub already_done: bool,
}

/// The loader the installer hook calls: decrypts the dump from the
/// destination and hands it to `sink`, then advances the marker.
struct Loader<'a> {
    host: &'a dyn Host,
    dest: &'a dyn Destination,
    candidate: &'a Candidate,
    cek: &'a Cek,
    sink: &'a dyn DumpSink,
    marker: std::sync::Mutex<Marker>,
}

/// Where the decrypted dump goes (the database).
#[async_trait]
pub trait DumpSink: Send + Sync {
    /// Replaces the database's contents with `dump` (`pg_restore` into an
    /// emptied schema).
    async fn restore(&self, dump: ObjectReader) -> Result<()>;
}

#[async_trait]
impl DatabaseLoad for Loader<'_> {
    async fn load(&self) -> Result<bool> {
        let stage = self
            .marker
            .lock()
            .map(|m| m.stage)
            .unwrap_or(Stage::Prepared);
        if stage >= Stage::DatabaseLoaded {
            self.host
                .say("the database was already restored (resuming)");
            return Ok(false);
        }
        self.host.say("decrypting the database dump and loading it");
        let dump = open_dump(self.dest, self.candidate, self.cek).await?;
        self.sink.restore(dump).await?;
        let m = {
            let mut g = self
                .marker
                .lock()
                .map_err(|_| Error::Invalid("marker lock poisoned".into()))?;
            g.stage = Stage::DatabaseLoaded;
            g.updated_at = OffsetDateTime::now_utc();
            g.clone()
        };
        self.host.save_marker(&m)?;
        Ok(true)
    }
}

fn existing_refusal(e: &Existing) -> Error {
    Error::Conflict(format!(
        "Kubeify is already installed on this machine ({}). A restore replaces its database and \
         secrets; pass --force (you will be asked to type '{}' after the backup was verified)",
        e.what.join(", "),
        e.host
    ))
}

/// Runs a restore (see the module docs). While it reads a backup, the
/// backup's directory carries a `restoring` marker (best effort: the
/// destination may be read-only), so a still-running control plane's
/// retention does not delete it underneath.
pub async fn restore(
    host: &dyn Host,
    dest: &dyn Destination,
    describe: &str,
    key: &RecoveryPrivateKey,
    sink: &dyn DumpSink,
    opts: &Options,
    binary: &Binary,
) -> Result<Report> {
    let marked = std::sync::Mutex::new(None::<String>);
    let r = restore_marked(host, dest, describe, key, sink, opts, binary, &marked).await;
    let dir = marked.lock().ok().and_then(|mut g| g.take());
    if let Some(dir) = dir {
        let _ = artifact::unmark_restoring(dest, &dir).await;
    }
    r
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn restore_marked(
    host: &dyn Host,
    dest: &dyn Destination,
    describe: &str,
    key: &RecoveryPrivateKey,
    sink: &dyn DumpSink,
    opts: &Options,
    binary: &Binary,
    marked: &std::sync::Mutex<Option<String>>,
) -> Result<Report> {
    let now = OffsetDateTime::now_utc();
    let marker = host.marker()?;
    // 2. What is on the destination.
    host.say(&format!("listing Kubeify self-backups on {describe}"));
    let list = artifact::list_backups(dest, core_sb::SCOPE_PATH)
        .await
        .map_err(|e| Error::Invalid(format!("cannot list backups on {describe}: {e}")))?;
    let (cands, skipped) = candidates(list);
    for (dir, why) in &skipped {
        host.say(&format!("skipped {}: {}", shown(dir), shown(why)));
    }
    let unfinished = marker.as_ref().filter(|m| m.stage < Stage::Done);
    if let (Some(m), Some(b)) = (unfinished, opts.backup)
        && m.backup_id != b
        && !opts.force
    {
        return Err(Error::Conflict(format!(
            "an unfinished restore of backup {} is in progress here; finish it (`kubeify restore` \
             with --backup {}) or pass --force to start over with {b}",
            m.backup_id, m.backup_id
        )));
    }
    let wanted = opts.backup.or_else(|| unfinished.map(|m| m.backup_id));
    // 1. Refuse early (nothing to verify first) over an installation that
    // is not this restore's, unless --force.
    if unfinished.is_none()
        && marker.is_none()
        && !opts.force
        && let Some(e) = host.existing().await?
    {
        return Err(existing_refusal(&e));
    }
    // 2./3. Choose and verify before anything changes.
    let (c, unsealed) = choose_verified(dest, &cands, wanted, key, &|l: &str| host.say(l)).await?;
    let id = c.id();
    if artifact::mark_restoring(dest, &c.dir).await.is_ok()
        && let Ok(mut g) = marked.lock()
    {
        *g = Some(c.dir.clone());
    }
    host.say("manifest signature, recovery key and MAC verified");
    host.say("stored objects verified (SHA-256)");
    let resuming = marker.as_ref().filter(|m| m.backup_id == id);
    if let Some(m) = resuming
        && m.stage == Stage::Done
        && !opts.force
    {
        host.say(&format!(
            "backup {id} was already restored on this machine; nothing to do"
        ));
        return Ok(Report {
            backup_id: id,
            backup_version: c.labels.kubeify_version.clone(),
            compat: check_compat(&c.labels, binary)?,
            state: None,
            fixup: serde_json::Value::Null,
            already_done: true,
        });
    }
    let resuming = resuming.filter(|m| m.stage < Stage::Done).cloned();
    let existing = if resuming.is_none() {
        host.existing().await?
    } else {
        None
    };
    if let Some(e) = &existing
        && !opts.force
    {
        return Err(existing_refusal(e));
    }
    let compat = check_compat(&c.labels, binary)?;
    host.say(&format!(
        "backup {id}: Kubeify {} (schema {}), taken {} on {}",
        shown(&c.labels.kubeify_version),
        c.labels.schema_version,
        c.created_at(),
        if c.labels.source_host.is_empty() {
            "an unnamed host".to_owned()
        } else {
            shown(&c.labels.source_host)
        }
    ));
    // 4. Write what the installer needs.
    let mut state = restored_state(
        &unsealed.install,
        &c.labels,
        &opts.overrides,
        opts.primary_ip.clone(),
        now,
    )?;
    if resuming.is_none() {
        let plan = format!(
            "Restore Kubeify from backup {id}:\n  \
             - write the secrets master key from the backup\n  \
             - install Kubeify {} with the backup's settings (prefix {}, dashboard {}, mode {}, \
             mesh {})\n  \
             - load the database dump before the control plane starts{}\n  \
             - enroll this host's agent and let it take over the lost control-plane host",
            binary.version,
            state.prefix,
            state.dashboard_url,
            state.mode.as_str(),
            state.mesh.as_str(),
            match &compat {
                Compat::Same => String::new(),
                Compat::Upgrade { from } => format!(" (then upgrade it from {from})"),
            },
        );
        host.say(&plan);
        if !host.confirm("Proceed with the restore?")? {
            return Err(Error::Aborted("cancelled; nothing was changed".into()));
        }
    }
    // --force: only now, with everything verified and confirmed.
    if let Some(e) = &existing {
        if !host.typed(
            &format!(
                "This DELETES the Kubeify installation on this machine (its database, \
                 containers and secrets) and replaces it with backup {id}. Type '{}' to \
                 continue",
                e.host
            ),
            &e.host,
        )? {
            return Err(Error::Aborted("cancelled; nothing was changed".into()));
        }
        host.say("removing the existing installation");
        host.remove_existing(e).await?;
    }
    match host.master_key()? {
        Some(k) if k.as_slice() == unsealed.master_key.as_slice() => {}
        Some(_) if resuming.is_none() && !opts.force => {
            return Err(Error::Conflict(
                "a different secrets master key exists on this machine; pass --force to \
                 replace it"
                    .into(),
            ));
        }
        _ => host.write_master_key(&unsealed.master_key)?,
    }
    let marker = match resuming {
        Some(m) => m,
        None => {
            let m = Marker {
                backup_id: id,
                source: describe.to_owned(),
                stage: Stage::Prepared,
                previous_host: unsealed.install.local_agent.clone(),
                backup_version: c.labels.kubeify_version.clone(),
                started_at: now,
                updated_at: now,
            };
            host.save_marker(&m)?;
            m
        }
    };
    if marker.stage < Stage::Installed {
        host.write_state(&state)?;
        // 5. Install with the database hook.
        let loader = Loader {
            host,
            dest,
            candidate: &c,
            cek: &unsealed.cek,
            sink,
            marker: std::sync::Mutex::new(marker.clone()),
        };
        state = host.install(&loader).await?;
        let mut m = loader
            .marker
            .lock()
            .map_err(|_| Error::Invalid("marker lock poisoned".into()))?
            .clone();
        m.stage = Stage::Installed;
        m.updated_at = OffsetDateTime::now_utc();
        host.save_marker(&m)?;
    }
    // 6. Fix-up and host takeover.
    let hosts = marker
        .previous_host
        .clone()
        .zip(state.local_agent.clone())
        .filter(|(old, new)| old != new);
    let fixup = host.fixup(&state.prefix, id, hosts).await?;
    let mut m = marker;
    m.stage = Stage::Done;
    m.updated_at = OffsetDateTime::now_utc();
    host.save_marker(&m)?;
    Ok(Report {
        backup_id: id,
        backup_version: c.labels.kubeify_version.clone(),
        compat,
        state: Some(state),
        fixup,
        already_done: false,
    })
}

/// Labels for listing (`kubeify restore --list`).
#[must_use]
pub fn describe_candidates(c: &[Candidate]) -> String {
    let mut s = String::new();
    for (i, c) in c.iter().enumerate() {
        let size: u64 = c.manifest.artifacts.iter().map(|a| a.stored_size).sum();
        s.push_str(&format!(
            "{}{}  {}  Kubeify {}  schema {}  {} MiB  host {}  recovery key {}\n",
            c.id(),
            if i == 0 { " (latest)" } else { "" },
            c.created_at(),
            shown(&c.labels.kubeify_version),
            c.labels.schema_version,
            size.div_ceil(1024 * 1024),
            if c.labels.source_host.is_empty() {
                "-".to_owned()
            } else {
                shown(&c.labels.source_host)
            },
            if c.labels.recovery_key_id.is_empty() {
                "-".to_owned()
            } else {
                shown(&c.labels.recovery_key_id)
            },
        ));
    }
    s
}

/// A label from a destination (not authenticated before the signature
/// check) for the terminal: control characters (ANSI/OSC escapes) are
/// shown escaped and the length is bounded (DS R1 F11).
#[must_use]
pub fn shown(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i >= 120 {
            out.push('…');
            break;
        }
        if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Manifest labels a self-backup writer uses (tests and the server agree
/// through [`Labels`]).
#[must_use]
pub fn labels_map(l: &Labels) -> BTreeMap<String, String> {
    l.to_map()
}

#[cfg(test)]
mod tests;
