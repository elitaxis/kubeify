//! Kubeify self-backups (Phase 7, control-plane half): what a self-backup
//! contains and the names both the control plane (which writes them) and
//! `kubeify restore` (which reads them on a fresh machine) agree on.
//!
//! A self-backup is one backup directory `self/<backup id>/` written by the
//! shared artifact layer (`kubeify-backup`, `docs/architecture.md`):
//!
//! | Part | Name | Encrypted with |
//! |---|---|---|
//! | `pg_dump -Fc` of the control-plane database | artifact [`ARTIFACT_POSTGRES`] | the backup's CEK |
//! | the secrets master key | `recovery_sealed` [`SEALED_MASTER_KEY`] | the recovery key **only** |
//! | install settings of the control-plane host (JSON [`InstallSettings`]) | `recovery_sealed` [`SEALED_INSTALL`] | the recovery key **only** |
//! | Kubeify version, schema version, installation ID | manifest labels ([`Labels`]) | plaintext, MAC-covered |
//!
//! The CEK is wrapped for the instance data key (restores on a running
//! instance) and for the offline recovery key (disaster recovery). The
//! master key and the install settings are sealed to the recovery key only
//! (only a disaster recovery needs them, and whoever holds the instance's
//! own keys already has the master key). Each sealed payload's label is
//! [`sealed_label`]`(name, backup id)`, so a payload cannot be moved to
//! another backup or name.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Scope of self-backups in manifests.
pub const SCOPE: &str = "self";
/// Directory of self-backups on a destination (`self/<backup id>/`).
pub const SCOPE_PATH: &str = "self/";
/// Artifact: the control-plane database (`pg_dump` custom format).
pub const ARTIFACT_POSTGRES: &str = "postgres";
/// Content type of [`ARTIFACT_POSTGRES`].
pub const CONTENT_TYPE_PG_DUMP: &str = "application/vnd.postgresql.custom";
/// Recovery-sealed payload: the secrets master key (32 raw bytes).
pub const SEALED_MASTER_KEY: &str = "master-key";
/// Recovery-sealed payload: the recorded [`InstallSettings`] (JSON).
pub const SEALED_INSTALL: &str = "install-settings";

/// The label a recovery-sealed payload is sealed under.
#[must_use]
pub fn sealed_label(name: &str, backup_id: Uuid) -> String {
    format!("self-backup/{name}/{backup_id}")
}

/// Label: Kubeify version that took the backup.
pub const LABEL_KUBEIFY_VERSION: &str = "kubeify_version";
/// Label: newest applied migration in the dump.
pub const LABEL_SCHEMA_VERSION: &str = "schema_version";
/// Label: installation ID.
pub const LABEL_INSTANCE_ID: &str = "instance_id";
/// Label: master key ID (`mk-…`) the dump's data keys are wrapped with.
pub const LABEL_MASTER_KEY_ID: &str = "master_key_id";
/// Label: recovery key ID (`rk-…`) the backup is sealed to.
pub const LABEL_RECOVERY_KEY_ID: &str = "recovery_key_id";
/// Label: `bundled` or `external` database.
pub const LABEL_DATABASE: &str = "database";
/// Label: major version of the Postgres server the dump came from.
pub const LABEL_POSTGRES_MAJOR: &str = "postgres_major";
/// Label: host name of the control-plane host that took it.
pub const LABEL_SOURCE_HOST: &str = "source_host";

/// The plaintext labels of a self-backup manifest (readable without a key
/// so `kubeify restore` can list and pick backups and refuse incompatible
/// ones before asking for the recovery key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labels {
    /// Kubeify version (semver text).
    pub kubeify_version: String,
    /// Newest applied migration.
    pub schema_version: i64,
    /// Installation ID.
    pub instance_id: Uuid,
    /// Master key ID.
    pub master_key_id: String,
    /// Recovery key ID.
    pub recovery_key_id: String,
    /// `bundled` / `external`.
    pub database: String,
    /// Postgres major version (0 = unknown).
    pub postgres_major: u32,
    /// Source host name.
    pub source_host: String,
}

/// Why labels do not describe a usable self-backup.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a Kubeify self-backup: label '{0}' is missing or invalid")]
pub struct LabelError(pub &'static str);

impl Labels {
    /// Into manifest labels.
    #[must_use]
    pub fn to_map(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert(LABEL_KUBEIFY_VERSION.into(), self.kubeify_version.clone());
        m.insert(LABEL_SCHEMA_VERSION.into(), self.schema_version.to_string());
        m.insert(LABEL_INSTANCE_ID.into(), self.instance_id.to_string());
        m.insert(LABEL_MASTER_KEY_ID.into(), self.master_key_id.clone());
        m.insert(LABEL_RECOVERY_KEY_ID.into(), self.recovery_key_id.clone());
        m.insert(LABEL_DATABASE.into(), self.database.clone());
        m.insert(LABEL_POSTGRES_MAJOR.into(), self.postgres_major.to_string());
        m.insert(LABEL_SOURCE_HOST.into(), self.source_host.clone());
        m
    }

    /// From manifest labels. Unknown labels are ignored (newer writers may
    /// add some); the version-critical ones must be present and valid.
    pub fn from_map(m: &BTreeMap<String, String>) -> Result<Self, LabelError> {
        let get = |k: &'static str| m.get(k).map(String::as_str).ok_or(LabelError(k));
        let kubeify_version = get(LABEL_KUBEIFY_VERSION)?.to_owned();
        if kubeify_version.is_empty() {
            return Err(LabelError(LABEL_KUBEIFY_VERSION));
        }
        let schema_version = get(LABEL_SCHEMA_VERSION)?
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or(LabelError(LABEL_SCHEMA_VERSION))?;
        let instance_id = get(LABEL_INSTANCE_ID)?
            .parse::<Uuid>()
            .map_err(|_| LabelError(LABEL_INSTANCE_ID))?;
        Ok(Self {
            kubeify_version,
            schema_version,
            instance_id,
            master_key_id: m.get(LABEL_MASTER_KEY_ID).cloned().unwrap_or_default(),
            recovery_key_id: m.get(LABEL_RECOVERY_KEY_ID).cloned().unwrap_or_default(),
            database: m
                .get(LABEL_DATABASE)
                .cloned()
                .unwrap_or_else(|| "bundled".to_owned()),
            postgres_major: m
                .get(LABEL_POSTGRES_MAJOR)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            source_host: m.get(LABEL_SOURCE_HOST).cloned().unwrap_or_default(),
        })
    }
}

/// What `kubeify install` records about the control-plane host (through
/// `kubeify-server backup record-install`), so a restore on a new machine
/// can rebuild it with the same settings. Never contains secrets.
///
/// Every field is optional on read: records from older installers (or a
/// hand-written one) fill in what they know; the restore falls back to its
/// flags and the installer's defaults for the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallSettings {
    /// Record format (1).
    pub format: u32,
    /// Kubeify version that recorded it.
    pub version: String,
    /// Docker object name prefix.
    pub prefix: String,
    /// Bootstrap (dashboard) port.
    pub port: u16,
    /// Address the bootstrap port was published on.
    pub bind: String,
    /// Host name or address in the dashboard URL.
    pub host: String,
    /// Extra certificate names.
    pub extra_sans: Vec<String>,
    /// Registry mirror.
    pub registry: Option<String>,
    /// Internal Docker network subnet.
    pub internal_subnet: Option<String>,
    /// Release download base.
    pub download_url: String,
    /// Agent join port (0 = through the bootstrap port).
    pub join_port: Option<u16>,
    /// `docker` / `k8s`.
    pub mode: String,
    /// `wireguard` / `tailscale`.
    pub mesh: String,
    /// WireGuard overlay CIDR.
    pub mesh_cidr: Option<String>,
    /// WireGuard UDP port.
    pub mesh_port: Option<u16>,
    /// Headscale URL.
    pub tailscale_login_server: Option<String>,
    /// Panel domain.
    pub panel_domain: Option<String>,
    /// `bundled` / `external`.
    pub database: String,
    /// Bundled Postgres major version.
    pub postgres_major: u64,
    /// Postgres image (by digest) of the release: self-backups of an
    /// external database run `pg_dump` in a throwaway container of it.
    pub postgres_image: Option<String>,
    /// The admin let Kubeify manage the host firewall.
    pub firewall: Option<bool>,
    /// The control-plane host's own server ID (its agent).
    pub local_agent: Option<String>,
    /// `--jobs-class` entries (`jobs.classes` of the server).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub jobs_classes: Vec<String>,
    /// `--jobs-class-kind` entries (`jobs.class_kinds` of the server).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub jobs_class_kinds: Vec<String>,
}

/// Current [`InstallSettings::format`].
pub const INSTALL_SETTINGS_FORMAT: u32 = 1;

/// Validates a backup ID taken from a path or a flag.
#[must_use]
pub fn parse_backup_id(s: &str) -> Option<Uuid> {
    s.trim().parse::<Uuid>().ok()
}

/// The destination directory of a self-backup.
#[must_use]
pub fn backup_dir(id: Uuid) -> String {
    format!("{SCOPE_PATH}{id}")
}

/// Splits the password off a `postgres://user:password@host/db` URL:
/// `(url without the password, percent-decoded password)`.
pub fn split_db_password(url: &str) -> Result<(String, Option<String>), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "the database URL has no scheme".to_owned())?;
    if scheme != "postgres" && scheme != "postgresql" {
        return Err("the database URL must start with postgres://".into());
    }
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let Some((userinfo, hosts)) = authority.rsplit_once('@') else {
        return Ok((url.to_owned(), None));
    };
    let (user, password) = match userinfo.split_once(':') {
        Some((u, p)) => (u, Some(percent_decode(p)?)),
        None => (userinfo, None),
    };
    Ok((format!("{scheme}://{user}@{hosts}{tail}"), password))
}

fn percent_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| "bad percent-encoding in the database URL".to_owned())?;
            out.push(hex);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "the database password is not UTF-8".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels() -> Labels {
        Labels {
            kubeify_version: "1.4.2".into(),
            schema_version: 20_261_231_120_000,
            instance_id: Uuid::now_v7(),
            master_key_id: "mk-0011223344556677".into(),
            recovery_key_id: "rk-8899aabbccddeeff".into(),
            database: "bundled".into(),
            postgres_major: 16,
            source_host: "cp1".into(),
        }
    }

    #[test]
    fn labels_roundtrip() {
        let l = labels();
        assert_eq!(Labels::from_map(&l.to_map()), Ok(l));
    }

    #[test]
    fn missing_or_bad_labels_are_refused() {
        for key in [
            LABEL_KUBEIFY_VERSION,
            LABEL_SCHEMA_VERSION,
            LABEL_INSTANCE_ID,
        ] {
            let mut m = labels().to_map();
            m.remove(key);
            assert_eq!(Labels::from_map(&m), Err(LabelError(key)), "{key}");
        }
        let mut m = labels().to_map();
        m.insert(LABEL_SCHEMA_VERSION.into(), "-1".into());
        assert!(Labels::from_map(&m).is_err());
        m.insert(LABEL_SCHEMA_VERSION.into(), "x".into());
        assert!(Labels::from_map(&m).is_err());
        let mut m = labels().to_map();
        m.insert(LABEL_INSTANCE_ID.into(), "nope".into());
        assert!(Labels::from_map(&m).is_err());
    }

    #[test]
    fn optional_labels_default() {
        let mut m = labels().to_map();
        for k in [
            LABEL_MASTER_KEY_ID,
            LABEL_RECOVERY_KEY_ID,
            LABEL_DATABASE,
            LABEL_POSTGRES_MAJOR,
            LABEL_SOURCE_HOST,
        ] {
            m.remove(k);
        }
        m.insert("future_label".into(), "x".into());
        let l = Labels::from_map(&m).unwrap();
        assert_eq!(l.database, "bundled");
        assert_eq!(l.postgres_major, 0);
        assert!(l.master_key_id.is_empty());
    }

    #[test]
    fn install_settings_tolerate_partial_records() {
        let s: InstallSettings = serde_json::from_str(r#"{"prefix":"kb","port":9443}"#).unwrap();
        assert_eq!(s.prefix, "kb");
        assert_eq!(s.port, 9443);
        assert_eq!(s.mesh_cidr, None);
        let full = InstallSettings {
            format: INSTALL_SETTINGS_FORMAT,
            prefix: "kubeify".into(),
            mesh_cidr: Some("10.210.0.0/16".into()),
            jobs_classes: vec!["workload=8/3".into()],
            ..InstallSettings::default()
        };
        let back: InstallSettings =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back, full);
    }

    #[test]
    fn passwords_leave_the_url() {
        assert_eq!(
            split_db_password("postgres://kb:s%40cret@db.example:5432/kubeify?sslmode=require")
                .unwrap(),
            (
                "postgres://kb@db.example:5432/kubeify?sslmode=require".to_owned(),
                Some("s@cret".to_owned())
            )
        );
        assert_eq!(
            split_db_password("postgresql://kb@db/k").unwrap(),
            ("postgresql://kb@db/k".to_owned(), None)
        );
        assert_eq!(
            split_db_password("postgres://db/k").unwrap(),
            ("postgres://db/k".to_owned(), None)
        );
        // `@` inside the password (unencoded) splits at the last `@`.
        assert_eq!(
            split_db_password("postgres://u:p@ss@h/d")
                .unwrap()
                .1
                .as_deref(),
            Some("p@ss")
        );
        assert!(split_db_password("mysql://u:p@h/d").is_err());
        assert!(split_db_password("postgres://u:%zz@h/d").is_err());
    }

    #[test]
    fn backup_dirs() {
        let id = Uuid::now_v7();
        assert_eq!(backup_dir(id), format!("self/{id}"));
        assert_eq!(parse_backup_id(&format!(" {id} ")), Some(id));
        assert_eq!(parse_backup_id("../x"), None);
    }
}
