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
    /// `--public-url` (`server.public_base_url`) when it is not the
    /// dashboard URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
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

/// A `postgres://` URL with its secrets taken out
/// ([`split_db_password`]): what a `pg_dump`/`psql` helper gets on its
/// command line, and what it gets through its environment.
#[derive(Clone, PartialEq, Eq)]
pub struct SplitDbUrl {
    /// The URL without any password (safe to put in an argument).
    pub url: String,
    /// The login password (userinfo or `?password=`), percent-decoded.
    pub password: Option<String>,
    /// The client key passphrase (`?sslpassword=`), percent-decoded.
    pub ssl_password: Option<String>,
    /// The CA file the URL names (`?sslrootcert=`): a path where the URL
    /// is normally used (the server container), not where a helper runs,
    /// so it leaves the URL and its contents go along
    /// ([`Self::command_with_root_cert`]).
    pub root_cert_path: Option<String>,
}

impl std::fmt::Debug for SplitDbUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitDbUrl")
            .field("url", &self.url)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("ssl_password", &self.ssl_password.as_ref().map(|_| "***"))
            .field("root_cert_path", &self.root_cert_path)
            .finish()
    }
}

/// The environment variable [`SplitDbUrl::command`] reads the `sslpassword`
/// from into a libpq service file (libpq has no environment variable for
/// it).
const SSL_PASSWORD_ENV: &str = "KUBEIFY_PGSSLPASSWORD";
/// The environment variable [`SplitDbUrl::command_with_root_cert`] reads
/// the CA certificate (PEM) from into a file for `PGSSLROOTCERT`.
pub const ROOT_CERT_ENV: &str = "KUBEIFY_PGSSLROOTCERT_PEM";

impl SplitDbUrl {
    /// The environment of the helper process: `PGPASSWORD`, and the
    /// client key passphrase for [`Self::command`]'s service file.
    #[must_use]
    pub fn env(&self) -> Vec<String> {
        let mut env = Vec::new();
        if let Some(p) = &self.password {
            env.push(format!("PGPASSWORD={p}"));
        }
        if let Some(p) = &self.ssl_password {
            env.push(format!("{SSL_PASSWORD_ENV}={p}"));
        }
        env
    }

    /// `argv`, run so that libpq finds the `sslpassword`: a private
    /// service file (`PGSERVICEFILE`, `PGSERVICE`) written by the shell
    /// from the environment (`printf` is a builtin: no process sees it as
    /// an argument) and removed afterwards. Without one, `argv` unchanged.
    #[must_use]
    pub fn command(&self, argv: Vec<String>) -> Vec<String> {
        self.command_with_root_cert(argv, false)
    }

    /// [`Self::command`], also writing the CA certificate the helper gets
    /// in [`ROOT_CERT_ENV`] (`root_cert`: it is set) to a private file for
    /// `PGSSLROOTCERT` — the URL's own `sslrootcert` path exists only where
    /// the URL is normally used.
    #[must_use]
    pub fn command_with_root_cert(&self, argv: Vec<String>, root_cert: bool) -> Vec<String> {
        if self.ssl_password.is_none() && !root_cert {
            return argv;
        }
        let mut script = String::from("umask 077; d=$(mktemp -d); ");
        if self.ssl_password.is_some() {
            script.push_str(&format!(
                "printf '[kubeify]\\nsslpassword=%s\\n' \"${SSL_PASSWORD_ENV}\" > \"$d/service\"; \
                 unset {SSL_PASSWORD_ENV}; export PGSERVICEFILE=\"$d/service\" PGSERVICE=kubeify; "
            ));
        }
        if root_cert {
            script.push_str(&format!(
                "printf '%s\\n' \"${ROOT_CERT_ENV}\" > \"$d/root.crt\"; unset {ROOT_CERT_ENV}; \
                 export PGSSLROOTCERT=\"$d/root.crt\"; "
            ));
        }
        script.push_str("\"$@\"; rc=$?; rm -rf \"$d\"; exit $rc");
        let mut out = vec!["sh".to_owned(), "-c".to_owned(), script, "sh".to_owned()];
        out.extend(argv);
        out
    }
}

/// Splits the secrets off a `postgres://user:password@host/db?…` URL: the
/// userinfo password and the `password`/`sslpassword` query parameters
/// (libpq accepts both, and either on a `pg_dump --dbname=` argument would
/// be readable by every host user in the process list). The query
/// `password` wins over the userinfo one, as in libpq.
pub fn split_db_password(url: &str) -> Result<SplitDbUrl, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "the database URL has no scheme".to_owned())?;
    if scheme != "postgres" && scheme != "postgresql" {
        return Err("the database URL must start with postgres://".into());
    }
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let (mut base, mut password) = match authority.rsplit_once('@') {
        Some((userinfo, hosts)) => match userinfo.split_once(':') {
            Some((u, p)) => (format!("{scheme}://{u}@{hosts}"), Some(percent_decode(p)?)),
            None => (format!("{scheme}://{userinfo}@{hosts}"), None),
        },
        None => (format!("{scheme}://{authority}"), None),
    };
    let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
    base.push_str(path);
    let mut ssl_password = None;
    let mut root_cert_path = None;
    let mut kept = Vec::new();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        match kv.split_once('=') {
            Some(("password", v)) => password = Some(percent_decode(v)?),
            Some(("sslpassword", v)) => {
                let v = percent_decode(v)?;
                if v.contains(['\n', '\r']) {
                    return Err("the database URL's sslpassword contains a line break".into());
                }
                ssl_password = Some(v);
            }
            Some(("sslrootcert", v)) => root_cert_path = Some(percent_decode(v)?),
            _ => kept.push(kv),
        }
    }
    if !kept.is_empty() {
        base.push('?');
        base.push_str(&kept.join("&"));
    }
    Ok(SplitDbUrl {
        url: base,
        password,
        ssl_password,
        root_cert_path,
    })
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
            public_url: Some("https://cloud.example.com".into()),
            ..InstallSettings::default()
        };
        // Records without a public URL do not name one.
        let text = serde_json::to_string(&InstallSettings::default()).unwrap();
        assert!(!text.contains("public_url"), "{text}");
        let back: InstallSettings =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back, full);
    }

    #[test]
    fn passwords_leave_the_url() {
        let split = |u: &str| split_db_password(u).unwrap();
        let s = split("postgres://kb:s%40cret@db.example:5432/kubeify?sslmode=require");
        assert_eq!(
            s.url,
            "postgres://kb@db.example:5432/kubeify?sslmode=require"
        );
        assert_eq!(s.password.as_deref(), Some("s@cret"));
        assert_eq!(s.ssl_password, None);
        assert_eq!(s.env(), vec!["PGPASSWORD=s@cret".to_owned()]);
        let s = split("postgresql://kb@db/k");
        assert_eq!((s.url.as_str(), s.password), ("postgresql://kb@db/k", None));
        let s = split("postgres://db/k");
        assert_eq!((s.url.as_str(), s.password), ("postgres://db/k", None));
        // `@` inside the password (unencoded) splits at the last `@`.
        assert_eq!(
            split("postgres://u:p@ss@h/d").password.as_deref(),
            Some("p@ss")
        );
        assert!(split_db_password("mysql://u:p@h/d").is_err());
        assert!(split_db_password("postgres://u:%zz@h/d").is_err());
    }

    /// Query-parameter secrets never stay on the command line.
    #[test]
    fn query_secrets_leave_the_url() {
        let s = split_db_password(
            "postgres://kb:userinfo@db.example/k?sslmode=verify-full&password=q%26pw&sslcert=/c.pem&sslkey=/k.pem&sslpassword=k%20ey",
        )
        .unwrap();
        assert_eq!(
            s.url,
            "postgres://kb@db.example/k?sslmode=verify-full&sslcert=/c.pem&sslkey=/k.pem"
        );
        assert_eq!(s.password.as_deref(), Some("q&pw"), "the query wins");
        assert_eq!(s.ssl_password.as_deref(), Some("k ey"));
        assert!(!format!("{s:?}").contains("q&pw"));
        let env = s.env();
        assert!(env.contains(&"PGPASSWORD=q&pw".to_owned()));
        assert!(env.contains(&"KUBEIFY_PGSSLPASSWORD=k ey".to_owned()));
        let argv = s.command(vec!["pg_dump".into(), format!("--dbname={}", s.url)]);
        assert_eq!(argv[0], "sh");
        assert!(
            argv.iter()
                .all(|a| !a.contains("k ey") && !a.contains("q&pw"))
        );
        assert_eq!(argv[4], "pg_dump");
        let ca = split_db_password(
            "postgres://h/d?sslmode=verify-full&sslrootcert=%2Frun%2Fsecrets%2Fkubeify%2Fdb-ca.pem",
        )
        .unwrap();
        assert_eq!(ca.url, "postgres://h/d?sslmode=verify-full");
        assert_eq!(
            ca.root_cert_path.as_deref(),
            Some("/run/secrets/kubeify/db-ca.pem")
        );
        let wrapped = ca.command_with_root_cert(vec!["pg_dump".into()], true);
        assert!(wrapped[2].contains("PGSSLROOTCERT"), "{}", wrapped[2]);
        let only = split_db_password("postgres://h/d?password=x").unwrap();
        assert_eq!(only.url, "postgres://h/d");
        assert_eq!(only.command(vec!["psql".into()]), vec!["psql".to_owned()]);
        assert!(split_db_password("postgres://h/d?sslpassword=a%0Ab").is_err());
    }

    /// The service-file wrapper hands libpq the passphrase and cleans up.
    #[test]
    fn ssl_password_reaches_libpq_through_a_service_file() {
        if std::process::Command::new("sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_err()
        {
            return;
        }
        let s = split_db_password("postgres://h/d?sslpassword=it%27s%20%24HOME").unwrap();
        let argv = s.command(vec![
            "sh".into(),
            "-c".into(),
            r#"echo "svc=$PGSERVICE"; cat "$PGSERVICEFILE"; ls -l "$PGSERVICEFILE" | cut -c1-10; echo "leak=${KUBEIFY_PGSSLPASSWORD:-none}"; echo "$PGSERVICEFILE" > "$0.path""#.into(),
            std::env::temp_dir().join(format!("kubeify-svc-{}", Uuid::now_v7().simple())).display().to_string(),
        ]);
        let mut cmd = std::process::Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        for e in s.env() {
            let (k, v) = e.split_once('=').unwrap();
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(text.contains("svc=kubeify"), "{text}");
        assert!(
            text.contains("[kubeify]\nsslpassword=it's $HOME\n"),
            "{text}"
        );
        assert!(text.contains("-rw-------"), "{text}");
        assert!(text.contains("leak=none"), "{text}");
        let marker = format!("{}.path", argv.last().unwrap());
        let file = std::fs::read_to_string(&marker).unwrap();
        let _ = std::fs::remove_file(&marker);
        assert!(!std::path::Path::new(file.trim()).exists(), "removed");
    }

    /// The CA certificate reaches libpq as a private file.
    #[test]
    fn root_cert_reaches_libpq_through_a_file() {
        if std::process::Command::new("sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_err()
        {
            return;
        }
        let s = split_db_password("postgres://h/d?sslmode=verify-full&sslrootcert=/x.pem").unwrap();
        let argv = s.command_with_root_cert(
            vec![
                "sh".into(),
                "-c".into(),
                r#"cat "$PGSSLROOTCERT"; ls -l "$PGSSLROOTCERT" | cut -c1-10; echo "leak=${KUBEIFY_PGSSLROOTCERT_PEM:-none}""#.into(),
            ],
            true,
        );
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env(
                ROOT_CERT_ENV,
                "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----",
            )
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(
            text.starts_with("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n"),
            "{text}"
        );
        assert!(
            text.contains("-rw-------") && text.contains("leak=none"),
            "{text}"
        );
    }

    #[test]
    fn backup_dirs() {
        let id = Uuid::now_v7();
        assert_eq!(backup_dir(id), format!("self/{id}"));
        assert_eq!(parse_backup_id(&format!(" {id} ")), Some(id));
        assert_eq!(parse_backup_id("../x"), None);
    }
}
