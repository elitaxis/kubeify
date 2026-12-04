//! `kubeify restore --from <destination>`: where the backups are.
//!
//! | `--from` | destination |
//! |---|---|
//! | `/srv/backups`, `file:///srv/backups` | a directory on this machine (a mounted disk, a copy) |
//! | `s3://bucket[/prefix]` | S3-compatible storage; `--s3-endpoint` (default AWS), `--s3-region`, `--s3-path-style`; keys from `KUBEIFY_S3_ACCESS_KEY_ID` / `KUBEIFY_S3_SECRET_ACCESS_KEY` (or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`) |
//! | `sftp://user@host[:port]/path` | SFTP; `--sftp-host-key '<openssh public key line>'` (pinned, required), `--sftp-key-file` or `KUBEIFY_SFTP_PASSWORD` |
//! | `--from-config dest.json` | a destination configuration (JSON, as stored by Kubeify) |
//!
//! Mesh destinations (another server's agent) cannot be read on a fresh
//! machine: copy the backup directory off that server, or use S3/SFTP.

use std::path::PathBuf;

use kubeify_backup::destination::DestinationConfig;
use kubeify_backup::destination::local::LocalConfig;
use kubeify_backup::destination::s3::S3Config;
use kubeify_backup::destination::sftp::SftpConfig;

use crate::error::{Error, Result};

/// Flags that complete `--from`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceFlags {
    /// `--s3-endpoint`.
    pub s3_endpoint: Option<String>,
    /// `--s3-region`.
    pub s3_region: Option<String>,
    /// `--s3-path-style`.
    pub s3_path_style: bool,
    /// `--sftp-host-key`.
    pub sftp_host_key: Option<String>,
    /// `--sftp-key-file`.
    pub sftp_key_file: Option<PathBuf>,
}

/// Secrets and files the parser may read (fakes in tests).
pub trait Inputs {
    /// An environment variable.
    fn env(&self, name: &str) -> Option<String>;
    /// A file's contents.
    fn read(&self, path: &std::path::Path) -> Result<String>;
}

/// The real environment and file system.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealInputs;

impl Inputs for RealInputs {
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }
    fn read(&self, path: &std::path::Path) -> Result<String> {
        std::fs::read_to_string(path).map_err(|e| Error::io(path, e))
    }
}

/// Parses `--from` (or the JSON of `--from-config`).
pub fn parse(from: &str, flags: &SourceFlags, inputs: &dyn Inputs) -> Result<DestinationConfig> {
    let from = from.trim();
    let cfg = if let Some(rest) = from.strip_prefix("s3://") {
        s3(rest, flags, inputs)?
    } else if let Some(rest) = from.strip_prefix("sftp://") {
        sftp(rest, flags, inputs)?
    } else if let Some(path) = from.strip_prefix("file://") {
        local(path)?
    } else if from.starts_with('/') {
        local(from)?
    } else {
        return Err(Error::Invalid(format!(
            "--from '{from}': expected a directory (/path or file:///path), s3://bucket[/prefix] \
             or sftp://user@host[:port]/path"
        )));
    };
    check(cfg)
}

/// Parses a destination configuration file (JSON).
pub fn parse_config(json: &str) -> Result<DestinationConfig> {
    let cfg: DestinationConfig = serde_json::from_str(json).map_err(|e| {
        Error::Invalid(format!(
            "--from-config: not a destination configuration: {e}"
        ))
    })?;
    check(cfg)
}

fn check(cfg: DestinationConfig) -> Result<DestinationConfig> {
    if matches!(cfg, DestinationConfig::Mesh(_)) {
        return Err(Error::Invalid(
            "mesh destinations live on another Kubeify server's agent and cannot be read \
             without a control plane; copy that server's backup directory \
             (/var/lib/kubeify-agent/backups/<destination>) here and use --from /path"
                .into(),
        ));
    }
    if let Some((field, msg)) = cfg.validate_read().into_iter().next() {
        return Err(Error::Invalid(format!("--from: {field}: {msg}")));
    }
    Ok(cfg)
}

fn local(path: &str) -> Result<DestinationConfig> {
    if !path.starts_with('/') {
        return Err(Error::Invalid(format!(
            "--from file://{path}: the path must be absolute"
        )));
    }
    let trimmed = path.trim_end_matches('/');
    Ok(DestinationConfig::Local(LocalConfig {
        path: if trimmed.is_empty() {
            "/".to_owned()
        } else {
            trimmed.to_owned()
        },
    }))
}

fn s3(rest: &str, flags: &SourceFlags, inputs: &dyn Inputs) -> Result<DestinationConfig> {
    let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
    if bucket.is_empty() {
        return Err(Error::Invalid("--from s3://: the bucket is missing".into()));
    }
    let key_id = inputs
        .env("KUBEIFY_S3_ACCESS_KEY_ID")
        .or_else(|| inputs.env("AWS_ACCESS_KEY_ID"))
        .ok_or_else(|| {
            Error::Invalid(
                "S3 credentials: set KUBEIFY_S3_ACCESS_KEY_ID and KUBEIFY_S3_SECRET_ACCESS_KEY \
                 (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)"
                    .into(),
            )
        })?;
    let secret = inputs
        .env("KUBEIFY_S3_SECRET_ACCESS_KEY")
        .or_else(|| inputs.env("AWS_SECRET_ACCESS_KEY"))
        .ok_or_else(|| {
            Error::Invalid("S3 credentials: KUBEIFY_S3_SECRET_ACCESS_KEY is not set".into())
        })?;
    let region = flags
        .s3_region
        .clone()
        .or_else(|| inputs.env("AWS_REGION"))
        .unwrap_or_else(|| "us-east-1".to_owned());
    let endpoint = flags
        .s3_endpoint
        .clone()
        .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
    Ok(DestinationConfig::S3(S3Config {
        endpoint,
        region,
        bucket: bucket.to_owned(),
        prefix: prefix.trim_matches('/').to_owned(),
        path_style: flags.s3_path_style,
        access_key_id: key_id,
        secret_access_key: secret,
        ca_pem: None,
    }))
}

fn sftp(rest: &str, flags: &SourceFlags, inputs: &dyn Inputs) -> Result<DestinationConfig> {
    let (authority, path) = rest.split_once('/').ok_or_else(|| {
        Error::Invalid("--from sftp://user@host/path: the path is missing".into())
    })?;
    let (user, hostport) = authority.split_once('@').ok_or_else(|| {
        Error::Invalid("--from sftp://user@host/path: the user is missing".into())
    })?;
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || hostport.starts_with('[') => (
            h.trim_start_matches('[').trim_end_matches(']'),
            p.parse::<u16>()
                .map_err(|_| Error::Invalid(format!("--from sftp://: bad port '{p}'")))?,
        ),
        _ => (hostport, 22),
    };
    let private_key = match &flags.sftp_key_file {
        Some(p) => Some(inputs.read(p)?),
        None => None,
    };
    let password = if private_key.is_none() {
        Some(inputs.env("KUBEIFY_SFTP_PASSWORD").ok_or_else(|| {
            Error::Invalid(
                "SFTP credentials: pass --sftp-key-file or set KUBEIFY_SFTP_PASSWORD".into(),
            )
        })?)
    } else {
        None
    };
    let host_key = flags.sftp_host_key.clone().ok_or_else(|| {
        Error::Invalid(format!(
            "SFTP needs the server's pinned host key: pass --sftp-host-key '<type> <base64>' \
             (from the backup destination settings, or `ssh-keyscan -p {port} {host}` checked \
             against a fingerprint you trust)"
        ))
    })?;
    Ok(DestinationConfig::Sftp(SftpConfig {
        host: host.to_owned(),
        port,
        username: user.to_owned(),
        password,
        private_key,
        path: format!("/{}", path.trim_end_matches('/')),
        host_key: Some(host_key),
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use super::*;

    #[derive(Default)]
    struct Fake {
        env: HashMap<String, String>,
        files: HashMap<String, String>,
    }

    impl Inputs for Fake {
        fn env(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn read(&self, path: &Path) -> Result<String> {
            self.files
                .get(path.to_str().unwrap_or_default())
                .cloned()
                .ok_or_else(|| Error::Invalid("no file".into()))
        }
    }

    #[test]
    fn local_paths() {
        let f = Fake::default();
        let flags = SourceFlags::default();
        for from in ["/srv/backups", "file:///srv/backups/", " /srv/backups "] {
            match parse(from, &flags, &f).unwrap() {
                DestinationConfig::Local(c) => assert_eq!(c.path, "/srv/backups"),
                other => panic!("{other:?}"),
            }
        }
        assert!(parse("file://relative", &flags, &f).is_err());
        assert!(parse("backups", &flags, &f).is_err());
    }

    #[test]
    fn s3_needs_credentials_and_takes_flags() {
        let flags = SourceFlags {
            s3_endpoint: Some("https://minio.example:9000".into()),
            s3_region: Some("eu-1".into()),
            s3_path_style: true,
            ..SourceFlags::default()
        };
        let mut f = Fake::default();
        assert!(parse("s3://bucket/kb", &flags, &f).is_err(), "no keys");
        f.env.insert("AWS_ACCESS_KEY_ID".into(), "AK".into());
        f.env
            .insert("KUBEIFY_S3_SECRET_ACCESS_KEY".into(), "SK".into());
        match parse("s3://bucket/kb/", &flags, &f).unwrap() {
            DestinationConfig::S3(c) => {
                assert_eq!(c.bucket, "bucket");
                assert_eq!(c.prefix, "kb");
                assert_eq!(c.endpoint, "https://minio.example:9000");
                assert_eq!(c.region, "eu-1");
                assert!(c.path_style);
                assert_eq!(c.access_key_id, "AK");
                assert_eq!(c.secret_access_key, "SK");
            }
            other => panic!("{other:?}"),
        }
        assert!(parse("s3:///x", &flags, &f).is_err(), "bucket missing");
    }

    #[test]
    fn sftp_requires_a_pinned_host_key_and_credentials() {
        let mut f = Fake::default();
        let mut flags = SourceFlags::default();
        f.env.insert("KUBEIFY_SFTP_PASSWORD".into(), "pw".into());
        let e = parse("sftp://bk@backup.example:2222/srv/kb", &flags, &f).unwrap_err();
        assert!(e.to_string().contains("--sftp-host-key"), "{e}");
        flags.sftp_host_key = Some(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
                .into(),
        );
        match parse("sftp://bk@backup.example:2222/srv/kb/", &flags, &f).unwrap() {
            DestinationConfig::Sftp(c) => {
                assert_eq!(c.host, "backup.example");
                assert_eq!(c.port, 2222);
                assert_eq!(c.username, "bk");
                assert_eq!(c.path, "/srv/kb");
                assert_eq!(c.password.as_deref(), Some("pw"));
            }
            other => panic!("{other:?}"),
        }
        f.env.clear();
        assert!(
            parse("sftp://bk@h/srv", &flags, &f).is_err(),
            "no credentials"
        );
        flags.sftp_key_file = Some("/k".into());
        // The key file is read and handed to the destination, which
        // validates it (a bogus key is refused there).
        f.files
            .insert("/k".into(), "-----BEGIN OPENSSH PRIVATE KEY-----".into());
        let e = parse("sftp://bk@h/srv", &flags, &f).unwrap_err();
        assert!(e.to_string().contains("private_key"), "{e}");
        assert!(parse("sftp://h/srv", &flags, &f).is_err(), "user missing");
    }

    #[test]
    fn config_files_and_mesh() {
        assert!(matches!(
            parse_config(r#"{"kind":"local","path":"/srv/kb"}"#).unwrap(),
            DestinationConfig::Local(_)
        ));
        assert!(parse_config("{").is_err());
        let e =
            parse_config(r#"{"kind":"mesh","endpoint":"10.0.0.2:9","server_uri":"x","token":"t"}"#);
        assert!(e.is_err());
    }
}
