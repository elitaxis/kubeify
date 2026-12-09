//! External PostgreSQL (`--database-url`): redaction and a connectivity /
//! version probe. The URL holds a password, so it is never printed, logged
//! or stored in `install.json`; only [`redact`]ed forms are.

use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};

/// Minimum supported server version (`server_version_num`).
pub const MIN_VERSION_NUM: u32 = 160_000;

/// What the probe learned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DbInfo {
    /// `server_version`, e.g. `16.4 (Debian 16.4-1)`.
    pub version: String,
    /// `server_version_num`, e.g. `160004`.
    pub version_num: u32,
    /// A Kubeify schema (`_sqlx_migrations`) already exists.
    pub initialized: bool,
}

/// Checks the URL's shape without connecting.
pub fn validate(url: &str) -> Result<(), String> {
    let url = url.trim();
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        return Err("--database-url must start with postgres:// or postgresql://".into());
    }
    PgConnectOptions::from_str(url)
        .map(|_| ())
        .map_err(|e| sanitize(&e.to_string(), url))
}

/// `postgres://user:***@host:port/db?sslmode=…` — password and any query
/// parameter other than `sslmode` removed.
#[must_use]
pub fn redact(url: &str) -> String {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return "(invalid URL)".into();
    };
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let main = match main.rsplit_once('@') {
        Some((userinfo, host)) => {
            let user = userinfo.split_once(':').map_or(userinfo, |(u, _)| u);
            if userinfo.contains(':') {
                format!("{user}:***@{host}")
            } else {
                format!("{user}@{host}")
            }
        }
        None => main.to_owned(),
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| kv.starts_with("sslmode="))
        .collect();
    if kept.is_empty() {
        format!("{scheme}://{main}")
    } else {
        format!("{scheme}://{main}?{}", kept.join("&"))
    }
}

/// The password part of a URL, if any (raw and percent-decoded).
fn secrets_in(url: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((_, rest)) = url.split_once("://")
        && let Some((userinfo, _)) = rest.split('?').next().and_then(|m| m.rsplit_once('@'))
        && let Some((_, pw)) = userinfo.split_once(':')
        && !pw.is_empty()
    {
        out.push(pw.to_owned());
        if let Ok(decoded) = percent_decode(pw)
            && decoded != pw
        {
            out.push(decoded);
        }
    }
    for kv in url.split_once('?').map_or("", |(_, q)| q).split('&') {
        if let Some(v) = kv
            .strip_prefix("password=")
            .or_else(|| kv.strip_prefix("sslpassword="))
            && !v.is_empty()
        {
            out.push(v.to_owned());
        }
    }
    out
}

fn percent_decode(s: &str) -> Result<String, ()> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or(())?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| ())?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// Removes any secret from `url` that appears in `msg`.
#[must_use]
pub fn sanitize(msg: &str, url: &str) -> String {
    let mut out = msg.replace(url.trim(), &redact(url));
    for s in secrets_in(url) {
        out = out.replace(&s, "***");
    }
    out
}

/// Where a file the server container sees under its secrets mount
/// (`/run/secrets/kubeify/…`, e.g. a database CA named by `sslrootcert`)
/// lives on the host (`server_secrets`); other paths are host paths.
#[must_use]
pub fn host_path(path: &str, server_secrets: &std::path::Path) -> std::path::PathBuf {
    match path.strip_prefix(crate::stack::SECRETS_MOUNT) {
        Some(rest) => server_secrets.join(rest.trim_start_matches('/')),
        None => std::path::PathBuf::from(path),
    }
}

/// Connects (10 s timeout) and reads the server version and whether a
/// Kubeify schema exists. Errors never contain the password. A CA the URL
/// names inside the server container (`sslrootcert=/run/secrets/kubeify/…`)
/// is read from the default state directory's server secrets.
pub async fn probe(url: &str) -> Result<DbInfo, String> {
    validate(url)?;
    let mut opts =
        PgConnectOptions::from_str(url.trim()).map_err(|e| sanitize(&e.to_string(), url))?;
    if let Ok(split) = kubeify_core::selfbackup::split_db_password(url.trim())
        && let Some(p) = split.root_cert_path
        && p.starts_with(crate::stack::SECRETS_MOUNT)
    {
        let host = host_path(
            &p,
            &crate::stack::Layout::new(std::path::Path::new("/etc/kubeify")).server_secrets(),
        );
        opts = opts.ssl_root_cert(host);
    }
    let work = async {
        let mut conn = PgConnection::connect_with(&opts).await?;
        let version: String = sqlx::query_scalar("SHOW server_version")
            .fetch_one(&mut conn)
            .await?;
        let num: String = sqlx::query_scalar("SHOW server_version_num")
            .fetch_one(&mut conn)
            .await?;
        let initialized: bool =
            sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
                .fetch_one(&mut conn)
                .await?;
        let _ = conn.close().await;
        Ok::<_, sqlx::Error>((version, num, initialized))
    };
    match tokio::time::timeout(Duration::from_secs(10), work).await {
        Err(_) => Err("no answer within 10 seconds".into()),
        Ok(Err(e)) => Err(sanitize(&e.to_string(), url)),
        Ok(Ok((version, num, initialized))) => Ok(DbInfo {
            version,
            version_num: num.trim().parse().unwrap_or(0),
            initialized,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_passwords() {
        assert_eq!(
            redact(
                "postgres://kubeify:s3cr%40t@db.example:5432/kubeify?sslmode=require&password=x"
            ),
            "postgres://kubeify:***@db.example:5432/kubeify?sslmode=require"
        );
        assert_eq!(
            redact("postgresql://db.example/k"),
            "postgresql://db.example/k"
        );
        assert_eq!(redact("postgres://u@h/d"), "postgres://u@h/d");
        assert_eq!(redact("nonsense"), "(invalid URL)");
    }

    #[test]
    fn sanitizes_error_messages() {
        let url = "postgres://u:p%40ss@h/d";
        let msg = "error connecting to postgres://u:p%40ss@h/d: password p@ss rejected";
        let clean = sanitize(msg, url);
        assert!(
            !clean.contains("p%40ss") && !clean.contains("p@ss"),
            "{clean}"
        );
        assert!(clean.contains("postgres://u:***@h/d"));
    }

    #[test]
    fn container_paths_map_to_the_server_secrets() {
        let s = std::path::Path::new("/etc/kubeify/secrets/server");
        assert_eq!(
            host_path("/run/secrets/kubeify/db-ca.pem", s),
            std::path::PathBuf::from("/etc/kubeify/secrets/server/db-ca.pem")
        );
        assert_eq!(
            host_path("/etc/ssl/db.pem", s),
            std::path::PathBuf::from("/etc/ssl/db.pem")
        );
    }

    #[test]
    fn validates_scheme() {
        assert!(validate("mysql://x").is_err());
        assert!(validate("postgres://u:p@h:5432/d?sslmode=require").is_ok());
    }

    #[tokio::test]
    async fn unreachable_database_error_has_no_password() {
        let url = "postgres://u:hunter2@127.0.0.1:1/d?connect_timeout=1";
        let err = probe(url).await.unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
    }
}
