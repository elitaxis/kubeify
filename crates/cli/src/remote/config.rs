//! Where the remote commands find the control plane and the token.
//!
//! Precedence: flags, then `KUBEIFY_URL` / `KUBEIFY_TOKEN` /
//! `KUBEIFY_CA_FILE`, then the config file `kubeify login` writes
//! (`$KUBEIFY_CONFIG`, else `$XDG_CONFIG_HOME/kubeify/config.json`, else
//! `~/.config/kubeify/config.json`). CI needs no file: set the two
//! variables. The file is created 0600 in a 0700 directory, and a file
//! others can read is refused (like SSH keys).

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::token::ApiToken;
use super::{RemoteError, Result};

/// Environment variable: the control plane's URL.
pub const ENV_URL: &str = "KUBEIFY_URL";
/// Environment variable: the API token.
pub const ENV_TOKEN: &str = "KUBEIFY_TOKEN";
/// Environment variable: a CA certificate (PEM) to trust instead of the
/// public roots.
pub const ENV_CA_FILE: &str = "KUBEIFY_CA_FILE";
/// Environment variable: the config file.
pub const ENV_CONFIG: &str = "KUBEIFY_CONFIG";

/// The stored login.
#[derive(Serialize, Deserialize)]
pub struct Stored {
    /// Base URL (`https://kubeify.example.com`).
    pub url: String,
    /// The API token.
    pub token: String,
    /// A CA certificate file to trust, if the install uses a private CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("url", &self.url)
            .field("token", &super::token::REDACTED)
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

/// Where to connect and with what.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Base URL, normalized (no trailing `/`, no `/api/v1`).
    pub url: String,
    /// The token (`None`: not signed in).
    pub token: Option<ApiToken>,
    /// A CA certificate file to trust instead of the public roots.
    pub ca_file: Option<PathBuf>,
    /// Where the token came from (for messages).
    pub source: &'static str,
}

/// The variables the resolution reads (injected for tests).
#[derive(Debug, Default, Clone)]
pub struct Env {
    /// `KUBEIFY_URL`.
    pub url: Option<String>,
    /// `KUBEIFY_TOKEN`.
    pub token: Option<String>,
    /// `KUBEIFY_CA_FILE`.
    pub ca_file: Option<String>,
    /// `KUBEIFY_CONFIG`.
    pub config: Option<String>,
    /// `XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<String>,
    /// `HOME`.
    pub home: Option<String>,
}

impl Env {
    /// The process environment (empty values count as unset).
    #[must_use]
    pub fn from_process() -> Self {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            url: get(ENV_URL),
            token: get(ENV_TOKEN),
            ca_file: get(ENV_CA_FILE),
            config: get(ENV_CONFIG),
            xdg_config_home: get("XDG_CONFIG_HOME"),
            home: get("HOME"),
        }
    }

    /// The config file path.
    #[must_use]
    pub fn config_path(&self) -> Option<PathBuf> {
        if let Some(p) = &self.config {
            return Some(PathBuf::from(p));
        }
        if let Some(x) = &self.xdg_config_home {
            return Some(Path::new(x).join("kubeify").join("config.json"));
        }
        self.home.as_ref().map(|h| {
            Path::new(h)
                .join(".config")
                .join("kubeify")
                .join("config.json")
        })
    }
}

/// Normalizes and checks a control-plane URL: `https://`, or `http://` to
/// a loopback address only (development and tests); no credentials,
/// query or fragment; `/api/v1` and trailing slashes dropped.
///
/// # Errors
/// A usage error.
pub fn normalize_url(raw: &str) -> Result<String> {
    let s = raw.trim().trim_end_matches('/');
    let s = s.strip_suffix("/api/v1").unwrap_or(s).trim_end_matches('/');
    let (scheme, rest) = s
        .split_once("://")
        .ok_or_else(|| RemoteError::usage(format!("{s:?} is not a URL (https://...)")))?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || s.contains(['?', '#', ' ']) {
        return Err(RemoteError::usage(format!(
            "{s:?} is not a usable URL (https://host[:port])"
        )));
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match scheme {
        "https" => Ok(s.to_owned()),
        "http" if loopback => Ok(s.to_owned()),
        "http" => Err(RemoteError::usage(
            "the control plane must be reached over https:// (plain http:// only to localhost); tokens are never sent unencrypted",
        )),
        _ => Err(RemoteError::usage(format!(
            "{scheme}:// is not supported; use https://"
        ))),
    }
}

/// Reads the config file (`None` when there is none).
///
/// # Errors
/// Unreadable, malformed, or readable by others.
pub fn load(path: &Path) -> Result<Option<Stored>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(RemoteError::usage(format!(
                "cannot read {}: {e}",
                path.display()
            )));
        }
    };
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(RemoteError::usage(format!(
            "{} holds an API token but others can read it; run `chmod 600 {}` (or `kubeify login` again)",
            path.display(),
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| RemoteError::usage(format!("cannot read {}: {e}", path.display())))?;
    let stored: Stored = serde_json::from_str(&text).map_err(|e| {
        RemoteError::usage(format!(
            "{} is not a valid Kubeify config ({}); run `kubeify login` again",
            path.display(),
            e.classify_str()
        ))
    })?;
    Ok(Some(stored))
}

trait Classify {
    fn classify_str(&self) -> &'static str;
}

impl Classify for serde_json::Error {
    // Never the parser's message: it can quote the file's content.
    fn classify_str(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "unreadable",
            serde_json::error::Category::Syntax => "not JSON",
            serde_json::error::Category::Data => "missing or wrong fields",
            serde_json::error::Category::Eof => "cut off",
        }
    }
}

/// Writes the config file: a 0700 directory, a new 0600 file renamed into
/// place.
///
/// # Errors
/// The file could not be written.
pub fn save(path: &Path, stored: &Stored) -> Result<()> {
    let fail =
        |e: std::io::Error| RemoteError::usage(format!("cannot write {}: {e}", path.display()));
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            std::fs::create_dir_all(dir).map_err(fail)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(fail)?;
        }
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let text = zeroize::Zeroizing::new(
        serde_json::to_string_pretty(stored).map_err(|e| fail(std::io::Error::other(e)))?,
    );
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(fail)?;
    f.write_all(text.as_bytes()).map_err(fail)?;
    f.write_all(b"\n").map_err(fail)?;
    f.sync_all().map_err(fail)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

/// Deletes the config file. Returns whether there was one.
///
/// # Errors
/// It exists but could not be deleted.
pub fn remove(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(RemoteError::usage(format!(
            "cannot delete {}: {e}",
            path.display()
        ))),
    }
}

/// Resolves the profile: `url_flag` / `ca_flag`, then the environment,
/// then the config file.
///
/// # Errors
/// No URL anywhere, an invalid URL or token, or an unusable config file.
pub fn resolve(url_flag: Option<&str>, ca_flag: Option<&Path>, env: &Env) -> Result<Profile> {
    let stored = match env.config_path() {
        Some(p) => load(&p)?,
        None => None,
    };
    let url = url_flag
        .map(str::to_owned)
        .or_else(|| env.url.clone())
        .or_else(|| stored.as_ref().map(|s| s.url.clone()))
        .ok_or_else(|| {
            RemoteError::new(
                super::ExitCode::Auth,
                format!("not signed in: run `kubeify login`, or set {ENV_URL} and {ENV_TOKEN}"),
            )
        })?;
    let url = normalize_url(&url)?;
    let (token, source) = if let Some(t) = &env.token {
        (
            Some(ApiToken::parse(t).map_err(|m| {
                RemoteError::new(super::ExitCode::Auth, format!("{ENV_TOKEN}: {m}"))
            })?),
            "KUBEIFY_TOKEN",
        )
    } else if let Some(s) = &stored {
        // A stored token belongs to the stored URL only.
        if normalize_url(&s.url).ok().as_deref() == Some(url.as_str()) {
            (
                Some(ApiToken::parse(&s.token).map_err(|m| {
                    RemoteError::new(
                        super::ExitCode::Auth,
                        format!("the stored token: {m}; run `kubeify login` again"),
                    )
                })?),
                "config file",
            )
        } else {
            (None, "none")
        }
    } else {
        (None, "none")
    };
    let ca_file = ca_flag
        .map(Path::to_path_buf)
        .or_else(|| env.ca_file.as_ref().map(PathBuf::from))
        .or_else(|| {
            stored
                .as_ref()
                .filter(|s| normalize_url(&s.url).ok().as_deref() == Some(url.as_str()))
                .and_then(|s| s.ca_file.clone())
        });
    Ok(Profile {
        url,
        token,
        ca_file,
        source,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const TOKEN: &str = "kbt_abcdefgh_s3cr3tvalue";

    fn env(dir: &Path) -> Env {
        Env {
            config: Some(dir.join("kubeify/config.json").display().to_string()),
            ..Env::default()
        }
    }

    #[test]
    fn urls_are_https_or_loopback_http() {
        assert_eq!(
            normalize_url("https://k.example.com/api/v1/").unwrap(),
            "https://k.example.com"
        );
        assert_eq!(
            normalize_url("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalize_url("http://[::1]:80").is_ok());
        assert!(normalize_url("http://k.example.com").is_err());
        assert!(normalize_url("https://user:pw@k.example.com").is_err());
        assert!(normalize_url("ftp://k").is_err());
        assert!(normalize_url("k.example.com").is_err());
    }

    #[test]
    fn saves_0600_in_a_0700_dir_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let path = e.config_path().unwrap();
        save(
            &path,
            &Stored {
                url: "https://k.example.com".into(),
                token: TOKEN.into(),
                ca_file: None,
            },
        )
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
        let p = resolve(None, None, &e).unwrap();
        assert_eq!(p.url, "https://k.example.com");
        assert_eq!(p.token.unwrap().expose(), TOKEN);
        assert_eq!(p.source, "config file");
        // Debug of the stored login never shows the token.
        let s = load(&path).unwrap().unwrap();
        assert!(!format!("{s:?}").contains("s3cr3t"));
        assert!(remove(&path).unwrap());
        assert!(!remove(&path).unwrap());
    }

    #[test]
    fn a_readable_config_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let path = e.config_path().unwrap();
        save(
            &path,
            &Stored {
                url: "https://k.example.com".into(),
                token: TOKEN.into(),
                ca_file: None,
            },
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = resolve(None, None, &e).unwrap_err();
        assert!(err.message.contains("chmod 600"), "{err}");
        assert!(!err.message.contains("s3cr3t"));
    }

    #[test]
    fn environment_wins_and_works_without_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut e = env(dir.path());
        e.url = Some("https://ci.example.com".into());
        e.token = Some(TOKEN.into());
        let p = resolve(None, None, &e).unwrap();
        assert_eq!(p.url, "https://ci.example.com");
        assert_eq!(p.source, "KUBEIFY_TOKEN");
        // The flag wins over the variable.
        let p = resolve(Some("https://flag.example.com"), None, &e).unwrap();
        assert_eq!(p.url, "https://flag.example.com");
        // An invalid token: an auth error that does not echo it.
        e.token = Some("nope-s3cr3t".into());
        let err = resolve(None, None, &e).unwrap_err();
        assert_eq!(err.exit, super::super::ExitCode::Auth);
        assert!(!err.message.contains("s3cr3t"));
        // Nothing at all: not signed in.
        let err = resolve(None, None, &env(dir.path())).unwrap_err();
        assert_eq!(err.exit, super::super::ExitCode::Auth);
    }

    #[test]
    fn a_stored_token_is_not_sent_to_another_url() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        save(
            &e.config_path().unwrap(),
            &Stored {
                url: "https://k.example.com".into(),
                token: TOKEN.into(),
                ca_file: None,
            },
        )
        .unwrap();
        let p = resolve(Some("https://evil.example.com"), None, &e).unwrap();
        assert!(p.token.is_none());
    }

    #[test]
    fn config_path_order() {
        let e = Env {
            xdg_config_home: Some("/x".into()),
            home: Some("/h".into()),
            ..Env::default()
        };
        assert_eq!(
            e.config_path().unwrap(),
            Path::new("/x/kubeify/config.json")
        );
        let e = Env {
            home: Some("/h".into()),
            ..Env::default()
        };
        assert_eq!(
            e.config_path().unwrap(),
            Path::new("/h/.config/kubeify/config.json")
        );
    }
}
