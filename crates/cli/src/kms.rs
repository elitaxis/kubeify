//! The secrets master key wrapped by HashiCorp Vault / OpenBao Transit
//! (`kubeify install --master-key-provider vault-transit`).
//!
//! With it, `/etc/kubeify/secrets/master-key` does not exist: the server
//! keeps the master key wrapped by a Transit key in its database and
//! unwraps it at start-up (`kubeify-server` `kms` module). The installer
//! only stores the Vault credentials for the server, 0400 and owned by
//! the server's uid, in the server secrets directory:
//!
//! - `vault-token`, or `vault-role-id` + `vault-secret-id` (AppRole);
//! - `vault-ca.pem` (optional private CA);
//! - `vault-transit.toml`: the non-secret settings, used only to run
//!   `kubeify-server admin master-key migrate --to kms` inside the running
//!   server before it is switched.
//!
//! Switching an existing installation migrates the key (the server must
//! be running): **file → Vault** wraps the key, rolls the server out with
//! the Vault provider and deletes the key file once the dashboard answers;
//! **Vault → file** writes the key file from the server, rolls it out with
//! the file provider, then deletes the stored wrapping and the Vault
//! credentials. The key itself never changes, so no secret is re-encrypted
//! and self-backups (which seal the key to the recovery key) are
//! unaffected.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::{KmsArgs, MasterKeyProviderArg};
use crate::commands::admin::run_json;
use crate::docker::DockerApi;
use crate::error::{Error, Result};
use crate::host::FileWriter;
use crate::secrets::MasterKeyPlan;
use crate::stack::{Layout, NONROOT_UID, SECRETS_MOUNT};
use crate::ui;

/// Vault token file in the server secrets directory.
pub const TOKEN_FILE: &str = "vault-token";
/// AppRole role ID file.
pub const ROLE_ID_FILE: &str = "vault-role-id";
/// AppRole secret ID file.
pub const SECRET_ID_FILE: &str = "vault-secret-id";
/// Private CA bundle.
pub const CA_FILE: &str = "vault-ca.pem";
/// Settings for `admin master-key migrate --to kms`.
pub const MIGRATE_CONFIG_FILE: &str = "vault-transit.toml";
const ALL_FILES: [&str; 5] = [
    TOKEN_FILE,
    ROLE_ID_FILE,
    SECRET_ID_FILE,
    CA_FILE,
    MIGRATE_CONFIG_FILE,
];

/// How the server authenticates to Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultAuthKind {
    /// A token file.
    Token,
    /// AppRole (role ID + secret ID files).
    Approle,
}

/// The recorded Vault Transit settings (no secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTransitState {
    /// Vault address.
    pub address: String,
    /// Transit mount.
    pub mount: String,
    /// Transit key.
    pub key: String,
    /// Namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Authentication.
    pub auth: VaultAuthKind,
    /// A private CA bundle is installed.
    #[serde(default)]
    pub ca: bool,
    /// The address is plain `http://` (`--vault-allow-insecure-http`,
    /// development only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_http: bool,
}

/// Credentials given on this run (file contents), written in step 6.
#[derive(Default)]
pub struct Credentials {
    token: Option<Zeroizing<String>>,
    role_id: Option<Zeroizing<String>>,
    secret_id: Option<Zeroizing<String>>,
    ca: Option<Vec<u8>>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("token", &self.token.as_ref().map(|_| "***"))
            .field("approle", &self.secret_id.as_ref().map(|_| "***"))
            .field("ca", &self.ca.is_some())
            .finish()
    }
}

impl Credentials {
    /// Whether credentials were given on this run (they are rewritten,
    /// so the run is not a no-op).
    #[must_use]
    pub fn given(&self) -> bool {
        self.token.is_some() || self.secret_id.is_some() || self.ca.is_some()
    }
}

/// What happens to the master key on this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// Same provider as before (or a first install).
    Unchanged,
    /// Key file → Vault Transit.
    ToKms,
    /// Vault Transit → key file.
    ToFile,
}

/// The resolved provider.
#[derive(Debug)]
pub struct Resolved {
    /// `Some`: the Vault Transit provider.
    pub target: Option<VaultTransitState>,
    /// Credentials to (re)write.
    pub credentials: Credentials,
    /// Migration.
    pub transition: Transition,
}

fn read_secret(flag: &str, path: &Path) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?);
    let t = text.trim();
    if t.is_empty() || t.contains(char::is_whitespace) {
        return Err(Error::Invalid(format!(
            "{flag}: {} must contain one value on one line",
            path.display()
        )));
    }
    Ok(Zeroizing::new(t.to_owned()))
}

fn valid_path(s: &str, allow_slash: bool) -> bool {
    let t = s.trim_matches('/');
    !t.is_empty()
        && (allow_slash || !t.contains('/'))
        && !t
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

/// Resolves `--master-key-provider` and the `--vault-*` flags against the
/// previous installation (flags, else the recorded settings). `installed`:
/// a previous installation exists; `prev`: its Vault settings.
pub fn resolve(
    args: &KmsArgs,
    installed: bool,
    prev: Option<&VaultTransitState>,
) -> Result<Resolved> {
    let any_vault_flag = args.vault_addr.is_some()
        || args.vault_transit_key.is_some()
        || args.vault_transit_mount.is_some()
        || args.vault_namespace.is_some()
        || args.vault_token_file.is_some()
        || args.vault_approle_role_id_file.is_some()
        || args.vault_approle_secret_id_file.is_some()
        || args.vault_ca_file.is_some()
        || args.vault_allow_insecure_http;
    let kms = match args.master_key_provider {
        Some(MasterKeyProviderArg::VaultTransit) => true,
        Some(MasterKeyProviderArg::File) => false,
        None => prev.is_some(),
    };
    if !kms {
        if any_vault_flag {
            return Err(Error::Invalid(
                "the --vault-* flags apply only to --master-key-provider vault-transit".into(),
            ));
        }
        return Ok(Resolved {
            target: None,
            credentials: Credentials::default(),
            transition: if prev.is_some() {
                Transition::ToFile
            } else {
                Transition::Unchanged
            },
        });
    }
    let address = match args
        .vault_addr
        .as_deref()
        .map(|a| a.trim().trim_end_matches('/').to_owned())
        .or_else(|| prev.map(|p| p.address.clone()))
    {
        Some(a)
            if (a.starts_with("https://") || a.starts_with("http://"))
                && !a.contains(char::is_whitespace)
                && !a.contains('@')
                && !a.contains('?') =>
        {
            a
        }
        Some(a) => {
            return Err(Error::Invalid(format!(
                "--vault-addr: '{a}' is not an http(s) URL without credentials"
            )));
        }
        None => {
            return Err(Error::Invalid(
                "--master-key-provider vault-transit needs --vault-addr".into(),
            ));
        }
    };
    // The Vault token and the unwrapped master key cross this connection:
    // cleartext only with the explicit development opt-in (remembered
    // while the address stays http://).
    let allow_insecure_http = !address
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if allow_insecure_http
        && !args.vault_allow_insecure_http
        && !prev.is_some_and(|p| p.allow_insecure_http)
    {
        return Err(Error::Invalid(format!(
            "--vault-addr: '{address}' is plain http: the Vault token and the unwrapped \
             master key would cross the network in cleartext. Use https:// (with \
             --vault-ca-file for a private CA); for a local development server only, add \
             --vault-allow-insecure-http"
        )));
    }
    let key = args
        .vault_transit_key
        .clone()
        .or_else(|| prev.map(|p| p.key.clone()))
        .ok_or_else(|| {
            Error::Invalid("--master-key-provider vault-transit needs --vault-transit-key".into())
        })?;
    if !valid_path(&key, false) {
        return Err(Error::Invalid(format!(
            "--vault-transit-key: '{key}' is not a Transit key name"
        )));
    }
    let mount = args
        .vault_transit_mount
        .clone()
        .or_else(|| prev.map(|p| p.mount.clone()))
        .unwrap_or_else(|| "transit".to_owned());
    if !valid_path(&mount, true) {
        return Err(Error::Invalid(format!(
            "--vault-transit-mount: '{mount}' is not a mount path"
        )));
    }
    let mount = mount.trim_matches('/').to_owned();
    let namespace = match &args.vault_namespace {
        Some(ns) if ns.trim().is_empty() => None,
        Some(ns) if valid_path(ns, true) => Some(ns.trim().to_owned()),
        Some(ns) => {
            return Err(Error::Invalid(format!(
                "--vault-namespace: '{ns}' is not a namespace path"
            )));
        }
        None => prev.and_then(|p| p.namespace.clone()),
    };
    let mut credentials = Credentials::default();
    let auth = match (
        &args.vault_token_file,
        &args.vault_approle_role_id_file,
        &args.vault_approle_secret_id_file,
    ) {
        (Some(t), None, None) => {
            credentials.token = Some(read_secret("--vault-token-file", t)?);
            VaultAuthKind::Token
        }
        (None, Some(r), Some(s)) => {
            credentials.role_id = Some(read_secret("--vault-approle-role-id-file", r)?);
            credentials.secret_id = Some(read_secret("--vault-approle-secret-id-file", s)?);
            VaultAuthKind::Approle
        }
        (None, None, None) => prev.map(|p| p.auth).ok_or_else(|| {
            Error::Invalid(
                "--master-key-provider vault-transit needs --vault-token-file, or \
                 --vault-approle-role-id-file and --vault-approle-secret-id-file"
                    .into(),
            )
        })?,
        _ => {
            return Err(Error::Invalid(
                "pass either --vault-token-file or both --vault-approle-role-id-file and \
                 --vault-approle-secret-id-file"
                    .into(),
            ));
        }
    };
    let ca = match &args.vault_ca_file {
        Some(p) => {
            let pem = std::fs::read(p).map_err(|e| Error::io(p, e))?;
            if !String::from_utf8_lossy(&pem).contains("-----BEGIN CERTIFICATE-----") {
                return Err(Error::Invalid(format!(
                    "--vault-ca-file: {} is not a PEM certificate bundle",
                    p.display()
                )));
            }
            credentials.ca = Some(pem);
            true
        }
        None => prev.is_some_and(|p| p.ca),
    };
    Ok(Resolved {
        target: Some(VaultTransitState {
            address,
            mount,
            key,
            namespace,
            auth,
            ca,
            allow_insecure_http,
        }),
        credentials,
        transition: if installed && prev.is_none() {
            Transition::ToKms
        } else {
            Transition::Unchanged
        },
    })
}

/// The server's environment for the Vault Transit provider (replaces the
/// master key file variable).
#[must_use]
pub fn server_env(v: &VaultTransitState) -> Vec<String> {
    let mut env = vec![
        "KUBEIFY_SECRETS_MASTER_KEY_PROVIDER=vault_transit".to_owned(),
        format!("KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS={}", v.address),
        format!("KUBEIFY_SECRETS_VAULT_TRANSIT_MOUNT={}", v.mount),
        format!("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY={}", v.key),
    ];
    if let Some(ns) = &v.namespace {
        env.push(format!("KUBEIFY_SECRETS_VAULT_TRANSIT_NAMESPACE={ns}"));
    }
    match v.auth {
        VaultAuthKind::Token => env.push(format!(
            "KUBEIFY_SECRETS_VAULT_TRANSIT_TOKEN_FILE={SECRETS_MOUNT}/{TOKEN_FILE}"
        )),
        VaultAuthKind::Approle => {
            env.push(format!(
                "KUBEIFY_SECRETS_VAULT_TRANSIT_ROLE_ID_FILE={SECRETS_MOUNT}/{ROLE_ID_FILE}"
            ));
            env.push(format!(
                "KUBEIFY_SECRETS_VAULT_TRANSIT_SECRET_ID_FILE={SECRETS_MOUNT}/{SECRET_ID_FILE}"
            ));
        }
    }
    if v.ca {
        env.push(format!(
            "KUBEIFY_SECRETS_VAULT_TRANSIT_CA_FILE={SECRETS_MOUNT}/{CA_FILE}"
        ));
    }
    if v.allow_insecure_http {
        env.push("KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP=true".to_owned());
    }
    env
}

/// A TOML basic string.
fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `vault-transit.toml`: the same settings as [`server_env`], as a config
/// file for `kubeify-server --config … admin master-key migrate --to kms`
/// while the running server still uses the key file.
#[must_use]
pub fn migrate_config(v: &VaultTransitState) -> String {
    let mut s =
        String::from("# Written by kubeify install (no secrets).\n[secrets.vault_transit]\n");
    s.push_str(&format!("address = {}\n", toml_str(&v.address)));
    s.push_str(&format!("mount = {}\n", toml_str(&v.mount)));
    s.push_str(&format!("key = {}\n", toml_str(&v.key)));
    if let Some(ns) = &v.namespace {
        s.push_str(&format!("namespace = {}\n", toml_str(ns)));
    }
    match v.auth {
        VaultAuthKind::Token => s.push_str(&format!(
            "token_file = {}\n",
            toml_str(&format!("{SECRETS_MOUNT}/{TOKEN_FILE}"))
        )),
        VaultAuthKind::Approle => {
            s.push_str(&format!(
                "role_id_file = {}\n",
                toml_str(&format!("{SECRETS_MOUNT}/{ROLE_ID_FILE}"))
            ));
            s.push_str(&format!(
                "secret_id_file = {}\n",
                toml_str(&format!("{SECRETS_MOUNT}/{SECRET_ID_FILE}"))
            ));
        }
    }
    if v.ca {
        s.push_str(&format!(
            "ca_file = {}\n",
            toml_str(&format!("{SECRETS_MOUNT}/{CA_FILE}"))
        ));
    }
    if v.allow_insecure_http {
        s.push_str("allow_insecure_http = true\n");
    }
    s
}

fn replace(writer: &FileWriter, path: &Path, body: &[u8]) -> Result<()> {
    // The files are 0400: replace rather than write into them.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(path, e)),
    }
    writer.write(path, body, 0o400, Some((NONROOT_UID, NONROOT_UID)))
}

/// Writes the credentials given on this run and the migration config;
/// checks that the recorded ones exist otherwise.
pub fn write_files(
    writer: &FileWriter,
    layout: &Layout,
    v: &VaultTransitState,
    c: &Credentials,
) -> Result<()> {
    let dir = layout.server_secrets();
    let file = |name: &str| dir.join(name);
    if let Some(t) = &c.token {
        replace(writer, &file(TOKEN_FILE), t.as_bytes())?;
        let _ = std::fs::remove_file(file(ROLE_ID_FILE));
        let _ = std::fs::remove_file(file(SECRET_ID_FILE));
    }
    if let (Some(r), Some(s)) = (&c.role_id, &c.secret_id) {
        replace(writer, &file(ROLE_ID_FILE), r.as_bytes())?;
        replace(writer, &file(SECRET_ID_FILE), s.as_bytes())?;
        let _ = std::fs::remove_file(file(TOKEN_FILE));
    }
    if let Some(pem) = &c.ca {
        replace(writer, &file(CA_FILE), pem)?;
    }
    let needed: Vec<&str> = match v.auth {
        VaultAuthKind::Token => vec![TOKEN_FILE],
        VaultAuthKind::Approle => vec![ROLE_ID_FILE, SECRET_ID_FILE],
    }
    .into_iter()
    .chain(v.ca.then_some(CA_FILE))
    .collect();
    for name in needed {
        if !file(name).exists() {
            return Err(Error::Conflict(format!(
                "the Vault credential {} is missing; pass the --vault-* credential flags again",
                file(name).display()
            )));
        }
    }
    replace(
        writer,
        &file(MIGRATE_CONFIG_FILE),
        migrate_config(v).as_bytes(),
    )
}

/// Removes the Vault files (after switching back to the key file).
pub fn remove_files(layout: &Layout) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    for name in ALL_FILES {
        let p = layout.server_secrets().join(name);
        if std::fs::remove_file(&p).is_ok() {
            removed.push(p);
        }
    }
    removed
}

/// `kubeify-server … admin master-key migrate --to kms` with the Vault
/// settings of [`migrate_config`] (inside the running server container).
#[must_use]
pub fn migrate_to_kms_argv() -> Vec<String> {
    [
        crate::commands::admin::SERVER_BIN,
        "--config",
        &format!("{SECRETS_MOUNT}/{MIGRATE_CONFIG_FILE}"),
        "admin",
        "master-key",
        "migrate",
        "--to",
        "kms",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// `admin master-key migrate --to file` (prints the key as JSON).
#[must_use]
pub fn migrate_to_file_argv() -> Vec<String> {
    [
        crate::commands::admin::SERVER_BIN,
        "admin",
        "master-key",
        "migrate",
        "--to",
        "file",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// `admin master-key forget-kms`.
#[must_use]
pub fn forget_kms_argv() -> Vec<String> {
    [
        crate::commands::admin::SERVER_BIN,
        "admin",
        "master-key",
        "forget-kms",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The master key plan for this run. `file_plan` is the key-file rule
/// (`secrets::plan_master_key`).
pub fn plan(
    kms: bool,
    transition: Transition,
    file_plan: impl FnOnce() -> Result<MasterKeyPlan>,
) -> Result<MasterKeyPlan> {
    match (kms, transition) {
        (true, Transition::ToKms) => match file_plan()? {
            MasterKeyPlan::Keep => Ok(MasterKeyPlan::ToKms),
            _ => Err(Error::Conflict(
                "there is no secrets master key file to move to Vault Transit; install with \
                 the file provider first"
                    .into(),
            )),
        },
        (true, _) => Ok(MasterKeyPlan::External),
        (false, Transition::ToFile) => Ok(MasterKeyPlan::FromKms),
        (false, _) => file_plan(),
    }
}

/// `transit/kubeify at https://vault:8200`.
#[must_use]
pub fn describe(v: Option<&VaultTransitState>) -> String {
    v.map_or_else(String::new, |v| {
        format!("key {}/{} at {}", v.mount, v.key, v.address)
    })
}

/// The ID `kubeify-server` gives a master key (`mk-` + 16 hex characters
/// of a domain-separated SHA-256): compares keys without revealing them.
#[must_use]
pub fn master_key_id(key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"kubeify/master-key-id/v1\0");
    h.update(key);
    let digest = h.finalize();
    format!("mk-{}", hex::encode(&digest[..8]))
}

/// Step 6, before the server is replaced: moves the master key inside the
/// running server (which still uses it). `ToKms` stores the Vault-wrapped
/// key in the database; `FromKms` writes the key file from the server.
pub async fn migrate_before_rollout(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    prefix: &str,
    plan: Option<MasterKeyPlan>,
) -> Result<()> {
    match plan {
        Some(MasterKeyPlan::ToKms) => {
            let out: MigrateOutput = run_json(docker, prefix, &migrate_to_kms_argv())
                .await
                .map_err(|e| {
                    Error::Conflict(format!(
                        "moving the secrets master key to Vault Transit failed; nothing changed \
                         and the server keeps using its key file: {e}"
                    ))
                })?;
            ui::detail(&format!(
                "master key {} wrapped by Vault Transit key {} ({} data keys checked)",
                out.master_key_id, out.kms_key, out.data_keys
            ));
        }
        Some(MasterKeyPlan::FromKms) => {
            let out: MigrateOutput = run_json(docker, prefix, &migrate_to_file_argv())
                .await
                .map_err(|e| {
                    Error::Conflict(format!(
                        "moving the secrets master key back from Vault Transit failed; nothing \
                         changed and the server keeps using Vault: {e}"
                    ))
                })?;
            let body = out.master_key.as_ref().ok_or_else(|| {
                Error::Invalid("kubeify-server did not return the master key".into())
            })?;
            let raw = Zeroizing::new(
                crate::secrets::parse_master_key(body.as_bytes())
                    .map_err(|e| Error::Invalid(format!("the returned master key is {e}")))?,
            );
            if master_key_id(raw.as_ref()) != out.master_key_id {
                return Err(Error::Invalid(
                    "the returned master key does not match its ID".into(),
                ));
            }
            crate::secrets::write_master_key(writer, layout, &raw)?;
            ui::detail(&format!(
                "wrote master key {} to {} ({} data keys checked)",
                out.master_key_id,
                crate::secrets::master_key_path(layout).display(),
                out.data_keys
            ));
        }
        _ => {}
    }
    Ok(())
}

#[derive(Deserialize)]
struct StatusOutput {
    master_key_id: Option<String>,
    provider: String,
}

/// After the server answered with the new provider: drop the other
/// provider's copy. Vault: the key file, once the server confirms it holds
/// the same key. File: the stored wrapping (`forget-kms`, which checks the
/// key itself) and the Vault credentials. Best effort: problems are
/// warnings, and the next run tries again.
pub async fn cleanup_after_rollout(
    docker: &dyn DockerApi,
    layout: &Layout,
    prefix: &str,
    kms: bool,
) {
    let key_file = crate::secrets::master_key_path(layout);
    if kms {
        let Ok(Some(bytes)) = crate::host::read_optional(&key_file) else {
            return;
        };
        let local = crate::secrets::parse_master_key(&bytes)
            .ok()
            .map(|k| master_key_id(&Zeroizing::new(k)[..]));
        let status: Result<StatusOutput> = run_json(docker, prefix, &status_argv()).await;
        match (local, status) {
            (Some(l), Ok(s))
                if s.provider == "vault_transit" && s.master_key_id.as_ref() == Some(&l) =>
            {
                match std::fs::remove_file(&key_file) {
                    Ok(()) => ui::detail(&format!(
                        "deleted {} (the server unwraps the master key with Vault)",
                        key_file.display()
                    )),
                    Err(e) => ui::warn(&format!("could not delete {}: {e}", key_file.display())),
                }
            }
            (_, Err(e)) => ui::warn(&format!(
                "kept {}: could not confirm the server's master key: {e}",
                key_file.display()
            )),
            _ => ui::warn(&format!(
                "kept {}: it is not the master key the server unwrapped with Vault (move it \
                 away once you no longer need it)",
                key_file.display()
            )),
        }
        return;
    }
    let any = ALL_FILES
        .iter()
        .any(|f| layout.server_secrets().join(f).exists());
    if !any {
        return;
    }
    match run_json::<serde_json::Value>(docker, prefix, &forget_kms_argv()).await {
        Ok(_) => {
            for p in remove_files(layout) {
                ui::detail(&format!("deleted {}", p.display()));
            }
        }
        Err(e) => ui::warn(&format!(
            "kept the Vault credentials: could not delete the Vault-wrapped master key copy \
             (`kubeify-server admin master-key forget-kms`): {e}"
        )),
    }
}

/// `admin master-key status`.
#[must_use]
pub fn status_argv() -> Vec<String> {
    [
        crate::commands::admin::SERVER_BIN,
        "admin",
        "master-key",
        "status",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// `migrate` output (the fields the installer uses).
#[derive(Deserialize)]
pub struct MigrateOutput {
    /// The master key ID.
    pub master_key_id: String,
    /// `<mount>/<key>`.
    pub kms_key: String,
    /// Data keys checked.
    pub data_keys: u64,
    /// `--to file`: the key file body (base64).
    #[serde(default, deserialize_with = "secret_string")]
    pub master_key: Option<Zeroizing<String>>,
}

fn secret_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|o| o.map(Zeroizing::new))
}

impl std::fmt::Debug for MigrateOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrateOutput")
            .field("master_key_id", &self.master_key_id)
            .field("kms_key", &self.kms_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::KmsArgs;

    fn args() -> KmsArgs {
        KmsArgs::default()
    }

    fn write(dir: &tempfile::TempDir, name: &str, body: &str) -> PathBuf {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn file_by_default_and_vault_flags_need_the_provider() {
        let r = resolve(&args(), false, None).unwrap();
        assert!(r.target.is_none());
        assert_eq!(r.transition, Transition::Unchanged);
        let mut a = args();
        a.vault_addr = Some("https://vault:8200".into());
        assert!(resolve(&a, false, None).is_err());
    }

    #[test]
    fn vault_transit_with_token_then_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args();
        a.master_key_provider = Some(MasterKeyProviderArg::VaultTransit);
        a.vault_addr = Some("https://vault.internal:8200/".into());
        a.vault_transit_key = Some("kubeify".into());
        a.vault_token_file = Some(write(&dir, "t", "s.token\n"));
        let r = resolve(&a, false, None).unwrap();
        let v = r.target.clone().unwrap();
        assert_eq!(v.address, "https://vault.internal:8200");
        assert_eq!(
            (v.mount.as_str(), v.auth),
            ("transit", VaultAuthKind::Token)
        );
        assert_eq!(r.transition, Transition::Unchanged, "first install");
        assert!(!format!("{r:?}").contains("s.token"));
        let env = server_env(&v);
        assert!(env.contains(&"KUBEIFY_SECRETS_MASTER_KEY_PROVIDER=vault_transit".to_owned()));
        assert!(env.contains(&format!(
            "KUBEIFY_SECRETS_VAULT_TRANSIT_TOKEN_FILE={SECRETS_MOUNT}/{TOKEN_FILE}"
        )));
        let toml_text = migrate_config(&v);
        assert!(toml_text.contains("address = \"https://vault.internal:8200\""));
        assert!(toml_text.contains("token_file = \"/run/secrets/kubeify/vault-token\""));
        assert_eq!(toml_str("a\"b\\c"), "\"a\\\"b\\\\c\"");

        // Remembered on a repair without flags; file → Vault is a migration.
        let r = resolve(&args(), true, Some(&v)).unwrap();
        assert_eq!(r.target.as_ref(), Some(&v));
        assert_eq!(r.transition, Transition::Unchanged);
        assert_eq!(
            resolve(&a, true, None).unwrap().transition,
            Transition::ToKms
        );
        // And back.
        let mut back = args();
        back.master_key_provider = Some(MasterKeyProviderArg::File);
        let r = resolve(&back, true, Some(&v)).unwrap();
        assert_eq!((r.target, r.transition), (None, Transition::ToFile));
    }

    #[test]
    fn approle_ca_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args();
        a.master_key_provider = Some(MasterKeyProviderArg::VaultTransit);
        a.vault_addr = Some("https://10.0.0.5:8200".into());
        a.vault_transit_key = Some("kubeify".into());
        a.vault_transit_mount = Some("/kms/transit/".into());
        a.vault_namespace = Some("team-a".into());
        a.vault_approle_role_id_file = Some(write(&dir, "r", "role"));
        a.vault_approle_secret_id_file = Some(write(&dir, "s", "secret"));
        a.vault_ca_file = Some(write(
            &dir,
            "ca.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ));
        let v = resolve(&a, false, None).unwrap().target.unwrap();
        assert_eq!(v.mount, "kms/transit");
        assert!(v.ca);
        let env = server_env(&v).join(" ");
        assert!(env.contains("ROLE_ID_FILE") && env.contains("CA_FILE") && env.contains("team-a"));

        let mut bad = a.clone();
        bad.vault_token_file = Some(write(&dir, "t", "tok"));
        assert!(resolve(&bad, false, None).is_err(), "token and AppRole");
        let mut bad = a.clone();
        bad.vault_transit_key = Some("../sys".into());
        assert!(resolve(&bad, false, None).is_err());
        let mut bad = a.clone();
        bad.vault_addr = Some("https://user:pw@vault".into());
        assert!(resolve(&bad, false, None).is_err());
        let mut bad = a.clone();
        bad.vault_ca_file = Some(write(&dir, "x", "nope"));
        assert!(resolve(&bad, false, None).is_err());
        let mut bad = a;
        bad.vault_approle_secret_id_file = Some(write(&dir, "e", "\n"));
        assert!(resolve(&bad, false, None).is_err(), "empty secret ID");
    }

    #[test]
    fn plain_http_vault_needs_the_development_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args();
        a.master_key_provider = Some(MasterKeyProviderArg::VaultTransit);
        a.vault_addr = Some("http://openbao:8200".into());
        a.vault_transit_key = Some("kubeify".into());
        a.vault_token_file = Some(write(&dir, "t", "tok"));
        let err = resolve(&a, false, None).unwrap_err().to_string();
        assert!(err.contains("--vault-allow-insecure-http"), "{err}");

        a.vault_allow_insecure_http = true;
        let v = resolve(&a, false, None).unwrap().target.unwrap();
        assert!(v.allow_insecure_http);
        assert!(
            server_env(&v)
                .contains(&"KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP=true".to_owned())
        );
        assert!(migrate_config(&v).contains("allow_insecure_http = true"));
        // Remembered on a repair without flags.
        let r = resolve(&args(), true, Some(&v)).unwrap();
        assert!(r.target.unwrap().allow_insecure_http);
        // Dropped once the address is https.
        let mut tls = args();
        tls.vault_addr = Some("https://openbao:8200".into());
        tls.master_key_provider = Some(MasterKeyProviderArg::VaultTransit);
        let t = resolve(&tls, true, Some(&v)).unwrap().target.unwrap();
        assert!(!t.allow_insecure_http);
        assert!(!server_env(&t).join(" ").contains("ALLOW_INSECURE_HTTP"));
        assert!(!migrate_config(&t).contains("allow_insecure_http"));
        // Not recorded in the state file when off.
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("allow_insecure_http"), "{json}");
        // The flag alone (file provider) is refused like the other --vault-* flags.
        let mut only = args();
        only.vault_allow_insecure_http = true;
        assert!(resolve(&only, false, None).is_err());
    }

    #[test]
    fn credential_files_are_written_and_checked() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let writer = FileWriter {
            ownership: crate::host::Ownership::Relaxed,
        };
        writer.ensure_dir(&layout.server_secrets(), None).unwrap();
        let v = VaultTransitState {
            address: "https://vault:8200".into(),
            mount: "transit".into(),
            key: "kubeify".into(),
            namespace: None,
            auth: VaultAuthKind::Token,
            ca: false,
            allow_insecure_http: false,
        };
        // Recorded but missing.
        assert!(write_files(&writer, &layout, &v, &Credentials::default()).is_err());
        let c = Credentials {
            token: Some(Zeroizing::new("s.abc".into())),
            ..Credentials::default()
        };
        write_files(&writer, &layout, &v, &c).unwrap();
        let p = layout.server_secrets().join(TOKEN_FILE);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "s.abc");
        // Rewritten (0400) on the next run.
        write_files(&writer, &layout, &v, &c).unwrap();
        write_files(&writer, &layout, &v, &Credentials::default()).unwrap();
        assert_eq!(remove_files(&layout).len(), 2);
    }

    const SERVER_ID_OF_ONES: &str = "mk-de78406f1e60a60c";

    #[test]
    fn master_key_ids_match_the_server() {
        // `kubeify_server::secrets::master_key_id(&[1; 32])`.
        assert_eq!(master_key_id(&[1_u8; 32]), SERVER_ID_OF_ONES);
    }

    #[test]
    fn plans() {
        let keep = || Ok(MasterKeyPlan::Keep);
        let create = || Ok(MasterKeyPlan::Create);
        assert_eq!(
            plan(true, Transition::Unchanged, keep).unwrap(),
            MasterKeyPlan::External
        );
        assert_eq!(
            plan(true, Transition::ToKms, keep).unwrap(),
            MasterKeyPlan::ToKms
        );
        assert!(plan(true, Transition::ToKms, create).is_err());
        assert_eq!(
            plan(false, Transition::ToFile, keep).unwrap(),
            MasterKeyPlan::FromKms
        );
        assert_eq!(
            plan(false, Transition::Unchanged, create).unwrap(),
            MasterKeyPlan::Create
        );
    }

    fn docker(stdout: &str, exit_code: i64) -> crate::reconcile::tests::FakeDocker {
        use crate::docker::{ContainerInfo, ExecOutput, Health, RunState};
        let d = crate::reconcile::tests::FakeDocker::default();
        {
            let mut s = d.0.lock().unwrap();
            s.containers.insert(
                "kubeify-server".into(),
                ContainerInfo {
                    name: "kubeify-server".into(),
                    image: "img".into(),
                    labels: std::collections::BTreeMap::new(),
                    state: RunState::Running,
                    health: Health::Healthy,
                },
            );
            s.exec_reply = Some(ExecOutput {
                exit_code,
                stdout: stdout.into(),
                stderr: if exit_code == 0 {
                    String::new()
                } else {
                    "Vault/OpenBao denied decrypt (403)".into()
                },
            });
        }
        d
    }

    fn writer() -> FileWriter {
        FileWriter {
            ownership: crate::host::Ownership::Relaxed,
        }
    }

    #[tokio::test]
    async fn to_kms_runs_in_the_running_server_with_the_vault_config() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let d = docker(
            r#"{"master_key_id":"mk-1","kms_key":"transit/kubeify","data_keys":4}"#,
            0,
        );
        migrate_before_rollout(
            &d,
            &writer(),
            &layout,
            "kubeify",
            Some(MasterKeyPlan::ToKms),
        )
        .await
        .unwrap();
        assert_eq!(
            d.calls(),
            [
                "exec kubeify-server /usr/local/bin/kubeify-server --config \
              /run/secrets/kubeify/vault-transit.toml admin master-key migrate --to kms"
            ]
        );
        // A failure leaves everything as it was and says so.
        let d = docker("", 1);
        let e = migrate_before_rollout(
            &d,
            &writer(),
            &layout,
            "kubeify",
            Some(MasterKeyPlan::ToKms),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("keeps using its key file") && e.contains("denied"),
            "{e}"
        );
        // Other plans do nothing.
        let d = docker("", 0);
        migrate_before_rollout(&d, &writer(), &layout, "kubeify", Some(MasterKeyPlan::Keep))
            .await
            .unwrap();
        assert!(d.calls().is_empty());
    }

    #[tokio::test]
    async fn from_kms_writes_the_checked_key_file() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let key = [1_u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        let d = docker(
            &format!(
                r#"{{"master_key_id":"{SERVER_ID_OF_ONES}","kms_key":"transit/k","data_keys":1,"master_key":"{b64}"}}"#
            ),
            0,
        );
        migrate_before_rollout(
            &d,
            &writer(),
            &layout,
            "kubeify",
            Some(MasterKeyPlan::FromKms),
        )
        .await
        .unwrap();
        let written = std::fs::read(crate::secrets::master_key_path(&layout)).unwrap();
        assert_eq!(crate::secrets::parse_master_key(&written).unwrap(), key);
        // A key that does not match its ID is refused (nothing written).
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let d = docker(
            &format!(
                r#"{{"master_key_id":"mk-0000000000000000","kms_key":"t/k","data_keys":1,"master_key":"{b64}"}}"#
            ),
            0,
        );
        assert!(
            migrate_before_rollout(
                &d,
                &writer(),
                &layout,
                "kubeify",
                Some(MasterKeyPlan::FromKms)
            )
            .await
            .is_err()
        );
        assert!(!crate::secrets::master_key_path(&layout).exists());
    }

    #[tokio::test]
    async fn cleanup_deletes_the_key_file_only_when_the_server_holds_that_key() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let path = crate::secrets::master_key_path(&layout);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
        )
        .unwrap();
        // Another key: kept.
        let d = docker(
            r#"{"provider":"vault_transit","master_key_id":"mk-0000000000000000"}"#,
            0,
        );
        cleanup_after_rollout(&d, &layout, "kubeify", true).await;
        assert!(path.exists());
        // The same key: deleted.
        let d = docker(
            &format!(r#"{{"provider":"vault_transit","master_key_id":"{SERVER_ID_OF_ONES}"}}"#),
            0,
        );
        cleanup_after_rollout(&d, &layout, "kubeify", true).await;
        assert!(!path.exists());
        // Back on a key file: forget-kms, then the Vault files go.
        let w = writer();
        w.ensure_dir(&layout.server_secrets(), None).unwrap();
        std::fs::write(layout.server_secrets().join(TOKEN_FILE), "s.t").unwrap();
        std::fs::write(layout.server_secrets().join(MIGRATE_CONFIG_FILE), "x").unwrap();
        let d = docker(r#"{"deleted":true}"#, 0);
        cleanup_after_rollout(&d, &layout, "kubeify", false).await;
        assert_eq!(
            d.calls(),
            ["exec kubeify-server /usr/local/bin/kubeify-server admin master-key forget-kms"]
        );
        assert!(!layout.server_secrets().join(TOKEN_FILE).exists());
        // Nothing to clean: no command.
        let d = docker("{}", 0);
        cleanup_after_rollout(&d, &layout, "kubeify", false).await;
        assert!(d.calls().is_empty());
    }

    #[test]
    fn migrate_output_hides_the_key() {
        let o: MigrateOutput = serde_json::from_str(
            r#"{"master_key_id":"mk-1","kms_key":"transit/k","data_keys":3,"master_key":"QUJD"}"#,
        )
        .unwrap();
        assert!(!format!("{o:?}").contains("QUJD"));
        assert_eq!(o.master_key.as_deref().map(String::as_str), Some("QUJD"));
    }
}
