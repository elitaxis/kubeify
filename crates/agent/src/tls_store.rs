//! TLS certificates on the host (Phase 5, D12): the control plane issues
//! certificates and sends each Traefik its complete set with
//! `ApplyCertificates`; this module writes them where that Traefik reads
//! them.
//!
//! ```text
//!   Edge target (kubeify-edge, no bind mounts)
//!     host state  <state>/edge/certs/            0700 root
//!                   <name>.crt  <name>.key       0400
//!                   state.json                   revision + names
//!     container   /etc/kubeify-edge/certs/<name>.{crt,key}   0400 (archive upload)
//!                 /etc/kubeify-edge/dynamic/kubeify-tls.yml  (staged, renamed)
//!
//!   ControlPlane target (the installer's Traefik, config dir bind-mounted)
//!     <cfg>/certs/managed/<name>.{crt,key}   0400 uid 65532 (0700 dir)
//!     <cfg>/dynamic/kubeify-certs.yml        0600 uid 65532 (renamed into place)
//!     <cfg> = the host directory mounted at /etc/traefik (default /etc/kubeify/traefik)
//! ```
//!
//! - **Full state, by revision**: every command carries the whole set; an
//!   older revision than the stored one changes nothing. Files no longer in
//!   the set are removed after the new dynamic file is in place.
//! - **Atomic for Traefik**: names carry the certificate's fingerprint, so
//!   a renewal writes new files and then swaps the dynamic file (which
//!   Traefik watches); the old files go afterwards. Traefik never reads a
//!   half-written key or a dynamic file pointing at missing files.
//! - The edge has no bind mount (it is recreated when published ports
//!   change), so whoever (re)creates `kubeify-edge` calls
//!   [`install_into_edge`] to put the host state back into it.
//! - Private keys never leave these files: not logged, not in command
//!   output (only names, the revision and whether Traefik was reachable).

use std::path::{Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::docker::{RuntimeError, exec};

/// Certificate directory inside `kubeify-edge`.
pub const EDGE_CERT_DIR: &str = "/etc/kubeify-edge/certs";
/// The edge's dynamic TLS file (in its watched directory).
pub const EDGE_TLS_FILE: &str = "kubeify-tls.yml";
/// The control-plane Traefik's dynamic TLS file.
pub const CP_TLS_FILE: &str = "kubeify-certs.yml";
/// Where the installer mounts the control-plane Traefik's config.
pub const CP_CONTAINER_CONFIG_DIR: &str = "/etc/traefik";
/// The installer's default host directory for it.
pub const CP_DEFAULT_CONFIG_DIR: &str = "/etc/kubeify/traefik";
/// uid/gid the control-plane Traefik runs as (distroless `nonroot`).
pub const CP_TRAEFIK_UID: u32 = 65532;
/// Most certificates in one set.
pub const MAX_CERTIFICATES: usize = 2000;
/// Largest chain or key accepted.
pub const MAX_PEM_BYTES: usize = 64 * 1024;

const STATE_FILE: &str = "state.json";

fn err(code: &'static str, message: impl Into<String>) -> RuntimeError {
    RuntimeError::new(code, message)
}

fn io(context: &str) -> impl Fn(std::io::Error) -> RuntimeError + '_ {
    move |e| err("tls_store_failed", format!("{context}: {e}"))
}

/// What is installed (no key material).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreState {
    /// Applied revision.
    pub revision: u64,
    /// Installed names.
    pub names: Vec<String>,
    /// What the certificates browsers trust serve (absent in a state
    /// written by an older agent).
    #[serde(default)]
    pub trusted: Vec<TrustedNames>,
    /// The revision last installed in the edge container. The page for
    /// unknown names trusts `trusted` only once it is there.
    #[serde(default)]
    pub installed: u64,
}

/// The host names of one certificate browsers trust, until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedNames {
    /// Host names (possibly `*.base`).
    pub names: Vec<String>,
    /// Expiry (Unix seconds).
    pub not_after: i64,
}

impl StoreState {
    /// Whether HTTPS for `host` is served with a certificate browsers trust
    /// at `now` (Unix seconds).
    #[must_use]
    pub fn trusts(&self, host: &str, now: i64) -> bool {
        self.trusted
            .iter()
            .filter(|_| self.installed == self.revision)
            .filter(|t| t.not_after > now)
            .flat_map(|t| &t.names)
            .any(|n| match n.strip_prefix("*.") {
                Some(base) => host
                    .split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == base),
                None => n == host,
            })
    }
}

fn trusted_names(cmd: &pb::ApplyCertificates) -> Vec<TrustedNames> {
    cmd.certificates
        .iter()
        .filter(|c| c.browser_trusted)
        .filter_map(|c| {
            Some(TrustedNames {
                names: c.domains.iter().map(|d| d.to_ascii_lowercase()).collect(),
                not_after: c.not_after.as_ref()?.seconds,
            })
        })
        .collect()
}

/// Host directory of the edge's certificates.
#[must_use]
pub fn edge_host_dir(edge_dir: &Path) -> PathBuf {
    edge_dir.join("certs")
}

/// A file stem is safe: lowercase hex, digits and `-`, bounded.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    (1..=80).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
        && !name.starts_with('-')
}

fn validate(cmd: &pb::ApplyCertificates) -> Result<(), RuntimeError> {
    if cmd.certificates.len() > MAX_CERTIFICATES {
        return Err(err("invalid_command", "too many certificates"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for c in &cmd.certificates {
        if !valid_name(&c.name) || !seen.insert(c.name.as_str()) {
            return Err(err("invalid_command", "invalid certificate name"));
        }
        if c.chain_pem.is_empty()
            || c.key_pem.is_empty()
            || c.chain_pem.len() > MAX_PEM_BYTES
            || c.key_pem.len() > MAX_PEM_BYTES
            || !c.chain_pem.starts_with(b"-----BEGIN ")
            || !c.key_pem.starts_with(b"-----BEGIN ")
        {
            return Err(err(
                "invalid_command",
                format!("certificate {} is not PEM", c.name),
            ));
        }
    }
    Ok(())
}

/// The dynamic TLS configuration for `names`, with files under `dir`
/// (as Traefik sees it). JSON is valid YAML.
#[must_use]
pub fn tls_config(dir: &str, names: &[String]) -> String {
    if names.is_empty() {
        return "{}\n".to_owned();
    }
    let certs: Vec<_> = names
        .iter()
        .map(|n| json!({"certFile": format!("{dir}/{n}.crt"), "keyFile": format!("{dir}/{n}.key")}))
        .collect();
    let mut s = json!({"tls": {"certificates": certs}}).to_string();
    s.push('\n');
    s
}

fn read_state(dir: &Path) -> StoreState {
    std::fs::read(dir.join(STATE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// The stored state of the edge's certificates.
#[must_use]
pub fn edge_state(edge_dir: &Path) -> StoreState {
    read_state(&edge_host_dir(edge_dir))
}

fn ensure_dir(dir: &Path, owner: Option<u32>) -> Result<(), RuntimeError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io("creating the certificate directory"))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(io("certificate directory permissions"))?;
    if let Some(uid) = owner {
        chown(dir, uid)?;
    }
    Ok(())
}

fn chown(path: &Path, uid: u32) -> Result<(), RuntimeError> {
    match std::os::unix::fs::chown(path, Some(uid), Some(uid)) {
        Ok(()) => Ok(()),
        // Tests run unprivileged: ownership is best effort there, the
        // modes still apply.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            tracing::debug!(path = %path.display(), "cannot chown (not root)");
            Ok(())
        }
        Err(e) => Err(err("tls_store_failed", format!("chown: {e}"))),
    }
}

/// Writes `data` to `path` atomically with `mode` (and owner).
fn write_file(path: &Path, data: &[u8], mode: u32, owner: Option<u32>) -> Result<(), RuntimeError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(err("tls_store_failed", "bad file name"));
    };
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io("writing a certificate file"))?;
    f.write_all(data)
        .map_err(io("writing a certificate file"))?;
    f.sync_all().map_err(io("writing a certificate file"))?;
    drop(f);
    if let Some(uid) = owner {
        chown(&tmp, uid)?;
    }
    std::fs::rename(&tmp, path).map_err(io("installing a certificate file"))
}

/// Writes the set into `dir` (files, then state). Returns the names.
fn write_set(
    dir: &Path,
    cmd: &pb::ApplyCertificates,
    owner: Option<u32>,
) -> Result<Vec<String>, RuntimeError> {
    ensure_dir(dir, owner)?;
    let mut names = Vec::with_capacity(cmd.certificates.len());
    for c in &cmd.certificates {
        let crt = dir.join(format!("{}.crt", c.name));
        let key = dir.join(format!("{}.key", c.name));
        // Same name = same fingerprint: unchanged files stay as they are.
        if std::fs::read(&crt).ok().as_deref() != Some(c.chain_pem.as_slice()) {
            write_file(&crt, &c.chain_pem, 0o400, owner)?;
        }
        if std::fs::read(&key).ok().as_deref() != Some(c.key_pem.as_slice()) {
            write_file(&key, &c.key_pem, 0o400, owner)?;
        }
        names.push(c.name.clone());
    }
    names.sort();
    Ok(names)
}

fn save_state(dir: &Path, state: &StoreState, owner: Option<u32>) -> Result<(), RuntimeError> {
    let bytes = serde_json::to_vec(state).map_err(|e| err("tls_store_failed", e.to_string()))?;
    write_file(&dir.join(STATE_FILE), &bytes, 0o600, owner)
}

/// Removes `.crt`/`.key` files in `dir` that are not in `keep`.
fn prune(dir: &Path, keep: &[String]) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let stem = name
            .strip_suffix(".crt")
            .or_else(|| name.strip_suffix(".key"));
        if let Some(stem) = stem
            && !keep.iter().any(|k| k == stem)
        {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

// ------------------------------------------------------------------- edge

/// Applies a set to the edge: host state first, then the running (or
/// created) edge container if there is one.
pub async fn apply_edge(
    docker: Option<&Docker>,
    edge_dir: &Path,
    cmd: &pb::ApplyCertificates,
) -> Result<pb::CertificatesApplied, RuntimeError> {
    validate(cmd)?;
    let dir = edge_host_dir(edge_dir);
    let current = read_state(&dir);
    if cmd.revision < current.revision {
        let installed = match docker {
            Some(d) => install_into_container(d, naming::EDGE_CONTAINER, &dir).await?,
            None => false,
        };
        return Ok(applied(
            pb::TlsTarget::Edge,
            current.revision,
            current.names,
            installed,
        ));
    }
    let names = write_set(&dir, cmd, None)?;
    let state = StoreState {
        revision: cmd.revision,
        names: names.clone(),
        trusted: trusted_names(cmd),
        installed: 0,
    };
    save_state(&dir, &state, None)?;
    let installed = match docker {
        Some(d) => install_into_container(d, naming::EDGE_CONTAINER, &dir).await?,
        None => false,
    };
    prune(&dir, &names);
    Ok(applied(pb::TlsTarget::Edge, cmd.revision, names, installed))
}

fn applied(
    target: pb::TlsTarget,
    revision: u64,
    names: Vec<String>,
    installed: bool,
) -> pb::CertificatesApplied {
    pb::CertificatesApplied {
        target: target.into(),
        revision,
        names,
        installed,
    }
}

/// Installs the stored edge certificates into `kubeify-edge` (created or
/// running). Call after every (re)creation of the edge. Without an edge
/// container it does nothing (`Ok(false)`).
pub async fn install_into_edge(docker: &Docker, edge_dir: &Path) -> Result<bool, RuntimeError> {
    install_into_container(docker, naming::EDGE_CONTAINER, &edge_host_dir(edge_dir)).await
}

/// Installs the certificates stored in `host_dir` into a Traefik container
/// that reads `/etc/kubeify-edge/dynamic` (`kubeify-edge`, or a test
/// container). Returns `Ok(false)` when the container does not exist.
pub async fn install_into_container(
    docker: &Docker,
    container: &str,
    host_dir: &Path,
) -> Result<bool, RuntimeError> {
    let inspect = match docker
        .inspect_container(
            container,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
    {
        Ok(c) => c,
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => return Ok(false),
        Err(e) => {
            return Err(RuntimeError::docker(
                "edge_failed",
                "Checking the web router",
                &e,
            ));
        }
    };
    let running = inspect.state.and_then(|s| s.running) == Some(true);
    let state = read_state(host_dir);
    let mut entries: Vec<(String, Vec<u8>, u32)> = Vec::new();
    for n in &state.names {
        if !valid_name(n) {
            continue;
        }
        for ext in ["crt", "key"] {
            let data = std::fs::read(host_dir.join(format!("{n}.{ext}")))
                .map_err(io("reading a stored certificate"))?;
            entries.push((format!("{EDGE_CERT_DIR}/{n}.{ext}"), data, 0o400));
        }
    }
    let config = tls_config(EDGE_CERT_DIR, &state.names).into_bytes();
    let dynamic_dir = crate::docker::edge::DYNAMIC_DIR;
    let staging_dir = crate::docker::edge::STAGING_DIR;
    let target_dir = if running { staging_dir } else { dynamic_dir };
    entries.push((format!("{target_dir}/{EDGE_TLS_FILE}"), config, 0o644));
    docker
        .upload_to_container(
            container,
            Some(bollard::query_parameters::UploadToContainerOptions {
                path: "/".to_owned(),
                ..Default::default()
            }),
            bollard::body_full(crate::docker::edge::tar(&entries).into()),
        )
        .await
        .map_err(|e| RuntimeError::docker("edge_failed", "installing certificates", &e))?;
    if !running {
        mark_installed(host_dir, state);
        return Ok(true);
    }
    // Swap the dynamic file in, then drop files no longer listed.
    let mut script = format!(
        "mkdir -p {EDGE_CERT_DIR} && mv -f {staging_dir}/{EDGE_TLS_FILE} {dynamic_dir}/{EDGE_TLS_FILE} && cd {EDGE_CERT_DIR} && for f in *.crt *.key; do [ -e \"$f\" ] || continue; case \"${{f%.*}}\" in"
    );
    for n in &state.names {
        if valid_name(n) {
            script.push(' ');
            script.push_str(n);
            script.push_str(") ;;");
        }
    }
    script.push_str(" *) rm -f \"$f\" ;; esac; done");
    let out = exec(
        docker,
        container,
        vec!["sh".into(), "-c".into(), script],
        Duration::from_secs(15),
    )
    .await?;
    if out.exit_code != 0 {
        return Err(err(
            "edge_failed",
            format!("installing certificates: {}", out.output.trim()),
        ));
    }
    mark_installed(host_dir, state);
    Ok(true)
}

/// Records that `state`'s set is in the edge container.
fn mark_installed(host_dir: &Path, mut state: StoreState) {
    if state.installed == state.revision || read_state(host_dir) != state {
        return;
    }
    state.installed = state.revision;
    if let Err(e) = save_state(host_dir, &state, None) {
        tracing::warn!(error = %e.message, "cannot record the installed certificates");
    }
}

/// Forgets the applied revisions (keeps the installed files) of the
/// edge's and, when `cp_config_dir` is given, the control-plane Traefik's
/// certificate sets. Run on (re-)enrollment: a server removed and joined
/// again starts its revisions over, and an older stored revision would make
/// the agent ignore every new set.
pub fn reset_revisions(edge_dir: &Path, cp_config_dir: Option<&Path>) {
    let cp = cp_config_dir.map(|d| (d.join("certs").join("managed"), Some(CP_TRAEFIK_UID)));
    for (dir, owner) in std::iter::once((edge_host_dir(edge_dir), None)).chain(cp) {
        if !dir.join(STATE_FILE).exists() {
            continue;
        }
        let mut st = read_state(&dir);
        if st.revision == 0 {
            continue;
        }
        st.revision = 0;
        if let Err(e) = save_state(&dir, &st, owner) {
            tracing::warn!(dir = %dir.display(), error = %e.message, "cannot reset the certificate revision");
        }
    }
}

// ---------------------------------------------------------- control plane

/// Finds the host directory mounted at `/etc/traefik` in the installer's
/// Traefik (labels `dev.kubeify.managed=true`, `dev.kubeify.component=traefik`),
/// else the installer's default if it exists.
pub async fn control_plane_config_dir(docker: Option<&Docker>) -> Option<PathBuf> {
    if let Some(d) = docker {
        let filters = std::collections::HashMap::from([(
            "label".to_owned(),
            vec![
                "dev.kubeify.managed=true".to_owned(),
                "dev.kubeify.component=traefik".to_owned(),
            ],
        )]);
        if let Ok(list) = d
            .list_containers(Some(bollard::query_parameters::ListContainersOptions {
                all: true,
                filters: Some(filters),
                ..Default::default()
            }))
            .await
        {
            for c in list {
                for m in c.mounts.unwrap_or_default() {
                    if m.destination.as_deref() == Some(CP_CONTAINER_CONFIG_DIR)
                        && let Some(src) = m.source
                    {
                        return Some(PathBuf::from(src));
                    }
                }
            }
        }
    }
    let default = PathBuf::from(CP_DEFAULT_CONFIG_DIR);
    default.join("dynamic").is_dir().then_some(default)
}

/// Applies a set to the control-plane Traefik whose config directory (on
/// the host) is `config_dir`.
pub fn apply_control_plane(
    config_dir: &Path,
    cmd: &pb::ApplyCertificates,
    owner: Option<u32>,
) -> Result<pb::CertificatesApplied, RuntimeError> {
    validate(cmd)?;
    let dynamic = config_dir.join("dynamic");
    if !dynamic.is_dir() {
        return Err(err(
            "control_plane_traefik_missing",
            "The main Kubeify web router’s settings folder is missing from this server.",
        ));
    }
    let dir = config_dir.join("certs").join("managed");
    let current = read_state(&dir);
    if cmd.revision < current.revision {
        return Ok(applied(
            pb::TlsTarget::ControlPlane,
            current.revision,
            current.names,
            true,
        ));
    }
    let names = write_set(&dir, cmd, owner)?;
    let in_container = format!("{CP_CONTAINER_CONFIG_DIR}/certs/managed");
    write_file(
        &dynamic.join(CP_TLS_FILE),
        tls_config(&in_container, &names).as_bytes(),
        0o600,
        owner,
    )?;
    save_state(
        &dir,
        &StoreState {
            revision: cmd.revision,
            names: names.clone(),
            trusted: trusted_names(cmd),
            installed: 0,
        },
        owner,
    )?;
    prune(&dir, &names);
    Ok(applied(
        pb::TlsTarget::ControlPlane,
        cmd.revision,
        names,
        true,
    ))
}

/// Executes `ApplyCertificates`.
pub async fn apply(
    docker: Option<&Docker>,
    edge_dir: &Path,
    cmd: &pb::ApplyCertificates,
) -> Result<pb::CertificatesApplied, RuntimeError> {
    match pb::TlsTarget::try_from(cmd.target) {
        Ok(pb::TlsTarget::Edge) => apply_edge(docker, edge_dir, cmd).await,
        Ok(pb::TlsTarget::ControlPlane) => {
            let Some(dir) = control_plane_config_dir(docker).await else {
                return Err(err(
                    "control_plane_traefik_missing",
                    "This server doesn’t have the main Kubeify web router.",
                ));
            };
            apply_control_plane(&dir, cmd, Some(CP_TRAEFIK_UID))
        }
        _ => Err(err("invalid_command", "unknown TLS target")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn cert(name: &str, body: &str) -> pb::TlsCertificate {
        pb::TlsCertificate {
            name: name.into(),
            chain_pem: format!("-----BEGIN CERTIFICATE-----\n{body}\n").into_bytes(),
            key_pem: format!("-----BEGIN PRIVATE KEY-----\n{body}\n").into_bytes(),
            domains: vec!["a.example.com".into()],
            not_after: None,
            fingerprint_sha256: vec![],
            browser_trusted: false,
        }
    }

    fn cmd(rev: u64, certs: Vec<pb::TlsCertificate>) -> pb::ApplyCertificates {
        pb::ApplyCertificates {
            target: pb::TlsTarget::Edge.into(),
            revision: rev,
            certificates: certs,
        }
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn trusted_names_follow_the_applied_set() {
        let dir = tempfile::tempdir().unwrap();
        let mut good = cert("c1", "one");
        good.domains = vec!["Gone.example.com".into(), "*.apps.example.com".into()];
        good.not_after = Some(prost_types::Timestamp {
            seconds: 1000,
            nanos: 0,
        });
        good.browser_trusted = true;
        // An Origin CA or uploaded certificate: not marked.
        let mut other = good.clone();
        other.name = "c2".into();
        other.domains = vec!["private.example.com".into()];
        other.browser_trusted = false;
        let st = StoreState {
            revision: 1,
            trusted: trusted_names(&cmd(1, vec![good, other])),
            ..StoreState::default()
        };
        save_state(dir.path(), &st, None).unwrap();
        assert!(!st.trusts("gone.example.com", 999), "not installed yet");
        mark_installed(dir.path(), st);
        let st = read_state(dir.path());
        assert!(st.trusts("gone.example.com", 999));
        assert!(st.trusts("x.apps.example.com", 999));
        for no in [
            "a.b.apps.example.com",
            "apps.example.com",
            "private.example.com",
        ] {
            assert!(!st.trusts(no, 999), "{no}");
        }
        assert!(!st.trusts("gone.example.com", 1000), "expired");
        // The state of an older agent.
        let old: StoreState = serde_json::from_str(r#"{"revision":3,"names":["a"]}"#).unwrap();
        assert!(old.trusted.is_empty());
    }

    #[test]
    fn names_are_restricted() {
        assert!(valid_name("0190abcd-1234-aa"));
        for bad in ["", "../x", "A", "a/b", "-a", "a.b", &"a".repeat(81)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn tls_config_lists_every_pair() {
        let c = tls_config("/etc/kubeify-edge/certs", &["a".into(), "b".into()]);
        let v: serde_json::Value = serde_json::from_str(&c).unwrap();
        assert_eq!(
            v["tls"]["certificates"][1]["keyFile"],
            "/etc/kubeify-edge/certs/b.key"
        );
        assert_eq!(tls_config("/x", &[]), "{}\n");
    }

    #[tokio::test]
    async fn edge_state_is_written_private_and_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let out = apply_edge(None, dir.path(), &cmd(3, vec![cert("aa-1", "one")]))
            .await
            .unwrap();
        assert_eq!(out.revision, 3);
        assert!(!out.installed, "no edge container");
        let host = edge_host_dir(dir.path());
        assert_eq!(mode(&host), 0o700);
        assert_eq!(mode(&host.join("aa-1.key")), 0o400);
        assert_eq!(mode(&host.join("aa-1.crt")), 0o400);
        // Renewal: new name, old files go.
        let out = apply_edge(None, dir.path(), &cmd(4, vec![cert("aa-2", "two")]))
            .await
            .unwrap();
        assert_eq!(out.names, vec!["aa-2".to_owned()]);
        assert!(!host.join("aa-1.key").exists());
        assert!(host.join("aa-2.key").exists());
        assert_eq!(edge_state(dir.path()).revision, 4);
        // An older revision changes nothing.
        let out = apply_edge(None, dir.path(), &cmd(2, vec![cert("zz", "old")]))
            .await
            .unwrap();
        assert_eq!(out.revision, 4);
        assert!(!host.join("zz.key").exists());
        // The same revision again is idempotent.
        apply_edge(None, dir.path(), &cmd(4, vec![cert("aa-2", "two")]))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(host.join("aa-2.crt")).unwrap(),
            b"-----BEGIN CERTIFICATE-----\ntwo\n"
        );
        // Removed and joined again: the control plane starts over at 1,
        // which applies once the stored revision is forgotten.
        let cp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cp.path().join("dynamic")).unwrap();
        apply_control_plane(cp.path(), &cmd(9, vec![cert("cp-1", "cp")]), None).unwrap();
        reset_revisions(dir.path(), Some(cp.path()));
        assert_eq!(edge_state(dir.path()).revision, 0);
        assert_eq!(edge_state(dir.path()).names, vec!["aa-2".to_owned()]);
        let out = apply_edge(None, dir.path(), &cmd(1, vec![cert("bb-1", "new")]))
            .await
            .unwrap();
        assert_eq!(out.revision, 1);
        assert!(host.join("bb-1.key").exists());
        let out = apply_control_plane(cp.path(), &cmd(1, vec![cert("cp-2", "cp2")]), None).unwrap();
        assert_eq!(out.revision, 1);
        assert_eq!(out.names, vec!["cp-2".to_owned()]);
    }

    #[tokio::test]
    async fn invalid_sets_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut bad = cert("ok", "x");
        bad.key_pem = b"not pem".to_vec();
        assert!(
            apply_edge(None, dir.path(), &cmd(1, vec![bad]))
                .await
                .is_err()
        );
        assert!(
            apply_edge(None, dir.path(), &cmd(1, vec![cert("../evil", "x")]))
                .await
                .is_err()
        );
        assert!(
            apply_edge(
                None,
                dir.path(),
                &cmd(1, vec![cert("dup", "x"), cert("dup", "y")])
            )
            .await
            .is_err()
        );
        assert!(!edge_host_dir(dir.path()).join("ok.key").exists());
    }

    #[test]
    fn control_plane_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cmd(1, vec![cert("cp-1", "x")]);
        c.target = pb::TlsTarget::ControlPlane.into();
        assert!(
            apply_control_plane(dir.path(), &c, None).is_err(),
            "no dynamic dir"
        );
        std::fs::create_dir_all(dir.path().join("dynamic")).unwrap();
        let out = apply_control_plane(dir.path(), &c, None).unwrap();
        assert!(out.installed);
        let file = dir.path().join("dynamic").join(CP_TLS_FILE);
        assert_eq!(mode(&file), 0o600);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            v["tls"]["certificates"][0]["certFile"],
            "/etc/traefik/certs/managed/cp-1.crt"
        );
        assert_eq!(mode(&dir.path().join("certs/managed/cp-1.key")), 0o400);
        // Removing everything leaves an empty TLS file.
        let mut none = cmd(2, vec![]);
        none.target = pb::TlsTarget::ControlPlane.into();
        apply_control_plane(dir.path(), &none, None).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}\n");
        assert!(!dir.path().join("certs/managed/cp-1.key").exists());
    }
}
