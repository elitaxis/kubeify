//! `kubeify install`: install, repair or upgrade the control plane.
//!
//! Steps:
//!
//! 1. Preflight: check this server (read-only) and show the table.
//! 2. Install missing prerequisites (Docker Engine, wireguard-tools, time
//!    sync) — each explained and asked for separately; `--yes` accepts,
//!    `--dry-run` only prints the plan.
//! 3. Connect to Docker; read any existing installation.
//! 4. Download the release manifest and verify its minisign signature.
//! 5. Plan the changes (printed; `--dry-run` stops here) and confirm.
//! 6. Write configuration, secrets (database password, secrets master key,
//!    setup-token hash) and the bootstrap certificate.
//! 7. Pull images by digest.
//! 8. Create/replace/start containers in order, waiting for each to be ready.
//! 9. Enroll this host's own agent (a join token issued inside the server
//!    container, the verified `kubeify-agent` binary, the systemd units), so
//!    the control-plane host appears in the server list.
//! 10. Move the agent control channel to the mesh (Traefik publishes the
//!     control endpoint only on this host's mesh address; the public
//!     `control.kubeify.internal` route is removed), then show the host
//!     firewall rule set and, if accepted, apply it with a revert timer.
//! 11. Record the installation; print the dashboard URL, certificate
//!     fingerprint and (first install) the one-time setup token.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use semver::Version;
use time::OffsetDateTime;

use crate::agent::{self, AgentLayout};
use crate::cli::{Cli, FirewallMode, InstallArgs, TargetArgs};
use crate::docker::DockerApi;
use crate::error::{Error, Result};
use crate::extdb;
use crate::host::{self, FileWriter, Ownership};
use crate::manifest::{DEP_POSTGRES, MANIFEST_FILE, Manifest, SIGNATURE_FILE};
use crate::preflight::facts::{EngineState, Facts, GatherOptions, SystemProbe};
use crate::preflight::{self, Database, Fixable, Mesh, Mode, Report};
use crate::prereq::{self, SystemExecutor};
use crate::prompt::{self, Answer};
use crate::reconcile::{self, ApplyOptions, ContainerAction, Plan};
use crate::release::ReleaseSource;
use crate::secrets::{self, MasterKeyPlan, SetupToken};
use crate::stack::{
    self, DATABASE_URL_FILE, DEFAULT_PORT, DEFAULT_PREFIX, DatabaseMode, Images, Layout,
    NONROOT_UID, Names, POSTGRES_UID, StackConfig,
};
use crate::state::{self, DatabaseState, InstallState, STATE_SCHEMA, Status};
use crate::tls::{self, CertInfo};
use crate::traefik;
use crate::trust;
use crate::ui;

const STEPS: [&str; 11] = [
    "Preflight",
    "Install prerequisites",
    "Connect to Docker",
    "Download and verify the release manifest",
    "Plan changes",
    "Write configuration, secrets and certificate",
    "Pull images",
    "Start containers",
    "Start this server's agent",
    "Private mesh and host firewall",
    "Record the installation",
];
/// Index of the first step that changes Kubeify's own files and containers.
const FIRST_CHANGING_STEP: usize = 5;

/// The database the install uses (the URL is secret).
#[derive(Clone, PartialEq, Eq)]
pub enum DatabaseSetting {
    /// Bundled container.
    Bundled,
    /// External server.
    External {
        /// Full URL (secret: never printed or logged).
        url: String,
    },
}

impl std::fmt::Debug for DatabaseSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundled => f.write_str("Bundled"),
            Self::External { url } => write!(f, "External({})", extdb::redact(url)),
        }
    }
}

impl DatabaseSetting {
    /// For the install state.
    #[must_use]
    pub fn state(&self) -> DatabaseState {
        match self {
            Self::Bundled => DatabaseState::Bundled,
            Self::External { url } => DatabaseState::External {
                redacted_url: extdb::redact(url),
            },
        }
    }
    fn mode(&self) -> DatabaseMode {
        match self {
            Self::Bundled => DatabaseMode::Bundled,
            Self::External { .. } => DatabaseMode::External,
        }
    }
    fn url(&self) -> Option<&str> {
        match self {
            Self::Bundled => None,
            Self::External { url } => Some(url),
        }
    }
}

/// What the preflight checks against: flags, else the previous install's
/// values, else defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `--mode`.
    pub mode: Mode,
    /// `--mesh`.
    pub mesh: Mesh,
    /// Bootstrap port.
    pub port: u16,
    /// Database.
    pub database: DatabaseSetting,
    /// `--database-allow-insecure-tls` (or remembered from an earlier run).
    pub database_allow_insecure_tls: bool,
    /// `--kubeconfig`.
    pub kubeconfig: Option<PathBuf>,
}

impl Target {
    /// Resolves the target. `stored_url` reads the external database URL
    /// recorded by a previous install (root only).
    pub fn resolve(
        args: &TargetArgs,
        previous: Option<&InstallState>,
        stored_url: &dyn Fn() -> Result<Option<String>>,
    ) -> Result<Self> {
        let port = args
            .port
            .or(previous.map(|p| p.port))
            .unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(Error::Invalid("--port must be between 1 and 65535".into()));
        }
        let flag_url = match (&args.database_url, &args.database_url_file) {
            (Some(u), _) => Some(u.trim().to_owned()),
            (None, Some(f)) => Some(
                std::fs::read_to_string(f)
                    .map_err(|e| Error::io(f, e))?
                    .trim()
                    .to_owned(),
            ),
            (None, None) => None,
        };
        if let Some(u) = &flag_url {
            extdb::validate(u).map_err(Error::Invalid)?;
        }
        let previous_db = previous.map(|p| &p.database);
        let database = match (flag_url, previous_db) {
            (Some(_), Some(DatabaseState::Bundled)) => {
                return Err(Error::Conflict(
                    "this installation uses the bundled database; moving it to an external \
                     server needs a data migration (dump and restore) that the installer does \
                     not perform. Omit --database-url"
                        .into(),
                ));
            }
            (Some(url), _) => DatabaseSetting::External { url },
            (None, Some(DatabaseState::External { .. })) => match stored_url()? {
                Some(url) => DatabaseSetting::External { url },
                None => {
                    return Err(Error::Conflict(
                        "this installation uses an external database but its URL file is \
                         missing; pass --database-url-file again"
                            .into(),
                    ));
                }
            },
            (None, _) => DatabaseSetting::Bundled,
        };
        if let (Some(want), Some(p)) = (args.mesh, previous)
            && want != p.mesh
        {
            return Err(Error::Conflict(format!(
                "this installation uses the {} mesh; changing the mesh provider after \
                 installation is not supported (omit --mesh or pass --mesh={})",
                p.mesh.as_str(),
                p.mesh.as_str()
            )));
        }
        let database_allow_insecure_tls = matches!(database, DatabaseSetting::External { .. })
            && (args.database_allow_insecure_tls
                || previous.is_some_and(|p| p.database_allow_insecure_tls));
        Ok(Self {
            mode: args.mode.or(previous.map(|p| p.mode)).unwrap_or_default(),
            mesh: args.mesh.or(previous.map(|p| p.mesh)).unwrap_or_default(),
            port,
            database,
            database_allow_insecure_tls,
            kubeconfig: args
                .kubeconfig
                .clone()
                .or_else(|| previous.and_then(|p| p.kubeconfig.clone())),
        })
    }

    /// Preflight options.
    #[must_use]
    pub fn preflight_options(&self) -> preflight::Options {
        preflight::Options {
            mode: self.mode,
            mesh: self.mesh,
            port: self.port,
            database: match self.database {
                DatabaseSetting::Bundled => Database::Bundled,
                DatabaseSetting::External { .. } => Database::External,
            },
            database_allow_insecure_tls: self.database_allow_insecure_tls,
        }
    }

    /// What to gather.
    #[must_use]
    pub fn gather_options(&self, prefix: &str) -> GatherOptions {
        GatherOptions {
            prefix: prefix.to_owned(),
            kubeconfig: (self.mode == Mode::K8s)
                .then(|| self.kubeconfig.clone())
                .flatten(),
            database_url: self.database.url().map(str::to_owned),
        }
    }
}

/// Effective settings: flags, else the previous install's values, else
/// defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Bootstrap port.
    pub port: u16,
    /// Publish address.
    pub bind: IpAddr,
    /// Host in the dashboard URL.
    pub host: String,
    /// Extra certificate names.
    pub extra_sans: Vec<String>,
    /// Registry mirror.
    pub registry: Option<String>,
    /// Release download base.
    pub download_url: String,
    /// IPv4 CIDR of the internal Docker network.
    pub internal_subnet: String,
    /// IPv4 CIDR of the edge Docker network.
    pub edge_subnet: String,
    /// Panel domain stored for later (`--domain`).
    pub panel_domain: Option<String>,
    /// Public URL (`--public-url`) when it is not the dashboard URL
    /// ([`Self::public_url`]).
    pub public_url: Option<String>,
    /// Host port of the agent join endpoint (0 = not published).
    pub join_port: u16,
    /// Private mesh.
    pub mesh: stack::StackMesh,
    /// Server `jobs.classes` (`--jobs-class`).
    pub jobs_classes: Vec<String>,
    /// Server `jobs.class_kinds` (`--jobs-class-kind`).
    pub jobs_class_kinds: Vec<String>,
    /// The master key is wrapped by Vault Transit (`--master-key-provider`).
    pub vault_transit: Option<crate::kms::VaultTransitState>,
    /// The server may connect to its external database without verified
    /// TLS ([`Target::database_allow_insecure_tls`]).
    pub database_allow_insecure_tls: bool,
}

impl Settings {
    /// Resolves settings. `existing_subnet` and `existing_edge_subnet` are
    /// the subnets of existing internal and edge networks (so an install
    /// that predates recording them keeps them).
    pub fn resolve(
        args: &InstallArgs,
        target: &Target,
        previous: Option<&InstallState>,
        detected_host: Option<String>,
        existing_subnet: Option<String>,
        existing_edge_subnet: Option<String>,
    ) -> Result<Self> {
        let host = args
            .host
            .clone()
            .or_else(|| previous.map(|p| p.host.clone()))
            .or(detected_host)
            .ok_or_else(|| {
                Error::Invalid(
                    "could not detect this server's IP address; pass --host <name-or-ip>".into(),
                )
            })?;
        let mut extra_sans = previous.map(|p| p.extra_sans.clone()).unwrap_or_default();
        for s in &args.sans {
            if !extra_sans.contains(s) {
                extra_sans.push(s.clone());
            }
        }
        let internal_subnet = match args
            .internal_subnet
            .clone()
            .or_else(|| previous.and_then(|p| p.internal_subnet.clone()))
            .or(existing_subnet)
        {
            Some(s) => parse_internal_subnet(&s)?,
            None => stack::DEFAULT_INTERNAL_SUBNET.to_owned(),
        };
        let panel_domain = match &args.domain {
            Some(d) => Some(parse_domain(d)?),
            None => previous.and_then(|p| p.panel_domain.clone()),
        };
        let public_url = match &args.public_url {
            Some(u) if u.trim().is_empty() => None,
            Some(u) => Some(parse_public_url(u)?),
            None => previous.and_then(|p| p.public_url.clone()),
        };
        let join_port = args
            .join_port
            .or_else(|| previous.and_then(|p| p.join_port))
            .unwrap_or(kubeify_core::join_token::DEFAULT_JOIN_PORT);
        let mesh = resolve_mesh(args, target, previous, &internal_subnet)?;
        let edge_subnet = previous
            .and_then(|p| p.edge_subnet.clone())
            .or(existing_edge_subnet)
            .unwrap_or_else(|| stack::default_edge_subnet(&internal_subnet));
        let (jobs_classes, jobs_class_kinds) = resolve_jobs(args, previous)?;
        let settings = Self {
            mesh,
            jobs_classes,
            jobs_class_kinds,
            vault_transit: previous.and_then(|p| p.vault_transit.clone()),
            database_allow_insecure_tls: target.database_allow_insecure_tls,
            join_port,
            internal_subnet,
            edge_subnet,
            port: target.port,
            bind: args
                .bind
                .or(previous.map(|p| p.bind))
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host,
            extra_sans,
            registry: args
                .registry
                .clone()
                .or_else(|| previous.and_then(|p| p.registry.clone()))
                .filter(|r| !r.trim().is_empty()),
            download_url: args
                .download_url
                .clone()
                .or_else(|| previous.map(|p| p.download_url.clone()))
                .unwrap_or_else(|| trust::OFFICIAL_DOWNLOAD_URL.to_owned()),
            panel_domain,
            public_url,
        };
        check_passkey_domain(
            previous,
            &settings.public_url(),
            args.allow_passkey_domain_change,
        )?;
        Ok(settings)
    }

    /// The stack configuration for these settings.
    #[must_use]
    pub fn stack_config(
        &self,
        prefix: &str,
        layout: &Layout,
        version: &Version,
        database: DatabaseMode,
    ) -> StackConfig {
        StackConfig {
            prefix: prefix.to_owned(),
            layout: layout.clone(),
            bind: self.bind,
            port: self.port,
            public_url: self.public_url(),
            version: version.to_string(),
            internal_subnet: self.internal_subnet.clone(),
            edge_subnet: self.edge_subnet.clone(),
            database,
            join_port: self.join_port,
            join_address: self.join_address(),
            mesh: self.mesh.clone(),
            jobs_classes: self.jobs_classes.clone(),
            jobs_class_kinds: self.jobs_class_kinds.clone(),
            vault_transit: self.vault_transit.clone(),
            database_allow_insecure_tls: self.database_allow_insecure_tls,
        }
    }

    /// `host:port` new servers dial to enroll: the join port (443) when
    /// published, else the dashboard port.
    #[must_use]
    pub fn join_address(&self) -> String {
        let port = if self.join_port == 0 {
            self.port
        } else {
            self.join_port
        };
        match self.host.parse::<Ipv6Addr>() {
            Ok(v6) => format!("[{v6}]:{port}"),
            Err(_) => format!("{}:{port}", self.host),
        }
    }

    /// Where this host's own agent reaches the join/control endpoints
    /// (through Traefik on the dashboard port).
    #[must_use]
    pub fn local_agent_address(&self) -> String {
        match self.bind {
            ip if ip.is_unspecified() || ip.is_loopback() => format!("127.0.0.1:{}", self.port),
            IpAddr::V6(v6) => format!("[{v6}]:{}", self.port),
            IpAddr::V4(v4) => format!("{v4}:{}", self.port),
        }
    }

    /// `https://host:port`.
    #[must_use]
    pub fn dashboard_url(&self) -> String {
        match self.host.parse::<Ipv6Addr>() {
            Ok(v6) => format!("https://[{v6}]:{}", self.port),
            Err(_) => format!("https://{}:{}", self.host, self.port),
        }
    }

    /// The server's `server.public_base_url`: `--public-url`, else the
    /// dashboard URL.
    #[must_use]
    pub fn public_url(&self) -> String {
        self.public_url
            .clone()
            .unwrap_or_else(|| self.dashboard_url())
    }

    /// Names in the bootstrap certificate.
    #[must_use]
    pub fn cert_sans(&self, hostname: Option<String>) -> Vec<String> {
        let mut sans = vec![self.host.clone(), "localhost".into(), "127.0.0.1".into()];
        if !self.bind.is_unspecified() {
            sans.push(self.bind.to_string());
        }
        sans.extend(self.extra_sans.iter().cloned());
        sans.extend(hostname);
        sans.sort();
        sans.dedup();
        sans
    }

    /// Where this host can reach its own dashboard (for the final check).
    #[must_use]
    pub fn local_url(&self) -> String {
        match self.bind {
            ip if ip.is_unspecified() || ip.is_loopback() => {
                format!("https://localhost:{}", self.port)
            }
            IpAddr::V6(v6) => format!("https://[{v6}]:{}", self.port),
            IpAddr::V4(v4) => format!("https://{v4}:{}", self.port),
        }
    }
}

/// Validates `--domain`: a DNS name with at least two labels, no scheme,
/// port or path. Returned lowercase.
fn parse_domain(d: &str) -> Result<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if ok {
        Ok(d)
    } else {
        Err(Error::Invalid(format!(
            "--domain: '{d}' is not a domain name such as panel.example.com (no https://, port or path)"
        )))
    }
}

/// `--public-url`: `https://host[:port]` with an optional trailing `/`
/// only (no credentials, path, query or fragment). The server accepts any
/// such URL for `server.public_base_url`; Kubeify serves the dashboard
/// over HTTPS only, so `http://` is refused here. Returns it normalized:
/// lower-case scheme and host, no trailing `/`, no `:443`.
pub(crate) fn parse_public_url(u: &str) -> Result<String> {
    let bad = |why: &str| {
        Error::Invalid(format!(
            "--public-url: '{}' {why} (expected https://<host>[:<port>], e.g. \
             https://cloud.example.com)",
            redact_userinfo(u.trim())
        ))
    };
    let t = u.trim();
    let Some((scheme, rest)) = t.split_once("://") else {
        return Err(bad("is not an absolute URL"));
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(bad("must use https://"));
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('@') {
        return Err(bad("must not contain credentials"));
    }
    if authority.contains(['?', '#']) {
        return Err(bad("must not have a query or fragment"));
    }
    if authority.contains('/') {
        return Err(bad("must not have a path"));
    }
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(bad("has no valid host"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (addr, after) = v6.split_once(']').ok_or_else(|| bad("has no valid host"))?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| bad("has no valid host"))?;
        let port = match after {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or_else(|| bad("has no valid host"))?,
            ),
        };
        (format!("[{addr}]"), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let ok = host.parse::<Ipv4Addr>().is_ok()
            || (host.len() <= 253
                && host.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                }));
        if !ok {
            return Err(bad("has no valid host"));
        }
        (host, port)
    };
    let port = match port {
        None => None,
        Some(p) => match p.parse::<u16>() {
            Ok(0) | Err(_) => return Err(bad("has an invalid port")),
            Ok(443) => None,
            Ok(n) => Some(n),
        },
    };
    Ok(match port {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    })
}

/// `scheme://user:pass@rest` with the userinfo replaced (for messages).
fn redact_userinfo(u: &str) -> String {
    match u.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            match rest[..end].rfind('@') {
                Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
                None => u.to_owned(),
            }
        }
        None => u.to_owned(),
    }
}

/// The lower-case host of an `https://host[:port][/...]` URL, without
/// IPv6 brackets.
fn url_host(u: &str) -> Option<String> {
    let rest = u.split_once("://")?.1;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty()).then(|| host.trim_end_matches('.').to_ascii_lowercase())
}

/// Refuses to move the public URL of an existing installation to another
/// host name without `--allow-passkey-domain-change`: the server's
/// passkey relying party ID is that host (unless `auth.webauthn_rp_id`
/// pins it), and passkeys registered under the old one stop working. A
/// previous IP address had no passkeys (WebAuthn needs a domain name), so
/// moving away from one is not checked.
fn check_passkey_domain(
    previous: Option<&InstallState>,
    new_url: &str,
    allowed: bool,
) -> Result<()> {
    let Some(p) = previous else {
        return Ok(());
    };
    let old_url = p.public_url.as_deref().unwrap_or(&p.dashboard_url);
    let (Some(old), Some(new)) = (url_host(old_url), url_host(new_url)) else {
        return Ok(());
    };
    if allowed || old == new || old.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    Err(Error::Conflict(format!(
        "this changes the public URL from {old_url} to {new_url}: passkeys are bound to its host \
         ({old}), so passkeys registered there stop working (users sign in with another method \
         and register new ones), and GitHub Apps created before keep their webhook URL. To keep \
         the host, pass --public-url https://{old}[:<port>]; to change it anyway, add \
         --allow-passkey-domain-change"
    )))
}

/// Mesh settings: flags, else the previous install's values, else
/// defaults. The overlay CIDR is checked against the internal network.
fn resolve_mesh(
    args: &InstallArgs,
    target: &Target,
    previous: Option<&InstallState>,
    internal_subnet: &str,
) -> Result<stack::StackMesh> {
    let internal: ipnet::Ipv4Net = internal_subnet
        .parse()
        .map_err(|_| Error::Invalid(format!("internal subnet '{internal_subnet}' is invalid")))?;
    let cidr = match target.mesh {
        Mesh::Wireguard => {
            let want = args
                .mesh_cidr
                .clone()
                .or_else(|| previous.and_then(|p| p.mesh_cidr.clone()))
                .unwrap_or_else(|| kubeify_core::mesh::DEFAULT_OVERLAY_CIDR.to_owned());
            let net = kubeify_core::mesh::parse_overlay_cidr(
                &want,
                &[(internal, "the internal Docker network (--internal-subnet)")],
            )
            .map_err(|e| Error::Invalid(format!("--mesh-cidr: {e}")))?
            .to_string();
            if let Some(old) = previous.and_then(|p| p.mesh_cidr.as_deref())
                && old != net
                && previous.is_some_and(mesh_joined)
            {
                return Err(Error::Conflict(format!(
                    "the mesh already uses {old}; the overlay CIDR cannot change once servers \
                     have mesh addresses"
                )));
            }
            net
        }
        Mesh::Tailscale => String::new(),
    };
    if args.mesh_cidr.is_some() && target.mesh != Mesh::Wireguard {
        return Err(Error::Invalid(
            "--mesh-cidr applies only to --mesh=wireguard".into(),
        ));
    }
    if args.mesh_port.is_some() && target.mesh != Mesh::Wireguard {
        return Err(Error::Invalid(
            "--mesh-port applies only to --mesh=wireguard".into(),
        ));
    }
    let listen_port = args
        .mesh_port
        .or_else(|| previous.and_then(|p| p.mesh_port))
        .filter(|_| target.mesh == Mesh::Wireguard);
    // States from before `--mesh-port` was recorded used the default.
    let previous_port = previous.map(|p| {
        p.mesh_port
            .unwrap_or(kubeify_core::mesh::DEFAULT_LISTEN_PORT)
    });
    if let (Some(new), Some(old)) = (args.mesh_port, previous_port)
        && new != old
        && previous.is_some_and(mesh_joined)
    {
        return Err(Error::Conflict(format!(
            "the mesh already uses UDP port {old}; the WireGuard port cannot change once servers \
             have mesh addresses"
        )));
    }
    if (args.headscale_url.is_some() || args.tailscale_auth_key_file.is_some())
        && target.mesh != Mesh::Tailscale
    {
        return Err(Error::Invalid(
            "--headscale-url and --tailscale-auth-key-file apply only to --mesh=tailscale".into(),
        ));
    }
    let login = match &args.headscale_url {
        Some(u) => {
            let u = u.trim().trim_end_matches('/');
            let ok = (u.starts_with("https://") || u.starts_with("http://"))
                && !u.contains(char::is_whitespace);
            if !ok {
                return Err(Error::Invalid(format!(
                    "--headscale-url: '{u}' is not an http(s) URL"
                )));
            }
            Some(u.to_owned())
        }
        None => previous.and_then(|p| p.tailscale_login_server.clone()),
    };
    Ok(stack::StackMesh {
        provider: target.mesh,
        cidr,
        listen_port,
        address: previous.and_then(|p| p.mesh_address.clone()),
        tailscale_login_server: login,
        tailscale_auth_key: args.tailscale_auth_key_file.is_some(),
    })
}

/// Whether this host was ever on the mesh (states from before
/// `mesh_joined` only had the address).
fn mesh_joined(p: &InstallState) -> bool {
    p.mesh_joined || p.mesh_address.is_some()
}

/// The settings a host change starts from: the agent control route is
/// public and the mesh entrypoint is not published until step 10 has
/// verified, live, that this host's agent connects through the mesh
/// endpoint. A remembered mesh address is never trusted on its own (the
/// mesh may be down now); keeping it only serves the up-to-date check.
fn unverified(settings: &Settings) -> Settings {
    let mut s = settings.clone();
    s.mesh.address = None;
    s
}

/// The remembered mesh address, when this host's mesh route is verified
/// live right now: the mesh is up on exactly that address and this host's
/// agent is connected through the mesh endpoint on it (so Traefik
/// publishes it and the mesh-only control route works). Then a re-run
/// keeps Traefik's mesh entrypoint and the mesh control route instead of
/// starting from [`unverified`] settings, which would recreate Traefik
/// twice (without the entrypoint, then with it in step 10) and flip the
/// control route to public and back. A mesh that is down, or up on
/// another address, is not trusted: Docker could not publish the mesh
/// entrypoint on an address the host no longer has, so Traefik would not
/// start.
fn verified_mesh_route(p: &InstallState, live: &super::status::LiveChecks) -> Option<String> {
    let addr = p.mesh_address.as_ref()?;
    p.local_agent.as_ref()?;
    let mesh = live.mesh.as_ref()?;
    let agent = live.agent.as_ref()?;
    let endpoint = format!("{addr}:{}", kubeify_core::mesh::MESH_CONTROL_PORT);
    (mesh.up
        && mesh.address.as_ref() == Some(addr)
        && agent.state == "connected"
        && agent.endpoint == endpoint)
        .then(|| addr.clone())
}

/// Whether `addr` is an address of this host now (a socket can be bound
/// on it), so Docker can publish Traefik's mesh entrypoint there.
fn address_on_host(addr: &str) -> bool {
    addr.parse::<IpAddr>()
        .is_ok_and(|ip| host::port_free(ip, 0))
}

/// Whether `traefik.yml` on the host differs from what this run writes
/// (step 6). Traefik reads it only when it starts; unreadable (a non-root
/// run) counts as unchanged.
fn static_config_changed(layout: &Layout, settings: &Settings) -> bool {
    let want = traefik::static_config_trusting(traefik::websecure_proxy_trust(
        settings.join_port,
        settings.port,
        &settings.edge_subnet,
    ));
    match host::read_optional(&layout.traefik_dir().join("traefik.yml")) {
        Ok(Some(have)) => have != want.as_bytes(),
        Ok(None) => true,
        Err(_) => false,
    }
}

/// A new static configuration recreates a Traefik container that the
/// plan would keep (or just start).
fn restart_for_static_config(plan: &mut Plan, traefik: &str) {
    for (name, action) in &mut plan.containers {
        if name == traefik && matches!(action, ContainerAction::Keep | ContainerAction::Start) {
            *action = ContainerAction::Recreate("static configuration changed".into());
        }
    }
}

/// Whether the agent control route has the relay entrypoint
/// ([`traefik::AgentRouting`]): WireGuard meshes only.
fn relay(settings: &Settings) -> bool {
    settings.mesh.provider == Mesh::Wireguard
}

/// The agent control route a host change writes in step 6: mesh-only when
/// the rollout keeps the verified mesh entrypoint (`settings.mesh.address`
/// is set only then, [`verified_mesh_route`]), otherwise public.
fn control_routing(settings: &Settings) -> traefik::AgentRouting {
    match settings.mesh.address {
        Some(_) => traefik::AgentRouting::Mesh {
            relay: relay(settings),
        },
        None => traefik::AgentRouting::Public,
    }
}

/// Built-in job classes of `kubeify-server` (`crates/server/src/jobs.rs`).
const BUILTIN_JOB_CLASSES: [&str; 7] = [
    "control",
    "retention",
    "workload",
    "backup",
    "acme",
    "delivery",
    "maintenance",
];

/// `--jobs-class` / `--jobs-class-kind`: given at all, a list replaces the
/// recorded one (`default` alone clears it); otherwise the previous
/// install's lists are kept. Checked here with the server's rules, so a
/// typo fails the install before the server refuses to start.
fn resolve_jobs(
    args: &InstallArgs,
    previous: Option<&InstallState>,
) -> Result<(Vec<String>, Vec<String>)> {
    let pick = |given: &[String], old: Option<&Vec<String>>| -> Vec<String> {
        match given {
            [] => old.cloned().unwrap_or_default(),
            [only] if only.trim() == "default" => Vec::new(),
            list => list.iter().map(|e| e.trim().to_owned()).collect(),
        }
    };
    let classes = pick(&args.jobs_classes, previous.map(|p| &p.jobs_classes));
    let kinds = pick(
        &args.jobs_class_kinds,
        previous.map(|p| &p.jobs_class_kinds),
    );
    let mut names: Vec<&str> = BUILTIN_JOB_CLASSES.to_vec();
    for entry in &classes {
        let name = parse_jobs_class(entry).ok_or_else(|| {
            Error::Invalid(format!(
                "--jobs-class: '{entry}' is not <class>=<slots>[/<per-key cap>] (class: lowercase letters, digits, _ or -, not 'general'; slots 1-256; cap 0-256), e.g. workload=8/3"
            ))
        })?;
        names.push(name);
    }
    for entry in &kinds {
        let class = entry
            .split_once('=')
            .filter(|(k, c)| {
                !k.trim().is_empty()
                    && !k.contains(',')
                    && !k.chars().any(char::is_whitespace)
                    && !c.trim().is_empty()
            })
            .map(|(_, c)| c.trim())
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "--jobs-class-kind: '{entry}' is not <kind>=<class>, e.g. cron.run=maintenance"
                ))
            })?;
        if !names.contains(&class) {
            return Err(Error::Invalid(format!(
                "--jobs-class-kind: '{entry}': no class '{class}' (built-in: {}; define others with --jobs-class)",
                BUILTIN_JOB_CLASSES.join(", ")
            )));
        }
    }
    Ok((classes, kinds))
}

/// The class name of a valid `jobs.classes` entry.
fn parse_jobs_class(entry: &str) -> Option<&str> {
    let (name, size) = entry.split_once('=')?;
    let name = name.trim();
    let (slots, cap) = match size.split_once('/') {
        Some((s, k)) => (s, Some(k)),
        None => (size, None),
    };
    let slots_ok = slots
        .trim()
        .parse::<u32>()
        .is_ok_and(|n| (1..=256).contains(&n));
    let cap_ok = cap.is_none_or(|k| k.trim().parse::<u32>().is_ok_and(|n| n <= 256));
    let name_ok = !name.is_empty()
        && name.len() <= 32
        && name != "general"
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    (slots_ok && cap_ok && name_ok).then_some(name)
}

/// Validates `--internal-subnet`: a private IPv4 CIDR between /16 and /28,
/// returned in canonical form (host bits cleared).
fn parse_internal_subnet(s: &str) -> Result<String> {
    let net: ipnet::Ipv4Net = s.trim().parse().map_err(|_| {
        Error::Invalid(format!(
            "--internal-subnet: '{s}' is not an IPv4 CIDR such as 10.213.37.0/24"
        ))
    })?;
    if !net.network().is_private() || !(16..=28).contains(&net.prefix_len()) {
        return Err(Error::Invalid(format!(
            "--internal-subnet: '{s}' must be a private (RFC 1918) range between /16 and /28"
        )));
    }
    Ok(net.trunc().to_string())
}

/// Writes Traefik's bootstrap routes (`dynamic/bootstrap.yml`; Traefik
/// reloads it on change).
pub fn write_bootstrap_routes(
    writer: &FileWriter,
    layout: &Layout,
    upstreams: &traefik::Upstreams,
) -> Result<()> {
    writer.write(
        &layout.traefik_dir().join("dynamic/bootstrap.yml"),
        traefik::bootstrap_routes(upstreams).as_bytes(),
        0o400,
        Some((NONROOT_UID, NONROOT_UID)),
    )
}

/// A missing build file: kubeify-server answers it with a 404 whose body
/// names it ([`SERVER_DASHBOARD_MARK`]); the old Node.js dashboard did not.
/// Under the folder of earlier (Next.js) builds on purpose: every server since
/// 1.2 answers it, whichever framework its dashboard was built with.
const SERVER_DASHBOARD_PROBE: &str = "/_next/static/kubeify-dashboard-probe";
/// `kubeify_server::http::ui::MISSING_FILE` (contains).
const SERVER_DASHBOARD_MARK: &str = "kubeify-server dashboard";

/// Waits until Traefik sends the dashboard to the server (after the
/// bootstrap routes moved it off the old web container). Blocking.
pub fn probe_dashboard_on_server(
    base: &str,
    cert_pem: &[u8],
    attempts: u32,
    delay: std::time::Duration,
) -> Result<()> {
    let cert = ureq::tls::Certificate::from_pem(cert_pem).map_err(|e| Error::Tls(e.to_string()))?;
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}{SERVER_DASHBOARD_PROBE}", base.trim_end_matches('/'));
    let mut last = String::new();
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            std::thread::sleep(delay);
        }
        match agent.get(&url).call() {
            Ok(mut r) => {
                let status = r.status();
                let body = r.body_mut().read_to_string().unwrap_or_default();
                if status.as_u16() == 404 && body.contains(SERVER_DASHBOARD_MARK) {
                    return Ok(());
                }
                last = format!("HTTP {status}, not yet the server's answer");
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(Error::Unhealthy {
        name: "the dashboard (served by kubeify-server)".into(),
        detail: format!("{url}: {last}"),
    })
}

/// Checks the dashboard end to end through Traefik: TLS with the bootstrap
/// certificate, `/api/v1/ready` answered by the server (database reachable,
/// migrations applied) and `/` answered by the dashboard. Blocking.
pub fn probe_dashboard(
    base: &str,
    cert_pem: &[u8],
    attempts: u32,
    delay: std::time::Duration,
) -> Result<()> {
    let cert = ureq::tls::Certificate::from_pem(cert_pem).map_err(|e| Error::Tls(e.to_string()))?;
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build()
        .into();
    for (path, what) in [
        ("/api/v1/ready", "the API (kubeify-server)"),
        ("/", "the dashboard"),
    ] {
        let url = format!("{}{path}", base.trim_end_matches('/'));
        let mut last = String::new();
        let mut ok = false;
        for attempt in 0..attempts.max(1) {
            if attempt > 0 {
                std::thread::sleep(delay);
            }
            match agent.get(&url).call() {
                Ok(r) if r.status().is_success() || (path == "/" && r.status().as_u16() < 500) => {
                    ok = true;
                    break;
                }
                Ok(r) => last = format!("HTTP {}", r.status()),
                Err(e) => last = e.to_string(),
            }
        }
        if !ok {
            return Err(Error::Unhealthy {
                name: what.into(),
                detail: format!("{url} did not answer successfully: {last}"),
            });
        }
        tracing::info!("{url} OK");
    }
    Ok(())
}

/// Writes everything the containers read from the host: database secrets,
/// the bootstrap certificate and Traefik configuration. Existing secrets are
/// kept (the database was initialized with them); the certificate is reused
/// unless names changed or it expires soon. `edge_subnet` is the stack's
/// edge network, trusted for PROXY protocol on `websecure`
/// ([`traefik::static_config_trusting`]). `upstreams`: where the bootstrap
/// routes send the API and the dashboard ([`stack::upstreams`], or
/// [`stack::legacy_upstreams`] while an upgrade replaces the old web
/// container).
#[allow(clippy::too_many_arguments)] // each is an independent install input
pub fn write_host_files(
    writer: &FileWriter,
    layout: &Layout,
    sans: &[String],
    previous_tls: Option<&CertInfo>,
    now: OffsetDateTime,
    database: &DatabaseSetting,
    routing: traefik::AgentRouting,
    upstreams: &traefik::Upstreams,
    edge_subnet: Option<&str>,
) -> Result<CertInfo> {
    let pg = Some((POSTGRES_UID, POSTGRES_UID));
    let nonroot = Some((NONROOT_UID, NONROOT_UID));
    writer.ensure_dir(&layout.base, Some((0, 0)))?;
    writer.ensure_dir(&layout.base.join("secrets"), Some((0, 0)))?;
    writer.ensure_dir(&layout.server_secrets(), nonroot)?;

    match database {
        DatabaseSetting::Bundled => {
            writer.ensure_dir(&layout.postgres_secrets(), pg)?;
            // The bootstrap superuser: only Postgres and the installer
            // read it.
            let pg_file = layout.postgres_secrets().join("password");
            let password = match host::read_optional(&pg_file)? {
                Some(p) if !p.is_empty() => p,
                _ => host::random_hex(24)?.into_bytes(),
            };
            writer.write(&pg_file, &password, 0o400, pg)?;
            // The server's own non-superuser role (`stack::SERVER_ROLE`):
            // a copy for the setup script inside the Postgres container
            // and one for the server.
            let role_pg = layout
                .postgres_secrets()
                .join(stack::SERVER_ROLE_PASSWORD_FILE);
            let role_password = match host::read_optional(&role_pg)? {
                Some(p) if !p.is_empty() => p,
                _ => host::random_hex(24)?.into_bytes(),
            };
            writer.write(&role_pg, &role_password, 0o400, pg)?;
            writer.write(
                &layout
                    .server_secrets()
                    .join(stack::SERVER_ROLE_PASSWORD_FILE),
                &role_password,
                0o400,
                nonroot,
            )?;
            writer.write(
                &layout.postgres_secrets().join(stack::SERVER_ROLE_SQL_FILE),
                stack::server_role_script().as_bytes(),
                0o400,
                pg,
            )?;
        }
        DatabaseSetting::External { url } => {
            writer.write(
                &layout.server_secrets().join(DATABASE_URL_FILE),
                url.as_bytes(),
                0o400,
                nonroot,
            )?;
        }
    }

    let tdir = layout.traefik_dir();
    writer.ensure_dir(&tdir, nonroot)?;
    writer.ensure_dir(&tdir.join("dynamic"), nonroot)?;
    writer.ensure_dir(&tdir.join("certs"), nonroot)?;
    let crt = tdir.join("certs/bootstrap.crt");
    let key = tdir.join("certs/bootstrap.key");
    let reusable =
        previous_tls.filter(|info| info.reusable_for(sans, now) && crt.exists() && key.exists());
    let info = match reusable {
        Some(info) => info.clone(),
        None => {
            let cert = tls::generate(sans, now)?;
            writer.write(&key, cert.key_pem.as_bytes(), 0o400, nonroot)?;
            writer.write(&crt, cert.cert_pem.as_bytes(), 0o444, nonroot)?;
            cert.info
        }
    };
    writer.write(
        &tdir.join("traefik.yml"),
        traefik::static_config_trusting(edge_subnet).as_bytes(),
        0o400,
        nonroot,
    )?;
    write_bootstrap_routes(writer, layout, upstreams)?;
    writer.write(
        &tdir.join("dynamic/agents.yml"),
        traefik::agent_routes("server", routing).as_bytes(),
        0o400,
        nonroot,
    )?;
    Ok(info)
}

/// Fails if the database volume exists but its password file is gone (the
/// database could never be reached again with a fresh password).
pub async fn check_secret_consistency(
    docker: &dyn DockerApi,
    layout: &Layout,
    prefix: &str,
) -> Result<()> {
    let volume = stack::Names::new(prefix).postgres_volume();
    let secret = layout.postgres_secrets().join("password");
    if docker.volume(&volume).await?.is_some() && !secret.exists() {
        return Err(Error::Conflict(format!(
            "the database volume '{volume}' exists but its password file {} is missing. \
             Restore /etc/kubeify from a backup, or delete the old data with \
             `kubeify uninstall --purge` before installing again",
            secret.display()
        )));
    }
    Ok(())
}

/// Refuses downgrades, too-old upgrade paths and Postgres major changes.
pub fn check_compatibility(previous: Option<&InstallState>, manifest: &Manifest) -> Result<()> {
    let Some(prev) = previous else { return Ok(()) };
    // Only an interrupted *first* install (nothing was ever fully installed)
    // has no data worth protecting from a version change. After a failed
    // upgrade the database may already use the newer schema, so the newest
    // version ever started is the floor.
    let failed_first_install = prev.status != Status::Installed && prev.previous_version.is_none();
    let installed = prev.previous_version.as_ref().unwrap_or(&prev.version);
    let newest = prev
        .previous_version
        .as_ref()
        .map_or(&prev.version, |p| p.max(&prev.version));
    if !failed_first_install && *newest > manifest.version {
        let what = if prev.status == Status::Installed {
            format!("Kubeify {} is installed", prev.version)
        } else {
            format!(
                "an upgrade to Kubeify {} was started (and did not finish)",
                prev.version
            )
        };
        return Err(Error::Conflict(format!(
            "{what}; this installer is {}. Downgrades are not supported \
             (the database may already use a newer schema). Use kubeify {newest} or newer",
            manifest.version
        )));
    }
    if *installed < manifest.min_compatible_version {
        return Err(Error::Conflict(format!(
            "Kubeify {installed} cannot upgrade directly to {}; upgrade to {} first",
            manifest.version, manifest.min_compatible_version
        )));
    }
    let pg = manifest.dependency(DEP_POSTGRES)?;
    if let Some(major) = state::postgres_major(&pg.tag)
        && major != prev.postgres_major
    {
        return Err(Error::Conflict(format!(
            "this release bundles Postgres {major} but the existing database is Postgres {}. \
             Major Postgres upgrades need a data migration that this installer does not \
             perform yet",
            prev.postgres_major
        )));
    }
    Ok(())
}

/// Inputs of [`is_up_to_date`] beyond the container plan.
struct UpToDate<'a> {
    settings: &'a Settings,
    target: &'a Target,
    version: &'a Version,
    plan_noop: bool,
    cert_sans: &'a [String],
    /// A secret (master key, setup token), prerequisite or the local
    /// agent still needs work.
    pending: bool,
    now: OffsetDateTime,
}

/// Whether a re-run has nothing to do: the containers match (`plan_noop`)
/// and nothing that lives outside them changed either — the recorded
/// settings, secrets, and the bootstrap certificate (names from
/// `--san`/`--host`, upcoming expiry).
fn is_up_to_date(previous: Option<&InstallState>, u: &UpToDate<'_>) -> bool {
    let settings = u.settings;
    u.plan_noop
        && !u.pending
        && previous.is_some_and(|p| {
            p.status == Status::Installed
                && p.version == *u.version
                && p.port == settings.port
                && p.join_port
                    .unwrap_or(kubeify_core::join_token::DEFAULT_JOIN_PORT)
                    == settings.join_port
                && p.bind == settings.bind
                && p.host == settings.host
                && p.extra_sans == settings.extra_sans
                && p.registry == settings.registry
                && p.internal_subnet.as_deref() == Some(settings.internal_subnet.as_str())
                && p.edge_subnet.as_deref() == Some(settings.edge_subnet.as_str())
                && p.download_url == settings.download_url
                && p.dashboard_url == settings.dashboard_url()
                && p.panel_domain == settings.panel_domain
                && p.public_url == settings.public_url
                && p.mode == u.target.mode
                && p.mesh == u.target.mesh
                && p.kubeconfig == u.target.kubeconfig
                && p.database == u.target.database.state()
                && p.database_allow_insecure_tls == u.target.database_allow_insecure_tls
                && p.master_key_created_at.is_some()
                && p.tls
                    .as_ref()
                    .is_some_and(|t| t.reusable_for(u.cert_sans, u.now))
        })
}

fn version() -> Result<Version> {
    crate::VERSION
        .parse()
        .map_err(|e| Error::Invalid(format!("this binary has an invalid version: {e}")))
}

/// Work `kubeify restore` does after the images are pulled and before the
/// containers start (step 8): it brings up the bundled Postgres alone and
/// loads the backup into it, so the server never starts on an empty
/// database.
#[async_trait::async_trait]
pub trait BeforeStart: Send + Sync {
    /// Runs before step 8. `desired` is the stack step 8 creates.
    async fn before_start(&self, docker: &dyn DockerApi, desired: &stack::Stack) -> Result<()>;
}

/// Runs `kubeify install`.
pub async fn run(cli: &Cli, args: &InstallArgs) -> Result<ExitCode> {
    check_release_flag(args.version.as_ref(), crate::VERSION)?;
    run_with(cli, args, None).await
}

/// `kubeify install --version X`: this CLI installs its own release; any
/// other is refused before anything happens, with where to get it.
fn check_release_flag(requested: Option<&semver::Version>, own: &str) -> Result<()> {
    match requested {
        Some(v) if v.to_string() != own => Err(Error::Invalid(format!(
            "this kubeify CLI installs Kubeify {own}, not {v}; nothing was changed. To install \
             {v}, run install.sh with --version {v} (it downloads that release's CLI), or on a \
             host where Kubeify is installed: kubeify update --version {v}"
        ))),
        _ => Ok(()),
    }
}

/// Runs `kubeify install` with a [`BeforeStart`] hook (`kubeify restore`).
pub async fn run_with(
    cli: &Cli,
    args: &InstallArgs,
    hook: Option<&dyn BeforeStart>,
) -> Result<ExitCode> {
    let total = STEPS.len();
    let layout = Layout::new(&cli.state_dir);
    let root = host::is_root();

    let s = STEPS[0];
    ui::step(1, total, s);
    host::check_platform().map_err(|e| e.in_step(s))?;
    if !root && !args.dry_run {
        return Err(Error::NotRoot("install").in_step(s));
    }
    let log_file: Option<PathBuf> = (!args.dry_run).then(|| cli.log_file.clone());
    crate::logging::init(log_file.as_deref(), cli.verbose).map_err(|e| e.in_step(s))?;
    tracing::info!(
        version = crate::VERSION,
        commit = crate::BUILD_COMMIT,
        "kubeify install started"
    );

    let prereqs_touched = Cell::new(false);
    let result = install(cli, args, &layout, root, &prereqs_touched, hook).await;
    if let Err(e) = &result {
        ui::error(&e.to_string(), log_file.as_deref());
        if e.step()
            .is_some_and(|s| STEPS[FIRST_CHANGING_STEP..].contains(&s))
        {
            ui::out(
                "\nNothing was deleted. Fix the problem above, then run `kubeify install` again: \
                 it resumes and repairs the partial installation. `kubeify status` shows what is \
                 running; `kubeify uninstall` removes it.",
            );
        } else if prereqs_touched.get() {
            ui::out(
                "\nKubeify itself was not installed. Prerequisites installed before the failure \
                 stay installed (see above); fix the problem and run the installer again.",
            );
        } else {
            ui::out("\nNo changes were made to this server.");
        }
        return Ok(ExitCode::FAILURE);
    }
    result
}

/// Steps 1–2: preflight, then ask-before-install. Returns the facts and
/// report to continue with and the titles of the remedies applied.
async fn preflight_and_prerequisites(
    args: &InstallArgs,
    target: &Target,
    prefix: &str,
    touched: &Cell<bool>,
) -> Result<(Facts, Report, Vec<String>)> {
    let total = STEPS.len();
    let probe = SystemProbe;
    let (facts, report) = super::preflight::check(&probe, target, prefix).await;
    super::preflight::print_report(&report);

    let s = STEPS[1];
    ui::step(2, total, s);
    let remedies = prereq::plan(&report, &facts);
    if remedies.is_empty() {
        ui::detail("nothing to install");
        let blocked = super::preflight::print_manual_steps(&report, &remedies, &[]);
        if blocked && !args.dry_run {
            return Err(blocked_error().in_step(STEPS[0]));
        }
        return Ok((facts, report, Vec::new()));
    }
    if args.dry_run {
        super::preflight::ask_and_fix(
            &remedies,
            super::preflight::FixMode::DryRun,
            &SystemExecutor,
        )?;
        super::preflight::print_manual_steps(&report, &remedies, &[]);
        return Ok((facts, report, Vec::new()));
    }
    // Install nothing when something that cannot be fixed automatically
    // blocks the install anyway.
    if report.blocking().count() > 0 {
        super::preflight::print_manual_steps(&report, &remedies, &[]);
        return Err(blocked_error().in_step(STEPS[0]));
    }
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    let outcome = match super::preflight::ask_and_fix(
        &remedies,
        super::preflight::FixMode::Apply(answer),
        &SystemExecutor,
    ) {
        Ok(o) => o,
        Err(e) => {
            if !matches!(e, Error::Aborted(_)) {
                touched.set(true);
            }
            return Err(e.in_step(s));
        }
    };
    if !outcome.installed.is_empty() {
        touched.set(true);
    }
    let docker_changed = remedies.iter().any(|r| {
        matches!(r.fix, Fixable::InstallDocker | Fixable::StartDocker)
            && outcome.installed.contains(&r.title)
    });
    if docker_changed {
        ui::detail("waiting for the Docker Engine API");
        if !super::preflight::wait_for_docker(&probe, prefix, Duration::from_secs(90)).await {
            return Err(Error::DockerUnavailable(
                "Docker was installed but its API did not answer within 90 seconds; check \
                 `systemctl status docker`"
                    .into(),
            )
            .in_step(s));
        }
    }
    let (facts, report) = if outcome.installed.is_empty() {
        (facts, report)
    } else {
        ui::out("\nPreflight after installing prerequisites:");
        let (f, r) = super::preflight::check(&probe, target, prefix).await;
        super::preflight::print_report(&r);
        (f, r)
    };
    if super::preflight::print_manual_steps(&report, &remedies, &outcome.declined) {
        return Err(blocked_error().in_step(STEPS[0]));
    }
    Ok((facts, report, outcome.installed))
}

fn blocked_error() -> Error {
    Error::Conflict(
        "the preflight found problems that block the install; follow the manual steps above, \
         then run the installer again"
            .into(),
    )
}

#[allow(clippy::too_many_lines)]
async fn install(
    cli: &Cli,
    args: &InstallArgs,
    layout: &Layout,
    root: bool,
    touched: &Cell<bool>,
    hook: Option<&dyn BeforeStart>,
) -> Result<ExitCode> {
    let total = STEPS.len();
    let now = OffsetDateTime::now_utc();
    let target_version = version()?;

    // 1–2. Preflight and prerequisites.
    let s = STEPS[0];
    let previous = match state::load(layout) {
        Ok(p) => p,
        Err(e) if !root => {
            ui::warn(&format!(
                "cannot read the existing install state as non-root: {e}"
            ));
            None
        }
        Err(e) => return Err(e.in_step(s)),
    };
    let fw_choice = firewall_choice(args, previous.as_ref());
    // An unfinished `kubeify restore` must finish first: installing now
    // would start the server on an empty database.
    if root && hook.is_none() {
        super::restore::refuse_during_restore(layout).map_err(|e| e.in_step(s))?;
    }
    let target = Target::resolve(&args.target, previous.as_ref(), &|| {
        super::preflight::stored_database_url(layout)
    })
    .map_err(|e| e.in_step(s))?;
    let prefix = previous
        .as_ref()
        .map_or_else(|| DEFAULT_PREFIX.to_owned(), |p| p.prefix.clone());
    let (facts, report, installed_now) =
        preflight_and_prerequisites(args, &target, &prefix, touched).await?;
    if args.dry_run {
        if report.blocking().count() > 0 {
            ui::out("\nDry run: the install would stop here until the problems above are fixed.");
            return Ok(ExitCode::FAILURE);
        }
        if !matches!(facts.docker.engine, EngineState::Running { .. }) {
            ui::out(&format!(
                "\nDry run: Docker Engine is not running yet, so the plan stops here. After the \
                 prerequisites, install would verify the signed release manifest and create the \
                 containers {prefix}-postgres, {prefix}-server, {prefix}-web and {prefix}-traefik \
                 (only Traefik publishes a port: {}/tcp). Nothing was changed.",
                target.port
            ));
            return Ok(ExitCode::SUCCESS);
        }
    }

    // 3. Docker + existing state.
    let s = STEPS[2];
    ui::step(3, total, s);
    let (engine, info) = super::connect_docker().await.map_err(|e| e.in_step(s))?;
    ui::detail(&format!(
        "Docker Engine {} (API {})",
        info.version, info.api_version
    ));
    if let Some(p) = &previous {
        ui::detail(&format!(
            "found an existing installation: Kubeify {} ({:?})",
            p.version, p.status
        ));
    }

    // 4. Manifest.
    let s = STEPS[3];
    ui::step(4, total, s);
    let existing_subnet = engine
        .network(&stack::Names::new(&prefix).internal_network())
        .await
        .map_err(|e| Error::from(e).in_step(s))?
        .and_then(|n| n.subnet);
    let existing_edge_subnet = engine
        .network(&stack::Names::new(&prefix).edge_network())
        .await
        .map_err(|e| Error::from(e).in_step(s))?
        .and_then(|n| n.subnet);
    let mut settings = Settings::resolve(
        args,
        &target,
        previous.as_ref(),
        host::primary_ip().map(|ip| ip.to_string()),
        existing_subnet,
        existing_edge_subnet,
    )
    .map_err(|e| e.in_step(s))?;
    let kms = crate::kms::resolve(
        &args.kms,
        previous.is_some(),
        previous.as_ref().and_then(|p| p.vault_transit.as_ref()),
    )
    .map_err(|e| e.in_step(s))?;
    settings.vault_transit = kms.target.clone();
    let dev_key = match &args.dev_trust_key {
        Some(p) => Some((
            p.clone(),
            std::fs::read_to_string(p).map_err(|e| Error::io(p, e).in_step(s))?,
        )),
        None => None,
    };
    let (key, dev) = trust::resolve(
        trust::embedded(),
        &settings.download_url,
        dev_key.as_ref().map(|(p, t)| (p.as_path(), t.as_str())),
    )
    .map_err(|e| e.in_step(s))?;
    if dev {
        ui::warn(
            "DEVELOPMENT BUILD: verifying with a development key from --dev-trust-key. \
             This must never be used for real installations.",
        );
    }
    let source = ReleaseSource::new(&settings.download_url);
    ui::detail(&format!(
        "fetching {}",
        source.file_url(&target_version, MANIFEST_FILE)
    ));
    let fetch_version = target_version.clone();
    // `kubeify update`/`rollback` hand over an already downloaded (or
    // uploaded) signed manifest; it is verified here all the same.
    let (manifest, manifest_bytes, signature) =
        match std::env::var_os(crate::selfupdate::ENV_MANIFEST_DIR) {
            Some(dir) => crate::selfupdate::read_manifest_dir(
                std::path::Path::new(&dir),
                &key,
                &fetch_version,
            )
            .map_err(|e| e.in_step(s))?,
            None => {
                tokio::task::spawn_blocking(move || source.fetch_manifest(&fetch_version, &key))
                    .await
                    .map_err(|e| Error::Invalid(format!("download task failed: {e}")).in_step(s))?
                    .map_err(|e| e.in_step(s))?
            }
        };
    ui::detail(&format!(
        "signature OK: Kubeify {} ({} channel, released {})",
        manifest.version,
        manifest.channel,
        manifest.released_at.date()
    ));
    match std::env::var(crate::selfupdate::ENV_ROLLBACK_FROM) {
        // `kubeify rollback` / an automatic rollback: back to the recorded
        // previous release while the newer one's contract migrations have
        // not run (expand/contract keeps the database usable for it).
        Ok(from) => {
            let from: Version = from
                .parse()
                .map_err(|e| Error::Invalid(format!("rollback source: {e}")).in_step(s))?;
            crate::selfupdate::check_rollback(layout, &from, &manifest.version)
                .map_err(|e| e.in_step(s))?;
        }
        Err(_) => check_compatibility(previous.as_ref(), &manifest).map_err(|e| e.in_step(s))?,
    }

    // 5. Plan.
    let s = STEPS[4];
    ui::step(5, total, s);
    let names = stack::Names::new(&prefix);
    let db_has_data = match &target.database {
        DatabaseSetting::Bundled => {
            check_secret_consistency(&engine, layout, &prefix)
                .await
                .map_err(|e| e.in_step(s))?;
            engine
                .volume(&names.postgres_volume())
                .await
                .map_err(|e| Error::from(e).in_step(s))?
                .is_some()
        }
        DatabaseSetting::External { .. } => facts
            .database
            .as_ref()
            .and_then(|d| d.result.as_ref().ok())
            .is_some_and(|i| i.initialized),
    };
    let mk_path = secrets::master_key_path(layout);
    let master_key = if root {
        let file = host::read_optional(&mk_path).map_err(|e| e.in_step(s))?;
        let file_plan = || {
            secrets::plan_master_key(
                file.as_deref(),
                previous
                    .as_ref()
                    .is_some_and(|p| p.master_key_created_at.is_some()),
                db_has_data,
                previous.is_some(),
                &mk_path,
            )
        };
        Some(
            crate::kms::plan(kms.target.is_some(), kms.transition, file_plan)
                .map_err(|e| e.in_step(s))?,
        )
    } else if kms.transition != crate::kms::Transition::Unchanged {
        return Err(Error::Invalid("moving the secrets master key needs root".into()).in_step(s));
    } else {
        None
    };
    let token_hash = secrets::setup_token_hash_path(layout);
    let issue_token = root && (args.new_setup_token || !token_hash.exists());

    let images =
        Images::from_manifest(&manifest, settings.registry.as_deref()).map_err(|e| e.in_step(s))?;
    // `kept`: the stack as it should look with the remembered mesh address.
    // A host change keeps it only while this host's mesh route is verified
    // live right now (`verified_mesh_route`): then Traefik keeps its mesh
    // entrypoint and the control route stays on the mesh. Otherwise it
    // starts from the public control route (see `unverified`) and step 10
    // moves it to the mesh once that is verified live.
    let live = (root && agent::systemd_available())
        .then(|| super::status::LiveChecks::probe(&AgentLayout::default()));
    let agent_verified = match (&previous, &live) {
        (Some(p), Some(l)) if hook.is_none() => verified_mesh_route(p, l),
        _ => None,
    };
    // The agent's checks do not see the address itself: an established
    // connection outlives it and `mesh status` reports the assignment.
    let mesh_route = agent_verified.clone().filter(|a| address_on_host(a));
    let mesh_lost = agent_verified.is_some() && mesh_route.is_none();
    if let Some(addr) = agent_verified.as_ref().filter(|_| mesh_lost) {
        ui::detail(&format!(
            "the mesh address {addr} is not on this host now: starting from the public control \
             route"
        ));
    }
    let cfg = settings.stack_config(&prefix, layout, &manifest.version, target.database.mode());
    let kept = stack::build(&cfg, &images);
    let mut kept_plan = reconcile::plan(&engine, &kept)
        .await
        .map_err(|e| e.in_step(s))?;
    let traefik_name = names.container("traefik");
    // traefik.yml is read at start only (the dynamic directory is
    // watched): a new static configuration restarts Traefik.
    let static_changed = static_config_changed(layout, &settings);
    if static_changed {
        restart_for_static_config(&mut kept_plan, &traefik_name);
    }
    let change_settings = match &mesh_route {
        Some(_) => settings.clone(),
        None => unverified(&settings),
    };
    let (desired, plan) = if change_settings.mesh.address == settings.mesh.address {
        (kept, kept_plan.clone())
    } else {
        let cfg = change_settings.stack_config(
            &prefix,
            layout,
            &manifest.version,
            target.database.mode(),
        );
        let desired = stack::build(&cfg, &images);
        let mut plan = reconcile::plan(&engine, &desired)
            .await
            .map_err(|e| e.in_step(s))?;
        if static_changed {
            restart_for_static_config(&mut plan, &traefik_name);
        }
        (desired, plan)
    };
    if let Some(addr) = &mesh_route {
        ui::detail(&format!(
            "this host's agent is connected through the mesh endpoint {addr}:{}: the control \
             route stays on the mesh",
            kubeify_core::mesh::MESH_CONTROL_PORT
        ));
    }
    let traefik_kept = plan
        .containers
        .iter()
        .any(|(n, a)| *n == traefik_name && *a == ContainerAction::Keep);
    let join_port_busy = settings.join_port != 0
        && settings.join_port != settings.port
        && !host::port_free(settings.bind, settings.join_port);
    if !traefik_kept && join_port_busy {
        let ours = engine
            .container(&traefik_name)
            .await
            .map_err(|e| Error::from(e).in_step(s))?;
        if ours.is_none() {
            return Err(Error::Conflict(format!(
                "port {} on {} (the agent join endpoint) is already in use by another \
                 program; free it, choose another port with --join-port, or pass \
                 --join-port 0 to let servers join through port {}",
                settings.join_port, settings.bind, settings.port
            ))
            .in_step(s));
        }
    }
    if !traefik_kept && !host::port_free(settings.bind, settings.port) {
        // Our own (stopped or outdated) Traefik may hold the port; anything
        // else is a conflict the user must resolve.
        let ours = engine
            .container(&traefik_name)
            .await
            .map_err(|e| Error::from(e).in_step(s))?;
        if ours.is_none() {
            return Err(Error::Conflict(format!(
                "port {} on {} is already in use by another program; free it or choose \
                 another port with --port",
                settings.port, settings.bind
            ))
            .in_step(s));
        }
    }
    let first_line = match &previous {
        None => format!("Install Kubeify {} on this server:", manifest.version),
        Some(p) if p.version == manifest.version => {
            format!(
                "Repair Kubeify {} (reconcile containers to the signed release):",
                p.version
            )
        }
        Some(p) => format!("Upgrade Kubeify {} -> {}:", p.version, manifest.version),
    };
    let up_to_date = is_up_to_date(
        previous.as_ref(),
        &UpToDate {
            settings: &settings,
            target: &target,
            version: &manifest.version,
            plan_noop: kept_plan.is_noop(),
            cert_sans: &settings.cert_sans(host::hostname()),
            pending: master_key.is_none_or(MasterKeyPlan::changes)
                || kms.credentials.given()
                || hook.is_some()
                || issue_token
                || !installed_now.is_empty()
                || local_agent_pending(root)
                || mesh_lost
                || network_pending(previous.as_ref(), live.as_ref(), fw_choice),
            now,
        },
    );
    let shown = if up_to_date { &kept_plan } else { &plan };
    ui::out(&format!("\n{first_line}\n{shown}"));
    ui::out(&plan_details(
        &settings,
        &target,
        layout,
        master_key,
        issue_token,
        root,
    ));
    if args.dry_run {
        ui::out("Dry run: nothing was changed.");
        return Ok(ExitCode::SUCCESS);
    }
    if up_to_date {
        ui::out(&format!(
            "Kubeify {} is installed and up to date; nothing to do.",
            manifest.version
        ));
        return Ok(ExitCode::SUCCESS);
    }
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    let question = match &previous {
        None => "Proceed with the installation?",
        Some(_) => "Proceed?",
    };
    if !prompt::confirm(answer, question).map_err(|e| e.in_step(s))? {
        return Err(Error::Aborted("cancelled; nothing was changed".into()).in_step(s));
    }
    // The plan keeps Traefik's mesh entrypoint on this address: it must
    // still exist (Docker cannot publish a port on a missing address), also
    // after a long wait at the prompt. Step 8 checks it again right before
    // Traefik starts (`start_with_kept_route`).
    if let Some(addr) = &mesh_route
        && (agent::mesh_address(&AgentLayout::default()).as_ref() != Some(addr)
            || !address_on_host(addr))
    {
        return Err(Error::Conflict(format!(
            "this host's mesh address {addr} is not up any more; nothing was changed. Run \
             `kubeify install` again (it starts from the public control route then)"
        ))
        .in_step(s));
    }
    // A plain upgrade replaces this host's control plane: one host
    // replacement at a time, never during an update run (DS 7–8 N4). The
    // nested installs of `kubeify update` (`ENV_MANAGED`) and `kubeify
    // rollback` (`ENV_ROLLBACK_FROM`) take none: their caller took the
    // lease before (a dashboard run's host half holds the run's lock
    // instead), DS 7–8 N9. A `kubeify restore` (`hook`) checks for an
    // active run itself before it replaces a live installation.
    let lease = match &previous {
        Some(p)
            if root
                && hook.is_none()
                && p.version != manifest.version
                && std::env::var_os(crate::selfupdate::ENV_MANAGED).is_none()
                && std::env::var_os(crate::selfupdate::ENV_ROLLBACK_FROM).is_none() =>
        {
            crate::selfupdate::take_install_lease(&engine, &prefix)
                .await
                .map_err(|e| e.in_step(s))?
        }
        _ => None,
    };

    // 6..9 change the host; record progress so failures are visible.
    let writer = FileWriter {
        ownership: if root {
            Ownership::Strict
        } else {
            Ownership::Relaxed
        },
    };
    let mut prerequisites_installed = previous
        .as_ref()
        .map(|p| p.prerequisites_installed.clone())
        .unwrap_or_default();
    for p in installed_now {
        if !prerequisites_installed.contains(&p) {
            prerequisites_installed.push(p);
        }
    }
    let mut st = InstallState {
        schema: STATE_SCHEMA,
        status: Status::Installing,
        failed_step: None,
        error: None,
        version: manifest.version.clone(),
        previous_version: previous
            .as_ref()
            .filter(|p| p.status == Status::Installed)
            .map(|p| p.version.clone())
            .or_else(|| previous.as_ref().and_then(|p| p.previous_version.clone())),
        prefix: prefix.clone(),
        port: settings.port,
        bind: settings.bind,
        host: settings.host.clone(),
        extra_sans: settings.extra_sans.clone(),
        registry: settings.registry.clone(),
        internal_subnet: Some(settings.internal_subnet.clone()),
        edge_subnet: Some(settings.edge_subnet.clone()),
        download_url: settings.download_url.clone(),
        dashboard_url: settings.dashboard_url(),
        tls: previous.as_ref().and_then(|p| p.tls.clone()),
        postgres_major: manifest
            .dependency(DEP_POSTGRES)
            .ok()
            .and_then(|d| state::postgres_major(&d.tag))
            .unwrap_or(0),
        mode: target.mode,
        mesh: target.mesh,
        panel_domain: settings.panel_domain.clone(),
        public_url: settings.public_url.clone(),
        database: target.database.state(),
        kubeconfig: target.kubeconfig.clone(),
        master_key_created_at: previous.as_ref().and_then(|p| p.master_key_created_at),
        vault_transit: previous.as_ref().and_then(|p| p.vault_transit.clone()),
        setup_token_issued_at: previous.as_ref().and_then(|p| p.setup_token_issued_at),
        join_port: Some(settings.join_port),
        local_agent: previous.as_ref().and_then(|p| p.local_agent.clone()),
        mesh_cidr: (!settings.mesh.cidr.is_empty()).then(|| settings.mesh.cidr.clone()),
        // Kept when the mesh route was verified live before the plan
        // (`verified_mesh_route`); otherwise claimed again only once step
        // 10 verified it live.
        mesh_address: change_settings.mesh.address.clone(),
        mesh_joined: previous.as_ref().is_some_and(mesh_joined),
        tailscale_login_server: settings.mesh.tailscale_login_server.clone(),
        mesh_port: settings.mesh.listen_port,
        firewall: previous.as_ref().and_then(|p| p.firewall),
        firewall_pending: previous.as_ref().is_some_and(|p| p.firewall_pending),
        firewall_skip: Some(fw_choice.skips()),
        // Cleared in step 10 once Kubeify's firewall is gone.
        firewall_remove_pending: fw_choice == FirewallChoice::Remove,
        jobs_classes: settings.jobs_classes.clone(),
        jobs_class_kinds: settings.jobs_class_kinds.clone(),
        database_allow_insecure_tls: target.database_allow_insecure_tls,
        prerequisites_installed,
        installed_at: previous.as_ref().map_or(now, |p| p.installed_at),
        updated_at: now,
    };
    let tailscale_key = match &args.tailscale_auth_key_file {
        Some(p) => Some(
            std::fs::read_to_string(p)
                .map_err(|e| Error::io(p, e).in_step(STEPS[5]))?
                .trim()
                .to_owned(),
        ),
        None => None,
    };
    let outcome = change_host(
        &engine,
        &writer,
        layout,
        &HostChange {
            settings: &change_settings,
            database: &target.database,
            manifest_bytes: &manifest_bytes,
            signature: &signature,
            desired: &desired,
            plan: &plan,
            master_key,
            issue_token,
            manifest: &manifest,
            prefix: &prefix,
            root,
            tailscale_auth_key: tailscale_key.as_deref(),
            kms: &kms,
            firewall: fw_choice,
            answer,
            before_start: hook,
            restart_traefik: static_changed,
        },
        &mut st,
        now,
    )
    .await;
    if let Some(holder) = &lease {
        crate::selfupdate::release_install_lease(&engine, &prefix, holder).await;
    }
    match outcome {
        Ok(token) => {
            if root {
                crate::selfupdate::after_install(
                    &engine,
                    &writer,
                    layout,
                    &prefix,
                    previous.as_ref().map(|p| &p.version),
                    &manifest,
                    &manifest_bytes,
                    &signature,
                    dev_key.as_ref().map(|(p, t)| (p.as_path(), t.as_str())),
                )
                .await;
            }
            print_summary(&st, cli.log_file.as_path(), token.as_ref());
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            st.status = Status::Failed;
            st.failed_step = e.step().map(str::to_owned);
            st.error = Some(e.to_string());
            st.updated_at = OffsetDateTime::now_utc();
            if let Err(save_err) = state::save(&writer, layout, &st) {
                ui::warn(&format!(
                    "could not record the failure in the install state: {save_err}"
                ));
            }
            Err(e)
        }
    }
}

/// Splits a plan into the bundled database's part (networks, volumes,
/// removals and the Postgres container) and the rest of the containers, so
/// the database role can be set up in between.
fn split_database_first(plan: &Plan, instance: &str) -> (Plan, Plan) {
    let postgres = stack::Names::new(instance).container("postgres");
    let (db, others): (Vec<_>, Vec<_>) = plan
        .containers
        .iter()
        .cloned()
        .partition(|(name, _)| *name == postgres);
    (
        Plan {
            containers: db,
            ..plan.clone()
        },
        Plan {
            containers: others,
            ..Plan::default()
        },
    )
}

/// The non-container part of the plan.
fn plan_details(
    settings: &Settings,
    target: &Target,
    layout: &Layout,
    master_key: Option<MasterKeyPlan>,
    issue_token: bool,
    root: bool,
) -> String {
    let mut s = format!(
        "  Dashboard:    {} (port {} is the only one opened on this host)\n",
        settings.dashboard_url(),
        settings.port
    );
    s.push_str(&format!(
        "  Database:     {}\n",
        match &target.database {
            DatabaseSetting::Bundled => "bundled PostgreSQL container".to_owned(),
            DatabaseSetting::External { url } => format!("external, {}", extdb::redact(url)),
        }
    ));
    s.push_str(&format!(
        "  Mode:         {} (mesh: {}, set up when a second server joins)\n",
        target.mode.as_str(),
        target.mesh.as_str()
    ));
    if let Some(u) = &settings.public_url {
        s.push_str(&format!(
            "  Public URL:   {u} (server.public_base_url: new GitHub Apps' webhooks, the \
             dashboard origin, passkeys)\n"
        ));
    }
    if let Some(d) = &settings.panel_domain {
        s.push_str(&format!(
            "  Panel domain: {d} (stored; enable it in Settings once DNS points here)\n"
        ));
    }
    let mk = secrets::master_key_path(layout);
    s.push_str(&match master_key {
        Some(MasterKeyPlan::Create) => format!(
            "  Master key:   create {} (encrypts stored secrets; back it up)\n",
            mk.display()
        ),
        Some(MasterKeyPlan::Keep) => format!("  Master key:   keep {}\n", mk.display()),
        Some(MasterKeyPlan::External) => format!(
            "  Master key:   wrapped by Vault Transit {} (no key file)\n",
            crate::kms::describe(settings.vault_transit.as_ref())
        ),
        Some(MasterKeyPlan::ToKms) => format!(
            "  Master key:   move {} to Vault Transit {} (the key file is deleted once the \
             server runs with Vault; no secret is re-encrypted)\n",
            mk.display(),
            crate::kms::describe(settings.vault_transit.as_ref())
        ),
        Some(MasterKeyPlan::FromKms) => format!(
            "  Master key:   move from Vault Transit back to {} (no secret is re-encrypted)\n",
            mk.display()
        ),
        None => "  Master key:   (run as root to check)\n".to_owned(),
    });
    s.push_str(if issue_token {
        "  Setup token:  a new one-time token is printed at the end\n"
    } else if root {
        "  Setup token:  unchanged (issue a new one with --new-setup-token)\n"
    } else {
        "  Setup token:  (run as root to check)\n"
    });
    s.push_str(&format!(
        "  Config and secrets: {}\n",
        layout.base.display()
    ));
    s
}

/// What [`change_host`] applies.
struct HostChange<'a> {
    settings: &'a Settings,
    database: &'a DatabaseSetting,
    manifest_bytes: &'a [u8],
    signature: &'a str,
    desired: &'a stack::Stack,
    plan: &'a Plan,
    master_key: Option<MasterKeyPlan>,
    issue_token: bool,
    manifest: &'a Manifest,
    prefix: &'a str,
    root: bool,
    /// `--tailscale-auth-key-file` contents.
    tailscale_auth_key: Option<&'a str>,
    /// `--master-key-provider` and the Vault settings.
    kms: &'a crate::kms::Resolved,
    /// What this run does with the host firewall (`--firewall`, else the
    /// remembered choice).
    firewall: FirewallChoice,
    /// `--yes`.
    answer: Answer,
    /// `kubeify restore`: runs before step 8.
    before_start: Option<&'a dyn BeforeStart>,
    /// Traefik's static configuration changes: recreate it even when its
    /// container spec is unchanged ([`restart_for_static_config`]).
    restart_traefik: bool,
}

/// Upgrading from a release with the separate dashboard container
/// ([`stack::LEGACY_WEB`]): once the new server is ready, the bootstrap
/// routes send the dashboard to it; when Traefik does (it reloads the file
/// within seconds), the old container is removed. Until then the old
/// container keeps serving, so the dashboard is never unrouted. Its image
/// stays, like every earlier release's, for `kubeify rollback` (the old
/// release's installer recreates the container from it, offline too).
async fn move_dashboard_to_server(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    local: &str,
    legacy_web: &str,
) -> Result<()> {
    write_bootstrap_routes(writer, layout, &stack::upstreams())?;
    ui::detail("the dashboard is served by kubeify-server now; waiting for Traefik to switch");
    let pem_path = layout.traefik_dir().join("certs/bootstrap.crt");
    let pem = std::fs::read(&pem_path).map_err(|e| Error::io(&pem_path, e))?;
    let base = local.to_owned();
    tokio::task::spawn_blocking(move || {
        probe_dashboard_on_server(&base, &pem, 60, Duration::from_secs(1))
    })
    .await
    .map_err(|e| Error::Invalid(format!("check task failed: {e}")))??;
    ui::detail(&format!(
        "removing the old dashboard container {legacy_web}"
    ));
    docker.stop_container(legacy_web, 30).await?;
    docker.remove_container(legacy_web).await?;
    Ok(())
}

/// What a run does with the host firewall (n83).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirewallChoice {
    /// Offer Kubeify's firewall (keep it when it is already in force).
    Offer,
    /// The remembered `--firewall=skip`: the admin manages the firewall;
    /// nothing is applied or removed.
    Skip,
    /// `--firewall=skip` passed on this run: as [`Self::Skip`], and a
    /// firewall Kubeify applied earlier is removed.
    Remove,
}

impl FirewallChoice {
    /// The admin manages the firewall.
    const fn skips(self) -> bool {
        matches!(self, Self::Skip | Self::Remove)
    }
}

/// `--firewall` (`--no-firewall` is the old spelling of `skip`), else the
/// choice `install.json` remembers ([`InstallState::firewall_skipped`]),
/// else offer. Only the flag changes what is remembered: every later run —
/// a repair, `kubeify install` as an upgrade, the `install --yes` of
/// `kubeify update` and the panel's self-update — keeps it.
fn firewall_choice(args: &InstallArgs, previous: Option<&InstallState>) -> FirewallChoice {
    match (args.no_firewall, args.firewall) {
        (true, _) | (false, Some(FirewallMode::Skip)) => FirewallChoice::Remove,
        (false, Some(FirewallMode::Ask)) => FirewallChoice::Offer,
        // A removal an earlier `--firewall=skip` asked for has not
        // succeeded yet: keep trying.
        (false, None) if previous.is_some_and(|p| p.firewall_remove_pending) => {
            FirewallChoice::Remove
        }
        (false, None) if previous.is_some_and(InstallState::firewall_skipped) => {
            FirewallChoice::Skip
        }
        (false, None) => FirewallChoice::Offer,
    }
}

async fn change_host(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    c: &HostChange<'_>,
    st: &mut InstallState,
    now: OffsetDateTime,
) -> Result<Option<SetupToken>> {
    let total = STEPS.len();
    // An upgrade from a release with the separate dashboard container: the
    // dashboard stays on it until the new server serves it (step 8).
    let legacy_web = Names::new(c.prefix).container(stack::LEGACY_WEB);
    let replaces_web = c.plan.remove_containers.contains(&legacy_web);
    let upstreams = if replaces_web {
        stack::legacy_upstreams()
    } else {
        stack::upstreams()
    };

    let s = STEPS[5];
    ui::step(6, total, s);
    let files = (|| {
        writer.ensure_dir(&layout.base, Some((0, 0)))?;
        state::save(writer, layout, st)?;
        writer.ensure_dir(&layout.release_dir(), Some((0, 0)))?;
        writer.write(
            &layout.release_dir().join(MANIFEST_FILE),
            c.manifest_bytes,
            0o600,
            Some((0, 0)),
        )?;
        writer.write(
            &layout.release_dir().join(SIGNATURE_FILE),
            c.signature.as_bytes(),
            0o600,
            Some((0, 0)),
        )?;
        let sans = c.settings.cert_sans(host::hostname());
        let info = write_host_files(
            writer,
            layout,
            &sans,
            st.tls.as_ref(),
            now,
            c.database,
            // Public until step 10 verified the mesh route live (F1: a
            // remembered mesh address may be down now), unless it was
            // verified live before the plan (`verified_mesh_route`).
            control_routing(c.settings),
            &upstreams,
            traefik::websecure_proxy_trust(
                c.settings.join_port,
                c.settings.port,
                &c.settings.edge_subnet,
            ),
        )?;
        if let Some(key) = c.tailscale_auth_key {
            writer.write(
                &layout.server_secrets().join(stack::TAILSCALE_AUTH_KEY_FILE),
                key.trim().as_bytes(),
                0o400,
                Some((NONROOT_UID, NONROOT_UID)),
            )?;
        }
        if let Some(v) = &c.kms.target {
            crate::kms::write_files(writer, layout, v, &c.kms.credentials)?;
        }
        Ok::<CertInfo, Error>(info)
    })();
    let tls_info = files.map_err(|e| e.in_step(s))?;
    ui::detail(&format!(
        "bootstrap certificate for {}",
        tls_info.sans.join(", ")
    ));
    st.tls = Some(tls_info);
    if c.master_key == Some(MasterKeyPlan::Create) {
        secrets::create_master_key(writer, layout).map_err(|e| e.in_step(s))?;
        st.master_key_created_at = Some(now);
        ui::detail(&format!(
            "created the secrets master key {}",
            secrets::master_key_path(layout).display()
        ));
    }
    // Moving the master key runs in the server that still uses it, before
    // the server is replaced (crate::kms).
    crate::kms::migrate_before_rollout(docker, writer, layout, c.prefix, c.master_key)
        .await
        .map_err(|e| e.in_step(s))?;
    if c.master_key == Some(MasterKeyPlan::External) {
        st.master_key_created_at.get_or_insert(now);
    }
    st.vault_transit = c.kms.target.clone();
    let token = if c.issue_token {
        let t = SetupToken::generate().map_err(|e| e.in_step(s))?;
        secrets::write_setup_token_hash(writer, layout, &t).map_err(|e| e.in_step(s))?;
        st.setup_token_issued_at = Some(now);
        ui::detail("stored the hash of a new one-time setup token");
        Some(t)
    } else {
        None
    };
    state::save(writer, layout, st).map_err(|e| e.in_step(s))?;

    let s = STEPS[6];
    ui::step(7, total, s);
    let pulls = Plan {
        pulls: c.plan.pulls.clone(),
        ..Plan::default()
    };
    if pulls.pulls.is_empty() {
        ui::detail("all images are already present");
    }
    reconcile::apply(docker, c.desired, &pulls, ApplyOptions::default(), &|m| {
        ui::detail(m)
    })
    .await
    .map_err(|e| e.in_step(s))?;

    let s = STEPS[7];
    ui::step(8, total, s);
    let replanned = match c.before_start {
        Some(hook) => {
            hook.before_start(docker, c.desired)
                .await
                .map_err(|e| e.in_step(s))?;
            // The hook created part of the stack (networks, volumes, the
            // database): plan the rest against what exists now.
            Some(
                reconcile::plan(docker, c.desired)
                    .await
                    .map_err(|e| e.in_step(s))?,
            )
        }
        None => None,
    };
    let mut rest = Plan {
        pulls: Vec::new(),
        ..replanned.unwrap_or_else(|| c.plan.clone())
    };
    if c.restart_traefik {
        restart_for_static_config(&mut rest, &Names::new(c.prefix).container("traefik"));
    }
    // The old dashboard container goes only once the new server serves the
    // dashboard (below).
    rest.remove_containers
        .retain(|name| !replaces_web || *name != legacy_web);
    let legacy = replaces_web.then_some(legacy_web.as_str());
    let fallback = match c.database {
        // The database first, then its least-privilege role (created, or
        // repaired after an upgrade or a restore), then the server that
        // logs in as that role.
        DatabaseSetting::Bundled => {
            let (database, others) = split_database_first(&rest, &c.desired.instance);
            reconcile::apply(
                docker,
                c.desired,
                &database,
                ApplyOptions::default(),
                &|m| ui::detail(m),
            )
            .await
            .map_err(|e| e.in_step(s))?;
            stack::ensure_server_role(docker, c.prefix)
                .await
                .map_err(|e| e.in_step(s))?;
            ui::detail(&format!(
                "the server uses the database role {} (no superuser rights)",
                stack::SERVER_ROLE
            ));
            start_with_kept_route(docker, writer, layout, c, &others, st, legacy)
                .await
                .map_err(|e| e.in_step(s))?
        }
        DatabaseSetting::External { .. } => {
            start_with_kept_route(docker, writer, layout, c, &rest, st, legacy)
                .await
                .map_err(|e| e.in_step(s))?
        }
    };
    // From here on the run continues as one that started from the public
    // control route (step 10 moves it to the mesh once verified live).
    let fallback_change;
    let c = match &fallback {
        Some(fb) => {
            fallback_change = HostChange {
                settings: &fb.settings,
                desired: &fb.desired,
                plan: &fb.plan,
                ..*c
            };
            &fallback_change
        }
        None => c,
    };
    let local = c.settings.local_url();
    if replaces_web {
        move_dashboard_to_server(docker, writer, layout, &local, &legacy_web)
            .await
            .map_err(|e| e.in_step(s))?;
    }
    ui::detail(&format!(
        "checking {local}/api/v1/ready and {local}/ through Traefik"
    ));
    let pem_path = layout.traefik_dir().join("certs/bootstrap.crt");
    let pem = std::fs::read(&pem_path).map_err(|e| Error::io(&pem_path, e).in_step(s))?;
    tokio::task::spawn_blocking(move || probe_dashboard(&local, &pem, 90, Duration::from_secs(2)))
        .await
        .map_err(|e| Error::Invalid(format!("check task failed: {e}")).in_step(s))?
        .map_err(|e| e.in_step(s))?;
    ui::detail("the dashboard and API answer over HTTPS");
    // The server now logs in as its own role: drop the copy of the
    // superuser password older releases gave it.
    if matches!(c.database, DatabaseSetting::Bundled) {
        let legacy = layout
            .server_secrets()
            .join(stack::LEGACY_SERVER_DB_PASSWORD_FILE);
        match std::fs::remove_file(&legacy) {
            Ok(()) => ui::detail("removed the server's copy of the database superuser password"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => ui::warn(&format!("could not remove {}: {e}", legacy.display())),
        }
    }
    // The server runs with the new master key provider: drop the copy the
    // other provider used.
    crate::kms::cleanup_after_rollout(docker, layout, c.prefix, c.kms.target.is_some()).await;
    // Step 6 wrote the public control route (F1), or kept the verified
    // mesh route; the control plane reports what is actually routed (F5).
    let route = match c.settings.mesh.address {
        Some(_) => ControlRoute::Mesh,
        None => ControlRoute::Public,
    };
    report_control_route(docker, c.prefix, route).await;

    let s = STEPS[8];
    ui::step(9, total, s);
    match local_agent(docker, writer, c).await {
        Ok(Some(id)) => st.local_agent = Some(id),
        Ok(None) => {}
        Err(e) => return Err(e.in_step(s)),
    }

    let s = STEPS[9];
    ui::step(10, total, s);
    mesh_and_firewall(docker, writer, layout, c, st)
        .await
        .map_err(|e| e.in_step(s))?;

    let s = STEPS[10];
    ui::step(11, total, s);
    st.status = Status::Installed;
    st.failed_step = None;
    st.error = None;
    st.previous_version = None;
    st.updated_at = OffsetDateTime::now_utc();
    state::save(writer, layout, st).map_err(|e| e.in_step(s))?;
    // Kubeify self-backups carry these settings to a restore.
    let pg = Images::from_manifest(c.manifest, c.settings.registry.as_deref())
        .ok()
        .map(|i| i.postgres);
    super::backup::record_install(docker, st, pg).await;
    Ok(token)
}

/// Where a run that kept the verified mesh route (n82) continues from
/// after falling back to the public control route ([`start_with_kept_route`]).
struct PublicFallback {
    settings: Settings,
    desired: stack::Stack,
    plan: Plan,
}

/// What [`kept_route_apply`] did.
#[derive(Debug, PartialEq, Eq)]
enum KeptApply {
    /// The plan is applied.
    Applied,
    /// Traefik cannot (or did not) start with its mesh entrypoint: fall
    /// back to the public control route.
    FallBack,
}

/// Applies `part` (step 8's containers, Traefik among them). A run that
/// kept the verified mesh route (`kept`, n82) publishes Traefik's mesh
/// entrypoint on that address, which Docker refuses once the address is
/// gone (WireGuard may drop it while images pull, after the check at the
/// prompt): it is checked again (`mesh_up`) right before Traefik is
/// (re)started, and a rollout that fails while Traefik is not running is a
/// fallback too. Any other failure is returned.
async fn kept_route_apply(
    docker: &dyn DockerApi,
    desired: &stack::Stack,
    part: &Plan,
    kept: Option<&str>,
    traefik: &str,
    mesh_up: &dyn Fn(&str) -> bool,
) -> Result<KeptApply> {
    let report = |m: &str| ui::detail(m);
    let Some(addr) = kept else {
        reconcile::apply(docker, desired, part, ApplyOptions::default(), &report).await?;
        return Ok(KeptApply::Applied);
    };
    let starts_traefik = part
        .containers
        .iter()
        .any(|(n, a)| n == traefik && *a != ContainerAction::Keep);
    if starts_traefik && !mesh_up(addr) {
        ui::warn(&format!(
            "this host's mesh address {addr} is gone (Traefik cannot publish the mesh \
             entrypoint on it): continuing from the public control route"
        ));
        return Ok(KeptApply::FallBack);
    }
    let Err(e) = reconcile::apply(docker, desired, part, ApplyOptions::default(), &report).await
    else {
        return Ok(KeptApply::Applied);
    };
    let running = matches!(
        docker.container(traefik).await,
        Ok(Some(i)) if i.state == crate::docker::RunState::Running
    );
    if running {
        return Err(e);
    }
    ui::warn(&format!(
        "Traefik did not start with the mesh entrypoint on {addr} ({e}); retrying from the \
         public control route"
    ));
    Ok(KeptApply::FallBack)
}

/// [`kept_route_apply`] on this host, with the fallback: the public control
/// route is written, the mesh address is no longer claimed, and the stack
/// is rebuilt from [`unverified`] settings (no mesh entrypoint) and applied
/// once more, so the run ends where one that started from the public route
/// does (step 10 moves the route to the mesh once verified live).
async fn start_with_kept_route(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    c: &HostChange<'_>,
    part: &Plan,
    st: &mut InstallState,
    legacy_web: Option<&str>,
) -> Result<Option<PublicFallback>> {
    let traefik_name = Names::new(c.prefix).container("traefik");
    let kept = c.settings.mesh.address.as_deref();
    let mesh_up = |addr: &str| {
        agent::mesh_address(&AgentLayout::default()).as_deref() == Some(addr)
            && address_on_host(addr)
    };
    if kept_route_apply(docker, c.desired, part, kept, &traefik_name, &mesh_up).await?
        == KeptApply::Applied
    {
        return Ok(None);
    }
    let settings = unverified(c.settings);
    writer.write(
        &layout.traefik_dir().join("dynamic/agents.yml"),
        traefik::agent_routes("server", control_routing(&settings)).as_bytes(),
        0o400,
        Some((NONROOT_UID, NONROOT_UID)),
    )?;
    st.mesh_address = None;
    state::save(writer, layout, st)?;
    let images = Images::from_manifest(c.manifest, settings.registry.as_deref())?;
    let cfg = settings.stack_config(c.prefix, layout, &c.manifest.version, c.database.mode());
    let desired = stack::build(&cfg, &images);
    let plan = public_fallback_plan(
        docker,
        &desired,
        &traefik_name,
        c.restart_traefik,
        legacy_web,
    )
    .await?;
    reconcile::apply(docker, &desired, &plan, ApplyOptions::default(), &|m| {
        ui::detail(m)
    })
    .await?;
    Ok(Some(PublicFallback {
        settings,
        desired,
        plan,
    }))
}

/// The plan of [`start_with_kept_route`]'s fallback, against what exists
/// now (a failed attempt may have replaced part of the stack): as step 8's,
/// the old dashboard container stays until the new server serves it.
async fn public_fallback_plan(
    docker: &dyn DockerApi,
    desired: &stack::Stack,
    traefik_name: &str,
    restart_traefik: bool,
    legacy_web: Option<&str>,
) -> Result<Plan> {
    let mut plan = reconcile::plan(docker, desired).await?;
    if restart_traefik {
        restart_for_static_config(&mut plan, traefik_name);
    }
    if let Some(l) = legacy_web {
        plan.remove_containers.retain(|n| n != l);
    }
    Ok(plan)
}

/// Whether the mesh switch or the firewall question is still open, or
/// the recorded network state is not live any more: then a re-run repairs
/// it (public route until the mesh works again; the firewall question is
/// asked again).
/// `live`: this host's live checks (`None` when not root or without
/// systemd: nothing to repair here).
fn network_pending(
    previous: Option<&InstallState>,
    live: Option<&super::status::LiveChecks>,
    firewall: FirewallChoice,
) -> bool {
    match (previous, live) {
        (Some(p), Some(l)) => needs_network_repair(p, firewall, l),
        // The remembered firewall choice changes.
        (Some(p), None) => p.firewall_skip != Some(firewall.skips()),
        _ => false,
    }
}

/// [`network_pending`] for a given live state: the mesh switch or the
/// firewall question is open, the live mesh address differs from the
/// recorded one, or the checks `kubeify status` degrades on fail (the
/// agent is not connected through the recorded mesh endpoint, the mesh
/// cannot be verified, the firewall Kubeify was let manage is reverted or
/// unconfirmed — [`super::status::live_problems`]), the remembered
/// firewall choice changes, or `--firewall=skip` finds a Kubeify firewall
/// to remove (or cannot tell).
fn needs_network_repair(
    p: &InstallState,
    firewall: FirewallChoice,
    live: &super::status::LiveChecks,
) -> bool {
    let no_firewall = firewall.skips();
    let live_address = live.mesh.as_ref().and_then(|m| m.address.clone());
    p.mesh_address.is_none()
        || p.firewall_skip != Some(no_firewall)
        || (p.firewall_remove_pending && firewall == FirewallChoice::Remove)
        || (firewall == FirewallChoice::Remove
            && p.local_agent.is_some()
            && live
                .firewall
                .as_ref()
                .is_none_or(crate::firewall::LiveFirewall::present))
        || (p.firewall.is_none() && !no_firewall)
        || live_address != p.mesh_address
        || !super::status::link_problems(p, live).is_empty()
        // `--firewall=skip`: the firewall is the admin's; its state never
        // makes a re-run repair anything (F3).
        || (!no_firewall && !super::status::firewall_problems(p, live).is_empty())
}

/// Public TCP ports of the control-plane host: Traefik's 80/443 (apps and
/// the panel domain, later), the join port and the bootstrap port.
fn public_tcp_ports(settings: &Settings) -> Vec<u16> {
    let mut v = vec![80, 443, settings.port];
    if settings.join_port != 0 {
        v.push(settings.join_port);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// Step 10: move the agent control channel to the mesh, then the firewall.
async fn mesh_and_firewall(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    c: &HostChange<'_>,
    st: &mut InstallState,
) -> Result<()> {
    if !c.root || !agent::systemd_available() || st.local_agent.is_none() {
        // Without this host's agent there is no Kubeify firewall here to
        // remove (a non-root run leaves the removal to the next root run).
        if c.root && st.local_agent.is_none() {
            st.firewall_remove_pending = false;
        }
        ui::detail("skipped (this host's agent is not running)");
        return Ok(());
    }
    let al = AgentLayout::default();
    let found = {
        let al = al.clone();
        tokio::task::spawn_blocking(move || agent::wait_mesh_address(&al, Duration::from_secs(90)))
            .await
            .map_err(|e| Error::Invalid(format!("wait task failed: {e}")))?
    };
    // The mesh route this run's rollout kept (`verified_mesh_route`).
    let kept = c.settings.mesh.address.as_deref();
    let mut sw = HostRouteSwitch {
        docker,
        writer,
        layout,
        c,
        al: al.clone(),
        endpoint: String::new(),
    };
    match found {
        Ok(ip) => {
            ui::detail(&format!(
                "this host's mesh address: {ip} ({} mesh)",
                st.mesh.as_str()
            ));
            let endpoint = format!("{ip}:{}", kubeify_core::mesh::MESH_CONTROL_PORT);
            sw.endpoint.clone_from(&endpoint);
            let switched = keep_or_switch(&mut sw, kept, &ip, relay(c.settings)).await;
            match switched {
                Ok(()) => {
                    // Recorded here first: only a route install.json knows
                    // is reported to the control plane (a failed save keeps
                    // the `public` report of step 8 and fails this step;
                    // the re-run repairs it).
                    st.mesh_address = Some(ip.clone());
                    st.mesh_joined = true;
                    state::save(writer, layout, st)?;
                    report_control_route(docker, c.prefix, ControlRoute::Mesh).await;
                    if kept == Some(ip.as_str()) {
                        ui::detail(&format!(
                            "agents still reach the control plane over the mesh ({endpoint}); \
                             Traefik and the control route were kept"
                        ));
                    } else {
                        ui::detail(&format!(
                            "agents now reach the control plane over the mesh ({endpoint}); \
                             the public control route is gone (only the join endpoint stays \
                             public)"
                        ));
                    }
                }
                Err(e) => {
                    // The public route is back (switch_to_mesh restored it).
                    report_control_route(docker, c.prefix, ControlRoute::Public).await;
                    st.mesh_address = None;
                    state::save(writer, layout, st)?;
                    return Err(e);
                }
            }
        }
        Err(e) => {
            // Never claim the mesh route: the public one is in place (step
            // 6 wrote it; the mesh entrypoint is not published), or comes
            // back now when the rollout kept the mesh route that went down
            // since.
            let restored = match kept {
                Some(_) => restore_public(&mut sw).await,
                None => Ok(()),
            };
            st.mesh_address = None;
            state::save(writer, layout, st)?;
            if kept.is_some() {
                report_control_route(docker, c.prefix, ControlRoute::Public).await;
            }
            restored?;
            ui::warn(&format!(
                "{e}.\n\
             SECURITY: until this host's mesh is up, the agent control endpoint stays PUBLIC: \
             control.kubeify.internal is passed through on the join port. It still requires a \
             node certificate (mTLS) and is limited to 20 connections per address, but decision \
             D7 wants it reachable only over the mesh. Fix the mesh (see the error above) and \
             re-run `kubeify install`; `kubeify status` shows this warning until then."
            ));
        }
    }
    if c.firewall.skips() {
        let mut live = crate::firewall::read_live(&al).await;
        // `--firewall=skip` on this run: a firewall an earlier run applied
        // (also one a run without the flag applied before the choice was
        // remembered, n83) is removed, and the agent stops managing it.
        if c.firewall == FirewallChoice::Remove
            && live
                .as_ref()
                .is_none_or(crate::firewall::LiveFirewall::present)
        {
            let had = live
                .as_ref()
                .is_some_and(crate::firewall::LiveFirewall::present);
            crate::firewall::remove(&al).await?;
            if had {
                ui::detail(
                    "host firewall: Kubeify's rules were removed and the agent no longer \
                     manages it (--firewall=skip)",
                );
            }
            live = crate::firewall::read_live(&al).await;
        }
        // Removed, or nothing to remove (a failed removal returned above
        // and stays pending, n83).
        st.firewall_remove_pending = false;
        skip_firewall_state(st, live.as_ref());
        if st.firewall == Some(true) {
            ui::detail(
                "host firewall: still managed by Kubeify (applied outside the installer); \
                 `kubeify install --firewall=skip` removes it",
            );
        } else {
            ui::detail(
                "host firewall: not managed (--firewall=skip or a declined offer, remembered); \
                 you manage it (`kubeify install --firewall=ask` offers Kubeify's again)",
            );
        }
        state::save(writer, layout, st)?;
        return Ok(());
    }
    let ports = public_tcp_ports(c.settings);
    // What the agent reports afterwards (N3): a reverted or unconfirmed
    // firewall is re-offered by the next run.
    let fw = crate::firewall::offer(&al, &ports, c.answer, st.firewall, FIREWALL_DECLINED).await?;
    record_firewall(st, fw);
    state::save(writer, layout, st)?;
    Ok(())
}

/// What the installer says after the admin declines the firewall offer
/// ([`record_firewall`] remembers it).
const FIREWALL_DECLINED: &str = "remembered like --firewall=skip: later runs and updates leave \
     the host firewall to you; `kubeify install --firewall=ask` offers it again";

/// Records [`crate::firewall::offer`]'s outcome. Accepted but reverted
/// before it was confirmed (F1) is neither managed nor declined: the
/// question stays open (`firewall: None`, so the next run asks again) and
/// `firewall_pending` makes `kubeify status` say why. A declined offer is
/// remembered like `--firewall=skip` (n83): later runs without
/// `--firewall`, the `install --yes` of `kubeify update` too, neither offer
/// nor apply it. Nothing to remove: it was never applied.
fn record_firewall(st: &mut InstallState, fw: crate::firewall::Outcome) {
    if fw.unsettled {
        st.firewall = None;
        st.firewall_pending = true;
    } else if fw.declined && !fw.managed {
        st.firewall = Some(false);
        st.firewall_pending = false;
        st.firewall_skip = Some(true);
    } else {
        st.firewall = Some(fw.managed);
        st.firewall_pending = fw.pending;
    }
}

/// `--firewall=skip` (F3): the recorded firewall state is cleared — the
/// admin manages the firewall — unless a Kubeify firewall is still in force
/// (applied and confirmed by an earlier run), which is kept and reported
/// truthfully. Nothing is applied or reverted.
fn skip_firewall_state(st: &mut InstallState, live: Option<&crate::firewall::LiveFirewall>) {
    st.firewall_pending = false;
    st.firewall = Some(live.is_some_and(crate::firewall::LiveFirewall::in_force));
}

/// The steps of moving the agent control route to the mesh
/// ([`switch_to_mesh`]); the installer's implementation is
/// [`HostRouteSwitch`].
trait RouteSwitch {
    /// Writes the agent routes (`dynamic/agents.yml`).
    fn write_routes(&mut self, routing: traefik::AgentRouting) -> Result<()>;
    /// Publishes the mesh entrypoint on `address` (recreates Traefik), or
    /// withdraws it with `None`.
    async fn publish(&mut self, address: Option<&str>) -> Result<()>;
    /// Waits until this host's agent is connected through the mesh
    /// endpoint.
    async fn verify(&mut self) -> Result<()>;
}

/// Moves the agent control route to the mesh without ever leaving agents
/// without a working route: the control route is added to the mesh
/// entrypoint while the public one stays
/// ([`traefik::AgentRouting::Transition`]), then the mesh entrypoint is
/// published on `address` (recreating Traefik, which starts with those
/// routes loaded); only once this host's agent is connected through the
/// mesh endpoint is the public route removed. Any failure on the way
/// restores [`traefik::AgentRouting::Public`] and withdraws the mesh
/// entrypoint. A host change without a verified mesh route starts from the
/// public route without the mesh entrypoint (`unverified`), so the switch
/// publishes it; one that kept the verified route ([`keep_or_switch`])
/// only gets here when that route stopped working or the address changed.
///
/// The order matters (verified on a real host): the `mesh` entrypoint is
/// defined in Traefik's static configuration, so a route may reference it
/// before it is published; writing the routes only after publishing would
/// let the agent (restarted by `verify`) dial the mesh endpoint before
/// Traefik's file watcher loaded the route, fall back to the public join
/// address and stay there.
async fn switch_to_mesh(sw: &mut impl RouteSwitch, address: &str, relay: bool) -> Result<()> {
    let r = async {
        sw.write_routes(traefik::AgentRouting::Transition { relay })?;
        sw.publish(Some(address)).await?;
        sw.verify().await?;
        sw.write_routes(traefik::AgentRouting::Mesh { relay })
    }
    .await;
    if let Err(e) = r {
        // Keep the agents reachable: the public route comes back.
        if let Err(e2) = sw.write_routes(traefik::AgentRouting::Public) {
            ui::warn(&format!("cannot restore the public control route: {e2}"));
        }
        if let Err(e2) = sw.publish(None).await {
            ui::warn(&format!("cannot withdraw the mesh entrypoint: {e2}"));
        }
        return Err(e);
    }
    Ok(())
}

/// Step 10 with the mesh address `address` found live. When the rollout
/// kept the mesh route on that address (`kept`, [`verified_mesh_route`]),
/// it is only confirmed: this host's agent connects through the mesh
/// endpoint, and Traefik and the routes stay untouched. Otherwise (no kept
/// route, another address now, or the kept route stopped working) the
/// route moves to the mesh with [`switch_to_mesh`], which writes the
/// public route back first.
async fn keep_or_switch(
    sw: &mut impl RouteSwitch,
    kept: Option<&str>,
    address: &str,
    relay: bool,
) -> Result<()> {
    if kept == Some(address) {
        match sw.verify().await {
            Ok(()) => return Ok(()),
            Err(e) => ui::warn(&format!(
                "the mesh control route this run kept does not work ({e}); moving it to the \
                 mesh again"
            )),
        }
    }
    switch_to_mesh(sw, address, relay).await
}

/// The mesh is gone after a rollout that kept the mesh route: the public
/// control route comes back and the mesh entrypoint is withdrawn (its
/// address may not exist any more). Both are attempted; the first failure
/// is returned.
async fn restore_public(sw: &mut impl RouteSwitch) -> Result<()> {
    let routes = sw.write_routes(traefik::AgentRouting::Public);
    let published = sw.publish(None).await;
    routes.and(published)
}

/// [`RouteSwitch`] on this host: Traefik's dynamic routes, the stack and
/// this host's agent.
struct HostRouteSwitch<'a> {
    docker: &'a dyn DockerApi,
    writer: &'a FileWriter,
    layout: &'a Layout,
    c: &'a HostChange<'a>,
    al: AgentLayout,
    endpoint: String,
}

impl RouteSwitch for HostRouteSwitch<'_> {
    fn write_routes(&mut self, routing: traefik::AgentRouting) -> Result<()> {
        self.writer.write(
            &self.layout.traefik_dir().join("dynamic/agents.yml"),
            traefik::agent_routes("server", routing).as_bytes(),
            0o400,
            Some((NONROOT_UID, NONROOT_UID)),
        )?;
        ui::detail(match routing {
            traefik::AgentRouting::Transition { .. } => {
                "control route: public and on the mesh address (until the mesh endpoint works)"
            }
            traefik::AgentRouting::Mesh { .. } => "control route: mesh only (public route removed)",
            traefik::AgentRouting::Public => {
                "control route: public again (the switch to the mesh failed)"
            }
        });
        Ok(())
    }

    async fn publish(&mut self, address: Option<&str>) -> Result<()> {
        let mut settings = self.c.settings.clone();
        settings.mesh.address = address.map(str::to_owned);
        let images = Images::from_manifest(self.c.manifest, settings.registry.as_deref())?;
        let cfg = settings.stack_config(
            self.c.prefix,
            self.layout,
            &self.c.manifest.version,
            self.c.database.mode(),
        );
        let desired = stack::build(&cfg, &images);
        let plan = reconcile::plan(self.docker, &desired).await?;
        reconcile::apply(
            self.docker,
            &desired,
            &plan,
            ApplyOptions::default(),
            &|m| {
                ui::detail(m);
            },
        )
        .await
    }

    async fn verify(&mut self) -> Result<()> {
        // An established passthrough connection survives a route change:
        // reconnect the agent so it uses the mesh endpoint now (it also
        // moves there by itself, but only at its next preference check,
        // minutes later). Restart unless it is *connected* through the mesh
        // endpoint: an agent that was retrying it while Traefik was being
        // recreated falls back to the public route and stays there. Up to
        // three attempts within the same 150 s.
        let al = self.al.clone();
        let endpoint = self.endpoint.clone();
        tokio::task::spawn_blocking(move || {
            let mut last = None;
            for _ in 0..3 {
                if agent::status(&al)
                    .is_none_or(|s| !(s.state == "connected" && s.endpoint == endpoint))
                {
                    agent::systemctl(&["restart", "kubeify-agent.service"])?;
                }
                match agent::wait_connected_via(&al, &endpoint, Duration::from_secs(50)) {
                    Ok(s) => return Ok(s),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.unwrap_or_else(|| Error::Invalid("no attempt made".into())))
        })
        .await
        .map_err(|e| Error::Invalid(format!("wait task failed: {e}")))??;
        ui::detail(&format!(
            "this host's agent is connected through the mesh endpoint {}",
            self.endpoint
        ));
        Ok(())
    }
}

/// Whether this host's agent still needs to be set up by `install`.
fn local_agent_pending(root: bool) -> bool {
    let layout = AgentLayout::default();
    root && agent::systemd_available()
        && !(layout.is_enrolled() && agent::status(&layout).is_some_and(|s| s.state == "connected"))
}

#[derive(Debug, serde::Deserialize)]
struct IssuedToken {
    token: String,
}

/// The installer temporarily withdraws the mesh endpoint. A reconnect
/// timeout can just mean the agent is backing off on its old address.
/// Restart once to reset that backoff. Only a confirmed decommission
/// (the conflict returned by wait_connected) permits a new enrollment.
fn reconnect_local_agent(
    mut wait: impl FnMut(Duration) -> Result<agent::AgentStatus>,
    restart: impl FnOnce() -> Result<()>,
) -> Result<Option<agent::AgentStatus>> {
    let connected = match wait(Duration::from_secs(30)) {
        Err(Error::Unhealthy { .. }) => {
            restart()?;
            wait(Duration::from_secs(90))
        }
        other => other,
    };
    match connected {
        Ok(status) => Ok(Some(status)),
        Err(Error::Conflict(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Step 9: enroll this host's own agent (control-plane host). Returns its
/// server ID, or `None` when skipped (no systemd, not root).
async fn local_agent(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    c: &HostChange<'_>,
) -> Result<Option<String>> {
    if !c.root {
        ui::detail("skipped (not running as root)");
        return Ok(None);
    }
    if !agent::systemd_available() {
        ui::warn(
            "systemd is not running here, so this host's own agent was not installed; the \
             control plane works, but this host does not appear as a server",
        );
        return Ok(None);
    }
    let layout = AgentLayout::default();
    let source = ReleaseSource::new(&c.settings.download_url);
    let manifest = c.manifest.clone();
    let binary = tokio::task::spawn_blocking(move || agent::fetch_binary(&source, &manifest))
        .await
        .map_err(|e| Error::Invalid(format!("download task failed: {e}")))??;
    let address = c.settings.local_agent_address();
    if layout.is_enrolled() {
        if c.settings.mesh.provider == Mesh::Tailscale && agent::left_tailnet(&layout) {
            rejoin_tailnet(docker, c, &layout).await;
        }
        agent::deploy(writer, &layout, &binary)?;
        let l = layout.clone();
        let connected = tokio::task::spawn_blocking(move || {
            reconnect_local_agent(
                |timeout| agent::wait_connected(&l, timeout),
                || agent::systemctl(&["restart", "kubeify-agent.service"]),
            )
        })
        .await
        .map_err(|e| Error::Invalid(format!("wait task failed: {e}")))??;
        match connected {
            Some(st) => {
                ui::detail(&format!("agent connected (server {})", st.server_id));
                return Ok(Some(st.server_id));
            }
            None => {
                ui::warn("the control plane removed this server, enrolling again");
                let _ = agent::systemctl(&["stop", "kubeify-agent.service"]);
                let _ = std::fs::remove_dir_all(layout.config_dir.join("identity"));
                let _ = std::fs::remove_file(layout.state_dir.join("status.json"));
            }
        }
    }
    if !layout.is_enrolled() {
        agent::install_binary(writer, &layout, &binary)?;
        let hostname = host::hostname().unwrap_or_else(|| "control-plane".to_owned());
        let argv: Vec<String> = [
            super::admin::SERVER_BIN,
            "agent",
            "issue-join-token",
            "--control-plane",
            "--join-address",
            &address,
            "--name",
            &hostname,
            "--ttl",
            "10m",
            "--json",
        ]
        .map(str::to_owned)
        .to_vec();
        let issued: IssuedToken = super::admin::run_json(docker, c.prefix, &argv).await?;
        let enrolled = {
            let layout = layout.clone();
            let address = address.clone();
            tokio::task::spawn_blocking(move || {
                agent::enroll(&layout, &issued.token, &address, true)
            })
            .await
            .map_err(|e| Error::Invalid(format!("enroll task failed: {e}")))??
        };
        ui::detail(&format!(
            "enrolled this host as server {} ({})",
            enrolled.server_name, enrolled.server_id
        ));
    }
    let (bin, _) = agent::deploy(writer, &layout, &binary)?;
    if bin {
        ui::detail(&format!("installed kubeify-agent {}", c.manifest.version));
    }
    let st = tokio::task::spawn_blocking(move || {
        agent::wait_connected(&layout, std::time::Duration::from_secs(90))
    })
    .await
    .map_err(|e| Error::Invalid(format!("wait task failed: {e}")))??;
    ui::detail(&format!("agent connected (server {})", st.server_id));
    Ok(Some(st.server_id))
}

#[derive(Debug, serde::Deserialize)]
struct Rekeyed {
    rekeyed: bool,
    #[serde(default)]
    reason: String,
}

/// Where Traefik routes the agent control endpoint (what
/// [`report_control_route`] records).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlRoute {
    /// On the public entrypoints (also while switching to the mesh).
    Public,
    /// Only on this host's mesh address.
    Mesh,
}

impl ControlRoute {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Mesh => "mesh",
        }
    }
}

/// `kubeify-server agent control-route <route>` (best effort): the
/// control plane reports this route as `control_endpoint_public` instead of
/// guessing it from mesh reports.
fn control_route_argv(route: ControlRoute) -> Vec<String> {
    [
        super::admin::SERVER_BIN,
        "agent",
        "control-route",
        route.as_str(),
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Records the control route in the control plane (best effort: the
/// dashboard then falls back to the mesh reports).
async fn report_control_route(docker: &dyn DockerApi, prefix: &str, route: ControlRoute) {
    let name = stack::Names::new(prefix).container("server");
    match docker.exec(&name, &control_route_argv(route)).await {
        Ok(o) if o.exit_code == 0 => {
            tracing::info!(route = route.as_str(), "reported the agent control route");
        }
        Ok(o) => ui::warn(&format!(
            "could not record the agent control route ({}) in the control plane: {}",
            route.as_str(),
            o.stderr.trim()
        )),
        Err(e) => ui::warn(&format!(
            "could not record the agent control route ({}) in the control plane: {e}",
            route.as_str()
        )),
    }
}

/// This host left the tailnet when Kubeify was uninstalled with its data
/// kept; the control plane still records its old tailnet address and
/// would neither send the auth key again nor accept a new address. Re-key
/// it (like "Rotate mesh key" in the dashboard) so the agent can rejoin.
async fn rejoin_tailnet(docker: &dyn DockerApi, c: &HostChange<'_>, layout: &AgentLayout) {
    let Some(id) = agent::enrolled_server_id(layout) else {
        ui::warn(
            "this host left the tailnet when Kubeify was uninstalled, but its server ID is \
             unknown; in the dashboard open Servers, this server, and rotate its mesh key so it \
             can rejoin",
        );
        return;
    };
    let argv: Vec<String> = [
        super::admin::SERVER_BIN,
        "agent",
        "mesh-rekey",
        "--server",
        &id,
        "--json",
    ]
    .map(str::to_owned)
    .to_vec();
    match super::admin::run_json::<Rekeyed>(docker, c.prefix, &argv).await {
        Ok(r) if r.rekeyed => ui::detail(
            "this host left the tailnet when Kubeify was uninstalled: re-keyed it, so its agent \
             receives the stored auth key once and rejoins with a new tailnet address",
        ),
        Ok(r) => ui::detail(&format!("tailnet rejoin: nothing to re-key ({})", r.reason)),
        Err(e) => ui::warn(&format!(
            "this host left the tailnet when Kubeify was uninstalled and could not be re-keyed \
             ({e}); in the dashboard open Servers, server {id}, and rotate its mesh key so it can \
             rejoin"
        )),
    }
}

fn print_summary(st: &InstallState, log: &Path, token: Option<&SetupToken>) {
    let fp = st
        .tls
        .as_ref()
        .map_or("(unknown)", |t| t.sha256_fingerprint.as_str());
    ui::out(&format!(
        "\nKubeify {version} is running.\n\n\
         \x20 Dashboard:   {url}\n\
         \x20 Certificate: self-signed bootstrap certificate, SHA-256 fingerprint\n\
         \x20              {fp}\n\
         \x20              Your browser will warn about it once. Continue only if the\n\
         \x20              fingerprint it shows matches this one.",
        version = st.version,
        url = st.dashboard_url,
    ));
    match token {
        // Printed to the terminal only: never to the install log.
        Some(t) => ui::secret_out(&format!(
            "\n  Setup token: {}\n\
             \x20              Open the dashboard and enter this token to create the owner\n\
             \x20              account. It is shown only once and stops working when the\n\
             \x20              owner exists. Lost it before then? Run\n\
             \x20              `kubeify install --new-setup-token`.",
            t.expose()
        )),
        None => ui::out(
            "\n  Setup token: unchanged (printed when it was issued). Before the owner account\n\
             \x20              exists, `kubeify install --new-setup-token` issues a new one.",
        ),
    }
    let mut tail = String::new();
    if let Some(u) = st.public_url.as_ref().filter(|u| **u != st.dashboard_url) {
        tail.push_str(&format!("\n  Public URL:  {u} (server.public_base_url)\n"));
    }
    if let Some(d) = &st.panel_domain {
        tail.push_str(&format!(
            "\n  Panel domain {d} is stored: point its DNS here, then enable it in Settings.\n"
        ));
    }
    match &st.local_agent {
        Some(id) => tail.push_str(&format!(
            "\n  This server:  enrolled as a server (agent connected, ID {id})\n"
        )),
        None => {
            tail.push_str("\n  This server:  its agent is not running (see the warnings above)\n")
        }
    }
    let join = match st.join_port {
        Some(0) => format!("{}:{}", st.host, st.port),
        Some(p) => format!("{}:{p}", st.host),
        None => format!("{}:443", st.host),
    };
    if st.mesh_address.is_none() {
        tail.push_str(&format!(
            "\n  WARNING:      the agent control endpoint is public on {join} until this host's\n\
             \x20               mesh is up (mTLS, 20 connections per address). Fix the mesh and\n\
             \x20               re-run `kubeify install`.\n"
        ));
    }
    tail.push_str(&format!(
        "  Add servers:  Servers → Add server in the dashboard; new servers join through\n\
         \x20               {join} (TLS passthrough; only join tokens and agent mTLS)\n"
    ));
    if !st.prerequisites_installed.is_empty() {
        tail.push_str(&format!(
            "\n  Installed prerequisites (kept on uninstall): {}\n",
            st.prerequisites_installed.join(", ")
        ));
    }
    let udp = if st.mesh == Mesh::Wireguard {
        format!(
            " and UDP port {} (the mesh, between servers)",
            st.mesh_port
                .unwrap_or(kubeify_core::mesh::DEFAULT_LISTEN_PORT)
        )
    } else {
        String::new()
    };
    ui::out(&format!(
        "{tail}\n\
         \x20 If the page does not load, allow TCP port {port}{udp} in your firewall or\n\
         \x20 cloud security group.\n\n\
         \x20 Status:      kubeify status\n\
         \x20 Uninstall:   kubeify uninstall\n\
         \x20 Install log: {log}",
        port = st.port,
        log = log.display(),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::sample;

    #[test]
    fn install_preserves_the_existing_agent_on_a_mesh_timeout() {
        let timeout = || Error::Unhealthy {
            name: "kubeify-agent".into(),
            detail: "mesh entrypoint not published yet".into(),
        };
        let restarted = std::cell::Cell::new(false);
        let connected = reconnect_local_agent(
            |_| {
                if !restarted.get() {
                    return Err(timeout());
                }
                Ok(agent::AgentStatus {
                    state: "connected".into(),
                    server_id: "original".into(),
                    endpoint: "127.0.0.1:8443".into(),
                    instance_id: "cp".into(),
                    last_error: None,
                })
            },
            || {
                restarted.set(true);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(connected.map(|s| s.server_id).as_deref(), Some("original"));
        assert!(reconnect_local_agent(|_| Err(timeout()), || Ok(())).is_err());
        assert!(
            reconnect_local_agent(
                |_| Err(Error::Conflict("removed".into())),
                || unreachable!()
            )
            .unwrap()
            .is_none()
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Step {
        Routes(traefik::AgentRouting),
        Publish(Option<String>),
        Verify,
    }

    #[derive(Default)]
    struct FakeSwitch {
        steps: Vec<Step>,
        fail_publish: bool,
        fail_verify: bool,
    }

    impl RouteSwitch for FakeSwitch {
        fn write_routes(&mut self, routing: traefik::AgentRouting) -> Result<()> {
            self.steps.push(Step::Routes(routing));
            Ok(())
        }
        async fn publish(&mut self, address: Option<&str>) -> Result<()> {
            self.steps.push(Step::Publish(address.map(str::to_owned)));
            if self.fail_publish && address.is_some() {
                return Err(Error::Invalid("traefik did not come up".into()));
            }
            Ok(())
        }
        async fn verify(&mut self) -> Result<()> {
            self.steps.push(Step::Verify);
            if self.fail_verify {
                return Err(Error::Invalid("not connected through the mesh".into()));
            }
            Ok(())
        }
    }

    /// The public control route is removed only after the mesh endpoint
    /// works; any failure after the switch began restores it. Traefik is
    /// recreated (published) with the transition routes already written.
    #[tokio::test]
    async fn the_public_control_route_goes_only_after_the_mesh_endpoint_works() {
        use traefik::AgentRouting::{Mesh as M, Public, Transition};
        let ip = "10.213.128.1";
        let mut ok = FakeSwitch::default();
        switch_to_mesh(&mut ok, ip, true).await.unwrap();
        assert_eq!(
            ok.steps,
            vec![
                Step::Routes(Transition { relay: true }),
                Step::Publish(Some(ip.into())),
                Step::Verify,
                Step::Routes(M { relay: true }),
            ]
        );
        // The mesh endpoint does not work: public again, entrypoint gone.
        let mut bad = FakeSwitch {
            fail_verify: true,
            ..FakeSwitch::default()
        };
        assert!(switch_to_mesh(&mut bad, ip, true).await.is_err());
        assert_eq!(
            bad.steps,
            vec![
                Step::Routes(Transition { relay: true }),
                Step::Publish(Some(ip.into())),
                Step::Verify,
                Step::Routes(Public),
                Step::Publish(None),
            ]
        );
        assert!(!bad.steps.contains(&Step::Routes(M { relay: true })));
        // Publishing fails: public again, entrypoint withdrawn.
        let mut broken = FakeSwitch {
            fail_publish: true,
            ..FakeSwitch::default()
        };
        assert!(switch_to_mesh(&mut broken, ip, true).await.is_err());
        assert_eq!(
            broken.steps,
            vec![
                Step::Routes(Transition { relay: true }),
                Step::Publish(Some(ip.into())),
                Step::Routes(Public),
                Step::Publish(None),
            ]
        );
    }

    /// Step 10 after a rollout that kept the verified mesh route: only a
    /// check that this host's agent still connects through it — Traefik is
    /// not republished and the routes are not rewritten. Anything else
    /// falls back to the full switch (public route first).
    #[tokio::test]
    async fn a_kept_mesh_route_is_only_confirmed() {
        use traefik::AgentRouting::{Mesh as M, Public, Transition};
        let ip = "10.213.128.1";
        let mut kept = FakeSwitch::default();
        keep_or_switch(&mut kept, Some(ip), ip, true).await.unwrap();
        assert_eq!(kept.steps, vec![Step::Verify]);
        // Kept, but it stopped working: the full switch, public first.
        let mut broken = FakeSwitch {
            fail_verify: true,
            ..FakeSwitch::default()
        };
        assert!(
            keep_or_switch(&mut broken, Some(ip), ip, true)
                .await
                .is_err()
        );
        assert_eq!(
            broken.steps,
            vec![
                Step::Verify,
                Step::Routes(Transition { relay: true }),
                Step::Publish(Some(ip.into())),
                Step::Verify,
                Step::Routes(Public),
                Step::Publish(None),
            ]
        );
        // The mesh came up on another address: switched there.
        let mut moved = FakeSwitch::default();
        keep_or_switch(&mut moved, Some("10.213.128.9"), ip, false)
            .await
            .unwrap();
        assert_eq!(
            moved.steps,
            vec![
                Step::Routes(Transition { relay: false }),
                Step::Publish(Some(ip.into())),
                Step::Verify,
                Step::Routes(M { relay: false }),
            ]
        );
        // Nothing kept (the unverified fallback): the full switch.
        let mut fresh = FakeSwitch::default();
        keep_or_switch(&mut fresh, None, ip, true).await.unwrap();
        assert_eq!(fresh.steps[0], Step::Routes(Transition { relay: true }));
        // The mesh is gone after the rollout kept it: public again and
        // the entrypoint withdrawn, even when the routes cannot be written.
        let mut gone = FakeSwitch::default();
        restore_public(&mut gone).await.unwrap();
        assert_eq!(gone.steps, vec![Step::Routes(Public), Step::Publish(None)]);
    }

    /// n82 follow-up: a run that kept the mesh route checks the address
    /// again right before Traefik is (re)started; when it is gone, or
    /// Traefik does not start with the mesh entrypoint, the run falls back
    /// to the public control route instead of leaving Traefik down.
    #[tokio::test]
    async fn a_kept_mesh_route_falls_back_when_traefik_cannot_start() {
        use crate::reconcile::tests::FakeDocker;
        use crate::stack::tests::{config, images};
        let addr = "10.213.128.1";
        let mut cfg = config("kubeify");
        cfg.mesh.address = Some(addr.into());
        let desired = stack::build(&cfg, &images());
        let up = |_: &str| true;
        let gone = |_: &str| false;

        // The address is gone before Traefik starts: nothing is started.
        let d = FakeDocker::default();
        let plan = reconcile::plan(&d, &desired).await.unwrap();
        let r = kept_route_apply(&d, &desired, &plan, Some(addr), "kubeify-traefik", &gone)
            .await
            .unwrap();
        assert_eq!(r, KeptApply::FallBack);
        assert!(d.calls().is_empty());
        // Not on the kept path: the address is not looked at.
        let r = kept_route_apply(&d, &desired, &plan, None, "kubeify-traefik", &gone)
            .await
            .unwrap();
        assert_eq!(r, KeptApply::Applied);
        // Traefik kept: nothing to publish, applied as planned.
        let plan = reconcile::plan(&d, &desired).await.unwrap();
        let r = kept_route_apply(&d, &desired, &plan, Some(addr), "kubeify-traefik", &gone)
            .await
            .unwrap();
        assert_eq!(r, KeptApply::Applied);

        // Docker refuses to start Traefik on the missing address.
        let d = FakeDocker::default();
        d.0.lock()
            .unwrap()
            .fail_start
            .insert("kubeify-traefik".into());
        let plan = reconcile::plan(&d, &desired).await.unwrap();
        let r = kept_route_apply(&d, &desired, &plan, Some(addr), "kubeify-traefik", &up)
            .await
            .unwrap();
        assert_eq!(r, KeptApply::FallBack);
        // The fallback's stack has no mesh entrypoint and replaces the
        // Traefik that did not start; it then starts.
        d.0.lock().unwrap().fail_start.clear();
        cfg.mesh.address = None;
        let public = stack::build(&cfg, &images());
        let plan = public_fallback_plan(&d, &public, "kubeify-traefik", false, None)
            .await
            .unwrap();
        assert!(
            plan.containers
                .iter()
                .any(|(n, a)| n == "kubeify-traefik" && *a != ContainerAction::Keep),
            "{plan}"
        );
        reconcile::apply(&d, &public, &plan, ApplyOptions::default(), &|_| {})
            .await
            .unwrap();
        let t =
            d.0.lock()
                .unwrap()
                .containers
                .get("kubeify-traefik")
                .cloned()
                .unwrap();
        assert_eq!(t.state, crate::docker::RunState::Running);

        // Another container fails while Traefik runs: an error, no fallback.
        let d = FakeDocker::default();
        reconcile::apply(
            &d,
            &desired,
            &reconcile::plan(&d, &desired).await.unwrap(),
            ApplyOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
        d.0.lock()
            .unwrap()
            .fail_start
            .insert("kubeify-server".into());
        let mut plan = reconcile::plan(&d, &desired).await.unwrap();
        for (n, a) in &mut plan.containers {
            if n == "kubeify-server" {
                *a = ContainerAction::Recreate("test".into());
            }
        }
        assert!(
            kept_route_apply(&d, &desired, &plan, Some(addr), "kubeify-traefik", &up)
                .await
                .is_err()
        );
    }

    /// The fast path of a re-run: the remembered mesh route is kept only
    /// while it is verified live — the mesh up on that address and this
    /// host's agent connected through the mesh endpoint on it.
    #[test]
    fn only_a_live_mesh_route_is_kept() {
        use super::super::status::{AgentCheck, LiveChecks, MeshCheck};
        let addr = "10.213.128.1";
        let mut p = installed("1.0.0");
        p.mesh = Mesh::Wireguard;
        p.mesh_cidr = Some("10.213.128.0/17".into());
        p.local_agent = Some("srv".into());
        p.mesh_address = Some(addr.into());
        let healthy = || LiveChecks {
            mesh: Some(MeshCheck::from_agent(Ok(
                r#"{"overlay_address":"10.213.128.1/17","error":""}"#,
            ))),
            agent: Some(AgentCheck {
                state: "connected".into(),
                endpoint: format!("{addr}:{}", kubeify_core::mesh::MESH_CONTROL_PORT),
                last_error: None,
            }),
            firewall: None,
        };
        assert_eq!(verified_mesh_route(&p, &healthy()).as_deref(), Some(addr));
        // The mesh is down.
        let mut l = healthy();
        l.mesh = Some(MeshCheck::from_agent(Ok(
            r#"{"overlay_address":"10.213.128.1/17","error":"wg0 is down"}"#,
        )));
        assert_eq!(verified_mesh_route(&p, &l), None);
        // The agent cannot be asked.
        let mut l = healthy();
        l.mesh = None;
        assert_eq!(verified_mesh_route(&p, &l), None);
        // Up on another address.
        let mut l = healthy();
        l.mesh = Some(MeshCheck::from_agent(Ok(
            r#"{"overlay_address":"10.213.128.9/17","error":""}"#,
        )));
        assert_eq!(verified_mesh_route(&p, &l), None);
        // Connected, but not through the mesh endpoint (or not connected).
        let mut l = healthy();
        if let Some(a) = l.agent.as_mut() {
            a.endpoint = "203.0.113.7:443".into();
        }
        assert_eq!(verified_mesh_route(&p, &l), None);
        let mut l = healthy();
        if let Some(a) = l.agent.as_mut() {
            a.state = "connecting".into();
        }
        assert_eq!(verified_mesh_route(&p, &l), None);
        // Nothing remembered, or no local agent.
        let mut q = p.clone();
        q.mesh_address = None;
        assert_eq!(verified_mesh_route(&q, &healthy()), None);
        let mut q = p.clone();
        q.local_agent = None;
        assert_eq!(verified_mesh_route(&q, &healthy()), None);

        // Kept: the stack publishes the mesh entrypoint as before and the
        // control route stays mesh-only; the fallback starts public.
        let a = args();
        let s = resolve(&a, Some(&p), None, None).unwrap();
        assert_eq!(s.mesh.address.as_deref(), Some(addr));
        assert_eq!(
            control_routing(&s),
            traefik::AgentRouting::Mesh { relay: true }
        );
        assert_eq!(
            control_routing(&unverified(&s)),
            traefik::AgentRouting::Public
        );
        let t = target(&a, Some(&p));
        let layout = Layout::new(Path::new("/etc/kubeify"));
        let v: Version = "1.0.0".parse().unwrap();
        let traefik = |s: &Settings| {
            stack::traefik_container(
                &s.stack_config("kubeify", &layout, &v, t.database.mode()),
                "traefik@sha256:aa",
            )
        };
        assert!(
            traefik(&s)
                .ports
                .iter()
                .any(|p| p.container == traefik::MESH_PORT && p.host_ip == addr)
        );
        assert_ne!(
            traefik(&s).config_hash(),
            traefik(&unverified(&s)).config_hash()
        );

        // The address must also exist on this host (Docker binds it): the
        // agent's checks miss a removed address (verified on a real host).
        assert!(address_on_host("127.0.0.1"));
        assert!(!address_on_host("192.0.2.123"));
        assert!(!address_on_host("not-an-address"));
    }

    /// Traefik reads traefik.yml only at start: a new static configuration
    /// recreates a Traefik the plan would keep; an unchanged one does not.
    #[test]
    fn a_new_static_configuration_restarts_traefik() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let a = args();
        let s = resolve(&a, None, Some("203.0.113.7".into()), None).unwrap();
        // No file yet (first install, or deleted).
        assert!(static_config_changed(&layout, &s));
        std::fs::create_dir_all(layout.traefik_dir()).unwrap();
        let path = layout.traefik_dir().join("traefik.yml");
        let current = traefik::static_config_trusting(traefik::websecure_proxy_trust(
            s.join_port,
            s.port,
            &s.edge_subnet,
        ));
        std::fs::write(&path, &current).unwrap();
        assert!(!static_config_changed(&layout, &s));
        std::fs::write(&path, format!("{current}# older release\n")).unwrap();
        assert!(static_config_changed(&layout, &s));

        let mut plan = Plan {
            containers: vec![
                ("kubeify-server".into(), ContainerAction::Keep),
                ("kubeify-traefik".into(), ContainerAction::Keep),
            ],
            ..Plan::default()
        };
        restart_for_static_config(&mut plan, "kubeify-traefik");
        assert_eq!(plan.containers[0].1, ContainerAction::Keep);
        assert_eq!(
            plan.containers[1].1,
            ContainerAction::Recreate("static configuration changed".into())
        );
        // A recreate or create stays what it is.
        let mut plan = Plan {
            containers: vec![("kubeify-traefik".into(), ContainerAction::Create)],
            ..Plan::default()
        };
        restart_for_static_config(&mut plan, "kubeify-traefik");
        assert_eq!(plan.containers[0].1, ContainerAction::Create);
    }

    #[test]
    fn the_control_route_is_reported_to_the_server() {
        assert_eq!(
            control_route_argv(ControlRoute::Mesh),
            [
                "/usr/local/bin/kubeify-server",
                "agent",
                "control-route",
                "mesh"
            ]
        );
        assert_eq!(control_route_argv(ControlRoute::Public)[3], "public");
    }

    /// F1: a re-run (repair/upgrade) with a remembered mesh address — the
    /// mesh may be down now — changes the host from the public control
    /// route without the mesh entrypoint; nothing claims the mesh before
    /// step 10 verified it live.
    #[test]
    fn a_rerun_starts_from_the_public_route_whatever_was_remembered() {
        let mut a = args();
        a.host = Some("203.0.113.7".into());
        // (From kube.example: moves the passkey domain.)
        a.allow_passkey_domain_change = true;
        let mut prev = installed("1.0.0");
        prev.mesh = Mesh::Wireguard;
        prev.mesh_cidr = Some("10.213.128.0/17".into());
        prev.mesh_address = Some("10.213.128.1".into());
        let s = resolve(&a, Some(&prev), None, None).unwrap();
        // Remembered (the up-to-date check compares against it) ...
        assert_eq!(s.mesh.address.as_deref(), Some("10.213.128.1"));
        // ... but the host change does not use it.
        let change = unverified(&s);
        assert!(change.mesh.address.is_none());
        // (no address: the stack publishes no mesh entrypoint, see
        // `stack::tests::mesh_endpoint_is_published_only_on_the_mesh_address`)
        let t = target(&a, Some(&prev));
        let layout = Layout::new(Path::new("/etc/kubeify"));
        let version: Version = "1.0.0".parse().unwrap();
        assert!(
            change
                .stack_config("kubeify", &layout, &version, t.database.mode())
                .mesh
                .address
                .is_none()
        );
        // The CIDR and port stay fixed while the route is public again.
        let mut public_again = prev.clone();
        public_again.mesh_address = None;
        public_again.mesh_joined = true;
        a.mesh_cidr = Some("10.99.0.0/20".into());
        assert!(resolve(&a, Some(&public_again), None, None).is_err());
        a.mesh_cidr = None;
        a.mesh_port = Some(51999);
        assert!(resolve(&a, Some(&public_again), None, None).is_err());
    }

    /// N2/N3: a re-run repairs what `kubeify status` degrades on — the
    /// agent not connected through the recorded mesh endpoint, a mesh that
    /// cannot be verified, a firewall that was reverted or is unconfirmed.
    #[test]
    fn a_rerun_repairs_what_the_live_checks_find() {
        use super::super::status::{AgentCheck, LiveChecks, MeshCheck};
        use crate::firewall::LiveFirewall;
        use FirewallChoice::{Offer, Skip};
        let skipped = |p: &InstallState| InstallState {
            firewall_skip: Some(true),
            ..p.clone()
        };
        let mut p = installed("1.0.0");
        p.local_agent = Some("srv".into());
        p.mesh_address = Some("10.213.128.1".into());
        p.firewall = Some(true);
        p.firewall_skip = Some(false);
        let healthy = || LiveChecks {
            mesh: Some(MeshCheck::from_agent(Ok(
                r#"{"overlay_address":"10.213.128.1/17","error":""}"#,
            ))),
            agent: Some(AgentCheck {
                state: "connected".into(),
                endpoint: format!("10.213.128.1:{}", kubeify_core::mesh::MESH_CONTROL_PORT),
                last_error: None,
            }),
            firewall: Some(LiveFirewall {
                managed: true,
                backend: "nftables".into(),
                ..LiveFirewall::default()
            }),
        };
        assert!(!needs_network_repair(&p, Offer, &healthy()));
        let mut l = healthy();
        if let Some(a) = l.agent.as_mut() {
            a.endpoint = "203.0.113.7:443".into();
        }
        assert!(needs_network_repair(&p, Offer, &l));
        let mut l = healthy();
        l.mesh = None;
        assert!(needs_network_repair(&p, Offer, &l));
        // The unconfirmed `--yes` install's firewall was reverted.
        let mut l = healthy();
        l.firewall = Some(LiveFirewall::default());
        assert!(needs_network_repair(&p, Offer, &l));
        let mut q = p.clone();
        q.firewall_pending = true;
        assert!(needs_network_repair(&q, Offer, &healthy()));
        // Declined: not asked again.
        let mut q = p.clone();
        q.firewall = Some(false);
        assert!(!needs_network_repair(&q, Offer, &l));
        // Never asked (and not skipped).
        q.firewall = None;
        assert!(needs_network_repair(&q, Offer, &healthy()));
        assert!(!needs_network_repair(&skipped(&q), Skip, &healthy()));
        // F3 (P2 R5): `--firewall=skip` converges: a reverted, unconfirmed,
        // failing or unreadable firewall never makes a skip re-run repair.
        assert!(!needs_network_repair(&skipped(&p), Skip, &l));
        let mut failing = healthy();
        failing.firewall = Some(LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            error: "nft failed".into(),
            ..LiveFirewall::default()
        });
        assert!(needs_network_repair(&p, Offer, &failing));
        assert!(!needs_network_repair(&skipped(&p), Skip, &failing));
        let mut unreadable = healthy();
        unreadable.firewall = None;
        assert!(!needs_network_repair(&skipped(&p), Skip, &unreadable));
        // ...while the mesh part still counts.
        let mut l = healthy();
        l.mesh = None;
        assert!(needs_network_repair(&skipped(&p), Skip, &l));
    }

    /// n83: the remembered firewall choice. Changing it, or
    /// `--firewall=skip` finding a Kubeify firewall to remove (or not being
    /// able to tell), makes a re-run repair; a remembered skip with nothing
    /// to remove does not.
    #[test]
    fn a_rerun_repairs_a_changed_firewall_choice() {
        use super::super::status::{AgentCheck, LiveChecks, MeshCheck};
        use crate::firewall::LiveFirewall;
        use FirewallChoice::{Offer, Remove, Skip};
        let mut p = installed("1.4.5");
        p.local_agent = Some("srv".into());
        p.mesh_address = Some("10.213.128.1".into());
        p.firewall = Some(false);
        p.firewall_skip = Some(true);
        let live = |fw: Option<LiveFirewall>| LiveChecks {
            mesh: Some(MeshCheck::from_agent(Ok(
                r#"{"overlay_address":"10.213.128.1/17","error":""}"#,
            ))),
            agent: Some(AgentCheck {
                state: "connected".into(),
                endpoint: format!("10.213.128.1:{}", kubeify_core::mesh::MESH_CONTROL_PORT),
                last_error: None,
            }),
            firewall: fw,
        };
        let none = live(Some(LiveFirewall::default()));
        let applied = live(Some(LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            ..LiveFirewall::default()
        }));
        assert!(!needs_network_repair(&p, Skip, &none));
        assert!(!needs_network_repair(&p, Remove, &none));
        // A remembered skip never removes on its own.
        assert!(!needs_network_repair(&p, Skip, &applied));
        assert!(needs_network_repair(&p, Remove, &applied));
        assert!(needs_network_repair(&p, Remove, &live(None)));
        // `--firewall=ask` switches back.
        assert!(needs_network_repair(&p, Offer, &none));
        // A state from before the choice was recorded is written once.
        let mut old = p.clone();
        old.firewall_skip = None;
        assert!(needs_network_repair(&old, Skip, &none));
        assert!(network_pending(Some(&old), None, Skip));
        assert!(!network_pending(Some(&p), None, Skip));
        // A removal that failed stays pending: the next run (the choice is
        // Remove again, `firewall_choice`) repairs, also once the agent
        // reports nothing left (it settles the state).
        let mut failed = p.clone();
        failed.firewall_remove_pending = true;
        assert!(needs_network_repair(&failed, Remove, &applied));
        assert!(needs_network_repair(&failed, Remove, &none));
    }

    /// n83: `--firewall` wins; without it the remembered choice applies
    /// (`kubeify update` runs `install --yes` without the flag).
    #[test]
    fn the_firewall_choice_is_remembered() {
        use FirewallChoice::{Offer, Remove, Skip};
        let mut a = args();
        let mut st = installed("1.4.5");
        assert_eq!(firewall_choice(&a, None), Offer, "first install");
        assert_eq!(firewall_choice(&a, Some(&st)), Offer, "never asked");
        st.firewall_skip = Some(true);
        assert_eq!(firewall_choice(&a, Some(&st)), Skip);
        // States from before n83: `firewall: false` (a skip or a declined
        // offer) is kept as skip; `firewall: true` cannot tell an opt-in
        // from a run that forgot the skip.
        st.firewall_skip = None;
        st.firewall = Some(false);
        assert_eq!(firewall_choice(&a, Some(&st)), Skip);
        st.firewall = Some(true);
        assert_eq!(firewall_choice(&a, Some(&st)), Offer);
        a.firewall = Some(FirewallMode::Skip);
        assert_eq!(firewall_choice(&a, Some(&st)), Remove);
        st.firewall_skip = Some(true);
        a.firewall = Some(FirewallMode::Ask);
        assert_eq!(firewall_choice(&a, Some(&st)), Offer, "switches back");
        a.firewall = None;
        a.no_firewall = true;
        assert_eq!(firewall_choice(&a, Some(&st)), Remove, "old spelling");
        assert!(Remove.skips() && Skip.skips() && !Offer.skips());
        // A removal `--firewall=skip` asked for that did not succeed is
        // tried again by runs without the flag (`kubeify update` too), not
        // just left alone; `--firewall=ask` still wins.
        a.no_firewall = false;
        st.firewall_skip = Some(true);
        st.firewall_remove_pending = true;
        assert_eq!(firewall_choice(&a, Some(&st)), Remove);
        a.firewall = Some(FirewallMode::Ask);
        assert_eq!(firewall_choice(&a, Some(&st)), Offer);
    }

    /// F1/F3 (P2 R5): what a run records about the firewall.
    #[test]
    fn firewall_outcomes_are_recorded() {
        use crate::firewall::{LiveFirewall, Outcome};
        let mut st = installed("1.0.0");
        // Accepted but reverted before the confirmation: unsettled.
        st.firewall = Some(true);
        record_firewall(
            &mut st,
            Outcome {
                unsettled: true,
                ..Outcome::default()
            },
        );
        assert_eq!((st.firewall, st.firewall_pending), (None, true));
        // ...so the re-run asks again (the question is open).
        st.mesh_address = Some("10.213.128.1".into());
        st.firewall_skip = Some(false);
        assert!(needs_network_repair(
            &st,
            FirewallChoice::Offer,
            &super::super::status::LiveChecks::default()
        ));
        record_firewall(
            &mut st,
            Outcome {
                managed: true,
                ..Outcome::default()
            },
        );
        assert_eq!((st.firewall, st.firewall_pending), (Some(true), false));
        record_firewall(&mut st, Outcome::default());
        assert_eq!((st.firewall, st.firewall_pending), (Some(false), false));
        // `--firewall=skip` clears what is not in force, keeps what is.
        st.firewall = Some(true);
        st.firewall_pending = true;
        skip_firewall_state(&mut st, Some(&LiveFirewall::default()));
        assert_eq!((st.firewall, st.firewall_pending), (Some(false), false));
        st.firewall = None;
        skip_firewall_state(&mut st, None);
        assert_eq!(st.firewall, Some(false));
        let in_force = LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            ..LiveFirewall::default()
        };
        skip_firewall_state(&mut st, Some(&in_force));
        assert_eq!((st.firewall, st.firewall_pending), (Some(true), false));
        let pending = LiveFirewall {
            pending: true,
            ..in_force
        };
        skip_firewall_state(&mut st, Some(&pending));
        assert_eq!(st.firewall, Some(false));
    }

    /// n83: an interactive "no" to the firewall is remembered like
    /// `--firewall=skip`: the `install --yes` of `kubeify update` neither
    /// offers nor applies it, and nothing is repaired over and over;
    /// `--firewall=ask` offers it again. Not applying it for another reason
    /// (no `nft`, a failed plan, a reverted or unconfirmed change) stays
    /// open.
    #[test]
    fn a_declined_firewall_is_remembered() {
        use super::super::status::{AgentCheck, LiveChecks, MeshCheck};
        use crate::firewall::{LiveFirewall, Outcome};
        use FirewallChoice::{Offer, Skip};
        let live = LiveChecks {
            mesh: Some(MeshCheck::from_agent(Ok(
                r#"{"overlay_address":"10.213.128.1/17","error":""}"#,
            ))),
            agent: Some(AgentCheck {
                state: "connected".into(),
                endpoint: format!("10.213.128.1:{}", kubeify_core::mesh::MESH_CONTROL_PORT),
                last_error: None,
            }),
            firewall: Some(LiveFirewall::default()),
        };
        // The first, interactive install offered it (`firewall_skip` is
        // what that run wrote before step 10).
        let mut st = installed("1.4.6");
        st.local_agent = Some("srv".into());
        st.mesh_address = Some("10.213.128.1".into());
        st.firewall_skip = Some(false);
        let asked = st.clone();
        record_firewall(
            &mut st,
            Outcome {
                declined: true,
                ..Outcome::default()
            },
        );
        assert_eq!(
            (st.firewall, st.firewall_pending, st.firewall_skip),
            (Some(false), false, Some(true))
        );
        assert!(st.firewall_skipped());
        // `kubeify update` runs `install --yes` without `--firewall`.
        let mut yes = args();
        yes.yes = true;
        assert_eq!(firewall_choice(&yes, Some(&st)), Skip);
        assert!(!needs_network_repair(&st, Skip, &live));
        assert!(!network_pending(Some(&st), Some(&live), Skip));
        assert!(!network_pending(Some(&st), None, Skip));
        // `--firewall=ask` offers it again.
        let mut ask = args();
        ask.firewall = Some(FirewallMode::Ask);
        assert_eq!(firewall_choice(&ask, Some(&st)), Offer);
        assert!(needs_network_repair(&st, Offer, &live));
        // Not applied for another reason: asked again by the next run.
        for open in [
            // No `nft`, a failed plan, or the "can you still log in?" no.
            Outcome::default(),
            // Accepted, but reverted before it was confirmed.
            Outcome {
                unsettled: true,
                ..Outcome::default()
            },
            // `--yes` without SSH proof: armed to revert.
            Outcome {
                managed: true,
                pending: true,
                ..Outcome::default()
            },
        ] {
            let mut st = asked.clone();
            record_firewall(&mut st, open);
            assert_eq!(st.firewall_skip, Some(false), "{open:?}");
            assert!(!st.firewall_skipped(), "{open:?}");
            assert_eq!(firewall_choice(&yes, Some(&st)), Offer, "{open:?}");
        }
        // Declined on 1.4.5 (`firewall: false`, no `firewall_skip`): skip,
        // written once by the first run, then settled.
        let mut old = st.clone();
        old.firewall_skip = None;
        assert_eq!(firewall_choice(&yes, Some(&old)), Skip);
        assert!(needs_network_repair(&old, Skip, &live));
        old.firewall_skip = Some(Skip.skips());
        skip_firewall_state(&mut old, live.firewall.as_ref());
        assert_eq!(old, st);
        assert!(!needs_network_repair(&old, Skip, &live));
    }

    fn args() -> InstallArgs {
        InstallArgs {
            yes: false,
            version: None,
            dry_run: false,
            target: TargetArgs::default(),
            domain: None,
            public_url: None,
            allow_passkey_domain_change: false,
            new_setup_token: false,
            bind: None,
            host: None,
            sans: vec![],
            internal_subnet: None,
            mesh_cidr: None,
            headscale_url: None,
            tailscale_auth_key_file: None,
            no_firewall: false,
            firewall: None,
            mesh_port: None,
            join_port: None,
            jobs_classes: vec![],
            jobs_class_kinds: vec![],
            registry: None,
            download_url: None,
            dev_trust_key: None,
            kms: Default::default(),
        }
    }

    /// vps3 KMS rehearsal: `kubeify install --version <other>` must not
    /// look like it installed that release.
    #[test]
    fn install_refuses_another_release() {
        let other: semver::Version = "0.2.0".parse().unwrap();
        let e = check_release_flag(Some(&other), "0.1.0").unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e}");
        let msg = e.to_string();
        assert!(
            msg.contains("install.sh") && msg.contains("--version 0.2.0"),
            "{msg}"
        );
        assert!(msg.contains("kubeify update --version 0.2.0"), "{msg}");
        let same: semver::Version = "0.1.0".parse().unwrap();
        assert!(check_release_flag(Some(&same), "0.1.0").is_ok());
        assert!(check_release_flag(None, "0.1.0").is_ok());
    }

    #[test]
    fn job_classes_are_validated_and_remembered() {
        let mut a = args();
        a.host = Some("203.0.113.7".into());
        let s = resolve(&a, None, None, None).unwrap();
        assert!(s.jobs_classes.is_empty() && s.jobs_class_kinds.is_empty());
        a.jobs_classes = vec!["workload=8/3".into(), " slow=2/0 ".into()];
        a.jobs_class_kinds = vec!["cron.run=slow".into(), "notify.deliver=control".into()];
        let s = resolve(&a, None, None, None).unwrap();
        assert_eq!(s.jobs_classes, vec!["workload=8/3", "slow=2/0"]);
        let cfg = s.stack_config(
            "kubeify",
            &Layout::new(Path::new("/etc/kubeify")),
            &"1.0.0".parse().unwrap(),
            DatabaseMode::Bundled,
        );
        assert_eq!(cfg.jobs_classes, s.jobs_classes);
        assert_eq!(cfg.jobs_class_kinds, s.jobs_class_kinds);
        // A re-run without the flags keeps them; `default` clears a list.
        let mut prev = installed("1.0.0");
        prev.jobs_classes = s.jobs_classes.clone();
        prev.jobs_class_kinds = s.jobs_class_kinds.clone();
        let s2 = resolve(&args(), Some(&prev), None, None).unwrap();
        assert_eq!(s2.jobs_classes, prev.jobs_classes);
        assert_eq!(s2.jobs_class_kinds, prev.jobs_class_kinds);
        let mut clear = args();
        clear.jobs_class_kinds = vec!["default".into()];
        let s3 = resolve(&clear, Some(&prev), None, None).unwrap();
        assert!(s3.jobs_class_kinds.is_empty());
        assert_eq!(s3.jobs_classes, prev.jobs_classes);
        // Clearing the classes strands the recorded `cron.run=slow`.
        clear.jobs_classes = vec!["default".into()];
        clear.jobs_class_kinds = vec![];
        assert!(resolve(&clear, Some(&prev), None, None).is_err());
        for bad in [
            "workload",
            "workload=0",
            "general=2",
            "Bad=2",
            "w=1/999",
            "a,b=2",
            "w=x",
        ] {
            let mut b = args();
            b.host = Some("203.0.113.7".into());
            b.jobs_classes = vec![bad.into()];
            assert!(resolve(&b, None, None, None).is_err(), "{bad}");
        }
        for bad in ["cron.run", "cron.run=nope", "=control", "a b=control"] {
            let mut b = args();
            b.host = Some("203.0.113.7".into());
            b.jobs_class_kinds = vec![bad.into()];
            assert!(resolve(&b, None, None, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn mesh_settings_are_validated_and_remembered() {
        let mut a = args();
        a.host = Some("203.0.113.7".into());
        // (Re-runs below come from kube.example: moves the passkey domain.)
        a.allow_passkey_domain_change = true;
        let s = resolve(&a, None, None, None).unwrap();
        assert_eq!(s.mesh.cidr, kubeify_core::mesh::DEFAULT_OVERLAY_CIDR);
        assert!(s.mesh.address.is_none());
        // Overlaps the internal network.
        a.mesh_cidr = Some("10.213.37.0/26".into());
        assert!(resolve(&a, None, None, None).is_err());
        a.mesh_cidr = Some("10.99.0.0/20".into());
        let s = resolve(&a, None, None, None).unwrap();
        assert_eq!(s.mesh.cidr, "10.99.0.0/20");
        // A non-default WireGuard port is passed on (and remembered).
        assert_eq!(s.mesh.listen_port, None);
        a.mesh_port = Some(51999);
        let s = resolve(&a, None, None, None).unwrap();
        assert_eq!(s.mesh.listen_port, Some(51999));
        a.mesh_port = None;
        // Tailscale-only flags are refused for WireGuard.
        a.headscale_url = Some("https://hs.example".into());
        assert!(resolve(&a, None, None, None).is_err());
        a.headscale_url = None;
        // Once a mesh address exists the CIDR is fixed and routing moves.
        let mut prev = installed("1.0.0");
        prev.mesh_cidr = Some("10.213.128.0/17".into());
        prev.mesh_address = Some("10.213.128.1".into());
        a.mesh_cidr = None;
        let s = resolve(&a, Some(&prev), None, None).unwrap();
        assert_eq!(s.mesh.address.as_deref(), Some("10.213.128.1"));
        assert!(unverified(&s).mesh.address.is_none());
        a.mesh_cidr = Some("10.99.0.0/20".into());
        assert!(resolve(&a, Some(&prev), None, None).is_err());
        // The provider cannot change.
        a.mesh_cidr = None;
        a.target.mesh = Some(Mesh::Tailscale);
        assert!(Target::resolve(&a.target, Some(&prev), &|| Ok(None)).is_err());
        let ports = public_tcp_ports(&s);
        assert!(ports.contains(&80) && ports.contains(&443) && ports.contains(&s.port));
    }

    fn installed(version: &str) -> InstallState {
        InstallState {
            schema: STATE_SCHEMA,
            status: Status::Installed,
            failed_step: None,
            error: None,
            version: version.parse().unwrap(),
            previous_version: None,
            prefix: "kubeify".into(),
            port: 9443,
            bind: "10.0.0.2".parse().unwrap(),
            host: "kube.example".into(),
            extra_sans: vec!["a.example".into()],
            registry: Some("mirror.local".into()),
            internal_subnet: Some("10.213.37.0/24".into()),
            edge_subnet: Some("10.213.38.0/24".into()),
            download_url: "https://mirror.local/releases".into(),
            dashboard_url: "https://kube.example:9443".into(),
            tls: None,
            postgres_major: 16,
            mode: Mode::Docker,
            mesh: Mesh::Wireguard,
            panel_domain: None,
            public_url: None,
            database: DatabaseState::Bundled,
            kubeconfig: None,
            master_key_created_at: Some(OffsetDateTime::now_utc()),
            vault_transit: None,
            setup_token_issued_at: None,
            join_port: Some(443),
            local_agent: None,
            mesh_cidr: None,
            mesh_address: None,
            mesh_joined: false,
            tailscale_login_server: None,
            mesh_port: None,
            firewall: None,
            firewall_pending: false,
            firewall_skip: None,
            firewall_remove_pending: false,
            jobs_classes: vec![],
            jobs_class_kinds: vec![],
            database_allow_insecure_tls: false,
            prerequisites_installed: vec![],
            installed_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
        }
    }

    fn target(a: &InstallArgs, prev: Option<&InstallState>) -> Target {
        Target::resolve(&a.target, prev, &|| Ok(Some("postgres://k:pw@db/k".into()))).unwrap()
    }

    fn resolve(
        a: &InstallArgs,
        prev: Option<&InstallState>,
        detected: Option<String>,
        existing: Option<String>,
    ) -> Result<Settings> {
        Settings::resolve(a, &target(a, prev), prev, detected, existing, None)
    }

    fn up_to_date(
        prev: Option<&InstallState>,
        settings: &Settings,
        v: &Version,
        noop: bool,
        sans: &[String],
        now: OffsetDateTime,
    ) -> bool {
        let t = target(&args(), prev);
        is_up_to_date(
            prev,
            &UpToDate {
                settings,
                target: &t,
                version: v,
                plan_noop: noop,
                cert_sans: sans,
                pending: false,
                now,
            },
        )
    }

    #[test]
    fn settings_prefer_flags_then_previous_then_defaults() {
        let s = resolve(&args(), None, Some("203.0.113.7".into()), None).unwrap();
        assert_eq!(s.port, 8443);
        assert_eq!(s.download_url, trust::OFFICIAL_DOWNLOAD_URL);
        assert_eq!(s.dashboard_url(), "https://203.0.113.7:8443");

        let prev = installed("1.0.0");
        let s = resolve(&args(), Some(&prev), Some("203.0.113.7".into()), None).unwrap();
        assert_eq!((s.port, s.host.as_str()), (9443, "kube.example"));
        assert_eq!(s.registry.as_deref(), Some("mirror.local"));

        let mut a = args();
        a.target.port = Some(10443);
        a.sans = vec!["b.example".into()];
        let s = resolve(&a, Some(&prev), None, None).unwrap();
        assert_eq!(s.port, 10443);
        assert_eq!(s.extra_sans, vec!["a.example", "b.example"]);

        assert!(
            resolve(&args(), None, None, None).is_err(),
            "no host detectable"
        );
    }

    #[test]
    fn internal_subnet_flag_then_state_then_existing_network_then_default() {
        let resolve = |flag: Option<&str>, prev: Option<&InstallState>, existing: Option<&str>| {
            let mut a = args();
            a.internal_subnet = flag.map(str::to_owned);
            resolve(&a, prev, Some("h".into()), existing.map(str::to_owned))
                .map(|s| s.internal_subnet)
        };
        assert_eq!(
            resolve(None, None, None).unwrap(),
            stack::DEFAULT_INTERNAL_SUBNET
        );
        assert_eq!(
            resolve(None, None, Some("172.20.0.0/16")).unwrap(),
            "172.20.0.0/16"
        );
        let mut prev = installed("1.0.0");
        prev.internal_subnet = Some("10.1.2.0/24".into());
        assert_eq!(
            resolve(None, Some(&prev), Some("172.20.0.0/16")).unwrap(),
            "10.1.2.0/24"
        );
        assert_eq!(
            resolve(Some("192.168.77.9/24"), Some(&prev), None).unwrap(),
            "192.168.77.0/24",
            "canonical form"
        );
        for bad in [
            "8.8.8.0/24",
            "10.0.0.0/8",
            "10.0.0.0/30",
            "nope",
            "fd00::/64",
        ] {
            assert!(resolve(Some(bad), None, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn ipv6_urls_are_bracketed() {
        let mut a = args();
        a.host = Some("2001:db8::5".into());
        let s = resolve(&a, None, None, None).unwrap();
        assert_eq!(s.dashboard_url(), "https://[2001:db8::5]:8443");
        assert!(s.cert_sans(Some("box".into())).contains(&"box".to_owned()));
    }

    #[test]
    fn compatibility_rules() {
        let mut m = sample("1.2.0");
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "16.9-alpine".into();
        assert!(check_compatibility(None, &m).is_ok());
        assert!(check_compatibility(Some(&installed("1.1.0")), &m).is_ok());
        assert!(
            check_compatibility(Some(&installed("1.3.0")), &m).is_err(),
            "downgrade"
        );
        m.min_compatible_version = "1.1.5".parse().unwrap();
        assert!(
            check_compatibility(Some(&installed("1.1.0")), &m).is_err(),
            "too old"
        );
        m.min_compatible_version = "0.1.0".parse().unwrap();
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "17.2-alpine".into();
        assert!(
            check_compatibility(Some(&installed("1.1.0")), &m).is_err(),
            "pg major"
        );
    }

    #[test]
    fn no_downgrade_after_a_failed_upgrade() {
        let mut m = sample("1.2.0");
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "16.9-alpine".into();
        m.min_compatible_version = "0.1.0".parse().unwrap();

        // 1.1.0 installed, upgrade to 1.3.0 failed (schema may be 1.3's).
        let mut failed_upgrade = installed("1.3.0");
        failed_upgrade.status = Status::Failed;
        failed_upgrade.previous_version = Some("1.1.0".parse().unwrap());
        assert!(
            check_compatibility(Some(&failed_upgrade), &m).is_err(),
            "1.2.0 after a failed 1.1.0 -> 1.3.0 upgrade"
        );
        let mut back = sample("1.1.0");
        back.dependencies = m.dependencies.clone();
        assert!(
            check_compatibility(Some(&failed_upgrade), &back).is_err(),
            "back to the previous version"
        );
        let mut retry = sample("1.3.0");
        retry.dependencies = m.dependencies.clone();
        assert!(check_compatibility(Some(&failed_upgrade), &retry).is_ok());
        failed_upgrade.status = Status::Installing;
        assert!(check_compatibility(Some(&failed_upgrade), &m).is_err());

        // A failed *first* install may switch versions freely.
        let mut failed_first = installed("1.3.0");
        failed_first.status = Status::Failed;
        assert!(check_compatibility(Some(&failed_first), &m).is_ok());
        failed_first.status = Status::Installing;
        assert!(check_compatibility(Some(&failed_first), &m).is_ok());
    }

    #[test]
    fn new_certificate_names_or_mirrors_are_not_up_to_date() {
        let now = OffsetDateTime::now_utc();
        let v: Version = "1.0.0".parse().unwrap();
        let mut prev = installed("1.0.0");
        let settings = resolve(&args(), Some(&prev), None, None).unwrap();
        let sans = settings.cert_sans(Some("box".into()));
        let cert = tls::generate(&sans, now).unwrap();
        prev.tls = Some(cert.info.clone());
        assert!(up_to_date(Some(&prev), &settings, &v, true, &sans, now));
        assert!(!up_to_date(Some(&prev), &settings, &v, false, &sans, now));
        assert!(!up_to_date(None, &settings, &v, true, &sans, now));

        // `kubeify install --san new.example` on an otherwise current install.
        let mut a = args();
        a.sans = vec!["new.example".into()];
        let with_san = resolve(&a, Some(&prev), None, None).unwrap();
        let new_sans = with_san.cert_sans(Some("box".into()));
        assert!(!up_to_date(
            Some(&prev),
            &with_san,
            &v,
            true,
            &new_sans,
            now
        ));

        // A new download URL is recorded too.
        let mut a = args();
        a.download_url = Some("https://other-mirror.example/releases".into());
        let moved = resolve(&a, Some(&prev), None, None).unwrap();
        assert!(!up_to_date(Some(&prev), &moved, &v, true, &sans, now));

        // A certificate close to expiry is renewed.
        let later = now + time::Duration::days(3650);
        assert!(!up_to_date(Some(&prev), &settings, &v, true, &sans, later));
    }

    #[test]
    fn host_files_are_written_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(&dir.path().join("etc"));
        let w = FileWriter {
            ownership: Ownership::Relaxed,
        };
        let now = OffsetDateTime::now_utc();
        let sans = vec!["localhost".to_owned(), "203.0.113.7".to_owned()];
        let db = DatabaseSetting::Bundled;
        let info = write_host_files(
            &w,
            &layout,
            &sans,
            None,
            now,
            &db,
            traefik::AgentRouting::Public,
            &stack::upstreams(),
            None,
        )
        .unwrap();
        let pw = std::fs::read(layout.postgres_secrets().join("password")).unwrap();
        assert_eq!(pw.len(), 48);
        // The server gets its own role's password, never the superuser's.
        let role_pw = std::fs::read(
            layout
                .server_secrets()
                .join(stack::SERVER_ROLE_PASSWORD_FILE),
        )
        .unwrap();
        assert_eq!(role_pw.len(), 48);
        assert_ne!(role_pw, pw);
        assert_eq!(
            role_pw,
            std::fs::read(
                layout
                    .postgres_secrets()
                    .join(stack::SERVER_ROLE_PASSWORD_FILE)
            )
            .unwrap()
        );
        assert!(
            !layout
                .server_secrets()
                .join(stack::LEGACY_SERVER_DB_PASSWORD_FILE)
                .exists()
        );
        let script =
            std::fs::read_to_string(layout.postgres_secrets().join(stack::SERVER_ROLE_SQL_FILE))
                .unwrap();
        assert!(script.contains("NOSUPERUSER"), "{script}");
        assert!(!script.contains(std::str::from_utf8(&role_pw).unwrap()));
        let crt = std::fs::read(layout.traefik_dir().join("certs/bootstrap.crt")).unwrap();

        let again = write_host_files(
            &w,
            &layout,
            &sans,
            Some(&info),
            now,
            &db,
            traefik::AgentRouting::Public,
            &stack::upstreams(),
            None,
        )
        .unwrap();
        assert_eq!(again, info, "certificate reused");
        assert_eq!(
            std::fs::read(layout.traefik_dir().join("certs/bootstrap.crt")).unwrap(),
            crt
        );
        assert_eq!(
            std::fs::read(layout.postgres_secrets().join("password")).unwrap(),
            pw,
            "password kept"
        );
        assert_eq!(
            std::fs::read(
                layout
                    .server_secrets()
                    .join(stack::SERVER_ROLE_PASSWORD_FILE)
            )
            .unwrap(),
            role_pw,
            "role password kept"
        );

        let renamed = write_host_files(
            &w,
            &layout,
            &["new.example".to_owned()],
            Some(&info),
            now,
            &db,
            traefik::AgentRouting::Public,
            &stack::upstreams(),
            None,
        )
        .unwrap();
        assert_ne!(renamed.sha256_fingerprint, info.sha256_fingerprint);
        assert!(layout.traefik_dir().join("dynamic/bootstrap.yml").exists());
    }

    #[test]
    fn the_database_starts_before_the_rest() {
        let plan = Plan {
            create_networks: vec![],
            create_volumes: vec![],
            pulls: vec![],
            containers: vec![
                ("kubeify-postgres".into(), ContainerAction::Keep),
                ("kubeify-server".into(), ContainerAction::Create),
                ("kubeify-web".into(), ContainerAction::Start),
            ],
            remove_containers: vec!["kubeify-old".into()],
        };
        let (db, rest) = split_database_first(&plan, "kubeify");
        assert_eq!(
            db.containers,
            [("kubeify-postgres".to_owned(), ContainerAction::Keep)]
        );
        assert_eq!(db.remove_containers, ["kubeify-old"]);
        assert_eq!(rest.containers.len(), 2);
        assert!(rest.remove_containers.is_empty());
    }

    #[test]
    fn target_database_rules() {
        let mut a = args();
        a.target.database_url = Some("postgres://u:p@db:5432/k".into());
        let t = Target::resolve(&a.target, None, &|| Ok(None)).unwrap();
        assert_eq!(
            t.database.state(),
            DatabaseState::External {
                redacted_url: "postgres://u:***@db:5432/k".into()
            }
        );
        assert!(
            !format!("{t:?}").contains(":p@"),
            "Debug never shows the password"
        );
        // Bundled -> external needs a migration: refused.
        let prev = installed("1.0.0");
        assert!(Target::resolve(&a.target, Some(&prev), &|| Ok(None)).is_err());
        // External install, no flag: the stored URL is reused.
        let mut ext = installed("1.0.0");
        ext.database = DatabaseState::External {
            redacted_url: "x".into(),
        };
        let t = Target::resolve(&TargetArgs::default(), Some(&ext), &|| {
            Ok(Some("postgres://a:b@c/d".into()))
        })
        .unwrap();
        assert_eq!(t.database.url(), Some("postgres://a:b@c/d"));
        assert!(Target::resolve(&TargetArgs::default(), Some(&ext), &|| Ok(None)).is_err());
        a.target.database_url = Some("mysql://x".into());
        assert!(Target::resolve(&a.target, None, &|| Ok(None)).is_err());
    }

    #[test]
    fn mode_mesh_and_domain_are_remembered() {
        let mut a = args();
        a.target.mode = Some(Mode::K8s);
        a.target.mesh = Some(Mesh::Tailscale);
        a.domain = Some("Panel.Example.com.".into());
        let s = resolve(&a, None, Some("h".into()), None).unwrap();
        assert_eq!(s.panel_domain.as_deref(), Some("panel.example.com"));
        let mut prev = installed("1.0.0");
        prev.mode = Mode::K8s;
        prev.panel_domain = Some("panel.example.com".into());
        let t = target(&args(), Some(&prev));
        assert_eq!(t.mode, Mode::K8s);
        assert_eq!(
            resolve(&args(), Some(&prev), None, None)
                .unwrap()
                .panel_domain
                .as_deref(),
            Some("panel.example.com")
        );
        for bad in [
            "https://x.example",
            "x.example:443",
            "localhost",
            "a..b",
            "-a.example",
        ] {
            a.domain = Some(bad.into());
            assert!(resolve(&a, None, Some("h".into()), None).is_err(), "{bad}");
        }
    }

    #[test]
    fn public_urls_are_validated_and_normalized() {
        for (input, want) in [
            ("https://cloud.example.com", "https://cloud.example.com"),
            ("https://cloud.example.com/", "https://cloud.example.com"),
            (" HTTPS://Cloud.Example.COM. ", "https://cloud.example.com"),
            ("https://cloud.example.com:443", "https://cloud.example.com"),
            (
                "https://cloud.example.com:8443/",
                "https://cloud.example.com:8443",
            ),
            ("https://kubeify", "https://kubeify"),
            ("https://203.0.113.7:8443", "https://203.0.113.7:8443"),
            ("https://[2001:DB8::5]:8443", "https://[2001:db8::5]:8443"),
            ("https://[2001:db8::5]", "https://[2001:db8::5]"),
        ] {
            assert_eq!(parse_public_url(input).unwrap(), want, "{input}");
        }
        for bad in [
            "http://cloud.example.com",
            "cloud.example.com",
            "ftp://cloud.example.com",
            "https://",
            "https:///",
            "https://user:pw@cloud.example.com",
            "https://cloud.example.com/panel",
            "https://cloud.example.com//",
            "https://cloud.example.com?x=1",
            "https://cloud.example.com/?x=1",
            "https://cloud.example.com#frag",
            "https://cloud.example.com:0",
            "https://cloud.example.com:99999",
            "https://cloud.example.com:",
            "https://cloud.example.com:x",
            "https://-bad.example.com",
            "https://a..example.com",
            "https://under_score.example.com",
            "https://cloud example.com",
            "https://[2001:db8::5",
            "https://[nope]",
            "https://2001:db8::5",
        ] {
            assert!(parse_public_url(bad).is_err(), "{bad}");
        }
        // Credentials never reach the message.
        let e = parse_public_url("https://user:hunter2@cloud.example.com").unwrap_err();
        assert!(!e.to_string().contains("hunter2"), "{e}");
    }

    #[test]
    fn url_hosts() {
        assert_eq!(
            url_host("https://Kube.Example:9443").as_deref(),
            Some("kube.example")
        );
        assert_eq!(
            url_host("https://kube.example").as_deref(),
            Some("kube.example")
        );
        assert_eq!(
            url_host("https://[2001:db8::5]:8443").as_deref(),
            Some("2001:db8::5")
        );
        assert_eq!(
            url_host("https://203.0.113.7:8443/x").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(url_host("nope"), None);
    }

    /// `--public-url` reaches the server container, is remembered by every
    /// later run that omits it (repairs; `kubeify update` and restores run
    /// `kubeify install` without it), and an empty value returns to the
    /// dashboard URL.
    #[test]
    fn the_public_url_is_remembered_and_can_be_cleared() {
        let layout = Layout::new(Path::new("/etc/kubeify"));
        let v: Version = "1.0.0".parse().unwrap();
        let server_env = |s: &Settings| {
            let cfg = s.stack_config("kubeify", &layout, &v, DatabaseMode::Bundled);
            stack::server_container(&cfg, "img").env
        };
        let env_has = |s: &Settings, url: &str| {
            server_env(s).contains(&format!("KUBEIFY_SERVER_PUBLIC_BASE_URL={url}"))
        };
        // Default: the dashboard URL, nothing recorded.
        let prev = installed("1.0.0");
        let s = resolve(&args(), Some(&prev), None, None).unwrap();
        assert_eq!(s.public_url, None);
        assert_eq!(s.public_url(), "https://kube.example:9443");
        assert!(env_has(&s, "https://kube.example:9443"));
        // Same host, portless: no passkey confirmation needed.
        let mut a = args();
        a.public_url = Some("https://Kube.Example/".into());
        let s = resolve(&a, Some(&prev), None, None).unwrap();
        assert_eq!(s.public_url.as_deref(), Some("https://kube.example"));
        assert_eq!(s.dashboard_url(), "https://kube.example:9443");
        assert!(env_has(&s, "https://kube.example"));
        // A re-run or upgrade without the flag keeps it, also with other
        // changes (port).
        let mut prev2 = installed("1.0.0");
        prev2.public_url = s.public_url.clone();
        let mut upgrade = args();
        upgrade.download_url = Some("https://mirror.local/releases".into());
        upgrade.target.port = Some(10443);
        let s2 = resolve(&upgrade, Some(&prev2), None, None).unwrap();
        assert_eq!(s2.public_url.as_deref(), Some("https://kube.example"));
        assert_eq!(s2.dashboard_url(), "https://kube.example:10443");
        assert!(env_has(&s2, "https://kube.example"));
        // Empty (or blank) clears it.
        for empty in ["", "  "] {
            let mut clear = args();
            clear.public_url = Some(empty.into());
            let s3 = resolve(&clear, Some(&prev2), None, None).unwrap();
            assert_eq!(s3.public_url, None);
            assert!(env_has(&s3, "https://kube.example:9443"));
        }
        // Invalid values are refused.
        let mut bad = args();
        bad.public_url = Some("http://kube.example".into());
        assert!(resolve(&bad, Some(&prev2), None, None).is_err());
        // A fresh install may set any host.
        let mut fresh = args();
        fresh.host = Some("203.0.113.7".into());
        fresh.public_url = Some("https://cloud.example.com".into());
        let s4 = resolve(&fresh, None, None, None).unwrap();
        assert!(env_has(&s4, "https://cloud.example.com"));
        assert_eq!(s4.dashboard_url(), "https://203.0.113.7:8443");
    }

    /// Moving the public URL to another host name changes the passkeys'
    /// relying party ID: refused unless `--allow-passkey-domain-change`.
    #[test]
    fn changing_the_public_url_host_needs_confirmation() {
        let prev = installed("1.0.0"); // https://kube.example:9443
        let mut a = args();
        a.public_url = Some("https://cloud.example.com".into());
        let e = resolve(&a, Some(&prev), None, None).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        let msg = e.to_string();
        assert!(
            msg.contains("--allow-passkey-domain-change") && msg.contains("kube.example"),
            "{msg}"
        );
        a.allow_passkey_domain_change = true;
        let s = resolve(&a, Some(&prev), None, None).unwrap();
        assert_eq!(s.public_url(), "https://cloud.example.com");
        // `--host` moves the default public URL just the same.
        let mut h = args();
        h.host = Some("other.example".into());
        assert!(resolve(&h, Some(&prev), None, None).is_err());
        // ... but not while --public-url pins it.
        let mut pinned = installed("1.0.0");
        pinned.public_url = Some("https://kube.example".into());
        let s = resolve(&h, Some(&pinned), None, None).unwrap();
        assert_eq!(s.public_url(), "https://kube.example");
        assert_eq!(s.dashboard_url(), "https://other.example:9443");
        // Clearing a pinned URL back to a dashboard URL on another host is a
        // change too.
        let mut clear = args();
        clear.public_url = Some(String::new());
        let mut moved = pinned.clone();
        moved.host = "other.example".into();
        moved.dashboard_url = "https://other.example:9443".into();
        assert!(resolve(&clear, Some(&moved), None, None).is_err());
        // An IP address never had passkeys: moving away is not checked.
        let mut ip = installed("1.0.0");
        ip.host = "203.0.113.7".into();
        ip.dashboard_url = "https://203.0.113.7:9443".into();
        let s = resolve(&a, Some(&ip), None, None).unwrap();
        assert_eq!(s.public_url(), "https://cloud.example.com");
        a.allow_passkey_domain_change = false;
        assert!(resolve(&a, Some(&ip), None, None).is_ok());
    }

    #[test]
    fn pending_secrets_or_changed_options_are_not_up_to_date() {
        let now = OffsetDateTime::now_utc();
        let v: Version = "1.0.0".parse().unwrap();
        let mut prev = installed("1.0.0");
        let settings = resolve(&args(), Some(&prev), None, None).unwrap();
        let sans = settings.cert_sans(None);
        prev.tls = Some(tls::generate(&sans, now).unwrap().info);
        let t = target(&args(), Some(&prev));
        let u = |pending: bool, t: &Target| {
            is_up_to_date(
                Some(&prev),
                &UpToDate {
                    settings: &settings,
                    target: t,
                    version: &v,
                    plan_noop: true,
                    cert_sans: &sans,
                    pending,
                    now,
                },
            )
        };
        assert!(u(false, &t));
        assert!(!u(true, &t), "setup token or master key pending");
        // (Changing the mesh provider is refused outright: see
        // mesh_settings_are_validated_and_remembered.)
        let mut no_key = prev.clone();
        no_key.master_key_created_at = None;
        assert!(!is_up_to_date(
            Some(&no_key),
            &UpToDate {
                settings: &settings,
                target: &t,
                version: &v,
                plan_noop: true,
                cert_sans: &sans,
                pending: false,
                now
            },
        ));
        // A changed public URL needs a run (the server's environment).
        let mut a = args();
        a.public_url = Some("https://kube.example".into());
        let changed = resolve(&a, Some(&prev), None, None).unwrap();
        assert!(!is_up_to_date(
            Some(&prev),
            &UpToDate {
                settings: &changed,
                target: &t,
                version: &v,
                plan_noop: true,
                cert_sans: &sans,
                pending: false,
                now
            },
        ));
    }

    #[test]
    fn external_database_url_is_a_server_secret() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(&dir.path().join("etc"));
        let w = FileWriter {
            ownership: Ownership::Relaxed,
        };
        let db = DatabaseSetting::External {
            url: "postgres://u:p@db/k".into(),
        };
        write_host_files(
            &w,
            &layout,
            &["h".to_owned()],
            None,
            OffsetDateTime::now_utc(),
            &db,
            traefik::AgentRouting::Public,
            &stack::upstreams(),
            None,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(layout.server_secrets().join(DATABASE_URL_FILE)).unwrap(),
            "postgres://u:p@db/k"
        );
        assert!(!layout.postgres_secrets().exists());
    }
}
