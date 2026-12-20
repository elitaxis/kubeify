//! Builds (Phase 3): the pure parts of the build service.
//!
//! - Git URLs and refs: what a `git`/`dockerfile`/`compose` source may
//!   point at ([`GitUrl`], [`check_git_ref`]), and the SSH endpoint whose
//!   host keys are pinned.
//! - SSH host keys: parsing `ssh-keyscan` lines ([`HostKey`]) and the
//!   trust-on-first-use decision ([`verify_host_keys`]).
//! - Build settings: where a build may run ([`BuildSettings`],
//!   [`ServerPurpose`], [`pick_builder`]).
//! - Log scrubbing: secret values never leave the agent ([`Scrubber`]).
//! - Registry garbage collection: which built images are no longer
//!   referenced by the releases a resource keeps ([`gc_select`]).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::spec::Problems;

/// Longest Git URL.
pub const MAX_GIT_URL: usize = 2048;
/// Longest Git ref.
pub const MAX_GIT_REF: usize = 255;
/// Default build timeout (seconds).
pub const DEFAULT_BUILD_TIMEOUT: u32 = 1800;
/// Longest build timeout (seconds, 4 hours).
pub const MAX_BUILD_TIMEOUT: u32 = 4 * 3600;
/// Default build cache cap per resource (MiB).
pub const DEFAULT_CACHE_MB: u32 = 4096;
/// What an agent announces in its `Hello` capabilities when it builds
/// `BuildImage.untrusted` code (a fork's pull request) on a separate
/// per-org BuildKit daemon. Agents of earlier releases ignore that field
/// and would build it on the shared daemon, so the control plane never
/// sends them one.
pub const UNTRUSTED_BUILDS_CAPABILITY: &str = "untrusted_builds";
/// Largest build cache cap per resource (MiB, 200 GiB).
pub const MAX_CACHE_MB: u32 = 200 * 1024;
/// Platforms a build may target.
pub const PLATFORMS: &[&str] = &[
    "linux/amd64",
    "linux/arm64",
    "linux/arm/v7",
    "linux/arm/v6",
    "linux/386",
    "linux/ppc64le",
    "linux/s390x",
    "linux/riscv64",
];
/// What a server is for (decision n54). Stored in `servers.purpose`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ServerPurpose {
    /// Runs apps, databases, cron jobs and compose stacks, and builds them
    /// when no build server takes the build.
    #[default]
    Apps,
    /// A dedicated build server: takes builds first and runs nothing else
    /// (apps cannot be placed on it; it cannot be a cluster node).
    Builds,
}

impl ServerPurpose {
    /// Stable name (stored).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apps => "apps",
            Self::Builds => "builds",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "apps" => Some(Self::Apps),
            "builds" => Some(Self::Builds),
            _ => None,
        }
    }
}

/// How a Git URL is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum GitTransport {
    /// `ssh://` or `user@host:path` (deploy key; host keys pinned).
    Ssh,
    /// `https://` (optional token; the server's certificate is checked
    /// against the system trust store).
    Https,
}

/// A validated Git URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitUrl {
    /// The URL as given.
    pub url: String,
    /// Transport.
    pub transport: GitTransport,
    /// Host name or IP (lowercase; IPv6 without brackets).
    pub host: String,
    /// Port (22 for SSH, 443 for HTTPS unless given).
    pub port: u16,
    /// SSH user (`git` unless given).
    pub user: Option<String>,
}

/// Why a Git URL was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitUrlError {
    /// Empty or too long.
    #[error("a Git URL of 1–2048 characters is required")]
    Length,
    /// `http://`, `git://`, `file://` and other transports.
    #[error(
        "use an ssh:// or user@host:path URL (deploy key) or https:// (token); '{0}' is not allowed"
    )]
    Transport(String),
    /// Credentials in the URL.
    #[error("do not put credentials in the URL; use a deploy key or an HTTPS token")]
    Credentials,
    /// Bad host.
    #[error("'{0}' is not a valid host name or IP address")]
    Host(String),
    /// Bad port.
    #[error("the port must be between 1 and 65535")]
    Port,
    /// Bad user.
    #[error("the SSH user may only contain letters, digits, '.', '_' and '-'")]
    User,
    /// Bad path.
    #[error("the repository path is missing or contains spaces, control characters or '..'")]
    Path,
    /// Query or fragment.
    #[error("the URL must not contain a query string or fragment")]
    Query,
}

impl GitUrlError {
    /// Stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Length => "git_url_length",
            Self::Transport(_) => "git_url_transport",
            Self::Credentials => "git_url_credentials",
            Self::Host(_) => "git_url_host",
            Self::Port => "git_url_port",
            Self::User => "git_url_user",
            Self::Path => "git_url_path",
            Self::Query => "git_url_query",
        }
    }
}

fn valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 || h.starts_with('-') || h.starts_with('.') {
        return false;
    }
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('-')
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_path(p: &str) -> bool {
    let p = p.trim_start_matches('/');
    !p.is_empty()
        && !p.starts_with('-')
        && p.len() <= 1024
        && !p.chars().any(|c| c.is_control() || c.is_whitespace())
        && !p.split('/').any(|s| s == "..")
        && !p.contains('\\')
}

/// Splits `host[:port]` (IPv6 in brackets).
fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16), GitUrlError> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| GitUrlError::Host(s.to_owned()))?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(GitUrlError::Host(s.to_owned()));
        }
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(GitUrlError::Host(s.to_owned())),
        };
        (h.to_owned(), port)
    } else {
        match s.split_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (s.to_owned(), None),
        }
    };
    let port = match port {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or(GitUrlError::Port)?,
        None => default_port,
    };
    let host = host.to_ascii_lowercase();
    if !(valid_host(&host) || host.parse::<std::net::Ipv6Addr>().is_ok()) {
        return Err(GitUrlError::Host(host));
    }
    Ok((host, port))
}

impl GitUrl {
    /// Parses and checks a Git URL: `ssh://[user@]host[:port]/path`,
    /// `user@host:path` (scp-like) or `https://host[:port]/path`.
    /// Credentials in the URL, `http://`, `git://`, `file://` and local
    /// paths are refused; hosts, users and paths may not start with `-`
    /// (they would become options of `ssh`).
    pub fn parse(url: &str) -> Result<Self, GitUrlError> {
        if url.is_empty() || url.len() > MAX_GIT_URL {
            return Err(GitUrlError::Length);
        }
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(GitUrlError::Path);
        }
        if let Some((scheme, rest)) = url.split_once("://") {
            let scheme = scheme.to_ascii_lowercase();
            let transport = match scheme.as_str() {
                "ssh" | "git+ssh" | "ssh+git" => GitTransport::Ssh,
                "https" => GitTransport::Https,
                other => return Err(GitUrlError::Transport(format!("{other}://"))),
            };
            if rest.contains('?') || rest.contains('#') {
                return Err(GitUrlError::Query);
            }
            let (authority, path) = rest.split_once('/').ok_or(GitUrlError::Path)?;
            let (user, hostport) = match authority.rsplit_once('@') {
                Some((u, hp)) => (Some(u), hp),
                None => (None, authority),
            };
            if transport == GitTransport::Https && user.is_some() {
                return Err(GitUrlError::Credentials);
            }
            if let Some(u) = user {
                if u.contains(':') {
                    return Err(GitUrlError::Credentials);
                }
                if !valid_user(u) {
                    return Err(GitUrlError::User);
                }
            }
            let default_port = if transport == GitTransport::Ssh {
                22
            } else {
                443
            };
            let (host, port) = split_host_port(hostport, default_port)?;
            if !valid_path(path) {
                return Err(GitUrlError::Path);
            }
            return Ok(Self {
                url: url.to_owned(),
                transport,
                host,
                port,
                user: user
                    .map(str::to_owned)
                    .or_else(|| (transport == GitTransport::Ssh).then(|| "git".to_owned())),
            });
        }
        // scp-like: user@host:path (a user is required so that local
        // paths such as `/srv/repo` or `C:repo` are never accepted).
        let (user, rest) = url
            .split_once('@')
            .ok_or_else(|| GitUrlError::Transport(url.chars().take(16).collect()))?;
        if !valid_user(user) {
            return Err(GitUrlError::User);
        }
        let (host, path) = rest.split_once(':').ok_or(GitUrlError::Path)?;
        let host = host.to_ascii_lowercase();
        if !valid_host(&host) {
            return Err(GitUrlError::Host(host));
        }
        if !valid_path(path) || path.starts_with('/') && path.len() == 1 {
            return Err(GitUrlError::Path);
        }
        Ok(Self {
            url: url.to_owned(),
            transport: GitTransport::Ssh,
            host,
            port: 22,
            user: Some(user.to_owned()),
        })
    }

    /// `host` or `[host]:port` as `known_hosts` names it.
    #[must_use]
    pub fn known_hosts_name(&self) -> String {
        if self.port == 22 {
            self.host.clone()
        } else {
            format!("[{}]:{}", self.host, self.port)
        }
    }
}

/// Whether `s` is a full commit SHA (SHA-1 or SHA-256, lowercase hex).
#[must_use]
pub fn is_commit_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks a branch, tag, `refs/...` name or full commit SHA (after `git
/// check-ref-format`, plus: no leading `-`).
pub fn check_git_ref(r: &str) -> Result<(), &'static str> {
    if is_commit_sha(r) {
        return Ok(());
    }
    let bad = "a branch, tag or full commit SHA (no spaces, '..', '~', '^', ':', '?', '*', '[', '\\', '@{', no leading '-' or '/')";
    if r.is_empty() || r.len() > MAX_GIT_REF {
        return Err(bad);
    }
    let forbidden = |c: char| {
        c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    };
    if r.chars().any(forbidden)
        || r.contains("..")
        || r.contains("@{")
        || r.contains("//")
        || r.starts_with('-')
        || r.starts_with('/')
        || r.ends_with('/')
        || r.ends_with('.')
        || r.ends_with(".lock")
        || r == "@"
        || r.split('/').any(|c| c.starts_with('.'))
    {
        return Err(bad);
    }
    Ok(())
}

/// Checks a path inside the repository (`Dockerfile`, `.`, `docker/api`):
/// relative, no `..`, no control characters.
pub fn check_repo_path(p: &str) -> Result<(), &'static str> {
    let msg = "a relative path inside the repository (no leading '/', no '..')";
    if p.is_empty() || p.len() > 1024 || p.starts_with('/') || p.starts_with('-') {
        return Err(msg);
    }
    if p.chars().any(char::is_control) || p.contains('\\') {
        return Err(msg);
    }
    if p.split('/').any(|s| s == "..") {
        return Err(msg);
    }
    Ok(())
}

/// Checks a build argument or secret name (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn valid_arg_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Checks a Dockerfile target stage name.
#[must_use]
pub fn valid_target(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 128
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Where and how a resource builds (spec §5 "Builds").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct BuildSettings {
    /// Build server. Omit for automatic: the least busy dedicated build
    /// server, else the resource's own server (unless its environment
    /// requires a build server).
    #[serde(default)]
    pub server_id: Option<uuid::Uuid>,
    /// Deprecated and ignored (decision n54): builds run on the resource's
    /// own server by default, and only the environment's "require a build
    /// server" setting stops that. Still accepted and kept so older
    /// clients and stored specs keep working.
    #[serde(default)]
    pub allow_app_server: bool,
    /// Build cache kept per resource and branch on the build server, in MiB
    /// (0 disables it; oldest branches are evicted first).
    #[serde(default = "default_cache_mb")]
    pub cache_mb: u32,
    /// Longest a build may run, in seconds (60–14400, default 1800).
    #[serde(default = "default_build_timeout")]
    pub timeout_seconds: u32,
    /// Target platforms (`linux/amd64`, `linux/arm64`, ...). Each builds
    /// natively on a server of its architecture where one exists, in
    /// parallel, and several are pushed as one image index (decision n86);
    /// without one, by QEMU emulation on a build server that has it. Empty:
    /// the platform of the servers the resource deploys to.
    #[serde(default)]
    pub platforms: Vec<String>,
    /// Where the build cache lives (decision n87): omitted (`auto`) =
    /// shared in the registry when the org pushes to the managed registry,
    /// on the build server otherwise; `local` or `registry` to choose.
    /// `cache_mb` caps either.
    #[serde(
        default,
        skip_serializing_if = "super::build_cache::CacheBackend::is_auto"
    )]
    pub cache_backend: super::build_cache::CacheBackend,
}

const fn default_cache_mb() -> u32 {
    DEFAULT_CACHE_MB
}
const fn default_build_timeout() -> u32 {
    DEFAULT_BUILD_TIMEOUT
}

impl Default for BuildSettings {
    fn default() -> Self {
        Self {
            server_id: None,
            allow_app_server: false,
            cache_mb: DEFAULT_CACHE_MB,
            timeout_seconds: DEFAULT_BUILD_TIMEOUT,
            platforms: Vec::new(),
            cache_backend: super::build_cache::CacheBackend::Auto,
        }
    }
}

impl BuildSettings {
    /// Validates the settings (errors under `build/...`).
    pub fn check(&self, p: &mut Problems) {
        if self.cache_mb > MAX_CACHE_MB {
            p.push(
                "build/cache_mb",
                "out_of_range",
                format!("between 0 and {MAX_CACHE_MB}"),
            );
        }
        if !(60..=MAX_BUILD_TIMEOUT).contains(&self.timeout_seconds) {
            p.push(
                "build/timeout_seconds",
                "out_of_range",
                format!("between 60 and {MAX_BUILD_TIMEOUT}"),
            );
        }
        for (field, code, message) in check_platforms(&self.platforms) {
            p.push(&format!("build/{field}"), code, message);
        }
    }
}

/// The problems of a list of target platforms (the resource's
/// `build.platforms`, or a `kubeify build --platform` override): too many,
/// unknown, listed twice. Fields are relative (`platforms`,
/// `platforms/<i>`).
#[must_use]
pub fn check_platforms(platforms: &[String]) -> Vec<(String, &'static str, String)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if platforms.len() > PLATFORMS.len() {
        out.push((
            "platforms".to_owned(),
            "too_many",
            "too many platforms".to_owned(),
        ));
    }
    for (i, pl) in platforms.iter().enumerate() {
        if !PLATFORMS.contains(&pl.as_str()) {
            out.push((
                format!("platforms/{i}"),
                "platform_unknown",
                format!("one of {}", PLATFORMS.join(", ")),
            ));
        }
        if !seen.insert(pl) {
            out.push((
                format!("platforms/{i}"),
                "duplicate",
                "listed twice".to_owned(),
            ));
        }
    }
    out
}

/// A server that could run a build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderCandidate {
    /// Server ID.
    pub id: uuid::Uuid,
    /// Online with Docker running.
    pub ready: bool,
    /// A dedicated build server ([`ServerPurpose::Builds`]).
    pub build_server: bool,
    /// Builds already running there (fewest wins).
    pub running_builds: u32,
}

/// Where to change what decides the build server, for messages.
const REQUIRE_SETTING: &str = "turn off \"Require a build server\" in the environment's settings";
/// How to make a build server, for messages.
const MAKE_BUILD_SERVER: &str =
    "make a server a dedicated build server (Servers, the server, Settings, Purpose)";

/// Why no build server could be chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuilderError {
    /// The chosen server is not usable.
    #[error(
        "the build server chosen for this resource is offline or has no Docker; bring it back, or set Build server to Automatic in the resource's settings"
    )]
    ChosenUnavailable,
    /// The environment requires a build server and the chosen server is
    /// not one.
    #[error(
        "this environment requires a dedicated build server, and the server chosen for this resource's builds is not one; choose a build server or Automatic in the resource's settings, or {REQUIRE_SETTING}"
    )]
    ChosenNotBuildServer,
    /// The environment requires a build server and none is ready.
    #[error(
        "this environment requires a dedicated build server, and none is online; {MAKE_BUILD_SERVER}, or {REQUIRE_SETTING}"
    )]
    BuildServerRequired,
    /// No build server, and the app's own server cannot build.
    #[error(
        "nothing can build this resource: its server is offline or has no Docker, and there is no dedicated build server; bring the server back online or {MAKE_BUILD_SERVER}"
    )]
    NoneAvailable,
}

impl BuilderError {
    /// Stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ChosenUnavailable => "build_server_unavailable",
            Self::ChosenNotBuildServer => "build_server_required",
            Self::BuildServerRequired | Self::NoneAvailable => "no_build_server",
        }
    }
}

/// Picks the build server (decision n54): the chosen one, else the least
/// busy ready dedicated build server other than the app's server, else the
/// app's own server — unless `require_build_server` (the environment
/// requires a dedicated build server; a chosen server must then be one).
/// In Kubernetes mode there is no app server (`app_server` is `None`):
/// the last resort is the least busy ready server.
pub fn pick_builder(
    candidates: &[BuilderCandidate],
    chosen: Option<uuid::Uuid>,
    app_server: Option<uuid::Uuid>,
    require_build_server: bool,
) -> Result<uuid::Uuid, BuilderError> {
    if let Some(id) = chosen {
        let c = candidates
            .iter()
            .find(|c| c.id == id && c.ready)
            .ok_or(BuilderError::ChosenUnavailable)?;
        if require_build_server && !c.build_server {
            return Err(BuilderError::ChosenNotBuildServer);
        }
        return Ok(c.id);
    }
    let least_busy = |build_servers_only: bool| {
        candidates
            .iter()
            .filter(|c| c.ready && (c.build_server || !build_servers_only))
            .filter(|c| Some(c.id) != app_server)
            .min_by_key(|c| (c.running_builds, c.id))
            .map(|c| c.id)
    };
    if let Some(b) = least_busy(true) {
        return Ok(b);
    }
    if require_build_server {
        return Err(BuilderError::BuildServerRequired);
    }
    match app_server {
        Some(app) => candidates
            .iter()
            .find(|c| c.id == app && c.ready)
            .map(|c| c.id)
            .ok_or(BuilderError::NoneAvailable),
        None => least_busy(false).ok_or(BuilderError::NoneAvailable),
    }
}

/// Most source detections (`SourceDetect`) one server runs at once; each
/// takes a scratch container and a checkout.
pub const MAX_DETECTIONS_PER_SERVER: u32 = 2;

/// A server that might run a source detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectCandidate {
    /// Server ID.
    pub id: uuid::Uuid,
    /// Online with Docker running (and not dedicated to another org).
    pub ready: bool,
    /// A dedicated build server ([`ServerPurpose::Builds`]).
    pub build_server: bool,
    /// Its agent announces Railpack support
    /// ([`super::railpack::CAPABILITY`]).
    pub capable: bool,
    /// Builds plus detections running there (fewest wins).
    pub busy: u32,
    /// Detections running there.
    pub detections: u32,
}

/// Why no server can run a detection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DetectServerError {
    /// The chosen server is offline, unknown or has no Docker.
    #[error(
        "the chosen build server is offline or has no Docker; bring it back or choose Automatic"
    )]
    ChosenUnavailable,
    /// The environment requires a build server and the chosen server is
    /// not one.
    #[error(
        "this environment requires a dedicated build server, and the chosen server is not one; choose a build server or Automatic, or {REQUIRE_SETTING}"
    )]
    ChosenNotBuilder,
    /// The chosen server's agent predates Railpack.
    #[error(
        "the chosen server's agent is too old to check repositories; update its agent (Servers, Update agent)"
    )]
    ChosenOutdated,
    /// The chosen server runs as many detections as it may.
    #[error(
        "the chosen server is already checking {MAX_DETECTIONS_PER_SERVER} repositories; try again in a minute"
    )]
    ChosenBusy,
    /// Every eligible server's agent predates Railpack.
    #[error(
        "every server that could check the repository runs an agent too old for it; update the agents (Servers, Update agent)"
    )]
    Outdated,
    /// Every eligible server runs as many detections as it may.
    #[error(
        "every server that could check the repository is already checking {MAX_DETECTIONS_PER_SERVER}; try again in a minute"
    )]
    Busy,
    /// The environment requires a build server and none is ready.
    #[error(
        "this environment requires a dedicated build server, and none is online; {MAKE_BUILD_SERVER}, or {REQUIRE_SETTING}"
    )]
    BuildServerRequired,
    /// No server is ready at all.
    #[error(
        "no server is online with Docker running to check the repository; bring a server online (Servers)"
    )]
    NoneAvailable,
}

impl DetectServerError {
    /// Stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ChosenOutdated | Self::Outdated => "agent_outdated",
            Self::ChosenBusy | Self::Busy => "build_server_busy",
            Self::ChosenNotBuilder => "build_server_required",
            Self::BuildServerRequired => "no_build_server",
            Self::ChosenUnavailable | Self::NoneAvailable => "build_server_unavailable",
        }
    }
}

/// Picks the server a source detection runs on, by the build rule
/// ([`pick_builder`]): any ready server is eligible, or only dedicated build
/// servers when `require_build_server`; a chosen server must be eligible
/// too. Of those, the agent must support Railpack and run fewer than
/// [`MAX_DETECTIONS_PER_SERVER`] detections; dedicated build servers come
/// first, then `app_server` (where the resource will run, which builds it
/// when no build server is free: a hint, not a choice, so it never makes a
/// detection fail where the build would not), then the least busy (builds
/// plus detections).
pub fn pick_detect_server(
    candidates: &[DetectCandidate],
    chosen: Option<uuid::Uuid>,
    app_server: Option<uuid::Uuid>,
    require_build_server: bool,
) -> Result<uuid::Uuid, DetectServerError> {
    let eligible = |c: &&DetectCandidate| c.ready && (c.build_server || !require_build_server);
    if let Some(id) = chosen {
        let c = candidates
            .iter()
            .find(|c| c.id == id && c.ready)
            .ok_or(DetectServerError::ChosenUnavailable)?;
        if !eligible(&c) {
            return Err(DetectServerError::ChosenNotBuilder);
        }
        if !c.capable {
            return Err(DetectServerError::ChosenOutdated);
        }
        if c.detections >= MAX_DETECTIONS_PER_SERVER {
            return Err(DetectServerError::ChosenBusy);
        }
        return Ok(c.id);
    }
    let pool: Vec<&DetectCandidate> = candidates.iter().filter(eligible).collect();
    if pool.is_empty() {
        return Err(if require_build_server {
            DetectServerError::BuildServerRequired
        } else {
            DetectServerError::NoneAvailable
        });
    }
    let capable: Vec<&&DetectCandidate> = pool.iter().filter(|c| c.capable).collect();
    if capable.is_empty() {
        return Err(DetectServerError::Outdated);
    }
    capable
        .iter()
        .filter(|c| c.detections < MAX_DETECTIONS_PER_SERVER)
        .min_by_key(|c| (!c.build_server, Some(c.id) != app_server, c.busy, c.id))
        .map(|c| c.id)
        .ok_or(DetectServerError::Busy)
}

/// One SSH host key (`known_hosts` style).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HostKey {
    /// Key type, e.g. `ssh-ed25519`.
    pub key_type: String,
    /// Base64 public key blob.
    pub key: String,
}

/// Host key types accepted.
pub const HOST_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-rsa",
];

impl HostKey {
    /// Parses a `known_hosts`/`ssh-keyscan` line (`[name] type key`); `None`
    /// for comments, unknown types and malformed keys.
    #[must_use]
    pub fn parse_line(line: &str) -> Option<Self> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (t, k) = match parts.as_slice() {
            [t, k] if HOST_KEY_TYPES.contains(t) => (*t, *k),
            [_, t, k, ..] if HOST_KEY_TYPES.contains(t) => (*t, *k),
            _ => return None,
        };
        let blob = base64::engine::general_purpose::STANDARD.decode(k).ok()?;
        // The blob starts with the key type as an SSH string.
        let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
        let inner = std::str::from_utf8(blob.get(4..4 + len)?).ok()?;
        let expected = if t.starts_with("rsa-sha2") {
            "ssh-rsa"
        } else {
            t
        };
        if inner != expected {
            return None;
        }
        Some(Self {
            key_type: expected.to_owned(),
            key: k.to_owned(),
        })
    }

    /// `SHA256:...` fingerprint as `ssh-keygen -l` prints it.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        use sha2::Digest as _;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(&self.key)
            .unwrap_or_default();
        let d = sha2::Sha256::digest(&blob);
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(d)
        )
    }

    /// A `known_hosts` line for `name`.
    #[must_use]
    pub fn known_hosts_line(&self, name: &str) -> String {
        format!("{name} {} {}", self.key_type, self.key)
    }
}

/// The trust-on-first-use decision for a Git host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Nothing recorded yet: trust and record these keys.
    Record(Vec<HostKey>),
    /// Matches what was recorded.
    Trusted,
    /// The host presented a different key for a recorded key type, or none
    /// of the recorded types: refuse (possible man in the middle).
    Changed {
        /// Fingerprints recorded.
        expected: Vec<String>,
        /// Fingerprints presented.
        presented: Vec<String>,
    },
    /// The host presented no usable key.
    NoKeys,
}

/// Decides whether `presented` host keys may be used given the `recorded`
/// ones. A recorded key type the host presents with a different key is a
/// change; a host presenting none of the recorded types is too. New
/// additional key types next to a matching one are tolerated (and not
/// recorded).
#[must_use]
pub fn verify_host_keys(recorded: &[HostKey], presented: &[HostKey]) -> HostKeyDecision {
    let presented: BTreeSet<&HostKey> = presented.iter().collect();
    if presented.is_empty() {
        return HostKeyDecision::NoKeys;
    }
    if recorded.is_empty() {
        return HostKeyDecision::Record(presented.into_iter().cloned().collect());
    }
    let by_type: BTreeMap<&str, BTreeSet<&str>> =
        presented.iter().fold(BTreeMap::new(), |mut m, k| {
            m.entry(k.key_type.as_str())
                .or_default()
                .insert(k.key.as_str());
            m
        });
    let mut matched = false;
    for r in recorded {
        if let Some(keys) = by_type.get(r.key_type.as_str()) {
            if keys.contains(r.key.as_str()) {
                matched = true;
            } else {
                matched = false;
                break;
            }
        }
    }
    if matched {
        HostKeyDecision::Trusted
    } else {
        HostKeyDecision::Changed {
            expected: recorded.iter().map(HostKey::fingerprint).collect(),
            presented: presented.iter().map(|k| k.fingerprint()).collect(),
        }
    }
}

/// Shortest secret value logs are scrubbed of (shorter ones would mask
/// ordinary output; the API warns when such a secret is saved).
pub const MIN_SCRUB_LEN: usize = 4;

/// Replaces secret values in output lines with `[redacted]`.
///
/// Values shorter than four bytes are not masked (too noisy); multi-line
/// values are masked line by line too. Every occurrence of every value is
/// found in one pass; occurrences that overlap (a secret containing
/// another, or two secrets sharing bytes) are masked as one span, so no
/// byte of any of them is left.
///
/// The search is the linear automaton of [`crate::ops::logs`] (time and
/// memory linear in the values and the line, whatever the values; a
/// standard Aho-Corasick automaton grows with the product of overlapping
/// values' sizes). Past [`crate::ops::logs::MAX_SECRET_BYTES`] of values
/// every line is masked whole.
/// The log line that says why every other line is `[redacted]`
/// ([`Scrubber::masks_everything`]). It names no value.
pub const MASKED_WHOLE_NOTICE: &str = "This release's secret values come to more than 4 MiB, \
     too many to look for in log lines, so its build, hook and container output is shown as \
     [redacted] line by line. Fewer or smaller secret values make it readable again.";

#[derive(Debug, Clone, Default)]
pub struct Scrubber {
    secrets: std::sync::Arc<crate::ops::logs::Secrets>,
}

impl Scrubber {
    /// A scrubber for `secrets`.
    #[must_use]
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for s in secrets {
            let s = s.as_ref();
            set.insert(s.to_owned());
            for line in s.lines() {
                set.insert(line.trim().to_owned());
            }
        }
        let needles: Vec<String> = set
            .into_iter()
            .filter(|s| s.len() >= MIN_SCRUB_LEN)
            .collect();
        Self {
            secrets: std::sync::Arc::new(crate::ops::logs::prepare_exact(needles)),
        }
    }

    /// Whether there is nothing to mask.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secrets.values().is_empty() && !self.secrets.masks_everything()
    }

    /// Whether every line is masked whole: the values come to more than
    /// [`crate::ops::logs::MAX_SECRET_BYTES`] (fail closed). The log then
    /// says why once ([`MASKED_WHOLE_NOTICE`]).
    #[must_use]
    pub fn masks_everything(&self) -> bool {
        self.secrets.masks_everything()
    }

    /// Length in bytes of the longest value masked (0 when none, or when
    /// every line is masked whole).
    #[must_use]
    pub fn max_len(&self) -> usize {
        self.secrets.values().first().map_or(0, String::len)
    }

    /// `line` with every secret value replaced.
    #[must_use]
    pub fn scrub(&self, line: &str) -> String {
        self.scrub_cow(line).into_owned()
    }

    /// `line` with every secret value replaced, borrowed when it has none.
    #[must_use]
    pub fn scrub_cow<'a>(&self, line: &'a str) -> std::borrow::Cow<'a, str> {
        crate::ops::logs::scrub(line, &self.secrets)
    }
}

/// A deployment, as registry garbage collection sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRef {
    /// Resource it belongs to.
    pub resource: uuid::Uuid,
    /// Deployment number (newer is larger).
    pub number: i32,
    /// It succeeded and created a release (deploy, redeploy, rollback).
    pub release: bool,
    /// It is in flight.
    pub active: bool,
    /// It is the resource's current release.
    pub current: bool,
    /// Image digests it runs (`sha256:...`).
    pub digests: Vec<String>,
    /// Images the resource keeps (`keep_images`).
    pub keep: u32,
}

/// An image the build service pushed to the managed registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredImage {
    /// Resource it belongs to.
    pub resource: uuid::Uuid,
    /// Repository (`<org>/<resource>[-<service>]`).
    pub repository: String,
    /// Tag (the building deployment's ID).
    pub tag: String,
    /// Its digest.
    pub digest: String,
}

/// The `(repository, tag)` pairs to delete from the managed registry: every
/// built image whose digest is not run by the current release, a
/// deployment in flight or one of the last `keep` releases of its resource
/// (spec §5 "keeps the last N images"; rollbacks and redeploys reuse a
/// digest, so references are by digest).
#[must_use]
pub fn gc_select(deployments: &[ReleaseRef], images: &[StoredImage]) -> Vec<(String, String)> {
    let mut by_resource: BTreeMap<uuid::Uuid, Vec<&ReleaseRef>> = BTreeMap::new();
    for d in deployments {
        by_resource.entry(d.resource).or_default().push(d);
    }
    let mut kept: BTreeSet<(uuid::Uuid, &str)> = BTreeSet::new();
    for (resource, list) in &by_resource {
        let keep = list.iter().map(|d| d.keep).max().unwrap_or(1).max(1) as usize;
        let mut releases: Vec<&&ReleaseRef> = list.iter().filter(|d| d.release).collect();
        releases.sort_by_key(|d| std::cmp::Reverse(d.number));
        let newest: BTreeSet<i32> = releases.iter().take(keep).map(|d| d.number).collect();
        for d in list {
            if d.current || d.active || newest.contains(&d.number) {
                for g in &d.digests {
                    kept.insert((*resource, g.as_str()));
                }
            }
        }
    }
    let active_resources: BTreeSet<uuid::Uuid> = deployments
        .iter()
        .filter(|d| d.active)
        .map(|d| d.resource)
        .collect();
    images
        .iter()
        // A resource with a build in flight keeps everything until it ends
        // (its new image is pushed before it is recorded).
        .filter(|i| !active_resources.contains(&i.resource))
        .filter(|i| !kept.contains(&(i.resource, i.digest.as_str())))
        .map(|i| (i.repository.clone(), i.tag.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Checks a registry repository or tag name before it is used as a path
/// on the registry host (lowercase letters, digits, `-`, `_`, `.`, and
/// `/` between components for repositories).
#[must_use]
pub fn valid_registry_path(s: &str, allow_slash: bool) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && c.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
                })
        })
        && (allow_slash || !s.contains('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_urls() {
        let ok = [
            (
                "git@example.com:acme/api.git",
                GitTransport::Ssh,
                "example.com",
                22,
            ),
            (
                "ssh://git@example.com:2222/acme/api.git",
                GitTransport::Ssh,
                "example.com",
                2222,
            ),
            (
                "ssh://example.com/acme/api",
                GitTransport::Ssh,
                "example.com",
                22,
            ),
            (
                "https://git.example.com/acme/api.git",
                GitTransport::Https,
                "git.example.com",
                443,
            ),
            (
                "https://10.0.0.5:8443/r.git",
                GitTransport::Https,
                "10.0.0.5",
                8443,
            ),
            (
                "ssh://git@[fd00::1]:22/r.git",
                GitTransport::Ssh,
                "fd00::1",
                22,
            ),
        ];
        for (u, t, h, p) in ok {
            let g = GitUrl::parse(u).unwrap_or_else(|e| panic!("{u}: {e}"));
            assert_eq!((g.transport, g.host.as_str(), g.port), (t, h, p), "{u}");
        }
        let bad = [
            ("", "git_url_length"),
            ("http://example.com/r.git", "git_url_transport"),
            ("git://example.com/r.git", "git_url_transport"),
            ("file:///srv/r.git", "git_url_transport"),
            ("/srv/repo.git", "git_url_transport"),
            ("https://user:pw@example.com/r.git", "git_url_credentials"),
            ("https://tok@example.com/r.git", "git_url_credentials"),
            ("ssh://-oProxyCommand=sh/r", "git_url_host"),
            ("ssh://git@-oProxyCommand=x/r", "git_url_host"),
            ("-oProxyCommand=x@host:r", "git_url_user"),
            ("git@host:-upload-pack=x", "git_url_path"),
            ("ssh://git@host:0/r", "git_url_port"),
            ("https://example.com/r?x=1", "git_url_query"),
            ("https://example.com/a/../b", "git_url_path"),
            ("git@ho st:r", "git_url_path"),
        ];
        for (u, code) in bad {
            let e = GitUrl::parse(u).expect_err(u);
            assert_eq!(e.code(), code, "{u}: {e}");
        }
        let g = GitUrl::parse("ssh://git@example.com:2222/r").unwrap();
        assert_eq!(g.known_hosts_name(), "[example.com]:2222");
        assert_eq!(g.user.as_deref(), Some("git"));
    }

    #[test]
    fn git_refs() {
        for ok in [
            "main",
            "release/1.2",
            "v1.0.0",
            "refs/heads/main",
            "feature_x-y",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            assert!(check_git_ref(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-main",
            "a..b",
            "a b",
            "a~1",
            "a^",
            "a:b",
            "a?",
            "a*",
            "a[",
            "a\\b",
            "a@{1}",
            "/a",
            "a/",
            "a.lock",
            "a/.hidden",
            "a.",
            "@",
        ] {
            assert!(check_git_ref(bad).is_err(), "{bad:?}");
        }
        assert!(is_commit_sha("0123456789abcdef0123456789abcdef01234567"));
        assert!(!is_commit_sha("0123456789ABCDEF0123456789abcdef01234567"));
        for ok in [".", "Dockerfile", "docker/api/Dockerfile", "a.b"] {
            assert!(check_repo_path(ok).is_ok(), "{ok}");
        }
        for bad in ["", "/etc/passwd", "../x", "a/../../b", "-x", "a\\b"] {
            assert!(check_repo_path(bad).is_err(), "{bad}");
        }
        assert!(valid_arg_name("NODE_ENV") && valid_arg_name("_x1"));
        assert!(!valid_arg_name("1x") && !valid_arg_name("a-b") && !valid_arg_name(""));
        assert!(valid_target("prod") && !valid_target("-x") && !valid_target("a b"));
    }

    fn key(t: &str, k: &str) -> HostKey {
        HostKey {
            key_type: t.into(),
            key: k.into(),
        }
    }

    #[test]
    fn host_key_parsing_and_fingerprint() {
        // A real ed25519 key blob: string "ssh-ed25519" + 32 bytes.
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[7u8; 32]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
        let k = HostKey::parse_line(&format!("[example.com]:2222 ssh-ed25519 {b64}")).unwrap();
        assert_eq!(k.key_type, "ssh-ed25519");
        assert!(k.fingerprint().starts_with("SHA256:"));
        assert!(!k.fingerprint().ends_with('='));
        assert_eq!(
            HostKey::parse_line(&format!("ssh-ed25519 {b64}")),
            Some(k.clone())
        );
        assert_eq!(HostKey::parse_line("# example.com SSH-2.0-OpenSSH"), None);
        assert_eq!(HostKey::parse_line(&format!("h ssh-dss {b64}")), None);
        // Type in the line and in the blob disagree.
        assert_eq!(
            HostKey::parse_line(&format!("h ecdsa-sha2-nistp256 {b64}")),
            None
        );
        assert_eq!(HostKey::parse_line("h ssh-ed25519 !!!"), None);
        assert_eq!(k.known_hosts_line("h"), format!("h ssh-ed25519 {b64}"));
    }

    #[test]
    fn host_key_tofu() {
        let ed = key("ssh-ed25519", "AAAA1");
        let ed2 = key("ssh-ed25519", "AAAA2");
        let rsa = key("ssh-rsa", "BBBB1");
        let ecdsa = key("ecdsa-sha2-nistp256", "CCCC1");
        // First use: record what was presented.
        assert_eq!(
            verify_host_keys(&[], &[ed.clone(), rsa.clone()]),
            HostKeyDecision::Record(vec![ed.clone(), rsa.clone()])
        );
        assert_eq!(verify_host_keys(&[], &[]), HostKeyDecision::NoKeys);
        // Same keys (subset presented) are trusted.
        assert_eq!(
            verify_host_keys(&[ed.clone(), rsa.clone()], std::slice::from_ref(&ed)),
            HostKeyDecision::Trusted
        );
        // An extra new type next to a matching one is tolerated.
        assert_eq!(
            verify_host_keys(std::slice::from_ref(&ed), &[ed.clone(), ecdsa.clone()]),
            HostKeyDecision::Trusted
        );
        // A changed key of a recorded type is refused, even next to a
        // matching key of another type.
        assert!(matches!(
            verify_host_keys(&[ed.clone(), rsa.clone()], &[ed2.clone(), rsa.clone()]),
            HostKeyDecision::Changed { .. }
        ));
        assert!(matches!(
            verify_host_keys(&[rsa.clone(), ed.clone()], &[rsa.clone(), ed2]),
            HostKeyDecision::Changed { .. }
        ));
        // None of the recorded types presented: refused.
        assert!(matches!(
            verify_host_keys(&[ed], &[ecdsa]),
            HostKeyDecision::Changed { .. }
        ));
    }

    #[test]
    fn scrubbing() {
        let s = Scrubber::new(["hunter22", "abc", "multi\nline-secret", "hunter22-long"]);
        assert_eq!(
            s.scrub("pw=hunter22 long=hunter22-long short=abc"),
            "pw=[redacted] long=[redacted] short=abc"
        );
        assert_eq!(s.scrub("got line-secret here"), "got [redacted] here");
        assert_eq!(s.scrub("multi"), "[redacted]");
        assert!(Scrubber::new(["ab"]).is_empty());
        assert!(matches!(
            s.scrub_cow("nothing here"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(s.max_len(), "multi\nline-secret".len());
        assert_eq!(Scrubber::default().scrub("abcd"), "abcd");
    }

    /// Secret sets that make a standard Aho-Corasick automaton blow up
    /// (runs of one byte: every state lists every shorter run; many values
    /// ending in one long run) prepare and scan in linear time, and mask
    /// the same spans.
    #[test]
    fn crafted_secret_sets_stay_linear() {
        let started = std::time::Instant::now();
        let mut values: Vec<String> = (4..2048).map(|n| "a".repeat(n)).collect();
        values.extend((0..512).map(|i| format!("{i:04}{}", "a".repeat(512))));
        let s = Scrubber::new(&values);
        assert_eq!(s.max_len(), 2047);
        let line = "a".repeat(256 * 1024);
        assert_eq!(s.scrub(&line), "[redacted]");
        assert_eq!(
            s.scrub(&format!("x 0042{} y", "a".repeat(600))),
            "x [redacted] y"
        );
        // Multi-line values: lines of a long secret file of runs.
        let file: String = (4..1024).map(|n| "b".repeat(n) + "\n").collect();
        let s = Scrubber::new([file]);
        assert_eq!(s.scrub(&"b".repeat(64 * 1024)), "[redacted]");
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_secs(20),
            "crafted secrets took {took:?}"
        );
    }

    /// Past the size bound no automaton is built: every line is masked
    /// whole (fail closed), never searched value by value.
    #[test]
    fn oversized_secret_sets_mask_every_line() {
        let values: Vec<String> = (0..80u32)
            .map(|i| format!("{i:08}{}", "q".repeat(64 * 1024)))
            .collect();
        let s = Scrubber::new(&values);
        assert!(!s.is_empty());
        assert!(s.masks_everything());
        assert!(!Scrubber::new(["a-secret-value"]).masks_everything());
        assert!(!Scrubber::default().masks_everything());
        // The notice says why without any value in it.
        assert!(MASKED_WHOLE_NOTICE.contains("4 MiB"));
        assert!(!MASKED_WHOLE_NOTICE.contains("  "));
        assert_eq!(s.max_len(), 0);
        assert_eq!(s.scrub("nothing secret here"), "[redacted]");
        assert_eq!(s.scrub(""), "[redacted]");
    }

    /// Overlapping values are masked as one span, touching ones as two;
    /// a value containing another masks the longer one.
    #[test]
    fn overlapping_secrets_are_one_span() {
        let s = Scrubber::new(["abcdef", "defghi", "xyz1", "xyz1xyz1-long"]);
        assert_eq!(s.scrub("--abcdefghi--"), "--[redacted]--");
        assert_eq!(s.scrub("abcdefdefghi"), "[redacted][redacted]");
        assert_eq!(s.scrub("a xyz1xyz1-long b"), "a [redacted] b");
        assert_eq!(s.scrub("xyz1xyz1"), "[redacted][redacted]");
        // Values are masked as given and line by line, trimmed.
        let s = Scrubber::new(["  pass word  ", "first-line\n  second-line  \n"]);
        assert_eq!(s.scrub("[pass word]"), "[[redacted]]");
        assert_eq!(s.scrub("got second-line"), "got [redacted]");
        assert_eq!(s.scrub("first-line\n  second-line  \n"), "[redacted]");
    }

    /// The previous scrubber: one `replace` pass per value, longest first.
    fn scrub_sequential(s: &Scrubber, line: &str) -> String {
        let mut out = line.to_owned();
        for n in s.secrets.values() {
            if out.contains(n.as_str()) {
                out = out.replace(n.as_str(), "[redacted]");
            }
        }
        out
    }

    /// A small deterministic generator (no extra dependency).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((self.0 >> 33) % (n as u64)).unwrap_or(0)
        }
        fn word(&mut self, alphabet: &[u8], min: usize, max: usize) -> String {
            let len = min + self.next(max - min + 1);
            (0..len)
                .map(|_| char::from(alphabet[self.next(alphabet.len())]))
                .collect()
        }
    }

    /// The one-pass scrubber masks exactly what the old one did whenever
    /// occurrences do not overlap (values from disjoint alphabets, a value
    /// containing another, multi-line values), and when they do overlap it
    /// leaves no value behind and masks at least every byte the old one did.
    #[test]
    fn scrubbing_matches_the_sequential_scrubber() {
        let mut rng = Lcg(7);
        // Disjoint alphabets: occurrences of different values never overlap,
        // and no value can form across a mask.
        let alphabets: [&[u8]; 4] = [b"ab", b"cd", b"ef", b"gh"];
        for _ in 0..2000 {
            let secrets: Vec<String> = (0..1 + rng.next(4))
                .map(|i| rng.word(alphabets[i], 4, 9))
                .collect();
            let mut with_lines = secrets.clone();
            with_lines.push(format!("{}\n{}", secrets[0], rng.word(b"ij", 4, 6)));
            let s = Scrubber::new(&with_lines);
            let mut line = String::new();
            for _ in 0..rng.next(12) {
                match rng.next(3) {
                    0 => line.push_str(&secrets[rng.next(secrets.len())]),
                    1 => line.push_str(&rng.word(b"xyz ", 0, 5)),
                    _ => line.push_str(&with_lines[with_lines.len() - 1]),
                }
            }
            // Same-alphabet repeats (e.g. "abab" twice) can overlap with
            // themselves; compare only where no value overlaps itself.
            let overlapping = s.secrets.values().iter().any(|n| {
                let mut from = 0;
                let mut prev_end = 0;
                let mut any = false;
                while let Some(i) = line[from..].find(n.as_str()) {
                    let start = from + i;
                    if start < prev_end {
                        any = true;
                    }
                    prev_end = start + n.len();
                    from = start + 1;
                }
                any
            });
            if overlapping {
                continue;
            }
            assert_eq!(
                s.scrub(&line),
                scrub_sequential(&s, &line),
                "{secrets:?} in {line:?}"
            );
        }
        // Overlapping values: nothing of any value survives.
        let mut rng = Lcg(11);
        for _ in 0..2000 {
            let secrets: Vec<String> = (0..1 + rng.next(3))
                .map(|_| rng.word(b"xyz", 4, 7))
                .collect();
            let s = Scrubber::new(&secrets);
            let line = rng.word(b"xyz", 0, 40);
            let new = s.scrub(&line);
            for n in s.secrets.values() {
                assert!(
                    !new.contains(n.as_str()),
                    "{n:?} left in {new:?} ({line:?})"
                );
            }
            let kept = |out: &str| out.replace("[redacted]", "").len();
            assert!(
                kept(&new) <= kept(&scrub_sequential(&s, &line)),
                "{secrets:?} {line:?}: {new:?}"
            );
        }
    }

    #[test]
    fn builder_choice() {
        let app = uuid::Uuid::from_u128(1);
        let b1 = uuid::Uuid::from_u128(2);
        let b2 = uuid::Uuid::from_u128(3);
        let other = uuid::Uuid::from_u128(4);
        let c = |id, ready, build_server, n| BuilderCandidate {
            id,
            ready,
            build_server,
            running_builds: n,
        };
        // Default (n54): a lone server builds its own apps.
        let lone = vec![c(app, true, false, 5)];
        assert_eq!(pick_builder(&lone, None, Some(app), false), Ok(app));
        // Another app server is never picked automatically.
        let two = vec![c(app, true, false, 3), c(other, true, false, 0)];
        assert_eq!(pick_builder(&two, None, Some(app), false), Ok(app));
        // A dedicated build server is preferred, the least busy first.
        let all = vec![
            c(app, true, false, 0),
            c(b1, true, true, 2),
            c(b2, true, true, 1),
        ];
        assert_eq!(pick_builder(&all, None, Some(app), false), Ok(b2));
        assert_eq!(pick_builder(&all, None, Some(app), true), Ok(b2));
        // An explicit server wins, the app's own included.
        assert_eq!(pick_builder(&all, Some(b1), Some(app), false), Ok(b1));
        assert_eq!(pick_builder(&all, Some(app), Some(app), false), Ok(app));
        // Requiring a build server: only build servers, chosen or not.
        assert_eq!(
            pick_builder(&all, Some(app), Some(app), true),
            Err(BuilderError::ChosenNotBuildServer)
        );
        assert_eq!(pick_builder(&all, Some(b1), Some(app), true), Ok(b1));
        let no_builder = vec![c(app, true, false, 0), c(b1, false, true, 0)];
        assert_eq!(
            pick_builder(&no_builder, None, Some(app), true),
            Err(BuilderError::BuildServerRequired)
        );
        assert_eq!(pick_builder(&no_builder, None, Some(app), false), Ok(app));
        assert_eq!(
            pick_builder(&no_builder, Some(b1), Some(app), false),
            Err(BuilderError::ChosenUnavailable)
        );
        // The app's server offline and no build server: nothing builds.
        let offline = vec![c(app, false, false, 0), c(other, true, false, 0)];
        assert_eq!(
            pick_builder(&offline, None, Some(app), false),
            Err(BuilderError::NoneAvailable)
        );
        // Kubernetes mode (no app server): build servers first, else the
        // least busy ready server.
        assert_eq!(pick_builder(&all, None, None, false), Ok(b2));
        assert_eq!(pick_builder(&two, None, None, false), Ok(other));
        assert_eq!(
            pick_builder(&two, None, None, true),
            Err(BuilderError::BuildServerRequired)
        );
        assert_eq!(
            BuilderError::BuildServerRequired.code(),
            BuilderError::NoneAvailable.code()
        );
        assert_eq!(
            BuilderError::ChosenNotBuildServer.code(),
            "build_server_required"
        );
    }

    #[test]
    fn detect_server_choice() {
        let id = uuid::Uuid::from_u128;
        let c = |n, ready, build_server, capable, busy, detections| DetectCandidate {
            id: id(n),
            ready,
            build_server,
            capable,
            busy,
            detections,
        };
        let app = c(1, true, false, true, 0, 0);
        let builder = c(2, true, true, true, 3, 1);
        let old = c(3, true, true, false, 0, 0);
        let full = c(4, true, true, true, 2, MAX_DETECTIONS_PER_SERVER);
        let offline = c(5, false, true, true, 0, 0);
        let all = [app, builder, old, full, offline];
        // Automatic: a capable build server with room comes first.
        assert_eq!(pick_detect_server(&all, None, None, false), Ok(id(2)));
        assert_eq!(pick_detect_server(&all, None, None, true), Ok(id(2)));
        // Default (n54): with no build server, any ready server checks.
        assert_eq!(
            pick_detect_server(&[app, old], None, None, false),
            Ok(id(1))
        );
        assert_eq!(pick_detect_server(&[app], None, None, false), Ok(id(1)));
        assert_eq!(
            pick_detect_server(&[app], None, None, true),
            Err(DetectServerError::BuildServerRequired)
        );
        // An explicit server must be eligible like an automatic one.
        assert_eq!(
            pick_detect_server(&all, Some(id(1)), None, true),
            Err(DetectServerError::ChosenNotBuilder)
        );
        assert_eq!(
            pick_detect_server(&all, Some(id(1)), None, false),
            Ok(id(1))
        );
        assert_eq!(
            pick_detect_server(&all, Some(id(3)), None, false),
            Err(DetectServerError::ChosenOutdated)
        );
        assert_eq!(
            pick_detect_server(&all, Some(id(4)), None, false),
            Err(DetectServerError::ChosenBusy)
        );
        assert_eq!(
            pick_detect_server(&all, Some(id(5)), None, false),
            Err(DetectServerError::ChosenUnavailable)
        );
        assert_eq!(
            pick_detect_server(&all, Some(id(9)), None, true),
            Err(DetectServerError::ChosenUnavailable)
        );
        // The placement server is a hint (the build's own fallback): it
        // wins over other app servers, never over a build server, and is
        // ignored when the environment requires a build server.
        let other = c(6, true, false, true, 0, 0);
        let busy_app = c(7, true, false, true, 5, 0);
        assert_eq!(
            pick_detect_server(&[other, busy_app], None, Some(id(7)), false),
            Ok(id(7))
        );
        assert_eq!(
            pick_detect_server(&[other, busy_app, builder], None, Some(id(7)), false),
            Ok(id(2))
        );
        assert_eq!(
            pick_detect_server(&[other, busy_app, builder], None, Some(id(7)), true),
            Ok(id(2))
        );
        assert_eq!(
            pick_detect_server(&[other, busy_app], None, Some(id(7)), true),
            Err(DetectServerError::BuildServerRequired)
        );
        // Nothing usable.
        assert_eq!(
            pick_detect_server(&[old], None, None, false),
            Err(DetectServerError::Outdated)
        );
        assert_eq!(
            pick_detect_server(&[full, old], None, None, false),
            Err(DetectServerError::Busy)
        );
        assert_eq!(
            pick_detect_server(&[offline], None, None, false),
            Err(DetectServerError::NoneAvailable)
        );
        assert_eq!(
            pick_detect_server(&[app, offline], None, None, true),
            Err(DetectServerError::BuildServerRequired)
        );
        assert_eq!(DetectServerError::Busy.code(), "build_server_busy");
        assert_eq!(DetectServerError::Outdated.code(), "agent_outdated");
        assert_eq!(
            DetectServerError::ChosenNotBuilder.code(),
            "build_server_required"
        );
    }

    #[test]
    fn server_purpose_names() {
        for p in [ServerPurpose::Apps, ServerPurpose::Builds] {
            assert_eq!(ServerPurpose::parse(p.as_str()), Some(p));
            assert_eq!(
                serde_json::to_value(p).unwrap(),
                serde_json::Value::String(p.as_str().into())
            );
        }
        assert_eq!(ServerPurpose::parse("builder"), None);
        assert_eq!(ServerPurpose::default(), ServerPurpose::Apps);
    }

    #[test]
    fn build_settings_validation() {
        let mut p = Problems::new("spec");
        BuildSettings {
            timeout_seconds: 10,
            cache_mb: MAX_CACHE_MB + 1,
            platforms: vec![
                "linux/amd64".into(),
                "linux/amd64".into(),
                "windows/amd64".into(),
            ],
            ..BuildSettings::default()
        }
        .check(&mut p);
        let fields: Vec<String> = p.into_errors().into_iter().map(|e| e.field).collect();
        assert!(fields.contains(&"spec/build/timeout_seconds".to_owned()));
        assert!(fields.contains(&"spec/build/cache_mb".to_owned()));
        assert!(fields.contains(&"spec/build/platforms/1".to_owned()));
        assert!(fields.contains(&"spec/build/platforms/2".to_owned()));
    }

    #[test]
    fn gc_keeps_last_n_releases_current_and_active() {
        let r = uuid::Uuid::from_u128(9);
        let other = uuid::Uuid::from_u128(10);
        let d = |n: i32, release: bool, current: bool, digest: &str| ReleaseRef {
            resource: r,
            number: n,
            release,
            active: false,
            current,
            digests: vec![digest.to_owned()],
            keep: 2,
        };
        let img = |tag: &str, digest: &str| StoredImage {
            resource: r,
            repository: "org/app".into(),
            tag: tag.into(),
            digest: digest.into(),
        };
        let deployments = vec![
            d(1, true, false, "sha256:1"),
            d(2, false, false, "sha256:2"), // failed build
            d(3, true, false, "sha256:3"),
            d(4, true, false, "sha256:4"),
            d(5, true, false, "sha256:5"),
            // A rollback to #1's image is the current release.
            d(6, true, true, "sha256:1"),
        ];
        let images = vec![
            img("d1", "sha256:1"),
            img("d2", "sha256:2"),
            img("d3", "sha256:3"),
            img("d4", "sha256:4"),
            img("d5", "sha256:5"),
        ];
        let del: Vec<String> = gc_select(&deployments, &images)
            .into_iter()
            .map(|(_, t)| t)
            .collect();
        assert_eq!(del, vec!["d2".to_owned(), "d3".to_owned(), "d4".to_owned()]);
        // Nothing of a resource with a build in flight is collected.
        let mut busy = deployments.clone();
        busy.push(ReleaseRef {
            active: true,
            ..d(7, false, false, "")
        });
        assert!(gc_select(&busy, &images).is_empty());
        // Other resources' images are judged by their own releases.
        let foreign = StoredImage {
            resource: other,
            ..img("x", "sha256:1")
        };
        assert_eq!(gc_select(&deployments, &[foreign]).len(), 1);
        assert!(valid_registry_path("org/app-web", true));
        assert!(!valid_registry_path("org/../x", true));
        assert!(!valid_registry_path("a/b", false));
        assert!(!valid_registry_path("Org", false));
    }
}
