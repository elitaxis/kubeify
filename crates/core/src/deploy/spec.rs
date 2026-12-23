//! Resource configuration: kinds, sources and the workload spec, with
//! validation for every field (spec §10 "input validation at the API
//! boundary").
//!
//! The spec is stored as JSON (`resources.spec`) and is the single
//! description of what a resource runs. Values that are secrets never live
//! in it: registry credentials and secret file contents are stored
//! encrypted next to it, environment variables in their own tables.
//!
//! Sources: [`Source::Image`] (prebuilt image), [`Source::Dockerfile`]
//! and [`Source::Git`] (BuildKit build of a Git repository),
//! [`Source::Compose`] (a multi-service stack from a repository or inline).
//! Repositories are reached over SSH with a Kubeify-generated deploy key or
//! over HTTPS with an optional token; [`Repository::Github`] is a
//! repository of a GitHub App installation (Phase 4), cloned over HTTPS
//! with a short-lived installation token.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::build::{
    BuildSettings, GitUrl, check_git_ref, check_repo_path, valid_arg_name, valid_target,
};
use super::kubernetes::KubernetesSettings;
use crate::error::FieldError;
use crate::validate::{DomainName, DomainPolicy, EnvVarName, ImageRef, Port, Slug};

/// Most replicas per resource (Docker mode: all on one server, D11).
pub const MAX_REPLICAS: u32 = 50;
/// Most images kept per resource for rollbacks.
pub const MAX_KEEP_IMAGES: u32 = 50;
/// Default images kept per resource.
pub const DEFAULT_KEEP_IMAGES: u32 = 5;
/// Most bytes of one file mount.
pub const MAX_FILE_BYTES: usize = 512 * 1024;
/// Most file mounts per resource.
pub const MAX_FILES: usize = 64;

/// What a resource is (spec §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// A long-running application (prebuilt image now; builds later).
    App,
    /// A one-click database (**reserved**: arrives with the database
    /// service).
    Database,
    /// A long-running supporting service (same runtime as `app`, not
    /// expected to receive public traffic).
    Service,
    /// A scheduled job (**reserved**: arrives with cron jobs).
    Cron,
    /// A named Docker volume other resources in the environment mount with
    /// `shared: true`.
    Volume,
}

impl ResourceKind {
    /// Stable name (stored).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Database => "database",
            Self::Service => "service",
            Self::Cron => "cron",
            Self::Volume => "volume",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "app" => Self::App,
            "database" => Self::Database,
            "service" => Self::Service,
            "cron" => Self::Cron,
            "volume" => Self::Volume,
            _ => return None,
        })
    }

    /// Kinds that can be created in this release.
    #[must_use]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::App | Self::Service | Self::Volume)
    }

    /// Kinds that run containers (and therefore deploy).
    #[must_use]
    pub const fn runs_containers(self) -> bool {
        matches!(
            self,
            Self::App | Self::Service | Self::Database | Self::Cron
        )
    }
}

/// Where a resource's image comes from (spec §5 "Sources").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Source {
    /// A prebuilt image from any registry. Deploys resolve the tag to a
    /// digest and pin it.
    Image {
        /// Image reference, e.g. `ghcr.io/acme/api:1.4` or
        /// `nginx@sha256:...`.
        image: String,
    },
    /// Build a repository (a GitHub App or any Git repository) with its
    /// Dockerfile (any path, build args, target stage; secret build
    /// variables become BuildKit secrets) or, with `builder` `auto` or
    /// `railpack`, with Railpack when there is no Dockerfile.
    Dockerfile(DockerfileSource),
    /// A Docker Compose stack: every service becomes a sub-workload of the
    /// resource.
    Compose(ComposeSource),
    /// A generic Git URL built with its Dockerfile or Railpack (shorthand
    /// for `dockerfile` with a `git` repository).
    Git(GitSource),
}

/// A repository the build service fetches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Repository {
    /// Any Git URL: `ssh://`/`user@host:path` with the resource's deploy
    /// key, or `https://` with an optional token.
    Git {
        /// URL.
        url: String,
        /// Branch, tag or commit SHA (default `main`). Deploys pin the
        /// commit SHA it points to.
        #[serde(rename = "ref", default = "default_ref")]
        git_ref: String,
    },
    /// A repository of a GitHub App installation, cloned over HTTPS with a
    /// short-lived installation token (no stored credentials).
    Github(GithubRepository),
}

/// A repository of a GitHub App installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GithubRepository {
    /// The Kubeify GitHub installation (`GET /orgs/{org_id}/github/installations`).
    pub installation_id: uuid::Uuid,
    /// `owner/name`.
    pub repository: String,
    /// GitHub's numeric repository ID. **Set by Kubeify** when the
    /// resource is saved (any value sent is replaced).
    #[serde(default)]
    pub repository_id: Option<i64>,
    /// Branch, tag or commit SHA (default `main`). Pushes to this branch
    /// deploy automatically when `auto_deploy` is on.
    #[serde(rename = "ref", default = "default_ref")]
    pub git_ref: String,
    /// HTTPS clone URL. **Set by Kubeify** from GitHub's repository data
    /// when the resource is saved (any value sent is replaced).
    #[serde(default)]
    pub url: String,
    /// Deploy on every push to `ref` (default on). Pushes whose head
    /// commit message contains `[skip deploy]` or `[skip ci]` are skipped.
    #[serde(default = "default_true")]
    pub auto_deploy: bool,
}

const fn default_true() -> bool {
    true
}

/// The `owner/name` of a GitHub repository is well formed.
#[must_use]
pub fn valid_github_repository(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !owner.starts_with('-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    owner_ok && name_ok
}

fn default_ref() -> String {
    "main".to_owned()
}
fn default_dockerfile() -> String {
    "Dockerfile".to_owned()
}
fn default_context() -> String {
    ".".to_owned()
}

/// How a Git source is turned into an image (spec §5 "Builds").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Builder {
    /// The Dockerfile at `dockerfile` when it exists, otherwise Railpack.
    Auto,
    /// The Dockerfile at `dockerfile` (a missing file fails the build).
    /// What an omitted `builder` means, so resources saved before builders
    /// existed keep building exactly as they did.
    #[default]
    Dockerfile,
    /// Railpack (zero-config: detects the language and framework, no
    /// Dockerfile needed).
    Railpack,
}

impl Builder {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dockerfile => "dockerfile",
            Self::Railpack => "railpack",
        }
    }

    /// Parses a stable name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "auto" => Self::Auto,
            "dockerfile" => Self::Dockerfile,
            "railpack" => Self::Railpack,
            _ => return None,
        })
    }

    /// Whether this is the default (`dockerfile`, omitted when
    /// serialized).
    #[must_use]
    pub fn is_dockerfile(&self) -> bool {
        *self == Self::Dockerfile
    }

    /// Whether Railpack may build the source (`auto` or `railpack`).
    #[must_use]
    pub const fn may_use_railpack(self) -> bool {
        matches!(self, Self::Auto | Self::Railpack)
    }
}

/// Build a repository with its Dockerfile or Railpack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct DockerfileSource {
    /// The repository.
    pub repository: Repository,
    /// Dockerfile path in the repository (default `Dockerfile`).
    #[serde(default = "default_dockerfile")]
    pub dockerfile: String,
    /// Build context path in the repository (default `.`).
    #[serde(default = "default_context")]
    pub context: String,
    /// Build arguments (non-secret; non-secret build variables are added
    /// automatically, secret ones become BuildKit secrets).
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    /// Target stage.
    #[serde(default)]
    pub target: Option<String>,
    /// How the image is built: `auto` (the Dockerfile when it exists, else
    /// Railpack), `dockerfile` or `railpack`. Omitted means `dockerfile`
    /// (how every resource built before builders existed); new resources
    /// should send `auto`.
    #[serde(default, skip_serializing_if = "Builder::is_dockerfile")]
    pub builder: Builder,
    /// Railpack only: replaces the detected build command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_command: Option<String>,
    /// Railpack only: replaces the detected start command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_command: Option<String>,
}

/// A generic Git URL built with its Dockerfile or Railpack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GitSource {
    /// URL (`ssh://`, `user@host:path` or `https://`).
    pub url: String,
    /// Branch, tag or commit SHA (default `main`).
    #[serde(rename = "ref", default = "default_ref")]
    pub git_ref: String,
    /// Dockerfile path (default `Dockerfile`).
    #[serde(default = "default_dockerfile")]
    pub dockerfile: String,
    /// Build context (default `.`).
    #[serde(default = "default_context")]
    pub context: String,
    /// Build arguments.
    #[serde(default)]
    pub build_args: BTreeMap<String, String>,
    /// Target stage.
    #[serde(default)]
    pub target: Option<String>,
    /// How the image is built: `auto` (the Dockerfile when it exists, else
    /// Railpack), `dockerfile` or `railpack`. Omitted means `dockerfile`
    /// (how every resource built before builders existed); new resources
    /// should send `auto`.
    #[serde(default, skip_serializing_if = "Builder::is_dockerfile")]
    pub builder: Builder,
    /// Railpack only: replaces the detected build command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_command: Option<String>,
    /// Railpack only: replaces the detected start command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_command: Option<String>,
}

/// Per-service settings of a compose stack that are not in the compose
/// file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ComposeServiceSettings {
    /// Legacy (Phase 3): accepted and validated but not routed. Domains of
    /// compose services live in the Domains model (`kubeify_core::routing`),
    /// which names the service and its container port.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// A Docker Compose stack from a repository or inline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ComposeSource {
    /// Repository holding the compose file (needed for services with
    /// `build`).
    #[serde(default)]
    pub repository: Option<Repository>,
    /// Compose file path in the repository (default: `compose.yaml`,
    /// `compose.yml`, `docker-compose.yaml`, `docker-compose.yml`, the
    /// first that exists).
    #[serde(default)]
    pub path: Option<String>,
    /// The compose file itself (instead of a repository file).
    #[serde(default)]
    pub inline: Option<String>,
    /// Per-service settings by service name.
    #[serde(default)]
    pub services: BTreeMap<String, ComposeServiceSettings>,
}

/// Compose file names tried in order when `path` is not set.
pub const COMPOSE_FILE_NAMES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

/// What a build needs from a source: the repository and the Dockerfile
/// build (Dockerfile and Git sources; compose services build per service).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerfileBuild<'a> {
    /// Git URL.
    pub url: &'a str,
    /// Ref.
    pub git_ref: &'a str,
    /// Dockerfile path.
    pub dockerfile: &'a str,
    /// Context path.
    pub context: &'a str,
    /// Build args.
    pub build_args: &'a BTreeMap<String, String>,
    /// Target.
    pub target: Option<&'a str>,
    /// Builder.
    pub builder: Builder,
    /// Railpack build command override.
    pub build_command: Option<&'a str>,
    /// Railpack start command override.
    pub start_command: Option<&'a str>,
}

impl Source {
    /// Stable type name.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Image { .. } => "image",
            Self::Dockerfile(_) => "dockerfile",
            Self::Compose(_) => "compose",
            Self::Git(_) => "git",
        }
    }

    /// Whether deploying this source involves the build service (fetching
    /// a repository and/or building images).
    #[must_use]
    pub const fn needs_build(&self) -> bool {
        !matches!(self, Self::Image { .. })
    }

    /// The Git repository (URL, ref) the source fetches, if any.
    #[must_use]
    pub fn git(&self) -> Option<(&str, &str)> {
        match self {
            Self::Git(g) => Some((&g.url, &g.git_ref)),
            Self::Dockerfile(DockerfileSource { repository, .. })
            | Self::Compose(ComposeSource {
                repository: Some(repository),
                ..
            }) => repository.git(),
            _ => None,
        }
    }

    /// The single-image Dockerfile build of `dockerfile` and `git`
    /// sources.
    #[must_use]
    pub fn dockerfile_build(&self) -> Option<DockerfileBuild<'_>> {
        match self {
            Self::Git(g) => Some(DockerfileBuild {
                url: &g.url,
                git_ref: &g.git_ref,
                dockerfile: &g.dockerfile,
                context: &g.context,
                build_args: &g.build_args,
                target: g.target.as_deref(),
                builder: g.builder,
                build_command: g.build_command.as_deref(),
                start_command: g.start_command.as_deref(),
            }),
            Self::Dockerfile(d) => match &d.repository {
                Repository::Git { url, git_ref } => Some(DockerfileBuild {
                    url,
                    git_ref,
                    dockerfile: &d.dockerfile,
                    context: &d.context,
                    build_args: &d.build_args,
                    target: d.target.as_deref(),
                    builder: d.builder,
                    build_command: d.build_command.as_deref(),
                    start_command: d.start_command.as_deref(),
                }),
                Repository::Github(g) if !g.url.is_empty() => Some(DockerfileBuild {
                    url: &g.url,
                    git_ref: &g.git_ref,
                    dockerfile: &d.dockerfile,
                    context: &d.context,
                    build_args: &d.build_args,
                    target: d.target.as_deref(),
                    builder: d.builder,
                    build_command: d.build_command.as_deref(),
                    start_command: d.start_command.as_deref(),
                }),
                Repository::Github(_) => None,
            },
            _ => None,
        }
    }

    /// The GitHub App repository of the source, if any.
    #[must_use]
    pub fn github(&self) -> Option<&GithubRepository> {
        match self {
            Self::Dockerfile(DockerfileSource {
                repository: Repository::Github(g),
                ..
            })
            | Self::Compose(ComposeSource {
                repository: Some(Repository::Github(g)),
                ..
            }) => Some(g),
            _ => None,
        }
    }

    /// Mutable [`Self::github`].
    pub fn github_mut(&mut self) -> Option<&mut GithubRepository> {
        match self {
            Self::Dockerfile(DockerfileSource {
                repository: Repository::Github(g),
                ..
            })
            | Self::Compose(ComposeSource {
                repository: Some(Repository::Github(g)),
                ..
            }) => Some(g),
            _ => None,
        }
    }
}

impl Repository {
    /// The URL and ref fetched (`None` for a GitHub repository whose clone
    /// URL Kubeify has not filled in yet).
    #[must_use]
    pub fn git(&self) -> Option<(&str, &str)> {
        match self {
            Self::Git { url, git_ref } => Some((url, git_ref)),
            Self::Github(g) if !g.url.is_empty() => Some((&g.url, &g.git_ref)),
            Self::Github(_) => None,
        }
    }
}

/// Publishing a container port on the server's address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Publish {
    /// Host port. Omit to have one assigned from the server's port range.
    #[serde(default)]
    pub host_port: Option<u16>,
}

/// A port the container listens on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    /// Container port.
    pub container_port: u16,
    /// `tcp` (default) or `udp`.
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Publish on the server's address (off by default: the port is then
    /// only reachable by other resources in the environment).
    #[serde(default)]
    pub publish: Option<Publish>,
    /// Set by Kubeify, not typed: the port a resource that may build with
    /// Railpack got because it declared none. Each build sets it from the
    /// builder it resolved to (the Dockerfile's first `EXPOSE`d TCP port,
    /// else Railpack's 8080). Editing the ports clears it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub defaulted: bool,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_false(b: &bool) -> bool {
    !*b
}

fn default_protocol() -> String {
    "tcp".to_owned()
}

/// CPU and memory limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// CPU limit per replica in millicores (1000 = one core).
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    /// Memory limit per replica in MiB.
    #[serde(default)]
    pub memory_mb: Option<u32>,
    /// Docker mode: the most processes/threads a replica may run
    /// (unset: [`DEFAULT_PIDS_LIMIT`]). Kubernetes sets this per node, not
    /// per pod, so it is ignored there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids: Option<u32>,
}

/// The process limit of a Docker-mode container whose spec sets none
/// ([`Limits::pids`]): enough for any ordinary server (PostgreSQL forks one
/// process per connection), low enough to stop a fork bomb from
/// exhausting the host's PIDs.
pub const DEFAULT_PIDS_LIMIT: u32 = 4096;

/// Docker restart policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    /// Never restart.
    No,
    /// Always restart.
    Always,
    /// Restart unless stopped by Kubeify (default).
    #[default]
    UnlessStopped,
    /// Restart after a non-zero exit (up to 10 times).
    OnFailure,
}

impl RestartPolicy {
    /// Docker's name.
    #[must_use]
    pub const fn as_docker(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Always => "always",
            Self::UnlessStopped => "unless-stopped",
            Self::OnFailure => "on-failure",
        }
    }
}

/// How a health check probes a replica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Probe {
    /// HTTP `GET`; healthy on a 2xx/3xx answer.
    Http {
        /// Container port.
        port: u16,
        /// Path (default `/`).
        #[serde(default = "default_path")]
        path: String,
    },
    /// TCP connect.
    Tcp {
        /// Container port.
        port: u16,
    },
    /// A command run inside the container; healthy on exit status 0.
    Command {
        /// Program and arguments (no shell unless you call one).
        command: Vec<String>,
    },
}

fn default_path() -> String {
    "/".to_owned()
}

/// Health check (gates traffic switching during rollouts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// The probe.
    pub probe: Probe,
    /// Seconds between probes (1–300, default 5).
    #[serde(default = "default_interval")]
    pub interval_seconds: u32,
    /// Seconds before a probe counts as failed (1–60, default 3).
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,
    /// Consecutive failures that make a replica unhealthy (1–20, default 3).
    #[serde(default = "default_retries")]
    pub retries: u32,
    /// Grace period after start during which failures do not count (0–600,
    /// default 0).
    #[serde(default)]
    pub start_period_seconds: u32,
}

const fn default_interval() -> u32 {
    5
}
const fn default_timeout() -> u32 {
    3
}
const fn default_retries() -> u32 {
    3
}

/// A named volume mounted into the container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    /// Volume name (a slug). With `shared`, the slug of a `volume`
    /// resource in the same environment (and on the same server);
    /// otherwise a volume private to this resource.
    pub name: String,
    /// Absolute path in the container.
    pub path: String,
    /// Mount read-only.
    #[serde(default)]
    pub read_only: bool,
    /// Mount a `volume` resource instead of a private volume.
    #[serde(default)]
    pub shared: bool,
}

/// A file written into the container (content stored separately,
/// encrypted when `secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FileMount {
    /// Absolute path in the container.
    pub path: String,
    /// Permission bits (octal number as decimal, e.g. `256` for `0400`).
    /// Default `0400` for secrets, `0444` otherwise.
    #[serde(default)]
    pub mode: Option<u32>,
    /// Owner UID inside the container (default 0).
    #[serde(default)]
    pub uid: u32,
    /// Owner GID inside the container (default 0).
    #[serde(default)]
    pub gid: u32,
    /// Content is a secret: stored encrypted, masked in API responses,
    /// delivered through a RAM-backed file, never through the environment.
    #[serde(default)]
    pub secret: bool,
}

impl FileMount {
    /// Effective permission bits.
    #[must_use]
    pub fn effective_mode(&self) -> u32 {
        self.mode.unwrap_or(if self.secret { 0o400 } else { 0o444 })
    }
}

/// A host directory or file bind-mounted into the container. Blocked by the
/// default runtime policy (`block_host_path_mounts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct HostMount {
    /// Absolute path on the server.
    pub host_path: String,
    /// Absolute path in the container.
    pub path: String,
    /// Mount read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// A pre- or post-deploy command, run as a one-off container from the
/// release's image with its environment, volumes and network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Hook {
    /// Program and arguments, e.g. `["sh", "-c", "./migrate up"]`.
    pub command: Vec<String>,
    /// Seconds before the hook is killed and the rollout aborted (1–3600,
    /// default 300).
    #[serde(default = "default_hook_timeout")]
    pub timeout_seconds: u32,
}

const fn default_hook_timeout() -> u32 {
    300
}

/// How secret environment variables reach the container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SecretEnvMode {
    /// As ordinary environment variables (visible to anyone who can run
    /// `docker inspect` on the server, i.e. root).
    #[default]
    Env,
    /// As files `/run/secrets/<NAME>` (RAM-backed, mode 0400) plus
    /// `<NAME>_FILE=/run/secrets/<NAME>`; never in the container's
    /// environment or `docker inspect`.
    File,
}

/// Placement in Docker mode (D11: exactly one server per resource).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Placement {
    /// Server to run on. Omit to pick one automatically (online, Docker
    /// running, matching `labels`, most free memory).
    #[serde(default)]
    pub server_id: Option<uuid::Uuid>,
    /// Labels the server must carry (automatic placement only).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// The configuration of a resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    /// Image source (required for `app` and `service`; absent for
    /// `volume`).
    #[serde(default)]
    pub source: Option<Source>,
    /// Overrides the image's `CMD`.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Overrides the image's `ENTRYPOINT`.
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    /// Working directory.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// User (`uid[:gid]` or a name the image knows).
    #[serde(default)]
    pub user: Option<String>,
    /// Container ports.
    #[serde(default)]
    pub ports: Vec<PortConfig>,
    /// Replicas (0–50, default 1), all on the resource's server (D11).
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    /// CPU and memory limits per replica.
    #[serde(default)]
    pub limits: Limits,
    /// Restart policy.
    #[serde(default)]
    pub restart: RestartPolicy,
    /// Health check gating rollouts. Without one, a replica counts as
    /// healthy once it has been running for two seconds.
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
    /// Named volumes.
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    /// File mounts (contents stored separately).
    #[serde(default)]
    pub files: Vec<FileMount>,
    /// Extra container labels (`kubeify.*`, `com.docker.*` and `traefik.*`
    /// are reserved).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Runs before the new release receives traffic; failure aborts the
    /// rollout.
    #[serde(default)]
    pub pre_deploy: Option<Hook>,
    /// Runs after traffic switched, before old replicas stop; failure
    /// switches traffic back and aborts.
    #[serde(default)]
    pub post_deploy: Option<Hook>,
    /// How secret variables reach the container.
    #[serde(default)]
    pub secret_env: SecretEnvMode,
    /// Seconds a replica gets to stop gracefully (1–300, default 10).
    #[serde(default = "default_stop_grace")]
    pub stop_grace_seconds: u32,
    /// Seconds old replicas keep serving in-flight work after traffic moved
    /// away from them (0–120, default 2).
    #[serde(default = "default_drain")]
    pub drain_seconds: u32,
    /// Images kept on the server for rollbacks (1–50, default 5).
    #[serde(default = "default_keep_images")]
    pub keep_images: u32,
    /// Run privileged (blocked by the default runtime policy).
    #[serde(default)]
    pub privileged: bool,
    /// Use the host's network namespace (blocked by the default runtime
    /// policy).
    #[serde(default)]
    pub host_network: bool,
    /// Host path mounts (blocked by the default runtime policy).
    #[serde(default)]
    pub host_mounts: Vec<HostMount>,
    /// Where and how builds run (sources other than `image`).
    #[serde(default)]
    pub build: BuildSettings,
    /// Declared storage in MiB of the resource's own volumes (for a
    /// `volume` resource: its size), counted against storage quotas.
    /// Without it each owned volume counts [`DEFAULT_VOLUME_STORAGE_MB`].
    /// Docker mode does not cap volume size on disk.
    #[serde(default)]
    pub storage_mb: Option<u32>,
    /// Kubernetes-mode settings (rollout strategy, autoscaling, scheduling,
    /// storage class; ignored in Docker mode). Omitted when default.
    #[serde(default, skip_serializing_if = "KubernetesSettings::is_default")]
    pub kubernetes: KubernetesSettings,
}

/// Storage a volume counts against quotas when its resource declares no
/// `storage_mb` (1 GiB).
pub const DEFAULT_VOLUME_STORAGE_MB: u32 = 1024;
/// Largest declarable storage (16 TiB).
pub const MAX_STORAGE_MB: u32 = 16 * 1024 * 1024;

const fn default_replicas() -> u32 {
    1
}
const fn default_stop_grace() -> u32 {
    10
}
const fn default_drain() -> u32 {
    2
}
const fn default_keep_images() -> u32 {
    DEFAULT_KEEP_IMAGES
}

impl Default for ResourceSpec {
    fn default() -> Self {
        Self {
            source: None,
            command: None,
            entrypoint: None,
            working_dir: None,
            user: None,
            ports: Vec::new(),
            replicas: default_replicas(),
            limits: Limits::default(),
            restart: RestartPolicy::default(),
            health_check: None,
            volumes: Vec::new(),
            files: Vec::new(),
            labels: BTreeMap::new(),
            pre_deploy: None,
            post_deploy: None,
            secret_env: SecretEnvMode::default(),
            stop_grace_seconds: default_stop_grace(),
            drain_seconds: default_drain(),
            keep_images: default_keep_images(),
            privileged: false,
            host_network: false,
            host_mounts: Vec::new(),
            build: BuildSettings::default(),
            storage_mb: None,
            kubernetes: KubernetesSettings::default(),
        }
    }
}

/// Collects field errors under a path prefix.
#[derive(Debug, Default)]
pub struct Problems {
    prefix: String,
    errors: Vec<FieldError>,
}

impl Problems {
    /// Errors reported under `prefix/` (e.g. `spec`).
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
            errors: Vec::new(),
        }
    }

    /// Records a failure.
    pub fn push(&mut self, field: &str, code: &str, message: impl Into<String>) {
        let field = if self.prefix.is_empty() {
            field.to_owned()
        } else if field.is_empty() {
            self.prefix.clone()
        } else {
            format!("{}/{field}", self.prefix)
        };
        self.errors.push(FieldError {
            field,
            code: code.to_owned(),
            message: message.into(),
        });
    }

    /// Whether nothing failed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    /// The collected errors.
    #[must_use]
    pub fn into_errors(self) -> Vec<FieldError> {
        self.errors
    }
}

/// Validates an absolute container path.
fn check_container_path(p: &mut Problems, field: &str, path: &str) {
    if !path.starts_with('/') {
        p.push(
            field,
            "path_not_absolute",
            "Enter a full path starting with /.",
        );
        return;
    }
    if path.len() > 4096 {
        p.push(field, "path_too_long", "Use up to 4096 bytes.");
    }
    if path.chars().any(char::is_control) {
        p.push(field, "path_control_char", "Remove control characters.");
    }
    if path.split('/').any(|s| s == "..") {
        p.push(field, "path_parent", "Remove “..” from the path.");
    }
    // Checked on the normalized form: `//sys/x`, `/./dev/x` and `/proc/`
    // are the same places as `/sys/x`, `/dev/x` and `/proc`.
    let normalized = format!(
        "/{}",
        path.split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect::<Vec<_>>()
            .join("/")
    );
    if normalized == "/" {
        p.push(
            field,
            "path_root",
            "Choose a folder inside the app instead of /.",
        );
    }
    for forbidden in ["/proc", "/sys", "/dev"] {
        if normalized == forbidden || normalized.starts_with(&format!("{forbidden}/")) {
            p.push(
                field,
                "path_forbidden",
                format!("Choose a folder outside {forbidden}."),
            );
        }
    }
}

fn check_args(p: &mut Problems, field: &str, args: &[String], allow_empty: bool) {
    if args.is_empty() && !allow_empty {
        p.push(field, "command_empty", "Enter a value.");
    }
    if args.len() > 256 {
        p.push(
            field,
            "command_too_long",
            "Use up to 256 command arguments.",
        );
    }
    for (i, a) in args.iter().enumerate() {
        if a.len() > 8192 {
            p.push(
                &format!("{field}/{i}"),
                "argument_too_long",
                "Use up to 8192 bytes.",
            );
        }
        if a.contains('\0') {
            p.push(
                &format!("{field}/{i}"),
                "argument_nul",
                "Remove null characters.",
            );
        }
    }
}

fn check_port(p: &mut Problems, field: &str, port: u16) {
    if Port::new(i64::from(port)).is_err() {
        p.push(field, "port_out_of_range", "Enter a port from 1 to 65535.");
    }
}

/// Reserved label prefixes (Kubeify's own labels, Docker's and, from
/// Phase 5, Traefik routing labels).
pub const RESERVED_LABEL_PREFIXES: &[&str] = &["kubeify.", "com.docker.", "traefik.", "io.kubeify"];

/// Validates a label key (`[A-Za-z0-9._/-]`, 1–128 characters, starting
/// with a letter or digit, no reserved prefix).
pub fn check_label_key(key: &str) -> Result<(), &'static str> {
    let ok_len = !key.is_empty() && key.len() <= 128;
    let ok_chars = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
    let ok_start = key
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric());
    if !(ok_len && ok_chars && ok_start) {
        return Err(
            "Start with a letter or number. Use 1 to 128 letters, numbers, dots, underscores, slashes or hyphens.",
        );
    }
    let lower = key.to_ascii_lowercase();
    if RESERVED_LABEL_PREFIXES.iter().any(|r| lower.starts_with(r)) {
        return Err(
            "Choose a name without the reserved prefixes kubeify., com.docker., io.kubeify or traefik.",
        );
    }
    Ok(())
}

impl ResourceSpec {
    /// The image reference of an image source.
    #[must_use]
    pub fn image(&self) -> Option<&str> {
        match &self.source {
            Some(Source::Image { image }) => Some(image),
            _ => None,
        }
    }

    /// Ports to publish on the server: `(container_port, protocol, requested host port)`.
    #[must_use]
    pub fn published(&self) -> Vec<(u16, &str, Option<u16>)> {
        self.ports
            .iter()
            .filter_map(|p| {
                p.publish
                    .as_ref()
                    .map(|pb| (p.container_port, p.protocol.as_str(), pb.host_port))
            })
            .collect()
    }

    /// The builder of a single-image Git source (`None` for images and
    /// compose stacks).
    #[must_use]
    pub fn builder(&self) -> Option<Builder> {
        match &self.source {
            Some(Source::Git(g)) => Some(g.builder),
            Some(Source::Dockerfile(d)) => Some(d.builder),
            _ => None,
        }
    }

    /// For a resource that may build with Railpack and declares no port:
    /// the default one ([`super::railpack::DEFAULT_PORT`], not published,
    /// marked [`PortConfig::defaulted`]), so domains can route to it and
    /// the app is told to listen on it (`PORT`). Returns whether a port
    /// was added.
    pub fn add_default_railpack_port(&mut self, kind: ResourceKind) -> bool {
        let applies = matches!(kind, ResourceKind::App | ResourceKind::Service)
            && self.ports.is_empty()
            && !self.host_network
            && self.builder().is_some_and(Builder::may_use_railpack);
        if applies {
            self.ports.push(PortConfig {
                container_port: super::railpack::DEFAULT_PORT,
                protocol: default_protocol(),
                publish: None,
                defaulted: true,
            });
        }
        applies
    }

    /// Settles the ports of a spec a client sent (`previous`: the stored
    /// spec on an update, `None` on create), then adds the default port
    /// ([`Self::add_default_railpack_port`]). A client cannot mark a port
    /// defaulted: the marker survives only when the ports are exactly the
    /// stored ones (a client sending back what it read); any edit makes
    /// them the user's. Returns whether a default port was added.
    pub fn settle_ports(&mut self, previous: Option<&Self>, kind: ResourceKind) -> bool {
        let same = |a: &PortConfig, b: &PortConfig| {
            a.container_port == b.container_port
                && a.protocol == b.protocol
                && a.publish == b.publish
        };
        let unchanged = previous.is_some_and(|p| {
            p.ports.len() == self.ports.len()
                && p.ports.iter().zip(&self.ports).all(|(a, b)| same(a, b))
        });
        for (i, port) in self.ports.iter_mut().enumerate() {
            port.defaulted = unchanged
                && previous
                    .and_then(|p| p.ports.get(i))
                    .is_some_and(|p| p.defaulted);
        }
        self.add_default_railpack_port(kind)
    }

    /// The default port ([`PortConfig::defaulted`]) after a build that
    /// used `resolved`: the Dockerfile's first `EXPOSE`d TCP port
    /// (`exposed`, unchanged when it exposes none) or Railpack's
    /// [`super::railpack::DEFAULT_PORT`]. Returns `(old, new)` when the
    /// port changed; ports the user set are never touched.
    pub fn reconcile_default_port(
        &mut self,
        resolved: super::railpack::Resolved,
        exposed: Option<u16>,
    ) -> Option<(u16, u16)> {
        let [port] = self.ports.as_mut_slice() else {
            return None;
        };
        if !port.defaulted || port.publish.is_some() || port.protocol != "tcp" {
            return None;
        }
        let old = port.container_port;
        let new = match resolved {
            super::railpack::Resolved::Dockerfile => exposed.filter(|p| *p > 0).unwrap_or(old),
            super::railpack::Resolved::Railpack => super::railpack::DEFAULT_PORT,
        };
        (new != old).then(|| {
            port.container_port = new;
            (old, new)
        })
    }

    /// Memory the resource reserves on its server (limit × replicas), for
    /// placement.
    #[must_use]
    pub fn reserved_memory_bytes(&self) -> u64 {
        u64::from(self.limits.memory_mb.unwrap_or(0))
            * 1024
            * 1024
            * u64::from(self.replicas.max(1))
    }

    /// Validates every field for a resource of `kind`. Errors are reported
    /// under `prefix` (e.g. `spec/ports/0/container_port`).
    #[must_use]
    pub fn validate(&self, kind: ResourceKind, prefix: &str) -> Vec<FieldError> {
        let mut p = Problems::new(prefix);
        self.check_source(kind, &mut p);
        if let Some(m) = self.storage_mb
            && !(1..=MAX_STORAGE_MB).contains(&m)
        {
            p.push(
                "storage_mb",
                "storage_out_of_range",
                format!("Choose a storage size from 1 to {MAX_STORAGE_MB} MiB."),
            );
        }
        self.kubernetes.check(kind, self, &mut p);
        if kind == ResourceKind::Volume {
            self.check_volume_kind(&mut p);
            return p.into_errors();
        }
        if let Some(c) = &self.command {
            check_args(&mut p, "command", c, true);
        }
        if let Some(c) = &self.entrypoint {
            check_args(&mut p, "entrypoint", c, true);
        }
        if let Some(w) = &self.working_dir {
            check_container_path(&mut p, "working_dir", w);
        }
        if let Some(u) = &self.user {
            let ok = !u.is_empty()
                && u.len() <= 64
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'));
            if !ok {
                p.push(
                    "user",
                    "user_invalid",
                    "Enter a username or uid[:gid] using letters, numbers, underscores, hyphens, dots or colons.",
                );
            }
        }
        self.check_ports(&mut p);
        if self.replicas > MAX_REPLICAS {
            p.push(
                "replicas",
                "replicas_out_of_range",
                format!("Choose 0 to {MAX_REPLICAS} copies."),
            );
        }
        if let Some(c) = self.limits.cpu_millicores
            && !(10..=256_000).contains(&c)
        {
            p.push(
                "limits/cpu_millicores",
                "cpu_out_of_range",
                "Set the CPU limit between 10 and 256000 millicores.",
            );
        }
        if let Some(m) = self.limits.memory_mb
            && !(6..=1_048_576).contains(&m)
        {
            p.push(
                "limits/memory_mb",
                "memory_out_of_range",
                "Set the memory limit between 6 and 1048576 MiB.",
            );
        }
        if let Some(n) = self.limits.pids
            && !(16..=4_194_304).contains(&n)
        {
            p.push(
                "limits/pids",
                "pids_out_of_range",
                "Set the limit between 16 and 4194304 processes.",
            );
        }
        if let Some(h) = &self.health_check {
            check_health(&mut p, h);
        }
        self.check_volumes(&mut p);
        self.check_files(&mut p);
        for (k, v) in &self.labels {
            if let Err(m) = check_label_key(k) {
                p.push(&format!("labels/{k}"), "label_key_invalid", m);
            }
            if v.len() > 1024 || v.chars().any(char::is_control) {
                p.push(
                    &format!("labels/{k}"),
                    "label_value_invalid",
                    "Use up to 1024 bytes without control characters.",
                );
            }
        }
        if self.labels.len() > 64 {
            p.push("labels", "too_many", "Add up to 64 labels.");
        }
        for (name, hook) in [
            ("pre_deploy", &self.pre_deploy),
            ("post_deploy", &self.post_deploy),
        ] {
            if let Some(h) = hook {
                check_args(&mut p, &format!("{name}/command"), &h.command, false);
                if !(1..=3600).contains(&h.timeout_seconds) {
                    p.push(
                        &format!("{name}/timeout_seconds"),
                        "out_of_range",
                        "Choose a timeout of 1 to 3600 seconds.",
                    );
                }
            }
        }
        if !(1..=300).contains(&self.stop_grace_seconds) {
            p.push(
                "stop_grace_seconds",
                "out_of_range",
                "Enter a time from 1 to 300 seconds.",
            );
        }
        if self.drain_seconds > 120 {
            p.push(
                "drain_seconds",
                "out_of_range",
                "Enter a time from 0 to 120 seconds.",
            );
        }
        if !(1..=MAX_KEEP_IMAGES).contains(&self.keep_images) {
            p.push(
                "keep_images",
                "out_of_range",
                format!("Keep between 1 and {MAX_KEEP_IMAGES} images."),
            );
        }
        for (i, m) in self.host_mounts.iter().enumerate() {
            if !m.host_path.starts_with('/')
                || m.host_path.split('/').any(|s| s == "..")
                || m.host_path.chars().any(char::is_control)
            {
                p.push(
                    &format!("host_mounts/{i}/host_path"),
                    "path_invalid",
                    "Enter a full path starting with / and without “..”.",
                );
            }
            check_container_path(&mut p, &format!("host_mounts/{i}/path"), &m.path);
        }
        if self.host_network && self.ports.iter().any(|x| x.publish.is_some()) {
            p.push(
                "ports",
                "publish_with_host_network",
                "You can’t publish ports separately when the app uses the server’s network directly.",
            );
        }
        if self.host_network && self.replicas > 1 {
            p.push(
                "replicas",
                "replicas_with_host_network",
                "Only one copy can use the server’s network directly.",
            );
        }
        p.into_errors()
    }

    fn check_source(&self, kind: ResourceKind, p: &mut Problems) {
        match (&self.source, kind) {
            (None, ResourceKind::Volume) => {}
            (Some(_), ResourceKind::Volume) => {
                p.push(
                    "source",
                    "source_not_allowed",
                    "Storage volumes don’t need a source. Remove it.",
                );
            }
            (None, _) => p.push("source", "required", "Choose a source."),
            (Some(Source::Image { image }), _) => {
                if let Err(e) = ImageRef::parse(image.trim()) {
                    p.push(
                        "source/image",
                        crate::error::ValidationFailure::code(&e),
                        e.to_string(),
                    );
                } else if image.trim() != image {
                    p.push(
                        "source/image",
                        "image_whitespace",
                        "Remove spaces at the start and end.",
                    );
                }
            }
            (Some(Source::Git(g)), _) => {
                check_git(p, "source", &g.url, &g.git_ref);
                check_dockerfile_fields(
                    p,
                    &g.dockerfile,
                    &g.context,
                    &g.build_args,
                    g.target.as_deref(),
                );
                check_builder_fields(
                    p,
                    g.builder,
                    g.build_command.as_deref(),
                    g.start_command.as_deref(),
                    g.target.as_deref(),
                );
            }
            (Some(Source::Dockerfile(d)), _) => {
                check_repository(p, "source/repository", &d.repository);
                check_dockerfile_fields(
                    p,
                    &d.dockerfile,
                    &d.context,
                    &d.build_args,
                    d.target.as_deref(),
                );
                check_builder_fields(
                    p,
                    d.builder,
                    d.build_command.as_deref(),
                    d.start_command.as_deref(),
                    d.target.as_deref(),
                );
            }
            (Some(Source::Compose(c)), _) => self.check_compose(c, p),
        }
        if self.source.as_ref().is_some_and(Source::needs_build) {
            self.build.check(p);
        }
        // Several platforms build one per server, natively (n86): only the
        // platforms Railpack ships tools for.
        if self.builder() == Some(Builder::Railpack)
            && self.build.platforms.len() > 1
            && self
                .build
                .platforms
                .iter()
                .any(|p| !matches!(p.as_str(), "linux/amd64" | "linux/arm64"))
        {
            p.push(
                "build/platforms",
                "railpack_single_platform",
                "Automatic builds (Railpack) support a single platform or linux/amd64 and linux/arm64 together, each on a matching server. Choose those platforms or use a Dockerfile.",
            );
        }
    }

    fn check_compose(&self, c: &ComposeSource, p: &mut Problems) {
        if let Some(r) = &c.repository {
            check_repository(p, "source/repository", r);
        }
        match (&c.repository, &c.inline) {
            (Some(_), Some(_)) => p.push(
                "source/inline",
                "compose_source_ambiguous",
                "Choose either a Compose file in the repository or the text you entered here.",
            ),
            (None, None) => p.push(
                "source/inline",
                "required",
                "Enter the Compose file here or choose a repository that contains it.",
            ),
            (None, Some(text)) => {
                if text.len() > super::compose::MAX_COMPOSE_BYTES {
                    p.push(
                        "source/inline",
                        "too_large",
                        "Use a Compose file no larger than 256 KiB.",
                    );
                }
            }
            (Some(_), None) => {}
        }
        if let Some(path) = &c.path {
            if c.repository.is_none() {
                p.push(
                    "source/path",
                    "not_allowed",
                    "Choose a repository before entering a file path.",
                );
            }
            if let Err(m) = check_repo_path(path) {
                p.push("source/path", "repo_path_invalid", m);
            }
        }
        if c.services.len() > super::compose::MAX_SERVICES {
            p.push(
                "source/services",
                "too_many",
                "Reduce the number of services.",
            );
        }
        for (name, s) in &c.services {
            if s.domains.len() > 32 {
                p.push(
                    &format!("source/services/{name}/domains"),
                    "too_many",
                    "Add up to 32 domains.",
                );
            }
            for (i, d) in s.domains.iter().enumerate() {
                if let Err(e) = DomainName::parse(d, DomainPolicy::HOSTNAME) {
                    p.push(
                        &format!("source/services/{name}/domains/{i}"),
                        crate::error::ValidationFailure::code(&e),
                        e.to_string(),
                    );
                }
            }
        }
        // A compose resource's own runtime fields do not apply: each
        // service brings its own.
        let d = Self::default();
        if self.command.is_some()
            || self.entrypoint.is_some()
            || !self.ports.is_empty()
            || self.health_check.is_some()
            || !self.volumes.is_empty()
            || self.pre_deploy.is_some()
            || self.post_deploy.is_some()
            || self.privileged
            || self.host_network
            || !self.host_mounts.is_empty()
            || self.replicas != d.replicas
        {
            p.push(
                "",
                "compose_spec_fields",
                "Set the command, ports, storage, health checks and number of copies in the Compose file.",
            );
        }
    }

    fn check_volume_kind(&self, p: &mut Problems) {
        let defaults = Self::default();
        let only_defaults = self.command.is_none()
            && self.entrypoint.is_none()
            && self.ports.is_empty()
            && self.health_check.is_none()
            && self.volumes.is_empty()
            && self.files.is_empty()
            && self.pre_deploy.is_none()
            && self.post_deploy.is_none()
            && self.host_mounts.is_empty()
            && !self.privileged
            && !self.host_network
            && self.replicas == defaults.replicas;
        if !only_defaults {
            p.push(
                "",
                "volume_spec",
                "Storage resources only accept labels. To use this storage in an app, set shared: true on the app.",
            );
        }
        for k in self.labels.keys() {
            if let Err(m) = check_label_key(k) {
                p.push(&format!("labels/{k}"), "label_key_invalid", m);
            }
        }
    }

    fn check_ports(&self, p: &mut Problems) {
        let mut seen = BTreeSet::new();
        if self.ports.len() > 32 {
            p.push("ports", "too_many", "Add up to 32 ports.");
        }
        for (i, port) in self.ports.iter().enumerate() {
            check_port(p, &format!("ports/{i}/container_port"), port.container_port);
            if port.protocol != "tcp" && port.protocol != "udp" {
                p.push(
                    &format!("ports/{i}/protocol"),
                    "port_unknown_protocol",
                    "Choose TCP or UDP.",
                );
            }
            if !seen.insert((port.container_port, port.protocol.clone())) {
                p.push(
                    &format!("ports/{i}"),
                    "duplicate",
                    "Remove the duplicate port and protocol.",
                );
            }
            if let Some(Publish { host_port: Some(h) }) = &port.publish {
                if *h < 1024 {
                    p.push(
                        &format!("ports/{i}/publish/host_port"),
                        "host_port_privileged",
                        "Choose a port of 1024 or higher. The web router uses ports 80 and 443.",
                    );
                } else if super::ports::RESERVED_HOST_PORTS.contains(h) {
                    p.push(
                        &format!("ports/{i}/publish/host_port"),
                        "host_port_reserved",
                        format!("Kubeify reserves port {h}. Choose another port."),
                    );
                }
            }
        }
    }

    fn check_volumes(&self, p: &mut Problems) {
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        if self.volumes.len() > 32 {
            p.push("volumes", "too_many", "Add up to 32 storage volumes.");
        }
        for (i, v) in self.volumes.iter().enumerate() {
            if let Err(e) = Slug::parse(&v.name) {
                p.push(
                    &format!("volumes/{i}/name"),
                    crate::error::ValidationFailure::code(&e),
                    e.to_string(),
                );
            }
            if !names.insert((v.name.clone(), v.shared)) {
                p.push(
                    &format!("volumes/{i}/name"),
                    "duplicate",
                    "Remove the duplicate entry.",
                );
            }
            check_container_path(p, &format!("volumes/{i}/path"), &v.path);
            if !paths.insert(v.path.clone()) {
                p.push(
                    &format!("volumes/{i}/path"),
                    "duplicate",
                    "Choose a different path for each item.",
                );
            }
        }
        for f in &self.files {
            if paths.contains(&f.path) {
                p.push(
                    "files",
                    "duplicate",
                    "Choose separate paths for the file and the storage volume.",
                );
            }
        }
    }

    fn check_files(&self, p: &mut Problems) {
        let mut paths = BTreeSet::new();
        if self.files.len() > MAX_FILES {
            p.push("files", "too_many", format!("Add up to {MAX_FILES} files."));
        }
        for (i, f) in self.files.iter().enumerate() {
            check_container_path(p, &format!("files/{i}/path"), &f.path);
            if f.path.ends_with('/') {
                p.push(
                    &format!("files/{i}/path"),
                    "path_is_dir",
                    "Enter a file name.",
                );
            }
            if !paths.insert(f.path.clone()) {
                p.push(
                    &format!("files/{i}/path"),
                    "duplicate",
                    "Remove the duplicate entry.",
                );
            }
            if let Some(m) = f.mode
                && m > 0o777
            {
                p.push(
                    &format!("files/{i}/mode"),
                    "mode_invalid",
                    "Use only file permissions up to 0777 (511).",
                );
            }
            if f.path.starts_with("/run/secrets/") && self.secret_env == SecretEnvMode::File {
                p.push(
                    &format!("files/{i}/path"),
                    "path_reserved",
                    "Choose a folder outside /run/secrets. Kubeify uses it for secret variables.",
                );
            }
        }
    }
}

fn check_git(p: &mut Problems, prefix: &str, url: &str, git_ref: &str) {
    if let Err(e) = GitUrl::parse(url) {
        p.push(&format!("{prefix}/url"), e.code(), e.to_string());
    }
    if let Err(m) = check_git_ref(git_ref) {
        p.push(&format!("{prefix}/ref"), "git_ref_invalid", m);
    }
}

fn check_repository(p: &mut Problems, prefix: &str, r: &Repository) {
    match r {
        Repository::Git { url, git_ref } => check_git(p, prefix, url, git_ref),
        Repository::Github(g) => {
            if !valid_github_repository(&g.repository) {
                p.push(
                    &format!("{prefix}/repository"),
                    "github_repository_invalid",
                    "Enter the GitHub repository as owner/name.",
                );
            }
            if let Err(m) = check_git_ref(&g.git_ref) {
                p.push(&format!("{prefix}/ref"), "git_ref_invalid", m);
            }
            if !g.url.is_empty() {
                match GitUrl::parse(&g.url) {
                    Ok(u) if u.transport == super::build::GitTransport::Https => {}
                    Ok(_) => p.push(
                        &format!("{prefix}/url"),
                        "git_url_invalid",
                        "Use an https:// address for the GitHub repository.",
                    ),
                    Err(e) => p.push(&format!("{prefix}/url"), e.code(), e.to_string()),
                }
            }
        }
    }
}

fn check_dockerfile_fields(
    p: &mut Problems,
    dockerfile: &str,
    context: &str,
    args: &BTreeMap<String, String>,
    target: Option<&str>,
) {
    if let Err(m) = check_repo_path(dockerfile) {
        p.push("source/dockerfile", "repo_path_invalid", m);
    }
    if let Err(m) = check_repo_path(context) {
        p.push("source/context", "repo_path_invalid", m);
    }
    if args.len() > 128 {
        p.push(
            "source/build_args",
            "too_many",
            "Add up to 128 build settings.",
        );
    }
    for (k, v) in args {
        if !valid_arg_name(k) {
            p.push(
                &format!("source/build_args/{k}"),
                "build_arg_invalid",
                "Use letters, numbers and underscores. Don’t start with a number.",
            );
        }
        if v.len() > 8192 || v.contains('\0') {
            p.push(
                &format!("source/build_args/{k}"),
                "build_arg_invalid",
                "Use up to 8192 bytes without null characters.",
            );
        }
    }
    if let Some(t) = target
        && !valid_target(t)
    {
        p.push(
            "source/target",
            "build_target_invalid",
            "Enter a build stage using letters, numbers, underscores, dots or hyphens.",
        );
    }
}

/// Most bytes of a Railpack build or start command.
pub const MAX_COMMAND_BYTES: usize = 4096;

fn check_builder_fields(
    p: &mut Problems,
    builder: Builder,
    build_command: Option<&str>,
    start_command: Option<&str>,
    target: Option<&str>,
) {
    for (field, cmd) in [
        ("source/build_command", build_command),
        ("source/start_command", start_command),
    ] {
        let Some(c) = cmd else { continue };
        if !builder.may_use_railpack() {
            p.push(
                field,
                "railpack_only",
                "Choose Automatic or Railpack to set build and start commands. A Dockerfile sets its own commands.",
            );
        }
        if c.trim().is_empty() {
            p.push(
                field,
                "command_empty",
                "Enter a command or leave it out to use the detected command.",
            );
        } else if c.len() > MAX_COMMAND_BYTES {
            p.push(
                field,
                "command_too_long",
                format!("Use up to {MAX_COMMAND_BYTES} bytes."),
            );
        } else if c.chars().any(|ch| ch.is_control() && ch != '\t') {
            p.push(
                field,
                "command_invalid",
                "Enter one line without control characters.",
            );
        }
    }
    if builder == Builder::Railpack && target.is_some() {
        p.push(
            "source/target",
            "dockerfile_only",
            "Only Dockerfile builds use a build stage.",
        );
    }
}

fn check_health(p: &mut Problems, h: &HealthCheck) {
    match &h.probe {
        Probe::Http { port, path } => {
            check_port(p, "health_check/probe/port", *port);
            if !path.starts_with('/')
                || path.len() > 2048
                || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
            {
                p.push(
                    "health_check/probe/path",
                    "path_invalid",
                    "Enter a web path starting with / and without spaces.",
                );
            }
        }
        Probe::Tcp { port } => check_port(p, "health_check/probe/port", *port),
        Probe::Command { command } => {
            check_args(p, "health_check/probe/command", command, false);
        }
    }
    if !(1..=300).contains(&h.interval_seconds) {
        p.push(
            "health_check/interval_seconds",
            "out_of_range",
            "Enter a time from 1 to 300 seconds.",
        );
    }
    if !(1..=60).contains(&h.timeout_seconds) {
        p.push(
            "health_check/timeout_seconds",
            "out_of_range",
            "Choose a timeout of 1 to 60 seconds.",
        );
    }
    if !(1..=20).contains(&h.retries) {
        p.push(
            "health_check/retries",
            "out_of_range",
            "Choose 1 to 20 retries.",
        );
    }
    if h.start_period_seconds > 600 {
        p.push(
            "health_check/start_period_seconds",
            "out_of_range",
            "Enter a time from 0 to 600 seconds.",
        );
    }
}

/// Validates a variable name supplied by a user (reserved prefix refused).
pub fn check_env_name(name: &str) -> Result<EnvVarName, crate::validate::EnvVarNameError> {
    EnvVarName::parse_user(name)
}

/// Resource slugs that cannot be used because they are variable reference
/// namespaces (`${{ environment.X }}`, `${{ shared.g.X }}`).
pub const RESERVED_RESOURCE_SLUGS: &[&str] = &["environment", "shared", "self"];

#[cfg(test)]
mod tests {
    use super::*;

    fn app(json: serde_json::Value) -> ResourceSpec {
        serde_json::from_value(json).unwrap()
    }

    fn codes(errs: &[FieldError]) -> Vec<(String, String)> {
        errs.iter()
            .map(|e| (e.field.clone(), e.code.clone()))
            .collect()
    }

    #[test]
    fn minimal_app_is_valid_with_defaults() {
        let s = app(serde_json::json!({"source": {"type": "image", "image": "nginx:alpine"}}));
        assert!(s.validate(ResourceKind::App, "spec").is_empty());
        assert_eq!(s.replicas, 1);
        assert_eq!(s.keep_images, 5);
        assert_eq!(s.restart, RestartPolicy::UnlessStopped);
        assert_eq!(s.image(), Some("nginx:alpine"));
    }

    #[test]
    fn github_repositories() {
        assert!(valid_github_repository("octo-cat/hello.world_1"));
        for bad in [
            "", "a", "/b", "a/", "-a/b", "a/b/c", "a/..", "a b/c", "a/b c",
        ] {
            assert!(!valid_github_repository(bad), "{bad}");
        }
        let spec: ResourceSpec = serde_json::from_value(serde_json::json!({"source": {
            "type": "dockerfile", "repository": {"type": "github",
            "installation_id": "01890000-0000-7000-8000-000000000000", "repository": "a/b"}}}))
        .unwrap();
        let src = spec.source.as_ref().unwrap();
        let g = src.github().unwrap();
        assert!(g.auto_deploy);
        assert_eq!(g.git_ref, "main");
        // No clone URL yet: nothing to fetch.
        assert!(src.git().is_none() && src.dockerfile_build().is_none());
        assert!(spec.validate(ResourceKind::App, "spec").is_empty());
        let mut filled = spec.clone();
        filled.source.as_mut().unwrap().github_mut().unwrap().url =
            "https://github.com/a/b.git".into();
        let src = filled.source.as_ref().unwrap();
        assert_eq!(src.git(), Some(("https://github.com/a/b.git", "main")));
        assert_eq!(src.dockerfile_build().unwrap().dockerfile, "Dockerfile");
        assert!(filled.validate(ResourceKind::App, "spec").is_empty());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let r: Result<ResourceSpec, _> = serde_json::from_value(serde_json::json!({"replica": 2}));
        assert!(r.is_err());
    }

    #[test]
    fn field_validation_table() {
        let cases: Vec<(serde_json::Value, &str, &str)> = vec![
            (serde_json::json!({}), "spec/source", "required"),
            (
                serde_json::json!({"source": {"type": "image", "image": "Bad Image"}}),
                "spec/source/image",
                "",
            ),
            (
                serde_json::json!({"source": {"type": "dockerfile", "repository": {"type": "github",
                    "installation_id": "01890000-0000-7000-8000-000000000000", "repository": "a b"}}}),
                "spec/source/repository/repository",
                "github_repository_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "dockerfile", "repository": {"type": "github",
                    "installation_id": "01890000-0000-7000-8000-000000000000", "repository": "a/b",
                    "url": "git@github.com:a/b.git"}}}),
                "spec/source/repository/url",
                "git_url_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "git", "url": "http://example.com/r.git"}}),
                "spec/source/url",
                "git_url_transport",
            ),
            (
                serde_json::json!({"source": {"type": "git", "url": "git@example.com:a/b.git", "ref": "a..b"}}),
                "spec/source/ref",
                "git_ref_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "dockerfile", "repository": {"type": "git", "url": "git@h.example:a/b"}, "dockerfile": "../Dockerfile"}}),
                "spec/source/dockerfile",
                "repo_path_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "git", "url": "git@h.example:a/b", "build_args": {"1X": "y"}}}),
                "spec/source/build_args/1X",
                "build_arg_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "git", "url": "git@h.example:a/b", "target": "-x"}}),
                "spec/source/target",
                "build_target_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "git", "url": "git@h.example:a/b"}, "build": {"timeout_seconds": 5}}),
                "spec/build/timeout_seconds",
                "out_of_range",
            ),
            (
                serde_json::json!({"source": {"type": "compose"}}),
                "spec/source/inline",
                "required",
            ),
            (
                serde_json::json!({"source": {"type": "compose", "inline": "services: {}", "repository": {"type": "git", "url": "git@h.example:a/b"}}}),
                "spec/source/inline",
                "compose_source_ambiguous",
            ),
            (
                serde_json::json!({"source": {"type": "compose", "inline": "services: {}"}, "ports": [{"container_port": 80}]}),
                "spec",
                "compose_spec_fields",
            ),
            (
                serde_json::json!({"source": {"type": "compose", "inline": "x", "services": {"web": {"domains": ["not a domain"]}}}}),
                "spec/source/services/web/domains/0",
                "",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "replicas": 51}),
                "spec/replicas",
                "replicas_out_of_range",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "ports": [{"container_port": 0}]}),
                "spec/ports/0/container_port",
                "port_out_of_range",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "ports": [{"container_port": 80, "protocol": "sctp"}]}),
                "spec/ports/0/protocol",
                "port_unknown_protocol",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "ports": [{"container_port": 80}, {"container_port": 80}]}),
                "spec/ports/1",
                "duplicate",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "ports": [{"container_port": 80, "publish": {"host_port": 443}}]}),
                "spec/ports/0/publish/host_port",
                "host_port_privileged",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "ports": [{"container_port": 80, "publish": {"host_port": 8443}}]}),
                "spec/ports/0/publish/host_port",
                "host_port_reserved",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "limits": {"memory_mb": 1}}),
                "spec/limits/memory_mb",
                "memory_out_of_range",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "volumes": [{"name": "data", "path": "relative"}]}),
                "spec/volumes/0/path",
                "path_not_absolute",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "volumes": [{"name": "data", "path": "/proc/x"}]}),
                "spec/volumes/0/path",
                "path_forbidden",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "volumes": [{"name": "data", "path": "//sys/x"}]}),
                "spec/volumes/0/path",
                "path_forbidden",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "files": [{"path": "/./dev/x"}]}),
                "spec/files/0/path",
                "path_forbidden",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "volumes": [{"name": "data", "path": "/proc/"}]}),
                "spec/volumes/0/path",
                "path_forbidden",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "volumes": [{"name": "data", "path": "//./"}]}),
                "spec/volumes/0/path",
                "path_root",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "files": [{"path": "/a/../b"}]}),
                "spec/files/0/path",
                "path_parent",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "labels": {"kubeify.x": "1"}}),
                "spec/labels/kubeify.x",
                "label_key_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "health_check": {"probe": {"type": "http", "port": 80, "path": "no-slash"}}}),
                "spec/health_check/probe/path",
                "path_invalid",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "health_check": {"probe": {"type": "tcp", "port": 80}, "retries": 0}}),
                "spec/health_check/retries",
                "out_of_range",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "pre_deploy": {"command": []}}),
                "spec/pre_deploy/command",
                "command_empty",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "keep_images": 0}),
                "spec/keep_images",
                "out_of_range",
            ),
            (
                serde_json::json!({"source": {"type": "image", "image": "nginx"}, "host_network": true, "replicas": 2}),
                "spec/replicas",
                "replicas_with_host_network",
            ),
        ];
        for (json, field, code) in cases {
            let s = app(json.clone());
            let errs = codes(&s.validate(ResourceKind::App, "spec"));
            assert!(
                errs.iter()
                    .any(|(f, c)| f == field && (code.is_empty() || c == code)),
                "{json}: expected {field} {code}, got {errs:?}"
            );
        }
    }

    #[test]
    fn volume_kind_takes_no_workload_fields() {
        let ok = app(serde_json::json!({"labels": {"tier": "data"}}));
        assert!(ok.validate(ResourceKind::Volume, "spec").is_empty());
        let bad = app(serde_json::json!({"source": {"type": "image", "image": "nginx"}}));
        assert!(!bad.validate(ResourceKind::Volume, "spec").is_empty());
        let bad = app(serde_json::json!({"ports": [{"container_port": 80}]}));
        assert!(!bad.validate(ResourceKind::Volume, "spec").is_empty());
    }

    #[test]
    fn helpers() {
        let s = app(serde_json::json!({
            "source": {"type": "image", "image": "nginx"},
            "ports": [{"container_port": 80, "publish": {}}, {"container_port": 53, "protocol": "udp"}],
            "limits": {"memory_mb": 64}, "replicas": 3,
            "files": [{"path": "/a", "secret": true}, {"path": "/b"}]
        }));
        assert_eq!(s.published(), vec![(80, "tcp", None)]);
        assert_eq!(s.reserved_memory_bytes(), 3 * 64 * 1024 * 1024);
        assert_eq!(s.files[0].effective_mode(), 0o400);
        assert_eq!(s.files[1].effective_mode(), 0o444);
        assert!(!Source::Image { image: "x".into() }.needs_build());
        let g = app(serde_json::json!({"source": {"type": "git", "url": "git@h.example:a/b.git"}}));
        assert!(g.validate(ResourceKind::App, "spec").is_empty());
        let src = g.source.unwrap();
        assert!(src.needs_build());
        assert_eq!(src.git(), Some(("git@h.example:a/b.git", "main")));
        let b = src.dockerfile_build().unwrap();
        assert_eq!((b.dockerfile, b.context), ("Dockerfile", "."));
        let d = app(serde_json::json!({"source": {"type": "dockerfile",
            "repository": {"type": "git", "url": "https://git.example.com/a/b.git", "ref": "v1"},
            "dockerfile": "docker/Dockerfile", "context": "app", "build_args": {"A": "1"}, "target": "prod"},
            "build": {"platforms": ["linux/amd64", "linux/arm64"], "allow_app_server": true}}));
        assert!(d.validate(ResourceKind::App, "spec").is_empty());
        assert_eq!(
            d.source.as_ref().unwrap().git(),
            Some(("https://git.example.com/a/b.git", "v1"))
        );
        let c = app(
            serde_json::json!({"source": {"type": "compose", "inline": "services: {}",
            "services": {"web": {"domains": ["app.example.com"]}}}}),
        );
        assert!(c.validate(ResourceKind::App, "spec").is_empty());
        assert_eq!(ResourceKind::parse("cron"), Some(ResourceKind::Cron));
        assert!(!ResourceKind::Cron.is_available());
    }

    #[test]
    fn builder_defaults_and_round_trip() {
        // Stored specs without a builder keep building with their Dockerfile
        // and serialize byte-for-byte as before (no config-hash drift).
        let legacy = serde_json::json!({"type": "dockerfile",
            "repository": {"type": "git", "url": "https://h.example/a/b.git", "ref": "main"},
            "dockerfile": "Dockerfile", "context": ".", "build_args": {}, "target": null});
        let src: Source = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(src.dockerfile_build().unwrap().builder, Builder::Dockerfile);
        assert_eq!(serde_json::to_value(&src).unwrap(), legacy);
        let git: Source = serde_json::from_value(serde_json::json!({"type": "git",
            "url": "https://h.example/a/b.git", "builder": "auto", "start_command": "npm start"}))
        .unwrap();
        let b = git.dockerfile_build().unwrap();
        assert_eq!(b.builder, Builder::Auto);
        assert_eq!(b.start_command, Some("npm start"));
        assert_eq!(b.build_command, None);
        let v = serde_json::to_value(&git).unwrap();
        assert_eq!(v["builder"], "auto");
        assert!(v.get("build_command").is_none());
        let gh: Source = serde_json::from_value(serde_json::json!({"type": "dockerfile",
            "repository": {"type": "github", "installation_id": uuid::Uuid::nil(), "repository": "a/b",
                           "url": "https://github.com/a/b.git"},
            "builder": "railpack", "build_command": "make"}))
        .unwrap();
        assert_eq!(gh.dockerfile_build().unwrap().builder, Builder::Railpack);
        assert!(
            serde_json::from_value::<Source>(serde_json::json!({"type": "git",
                "url": "https://h.example/a/b.git", "builder": "nixpacks"}))
            .is_err()
        );
    }

    #[test]
    fn builder_fields_are_validated() {
        let check = |src: serde_json::Value| {
            codes(&app(serde_json::json!({"source": src})).validate(ResourceKind::App, "spec"))
        };
        let url = "https://h.example/a/b.git";
        assert!(
            check(
                serde_json::json!({"type": "git", "url": url, "builder": "railpack",
            "build_command": "npm run build", "start_command": "node server.js"})
            )
            .is_empty()
        );
        assert!(
            check(
                serde_json::json!({"type": "git", "url": url, "builder": "auto",
            "target": "prod", "start_command": "node server.js"})
            )
            .is_empty()
        );
        assert_eq!(
            check(serde_json::json!({"type": "git", "url": url, "start_command": "node x"})),
            [(
                "spec/source/start_command".to_owned(),
                "railpack_only".to_owned()
            )]
        );
        assert_eq!(
            check(
                serde_json::json!({"type": "dockerfile", "builder": "dockerfile",
                "repository": {"type": "git", "url": url}, "build_command": "make"})
            ),
            [(
                "spec/source/build_command".to_owned(),
                "railpack_only".to_owned()
            )]
        );
        assert_eq!(
            check(
                serde_json::json!({"type": "git", "url": url, "builder": "railpack", "target": "prod"})
            ),
            [(
                "spec/source/target".to_owned(),
                "dockerfile_only".to_owned()
            )]
        );
        assert_eq!(
            check(
                serde_json::json!({"type": "git", "url": url, "builder": "auto", "build_command": "  "})
            ),
            [(
                "spec/source/build_command".to_owned(),
                "command_empty".to_owned()
            )]
        );
        assert_eq!(
            check(
                serde_json::json!({"type": "git", "url": url, "builder": "auto", "start_command": "a\nb"})
            ),
            [(
                "spec/source/start_command".to_owned(),
                "command_invalid".to_owned()
            )]
        );
        assert_eq!(
            check(
                serde_json::json!({"type": "git", "url": url, "builder": "auto",
                "start_command": "x".repeat(MAX_COMMAND_BYTES + 1)})
            ),
            [(
                "spec/source/start_command".to_owned(),
                "command_too_long".to_owned()
            )]
        );
    }

    #[test]
    fn railpack_resources_get_a_default_port() {
        let url = "https://h.example/a/b.git";
        let mut auto =
            app(serde_json::json!({"source": {"type": "git", "url": url, "builder": "auto"}}));
        assert!(auto.add_default_railpack_port(ResourceKind::App));
        assert_eq!(auto.ports.len(), 1);
        assert_eq!(auto.ports[0].container_port, 8080);
        assert_eq!(auto.ports[0].protocol, "tcp");
        assert!(auto.ports[0].publish.is_none());
        assert!(auto.ports[0].defaulted);
        // Stored with the marker; a typed port never carries it.
        let v = serde_json::to_value(&auto.ports).unwrap();
        assert_eq!(v[0]["defaulted"], true);
        // Once is enough; typed ports are kept.
        assert!(!auto.add_default_railpack_port(ResourceKind::App));
        let mut typed = app(
            serde_json::json!({"source": {"type": "dockerfile", "builder": "railpack",
            "repository": {"type": "git", "url": url}}, "ports": [{"container_port": 3000}]}),
        );
        assert!(!typed.add_default_railpack_port(ResourceKind::App));
        assert_eq!(typed.ports[0].container_port, 3000);
        // Dockerfile builds, images and volumes are left alone.
        let mut docker = app(serde_json::json!({"source": {"type": "git", "url": url}}));
        assert!(!docker.add_default_railpack_port(ResourceKind::App));
        let mut image = app(serde_json::json!({"source": {"type": "image", "image": "nginx"}}));
        assert!(!image.add_default_railpack_port(ResourceKind::App));
        assert!(image.ports.is_empty());
        assert_eq!(auto.builder(), Some(Builder::Auto));
        assert_eq!(image.builder(), None);
        assert!(
            serde_json::to_value(&typed.ports).unwrap()[0]
                .get("defaulted")
                .is_none()
        );
    }

    #[test]
    fn defaulted_ports_are_settled_on_create_and_update() {
        let url = "https://h.example/a/b.git";
        // Create: a client cannot mark its own port defaulted.
        let mut created = app(
            serde_json::json!({"source": {"type": "git", "url": url, "builder": "auto"},
            "ports": [{"container_port": 3000, "defaulted": true}]}),
        );
        assert!(!created.settle_ports(None, ResourceKind::App));
        assert!(!created.ports[0].defaulted);
        // Create without ports: the default one.
        let mut stored =
            app(serde_json::json!({"source": {"type": "git", "url": url, "builder": "auto"}}));
        assert!(stored.settle_ports(None, ResourceKind::App));
        assert!(stored.ports[0].defaulted);
        // Update sending back what it read: the marker stays.
        let mut same = stored.clone();
        same.ports[0].defaulted = false;
        assert!(!same.settle_ports(Some(&stored), ResourceKind::App));
        assert!(same.ports[0].defaulted);
        // Update changing the port, or publishing it: the user's now.
        let mut edited = stored.clone();
        edited.ports[0].container_port = 3000;
        edited.settle_ports(Some(&stored), ResourceKind::App);
        assert!(!edited.ports[0].defaulted);
        let mut published = stored.clone();
        published.ports[0].publish = Some(Publish { host_port: None });
        published.settle_ports(Some(&stored), ResourceKind::App);
        assert!(!published.ports[0].defaulted);
        // A portless Dockerfile app switched to auto gets the default.
        let docker = app(serde_json::json!({"source": {"type": "git", "url": url}}));
        let mut switched =
            app(serde_json::json!({"source": {"type": "git", "url": url, "builder": "railpack"}}));
        assert!(switched.settle_ports(Some(&docker), ResourceKind::App));
        assert_eq!(switched.ports[0].container_port, 8080);
        assert!(switched.ports[0].defaulted);
        // Removing every port of an auto app brings the default back.
        let mut cleared = stored.clone();
        cleared.ports.clear();
        assert!(cleared.settle_ports(Some(&stored), ResourceKind::App));
    }

    #[test]
    fn defaulted_ports_follow_the_resolved_builder() {
        use super::super::railpack::Resolved;
        let url = "https://h.example/a/b.git";
        let mut s =
            app(serde_json::json!({"source": {"type": "git", "url": url, "builder": "auto"}}));
        s.add_default_railpack_port(ResourceKind::App);
        // A Dockerfile exposing 3000.
        assert_eq!(
            s.reconcile_default_port(Resolved::Dockerfile, Some(3000)),
            Some((8080, 3000))
        );
        assert_eq!(s.ports[0].container_port, 3000);
        assert!(s.ports[0].defaulted, "still Kubeify's choice");
        // Exposing nothing: unchanged.
        assert_eq!(s.reconcile_default_port(Resolved::Dockerfile, None), None);
        // Back to Railpack (the Dockerfile was removed): 8080.
        assert_eq!(
            s.reconcile_default_port(Resolved::Railpack, None),
            Some((3000, 8080))
        );
        assert_eq!(s.reconcile_default_port(Resolved::Railpack, None), None);
        // Ports the user set are never touched.
        let mut typed = app(
            serde_json::json!({"source": {"type": "git", "url": url, "builder": "auto"},
            "ports": [{"container_port": 5000}]}),
        );
        typed.settle_ports(None, ResourceKind::App);
        assert_eq!(
            typed.reconcile_default_port(Resolved::Dockerfile, Some(3000)),
            None
        );
        assert_eq!(typed.reconcile_default_port(Resolved::Railpack, None), None);
        assert_eq!(typed.ports[0].container_port, 5000);
    }

    #[test]
    fn railpack_builds_one_platform() {
        let url = "https://h.example/a/b.git";
        let check = |builder: &str, platforms: serde_json::Value| -> Vec<String> {
            app(
                serde_json::json!({"source": {"type": "git", "url": url, "builder": builder},
                "build": {"platforms": platforms}}),
            )
            .validate(ResourceKind::App, "spec")
            .into_iter()
            .map(|e| format!("{} {}", e.field, e.code))
            .collect()
        };
        let two = serde_json::json!(["linux/amd64", "linux/arm64"]);
        // Each natively on its own server (n86).
        assert!(check("railpack", two.clone()).is_empty());
        assert_eq!(
            check("railpack", serde_json::json!(["linux/amd64", "linux/386"])),
            ["spec/build/platforms railpack_single_platform"]
        );
        assert!(check("railpack", serde_json::json!(["linux/arm64"])).is_empty());
        // auto may build the Dockerfile; the build decides (and says so).
        assert!(check("auto", two.clone()).is_empty());
        assert!(check("dockerfile", two).is_empty());
    }
}
