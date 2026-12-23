//! Builds (Phase 3): Git fetches and BuildKit builds on a build server.
//!
//! ```text
//!  kubeify-buildkitd-<org>  one BuildKit daemon per org (privileged,
//!                           Kubeify-managed, pinned image), started on the
//!                           org's first build, stopped when idle; untrusted
//!                           builds (pull requests from forks) run on the
//!                           org's separate `…-<org>-untrusted` daemon with
//!                           its own state, socket and network; a build of
//!                           an uploaded context (`kubeify build`, n88) on
//!                           a daemon of its own (`…-<org>-u<build>`, its
//!                           own state and socket, on the org's firewalled
//!                           untrusted build network), removed with its
//!                           state when the build ends
//!    state volume      the org's layer cache and `RUN --mount=type=cache`
//!                      store (garbage-collected to a size; least recently
//!                      used orgs' state is dropped beyond a count)
//!    socket volume     /run/buildkit/buildkitd.sock (never a TCP port: RUN
//!                      steps share the daemon's network and must not reach it)
//!  kubeify-build-<id>  one container per build (same image: git, ssh, buildctl)
//!    /workspace        scratch volume: the checkout at the pinned commit
//!    /cache            this resource's cache volume only (per branch inside;
//!                      LRU, size-capped)
//!    /run/kubeify      tmpfs (0700): deploy key, known_hosts, HTTPS token,
//!                      registry credentials, BuildKit secrets — written
//!                      through `docker exec` stdin, never in argv/env
//! ```
//!
//! The build context and Dockerfile directory are resolved inside the build
//! container (`realpath`) and must stay under `/workspace`: a repository
//! that commits `ctx -> /cache` or `ctx -> /run/kubeify` is refused
//! (`build_context_outside`), and only the resolved paths reach BuildKit.
//!
//! Host keys: with recorded keys the fetch uses them with strict checking;
//! without (first use) the agent scans the host, uses exactly those keys
//! for the fetch and returns them to be recorded by the control plane.
//!
//! Cancellation (and timeouts) remove the build container, which ends the
//! BuildKit session and so the build. Output is scrubbed of every secret
//! value before it leaves the agent.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, HostConfig, HostConfigLogConfig, Mount, MountTmpfsOptions, MountTypeEnum,
    RestartPolicy, RestartPolicyNameEnum,
};
use futures::StreamExt;
use kubeify_core::deploy::build::{GitTransport, GitUrl, HostKey, Scrubber, valid_registry_path};
use kubeify_core::deploy::naming;
use kubeify_core::deploy::railpack::Resolved;
use kubeify_core::deploy::spec::Builder as SourceBuilder;
use kubeify_proto::agent::v1 as pb;
use sha2::Digest as _;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::{Report, Runtime, RuntimeError, docker_status, list_managed, stage, summary_name};

#[path = "build_railpack.rs"]
mod railpack;

// Build insights and the shared build cache (decision n87).
#[path = "build_insights.rs"]
mod insights;

/// The BuildKit socket inside the daemon and build containers.
const SOCKET_DIR: &str = "/run/buildkit";
/// A daemon with no build for this long is stopped (its state is kept).
pub const BUILDER_IDLE_STOP: Duration = Duration::from_secs(15 * 60);
/// Most org builders whose state is kept on a build server; beyond it the
/// least recently used org's daemon and state are removed.
pub const MAX_ORG_BUILDERS: usize = 8;
/// How often the agent checks for idle builders.
pub const BUILDER_SWEEP_EVERY: Duration = Duration::from_secs(5 * 60);
/// File (agent state directory) recording when each org's builder was
/// last used.
const BUILDERS_FILE: &str = "builders.json";
/// Where secrets live inside a build container (tmpfs).
const SECRETS_DIR: &str = "/run/kubeify";
/// Most bytes of a file read from a repository.
const MAX_FILE: usize = 512 * 1024;

/// Output of a command run in a build container.
#[derive(Debug, Default)]
struct Ran {
    code: i64,
    stdout: String,
    stderr: String,
}

/// What an exec reads on its standard input.
pub(super) enum Stdin {
    /// Bytes in memory.
    Bytes(Vec<u8>),
    /// A file streamed in pieces (never held whole); its SHA-256 (hex)
    /// must still be `sha256` or the run fails.
    File {
        /// The file.
        path: std::path::PathBuf,
        /// Its expected SHA-256, lowercase hex.
        sha256: String,
    },
    /// Pieces produced while the exec runs (an uploaded build context,
    /// n88); the end of the channel ends the input.
    Stream(tokio::sync::mpsc::Receiver<bytes::Bytes>),
}

/// Copies `from` to `to` in pieces, returning the SHA-256 (hex) of what
/// was copied.
pub(super) async fn copy_hashed(
    from: &mut (impl tokio::io::AsyncRead + Unpin),
    to: &mut (impl tokio::io::AsyncWrite + Unpin + ?Sized),
) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt as _;
    let mut hash = sha2::Sha256::new();
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        to.write_all(&buf[..n]).await?;
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Longest output kept without a line break: longer output is shown in
/// pieces of about this size.
pub const MAX_PARTIAL_LINE: usize = 16 * 1024;
/// How often a line ended by a bare `\r` (a progress bar redrawing itself:
/// pip, curl, apt) is shown; the redraws in between are dropped. The last
/// state, ended by `\n`, is always shown.
pub const CR_LINE_EVERY: Duration = Duration::from_secs(1);

/// Splits one output stream into scrubbed lines: on `\n`, `\r\n` and bare
/// `\r` (throttled, see [`CR_LINE_EVERY`]), and in pieces of
/// [`MAX_PARTIAL_LINE`] when no break comes. Bytes are looked at once
/// (no rescans of the pending line) and decoded per line, so a character
/// split between chunks stays whole.
struct OutputLines<'s> {
    scrub: &'s Scrubber,
    buf: Vec<u8>,
    /// A line ended by `\r`, until the next byte shows whether `\n`
    /// follows.
    cr: Option<Vec<u8>>,
    cr_shown: Option<std::time::Instant>,
}

impl<'s> OutputLines<'s> {
    fn new(scrub: &'s Scrubber) -> Self {
        Self {
            scrub,
            buf: Vec::new(),
            cr: None,
            cr_shown: None,
        }
    }

    /// Feeds output; `emit(line, terminated)` gets each complete line.
    fn push(&mut self, mut bytes: &[u8], emit: &mut dyn FnMut(&str, bool)) {
        while !bytes.is_empty() {
            if let Some(line) = self.cr.take() {
                if bytes[0] == b'\n' {
                    self.emit(&line, emit);
                    bytes = &bytes[1..];
                    continue;
                }
                // Redrawn: shown at most every CR_LINE_EVERY.
                if self.cr_shown.is_none_or(|t| t.elapsed() >= CR_LINE_EVERY) {
                    self.cr_shown = Some(std::time::Instant::now());
                    self.emit(&line, emit);
                }
            }
            match bytes.iter().position(|b| matches!(b, b'\n' | b'\r')) {
                Some(i) => {
                    self.buf.extend_from_slice(&bytes[..i]);
                    let line = std::mem::take(&mut self.buf);
                    if bytes[i] == b'\n' {
                        self.emit(&line, emit);
                    } else {
                        self.cr = Some(line);
                    }
                    bytes = &bytes[i + 1..];
                }
                None => {
                    self.buf.extend_from_slice(bytes);
                    bytes = &[];
                    self.cut(emit);
                }
            }
        }
    }

    fn emit(&self, line: &[u8], emit: &mut dyn FnMut(&str, bool)) {
        let text = String::from_utf8_lossy(line);
        emit(&self.scrub.scrub_cow(&text), true);
    }

    /// Shows the pending output in pieces while it is too long. The last
    /// `max_len - 1` bytes of each scrubbed piece stay pending: a secret
    /// that starts there may continue in output not read yet.
    fn cut(&mut self, emit: &mut dyn FnMut(&str, bool)) {
        let keep = self.scrub.max_len().saturating_sub(1);
        while self.buf.len() >= MAX_PARTIAL_LINE {
            // A character split at the end stays pending as bytes.
            let incomplete = match std::str::from_utf8(&self.buf) {
                Err(e) if e.error_len().is_none() => self.buf.len() - e.valid_up_to(),
                _ => 0,
            };
            let split = self.buf.len() - incomplete;
            let text = String::from_utf8_lossy(&self.buf[..split]);
            let text = self.scrub.scrub_cow(&text);
            if text.len() <= keep {
                // (Only a secret longer than the limit gets here.)
                return;
            }
            let mut at = text.len() - keep;
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            emit(&text[..at], true);
            let mut rest = text[at..].as_bytes().to_vec();
            rest.extend_from_slice(&self.buf[split..]);
            self.buf = rest;
        }
    }

    /// The output ended: what is pending is the last line (unterminated).
    fn finish(self, emit: &mut dyn FnMut(&str, bool)) {
        if let Some(line) = &self.cr {
            self.emit(line, emit);
        }
        if !self.buf.is_empty() {
            let text = String::from_utf8_lossy(&self.buf);
            emit(&self.scrub.scrub_cow(&text), false);
        }
    }
}

fn cancelled() -> RuntimeError {
    RuntimeError::new("cancelled", "cancelled")
}

#[expect(
    clippy::too_many_arguments,
    reason = "one exec primitive: container, command, environment, input, cancellation, scrubbing, output"
)]
/// Runs `cmd` in `container`, feeding `stdin`, calling `on_line` for every
/// output line (already scrubbed) and capturing up to 1 MiB of each
/// stream.
async fn run(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    env: Vec<String>,
    stdin: Option<Stdin>,
    cancel: &CancellationToken,
    scrub: &Scrubber,
    on_line: &mut (dyn FnMut(pb::log_chunk::Stream, &str) + Send),
) -> Result<Ran, RuntimeError> {
    let created = docker
        .create_exec(
            container,
            bollard::models::ExecConfig {
                cmd: Some(cmd),
                env: Some(env),
                attach_stdin: Some(stdin.is_some()),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| RuntimeError::docker("build_failed", "exec in the build container", &e))?;
    let started = docker
        .start_exec(
            &created.id,
            Some(bollard::exec::StartExecOptions {
                detach: false,
                tty: false,
                output_capacity: Some(64 * 1024),
            }),
        )
        .await
        .map_err(|e| RuntimeError::docker("build_failed", "exec in the build container", &e))?;
    let mut ran = Ran::default();
    if let bollard::exec::StartExecResults::Attached {
        mut output,
        mut input,
    } = started
    {
        if let Some(stdin) = stdin {
            let writing = |e: std::io::Error| {
                RuntimeError::new(
                    "build_failed",
                    format!("writing to the build container: {e}"),
                )
            };
            match stdin {
                Stdin::Bytes(data) => input.write_all(&data).await.map_err(writing)?,
                Stdin::File { path, sha256 } => {
                    let mut f = tokio::fs::File::open(&path).await.map_err(writing)?;
                    let got = tokio::select! {
                        () = cancel.cancelled() => return Err(cancelled()),
                        r = copy_hashed(&mut f, &mut input) => r.map_err(writing)?,
                    };
                    if got != sha256 {
                        return Err(RuntimeError::new(
                            "build_failed",
                            format!("{} changed while it was copied", path.display()),
                        ));
                    }
                }
                Stdin::Stream(mut rx) => loop {
                    let next = tokio::select! {
                        () = cancel.cancelled() => return Err(cancelled()),
                        n = rx.recv() => n,
                    };
                    match next {
                        Some(b) => input.write_all(&b).await.map_err(writing)?,
                        None => break,
                    }
                },
            }
            let _ = input.shutdown().await;
        }
        drop(input);
        let mut lines = [OutputLines::new(scrub), OutputLines::new(scrub)];
        let mut deliver = |is_err: bool, line: &str, terminated: bool| {
            let (stream, cap) = if is_err {
                (pb::log_chunk::Stream::Stderr, &mut ran.stderr)
            } else {
                (pb::log_chunk::Stream::Stdout, &mut ran.stdout)
            };
            if !terminated {
                cap.push_str(line);
            } else if cap.len() < 1024 * 1024 {
                cap.push_str(line);
                cap.push('\n');
            }
            on_line(stream, line);
        };
        loop {
            let item = tokio::select! {
                () = cancel.cancelled() => return Err(cancelled()),
                i = output.next() => i,
            };
            let Some(item) = item else { break };
            let Ok(chunk) = item else { break };
            let (is_err, bytes) = match chunk {
                bollard::container::LogOutput::StdErr { message } => (true, message),
                bollard::container::LogOutput::StdOut { message }
                | bollard::container::LogOutput::Console { message } => (false, message),
                bollard::container::LogOutput::StdIn { .. } => continue,
            };
            lines[usize::from(is_err)].push(&bytes, &mut |l, t| deliver(is_err, l, t));
        }
        let [out, err] = lines;
        out.finish(&mut |l, t| deliver(false, l, t));
        err.finish(&mut |l, t| deliver(true, l, t));
    }
    let inspect = docker
        .inspect_exec(&created.id)
        .await
        .map_err(|e| RuntimeError::docker("build_failed", "exec in the build container", &e))?;
    ran.code = inspect.exit_code.unwrap_or(-1);
    Ok(ran)
}

/// Runs a command in a build workspace with `stdin`: its exit code and
/// standard error (n88: unpacking an uploaded context).
pub(super) async fn run_in(
    docker: &Docker,
    ws: &Workspace,
    cmd: Vec<String>,
    stdin: Option<Stdin>,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Result<(i64, String), RuntimeError> {
    let r = run(
        docker,
        &ws.container,
        cmd,
        Vec::new(),
        stdin,
        cancel,
        scrub,
        &mut |_, _| {},
    )
    .await?;
    Ok((r.code, r.stderr))
}

/// Runs a command whose output only matters on failure.
async fn quiet(
    docker: &Docker,
    container: &str,
    cmd: &[&str],
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Result<Ran, RuntimeError> {
    run(
        docker,
        container,
        cmd.iter().map(|s| (*s).to_owned()).collect(),
        Vec::new(),
        None,
        cancel,
        scrub,
        &mut |_, _| {},
    )
    .await
}

fn labels(extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut m = HashMap::from([(naming::LABEL_MANAGED.to_owned(), "true".to_owned())]);
    for (k, v) in extra {
        m.insert((*k).to_owned(), (*v).to_owned());
    }
    m
}

async fn ensure_volume(
    docker: &Docker,
    name: &str,
    extra: &[(&str, &str)],
) -> Result<(), RuntimeError> {
    docker
        .create_volume(bollard::models::VolumeCreateRequest {
            name: Some(name.to_owned()),
            labels: Some(labels(extra)),
            ..Default::default()
        })
        .await
        .map(|_| ())
        .map_err(|e| RuntimeError::docker("build_failed", &format!("volume {name}"), &e))
}

async fn remove_volume(docker: &Docker, name: &str) {
    if name.is_empty() {
        return;
    }
    let _ = docker
        .remove_volume(
            name,
            Some(bollard::query_parameters::RemoveVolumeOptions { force: true }),
        )
        .await;
}

async fn force_remove(docker: &Docker, name: &str) {
    let _ = docker
        .remove_container(
            name,
            Some(bollard::query_parameters::RemoveContainerOptions {
                force: true,
                v: false,
                link: false,
            }),
        )
        .await;
}

/// The BuildKit daemon configuration (`buildkitd.toml`): trust for the
/// registry it pushes to.
fn buildkitd_config(registry: Option<&pb::BuildRegistry>) -> String {
    let mut out = String::from(
        "# Managed by Kubeify.\n[worker.oci]\n  enabled = true\n[worker.containerd]\n  enabled = false\n",
    );
    if let Some(r) = registry.filter(|r| !r.ca_pem.is_empty() && !r.address.is_empty()) {
        out.push_str(&format!(
            "[registry.\"{}\"]\n  ca = [\"/etc/buildkit/registry-ca.pem\"]\n",
            r.address.replace(['"', '\\', '\n'], "")
        ));
    }
    out
}

/// The BuildKit daemon of one org (trusted or untrusted builds) and its
/// volumes.
#[derive(Debug, Clone)]
pub(crate) struct Builder {
    /// Org (hyphenated UUID, label value).
    pub(crate) org: String,
    /// Serves untrusted builds (pull requests from forks).
    pub(crate) untrusted: bool,
    /// Daemon container.
    pub(crate) container: String,
    /// State volume.
    pub(crate) state: String,
    /// Socket volume.
    pub(crate) socket: String,
    /// The org's own build network.
    pub(crate) network: String,
    /// One upload's own daemon (n88): the build ID it serves (its build
    /// container's label). Removed with its state when the build ends; it
    /// runs on the org's untrusted build network (prepared and classified
    /// by the firewall before the command runs, like a fork's build).
    pub(crate) upload: Option<String>,
}

impl Builder {
    /// The daemon an org's build uses: untrusted builds (pull requests
    /// from forks) never share the daemon — its layer cache and
    /// `RUN --mount=type=cache` store — of the org's trusted builds.
    pub(crate) fn of(org: &str, untrusted: bool) -> Result<Self, RuntimeError> {
        let id = uuid::Uuid::parse_str(org)
            .map_err(|_| RuntimeError::new("invalid_command", "the build names no valid org"))?;
        Ok(if untrusted {
            Self {
                org: id.to_string(),
                untrusted,
                container: naming::untrusted_buildkit_container(id),
                state: naming::untrusted_buildkit_state_volume(id),
                socket: naming::untrusted_buildkit_socket_volume(id),
                network: naming::untrusted_build_network(id),
                upload: None,
            }
        } else {
            Self {
                org: id.to_string(),
                untrusted,
                container: naming::buildkit_container(id),
                state: naming::buildkit_state_volume(id),
                socket: naming::buildkit_socket_volume(id),
                network: naming::build_network(id),
                upload: None,
            }
        })
    }

    /// The daemon of one build from an uploaded context (n88, council
    /// rounds 2 and 3): its own state, `RUN --mount=type=cache` store and
    /// socket, shared with no other build — not another upload, not a
    /// fork's pull request, not the same uploader's next build — and
    /// removed when the build ends ([`Builder::remove`]). Its layers come
    /// from the read-only cache imports instead. Its network is the org's
    /// untrusted build bridge, which `prepare_networks` creates and the
    /// host firewall classifies before the command runs (concurrent
    /// uploads and forks of one org share that bridge, never BuildKit
    /// state).
    pub(crate) fn for_upload(org: &str, build_id: &str) -> Result<Self, RuntimeError> {
        let id = uuid::Uuid::parse_str(org)
            .map_err(|_| RuntimeError::new("invalid_command", "the build names no valid org"))?;
        let key = naming::upload_build_key(build_id);
        Ok(Self {
            org: id.to_string(),
            untrusted: true,
            container: naming::upload_buildkit_container(id, &key),
            state: naming::upload_buildkit_state_volume(id, &key),
            socket: naming::upload_buildkit_socket_volume(id, &key),
            network: naming::untrusted_build_network(id),
            upload: Some(build_id.to_owned()),
        })
    }

    /// Removes an upload's daemon and its volumes (its build ended, or it
    /// was left behind). Failures are logged and retried by the next
    /// sweep. The shared untrusted network stays.
    pub(crate) async fn remove(&self, docker: &Docker) -> bool {
        let mut ok = remove_container_logged(docker, &self.container).await;
        ok &= remove_volume_logged(docker, &self.state).await;
        ok &= remove_volume_logged(docker, &self.socket).await;
        ok
    }

    /// The key of this daemon in the usage record (`<org>` or
    /// `<org>:untrusted`).
    pub(crate) fn key(&self) -> String {
        if self.untrusted {
            format!("{}:{}", self.org, naming::BUILD_TRUST_UNTRUSTED)
        } else {
            self.org.clone()
        }
    }

    /// The daemon a usage-record key names.
    fn of_key(key: &str) -> Result<Self, RuntimeError> {
        match key.split_once(':') {
            Some((org, naming::BUILD_TRUST_UNTRUSTED)) => Self::of(org, true),
            Some(_) => Err(RuntimeError::new("invalid_command", "unknown builder key")),
            None => Self::of(key, false),
        }
    }

    /// The labels of this daemon's container, volumes, network and build
    /// containers.
    pub(crate) fn own_labels(&self) -> Vec<(&'static str, &str)> {
        let mut l = vec![
            (naming::LABEL_ROLE, naming::ROLE_BUILDKIT),
            (naming::LABEL_BUILD_ORG, self.org.as_str()),
        ];
        if let Some(build) = &self.upload {
            l.push((naming::LABEL_BUILD_TRUST, naming::BUILD_TRUST_UPLOAD));
            l.push((naming::LABEL_BUILD, build.as_str()));
        } else if self.untrusted {
            l.push((naming::LABEL_BUILD_TRUST, naming::BUILD_TRUST_UNTRUSTED));
        }
        l
    }

    /// Labels of the org's build network (the host firewall treats it as
    /// a build network): an upload's daemon runs on the org's untrusted
    /// network, labelled as `prepare_networks` creates it.
    pub(crate) fn network_labels(&self) -> HashMap<String, String> {
        let mut l = vec![
            (naming::LABEL_ROLE, naming::ROLE_BUILDKIT),
            (naming::LABEL_BUILD_ORG, self.org.as_str()),
        ];
        if self.untrusted {
            l.push((naming::LABEL_BUILD_TRUST, naming::BUILD_TRUST_UNTRUSTED));
        }
        labels(&l)
    }

    fn labels(&self, extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut l = labels(&self.own_labels());
        for (k, v) in extra {
            l.insert((*k).to_owned(), (*v).to_owned());
        }
        l
    }

    /// Whether a build of this org runs now (an upload's daemon: whether
    /// a command of this agent process builds it, [`upload_owned`]; a
    /// container that exists is no evidence).
    async fn busy(&self, docker: &Docker) -> Result<bool, RuntimeError> {
        if let Some(build) = &self.upload {
            return Ok(upload_owned(build));
        }
        Ok(!list_managed(
            docker,
            &[
                (naming::LABEL_ROLE, naming::ROLE_BUILD),
                (naming::LABEL_BUILD_ORG, &self.org),
            ],
        )
        .await?
        .is_empty())
    }
}

/// CPU and memory limits of a BuildKit daemon (the build server's
/// settings, decision n86): millicores and bytes, 0 = none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DaemonLimits {
    pub(crate) cpu_millis: u32,
    pub(crate) memory_bytes: u64,
}

impl DaemonLimits {
    /// The limits a build asks for (out-of-range values are ignored).
    pub(crate) fn of(cmd: &pb::BuildImage) -> Self {
        use kubeify_core::deploy::multiarch as m;
        let mib = cmd.builder_memory_bytes / (1024 * 1024);
        Self {
            cpu_millis: if (m::MIN_BUILDER_CPU_MILLIS..=m::MAX_BUILDER_CPU_MILLIS)
                .contains(&cmd.builder_cpu_millis)
            {
                cmd.builder_cpu_millis
            } else {
                0
            },
            memory_bytes: if (u64::from(m::MIN_BUILDER_MEMORY_MB)
                ..=u64::from(m::MAX_BUILDER_MEMORY_MB))
                .contains(&mib)
            {
                cmd.builder_memory_bytes
            } else {
                0
            },
        }
    }

    /// Docker's `NanoCpus` and `Memory` (`None`: unlimited). Swap is not
    /// granted beyond the memory limit.
    fn host_config(self) -> (Option<i64>, Option<i64>, Option<i64>) {
        let cpus = (self.cpu_millis > 0).then(|| i64::from(self.cpu_millis) * 1_000_000);
        let mem =
            (self.memory_bytes > 0).then(|| i64::try_from(self.memory_bytes).unwrap_or(i64::MAX));
        (cpus, mem, mem)
    }
}

/// Starts (or reuses) an org's BuildKit daemon. A configuration change
/// recreates it only when none of the org's builds is running.
async fn ensure_buildkitd(
    docker: &Docker,
    b: &Builder,
    image: &str,
    keep_bytes: u64,
    registry: Option<&pb::BuildRegistry>,
    limits: DaemonLimits,
    report: &dyn Report,
) -> Result<(), RuntimeError> {
    super::ensure_network(docker, &b.network, b.network_labels()).await?;
    let own = b.own_labels();
    ensure_volume(docker, &b.state, &own).await?;
    ensure_volume(docker, &b.socket, &own).await?;
    let config = buildkitd_config(registry);
    let keep_mb = (keep_bytes / (1024 * 1024)).max(512);
    let mut h = sha2::Sha256::new();
    h.update(image.as_bytes());
    h.update(config.as_bytes());
    h.update(keep_mb.to_le_bytes());
    // Daemons of earlier releases sat on the shared build network: the
    // changed hash recreates them on the org's own network once idle.
    h.update(b.network.as_bytes());
    if let Some(r) = registry {
        h.update(&r.ca_pem);
    }
    // Limits change the hash only when set: daemons of earlier releases
    // (none) are not recreated by the upgrade.
    if limits != DaemonLimits::default() {
        h.update(limits.cpu_millis.to_le_bytes());
        h.update(limits.memory_bytes.to_le_bytes());
    }
    let hash = hex(&h.finalize()[..12]);
    let current = docker
        .inspect_container(
            &b.container,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .ok();
    if let Some(c) = &current {
        let same = c
            .config
            .as_ref()
            .and_then(|x| x.labels.as_ref())
            .and_then(|l| l.get(naming::LABEL_CONFIG_HASH))
            .is_some_and(|v| *v == hash);
        let running = c.state.as_ref().and_then(|s| s.running) == Some(true);
        let busy = b.busy(docker).await?;
        if same || busy {
            if !same {
                report.log(
                    pb::log_chunk::Stream::System,
                    "[build] BuildKit settings changed. Kubeify will restart BuildKit when all builds finish.",
                );
            }
            if !running {
                docker
                    .start_container(
                        &b.container,
                        None::<bollard::query_parameters::StartContainerOptions>,
                    )
                    .await
                    .map_err(|e| RuntimeError::docker("builder_failed", "starting BuildKit", &e))?;
            }
            return wait_buildkitd(docker, b).await;
        }
        report.log(pb::log_chunk::Stream::System, "[build] Updating BuildKit.");
        force_remove(docker, &b.container).await;
    }
    super::pull(docker, image, None, &super::ops::Quiet).await?;
    let (nano_cpus, memory, memory_swap) = limits.host_config();
    let body = ContainerCreateBody {
        image: Some(image.to_owned()),
        cmd: Some(vec![
            "--addr".into(),
            format!("unix://{SOCKET_DIR}/buildkitd.sock"),
            "--config".into(),
            "/etc/buildkit/buildkitd.toml".into(),
            "--oci-worker-gc".into(),
            format!("--oci-worker-gc-keepstorage={keep_mb}"),
        ]),
        labels: Some(b.labels(&[(naming::LABEL_CONFIG_HASH, &hash)])),
        host_config: Some(HostConfig {
            // BuildKit needs privileges to create build containers
            // (namespaces, overlay mounts). It is Kubeify's own
            // infrastructure, never a user workload.
            privileged: Some(true),
            // The build server's limits for its build daemons (n86).
            nano_cpus,
            memory,
            memory_swap,
            network_mode: Some(b.network.clone()),
            // Started on demand and stopped when idle: not restarted by
            // the Engine on its own.
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::NO),
                maximum_retry_count: None,
            }),
            mounts: Some(vec![
                Mount {
                    target: Some("/var/lib/buildkit".into()),
                    source: Some(b.state.clone()),
                    typ: Some(MountTypeEnum::VOLUME),
                    ..Default::default()
                },
                Mount {
                    target: Some(SOCKET_DIR.into()),
                    source: Some(b.socket.clone()),
                    typ: Some(MountTypeEnum::VOLUME),
                    ..Default::default()
                },
            ]),
            log_config: Some(log_config()),
            ..Default::default()
        }),
        ..Default::default()
    };
    match docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(b.container.clone()),
                platform: String::new(),
            }),
            body,
        )
        .await
    {
        Ok(_) => {}
        // Created concurrently by another build of the org.
        Err(e) if docker_status(&e) == Some(409) => return wait_buildkitd(docker, b).await,
        Err(e) => {
            return Err(RuntimeError::docker(
                "builder_failed",
                "creating the BuildKit daemon",
                &e,
            ));
        }
    }
    let mut files = vec![(
        "/etc/buildkit/buildkitd.toml".to_owned(),
        config.into_bytes(),
        0o644,
    )];
    if let Some(r) = registry.filter(|r| !r.ca_pem.is_empty()) {
        files.push((
            "/etc/buildkit/registry-ca.pem".to_owned(),
            r.ca_pem.clone(),
            0o644,
        ));
    }
    docker
        .upload_to_container(
            &b.container,
            Some(bollard::query_parameters::UploadToContainerOptions {
                path: "/".to_owned(),
                ..Default::default()
            }),
            bollard::body_full(super::edge::tar(&files).into()),
        )
        .await
        .map_err(|e| RuntimeError::docker("builder_failed", "configuring BuildKit", &e))?;
    docker
        .start_container(
            &b.container,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
        .map_err(|e| RuntimeError::docker("builder_failed", "starting BuildKit", &e))?;
    wait_buildkitd(docker, b).await
}

/// Waits until the daemon answers on its socket.
async fn wait_buildkitd(docker: &Docker, b: &Builder) -> Result<(), RuntimeError> {
    let never = CancellationToken::new();
    let none = Scrubber::default();
    let mut last = String::new();
    for _ in 0..60 {
        if let Ok(r) = quiet(
            docker,
            &b.container,
            &[
                "buildctl",
                "--addr",
                &format!("unix://{SOCKET_DIR}/buildkitd.sock"),
                "debug",
                "workers",
            ],
            &never,
            &none,
        )
        .await
        {
            if r.code == 0 {
                return Ok(());
            }
            last = r.stderr;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(RuntimeError::new(
        "builder_failed",
        format!("the BuildKit daemon did not start: {}", last.trim()),
    ))
}

/// When each org's builder was last used (unix seconds), kept in the
/// agent's state directory.
fn load_builders(state_dir: &std::path::Path) -> BTreeMap<String, i64> {
    std::fs::read(state_dir.join(BUILDERS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn touch_builder(state_dir: &std::path::Path, org: &str) {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_guard) = LOCK.lock() else {
        return;
    };
    let mut m = load_builders(state_dir);
    m.insert(
        org.to_owned(),
        time::OffsetDateTime::now_utc().unix_timestamp(),
    );
    if let Ok(b) = serde_json::to_vec(&m) {
        let tmp = state_dir.join(format!("{BUILDERS_FILE}.tmp"));
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(&tmp, state_dir.join(BUILDERS_FILE));
        }
    }
}

/// Stops org builders idle for [`BUILDER_IDLE_STOP`], removes the daemon
/// and state of the least recently used orgs beyond [`MAX_ORG_BUILDERS`]
/// (never one with a build running) and the shared daemon, state and
/// cache of earlier releases. Returns the containers stopped or removed.
pub async fn sweep_builders(rt: &Runtime) -> Result<Vec<String>, RuntimeError> {
    let docker = rt.client()?;
    // The shared build network of earlier releases goes once its last
    // daemon moved to its org's own network (Docker refuses while anything
    // is attached).
    let _ = docker.remove_network(naming::LEGACY_BUILD_NETWORK).await;
    let used = load_builders(rt.state_dir());
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let idle = i64::try_from(BUILDER_IDLE_STOP.as_secs()).unwrap_or(900);
    let mut out = Vec::new();
    // Every daemon (an org's trusted and untrusted ones) with a container
    // or state volume here, by usage-record key.
    let key_of = |l: &HashMap<String, String>| {
        let org = l.get(naming::LABEL_BUILD_ORG)?;
        // An upload's own daemon is not an org's (swept below).
        if l.get(naming::LABEL_BUILD_TRUST).map(String::as_str) == Some(naming::BUILD_TRUST_UPLOAD)
        {
            return None;
        }
        Some(
            if l.get(naming::LABEL_BUILD_TRUST).map(String::as_str)
                == Some(naming::BUILD_TRUST_UNTRUSTED)
            {
                format!("{org}:{}", naming::BUILD_TRUST_UNTRUSTED)
            } else {
                org.clone()
            },
        )
    };
    let mut orgs: BTreeMap<String, i64> = BTreeMap::new();
    for c in list_managed(&docker, &[(naming::LABEL_ROLE, naming::ROLE_BUILDKIT)]).await? {
        if let Some(key) = c.labels.as_ref().and_then(key_of) {
            let t = used.get(&key).copied().unwrap_or(0);
            orgs.insert(key, t);
        }
    }
    let vols = docker
        .list_volumes(Some(bollard::query_parameters::ListVolumesOptions {
            filters: Some(HashMap::from([(
                "label".to_owned(),
                vec![
                    format!("{}=true", naming::LABEL_MANAGED),
                    format!("{}={}", naming::LABEL_ROLE, naming::ROLE_BUILDKIT),
                ],
            )])),
        }))
        .await
        .map_err(|e| RuntimeError::docker("builder_failed", "listing volumes", &e))?;
    let volumes = vols.volumes.unwrap_or_default();
    for v in &volumes {
        if let Some(key) = key_of(&v.labels) {
            let t = used.get(&key).copied().unwrap_or(0);
            orgs.insert(key, t);
        }
    }
    out.extend(sweep_upload_builds(&docker, None).await);
    let mut by_age: Vec<(i64, String)> = orgs.into_iter().map(|(o, t)| (t, o)).collect();
    by_age.sort();
    let excess = by_age.len().saturating_sub(MAX_ORG_BUILDERS);
    for (i, (last, key)) in by_age.iter().enumerate() {
        let Ok(b) = Builder::of_key(key) else {
            continue;
        };
        if b.busy(&docker).await? {
            continue;
        }
        if i < excess {
            force_remove(&docker, &b.container).await;
            remove_volume(&docker, &b.state).await;
            remove_volume(&docker, &b.socket).await;
            out.push(b.container);
        } else if now - last >= idle {
            let running = docker
                .inspect_container(
                    &b.container,
                    None::<bollard::query_parameters::InspectContainerOptions>,
                )
                .await
                .ok()
                .and_then(|c| c.state.and_then(|s| s.running))
                == Some(true);
            if running {
                let _ = docker
                    .stop_container(
                        &b.container,
                        Some(bollard::query_parameters::StopContainerOptions {
                            t: Some(10),
                            signal: None,
                        }),
                    )
                    .await;
                out.push(b.container);
            }
        }
    }
    // The shared builder and cache of earlier releases (any org's cache
    // mounts and layers lived together there).
    let legacy_busy = !list_managed(&docker, &[(naming::LABEL_ROLE, naming::ROLE_BUILD)])
        .await?
        .is_empty();
    if !legacy_busy
        && docker
            .inspect_container(
                naming::LEGACY_BUILDKIT_CONTAINER,
                None::<bollard::query_parameters::InspectContainerOptions>,
            )
            .await
            .is_ok()
    {
        force_remove(&docker, naming::LEGACY_BUILDKIT_CONTAINER).await;
        out.push(naming::LEGACY_BUILDKIT_CONTAINER.to_owned());
    }
    if !legacy_busy {
        for v in [
            naming::LEGACY_BUILDKIT_STATE_VOLUME,
            naming::LEGACY_BUILDKIT_SOCKET_VOLUME,
            naming::LEGACY_BUILD_CACHE_VOLUME,
        ] {
            if docker.inspect_volume(v).await.is_ok() {
                remove_volume(&docker, v).await;
            }
        }
    }
    Ok(out)
}

/// The state of one upload build (n88) in this agent process: commands
/// building it, or the sweep removing what an earlier process left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadSlot {
    /// Commands of this process build it (how many).
    Claimed(usize),
    /// The sweep holds it while it removes its containers and volumes.
    Sweeping,
}

/// The upload builds of this agent process, by build ID: the one state a
/// command's admission and the sweep share. Only a claim owns an upload's
/// workspace, daemon and volumes; after a crash or restart the record
/// starts empty, so everything of an earlier process is swept. A build
/// reserved for the sweep cannot be claimed until the sweep is done, and a
/// claimed one cannot be reserved: the two never run at once.
static UPLOAD_BUILDS: std::sync::Mutex<BTreeMap<String, UploadSlot>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Holds a build ID in [`UPLOAD_BUILDS`] while its command runs (taken
/// before anything of the build is created).
pub(crate) struct UploadClaim(String);

impl UploadClaim {
    /// Claims `build` unless the sweep holds it.
    fn try_new(build: &str) -> Option<Self> {
        let mut m = UPLOAD_BUILDS.lock().ok()?;
        match m.get_mut(build) {
            Some(UploadSlot::Sweeping) => None,
            Some(UploadSlot::Claimed(n)) => {
                *n += 1;
                Some(Self(build.to_owned()))
            }
            None => {
                m.insert(build.to_owned(), UploadSlot::Claimed(1));
                Some(Self(build.to_owned()))
            }
        }
    }

    /// Claims `build`, waiting while the sweep removes leftovers of it (a
    /// redelivered command then recreates what it needs).
    pub(crate) async fn acquire(
        build: &str,
        cancel: &CancellationToken,
    ) -> Result<Self, RuntimeError> {
        loop {
            if let Some(c) = Self::try_new(build) {
                return Ok(c);
            }
            tokio::select! {
                () = cancel.cancelled() => return Err(cancelled()),
                () = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    }
}

impl Drop for UploadClaim {
    fn drop(&mut self) {
        if let Ok(mut m) = UPLOAD_BUILDS.lock()
            && let Some(UploadSlot::Claimed(n)) = m.get_mut(&self.0)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.0);
            }
        }
    }
}

/// Holds a build ID for the sweep while it removes its leftovers.
struct SweepReservation(String);

impl SweepReservation {
    /// Reserves `build` for removal unless a command claims it (or another
    /// sweep holds it).
    fn try_new(build: &str) -> Option<Self> {
        let mut m = UPLOAD_BUILDS.lock().ok()?;
        if m.contains_key(build) {
            return None;
        }
        m.insert(build.to_owned(), UploadSlot::Sweeping);
        Some(Self(build.to_owned()))
    }
}

impl Drop for SweepReservation {
    fn drop(&mut self) {
        if let Ok(mut m) = UPLOAD_BUILDS.lock()
            && m.get(&self.0) == Some(&UploadSlot::Sweeping)
        {
            m.remove(&self.0);
        }
    }
}

/// Whether a command of this agent process builds upload `build` now.
pub(crate) fn upload_owned(build: &str) -> bool {
    UPLOAD_BUILDS
        .lock()
        .map(|m| matches!(m.get(build), Some(UploadSlot::Claimed(_))))
        // A poisoned lock: assume owned (never remove a live build).
        .unwrap_or(true)
}

/// The (org, build) of an upload's container or volume (`labels`) that
/// no running command owns (`owned`): to be removed.
fn orphaned_upload(
    labels: &HashMap<String, String>,
    owned: &dyn Fn(&str) -> bool,
) -> Option<(String, String)> {
    if labels.get(naming::LABEL_BUILD_TRUST).map(String::as_str) != Some(naming::BUILD_TRUST_UPLOAD)
    {
        return None;
    }
    let org = labels.get(naming::LABEL_BUILD_ORG)?;
    let build = labels.get(naming::LABEL_BUILD)?;
    (!owned(build)).then(|| (org.clone(), build.clone()))
}

/// Removes a container (gone already counts as removed); logs a failure.
async fn remove_container_logged(docker: &Docker, name: &str) -> bool {
    match docker
        .remove_container(
            name,
            Some(bollard::query_parameters::RemoveContainerOptions {
                force: true,
                v: false,
                link: false,
            }),
        )
        .await
    {
        Ok(()) => true,
        Err(e) if docker_status(&e) == Some(404) => true,
        Err(e) => {
            tracing::warn!(container = name, error = %e, "cannot remove an upload build's container; retrying at the next sweep");
            false
        }
    }
}

/// Removes a volume (gone already counts as removed); logs a failure.
async fn remove_volume_logged(docker: &Docker, name: &str) -> bool {
    match docker
        .remove_volume(
            name,
            Some(bollard::query_parameters::RemoveVolumeOptions { force: true }),
        )
        .await
    {
        Ok(()) => true,
        Err(e) if docker_status(&e) == Some(404) => true,
        Err(e) => {
            tracing::warn!(volume = name, error = %e, "cannot remove an upload build's volume; retrying at the next sweep");
            false
        }
    }
}

/// Removes everything of upload builds (n88) no command of this process
/// runs: their workspace containers (stopped ones too: the workspace
/// sleeps until removed, its secrets in a tmpfs) and volumes, then their
/// daemons and the daemons' state and socket volumes; and the per-upload
/// networks of earlier revisions (they are no longer created). Each build
/// is reserved for the sweep before anything of it is removed, so a
/// command claiming it meanwhile waits (or the sweep skips it). `org`
/// limits it to one org's builds (`None`: all, the agent's own sweep).
/// Runs at agent start and with every [`builder_sweeper`] pass. Failures
/// are logged and retried at the next pass. Returns what was removed.
pub async fn sweep_upload_builds(docker: &Docker, org: Option<uuid::Uuid>) -> Vec<String> {
    let owned = |b: &str| upload_owned(b);
    let in_scope = |o: &str| org.is_none_or(|want| uuid::Uuid::parse_str(o).ok() == Some(want));
    let mut orphans: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    for role in [naming::ROLE_BUILD, naming::ROLE_BUILDKIT] {
        match list_managed(docker, &[(naming::LABEL_ROLE, role)]).await {
            Ok(list) => orphans.extend(
                list.iter()
                    .filter_map(|c| c.labels.as_ref().and_then(|l| orphaned_upload(l, &owned))),
            ),
            Err(e) => tracing::warn!(error = %e, "cannot list upload build containers"),
        }
    }
    let managed = format!("{}=true", naming::LABEL_MANAGED);
    let trust = format!(
        "{}={}",
        naming::LABEL_BUILD_TRUST,
        naming::BUILD_TRUST_UPLOAD
    );
    match docker
        .list_volumes(Some(bollard::query_parameters::ListVolumesOptions {
            filters: Some(HashMap::from([(
                "label".to_owned(),
                vec![managed.clone(), trust.clone()],
            )])),
        }))
        .await
    {
        Ok(v) => orphans.extend(
            v.volumes
                .unwrap_or_default()
                .iter()
                .filter_map(|v| orphaned_upload(&v.labels, &owned)),
        ),
        Err(e) => tracing::warn!(error = %e, "cannot list upload build volumes"),
    }
    let mut out = Vec::new();
    for (o, build) in orphans {
        if !in_scope(&o) {
            continue;
        }
        // Held through every removal; a command claiming it in between
        // made it owned again: leave it.
        let Some(_held) = SweepReservation::try_new(&build) else {
            continue;
        };
        let workspace = format!("kubeify-build-{build}");
        let mut ok = remove_container_logged(docker, &workspace).await;
        ok &= remove_volume_logged(docker, &format!("{workspace}-ws")).await;
        if let Ok(b) = Builder::for_upload(&o, &build) {
            ok &= b.remove(docker).await;
        }
        if ok {
            out.push(workspace);
        }
    }
    // Per-upload networks of earlier revisions of n88: Kubeify's build
    // networks of an upload, named `kubeify-build-<org>-u<key>`.
    let role = format!("{}={}", naming::LABEL_ROLE, naming::ROLE_BUILDKIT);
    match docker
        .list_networks(Some(bollard::query_parameters::ListNetworksOptions {
            filters: Some(HashMap::from([(
                "label".to_owned(),
                vec![managed, role, trust],
            )])),
        }))
        .await
    {
        Ok(nets) => {
            for n in nets {
                let Some(name) = n.name else { continue };
                let Some(net_org) = legacy_upload_network_org(&name) else {
                    continue;
                };
                if org.is_some_and(|want| want != net_org) {
                    continue;
                }
                match docker.remove_network(&name).await {
                    Ok(()) => out.push(name),
                    Err(e) if docker_status(&e) == Some(404) => {}
                    Err(e) => {
                        tracing::warn!(network = %name, error = %e, "cannot remove a former upload build network; retrying at the next sweep");
                    }
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "cannot list former upload build networks"),
    }
    out
}

/// The org of a per-upload network of an earlier revision
/// (`kubeify-build-<org, 32 hex>-u<key, 12 hex>`), `None` for any other
/// name.
fn legacy_upload_network_org(name: &str) -> Option<uuid::Uuid> {
    let rest = name.strip_prefix("kubeify-build-")?;
    let (org, key) = rest.split_once("-u")?;
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(org, 32) || !hex(key, 12) {
        return None;
    }
    uuid::Uuid::parse_str(org).ok()
}

/// Removes source detection containers (and any workspace volume they
/// had) created before `before` (Unix seconds): leftovers of an agent that
/// stopped mid-detection, or of a Docker daemon that stalled past the
/// command's clean-up. Returns their names.
pub async fn sweep_detections(docker: &Docker, before: i64) -> Vec<String> {
    let mut removed = Vec::new();
    if let Ok(list) = list_managed(docker, &[(naming::LABEL_ROLE, naming::ROLE_BUILD)]).await {
        for c in list.iter().filter(|c| is_detection(c)) {
            if c.created.unwrap_or(0) < before {
                let name = summary_name(c);
                force_remove(docker, &name).await;
                remove_volume(docker, &format!("{name}-ws")).await;
                removed.push(name);
            }
        }
    }
    removed
}

/// Whether a build container is a source detection's: labelled so, or
/// (agents before the label) named `kubeify-build-d<id>` with a `d<id>`
/// build label and no org (builds always have an org; Git lookups and
/// cache clean-ups use other prefixes).
fn is_detection(c: &bollard::models::ContainerSummary) -> bool {
    let labels = c.labels.clone().unwrap_or_default();
    if labels.get(naming::LABEL_SCRATCH).map(String::as_str) == Some(naming::SCRATCH_DETECT) {
        return true;
    }
    let build = labels.get(naming::LABEL_BUILD).map_or("", String::as_str);
    build.starts_with('d')
        && !labels.contains_key(naming::LABEL_BUILD_ORG)
        && summary_name(c) == format!("kubeify-build-{build}")
}

/// Unix seconds now.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Runs [`sweep_builders`] and [`sweep_detections`] every
/// [`BUILDER_SWEEP_EVERY`] until `stop`. The first pass removes every
/// detection container from before this agent started (none of them can
/// still be running); later ones those older than [`DETECTION_MAX_AGE`].
pub async fn builder_sweeper(rt: Runtime, stop: CancellationToken) {
    let started = unix_now();
    let mut first = true;
    let mut tick = tokio::time::interval(BUILDER_SWEEP_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        if let Ok(docker) = rt.client() {
            let before = if first {
                started
            } else {
                unix_now() - i64::try_from(DETECTION_MAX_AGE.as_secs()).unwrap_or(i64::MAX)
            };
            let gone = sweep_detections(&docker, before).await;
            if !gone.is_empty() {
                tracing::info!(containers = ?gone, "removed leftover source detection containers");
            }
            first = false;
        }
        match sweep_builders(&rt).await {
            Ok(done) if !done.is_empty() => {
                tracing::info!(builders = ?done, "stopped or removed idle BuildKit daemons");
            }
            Ok(_) => {}
            Err(e) => tracing::debug!(error = %e, "cannot sweep BuildKit daemons"),
        }
    }
}

fn log_config() -> HostConfigLogConfig {
    HostConfigLogConfig {
        typ: Some("json-file".into()),
        config: Some(HashMap::from([
            ("max-size".to_owned(), "10m".to_owned()),
            ("max-file".to_owned(), "2".to_owned()),
        ])),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What a build container mounts besides its workspace and secrets.
#[derive(Debug, Default)]
struct Mounts {
    /// This resource's cache volume, at `/cache` (with its resource ID,
    /// for the volume's label).
    cache: Option<(String, String)>,
    /// The org builder whose socket it uses.
    builder: Option<Builder>,
    /// A source detection's scratch container: bounded memory, CPU and
    /// processes ([`SCRATCH_LIMITS`]), the workspace a size-limited tmpfs
    /// ([`SCRATCH_WORKSPACE_BYTES`], counted against that memory) instead
    /// of a volume, labelled for [`sweep_detections`].
    limited: bool,
}

/// Memory (bytes, no swap), CPU (nano CPUs) and processes of a limited
/// scratch container.
const SCRATCH_LIMITS: (i64, i64, i64) = (1024 * 1024 * 1024, 2_000_000_000, 512);
/// Size of a limited scratch container's workspace (tmpfs): a repository
/// whose shallow checkout does not fit fails with `workspace_full`.
pub const SCRATCH_WORKSPACE_BYTES: i64 = 512 * 1024 * 1024;
/// A detection container older than this is a leftover (detections end
/// within minutes; the control plane caps them at 320 s).
const DETECTION_MAX_AGE: Duration = Duration::from_secs(15 * 60);

/// Most source detections this agent runs at once (the control plane
/// already spreads them, `MAX_DETECTIONS_PER_SERVER`; this bounds a
/// server whatever the control planes do).
static DETECTIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(
    kubeify_core::deploy::build::MAX_DETECTIONS_PER_SERVER as usize,
);

/// A build container with its workspace; removed (with the workspace) by
/// [`Workspace::close`].
pub(super) struct Workspace {
    container: String,
    volume: String,
}

impl Workspace {
    async fn open(
        docker: &Docker,
        image: &str,
        id: &str,
        with: Mounts,
    ) -> Result<Self, RuntimeError> {
        let container = format!("kubeify-build-{id}");
        // A limited container's workspace is a tmpfs (no volume).
        let volume = if with.limited {
            String::new()
        } else {
            format!("kubeify-build-{id}-ws")
        };
        // Leftovers of an interrupted attempt.
        force_remove(docker, &container).await;
        let org = with.builder.as_ref().map(|b| b.org.clone());
        let untrusted = with.builder.as_ref().is_some_and(|b| b.untrusted);
        let mut own: Vec<(&str, &str)> = vec![
            (naming::LABEL_ROLE, naming::ROLE_BUILD),
            (naming::LABEL_BUILD, id),
        ];
        if let Some(o) = &org {
            own.push((naming::LABEL_BUILD_ORG, o));
        }
        if with.builder.as_ref().is_some_and(|b| b.upload.is_some()) {
            // An upload's workspace: owned by its command, swept without.
            own.push((naming::LABEL_BUILD_TRUST, naming::BUILD_TRUST_UPLOAD));
        } else if untrusted {
            own.push((naming::LABEL_BUILD_TRUST, naming::BUILD_TRUST_UNTRUSTED));
        }
        if with.limited {
            own.push((naming::LABEL_SCRATCH, naming::SCRATCH_DETECT));
        } else {
            ensure_volume(docker, &volume, &own).await?;
        }
        // Every failure from here on (network, image pull, create, start)
        // removes the container and the workspace volume again.
        match Self::start(docker, image, &container, &volume, &own, with).await {
            Ok(()) => Ok(Self { container, volume }),
            Err(e) => {
                force_remove(docker, &container).await;
                remove_volume(docker, &volume).await;
                Err(e)
            }
        }
    }

    async fn start(
        docker: &Docker,
        image: &str,
        container: &str,
        volume: &str,
        own: &[(&str, &str)],
        with: Mounts,
    ) -> Result<(), RuntimeError> {
        // The org's own build network; helpers of no org (Git lookups,
        // cache clean-up) use the system build network.
        let network = match &with.builder {
            Some(b) => {
                super::ensure_network(docker, &b.network, b.network_labels()).await?;
                b.network.clone()
            }
            None => {
                super::ensure_network(
                    docker,
                    naming::SYSTEM_BUILD_NETWORK,
                    labels(&[(naming::LABEL_ROLE, naming::ROLE_BUILDKIT)]),
                )
                .await?;
                naming::SYSTEM_BUILD_NETWORK.to_owned()
            }
        };
        let workspace = if with.limited {
            Mount {
                target: Some("/workspace".into()),
                typ: Some(MountTypeEnum::TMPFS),
                tmpfs_options: Some(MountTmpfsOptions {
                    size_bytes: Some(SCRATCH_WORKSPACE_BYTES),
                    mode: Some(0o755),
                    ..Default::default()
                }),
                ..Default::default()
            }
        } else {
            Mount {
                target: Some("/workspace".into()),
                source: Some(volume.to_owned()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            }
        };
        let mut mounts = vec![
            workspace,
            Mount {
                target: Some(SECRETS_DIR.into()),
                typ: Some(MountTypeEnum::TMPFS),
                tmpfs_options: Some(MountTmpfsOptions {
                    size_bytes: Some(16 * 1024 * 1024),
                    mode: Some(0o700),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        if let Some((cache, resource)) = &with.cache {
            ensure_volume(
                docker,
                cache,
                &[
                    (naming::LABEL_ROLE, naming::ROLE_BUILD),
                    (naming::LABEL_RESOURCE, resource),
                ],
            )
            .await?;
            mounts.push(Mount {
                target: Some("/cache".into()),
                source: Some(cache.clone()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            });
        }
        if let Some(b) = &with.builder {
            mounts.push(Mount {
                target: Some(SOCKET_DIR.into()),
                source: Some(b.socket.clone()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            });
        }
        super::pull(docker, image, None, &super::ops::Quiet).await?;
        let (memory, nano_cpus, pids) = SCRATCH_LIMITS;
        let limited = with.limited;
        let body = ContainerCreateBody {
            image: Some(image.to_owned()),
            entrypoint: Some(vec!["/bin/sh".into(), "-c".into()]),
            cmd: Some(vec![
                "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done".into(),
            ]),
            working_dir: Some("/workspace".into()),
            labels: Some(labels(own)),
            host_config: Some(HostConfig {
                network_mode: Some(network),
                mounts: Some(mounts),
                log_config: Some(log_config()),
                memory: limited.then_some(memory),
                memory_swap: limited.then_some(memory),
                nano_cpus: limited.then_some(nano_cpus),
                pids_limit: limited.then_some(pids),
                ..Default::default()
            }),
            ..Default::default()
        };
        docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(container.to_owned()),
                    platform: String::new(),
                }),
                body,
            )
            .await
            .map_err(|e| {
                RuntimeError::docker("build_failed", "creating the build container", &e)
            })?;
        docker
            .start_container(
                container,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .map_err(|e| {
                RuntimeError::docker("build_failed", "starting the build container", &e)
            })?;
        Ok(())
    }

    async fn close(self, docker: &Docker) {
        force_remove(docker, &self.container).await;
        remove_volume(docker, &self.volume).await;
    }
}

/// Files written to the build container's tmpfs through exec stdin.
fn secret_tar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let entries: Vec<(String, Vec<u8>, u32)> = files
        .iter()
        .map(|(p, d)| (p.clone(), d.clone(), 0o600))
        .collect();
    super::edge::tar(&entries)
}

async fn write_secrets(
    docker: &Docker,
    ws: &Workspace,
    files: &[(String, Vec<u8>)],
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    if files.is_empty() {
        return Ok(());
    }
    let none = Scrubber::default();
    let r = run(
        docker,
        &ws.container,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("umask 077 && mkdir -p {SECRETS_DIR} && tar -x -f - -C {SECRETS_DIR}"),
        ],
        Vec::new(),
        Some(Stdin::Bytes(secret_tar(files))),
        cancel,
        &none,
        &mut |_, _| {},
    )
    .await?;
    if r.code != 0 {
        return Err(RuntimeError::new(
            "build_failed",
            format!("cannot write build credentials: {}", r.stderr.trim()),
        ));
    }
    Ok(())
}

/// Classifies a failed git/ssh command.
fn git_error(stderr: &str) -> RuntimeError {
    let s = stderr.to_ascii_lowercase();
    let code = if s.contains("no space left on device") {
        // (Detection reports its size-limited workspace as `workspace_full`.)
        "disk_full"
    } else if s.contains("host key verification failed")
        || s.contains("remote host identification has changed")
    {
        "git_host_key_changed"
    } else if s.contains("permission denied")
        || s.contains("authentication failed")
        || s.contains("could not read username")
        || s.contains("403")
        || s.contains("401")
    {
        "git_auth_failed"
    } else if s.contains("couldn't find remote ref")
        || s.contains("not our ref")
        || s.contains("did not match any")
        || s.contains("unknown revision")
        || s.contains("reference is not a tree")
    {
        "git_ref_not_found"
    } else if s.contains("could not resolve host")
        || s.contains("connection refused")
        || s.contains("timed out")
        || s.contains("no route to host")
        || s.contains("network is unreachable")
    {
        "git_unreachable"
    } else if s.contains("repository not found")
        || s.contains("does not appear to be a git repository")
        || s.contains("not found")
    {
        "git_repository_not_found"
    } else {
        "git_fetch_failed"
    };
    // One short line: never the remote's own output (`remote: ...`), which
    // could be anything a probed service answers.
    let msg = kubeify_core::validate::net::short_summary(stderr, 200);
    if code == "disk_full" {
        return RuntimeError::new(
            code,
            format!(
                "The build server ran out of disk space. Free up space and try again. Details from Git: {msg}"
            ),
        );
    }
    RuntimeError::new(code, format!("git: {msg}"))
}

/// Refuses a Git or registry host that resolves to an address Kubeify
/// never connects user-supplied hosts to (loopback, link-local/metadata)
/// or to its private networks (`internal`) unless `allowed`. A name the
/// guard cannot resolve (DNS error, timeout, no address) is refused too,
/// with a retryable "unreachable" code: letting the tool resolve it first
/// would skip the check (a transient or split-horizon DNS failure).
pub(crate) async fn check_host(
    what: &str,
    host: &str,
    port: u16,
    internal: &[String],
    allowed: &[String],
) -> Result<(), RuntimeError> {
    let bare = host.trim_matches(['[', ']']);
    let addrs = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => Ok(vec![ip]),
        Err(_) => match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::lookup_host((bare, port)),
        )
        .await
        {
            Ok(Ok(it)) => Ok(it.map(|a| a.ip()).collect()),
            Ok(Err(e)) => Err(kubeify_core::validate::net::short_summary(
                &e.to_string(),
                120,
            )),
            Err(_) => Err("the lookup timed out".to_owned()),
        },
    };
    guard_addresses(what, bare, port, addrs, internal, allowed)
}

/// [`check_host`] after the lookup: `addrs` is what the name resolved to,
/// or why it did not.
fn guard_addresses(
    what: &str,
    bare: &str,
    port: u16,
    addrs: Result<Vec<std::net::IpAddr>, String>,
    internal: &[String],
    allowed: &[String],
) -> Result<(), RuntimeError> {
    use kubeify_core::validate::net;
    let unresolved = |why: &str| {
        RuntimeError::new(
            if what.starts_with("Git") {
                "git_unreachable"
            } else {
                "registry_unreachable"
            },
            format!(
                "could not resolve the {what} {bare} to check where it points ({why}); nothing \
                 was fetched. Try again when DNS answers"
            ),
        )
    };
    let addrs = match addrs {
        Ok(a) if !a.is_empty() => a,
        Ok(_) => return Err(unresolved("no address")),
        Err(e) => return Err(unresolved(&e)),
    };
    // This host's own addresses (public, LAN, Docker bridge gateways):
    // builds run on its bridges, which the host firewall trusts.
    let mut internal = internal.to_vec();
    internal.extend(net::local_addresses().into_iter().map(net::host_cidr));
    for ip in addrs {
        let reason = net::guarded_reason(bare, port, ip, &internal, allowed);
        if let Some(r) = reason {
            return Err(RuntimeError::new(
                "host_not_allowed",
                format!(
                    "Kubeify blocked {what} {bare} because it points to {r}. Ask a Kubeify admin to allow private addresses."
                ),
            ));
        }
    }
    Ok(())
}

const FETCH_SCRIPT: &str = r#"set -eu
cd /workspace
git init -q .
git config --local protocol.version 2
git config --local advice.detachedHead false
git remote add origin "$1" 2>/dev/null || git remote set-url origin "$1"
if [ -n "$3" ]; then
  if ! git fetch -q --depth 1 origin "$3"; then
    echo "fetching the commit directly failed; fetching $2" >&2
    git fetch -q origin "$2"
  fi
  git checkout -q --detach "$3"
else
  git fetch -q --depth 1 origin "$2"
  git checkout -q --detach FETCH_HEAD
fi
git rev-parse HEAD
"#;

const RESOLVE_SCRIPT: &str = r#"set -eu
cd /workspace
git ls-remote "$1" "$2" "refs/heads/$2" "refs/tags/$2" "refs/tags/$2^{}"
"#;

/// The git environment: SSH with the deploy key and pinned host keys, or
/// HTTPS with a credential helper reading the token from the tmpfs. HTTP
/// redirects are never followed: the host was checked, the address a
/// redirect names was not.
fn git_env(url: &GitUrl, has_key: bool, has_token: bool) -> Vec<String> {
    let mut env = vec![
        "GIT_TERMINAL_PROMPT=0".to_owned(),
        "GIT_ASKPASS=/bin/false".to_owned(),
        "HOME=/run/kubeify".to_owned(),
    ];
    let mut config: Vec<(&str, String)> = vec![("http.followRedirects", "false".to_owned())];
    if url.transport == GitTransport::Ssh {
        let key = if has_key {
            format!("-i {SECRETS_DIR}/key -o IdentitiesOnly=yes ")
        } else {
            String::new()
        };
        env.push(format!(
            "GIT_SSH_COMMAND=ssh {key}-o UserKnownHostsFile={SECRETS_DIR}/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15"
        ));
    } else if has_token {
        config.push((
            "credential.helper",
            format!(
                "!f() {{ echo \"username=$(cat {SECRETS_DIR}/https_user)\"; echo \"password=$(cat {SECRETS_DIR}/https_token)\"; }}; f"
            ),
        ));
    }
    env.push(format!("GIT_CONFIG_COUNT={}", config.len()));
    for (i, (k, v)) in config.into_iter().enumerate() {
        env.push(format!("GIT_CONFIG_KEY_{i}={k}"));
        env.push(format!("GIT_CONFIG_VALUE_{i}={v}"));
    }
    env
}

#[expect(
    clippy::too_many_arguments,
    reason = "the fetch context (workspace, source, credentials, cancellation, scrubbing, report)"
)]
/// Writes the source's credentials and host keys, scanning the host on
/// first use. Returns the host keys used and whether they were scanned.
async fn prepare_git(
    docker: &Docker,
    ws: &Workspace,
    src: &pb::GitSourceSpec,
    url: &GitUrl,
    extra: Vec<(String, Vec<u8>)>,
    cancel: &CancellationToken,
    scrub: &Scrubber,
    report: &dyn Report,
) -> Result<(Vec<HostKey>, bool), RuntimeError> {
    let mut files = extra;
    let mut keys: Vec<HostKey> = Vec::new();
    let mut scanned = false;
    if url.transport == GitTransport::Ssh {
        keys = src
            .known_hosts
            .iter()
            .filter_map(|l| HostKey::parse_line(l))
            .collect();
        if keys.is_empty() {
            report.log(
                pb::log_chunk::Stream::System,
                &format!(
                    "[fetch] first connection to {}: recording its host keys",
                    url.known_hosts_name()
                ),
            );
            let r = quiet(
                docker,
                &ws.container,
                &[
                    "ssh-keyscan",
                    "-T",
                    "15",
                    "-p",
                    &url.port.to_string(),
                    &url.host,
                ],
                cancel,
                scrub,
            )
            .await?;
            keys = r.stdout.lines().filter_map(HostKey::parse_line).collect();
            keys.sort();
            keys.dedup();
            if keys.is_empty() {
                return Err(RuntimeError::new(
                    "git_unreachable",
                    format!(
                        "could not read the SSH host keys of {}: {}",
                        url.known_hosts_name(),
                        r.stderr.trim().chars().take(300).collect::<String>()
                    ),
                ));
            }
            scanned = true;
            for k in &keys {
                report.log(
                    pb::log_chunk::Stream::System,
                    &format!("[fetch] host key {} {}", k.key_type, k.fingerprint()),
                );
            }
        }
        let known: String = keys
            .iter()
            .map(|k| format!("{}\n", k.known_hosts_line(&url.known_hosts_name())))
            .collect();
        files.push(("known_hosts".to_owned(), known.into_bytes()));
        if !src.ssh_private_key.is_empty() {
            let mut k = src.ssh_private_key.clone().into_bytes();
            if !k.ends_with(b"\n") {
                k.push(b'\n');
            }
            files.push(("key".to_owned(), k));
        }
    } else if !src.https_token.is_empty() {
        files.push((
            "https_token".to_owned(),
            src.https_token.clone().into_bytes(),
        ));
        let user = if src.https_user.is_empty() {
            "x-access-token"
        } else {
            &src.https_user
        };
        files.push(("https_user".to_owned(), user.as_bytes().to_vec()));
    }
    write_secrets(docker, ws, &files, cancel).await?;
    Ok((keys, scanned))
}

/// Fetches the source into the workspace at its pinned commit (or the
/// ref's current commit).
async fn fetch(
    docker: &Docker,
    ws: &Workspace,
    src: &pb::GitSourceSpec,
    url: &GitUrl,
    cancel: &CancellationToken,
    scrub: &Scrubber,
    report: &dyn Report,
) -> Result<String, RuntimeError> {
    let env = git_env(
        url,
        !src.ssh_private_key.is_empty(),
        !src.https_token.is_empty(),
    );
    let r = run(
        docker,
        &ws.container,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            FETCH_SCRIPT.into(),
            "fetch".into(),
            src.url.clone(),
            src.r#ref.clone(),
            src.commit.clone(),
        ],
        env,
        None,
        cancel,
        scrub,
        &mut |stream, line| {
            if stream == pb::log_chunk::Stream::Stderr {
                report.log(stream, &format!("[fetch] {line}"));
            }
        },
    )
    .await?;
    if r.code != 0 {
        return Err(git_error(&r.stderr));
    }
    let commit = r
        .stdout
        .lines()
        .last()
        .unwrap_or_default()
        .trim()
        .to_owned();
    if !kubeify_core::deploy::build::is_commit_sha(&commit) {
        return Err(RuntimeError::new(
            "git_fetch_failed",
            "git did not report the checked-out commit",
        ));
    }
    if !src.commit.is_empty() && commit != src.commit {
        return Err(RuntimeError::new(
            "git_ref_not_found",
            format!("commit {} is not in the repository", src.commit),
        ));
    }
    Ok(commit)
}

fn parse_git_url(src: &pb::GitSourceSpec) -> Result<GitUrl, RuntimeError> {
    let url = GitUrl::parse(&src.url).map_err(|e| RuntimeError::new(e.code(), e.to_string()))?;
    kubeify_core::deploy::build::check_git_ref(&src.r#ref)
        .map_err(|m| RuntimeError::new("git_ref_invalid", m))?;
    if !src.commit.is_empty() && !kubeify_core::deploy::build::is_commit_sha(&src.commit) {
        return Err(RuntimeError::new(
            "git_ref_invalid",
            "the pinned commit is not a full SHA",
        ));
    }
    Ok(url)
}

fn git_scrubber(src: &pb::GitSourceSpec) -> Vec<String> {
    let mut s = Vec::new();
    if !src.ssh_private_key.is_empty() {
        s.push(src.ssh_private_key.clone());
    }
    if !src.https_token.is_empty() {
        s.push(src.https_token.clone());
    }
    s
}

/// `GitResolve`: the commit a ref points to, host keys on first use, and
/// optionally one file.
pub async fn resolve(
    rt: &Runtime,
    cmd: &pb::GitResolve,
    request_id: &str,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::GitResolved, RuntimeError> {
    let src = cmd
        .source
        .as_ref()
        .ok_or_else(|| RuntimeError::new("invalid_command", "no source"))?;
    let url = parse_git_url(src)?;
    check_host(
        "Git host",
        &url.host,
        url.port,
        &src.internal_networks,
        &src.allowed_hosts,
    )
    .await?;
    for p in &cmd.read_any {
        kubeify_core::deploy::build::check_repo_path(p)
            .map_err(|m| RuntimeError::new("repo_path_invalid", m))?;
    }
    let docker = rt.client()?;
    let scrub = Scrubber::new(git_scrubber(src));
    let id: String = request_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(32)
        .collect();
    let ws = Workspace::open(
        &docker,
        &src.helper_image,
        &format!("r{id}"),
        Mounts::default(),
    )
    .await?;
    let out = async {
        let (keys, scanned) =
            prepare_git(&docker, &ws, src, &url, Vec::new(), cancel, &scrub, report).await?;
        let mut resolved = pb::GitResolved {
            host_keys: keys
                .iter()
                .map(|k| format!("{} {}", k.key_type, k.key))
                .collect(),
            host_keys_scanned: scanned,
            ..Default::default()
        };
        if cmd.read_any.is_empty() && src.commit.is_empty() {
            if kubeify_core::deploy::build::is_commit_sha(&src.r#ref) {
                resolved.commit = src.r#ref.clone();
                return Ok(resolved);
            }
            let env = git_env(
                &url,
                !src.ssh_private_key.is_empty(),
                !src.https_token.is_empty(),
            );
            let r = run(
                &docker,
                &ws.container,
                vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    RESOLVE_SCRIPT.into(),
                    "resolve".into(),
                    src.url.clone(),
                    src.r#ref.clone(),
                ],
                env,
                None,
                cancel,
                &scrub,
                &mut |_, _| {},
            )
            .await?;
            if r.code != 0 {
                return Err(git_error(&r.stderr));
            }
            resolved.commit = pick_ls_remote(&r.stdout, &src.r#ref).ok_or_else(|| {
                RuntimeError::new(
                    "git_ref_not_found",
                    format!("no branch or tag '{}'", src.r#ref),
                )
            })?;
            return Ok(resolved);
        }
        resolved.commit = fetch(&docker, &ws, src, &url, cancel, &scrub, report).await?;
        for p in &cmd.read_any {
            let r = quiet(
                &docker,
                &ws.container,
                &[
                    "/bin/sh",
                    "-c",
                    // Only regular files inside the checkout (a symlink
                    // must not lead to the credentials in /run/kubeify).
                    "p=$(realpath \"$1\" 2>/dev/null) || exit 1; case \"$p\" in /workspace/*) ;; *) exit 1 ;; esac; test -f \"$p\" && head -c 524289 \"$p\"",
                    "read",
                    p,
                ],
                cancel,
                &scrub,
            )
            .await?;
            if r.code == 0 {
                if r.stdout.len() > MAX_FILE {
                    return Err(RuntimeError::new(
                        "compose_invalid",
                        format!("{p} is larger than 512 KiB"),
                    ));
                }
                resolved.file_path.clone_from(p);
                resolved.file_content = r.stdout.into_bytes();
                break;
            }
        }
        Ok(resolved)
    }
    .await;
    ws.close(&docker).await;
    out
}

/// `SourceDetect`: fetches the source (shallow) into a scratch container
/// and reports whether the Dockerfile exists and what `railpack prepare`
/// makes of the context. Nothing is built; the container goes afterwards.
pub async fn detect(
    rt: &Runtime,
    cmd: &pb::SourceDetect,
    request_id: &str,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::SourceDetected, RuntimeError> {
    let src = cmd
        .source
        .as_ref()
        .ok_or_else(|| RuntimeError::new("invalid_command", "no source"))?;
    let url = parse_git_url(src)?;
    for p in [&cmd.context, &cmd.dockerfile] {
        kubeify_core::deploy::build::check_repo_path(p)
            .map_err(|m| RuntimeError::new("repo_path_invalid", m))?;
    }
    check_builder(&cmd.builder, &cmd.build_command, &cmd.start_command)?;
    let builder = SourceBuilder::parse(&cmd.builder).unwrap_or(SourceBuilder::Auto);
    check_host(
        "Git host",
        &url.host,
        url.port,
        &src.internal_networks,
        &src.allowed_hosts,
    )
    .await?;
    let docker = rt.client()?;
    // Bounded per server: each detection is a scratch container and a
    // checkout.
    let Ok(_slot) = DETECTIONS.try_acquire() else {
        return Err(RuntimeError::new(
            "build_server_busy",
            format!(
                "The build server is already checking {} repositories. Try again shortly.",
                kubeify_core::deploy::build::MAX_DETECTIONS_PER_SERVER
            ),
        ));
    };
    let scrub = Scrubber::new(git_scrubber(src));
    let id: String = (if cmd.request_id.is_empty() {
        request_id
    } else {
        &cmd.request_id
    })
    .chars()
    .filter(char::is_ascii_alphanumeric)
    .take(32)
    .collect();
    let ws = Workspace::open(
        &docker,
        &src.helper_image,
        &format!("d{id}"),
        Mounts {
            limited: true,
            ..Mounts::default()
        },
    )
    .await?;
    let out = async {
        let (keys, scanned) =
            prepare_git(&docker, &ws, src, &url, Vec::new(), cancel, &scrub, report).await?;
        let commit = fetch(&docker, &ws, src, &url, cancel, &scrub, report)
            .await
            .map_err(workspace_full)?;
        let mut res = pb::SourceDetected {
            commit,
            host_keys: keys
                .iter()
                .map(|k| format!("{} {}", k.key_type, k.key))
                .collect(),
            host_keys_scanned: scanned,
            ..Default::default()
        };
        let context = resolve_context(&docker, &ws, &cmd.context, cancel, &scrub).await?;
        if let Some((_, dir, name)) =
            find_dockerfile(&docker, &ws, &cmd.context, &cmd.dockerfile, cancel, &scrub).await?
        {
            res.dockerfile_found = true;
            let r = quiet(
                &docker,
                &ws.container,
                &[
                    "head",
                    "-c",
                    &MAX_FILE.to_string(),
                    &format!("{dir}/{name}"),
                ],
                cancel,
                &scrub,
            )
            .await?;
            if r.code == 0 {
                res.dockerfile_content = r.stdout.into_bytes();
            }
        }
        let run_railpack = builder == SourceBuilder::Railpack || !res.dockerfile_found;
        if let (true, Some(tools)) = (run_railpack, cmd.railpack.as_ref()) {
            railpack::check_config(
                &docker,
                &ws,
                &context,
                kubeify_core::deploy::railpack::CONFIG_FILE,
                cancel,
            )
            .await?;
            railpack::install(&docker, &ws, rt.state_dir(), tools, cancel, report).await?;
            railpack::write_vars(&docker, &ws, &BTreeMap::new(), cancel).await?;
            let p = railpack::prepare(
                &docker,
                &ws,
                &context,
                // In the size-limited workspace: nothing Railpack writes
                // reaches the container's writable layer unbounded.
                railpack::DETECT_PLAN_DIR,
                &[],
                &cmd.build_command,
                &cmd.start_command,
                true,
                cancel,
                &scrub,
                &mut |_, _| {},
            )
            .await?;
            res.railpack_ran = true;
            res.railpack_exit_code = i32::try_from(p.exit_code).unwrap_or(-1);
            res.railpack_plan_too_large = p.plan_too_large;
            if p.info.is_empty() {
                res.railpack_output = p.tail.chars().take(4000).collect();
            }
            res.railpack_info = p.info;
            // Reported, not built: scrubbed of the Git credentials.
            res.railpack_plan = if scrub.is_empty() {
                p.plan
            } else {
                scrub.scrub(&String::from_utf8_lossy(&p.plan)).into_bytes()
            };
        }
        Ok(res)
    }
    .await;
    ws.close(&docker).await;
    out
}

/// A detection's full disk is its size-limited workspace, not the server's.
fn workspace_full(e: RuntimeError) -> RuntimeError {
    if e.code == "disk_full" {
        RuntimeError::new(
            "workspace_full",
            format!(
                "the repository does not fit in the detection's {} MiB workspace",
                SCRATCH_WORKSPACE_BYTES / 1024 / 1024
            ),
        )
    } else {
        e
    }
}

/// The commit of `ref` in `git ls-remote` output (peeled tags win).
fn pick_ls_remote(out: &str, r: &str) -> Option<String> {
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for line in out.lines() {
        let mut it = line.split_whitespace();
        let (Some(sha), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        found.insert(name.to_owned(), sha.to_owned());
    }
    let candidates = [
        format!("refs/tags/{r}^{{}}"),
        format!("refs/heads/{r}"),
        format!("refs/tags/{r}"),
        format!("{r}^{{}}"),
        r.to_owned(),
    ];
    candidates.iter().find_map(|c| found.get(c).cloned())
}

/// Checks a cache key (`<resource>/<branch hash>`).
fn valid_cache_key(k: &str) -> bool {
    let parts: Vec<&str> = k.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 64
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Host and port of a registry address (`host[:port]`, IPv6 in brackets;
/// 443 by default).
pub(crate) fn registry_host(address: &str) -> (String, u16) {
    if let Some(rest) = address.strip_prefix('[')
        && let Some((h, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(443);
        return (h.to_owned(), port);
    }
    match address.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_owned(), p.parse().unwrap_or(443)),
        _ => (address.to_owned(), 443),
    }
}

/// `docker config.json` for pushing.
fn docker_config(r: &pb::BuildRegistry) -> Vec<u8> {
    use base64::Engine as _;
    let entry = if r.token.is_empty() {
        serde_json::json!({"auth": base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", r.username, r.password))})
    } else {
        serde_json::json!({"registrytoken": r.token})
    };
    serde_json::json!({"auths": {r.address.clone(): entry}})
        .to_string()
        .into_bytes()
}

/// Platforms the build server's BuildKit can build for.
async fn supported_platforms(
    docker: &Docker,
    ws: &Workspace,
    cancel: &CancellationToken,
) -> Vec<String> {
    let r = quiet(
        docker,
        &ws.container,
        &[
            "buildctl",
            "--addr",
            &format!("unix://{SOCKET_DIR}/buildkitd.sock"),
            "debug",
            "workers",
            "--format",
            "{{range .}}{{range .Platforms}}{{.OS}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}\n{{end}}{{end}}",
        ],
        cancel,
        &Scrubber::default(),
    )
    .await;
    r.map(|r| {
        r.stdout
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// Evicts the least recently used branch caches of the resource whose
/// cache volume is mounted at `/cache` until it fits `max_bytes` (the
/// cache in use is kept).
async fn evict_cache(
    docker: &Docker,
    ws: &Workspace,
    keep: &str,
    max_bytes: u64,
    cancel: &CancellationToken,
    report: &dyn Report,
) {
    let none = Scrubber::default();
    let Ok(r) = quiet(
        docker,
        &ws.container,
        &[
            "/bin/sh",
            "-c",
            "cd /cache 2>/dev/null || exit 0; for d in */; do d=${d%/}; [ -d \"$d\" ] || continue; s=$(du -sk \"$d\" | cut -f1); t=$(stat -c %Y \"$d/.last-used\" 2>/dev/null || stat -c %Y \"$d\"); echo \"$t $s $d\"; done",
        ],
        cancel,
        &none,
    )
    .await
    else {
        return;
    };
    let mut dirs: Vec<(i64, u64, String)> = r
        .stdout
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((
                it.next()?.parse().ok()?,
                it.next()?.parse::<u64>().ok()? * 1024,
                it.next()?.to_owned(),
            ))
        })
        .collect();
    let mut total: u64 = dirs.iter().map(|d| d.1).sum();
    dirs.sort();
    for (_, size, name) in dirs {
        if total <= max_bytes {
            break;
        }
        if name == keep || !valid_cache_key(&format!("x/{name}")) {
            continue;
        }
        let path = format!("/cache/{name}");
        if quiet(docker, &ws.container, &["rm", "-rf", &path], cancel, &none)
            .await
            .is_ok()
        {
            report.log(
                pb::log_chunk::Stream::System,
                &format!(
                    "[cache] evicted the cache of an older branch ({} MiB)",
                    size / (1024 * 1024)
                ),
            );
            total = total.saturating_sub(size);
        }
    }
}

/// Tracks build output: step counts and the push phase.
#[derive(Default)]
struct Progress {
    steps: std::collections::BTreeSet<String>,
    cached: std::collections::BTreeSet<String>,
    pushing: bool,
}

impl Progress {
    fn line(&mut self, line: &str) -> bool {
        // buildctl --progress=plain: "#5 [2/4] RUN ...", "#5 CACHED".
        let mut newly_pushing = false;
        if let Some(rest) = line.strip_prefix('#')
            && let Some((n, tail)) = rest.split_once(' ')
            && n.bytes().all(|b| b.is_ascii_digit())
        {
            if tail.starts_with('[') {
                self.steps.insert(n.to_owned());
            }
            if tail.trim() == "CACHED" {
                self.cached.insert(n.to_owned());
            }
            let t = tail.to_ascii_lowercase();
            if !self.pushing
                && (t.contains("pushing layers")
                    || t.starts_with("exporting to image")
                    || t.contains("pushing manifest"))
            {
                self.pushing = true;
                newly_pushing = true;
            }
        }
        newly_pushing
    }
}

/// `BuildImage`: fetch, build every image with BuildKit, push, report
/// digests.
pub async fn build(
    rt: &Runtime,
    cmd: &pb::BuildImage,
    clients: &super::build_context::Clients,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::BuildImageResult, RuntimeError> {
    // A context uploaded with `kubeify build` (n88) instead of Git.
    let git = match (&cmd.context, &cmd.source) {
        (Some(_), _) => None,
        (None, Some(src)) => Some((src, parse_git_url(src)?)),
        (None, None) => return Err(RuntimeError::new("invalid_command", "no source")),
    };
    let id: String = cmd
        .build_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(32)
        .collect();
    if id.is_empty() || cmd.images.is_empty() {
        return Err(RuntimeError::new("invalid_command", "nothing to build"));
    }
    let registry = cmd
        .registry
        .as_ref()
        .ok_or_else(|| RuntimeError::new("invalid_command", "no registry to push to"))?;
    for img in &cmd.images {
        kubeify_core::deploy::build::check_repo_path(&img.dockerfile)
            .map_err(|m| RuntimeError::new("repo_path_invalid", m))?;
        kubeify_core::deploy::build::check_repo_path(&img.context)
            .map_err(|m| RuntimeError::new("repo_path_invalid", m))?;
        kubeify_core::validate::ImageRef::parse(&img.push_ref)
            .map_err(|e| RuntimeError::new("invalid_command", format!("push reference: {e}")))?;
        for k in img.build_args.keys() {
            if !kubeify_core::deploy::build::valid_arg_name(k) {
                return Err(RuntimeError::new(
                    "build_arg_invalid",
                    format!("build argument {k}"),
                ));
            }
        }
        if !img.target.is_empty() && !kubeify_core::deploy::build::valid_target(&img.target) {
            return Err(RuntimeError::new("build_target_invalid", "target stage"));
        }
        check_builder(&img.builder, &img.build_command, &img.start_command)?;
    }
    for k in cmd.secrets.keys() {
        if !kubeify_core::deploy::build::valid_arg_name(k) {
            return Err(RuntimeError::new(
                "invalid_command",
                format!("secret id {k}"),
            ));
        }
    }
    if let Some((src, url)) = &git {
        check_host(
            "Git host",
            &url.host,
            url.port,
            &src.internal_networks,
            &src.allowed_hosts,
        )
        .await?;
    }
    // An external registry (the managed one, on the mesh, has a CA bundle).
    // An upload has no Git source: the build's own copy of the rules
    // applies (n88).
    if registry.ca_pem.is_empty() {
        let (host, port) = registry_host(&registry.address);
        let (internal, allowed) = network_rules(cmd);
        check_host("registry", &host, port, internal, allowed).await?;
    }
    // An uploaded context (n88) builds on a daemon of its own, owned by
    // this command until it ends (before anything of it is created).
    let _claim = match cmd.context {
        Some(_) => Some(UploadClaim::acquire(&id, cancel).await?),
        None => None,
    };
    let builder = if cmd.context.is_some() {
        Builder::for_upload(&cmd.org_id, &id)?
    } else {
        Builder::of(&cmd.org_id, cmd.untrusted)?
    };
    // `<resource>/<branch>`: the resource names the cache volume, the
    // branch the directory inside it.
    let cache: Option<(String, String, String)> = (!cmd.cache_key.is_empty()
        && cmd.cache_max_bytes > 0)
        .then(|| cmd.cache_key.clone())
        .filter(|k| valid_cache_key(k))
        .and_then(|k| {
            let (res, branch) = k.split_once('/')?;
            let id = uuid::Uuid::parse_str(res).ok()?;
            Some((
                naming::build_cache_volume(id),
                id.to_string(),
                branch.to_owned(),
            ))
        });
    let mut secrets = git
        .as_ref()
        .map(|(s, _)| git_scrubber(s))
        .unwrap_or_default();
    secrets.extend(cmd.secrets.values().cloned());
    secrets.extend(
        [registry.password.clone(), registry.token.clone()]
            .into_iter()
            .filter(|s| !s.is_empty()),
    );
    let scrub = Scrubber::new(secrets);
    let docker = rt.client()?;

    stage(report, 5, "build", "Preparing the build server");
    if builder.upload.is_none() {
        touch_builder(rt.state_dir(), &builder.key());
    }
    let out = build_on(
        rt,
        &docker,
        &builder,
        cmd,
        &id,
        cache.as_ref(),
        source_of(cmd, git.as_ref(), clients)?,
        registry,
        &scrub,
        report,
        cancel,
    )
    .await;
    // An upload's daemon goes with its build, whatever the outcome (a
    // failure is logged; the sweep retries it once this command ends).
    if builder.upload.is_some() {
        builder.remove(&docker).await;
    } else {
        touch_builder(rt.state_dir(), &builder.key());
    }
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    out
}

/// Where a build's source comes from.
fn source_of<'a>(
    cmd: &'a pb::BuildImage,
    git: Option<&'a (&'a pb::GitSourceSpec, GitUrl)>,
    clients: &'a super::build_context::Clients,
) -> Result<Fetch<'a>, RuntimeError> {
    match (git, &cmd.context) {
        (Some(g), _) => Ok(Fetch::Git(g.0, &g.1)),
        (None, Some(c)) => Ok(Fetch::Upload(c, clients)),
        (None, None) => Err(RuntimeError::new("invalid_command", "no source")),
    }
}

/// The part of [`build`] that runs on the started daemon.
#[allow(clippy::too_many_arguments)]
async fn build_on(
    rt: &Runtime,
    docker: &Docker,
    builder: &Builder,
    cmd: &pb::BuildImage,
    id: &str,
    cache: Option<&(String, String, String)>,
    source: Fetch<'_>,
    registry: &pb::BuildRegistry,
    scrub: &Scrubber,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::BuildImageResult, RuntimeError> {
    let docker = docker.clone();
    ensure_buildkitd(
        &docker,
        builder,
        &cmd.buildkit_image,
        cmd.builder_keep_bytes,
        Some(registry),
        DaemonLimits::of(cmd),
        report,
    )
    .await?;
    let ws = Workspace::open(
        &docker,
        &cmd.buildkit_image,
        id,
        Mounts {
            cache: cache.as_ref().map(|(v, r, _)| (v.clone(), r.clone())),
            builder: Some(builder.clone()),
            limited: false,
        },
    )
    .await?;
    let branch = cache.map(|(_, _, b)| b.as_str());
    let out = build_in(
        &docker,
        &ws,
        cmd,
        source,
        registry,
        branch,
        rt.state_dir(),
        scrub,
        report,
        cancel,
    )
    .await;
    if let (Some(branch), Ok(_)) = (branch, &out) {
        let never = CancellationToken::new();
        evict_cache(&docker, &ws, branch, cmd.cache_max_bytes, &never, report).await;
    }
    ws.close(&docker).await;
    out
}

/// Resolves the build context and the Dockerfile inside the build
/// container (`realpath`, following every symlink the repository commits)
/// and requires both to stay under `/workspace`. Returns the resolved
/// context, the Dockerfile's directory and its file name.
async fn resolve_build_paths(
    docker: &Docker,
    ws: &Workspace,
    context: &str,
    dockerfile: &str,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Result<(String, String, String), RuntimeError> {
    const SCRIPT: &str = r#"ctx=$(realpath "/workspace/$1" 2>/dev/null) && [ -d "$ctx" ] || { echo "missing:no directory $1 in the repository"; exit 1; }
df=$(realpath "/workspace/$2" 2>/dev/null) && [ -f "$df" ] || { echo "missing:no file $2 in the repository"; exit 1; }
case "$ctx/" in /workspace/*) ;; *) echo "outside:the build context $1 resolves outside the repository (a symbolic link?)"; exit 1;; esac
case "$df" in /workspace/?*) ;; *) echo "outside:the Dockerfile $2 resolves outside the repository (a symbolic link?)"; exit 1;; esac
printf 'ok:%s
ok:%s
' "$ctx" "$df""#;
    let r = quiet(
        docker,
        &ws.container,
        &["/bin/sh", "-c", SCRIPT, "check", context, dockerfile],
        cancel,
        scrub,
    )
    .await?;
    let out = r.stdout.trim_end();
    if r.code != 0 {
        let (code, msg) = match out.split_once(':') {
            Some(("outside", m)) => ("build_context_outside", m),
            Some((_, m)) => ("build_context_missing", m),
            None => ("build_context_missing", out),
        };
        return Err(RuntimeError::new(
            code,
            msg.chars().take(300).collect::<String>(),
        ));
    }
    parse_build_paths(out).ok_or_else(|| {
        RuntimeError::new(
            "build_context_outside",
            "Check the folder to build from and the Dockerfile path.",
        )
    })
}

/// Parses (and re-checks) the resolved paths printed by
/// [`resolve_build_paths`]'s script.
fn parse_build_paths(out: &str) -> Option<(String, String, String)> {
    let lines: Vec<&str> = out.lines().collect();
    let [ctx, df] = lines.as_slice() else {
        return None;
    };
    let ctx = ctx.strip_prefix("ok:")?;
    let df = df.strip_prefix("ok:")?;
    let inside = |p: &str| {
        (p == "/workspace" || p.starts_with("/workspace/"))
            && !p.split('/').any(|c| c == ".." || c == ".")
            && !p.chars().any(char::is_control)
    };
    if !inside(ctx) || !inside(df) || df == "/workspace" {
        return None;
    }
    let (dir, name) = df.rsplit_once('/')?;
    if name.is_empty() || !inside(dir) {
        return None;
    }
    Some((ctx.to_owned(), dir.to_owned(), name.to_owned()))
}

/// Checks a builder name and its Railpack command overrides.
fn check_builder(
    builder: &str,
    build_command: &str,
    start_command: &str,
) -> Result<(), RuntimeError> {
    if !builder.is_empty() && SourceBuilder::parse(builder).is_none() {
        return Err(RuntimeError::new("invalid_command", "unknown builder"));
    }
    for c in [build_command, start_command] {
        if c.len() > kubeify_core::deploy::spec::MAX_COMMAND_BYTES
            || c.chars().any(|ch| ch.is_control() && ch != '\t')
        {
            return Err(RuntimeError::new(
                "invalid_command",
                "Shorten the build or start command and remove any control characters.",
            ));
        }
    }
    Ok(())
}

/// Resolves a build context directory inside the build container
/// (`realpath`) and requires it to stay under `/workspace`.
async fn resolve_context(
    docker: &Docker,
    ws: &Workspace,
    context: &str,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Result<String, RuntimeError> {
    const SCRIPT: &str = r#"ctx=$(realpath "/workspace/$1" 2>/dev/null) && [ -d "$ctx" ] || { echo "missing:no directory $1 in the repository"; exit 1; }
case "$ctx/" in /workspace/*) ;; *) echo "outside:the build context $1 resolves outside the repository (a symbolic link?)"; exit 1;; esac
printf 'ok:%s\n' "$ctx""#;
    let r = quiet(
        docker,
        &ws.container,
        &["/bin/sh", "-c", SCRIPT, "check", context],
        cancel,
        scrub,
    )
    .await?;
    let out = r.stdout.trim_end();
    if r.code != 0 {
        let (code, msg) = match out.split_once(':') {
            Some(("outside", m)) => ("build_context_outside", m),
            Some((_, m)) => ("build_context_missing", m),
            None => ("build_context_missing", out),
        };
        return Err(RuntimeError::new(
            code,
            msg.chars().take(300).collect::<String>(),
        ));
    }
    let ctx = out.strip_prefix("ok:").unwrap_or_default();
    let inside = (ctx == "/workspace" || ctx.starts_with("/workspace/"))
        && !ctx.split('/').any(|c| c == ".." || c == ".")
        && !ctx.chars().any(char::is_control)
        && !ctx.contains('\n');
    if !inside {
        return Err(RuntimeError::new(
            "build_context_outside",
            "Check the folder to build from.",
        ));
    }
    Ok(ctx.to_owned())
}

/// Whether the Dockerfile of a build exists: `Ok(Some(paths))` as
/// [`resolve_build_paths`] resolves them, `Ok(None)` when there is no such
/// file (the context exists), an error for a missing context or a path
/// leading outside the checkout.
async fn find_dockerfile(
    docker: &Docker,
    ws: &Workspace,
    context: &str,
    dockerfile: &str,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Result<Option<(String, String, String)>, RuntimeError> {
    match resolve_build_paths(docker, ws, context, dockerfile, cancel, scrub).await {
        Ok(p) => Ok(Some(p)),
        Err(e) if e.code == "build_context_missing" && e.message.starts_with("no file ") => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The build log's warning when `auto` builds the Dockerfile although
/// Railpack commands are set (they only apply to Railpack builds).
fn commands_ignored(dockerfile: &str, build_command: &str, start_command: &str) -> Option<String> {
    let set: Vec<&str> = [
        ("build_command", build_command),
        ("start_command", start_command),
    ]
    .iter()
    .filter(|(_, c)| !c.is_empty())
    .map(|(n, _)| *n)
    .collect();
    (!set.is_empty()).then(|| {
        format!(
            "[build] Warning: Using the commands in {dockerfile}. The {} {} ignored because they only apply to automatic builds (Railpack).",
            set.join(" and "),
            if set.len() == 1 { "is" } else { "are" }
        )
    })
}

/// The first TCP port the built stage of a Dockerfile `EXPOSE`s (0:
/// none or unreadable).
async fn exposed(
    docker: &Docker,
    ws: &Workspace,
    dir: &str,
    name: &str,
    target: &str,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> u32 {
    let path = format!("{dir}/{name}");
    match quiet(
        docker,
        &ws.container,
        &["head", "-c", &MAX_FILE.to_string(), &path],
        cancel,
        scrub,
    )
    .await
    {
        Ok(r) if r.code == 0 => kubeify_core::deploy::railpack::dockerfile_port(
            &r.stdout,
            (!target.is_empty()).then_some(target),
        )
        .map_or(0, u32::from),
        _ => 0,
    }
}

/// The SSRF guard of a build: its Git source's rules, else the command's
/// own copy (`BuildImage.internal_networks`, an upload, n88).
pub(crate) fn network_rules(cmd: &pb::BuildImage) -> (&[String], &[String]) {
    match &cmd.source {
        Some(src) if cmd.context.is_none() => (&src.internal_networks, &src.allowed_hosts),
        _ => (&cmd.internal_networks, &cmd.allowed_hosts),
    }
}

/// Where a build's source comes from: a Git checkout, or a context
/// uploaded with `kubeify build` (n88).
enum Fetch<'a> {
    Git(&'a pb::GitSourceSpec, &'a GitUrl),
    Upload(&'a pb::BuildContextRef, &'a super::build_context::Clients),
}

#[allow(clippy::too_many_arguments)]
async fn build_in(
    docker: &Docker,
    ws: &Workspace,
    cmd: &pb::BuildImage,
    source: Fetch<'_>,
    registry: &pb::BuildRegistry,
    cache: Option<&str>,
    state_dir: &std::path::Path,
    scrub: &Scrubber,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::BuildImageResult, RuntimeError> {
    let mut extra: Vec<(String, Vec<u8>)> =
        vec![("docker/config.json".to_owned(), docker_config(registry))];
    for (k, v) in &cmd.secrets {
        extra.push((format!("secrets/{k}"), v.clone().into_bytes()));
    }
    let (keys, scanned, commit) = match source {
        Fetch::Git(src, url) => {
            stage(report, 10, "build", &format!("Downloading {}", src.url));
            let (keys, scanned) =
                prepare_git(docker, ws, src, url, extra, cancel, scrub, report).await?;
            let commit = fetch(docker, ws, src, url, cancel, scrub, report).await?;
            report.log(
                pb::log_chunk::Stream::System,
                &format!("[fetch] checked out {commit}"),
            );
            (keys, scanned, commit)
        }
        Fetch::Upload(c, clients) => {
            stage(report, 10, "build", "Unpacking the uploaded build files");
            write_secrets(docker, ws, &extra, cancel).await?;
            // The deployment's grant (one `BuildImage` per platform
            // group, each with its own build ID, shares it, n86).
            let grant = if c.deployment_id.is_empty() {
                cmd.build_id.as_str()
            } else {
                c.deployment_id.as_str()
            };
            super::build_context::fetch(docker, ws, c, grant, clients, cancel, report).await?;
            (Vec::new(), false, String::new())
        }
    };
    if !cmd.platforms.is_empty() {
        let have = supported_platforms(docker, ws, cancel).await;
        let missing: Vec<&String> = cmd
            .platforms
            .iter()
            .filter(|p| !have.iter().any(|h| h == *p))
            .collect();
        if !missing.is_empty() && !have.is_empty() {
            return Err(RuntimeError::new(
                "platform_unsupported",
                format!(
                    "The build server supports {}. To build for {}, set up QEMU on that server (for example, `docker run --privileged --rm tonistiigi/binfmt --install all`).",
                    have.join(", "),
                    missing
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
    }
    let mut result = pb::BuildImageResult {
        commit,
        host_keys: keys
            .iter()
            .map(|k| format!("{} {}", k.key_type, k.key))
            .collect(),
        host_keys_scanned: scanned,
        ..Default::default()
    };
    let n = cmd.images.len();
    let mut railpack_ready = false;
    for (i, img) in cmd.images.iter().enumerate() {
        let label = if img.component.is_empty() {
            String::new()
        } else {
            format!(" ({})", img.component)
        };
        let pct = 20 + u32::try_from(i * 70 / n).unwrap_or(0);
        let builder = if img.builder.is_empty() {
            SourceBuilder::Dockerfile
        } else {
            SourceBuilder::parse(&img.builder)
                .ok_or_else(|| RuntimeError::new("invalid_command", "unknown builder"))?
        };
        let dockerfile = match builder {
            SourceBuilder::Railpack => None,
            SourceBuilder::Dockerfile => Some(
                resolve_build_paths(docker, ws, &img.context, &img.dockerfile, cancel, scrub)
                    .await?,
            ),
            SourceBuilder::Auto => {
                let found =
                    find_dockerfile(docker, ws, &img.context, &img.dockerfile, cancel, scrub)
                        .await?;
                if found.is_none() {
                    report.log(
                        pb::log_chunk::Stream::System,
                        &format!(
                            "[build] No {} in the repository. Building automatically with Railpack.",
                            img.dockerfile
                        ),
                    );
                } else if let Some(w) =
                    commands_ignored(&img.dockerfile, &img.build_command, &img.start_command)
                {
                    report.log(pb::log_chunk::Stream::System, &w);
                }
                found
            }
        };
        let mut args: Vec<String> = vec![
            "buildctl".into(),
            "--addr".into(),
            format!("unix://{SOCKET_DIR}/buildkitd.sock"),
            "build".into(),
            "--progress=plain".into(),
        ];
        let mut exposed_port = 0;
        let used = if let Some((context, df_dir, df_name)) = dockerfile {
            exposed_port = exposed(docker, ws, &df_dir, &df_name, &img.target, cancel, scrub).await;
            args.extend([
                "--frontend=dockerfile.v0".into(),
                "--local".into(),
                format!("context={context}"),
                "--local".into(),
                format!("dockerfile={df_dir}"),
                "--opt".into(),
                format!("filename={df_name}"),
            ]);
            if !img.target.is_empty() {
                args.extend(["--opt".into(), format!("target={}", img.target)]);
            }
            for (k, v) in &img.build_args {
                args.extend(["--opt".into(), format!("build-arg:{k}={v}")]);
            }
            for k in cmd.secrets.keys() {
                args.extend([
                    "--secret".into(),
                    format!("id={k},src={SECRETS_DIR}/secrets/{k}"),
                ]);
            }
            Resolved::Dockerfile
        } else {
            let tools = cmd.railpack.as_ref().ok_or_else(|| {
                RuntimeError::new(
                    "invalid_command",
                    "Automatic builds need the selected version of the Railpack tools.",
                )
            })?;
            if !kubeify_core::validate::ImageRef::parse(&tools.frontend_image)
                .is_ok_and(|r| r.is_pinned())
            {
                return Err(RuntimeError::new(
                    "invalid_command",
                    "Automatic builds (Railpack) need an exact version of the frontend image.",
                ));
            }
            if cmd.platforms.len() > 1 {
                return Err(RuntimeError::new(
                    "railpack_single_platform",
                    format!(
                        "Automatic builds (Railpack) need one platform at a time here. You selected {}. Choose one platform or add a Dockerfile at {}.",
                        cmd.platforms.join(", "),
                        img.dockerfile
                    ),
                ));
            }
            let context = resolve_context(docker, ws, &img.context, cancel, scrub).await?;
            stage(
                report,
                pct,
                "build",
                &format!("Preparing the automatic build (Railpack){label}"),
            );
            if !railpack_ready {
                railpack::install(docker, ws, state_dir, tools, cancel, report).await?;
                railpack_ready = true;
            }
            // Every build variable reaches the plan (by name) and the
            // build (as a BuildKit secret); secret ones win a name clash.
            let mut vars: BTreeMap<String, String> = img
                .build_args
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, v) in &cmd.secrets {
                vars.insert(k.clone(), v.clone());
            }
            let config = vars
                .get(kubeify_core::deploy::railpack::CONFIG_FILE_VARIABLE)
                .filter(|c| !c.is_empty())
                .map_or(kubeify_core::deploy::railpack::CONFIG_FILE, String::as_str);
            railpack::check_config(docker, ws, &context, config, cancel).await?;
            railpack::write_vars(docker, ws, &vars, cancel).await?;
            let names: Vec<String> = vars.keys().cloned().collect();
            let out = railpack::plan_dir(i);
            let p = railpack::prepare(
                docker,
                ws,
                &context,
                &out,
                &names,
                &img.build_command,
                &img.start_command,
                false,
                cancel,
                scrub,
                &mut |stream, line| report.log(stream, line),
            )
            .await?;
            if p.exit_code != 0 {
                return Err(railpack::prepare_error(&p, builder, &img.dockerfile));
            }
            if p.plan_too_large {
                return Err(railpack::plan_too_large());
            }
            let plan = railpack::parse_plan(&p.plan)?;
            if let Ok(o) = kubeify_core::deploy::railpack::parse_prepare(&p.info, Some(&p.plan)) {
                let d = &o.detected;
                // The plan is unscrubbed; what is logged of it is not.
                report.log(
                    pb::log_chunk::Stream::System,
                    &scrub.scrub(&format!(
                        "[railpack] Detected {}{}{}. Start command: {}",
                        d.providers.join(" + "),
                        d.framework
                            .as_ref()
                            .map(|f| format!(" ({f})"))
                            .unwrap_or_default(),
                        d.language_version
                            .as_ref()
                            .map(|v| format!(" {v}"))
                            .unwrap_or_default(),
                        d.start_command.as_deref().unwrap_or("(none)")
                    )),
                );
            }
            if kubeify_core::deploy::railpack::uses_partial_secrets(&plan) {
                report.log(
                    pb::log_chunk::Stream::System,
                    "[railpack] Railpack checks some build variables using alpine:latest. Kubeify can’t lock that image to an exact version.",
                );
            }
            for img_ref in
                railpack::pin_plan(docker, ws, &out, &p.plan, &tools.image_pins, cancel).await?
            {
                report.log(
                    pb::log_chunk::Stream::System,
                    &format!("[railpack] This build uses {img_ref} as given. Kubeify hasn’t locked it to an exact version."),
                );
            }
            let resource: String = cmd
                .resource_id
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .take(64)
                .collect();
            args.extend([
                "--frontend=gateway.v0".into(),
                "--opt".into(),
                format!("source={}", tools.frontend_image),
                "--local".into(),
                format!("context={context}"),
                "--local".into(),
                format!("dockerfile={out}"),
                "--opt".into(),
                "filename=railpack-plan.json".into(),
                "--opt".into(),
                format!("build-arg:secrets-hash={}", railpack_secrets_hash(img)),
                "--opt".into(),
                format!("build-arg:cache-key={resource}"),
            ]);
            for k in vars.keys() {
                args.extend([
                    "--secret".into(),
                    format!("id={k},src={}", railpack::var_path(k)),
                ]);
            }
            Resolved::Railpack
        };
        args.extend([
            "--output".into(),
            format!("type=image,name={},push=true", img.push_ref),
            "--metadata-file".into(),
            format!("{SECRETS_DIR}/meta-{i}.json"),
        ]);
        if !cmd.platforms.is_empty() {
            args.extend([
                "--opt".into(),
                format!("platform={}", cmd.platforms.join(",")),
            ]);
        }
        if cmd.refresh_base {
            // Rebuild against updated base images: resolve each `FROM`
            // from its registry and run every step again.
            args.extend([
                "--no-cache".into(),
                "--opt".into(),
                "image-resolve-mode=pull".into(),
            ]);
            if i == 0 {
                report.log(
                    pb::log_chunk::Stream::System,
                    "[build] Rebuilding from updated base images without reusing earlier build steps.",
                );
            }
        }
        // Build cache (n87): the shared registry cache when the control
        // plane sent refs, else the local directory (`key` is the branch:
        // the volume at /cache is this resource's).
        let registry_cache = insights::registry_args(img, registry, cmd.refresh_base, &mut args)?;
        let local_cache = match (cache, &registry_cache) {
            (Some(key), None) => Some((
                key,
                insights::local_args(
                    docker,
                    ws,
                    cmd,
                    key,
                    &img.component,
                    &mut args,
                    cancel,
                    scrub,
                    report,
                )
                .await?,
            )),
            _ => None,
        };
        stage(
            report,
            pct,
            "build",
            &match used {
                Resolved::Dockerfile => format!("Building {}{label}", img.dockerfile),
                Resolved::Railpack => format!("Building automatically with Railpack{label}"),
            },
        );
        let mut progress = Progress::default();
        let mut steps = insights::StepParser::default();
        let r = run(
            docker,
            &ws.container,
            args,
            vec![format!("DOCKER_CONFIG={SECRETS_DIR}/docker")],
            None,
            cancel,
            scrub,
            &mut |stream, line| {
                steps.line(line);
                if progress.line(line) {
                    report.progress(
                        Some(pct + 5),
                        serde_json::json!({"stage": "push", "detail": format!("Uploading {}{label}", img.push_ref)}).to_string(),
                    );
                }
                report.log(stream, line);
            },
        )
        .await?;
        result.cached_steps += u32::try_from(progress.cached.len()).unwrap_or(0);
        result.total_steps += u32::try_from(progress.steps.len()).unwrap_or(0);
        if r.code != 0 {
            let all = format!("{}\n{}", r.stdout, r.stderr);
            let code = if all.contains("failed to push")
                || all.contains("unexpected status from PUT")
                || all.contains("401 Unauthorized")
                || all.contains("failed to authorize")
            {
                "push_failed"
            } else {
                "build_failed"
            };
            let tail: Vec<&str> = all
                .lines()
                .rev()
                .filter(|l| !l.trim().is_empty())
                .take(3)
                .collect();
            return Err(RuntimeError::new(
                code,
                format!(
                    "{} Details: {}",
                    if code == "push_failed" {
                        "Kubeify couldn’t upload the image."
                    } else {
                        "The build failed."
                    },
                    tail.into_iter()
                        .rev()
                        .collect::<Vec<_>>()
                        .join(" / ")
                        .chars()
                        .take(600)
                        .collect::<String>()
                ),
            ));
        }
        let meta = quiet(
            docker,
            &ws.container,
            &["cat", &format!("{SECRETS_DIR}/meta-{i}.json")],
            cancel,
            scrub,
        )
        .await?;
        let digest = serde_json::from_str::<serde_json::Value>(&meta.stdout)
            .ok()
            .and_then(|v| v["containerimage.digest"].as_str().map(str::to_owned))
            .filter(|d| d.starts_with("sha256:"))
            .ok_or_else(|| {
                RuntimeError::new(
                    "push_failed",
                    "BuildKit didn’t report the exact version it uploaded.",
                )
            })?;
        let parsed = kubeify_core::validate::ImageRef::parse(&img.push_ref)
            .map_err(|e| RuntimeError::new("invalid_command", e.to_string()))?;
        let d = kubeify_core::validate::Digest::parse(&digest)
            .map_err(|e| RuntimeError::new("push_failed", e.to_string()))?;
        let pinned = format!(
            "{}@{}",
            img.push_ref.split('@').next().unwrap_or_default(),
            d.as_str()
        );
        let _ = parsed;
        report.log(pb::log_chunk::Stream::System, &format!("[push] {pinned}"));
        insights::finish_image(
            docker,
            ws,
            steps,
            img,
            cmd,
            registry_cache,
            local_cache,
            registry,
            scrub,
            report,
            &mut result,
        )
        .await;
        result.images.push(pb::BuiltImage {
            component: img.component.clone(),
            digest,
            pinned,
            builder: used.as_str().to_owned(),
            exposed_port,
        });
        if let (Some(key), Some(_)) = (cache, local_cache) {
            let comp = if img.component.is_empty() {
                "_"
            } else {
                img.component.as_str()
            };
            let _ = quiet(
                docker,
                &ws.container,
                &[
                    "touch",
                    &format!("/cache/{key}/.last-used"),
                    &format!("/cache/{key}/{comp}"),
                ],
                cancel,
                scrub,
            )
            .await;
        }
    }
    stage(
        report,
        95,
        "push",
        &format!(
            "Images uploaded: {}, steps reused: {} of {}",
            result.images.len(),
            result.cached_steps,
            result.total_steps
        ),
    );
    Ok(result)
}

/// `BuildCacheClear`: removes a resource's build cache (its whole cache
/// volume, or one branch directory in it).
pub async fn clear_cache(
    rt: &Runtime,
    cmd: &pb::BuildCacheClear,
    image: &str,
) -> Result<pb::DockerRemoved, RuntimeError> {
    let Ok(resource) = uuid::Uuid::parse_str(&cmd.resource_id) else {
        return Err(RuntimeError::new("invalid_command", "bad resource ID"));
    };
    let branch = match cmd.cache_key.split_once('/') {
        _ if cmd.cache_key.is_empty() => None,
        Some((res, branch))
            if valid_cache_key(&cmd.cache_key)
                && uuid::Uuid::parse_str(res).ok() == Some(resource) =>
        {
            Some(branch.to_owned())
        }
        _ => return Err(RuntimeError::new("invalid_command", "bad cache key")),
    };
    let docker = rt.client()?;
    let volume = naming::build_cache_volume(resource);
    if docker.inspect_volume(&volume).await.is_err() {
        return Ok(pb::DockerRemoved::default());
    }
    let Some(branch) = branch else {
        // Everything: the volume goes (it is recreated by the next build).
        return match docker
            .remove_volume(
                &volume,
                Some(bollard::query_parameters::RemoveVolumeOptions { force: false }),
            )
            .await
        {
            Ok(()) => Ok(pb::DockerRemoved {
                containers: 0,
                volumes: 1,
                images: 0,
                ..Default::default()
            }),
            Err(e) if docker_status(&e) == Some(404) => Ok(pb::DockerRemoved::default()),
            Err(e) => Err(RuntimeError::docker(
                "build_cache_busy",
                "Clearing saved build files. A build may still be using them",
                &e,
            )),
        };
    };
    let mut rnd = [0_u8; 6];
    let _ = getrandom::fill(&mut rnd);
    let ws = Workspace::open(
        &docker,
        image,
        &format!("cc{}", hex(&rnd)),
        Mounts {
            cache: Some((volume, resource.to_string())),
            builder: None,
            limited: false,
        },
    )
    .await?;
    let never = CancellationToken::new();
    let r = quiet(
        &docker,
        &ws.container,
        &["rm", "-rf", &format!("/cache/{branch}")],
        &never,
        &Scrubber::default(),
    )
    .await;
    ws.close(&docker).await;
    match r {
        Ok(r) if r.code == 0 => Ok(pb::DockerRemoved {
            containers: 0,
            volumes: 0,
            images: 0,
            ..Default::default()
        }),
        Ok(r) => Err(RuntimeError::new("build_failed", r.stderr)),
        Err(e) => Err(e),
    }
}

/// Removes build containers and workspaces left by an interrupted agent
/// (not the daemon or caches).
pub async fn cleanup_stale(docker: &Docker) {
    if let Ok(list) = list_managed(docker, &[(naming::LABEL_ROLE, naming::ROLE_BUILD)]).await {
        for c in list {
            force_remove(docker, &summary_name(&c)).await;
        }
    }
}

/// Registry repository/tag check (used by the registry GC).
#[must_use]
pub fn valid_tag(repository: &str, tag: &str) -> bool {
    valid_registry_path(repository, true)
        && !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !tag.starts_with(['.', '-'])
}

/// Railpack's `secrets-hash` for an image: the control plane's fingerprint
/// of the build variables' revisions; from an older control plane (none
/// sent), a random one, so nothing derived from a value ever reaches the
/// command line or the image's build metadata.
fn railpack_secrets_hash(img: &pb::BuildImageSpec) -> String {
    if !img.secrets_hash.is_empty() {
        return img.secrets_hash.clone();
    }
    let mut b = [0_u8; 32];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uploads_keep_the_network_rules_of_builds() {
        let rules = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let git = pb::BuildImage {
            source: Some(pb::GitSourceSpec {
                internal_networks: rules(&["10.0.0.0/8"]),
                allowed_hosts: rules(&["git.internal"]),
                ..Default::default()
            }),
            internal_networks: rules(&["10.0.0.0/8"]),
            ..Default::default()
        };
        assert_eq!(network_rules(&git).1, ["git.internal"]);
        // An upload: no Git source, the command's own rules (never none).
        let upload = pb::BuildImage {
            context: Some(pb::BuildContextRef::default()),
            internal_networks: rules(&["10.0.0.0/8", "100.64.0.0/10"]),
            allowed_hosts: rules(&["registry.internal:5000"]),
            ..Default::default()
        };
        let (internal, allowed) = network_rules(&upload);
        assert_eq!(internal, ["10.0.0.0/8", "100.64.0.0/10"]);
        assert_eq!(allowed, ["registry.internal:5000"]);
    }

    #[test]
    fn daemon_limits_come_from_the_build_server_settings() {
        let cmd = |cpu: u32, mem_mb: u64| pb::BuildImage {
            builder_cpu_millis: cpu,
            builder_memory_bytes: mem_mb * 1024 * 1024,
            ..Default::default()
        };
        let l = DaemonLimits::of(&cmd(1500, 4096));
        assert_eq!(l.cpu_millis, 1500);
        assert_eq!(
            l.host_config(),
            (
                Some(1_500_000_000),
                Some(4096 * 1024 * 1024),
                Some(4096 * 1024 * 1024)
            )
        );
        // Unset or out of range: unlimited.
        assert_eq!(DaemonLimits::of(&cmd(0, 0)), DaemonLimits::default());
        assert_eq!(DaemonLimits::of(&cmd(10, 100)), DaemonLimits::default());
        assert_eq!(DaemonLimits::default().host_config(), (None, None, None));
    }

    fn split(scrub: &Scrubber, chunks: &[&[u8]]) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        let mut lines = OutputLines::new(scrub);
        for c in chunks {
            lines.push(c, &mut |l, t| out.push((l.to_owned(), t)));
        }
        lines.finish(&mut |l, t| out.push((l.to_owned(), t)));
        out
    }

    fn texts(v: &[(String, bool)]) -> Vec<&str> {
        v.iter().map(|(l, _)| l.as_str()).collect()
    }

    /// `\n`, `\r\n` (also split between chunks) and the final unterminated
    /// line; characters split between chunks stay whole.
    #[test]
    fn output_lines_split() {
        let s = Scrubber::default();
        let out = split(&s, &[b"one\ntw", b"o\r", b"\nthree\r\n\xc3", b"\xa9nd"]);
        assert_eq!(texts(&out), ["one", "two", "three", "\u{e9}nd"]);
        assert!(!out.last().unwrap().1);
        assert!(out[..3].iter().all(|(_, t)| *t));
        // A bare \r at the very end is a line.
        assert_eq!(texts(&split(&s, &[b"a\r"])), ["a"]);
    }

    /// Progress bars redrawn with bare `\r` show at most once per
    /// CR_LINE_EVERY; the final state (ended by `\n`) always shows.
    #[test]
    fn carriage_returns_are_throttled() {
        let s = Scrubber::default();
        let mut chunks: Vec<Vec<u8>> = (0..100).map(|i| format!("{i}%\r").into_bytes()).collect();
        chunks.push(b"done\n".to_vec());
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let out = split(&s, &refs);
        // The first redraw shows, the rest within the second are dropped.
        assert_eq!(texts(&out), ["0%", "done"]);
    }

    /// Output without breaks is shown in pieces of MAX_PARTIAL_LINE, not
    /// held whole; a secret across a piece boundary is still masked.
    #[test]
    fn long_output_is_cut_and_stays_scrubbed() {
        let s = Scrubber::default();
        let chunk = vec![b'x'; 4096];
        let chunks: Vec<&[u8]> = std::iter::repeat_n(chunk.as_slice(), 64).collect();
        let mut lines = OutputLines::new(&s);
        let mut out = Vec::new();
        for c in &chunks {
            lines.push(c, &mut |l, _| out.push(l.len()));
            assert!(lines.buf.len() < MAX_PARTIAL_LINE);
        }
        lines.finish(&mut |l, _| out.push(l.len()));
        assert_eq!(out.iter().sum::<usize>(), 64 * 4096);
        assert!(out.iter().all(|l| *l <= MAX_PARTIAL_LINE + 4096));
        // A secret straddling where a piece would end.
        let secret = "S3CRET-value-0123456789";
        let s = Scrubber::new([secret]);
        let mut text = "y".repeat(MAX_PARTIAL_LINE - 5);
        text.push_str(secret);
        text.push_str(&"z".repeat(MAX_PARTIAL_LINE));
        let bytes = text.as_bytes();
        // Fed so that a chunk ends in the middle of the secret.
        let mid = MAX_PARTIAL_LINE;
        let out = split(&s, &[&bytes[..mid], &bytes[mid..]]);
        let all: String = out.iter().map(|(l, _)| l.as_str()).collect();
        assert!(!all.contains("S3CRET"), "secret leaked across a cut");
        assert!(all.contains("[redacted]"));
        assert_eq!(all.len(), text.len() - secret.len() + "[redacted]".len());
    }

    /// Overlapping secrets split between chunks and across a piece
    /// boundary are masked as one span; a secret set past the size bound
    /// masks every piece and line whole.
    #[test]
    fn overlapping_secrets_across_cuts_and_oversized_sets() {
        let (a, b) = ("OVERLAP-secret-abcdef", "abcdef-second-SECRET");
        let s = Scrubber::new([a, b]);
        let mut text = "y".repeat(MAX_PARTIAL_LINE - 10);
        text.push_str("OVERLAP-secret-abcdef-second-SECRET");
        text.push_str(&"z".repeat(MAX_PARTIAL_LINE));
        text.push('\n');
        let bytes = text.as_bytes();
        // (Cut after the first value is complete but before the second
        // is, the rest of the second would show: see the report of the
        // 2026-12-16 known-issues pass; pre-existing.)
        for mid in [MAX_PARTIAL_LINE - 3, MAX_PARTIAL_LINE, MAX_PARTIAL_LINE + 4] {
            let out = split(&s, &[&bytes[..mid], &bytes[mid..]]);
            let all: String = out.iter().map(|(l, _)| l.as_str()).collect();
            assert!(
                !all.contains("OVERLAP") && !all.contains("second") && !all.contains("SECRET"),
                "split at {mid}: secret leaked"
            );
            assert_eq!(all.matches("[redacted]").count(), 1, "split at {mid}");
        }
        let big: Vec<String> = (0..80u32)
            .map(|i| format!("{i:08}{}", "q".repeat(64 * 1024)))
            .collect();
        let s = Scrubber::new(&big);
        let mut text = "public output ".repeat(3 * MAX_PARTIAL_LINE / 14);
        text.push_str("\nmore\n");
        let chunks: Vec<&[u8]> = text.as_bytes().chunks(4096).collect();
        let out = split(&s, &chunks);
        assert!(out.len() > 3, "{}", out.len());
        assert!(out.iter().all(|(l, _)| l == "[redacted]"), "{out:?}");
    }

    #[test]
    fn resolved_build_paths_stay_in_the_workspace() {
        assert_eq!(
            parse_build_paths("ok:/workspace\nok:/workspace/Dockerfile"),
            Some((
                "/workspace".into(),
                "/workspace".into(),
                "Dockerfile".into()
            ))
        );
        assert_eq!(
            parse_build_paths("ok:/workspace/app\nok:/workspace/docker/prod.Dockerfile"),
            Some((
                "/workspace/app".into(),
                "/workspace/docker".into(),
                "prod.Dockerfile".into()
            ))
        );
        for bad in [
            "ok:/cache\nok:/workspace/Dockerfile",
            "ok:/workspace\nok:/run/kubeify/docker/config.json",
            "ok:/workspacex\nok:/workspace/Dockerfile",
            "ok:/workspace\nok:/workspace",
            "ok:/workspace/../cache\nok:/workspace/D",
            "ok:/workspace\nok:/workspace/D\nok:/extra",
            "/workspace\n/workspace/D",
        ] {
            assert_eq!(parse_build_paths(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn internal_git_and_registry_hosts_are_refused() {
        let internal = vec!["10.213.128.0/17".to_owned()];
        for (host, code) in [
            ("127.0.0.1", "host_not_allowed"),
            ("169.254.169.254", "host_not_allowed"),
            ("10.213.128.1", "host_not_allowed"),
            ("[fd00:ec2::254]", "host_not_allowed"),
            ("localhost", "host_not_allowed"),
        ] {
            let e = check_host("Git host", host, 22, &internal, &[])
                .await
                .unwrap_err();
            assert_eq!(e.code, code, "{host}");
        }
        // Ordinary LAN hosts are fine; mesh hosts only when allowlisted;
        // loopback never.
        check_host("Git host", "10.0.0.5", 22, &internal, &[])
            .await
            .unwrap();
        check_host(
            "Git host",
            "10.213.128.1",
            22,
            &internal,
            &["10.213.128.1".into()],
        )
        .await
        .unwrap();
        assert!(
            check_host(
                "Git host",
                "127.0.0.1",
                22,
                &internal,
                &["127.0.0.1".into()]
            )
            .await
            .is_err()
        );
        // A name the guard cannot resolve fails closed (retryable code),
        // instead of letting the tool's own lookup be the first one.
        for (what, code) in [
            ("Git host", "git_unreachable"),
            ("registry", "registry_unreachable"),
        ] {
            for addrs in [
                Err("temporary failure in name resolution".to_owned()),
                Ok(vec![]),
            ] {
                let e = guard_addresses(what, "git.example.com", 443, addrs, &internal, &[])
                    .unwrap_err();
                assert_eq!(e.code, code, "{what}");
                assert!(e.message.contains("could not resolve"), "{}", e.message);
            }
        }
        guard_addresses(
            "registry",
            "registry.example.com",
            443,
            Ok(vec!["192.0.2.10".parse().unwrap()]),
            &internal,
            &[],
        )
        .unwrap();
        assert_eq!(registry_host("ghcr.io"), ("ghcr.io".into(), 443));
        assert_eq!(registry_host("10.0.0.5:5000"), ("10.0.0.5".into(), 5000));
        assert_eq!(registry_host("[fd00::1]:5000"), ("fd00::1".into(), 5000));
        // Remote chatter never reaches the user.
        let e = git_error(
            "remote: <h1>Internal admin</h1>\nremote: build 1.2\nfatal: repository 'x' not found\n",
        );
        assert_eq!(e.message, "git: fatal: repository 'x' not found");
    }

    #[test]
    fn detection_containers_are_recognised() {
        let c = |name: &str, labels: &[(&str, &str)]| bollard::models::ContainerSummary {
            names: Some(vec![format!("/{name}")]),
            labels: Some(
                labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ),
            ..Default::default()
        };
        let role = (naming::LABEL_ROLE, naming::ROLE_BUILD);
        assert!(is_detection(&c(
            "kubeify-build-dabc",
            &[role, (naming::LABEL_SCRATCH, naming::SCRATCH_DETECT)]
        )));
        // Left by an agent before the label.
        assert!(is_detection(&c(
            "kubeify-build-dabc",
            &[role, (naming::LABEL_BUILD, "dabc")]
        )));
        // A build whose ID starts with d (it has an org), a Git lookup, a
        // cache clean-up.
        assert!(!is_detection(&c(
            "kubeify-build-d0f3",
            &[
                role,
                (naming::LABEL_BUILD, "d0f3"),
                (naming::LABEL_BUILD_ORG, "o")
            ]
        )));
        assert!(!is_detection(&c(
            "kubeify-build-rabc",
            &[role, (naming::LABEL_BUILD, "rabc")]
        )));
        assert!(!is_detection(&c(
            "kubeify-build-ccabc",
            &[role, (naming::LABEL_BUILD, "ccabc")]
        )));
    }

    /// Fork pull requests build on the org's separate untrusted daemon:
    /// another container, state volume (layer cache and cache mounts),
    /// socket and network than the org's trusted builds, labelled so the
    /// sweeper and the firewall know it.
    #[test]
    fn untrusted_builds_get_their_own_daemon() {
        let id = uuid::Uuid::now_v7();
        let org = id.to_string();
        let t = Builder::of(&org, false).unwrap();
        let u = Builder::of(&org, true).unwrap();
        assert_eq!(t.container, naming::buildkit_container(id));
        assert_eq!(t.state, naming::buildkit_state_volume(id));
        assert_eq!(t.network, naming::build_network(id));
        for (a, b) in [
            (&t.container, &u.container),
            (&t.state, &u.state),
            (&t.socket, &u.socket),
            (&t.network, &u.network),
        ] {
            assert_ne!(a, b);
            assert!(b.ends_with("-untrusted"), "{b}");
        }
        // Network names stay short (the existing per-org bound).
        assert!(u.network.len() <= 64, "{}", u.network);
        assert_eq!(
            u.network_labels()
                .get(naming::LABEL_BUILD_TRUST)
                .map(String::as_str),
            Some(naming::BUILD_TRUST_UNTRUSTED)
        );
        assert!(!t.network_labels().contains_key(naming::LABEL_BUILD_TRUST));
        assert_eq!(
            u.network_labels()
                .get(naming::LABEL_ROLE)
                .map(String::as_str),
            Some(naming::ROLE_BUILDKIT),
            "still a build bridge for the firewall"
        );
        // The usage record tells the two apart.
        assert_ne!(t.key(), u.key());
        assert_eq!(Builder::of_key(&u.key()).unwrap().container, u.container);
        assert_eq!(Builder::of_key(&t.key()).unwrap().container, t.container);
        assert!(Builder::of_key(&format!("{org}:other")).is_err());
        assert!(Builder::of("not-an-org", true).is_err());
    }

    /// Round 3 (T2): an upload's containers and volumes belong to the
    /// command building it in this process; without one they are swept,
    /// whatever containers exist.
    #[test]
    fn uploads_are_swept_unless_a_command_owns_them() {
        let org = uuid::Uuid::now_v7().to_string();
        let build = "0190c0de0000700080000000000000ff";
        let l = HashMap::from([
            (
                naming::LABEL_BUILD_TRUST.to_owned(),
                naming::BUILD_TRUST_UPLOAD.to_owned(),
            ),
            (naming::LABEL_BUILD_ORG.to_owned(), org.clone()),
            (naming::LABEL_BUILD.to_owned(), build.to_owned()),
        ]);
        assert_eq!(
            orphaned_upload(&l, &|_| false),
            Some((org.clone(), build.to_owned()))
        );
        assert_eq!(orphaned_upload(&l, &|_| true), None);
        // A fork's or an org's daemon is never an upload's.
        let mut fork = l.clone();
        fork.insert(
            naming::LABEL_BUILD_TRUST.to_owned(),
            naming::BUILD_TRUST_UNTRUSTED.to_owned(),
        );
        assert_eq!(orphaned_upload(&fork, &|_| false), None);
        // The process record: held while a command runs, released after.
        assert!(!upload_owned(build));
        {
            let _a = UploadClaim::try_new(build).unwrap();
            let b = UploadClaim::try_new(build).unwrap();
            assert!(upload_owned(build));
            drop(b);
            assert!(upload_owned(build), "another command still builds it");
        }
        assert!(!upload_owned(build));
        assert_eq!(
            orphaned_upload(&l, &|b| upload_owned(b)),
            Some((org, build.to_owned()))
        );
    }

    /// Round 4 (U3): one state per build for commands and the sweep. A
    /// claim blocks a reservation, a reservation blocks a claim until it is
    /// released, and then the claim proceeds.
    #[test]
    fn claims_and_sweep_reservations_exclude_each_other() {
        let build = "0190c0de0000700080000000000000ee";
        let claim = UploadClaim::try_new(build).unwrap();
        assert!(
            SweepReservation::try_new(build).is_none(),
            "claimed: not swept"
        );
        drop(claim);
        let held = SweepReservation::try_new(build).unwrap();
        assert!(!upload_owned(build), "a reservation is no owner");
        assert!(UploadClaim::try_new(build).is_none(), "reserved: wait");
        assert!(
            SweepReservation::try_new(build).is_none(),
            "one sweep at a time"
        );
        drop(held);
        let claim = UploadClaim::try_new(build).unwrap();
        assert!(upload_owned(build));
        drop(claim);
        assert!(!upload_owned(build));
        // A command waiting for the sweep gets its claim once released.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let held = SweepReservation::try_new(build).unwrap();
            let cancel = CancellationToken::new();
            let waiter = UploadClaim::acquire(build, &cancel);
            tokio::pin!(waiter);
            assert!(
                tokio::time::timeout(Duration::from_millis(300), &mut waiter)
                    .await
                    .is_err(),
                "it waits while the sweep holds the build"
            );
            drop(held);
            let claim = waiter.await.unwrap();
            assert!(upload_owned(build));
            drop(claim);
        });
    }

    /// Round 4 (U4): only names of the former per-upload networks.
    #[test]
    fn former_upload_networks_are_recognized_by_name() {
        let org = uuid::Uuid::now_v7();
        let name = format!("kubeify-build-{}-u0123456789ab", org.simple());
        assert_eq!(legacy_upload_network_org(&name), Some(org));
        for other in [
            naming::untrusted_build_network(org),
            naming::build_network(org),
            format!("kubeify-build-{}-u0123", org.simple()),
            "kubeify-build-x-u0123456789ab".to_owned(),
            "someone-else".to_owned(),
        ] {
            assert_eq!(legacy_upload_network_org(&other), None, "{other}");
        }
    }

    /// Council round 2 (R2): each upload builds on a daemon of its own —
    /// not the org's, not the untrusted one forks use, not another
    /// upload's — labelled with its build so the sweeper removes it when
    /// the build is gone, and still a build bridge for the firewall.
    #[test]
    fn uploads_get_a_daemon_of_their_own() {
        let id = uuid::Uuid::now_v7();
        let org = id.to_string();
        let t = Builder::of(&org, false).unwrap();
        let fork = Builder::of(&org, true).unwrap();
        let a = Builder::for_upload(&org, "0190c0de00007000800000000000000a").unwrap();
        let b = Builder::for_upload(&org, "0190c0de00007000800000000000000b").unwrap();
        for other in [&t, &fork, &b] {
            assert_ne!(a.container, other.container);
            assert_ne!(a.state, other.state);
            assert_ne!(a.socket, other.socket);
        }
        assert!(a.container.len() <= 64, "{}", a.container);
        // Round 3 (T1): on the org's untrusted bridge, exactly as
        // `prepare_networks` creates it (the firewall classified it before
        // the command ran), never a network of its own.
        assert_eq!(a.network, fork.network);
        assert_eq!(a.network, naming::untrusted_build_network(id));
        assert_eq!(a.network_labels(), fork.network_labels());
        // Its own containers and volumes say whose build they are.
        let own = labels(&a.own_labels());
        assert_eq!(
            own.get(naming::LABEL_BUILD_TRUST).map(String::as_str),
            Some(naming::BUILD_TRUST_UPLOAD)
        );
        assert_eq!(
            own.get(naming::LABEL_BUILD).map(String::as_str),
            Some("0190c0de00007000800000000000000a")
        );
        // The same build always names the same daemon (a retried command
        // finds and removes it).
        assert_eq!(
            Builder::for_upload(&org, "0190c0de00007000800000000000000a")
                .unwrap()
                .container,
            a.container
        );
    }

    #[test]
    fn ignored_commands_are_reported() {
        assert_eq!(commands_ignored("Dockerfile", "", ""), None);
        let w = commands_ignored("web/Dockerfile", "npm run build", "").unwrap();
        assert!(w.contains("web/Dockerfile"), "{w}");
        assert!(w.contains("build_command is ignored"), "{w}");
        let w = commands_ignored("Dockerfile", "make", "./run").unwrap();
        assert!(
            w.contains("build_command and start_command are ignored"),
            "{w}"
        );
    }

    #[test]
    fn scratch_limits_are_bounded() {
        let (memory, cpus, pids) = SCRATCH_LIMITS;
        assert!(memory > 0 && memory <= 4 * 1024 * 1024 * 1024);
        // The workspace tmpfs counts against the memory limit: room is
        // left for git and Railpack.
        assert!(SCRATCH_WORKSPACE_BYTES > 0 && SCRATCH_WORKSPACE_BYTES <= memory / 2);
        assert!(DETECTION_MAX_AGE > Duration::from_secs(320 + 120));
        assert!(cpus > 0 && pids > 0);
        assert_eq!(
            DETECTIONS.available_permits(),
            kubeify_core::deploy::build::MAX_DETECTIONS_PER_SERVER as usize
        );
    }

    #[test]
    fn ls_remote_parsing() {
        let out = "aaaa\trefs/heads/main\nbbbb\trefs/tags/v1\ncccc\trefs/tags/v1^{}\n";
        assert_eq!(pick_ls_remote(out, "main").as_deref(), Some("aaaa"));
        assert_eq!(
            pick_ls_remote(out, "v1").as_deref(),
            Some("cccc"),
            "annotated tags peel"
        );
        assert_eq!(pick_ls_remote(out, "nope"), None);
    }

    #[test]
    fn errors_are_classified() {
        let full = git_error("error: unable to write file x: No space left on device");
        assert_eq!(
            full.code, "disk_full",
            "builds and lookups: the server's disk"
        );
        assert!(full.message.contains("build server ran out of disk space"));
        assert_eq!(workspace_full(full).code, "workspace_full");
        assert_eq!(
            workspace_full(git_error("fatal: nope")).code,
            "git_fetch_failed"
        );
        assert_eq!(
            git_error("Host key verification failed.\nfatal: Could not read").code,
            "git_host_key_changed"
        );
        assert_eq!(
            git_error("git@h: Permission denied (publickey).").code,
            "git_auth_failed"
        );
        assert_eq!(
            git_error("fatal: couldn't find remote ref nope").code,
            "git_ref_not_found"
        );
        assert_eq!(
            git_error("ssh: Could not resolve host: x").code,
            "git_unreachable"
        );
        assert_eq!(git_error("something else").code, "git_fetch_failed");
    }

    #[test]
    fn progress_and_config() {
        let mut p = Progress::default();
        assert!(!p.line("#5 [2/3] RUN echo hi"));
        assert!(!p.line("#5 CACHED"));
        assert!(p.line("#9 exporting to image"));
        assert!(!p.line("#9 pushing layers"));
        assert_eq!(p.steps.len(), 1);
        assert_eq!(p.cached.len(), 1);
        let r = pb::BuildRegistry {
            address: "10.0.0.1:5000".into(),
            token: "tok".into(),
            ca_pem: b"pem".to_vec(),
            ..Default::default()
        };
        assert!(buildkitd_config(Some(&r)).contains("[registry.\"10.0.0.1:5000\"]"));
        let cfg: serde_json::Value = serde_json::from_slice(&docker_config(&r)).unwrap();
        assert_eq!(cfg["auths"]["10.0.0.1:5000"]["registrytoken"], "tok");
        assert!(valid_cache_key("0190abc/ff00"));
        assert!(!valid_cache_key("../x"));
        assert!(!valid_cache_key("a/b/c"));
        assert!(valid_tag("org/app", "0190abc"));
        assert!(!valid_tag("org/../x", "t"));
        assert!(!valid_tag("org/app", "../t"));
        let env = git_env(&GitUrl::parse("git@h.example:a/b").unwrap(), true, false);
        assert!(env.iter().any(|e| e.contains("StrictHostKeyChecking=yes")));
        assert!(
            env.iter().all(|e| !e.contains("BEGIN")),
            "no key material in the environment"
        );
        let env = git_env(
            &GitUrl::parse("https://h.example/a/b").unwrap(),
            false,
            true,
        );
        assert!(env.contains(&"GIT_CONFIG_COUNT=2".to_owned()), "{env:?}");
        assert!(env.contains(&"GIT_CONFIG_KEY_0=http.followRedirects".to_owned()));
        assert!(env.contains(&"GIT_CONFIG_VALUE_0=false".to_owned()));
        assert!(env.contains(&"GIT_CONFIG_KEY_1=credential.helper".to_owned()));
    }

    /// A Git server that redirects elsewhere: Git with Kubeify's
    /// environment never contacts the redirect target.
    #[test]
    fn git_does_not_follow_redirects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        // The redirect target answers (a regression fails, never hangs).
        std::thread::spawn(move || {
            for c in target.incoming() {
                let Ok(mut c) = c else { continue };
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = c.read(&mut buf);
                let _ = c.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let redirect = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = redirect.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for c in redirect.incoming().take(4) {
                let Ok(mut c) = c else { continue };
                let mut buf = [0u8; 2048];
                let _ = c.read(&mut buf);
                let _ = write!(
                    c,
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/x.git/info/refs?service=git-upload-pack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        let url = format!("http://127.0.0.1:{port}/x.git");
        let home = tempfile::tempdir().unwrap();
        let mut cmd = std::process::Command::new("git");
        cmd.args(["ls-remote", &url]).env_clear();
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        for e in git_env(
            &GitUrl::parse("https://h.example/x.git").unwrap(),
            false,
            false,
        ) {
            if let Some((k, v)) = e.split_once('=') {
                cmd.env(k, v);
            }
        }
        cmd.env("HOME", home.path());
        let out = cmd.output().unwrap();
        assert!(!out.status.success());
        assert_eq!(hits.load(Ordering::SeqCst), 0, "{out:?}");
    }
}
