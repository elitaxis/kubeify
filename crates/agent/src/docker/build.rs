//! Builds (Phase 3): Git fetches and BuildKit builds on a build server.
//!
//! ```text
//!  kubeify-buildkitd   BuildKit daemon (privileged, Kubeify-managed, pinned image)
//!    state volume      its own layer cache (garbage-collected to a size)
//!    socket volume     /run/buildkit/buildkitd.sock (never a TCP port: RUN
//!                      steps share the daemon's network and must not reach it)
//!  kubeify-build-<id>  one container per build (same image: git, ssh, buildctl)
//!    /workspace        scratch volume: the checkout at the pinned commit
//!    /cache            per resource/branch cache exports (LRU, size-capped)
//!    /run/kubeify      tmpfs (0700): deploy key, known_hosts, HTTPS token,
//!                      registry credentials, BuildKit secrets — written
//!                      through `docker exec` stdin, never in argv/env
//! ```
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
use kubeify_proto::agent::v1 as pb;
use sha2::Digest as _;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::{Report, Runtime, RuntimeError, docker_status, list_managed, stage, summary_name};

/// The BuildKit socket inside the daemon and build containers.
const SOCKET_DIR: &str = "/run/buildkit";
/// Volume sharing the BuildKit socket.
const SOCKET_VOLUME: &str = "kubeify-buildkit-run";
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
    stdin: Option<Vec<u8>>,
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
        if let Some(data) = stdin {
            input.write_all(&data).await.map_err(|e| {
                RuntimeError::new(
                    "build_failed",
                    format!("writing to the build container: {e}"),
                )
            })?;
            let _ = input.shutdown().await;
        }
        drop(input);
        let mut partial: HashMap<bool, String> = HashMap::new();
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
            let text = String::from_utf8_lossy(&bytes);
            let buf = partial.entry(is_err).or_default();
            buf.push_str(&text);
            while let Some(i) = buf.find('\n') {
                let line: String = buf.drain(..=i).collect();
                let line = scrub.scrub(line.trim_end_matches(['\n', '\r']));
                let (stream, cap) = if is_err {
                    (pb::log_chunk::Stream::Stderr, &mut ran.stderr)
                } else {
                    (pb::log_chunk::Stream::Stdout, &mut ran.stdout)
                };
                if cap.len() < 1024 * 1024 {
                    cap.push_str(&line);
                    cap.push('\n');
                }
                on_line(stream, &line);
            }
        }
        for (is_err, rest) in partial {
            if !rest.is_empty() {
                let line = scrub.scrub(&rest);
                let (stream, cap) = if is_err {
                    (pb::log_chunk::Stream::Stderr, &mut ran.stderr)
                } else {
                    (pb::log_chunk::Stream::Stdout, &mut ran.stdout)
                };
                cap.push_str(&line);
                on_line(stream, &line);
            }
        }
    }
    let inspect = docker
        .inspect_exec(&created.id)
        .await
        .map_err(|e| RuntimeError::docker("build_failed", "exec in the build container", &e))?;
    ran.code = inspect.exit_code.unwrap_or(-1);
    Ok(ran)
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

/// Starts (or reuses) the BuildKit daemon. A configuration change
/// recreates it only when no build is running.
async fn ensure_buildkitd(
    docker: &Docker,
    image: &str,
    keep_bytes: u64,
    registry: Option<&pb::BuildRegistry>,
    report: &dyn Report,
) -> Result<(), RuntimeError> {
    super::ensure_network(
        docker,
        naming::BUILD_NETWORK,
        labels(&[(naming::LABEL_ROLE, naming::ROLE_BUILDKIT)]),
    )
    .await?;
    ensure_volume(
        docker,
        naming::BUILDKIT_STATE_VOLUME,
        &[(naming::LABEL_ROLE, naming::ROLE_BUILDKIT)],
    )
    .await?;
    ensure_volume(
        docker,
        SOCKET_VOLUME,
        &[(naming::LABEL_ROLE, naming::ROLE_BUILDKIT)],
    )
    .await?;
    let config = buildkitd_config(registry);
    let keep_mb = (keep_bytes / (1024 * 1024)).max(512);
    let mut h = sha2::Sha256::new();
    h.update(image.as_bytes());
    h.update(config.as_bytes());
    h.update(keep_mb.to_le_bytes());
    if let Some(r) = registry {
        h.update(&r.ca_pem);
    }
    let hash = hex(&h.finalize()[..12]);
    let current = docker
        .inspect_container(
            naming::BUILDKIT_CONTAINER,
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
        let busy = !list_managed(docker, &[(naming::LABEL_ROLE, naming::ROLE_BUILD)])
            .await?
            .is_empty();
        if same || busy {
            if !same {
                report.log(
                    pb::log_chunk::Stream::System,
                    "[build] the BuildKit daemon's settings changed; it is restarted once no build runs",
                );
            }
            if !running {
                docker
                    .start_container(
                        naming::BUILDKIT_CONTAINER,
                        None::<bollard::query_parameters::StartContainerOptions>,
                    )
                    .await
                    .map_err(|e| RuntimeError::docker("builder_failed", "starting BuildKit", &e))?;
            }
            return wait_buildkitd(docker).await;
        }
        report.log(
            pb::log_chunk::Stream::System,
            "[build] updating the BuildKit daemon",
        );
        force_remove(docker, naming::BUILDKIT_CONTAINER).await;
    }
    super::pull(docker, image, None, &super::ops::Quiet).await?;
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
        labels: Some(labels(&[
            (naming::LABEL_ROLE, naming::ROLE_BUILDKIT),
            (naming::LABEL_CONFIG_HASH, &hash),
        ])),
        host_config: Some(HostConfig {
            // BuildKit needs privileges to create build containers
            // (namespaces, overlay mounts). It is Kubeify's own
            // infrastructure, never a user workload.
            privileged: Some(true),
            network_mode: Some(naming::BUILD_NETWORK.to_owned()),
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            }),
            mounts: Some(vec![
                Mount {
                    target: Some("/var/lib/buildkit".into()),
                    source: Some(naming::BUILDKIT_STATE_VOLUME.into()),
                    typ: Some(MountTypeEnum::VOLUME),
                    ..Default::default()
                },
                Mount {
                    target: Some(SOCKET_DIR.into()),
                    source: Some(SOCKET_VOLUME.into()),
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
                name: Some(naming::BUILDKIT_CONTAINER.to_owned()),
                platform: String::new(),
            }),
            body,
        )
        .await
    {
        Ok(_) => {}
        // Created concurrently by another build.
        Err(e) if docker_status(&e) == Some(409) => return wait_buildkitd(docker).await,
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
            naming::BUILDKIT_CONTAINER,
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
            naming::BUILDKIT_CONTAINER,
            None::<bollard::query_parameters::StartContainerOptions>,
        )
        .await
        .map_err(|e| RuntimeError::docker("builder_failed", "starting BuildKit", &e))?;
    wait_buildkitd(docker).await
}

/// Waits until the daemon answers on its socket.
async fn wait_buildkitd(docker: &Docker) -> Result<(), RuntimeError> {
    let never = CancellationToken::new();
    let none = Scrubber::default();
    let mut last = String::new();
    for _ in 0..60 {
        if let Ok(r) = quiet(
            docker,
            naming::BUILDKIT_CONTAINER,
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

/// A build container with its workspace; removed (with the workspace) by
/// [`Workspace::close`].
struct Workspace {
    container: String,
    volume: String,
}

impl Workspace {
    async fn open(
        docker: &Docker,
        image: &str,
        id: &str,
        with_cache: bool,
        with_socket: bool,
    ) -> Result<Self, RuntimeError> {
        let container = format!("kubeify-build-{id}");
        let volume = format!("kubeify-build-{id}-ws");
        // Leftovers of an interrupted attempt.
        force_remove(docker, &container).await;
        ensure_volume(
            docker,
            &volume,
            &[
                (naming::LABEL_ROLE, naming::ROLE_BUILD),
                (naming::LABEL_BUILD, id),
            ],
        )
        .await?;
        super::ensure_network(
            docker,
            naming::BUILD_NETWORK,
            labels(&[(naming::LABEL_ROLE, naming::ROLE_BUILDKIT)]),
        )
        .await?;
        let mut mounts = vec![
            Mount {
                target: Some("/workspace".into()),
                source: Some(volume.clone()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            },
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
        if with_cache {
            ensure_volume(
                docker,
                naming::BUILD_CACHE_VOLUME,
                &[(naming::LABEL_ROLE, naming::ROLE_BUILD)],
            )
            .await?;
            mounts.push(Mount {
                target: Some("/cache".into()),
                source: Some(naming::BUILD_CACHE_VOLUME.into()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            });
        }
        if with_socket {
            mounts.push(Mount {
                target: Some(SOCKET_DIR.into()),
                source: Some(SOCKET_VOLUME.into()),
                typ: Some(MountTypeEnum::VOLUME),
                ..Default::default()
            });
        }
        super::pull(docker, image, None, &super::ops::Quiet).await?;
        let body = ContainerCreateBody {
            image: Some(image.to_owned()),
            entrypoint: Some(vec!["/bin/sh".into(), "-c".into()]),
            cmd: Some(vec![
                "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done".into(),
            ]),
            working_dir: Some("/workspace".into()),
            labels: Some(labels(&[
                (naming::LABEL_ROLE, naming::ROLE_BUILD),
                (naming::LABEL_BUILD, id),
            ])),
            host_config: Some(HostConfig {
                network_mode: Some(naming::BUILD_NETWORK.to_owned()),
                mounts: Some(mounts),
                log_config: Some(log_config()),
                ..Default::default()
            }),
            ..Default::default()
        };
        docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(container.clone()),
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
                &container,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .map_err(|e| {
                RuntimeError::docker("build_failed", "starting the build container", &e)
            })?;
        Ok(Self { container, volume })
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
        Some(secret_tar(files)),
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
    let code = if s.contains("host key verification failed")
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
    let tail: Vec<&str> = stderr
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(4)
        .collect();
    let msg = tail.into_iter().rev().collect::<Vec<_>>().join(" / ");
    RuntimeError::new(
        code,
        format!("git: {}", msg.chars().take(600).collect::<String>()),
    )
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
/// HTTPS with a credential helper reading the token from the tmpfs.
fn git_env(url: &GitUrl, has_key: bool, has_token: bool) -> Vec<String> {
    let mut env = vec![
        "GIT_TERMINAL_PROMPT=0".to_owned(),
        "GIT_ASKPASS=/bin/false".to_owned(),
        "HOME=/run/kubeify".to_owned(),
    ];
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
        env.push("GIT_CONFIG_COUNT=1".to_owned());
        env.push("GIT_CONFIG_KEY_0=credential.helper".to_owned());
        env.push(format!(
            "GIT_CONFIG_VALUE_0=!f() {{ echo \"username=$(cat {SECRETS_DIR}/https_user)\"; echo \"password=$(cat {SECRETS_DIR}/https_token)\"; }}; f"
        ));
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
    let ws = Workspace::open(&docker, &src.helper_image, &format!("r{id}"), false, false).await?;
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

/// Evicts the least recently used branch caches of a resource until it
/// fits `max_bytes` (the cache in use is kept).
async fn evict_cache(
    docker: &Docker,
    ws: &Workspace,
    resource: &str,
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
            "cd \"/cache/$1\" 2>/dev/null || exit 0; for d in */; do d=${d%/}; [ -d \"$d\" ] || continue; s=$(du -sk \"$d\" | cut -f1); t=$(stat -c %Y \"$d/.last-used\" 2>/dev/null || stat -c %Y \"$d\"); echo \"$t $s $d\"; done",
            "lru",
            resource,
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
        if name == keep || !valid_cache_key(&format!("{resource}/{name}")) {
            continue;
        }
        let path = format!("/cache/{resource}/{name}");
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
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::BuildImageResult, RuntimeError> {
    let src = cmd
        .source
        .as_ref()
        .ok_or_else(|| RuntimeError::new("invalid_command", "no source"))?;
    let url = parse_git_url(src)?;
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
    }
    for k in cmd.secrets.keys() {
        if !kubeify_core::deploy::build::valid_arg_name(k) {
            return Err(RuntimeError::new(
                "invalid_command",
                format!("secret id {k}"),
            ));
        }
    }
    let cache = (!cmd.cache_key.is_empty() && cmd.cache_max_bytes > 0)
        .then(|| cmd.cache_key.clone())
        .filter(|k| valid_cache_key(k));
    let mut secrets = git_scrubber(src);
    secrets.extend(cmd.secrets.values().cloned());
    secrets.extend(
        [registry.password.clone(), registry.token.clone()]
            .into_iter()
            .filter(|s| !s.is_empty()),
    );
    let scrub = Scrubber::new(secrets);
    let docker = rt.client()?;

    stage(report, 5, "build", "preparing the builder");
    ensure_buildkitd(
        &docker,
        &cmd.buildkit_image,
        cmd.builder_keep_bytes,
        Some(registry),
        report,
    )
    .await?;
    let ws = Workspace::open(&docker, &cmd.buildkit_image, &id, cache.is_some(), true).await?;
    let out = build_in(
        &docker,
        &ws,
        cmd,
        src,
        &url,
        registry,
        cache.as_deref(),
        &scrub,
        report,
        cancel,
    )
    .await;
    if let (Some(key), Ok(_)) = (&cache, &out) {
        let (resource, branch) = key.split_once('/').unwrap_or((key.as_str(), ""));
        let never = CancellationToken::new();
        evict_cache(
            &docker,
            &ws,
            resource,
            branch,
            cmd.cache_max_bytes,
            &never,
            report,
        )
        .await;
    }
    ws.close(&docker).await;
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn build_in(
    docker: &Docker,
    ws: &Workspace,
    cmd: &pb::BuildImage,
    src: &pb::GitSourceSpec,
    url: &GitUrl,
    registry: &pb::BuildRegistry,
    cache: Option<&str>,
    scrub: &Scrubber,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::BuildImageResult, RuntimeError> {
    let mut extra: Vec<(String, Vec<u8>)> =
        vec![("docker/config.json".to_owned(), docker_config(registry))];
    for (k, v) in &cmd.secrets {
        extra.push((format!("secrets/{k}"), v.clone().into_bytes()));
    }
    stage(report, 10, "build", &format!("fetching {}", src.url));
    let (keys, scanned) = prepare_git(docker, ws, src, url, extra, cancel, scrub, report).await?;
    let commit = fetch(docker, ws, src, url, cancel, scrub, report).await?;
    report.log(
        pb::log_chunk::Stream::System,
        &format!("[fetch] checked out {commit}"),
    );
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
                    "the build server builds for {}; {} need QEMU emulation on it (e.g. `docker run --privileged --rm tonistiigi/binfmt --install all`)",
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
    for (i, img) in cmd.images.iter().enumerate() {
        let label = if img.component.is_empty() {
            String::new()
        } else {
            format!(" ({})", img.component)
        };
        let (df_dir, df_name) = match img.dockerfile.rsplit_once('/') {
            Some((d, f)) => (d.to_owned(), f.to_owned()),
            None => (".".to_owned(), img.dockerfile.clone()),
        };
        let check = quiet(
            docker,
            &ws.container,
            &["/bin/sh", "-c", "test -d \"/workspace/$1\" || { echo \"no directory $1 in the repository\"; exit 1; }; test -f \"/workspace/$2\" || { echo \"no file $2 in the repository\"; exit 1; }", "check", &img.context, &img.dockerfile],
            cancel,
            scrub,
        )
        .await?;
        if check.code != 0 {
            return Err(RuntimeError::new(
                "build_context_missing",
                check.stdout.trim().to_owned(),
            ));
        }
        let mut args: Vec<String> = vec![
            "buildctl".into(),
            "--addr".into(),
            format!("unix://{SOCKET_DIR}/buildkitd.sock"),
            "build".into(),
            "--progress=plain".into(),
            "--frontend=dockerfile.v0".into(),
            "--local".into(),
            format!("context=/workspace/{}", img.context),
            "--local".into(),
            format!("dockerfile=/workspace/{df_dir}"),
            "--opt".into(),
            format!("filename={df_name}"),
            "--output".into(),
            format!("type=image,name={},push=true", img.push_ref),
            "--metadata-file".into(),
            format!("{SECRETS_DIR}/meta-{i}.json"),
        ];
        if !img.target.is_empty() {
            args.extend(["--opt".into(), format!("target={}", img.target)]);
        }
        for (k, v) in &img.build_args {
            args.extend(["--opt".into(), format!("build-arg:{k}={v}")]);
        }
        if !cmd.platforms.is_empty() {
            args.extend([
                "--opt".into(),
                format!("platform={}", cmd.platforms.join(",")),
            ]);
        }
        for k in cmd.secrets.keys() {
            args.extend([
                "--secret".into(),
                format!("id={k},src={SECRETS_DIR}/secrets/{k}"),
            ]);
        }
        if let Some(key) = cache {
            let comp = if img.component.is_empty() {
                "_"
            } else {
                img.component.as_str()
            };
            let dir = format!("/cache/{key}/{comp}");
            let exists = quiet(
                docker,
                &ws.container,
                &["test", "-f", &format!("{dir}/index.json")],
                cancel,
                scrub,
            )
            .await?;
            if exists.code == 0 {
                args.extend(["--import-cache".into(), format!("type=local,src={dir}")]);
            }
            args.extend([
                "--export-cache".into(),
                format!("type=local,dest={dir},mode=max"),
            ]);
        }
        let pct = 20 + u32::try_from(i * 70 / n).unwrap_or(0);
        stage(
            report,
            pct,
            "build",
            &format!("building {}{label}", img.dockerfile),
        );
        let mut progress = Progress::default();
        let r = run(
            docker,
            &ws.container,
            args,
            vec![format!("DOCKER_CONFIG={SECRETS_DIR}/docker")],
            None,
            cancel,
            scrub,
            &mut |stream, line| {
                if progress.line(line) {
                    report.progress(
                        Some(pct + 5),
                        serde_json::json!({"stage": "push", "detail": format!("pushing {}{label}", img.push_ref)}).to_string(),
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
                    "{}: {}",
                    if code == "push_failed" {
                        "pushing the image failed"
                    } else {
                        "the build failed"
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
                RuntimeError::new("push_failed", "BuildKit did not report the pushed digest")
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
        result.images.push(pb::BuiltImage {
            component: img.component.clone(),
            digest,
            pinned,
        });
        if let Some(key) = cache {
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
            "{} image(s) pushed ({} of {} steps cached)",
            result.images.len(),
            result.cached_steps,
            result.total_steps
        ),
    );
    Ok(result)
}

/// `BuildCacheClear`: removes cache directories of a resource.
pub async fn clear_cache(
    rt: &Runtime,
    cmd: &pb::BuildCacheClear,
    image: &str,
) -> Result<pb::DockerRemoved, RuntimeError> {
    let resource: String = cmd.resource_id.to_ascii_lowercase();
    let resource_ok =
        !resource.is_empty() && resource.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    if !resource_ok || (!cmd.cache_key.is_empty() && !valid_cache_key(&cmd.cache_key)) {
        return Err(RuntimeError::new("invalid_command", "bad cache key"));
    }
    let docker = rt.client()?;
    let exists = docker
        .inspect_volume(naming::BUILD_CACHE_VOLUME)
        .await
        .is_ok();
    if !exists {
        return Ok(pb::DockerRemoved::default());
    }
    let path = if cmd.cache_key.is_empty() {
        format!("/cache/{}", resource.replace('-', ""))
    } else {
        format!("/cache/{}", cmd.cache_key)
    };
    let mut rnd = [0_u8; 6];
    let _ = getrandom::fill(&mut rnd);
    let ws = Workspace::open(&docker, image, &format!("cc{}", hex(&rnd)), true, false).await?;
    let never = CancellationToken::new();
    let r = quiet(
        &docker,
        &ws.container,
        &["rm", "-rf", &path],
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

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
