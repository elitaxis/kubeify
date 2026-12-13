//! Job-local rootless BuildKit. Only the builder sees the layer store.
//! Buildx connects over a private Unix socket, with no TCP listener,
//! shared deployment builder, Docker Engine or host filesystem mounts.

use super::*;

pub(super) const IMAGE: &str = "mirror.gcr.io/moby/buildkit:v0.35.2-rootless@sha256:0d706fe3ed5604c894881c3c2b15a15f786f90520c3e40d3954b93c03db52585";
pub(super) const SOCKET_ROLE: &str = "github_runner_buildkit_socket";
const STATE_ROLE: &str = "github_runner_buildkit_cache";
const STATE: &str = "/home/user/.local/share/buildkit";
const ENDPOINT: &str = "/run/user/1000";
const SOCKET: &str = "/run/kubeify-builder";

fn configure_runner(runner: &mut ContainerCreateBody, socket: Mount) {
    sidecar::share_socket(runner, socket, SOCKET);
    runner
        .env
        .get_or_insert_default()
        .push(format!("BUILDKIT_HOST=unix://{SOCKET}/buildkitd.sock"));
}

fn builder(
    labels: HashMap<String, String>,
    network: &str,
    mounts: Vec<Mount>,
) -> ContainerCreateBody {
    sidecar::rootless(
        IMAGE,
        labels,
        network,
        mounts,
        vec![
            "-s".into(),
            "KILL".into(),
            MAX_RUN.as_secs().to_string(),
            "rootlesskit".into(),
            "buildkitd".into(),
            "--addr".into(),
            format!("unix://{ENDPOINT}/buildkitd.sock"),
            "--oci-worker-gc".into(),
            // MB of reserved storage, free disk target and max usage.
            "--oci-worker-gc-keepstorage=1000,4096,10000".into(),
        ],
    )
}

// Run the pinned daemon with the same RootlessKit security settings as
// real jobs. This checks namespace mapping, the sandbox and the worker
// before a JIT registration is requested. No workflow or registry
// credentials, networking or persistent data enter this container.
fn probe_body(request: &str) -> ContainerCreateBody {
    let mut tags = labels("", request);
    tags.remove(naming::LABEL_ORG);
    let mut probe = builder(tags, "none", vec![]);
    // Override the image's VOLUME declaration to avoid anonymous volumes.
    probe.host_config.get_or_insert_default().tmpfs = Some(HashMap::from([(
        STATE.into(),
        "rw,uid=1000,gid=1000,size=134217728".into(),
    )]));
    probe.cmd = Some(vec![
        "-s".into(),
        "KILL".into(),
        "15".into(),
        "sh".into(),
        "-ec".into(),
        r#"rootlesskit buildkitd --addr "$BUILDKIT_HOST" &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
    if test -S "${BUILDKIT_HOST#unix://}" && buildctl debug workers; then exit 0; fi
    sleep 0.2
done
exit 1"#
            .into(),
    ]);
    probe
}

pub(crate) async fn probe(
    rt: &Runtime,
    request: &str,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let docker = rt.client()?;
    crate::docker::stage(report, 10, "probe", "Checking rootless BuildKit support");
    tokio::select! {
        r = crate::docker::pull(&docker, IMAGE, None, report) => { r?; },
        () = cancel.cancelled() => return Err(RuntimeError::new("cancelled", "cancelled")),
    }
    let docker = docker.with_timeout(Duration::from_secs(20));
    match container(&docker, probe_body(request), None, cancel).await {
        Err(e) if e.code != "cancelled" => Err(RuntimeError::new(
            "buildkit_unavailable",
            "Rootless BuildKit could not start. Check Docker and unprivileged user namespace support.",
        )),
        result => result,
    }
}

pub(super) async fn run(
    docker: &Docker,
    mut runner: ContainerCreateBody,
    cmd: &pb::GithubRunner,
    request: &str,
    network: &str,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let mut state_labels = labels(&cmd.org_id, request);
    state_labels.remove(COMMAND);
    state_labels.insert(naming::LABEL_ROLE.into(), STATE_ROLE.into());
    let state = volume_mount(
        docker,
        format!("kubeify-actions-layers-{}", cmd.docker_cache_key),
        state_labels,
        STATE,
    )
    .await?;
    let mut socket_labels = labels(&cmd.org_id, request);
    socket_labels.insert(naming::LABEL_ROLE.into(), SOCKET_ROLE.into());
    let socket_name = format!("{}-buildkit-socket", cmd.runner_name);
    let socket = volume_mount(docker, socket_name.clone(), socket_labels, ENDPOINT).await?;
    configure_runner(&mut runner, socket.clone());
    let sidecar = builder(labels(&cmd.org_id, request), network, vec![state, socket]);
    sidecar::run(docker, runner, sidecar, cmd, &socket_name, deadline, cancel).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn both_watchdogs_discount_queue_and_startup_time() {
        let deadline = Instant::now() + MAX_RUN - Duration::from_secs(60);
        let mut sidecar = builder(HashMap::new(), "none", vec![]);
        let mut worker = body(super::super::IMAGE, HashMap::new(), "none", None);
        tokio::time::advance(Duration::from_secs(300)).await;
        bound_lifetime(&mut sidecar, deadline).unwrap();
        assert_eq!(sidecar.cmd.unwrap()[2], "17600");
        tokio::time::advance(Duration::from_secs(10)).await;
        bound_lifetime(&mut worker, deadline).unwrap();
        assert_eq!(worker.cmd.as_ref().unwrap()[2], "17590");
        tokio::time::advance(Duration::from_secs(17590)).await;
        assert_eq!(
            bound_lifetime(&mut worker, deadline).unwrap_err().code,
            "timed_out"
        );
    }

    #[test]
    fn rootless_probe_has_no_network_or_persistent_mounts() {
        let probe = probe_body("test");
        let host = probe.host_config.unwrap();
        assert_eq!(host.network_mode.as_deref(), Some("none"));
        assert!(host.mounts.unwrap().is_empty());
        assert!(host.tmpfs.unwrap().contains_key(STATE));
        assert_eq!(probe.user.as_deref(), Some("1000:1000"));
        assert_eq!(probe.image.as_deref(), Some(IMAGE));
        assert_eq!(host.privileged, Some(false));
    }

    #[tokio::test]
    #[ignore = "requires Docker and rootless user namespaces"]
    async fn docker_probe_launches_rootless_buildkit() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Runtime::new("/var/run/docker.sock", tmp.path());
        probe(
            &rt,
            "test",
            &crate::docker::ops::Quiet,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    }

    #[test]
    fn runner_only_sees_a_read_only_socket_mount() {
        let socket = Mount {
            source: Some("socket".into()),
            target: Some(ENDPOINT.into()),
            typ: Some(MountTypeEnum::VOLUME),
            ..Default::default()
        };
        let mut runner = body(super::super::IMAGE, HashMap::new(), "job", None);
        configure_runner(&mut runner, socket.clone());
        let sidecar = builder(HashMap::new(), "job", vec![Mount::default(), socket]);
        assert_eq!(sidecar.user.as_deref(), Some("1000:1000"));
        let h = sidecar.host_config.unwrap();
        let r = runner.host_config.unwrap();
        assert_eq!(r.network_mode, h.network_mode);
        assert_eq!(h.privileged, Some(false));
        assert!(h.binds.is_none() && h.port_bindings.is_none() && h.devices.is_none());
        assert_eq!(r.memory.unwrap() + h.memory.unwrap(), 4 << 30);
        assert_eq!(r.nano_cpus.unwrap() + h.nano_cpus.unwrap(), 2_000_000_000);
        assert_eq!(r.pids_limit.unwrap() + h.pids_limit.unwrap(), 1024);
        assert_eq!(r.security_opt.unwrap(), ["no-new-privileges:true"]);
        let mounts = r.mounts.unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].source.as_deref(), Some("socket"));
        assert_eq!(mounts[0].read_only, Some(true));
        assert_eq!(mounts[0].target.as_deref(), Some(SOCKET));
    }

    #[tokio::test]
    #[ignore = "requires Docker, rootless user namespaces and both runner images"]
    async fn docker_layers_survive_fresh_workers_only_for_the_same_key() {
        let docker = crate::docker::shared_client("/var/run/docker.sock").unwrap();
        let key = Uuid::now_v7().to_string();
        let other = Uuid::now_v7().to_string();
        let org_id = Uuid::now_v7().to_string();
        let cancel = CancellationToken::new();
        let result = async {
            for (cache_key, hit) in [(&key, false), (&key, true), (&other, false)] {
                let cmd = pb::GithubRunner {
                    runner_name: format!("kubeify-{}", Uuid::now_v7()),
                    org_id: org_id.clone(),
                    docker_cache_key: cache_key.clone(),
                    jit_config: "U0VDUkVU".into(),
                    slot: u32::MAX - 1,
                    ..Default::default()
                };
                let mut runner = body(super::super::IMAGE, labels(&org_id, "test"), "none", None);
                // A networkless scratch build, including a real RUN step and
                // cache mount. A fresh daemon must serve the second build.
                let steps = r#"
                    test ! -S /var/run/docker.sock
                    test "$BUILDX_BUILDER" = kubeify
                    mkdir -p /tmp/job/root/bin
                    cd /tmp/job
                    cp /bin/dash root/bin/sh
                    for lib in $(ldd /bin/dash | grep -o '/[^ ]*'); do
                        cp -L --parents "$lib" root/
                    done
                    cat > Dockerfile <<'EOF'
FROM scratch
COPY root/ /
RUN echo ok > /result
ARG WARM
RUN --mount=type=cache,target=/cache if [ "$WARM" = yes ]; then test -f /cache/seen; else test ! -e /cache/seen; fi && echo ok > /cache/seen
EOF
                    docker buildx build --build-arg WARM=EXPECTED --progress=plain --output type=local,dest=/tmp/out . > /tmp/log 2>&1
                    test "$(cat /tmp/out/result)" = ok
                    if grep -q ' CACHED' /tmp/log; then hit=yes; else hit=no; fi
                    test "$hit" = EXPECTED
                "#.replace("EXPECTED", if hit {"yes"} else {"no"});
                *runner.cmd.as_mut().unwrap().last_mut().unwrap() = START.replace("exec ./bin/Runner.Listener run --once </dev/null", &steps);
                run(&docker, runner, &cmd, "test", "none", Instant::now() + MAX_RUN, &cancel).await?;
                assert!(docker.inspect_volume(&format!("{}-buildkit-socket",cmd.runner_name)).await.is_err());
            }
            Ok::<_,RuntimeError>(())
        }.await;
        for k in [key, other] {
            let _ = docker
                .remove_volume(
                    &format!("kubeify-actions-layers-{k}"),
                    None::<q::RemoveVolumeOptions>,
                )
                .await;
        }
        result.unwrap();
    }
}
