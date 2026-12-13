//! Common limits, isolation and lifetime of a job's rootless sidecar.
use super::*;

// Together, the runner and the sidecar consume at most one ordinary slot.
fn half_slot(host: &mut HostConfig) {
    host.memory = Some(2 << 30);
    host.memory_swap = host.memory;
    host.nano_cpus = Some(1_000_000_000);
    host.cpu_shares = Some(128);
    host.pids_limit = Some(512);
}

pub(super) fn share_socket(runner: &mut ContainerCreateBody, mut socket: Mount, target: &str) {
    let host = runner.host_config.get_or_insert_default();
    half_slot(host);
    // The two pinned images own their sockets as 1000:1000, mode 0660.
    host.group_add = Some(vec!["1000".into()]);
    socket.target = Some(target.into());
    socket.read_only = Some(true);
    host.mounts.get_or_insert_default().push(socket);
}

pub(super) fn rootless(
    image: &str,
    labels: HashMap<String, String>,
    network: &str,
    mounts: Vec<Mount>,
    cmd: Vec<String>,
) -> ContainerCreateBody {
    let mut host = HostConfig {
        network_mode: Some(network.into()),
        mounts: Some(mounts),
        privileged: Some(false),
        // Only the sidecar gets RootlessKit's namespace settings. It uses
        // newuidmap/newgidmap and retains the nested process sandbox.
        cap_drop: Some(vec!["ALL".into()]),
        cap_add: Some(vec!["SETUID".into(), "SETGID".into()]),
        security_opt: Some(vec![
            "seccomp=unconfined".into(),
            "apparmor=unconfined".into(),
        ]),
        // Docker CLI translates systempaths=unconfined into these API fields.
        masked_paths: Some(vec![]),
        readonly_paths: Some(vec![]),
        log_config: Some(HostConfigLogConfig {
            typ: Some("none".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    half_slot(&mut host);
    ContainerCreateBody {
        image: Some(image.into()),
        user: Some("1000:1000".into()),
        entrypoint: Some(vec!["/usr/bin/timeout".into()]),
        cmd: Some(cmd),
        labels: Some(labels),
        host_config: Some(host),
        ..Default::default()
    }
}

// Reserve the slot before opening a builder's state, including across agent
// reconnects. Only remove containers created by this invocation.
pub(super) async fn run(
    docker: &Docker,
    mut runner: ContainerCreateBody,
    mut sidecar: ContainerCreateBody,
    cmd: &pb::GithubRunner,
    socket_name: &str,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let result = async {
        bound_lifetime(&mut sidecar, deadline)?;
        let id = docker
            .create_container(
                Some(q::CreateContainerOptions {
                    name: Some(format!("kubeify-actions-builder-slot-{}", cmd.slot)),
                    platform: String::new(),
                }),
                sidecar,
            )
            .await
            .map_err(|e| launch_error("builder_failed", "creating runner sidecar", &e))?
            .id;
        let work = async {
            docker
                .start_container(&id, None::<q::StartContainerOptions>)
                .await
                .map_err(|e| {
                    RuntimeError::docker("builder_failed", "starting runner sidecar", &e)
                })?;
            // Only service containers need GitHub's published service ports
            // to appear on the runner's loopback interface. Neither container
            // publishes a port to the outer Docker host.
            if cmd.services {
                runner.host_config.get_or_insert_default().network_mode =
                    Some(format!("container:{id}"));
            }
            bound_lifetime(&mut runner, deadline)?;
            container(docker, runner, Some(cmd), cancel).await
        }
        .await;
        let removed = crate::docker::stop_and_remove(docker, &id, 5).await;
        work.and(removed)
    }
    .await;
    let cleanup = docker
        .remove_volume(socket_name, None::<q::RemoveVolumeOptions>)
        .await
        .map_err(|e| RuntimeError::docker("volume_failed", "removing job socket volume", &e));
    result.and(cleanup)
}
