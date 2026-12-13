//! Docker for GitHub Actions services. The daemon and all nested containers
//! live inside a disposable, unprivileged sidecar. The workflow may control
//! this daemon, so it has neither host mounts nor access to a persistent cache.
use super::*;
use bollard::models::{DeviceMapping, HostConfigCgroupnsModeEnum};

pub(super) const IMAGE: &str = "mirror.gcr.io/library/docker:29-dind-rootless@sha256:050be9f76fef6484506bdafa3ff56fe4632d37dbc0c6ae961cf85be06a89da1a";
pub(super) const SOCKET_ROLE: &str = "github_runner_services_socket";
// Docker copies this empty directory's 1000:1000 ownership into a new
// volume. Move all daemon state to the sidecar's disposable writable layer.
const ENDPOINT: &str = "/home/rootless/.local/share/docker";
const SOCKET: &str = "/run/kubeify-services";

// Explicitly passing dockerd and a Unix endpoint avoids the image's default
// TCP listener. GID 0 in the nested namespace maps to sidecar GID 1000.
// Bind published ports to loopback on default and user-created bridges.
const START_ENGINE: &str = r#"dockerd-entrypoint.sh dockerd --host="$DOCKER_HOST" --group=0 \
    --ip=127.0.0.1 --default-network-opt=bridge=com.docker.network.bridge.host_binding_ipv4=127.0.0.1 \
    --data-root=/home/rootless/job --storage-driver=vfs"#;

// Import a tiny fixture from this pinned image without registry access.
// Check a user-defined network, a nested process and an actual TCP response.
const FIXTURE: &str = r#"
pid=$!
until docker info >/dev/null 2>&1; do kill -0 "$pid"; sleep 0.2; done
tar cf - bin/busybox lib/ld-musl-*.so.1 | docker import - svc:local
"#;
const PROBE: &str = r#"
docker network create svc
docker run -d --name svc -p 8080 --network svc svc:local /bin/busybox nc -l -p 8080 -e /bin/busybox echo ready
port=$(docker port svc 8080/tcp)
test "${port%:*}" = 127.0.0.1
# Docker returns from run -d before the listener necessarily binds.
for attempt in $(seq 1 25); do
    if test "$(nc -w 2 127.0.0.1 "${port##*:}")" = ready; then exit 0; fi
    sleep 0.2
done
exit 1
"#;

fn engine(
    labels: HashMap<String, String>,
    network: &str,
    socket: Option<Mount>,
) -> ContainerCreateBody {
    let mut tmpfs = HashMap::from([("/var/lib/docker".into(), "size=1048576".into())]);
    let (timeout, script) = if socket.is_some() {
        (MAX_RUN.as_secs(), format!("exec {START_ENGINE}"))
    } else {
        // Cover both image VOLUME declarations so the probe leaves nothing.
        tmpfs.insert(ENDPOINT.into(), "uid=1000,gid=1000,size=1048576".into());
        (30, format!("{START_ENGINE} &\n{FIXTURE}{PROBE}"))
    };
    let mut engine = sidecar::rootless(
        IMAGE,
        labels,
        network,
        socket.into_iter().collect(),
        vec![
            "-s".into(),
            "KILL".into(),
            timeout.to_string(),
            "sh".into(),
            "-ec".into(),
            script,
        ],
    );
    engine.env = Some(vec![
        "XDG_RUNTIME_DIR=/home/rootless/run".into(),
        format!("DOCKER_HOST=unix://{ENDPOINT}/docker.sock"),
    ]);
    let host = engine.host_config.get_or_insert_default();
    host.cgroupns_mode = Some(HostConfigCgroupnsModeEnum::PRIVATE);
    host.tmpfs = Some(tmpfs);
    // slirp4netns creates a TAP in the nested network namespace. This
    // character device gives no access to the host's network interfaces.
    host.devices = Some(vec![DeviceMapping {
        path_on_host: Some("/dev/net/tun".into()),
        path_in_container: Some("/dev/net/tun".into()),
        cgroup_permissions: Some("rw".into()),
    }]);
    engine
}

fn configure_runner(runner: &mut ContainerCreateBody, socket: Mount) {
    sidecar::share_socket(runner, socket, SOCKET);
    // Runner.Worker requires its own cgroup namespace for job services.
    runner.host_config.get_or_insert_default().cgroupns_mode =
        Some(HostConfigCgroupnsModeEnum::PRIVATE);
    runner.env.get_or_insert_default().extend([
        format!("DOCKER_HOST=unix://{SOCKET}/docker.sock"),
        "KUBEIFY_SERVICES=1".into(),
    ]);
}

pub(crate) async fn probe(
    rt: &Runtime,
    request: &str,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    crate::docker::stage(
        report,
        10,
        "probe",
        "Checking rootless Docker service containers",
    );
    let docker = rt.client()?;
    tokio::select! {
        r = crate::docker::pull(&docker, IMAGE, None, report) => { r?; },
        () = cancel.cancelled() => return Err(RuntimeError::new("cancelled", "cancelled")),
    }
    let mut tags = labels("", request);
    tags.remove(naming::LABEL_ORG);
    let docker = docker.with_timeout(DOCKER_CALL_TIMEOUT);
    match container(&docker, engine(tags, "none", None), None, cancel).await {
        Err(e) if e.code != "cancelled" => Err(RuntimeError::new(
            "services_unavailable",
            "Rootless Docker service check failed. Check unprivileged user namespaces, /dev/net/tun and Docker support.",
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
    let mut tags = labels(&cmd.org_id, request);
    tags.insert(naming::LABEL_ROLE.into(), SOCKET_ROLE.into());
    let name = format!("{}-services-socket", cmd.runner_name);
    let socket = volume_mount(docker, name.clone(), tags, ENDPOINT).await?;
    configure_runner(&mut runner, socket.clone());
    let daemon = engine(labels(&cmd.org_id, request), network, Some(socket));
    sidecar::run(docker, runner, daemon, cmd, &name, deadline, cancel).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_engine_gets_tun_and_the_runner_gets_an_explicit_job_socket() {
        let socket = Mount {
            source: Some("job-socket".into()),
            target: Some(ENDPOINT.into()),
            typ: Some(MountTypeEnum::VOLUME),
            ..Default::default()
        };
        let mut runner = body(super::super::IMAGE, HashMap::new(), "job", None);
        configure_runner(&mut runner, socket.clone());
        let daemon = engine(HashMap::new(), "job", Some(socket));
        assert_eq!(daemon.user.as_deref(), Some("1000:1000"));
        let h = daemon.host_config.unwrap();
        let r = runner.host_config.unwrap();
        assert_eq!(h.privileged, Some(false));
        assert_eq!(h.cgroupns_mode, Some(HostConfigCgroupnsModeEnum::PRIVATE));
        assert_eq!(r.cgroupns_mode, h.cgroupns_mode);
        assert!(h.binds.is_none() && h.port_bindings.is_none());
        assert_eq!(h.devices.as_ref().unwrap().len(), 1);
        assert_eq!(
            h.devices.unwrap()[0].path_on_host.as_deref(),
            Some("/dev/net/tun")
        );
        assert!(r.binds.is_none() && r.port_bindings.is_none() && r.devices.is_none());
        assert_eq!(r.memory.unwrap() + h.memory.unwrap(), 4 << 30);
        assert_eq!(r.nano_cpus.unwrap() + h.nano_cpus.unwrap(), 2_000_000_000);
        assert_eq!(r.pids_limit.unwrap() + h.pids_limit.unwrap(), 1024);
        assert_eq!(r.security_opt.unwrap(), ["no-new-privileges:true"]);
        let socket = r.mounts.unwrap();
        assert_eq!(socket.len(), 1);
        assert_eq!(socket[0].source.as_deref(), Some("job-socket"));
        assert_eq!(socket[0].read_only, Some(true));
        assert_eq!(socket[0].target.as_deref(), Some(SOCKET));
        let probe = engine(HashMap::new(), "none", None);
        let host = probe.host_config.unwrap();
        assert!(host.mounts.unwrap().is_empty());
        assert_eq!(host.network_mode.as_deref(), Some("none"));
        assert_eq!(host.tmpfs.unwrap().len(), 2);
    }

    #[tokio::test]
    #[ignore = "requires Linux Docker, /dev/net/tun and unprivileged user namespaces"]
    async fn probe_launches_a_nested_service_and_reads_its_response() {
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
        let mut delayed = engine(HashMap::new(), "none", None);
        let script = delayed.cmd.as_mut().unwrap().last_mut().unwrap();
        *script = script.replace("/bin/busybox nc -l -p 8080 -e /bin/busybox echo ready",
            "/bin/busybox sh -c '/bin/busybox sleep 1; exec /bin/busybox nc -l -p 8080 -e /bin/busybox echo ready'");
        assert!(script.contains("sleep 1; exec"));
        container(
            &rt.client().unwrap(),
            delayed,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires Linux Docker, /dev/net/tun, user namespaces and both runner images"]
    async fn worker_can_create_and_reach_a_service_on_its_own_loopback() {
        let docker = crate::docker::shared_client("/var/run/docker.sock").unwrap();
        let cmd = pb::GithubRunner {
            runner_name: format!("kubeify-{}", Uuid::now_v7()),
            org_id: Uuid::now_v7().to_string(),
            jit_config: "U0VDUkVU".into(),
            services: true,
            slot: u32::MAX - 2,
            ..Default::default()
        };
        let mut runner = body(
            super::super::IMAGE,
            labels(&cmd.org_id, "test"),
            "none",
            None,
        );
        // Build an offline fixture from the runner's own Node distribution.
        // Use separate create/start and a custom network like Runner.Worker.
        let steps = r#"
            test ! -S /var/run/docker.sock
            docker info --format '{{json .SecurityOptions}}' | grep -q rootless
            node=$(find externals -path '*/node*/bin/node' | grep -v alpine | head -1)
            tar chf - "$node" $(ldd "$node" | grep -o '/[^ ]*') | docker import - example:local
            docker network create job
            docker create --name service --network job --network-alias web --publish 8080 example:local \
                "/$node" -e "require('http').createServer((req,res) => res.end('ready')).listen(8080,'0.0.0.0')"
            docker start service
            port=$(docker port service 8080/tcp)
            test "${port%:*}" = 127.0.0.1
            test "$(curl --retry 5 --retry-connrefused --max-time 3 -fsS "http://$port/")" = ready
        "#;
        *runner.cmd.as_mut().unwrap().last_mut().unwrap() =
            START.replace("exec ./bin/Runner.Listener run --once </dev/null", steps);
        let result = run(
            &docker,
            runner,
            &cmd,
            "test",
            "none",
            Instant::now() + Duration::from_secs(120),
            &CancellationToken::new(),
        )
        .await;
        let volume = format!("{}-services-socket", cmd.runner_name);
        assert!(docker.inspect_volume(&volume).await.is_err());
        result.unwrap();
    }
}
