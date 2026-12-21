//! Names and labels of the Docker objects Kubeify creates. Shared by the
//! control plane and the agent so both agree on what belongs to what.
//!
//! Every object carries `kubeify.managed=true` and the IDs it belongs to;
//! the agent only ever lists, changes or removes objects by these labels,
//! never anything else on the host.

use uuid::Uuid;

/// Present on everything Kubeify creates.
pub const LABEL_MANAGED: &str = "kubeify.managed";
/// Org ID.
pub const LABEL_ORG: &str = "kubeify.org";
/// Project ID.
pub const LABEL_PROJECT: &str = "kubeify.project";
/// Environment ID.
pub const LABEL_ENVIRONMENT: &str = "kubeify.environment";
/// Resource ID.
pub const LABEL_RESOURCE: &str = "kubeify.resource";
/// Resource slug (informational).
pub const LABEL_RESOURCE_SLUG: &str = "kubeify.resource.slug";
/// Deployment (release) the container runs.
pub const LABEL_DEPLOYMENT: &str = "kubeify.deployment";
/// Rollout generation (one per set of replicas started together).
pub const LABEL_GENERATION: &str = "kubeify.generation";
/// Replica index.
pub const LABEL_REPLICA: &str = "kubeify.replica";
/// Role: `replica`, `hook`, `edge`, `probe`.
pub const LABEL_ROLE: &str = "kubeify.role";
/// Hash of the configuration the container was created from.
pub const LABEL_CONFIG_HASH: &str = "kubeify.config-hash";
/// Compose service of a replica (absent for single-workload resources).
pub const LABEL_COMPONENT: &str = "kubeify.component";
/// Build (deployment) a build container belongs to.
pub const LABEL_BUILD: &str = "kubeify.build";

/// Role of a workload replica.
pub const ROLE_REPLICA: &str = "replica";
/// Role of a pre/post-deploy hook container.
pub const ROLE_HOOK: &str = "hook";
/// Role of the per-server edge router.
pub const ROLE_EDGE: &str = "edge";
/// Role of the per-server probe helper.
pub const ROLE_PROBE: &str = "probe";
/// Role of a build container (git fetch and BuildKit client).
pub const ROLE_BUILD: &str = "build";
/// Role of the BuildKit daemon.
pub const ROLE_BUILDKIT: &str = "buildkit";
/// Label marking a short-lived scratch build container by purpose
/// ([`SCRATCH_DETECT`]), so leftovers can be swept.
pub const LABEL_SCRATCH: &str = "kubeify.scratch";
/// [`LABEL_SCRATCH`] of a source detection's container.
pub const SCRATCH_DETECT: &str = "detect";
/// Role of the managed registry.
pub const ROLE_REGISTRY: &str = "registry";
/// Role of a scheduled-job (cron) run container.
pub const ROLE_JOB: &str = "job";
/// Role of a short-lived volume file-browser helper.
pub const ROLE_FILES: &str = "files";
/// Role of the vulnerability scanner's containers and its database
/// volume (a cache: removed with the workloads on `uninstall --purge`).
pub const ROLE_VULNSCAN: &str = "vulnscan";
/// Scheduled job a run container belongs to.
pub const LABEL_CRON_JOB: &str = "kubeify.cron-job";
/// Run a job container executes.
pub const LABEL_CRON_RUN: &str = "kubeify.cron-run";

/// The single, shared BuildKit daemon of earlier releases (removed by the
/// agent; builds now run on one daemon per org, [`buildkit_container`]).
pub const LEGACY_BUILDKIT_CONTAINER: &str = "kubeify-buildkitd";
/// The shared daemon's state volume of earlier releases.
pub const LEGACY_BUILDKIT_STATE_VOLUME: &str = "kubeify-buildkit-state";
/// The shared daemon's socket volume of earlier releases.
pub const LEGACY_BUILDKIT_SOCKET_VOLUME: &str = "kubeify-buildkit-run";
/// The shared build cache volume of earlier releases (now one per
/// resource, [`build_cache_volume`]).
pub const LEGACY_BUILD_CACHE_VOLUME: &str = "kubeify-build-cache";
/// Label naming the org a BuildKit daemon or build container serves.
pub const LABEL_BUILD_ORG: &str = "kubeify.build-org";

/// The BuildKit daemon of one org on a build server (layer cache and
/// `RUN --mount=type=cache` mounts never cross orgs).
#[must_use]
pub fn buildkit_container(org: Uuid) -> String {
    format!("kubeify-buildkitd-{}", org.simple())
}

/// The state volume (layer and cache-mount store) of an org's daemon.
#[must_use]
pub fn buildkit_state_volume(org: Uuid) -> String {
    format!("kubeify-buildkit-state-{}", org.simple())
}

/// The volume carrying an org's daemon socket to its build containers.
#[must_use]
pub fn buildkit_socket_volume(org: Uuid) -> String {
    format!("kubeify-buildkit-run-{}", org.simple())
}

/// Label marking a BuildKit daemon, its volumes and network, and the build
/// containers using it as serving untrusted builds (value
/// [`BUILD_TRUST_UNTRUSTED`]); absent on an org's trusted daemon.
pub const LABEL_BUILD_TRUST: &str = "kubeify.build-trust";
/// [`LABEL_BUILD_TRUST`] value of untrusted builds.
pub const BUILD_TRUST_UNTRUSTED: &str = "untrusted";

/// The BuildKit daemon of one org's **untrusted** builds (pull requests
/// from forks): its own daemon, state volume (layer cache and
/// `RUN --mount=type=cache` store), socket and network, so nothing an
/// untrusted build writes is ever reused by a trusted one.
#[must_use]
pub fn untrusted_buildkit_container(org: Uuid) -> String {
    format!("{}-untrusted", buildkit_container(org))
}

/// The state volume of an org's untrusted daemon.
#[must_use]
pub fn untrusted_buildkit_state_volume(org: Uuid) -> String {
    format!("{}-untrusted", buildkit_state_volume(org))
}

/// The socket volume of an org's untrusted daemon.
#[must_use]
pub fn untrusted_buildkit_socket_volume(org: Uuid) -> String {
    format!("{}-untrusted", buildkit_socket_volume(org))
}

/// The build network of an org's untrusted daemon and builds.
#[must_use]
pub fn untrusted_build_network(org: Uuid) -> String {
    format!("{}-untrusted", build_network(org))
}

/// [`LABEL_BUILD_TRUST`] value of the BuildKit daemon of one build from a
/// context uploaded with `kubeify build` (n88): a daemon, state, socket
/// and network of that build alone, removed when it ends.
pub const BUILD_TRUST_UPLOAD: &str = "upload";

/// The BuildKit daemon of one upload's build (`build`: a short key of the
/// build, [`upload_build_key`]). Nothing it writes outlives the build.
#[must_use]
pub fn upload_buildkit_container(org: Uuid, build: &str) -> String {
    format!("{}-u{build}", buildkit_container(org))
}

/// The state volume of one upload's daemon.
#[must_use]
pub fn upload_buildkit_state_volume(org: Uuid, build: &str) -> String {
    format!("{}-u{build}", buildkit_state_volume(org))
}

/// The socket volume of one upload's daemon.
#[must_use]
pub fn upload_buildkit_socket_volume(org: Uuid, build: &str) -> String {
    format!("{}-u{build}", buildkit_socket_volume(org))
}

/// The build network of one upload's daemon and build.
#[must_use]
pub fn upload_build_network(org: Uuid, build: &str) -> String {
    format!("{}-u{build}", build_network(org))
}

/// The short key (12 hex characters) of a build ID in an upload daemon's
/// names.
#[must_use]
pub fn upload_build_key(build_id: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(build_id.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The build cache exports of one resource (per branch inside; only this
/// volume is mounted into the resource's build containers).
#[must_use]
pub fn build_cache_volume(resource: Uuid) -> String {
    format!("kubeify-build-cache-{}", resource.simple())
}
/// The bridge network every org's BuildKit daemon shared in earlier
/// releases (removed once nothing uses it).
pub const LEGACY_BUILD_NETWORK: &str = "kubeify-build";
/// The bridge network of build helpers that belong to no org and run no
/// user code (Git lookups, build cache clean-up).
pub const SYSTEM_BUILD_NETWORK: &str = "kubeify-build-system";

/// The bridge network of one org's BuildKit daemon and build containers:
/// `kubeify-build-<org>`. Orgs never share a layer-2 network, so a build
/// step of one org can neither reach nor spoof (ARP) another org's builds.
#[must_use]
pub fn build_network(org: Uuid) -> String {
    format!("kubeify-build-{}", org.simple())
}
/// The managed registry container.
pub const REGISTRY_CONTAINER: &str = "kubeify-registry";
/// The managed registry's storage.
pub const REGISTRY_VOLUME: &str = "kubeify-registry-data";
/// The managed registry's configuration and certificates.
pub const REGISTRY_CONFIG_VOLUME: &str = "kubeify-registry-config";

/// Name of the per-server edge router container.
pub const EDGE_CONTAINER: &str = "kubeify-edge";
/// Name of the per-server probe helper container.
pub const PROBE_CONTAINER: &str = "kubeify-probe";

/// The Docker network of an environment (stable across renames).
#[must_use]
pub fn environment_network(environment: Uuid) -> String {
    format!("kubeify-env-{}", environment.simple())
}

/// A volume private to a resource.
#[must_use]
pub fn private_volume(resource: Uuid, name: &str) -> String {
    format!("kubeify-r{}-{name}", resource.simple())
}

/// The Docker volume of a `volume` resource.
#[must_use]
pub fn shared_volume(volume_resource: Uuid) -> String {
    format!("kubeify-v{}", volume_resource.simple())
}

/// The container of one build: `kubeify-build-<deployment>`.
#[must_use]
pub fn build_container(build: Uuid) -> String {
    format!("kubeify-build-{}", build.simple())
}

/// The scratch workspace volume of one build.
#[must_use]
pub fn build_workspace(build: Uuid) -> String {
    format!("kubeify-build-{}-ws", build.simple())
}

/// The private network of a compose stack (services find each other by
/// service name on it).
#[must_use]
pub fn stack_network(resource: Uuid) -> String {
    format!("kubeify-stack-{}", resource.simple())
}

/// The repository of a resource's built image in the managed registry:
/// `<org>/<resource>` or `<org>/<resource>-<component>`.
#[must_use]
pub fn registry_repository(org: Uuid, resource: Uuid, component: &str) -> String {
    if component.is_empty() {
        format!("{}/{}", org.simple(), resource.simple())
    } else {
        format!(
            "{}/{}-{}",
            org.simple(),
            resource.simple(),
            component.replace('_', "-")
        )
    }
}

/// Whether `repository` (a path in the managed registry) is one of the
/// resource's own repositories (`<org>/<resource>` or
/// `<org>/<resource>-<component>`). A resource may pull only these from the
/// managed registry.
#[must_use]
pub fn owns_registry_repository(org: Uuid, resource: Uuid, repository: &str) -> bool {
    let base = registry_repository(org, resource, "");
    match repository.strip_prefix(base.as_str()) {
        Some("") => true,
        Some(rest) => rest.len() > 1 && rest.starts_with('-') && !rest.contains('/'),
        None => false,
    }
}

/// The name prefix of a workload's containers: the resource slug, plus the
/// compose service.
#[must_use]
pub fn workload_prefix(slug: &str, component: &str) -> String {
    if component.is_empty() {
        slug.to_owned()
    } else {
        format!("{slug}-{component}")
    }
}

/// The edge route key of a workload (`<resource>` or
/// `<resource>_<component>`).
#[must_use]
pub fn route_key(resource: &str, component: &str) -> String {
    if component.is_empty() {
        resource.to_owned()
    } else {
        format!("{resource}_{component}")
    }
}

/// A replica container: `<slug>-<generation>-<index>`.
#[must_use]
pub fn replica_container(slug: &str, generation: &str, index: u32) -> String {
    format!("{slug}-{generation}-{index}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_repository_ownership() {
        let org = Uuid::from_u128(1);
        let other_org = Uuid::from_u128(2);
        let res = Uuid::from_u128(3);
        let other_res = Uuid::from_u128(4);
        assert!(owns_registry_repository(
            org,
            res,
            &registry_repository(org, res, "")
        ));
        assert!(owns_registry_repository(
            org,
            res,
            &registry_repository(org, res, "web")
        ));
        assert!(!owns_registry_repository(
            org,
            res,
            &registry_repository(other_org, res, "")
        ));
        assert!(!owns_registry_repository(
            org,
            res,
            &registry_repository(org, other_res, "")
        ));
        let base = registry_repository(org, res, "");
        for bad in [
            format!("{base}-"),
            format!("{base}x"),
            format!("{base}/x"),
            format!("{base}-a/b"),
        ] {
            assert!(!owns_registry_repository(org, res, &bad), "{bad}");
        }
    }

    #[test]
    fn names() {
        let id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);
        assert_eq!(
            environment_network(id),
            "kubeify-env-01900000000070008000000000000001"
        );
        assert_eq!(
            private_volume(id, "data"),
            "kubeify-r01900000000070008000000000000001-data"
        );
        assert_eq!(replica_container("api", "a1b2c3d4", 2), "api-a1b2c3d4-2");
        assert!(shared_volume(id).starts_with("kubeify-v"));
        assert_eq!(
            registry_repository(id, id, "web_api"),
            "01900000000070008000000000000001/01900000000070008000000000000001-web-api"
        );
        assert_eq!(workload_prefix("shop", "db"), "shop-db");
        assert_eq!(route_key("r", ""), "r");
        assert_eq!(route_key("r", "web"), "r_web");
        assert!(build_container(id).starts_with("kubeify-build-"));
        assert!(stack_network(id).starts_with("kubeify-stack-"));
    }
}
