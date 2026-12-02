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

/// Role of a workload replica.
pub const ROLE_REPLICA: &str = "replica";
/// Role of a pre/post-deploy hook container.
pub const ROLE_HOOK: &str = "hook";
/// Role of the per-server edge router.
pub const ROLE_EDGE: &str = "edge";
/// Role of the per-server probe helper.
pub const ROLE_PROBE: &str = "probe";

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

/// A replica container: `<slug>-<generation>-<index>`.
#[must_use]
pub fn replica_container(slug: &str, generation: &str, index: u32) -> String {
    format!("{slug}-{generation}-{index}")
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
