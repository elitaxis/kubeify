//! Names, labels and annotations of everything Kubeify renders.
//!
//! Every object carries `app.kubernetes.io/managed-by=kubeify` plus the
//! owning environment and (for per-resource objects) resource IDs; the
//! reconciler prunes by these labels, so only objects Kubeify created are
//! ever deleted.

use std::collections::BTreeMap;

use uuid::Uuid;

/// Field manager of every server-side apply.
pub const FIELD_MANAGER: &str = "kubeify";

/// `app.kubernetes.io/managed-by`.
pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// `app.kubernetes.io/name` (the resource slug).
pub const APP_NAME: &str = "app.kubernetes.io/name";
/// Owning org.
pub const ORG: &str = "kubeify.dev/org-id";
/// Owning project.
pub const PROJECT: &str = "kubeify.dev/project-id";
/// Owning environment.
pub const ENVIRONMENT: &str = "kubeify.dev/environment-id";
/// Owning resource (absent on environment-scoped objects).
pub const RESOURCE: &str = "kubeify.dev/resource-id";
/// `environment` or `resource`.
pub const SCOPE: &str = "kubeify.dev/scope";
/// The workload (Deployment/StatefulSet) a pod belongs to (selector).
pub const WORKLOAD: &str = "kubeify.dev/workload";
/// Blue-green color of a workload (`blue` / `green`).
pub const COLOR: &str = "kubeify.dev/color";
/// Canary track of a workload (`stable` / `canary`).
pub const TRACK: &str = "kubeify.dev/track";
/// Role of a pod outside the main workload (`hook`, `cron`, `files`).
pub const ROLE: &str = "kubeify.dev/role";
/// Cron job ID on CronJobs and their Jobs.
pub const CRON: &str = "kubeify.dev/cron-id";

/// Release (deployment ID of the release) an object renders.
pub const A_RELEASE: &str = "kubeify.dev/release-id";
/// Hash of the environment and files a pod template mounts: a change
/// rolls the pods.
pub const A_CONFIG_HASH: &str = "kubeify.dev/config-hash";
/// Plain-language description.
pub const A_DESCRIPTION: &str = "kubeify.dev/description";

/// Labels of an environment-scoped object.
#[must_use]
pub fn environment(org: Uuid, project: Uuid, env: Uuid) -> BTreeMap<String, String> {
    [
        (MANAGED_BY, "kubeify".to_owned()),
        (SCOPE, "environment".to_owned()),
        (ORG, org.to_string()),
        (PROJECT, project.to_string()),
        (ENVIRONMENT, env.to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

/// Labels of a resource's object.
#[must_use]
pub fn resource(
    org: Uuid,
    project: Uuid,
    env: Uuid,
    resource: Uuid,
    slug: &str,
) -> BTreeMap<String, String> {
    let mut l = environment(org, project, env);
    l.insert(SCOPE.into(), "resource".into());
    l.insert(RESOURCE.into(), resource.to_string());
    l.insert(APP_NAME.into(), slug.to_owned());
    l
}

/// Selector of every object of a resource (prune, status).
#[must_use]
pub fn resource_selector(resource: Uuid) -> String {
    format!("{MANAGED_BY}=kubeify,{RESOURCE}={resource}")
}

/// Selector of an environment's own objects.
#[must_use]
pub fn environment_selector(env: Uuid) -> String {
    format!("{MANAGED_BY}=kubeify,{SCOPE}=environment,{ENVIRONMENT}={env}")
}

/// Truncates to `max` bytes and drops trailing hyphens.
fn cut(s: &str, max: usize) -> &str {
    let s = if s.len() > max { &s[..max] } else { s };
    s.trim_end_matches('-')
}

/// Short form of an ID for object names (8 hex digits).
#[must_use]
pub fn short_id(id: Uuid) -> String {
    id.simple().to_string()[..8].to_owned()
}

/// Name of a CronJob of a resource (≤ 52 characters, a CronJob limit).
#[must_use]
pub fn cron_job(slug: &str, cron: Uuid) -> String {
    format!("{}-c-{}", cut(slug, 40), short_id(cron))
}

/// Name of a pre/post deploy hook Job.
#[must_use]
pub fn hook_job(slug: &str, phase: &str, deployment: Uuid) -> String {
    format!("{}-{phase}-{}", cut(slug, 40), short_id(deployment))
}

/// Name of a resource's PersistentVolumeClaim for a private volume.
#[must_use]
pub fn private_claim(slug: &str, volume: &str) -> String {
    format!("{slug}-{volume}")
}

/// Name of the claim of a `volume` resource.
#[must_use]
pub fn shared_claim(slug: &str) -> String {
    format!("vol-{slug}")
}

/// Name of the TLS Secret holding a certificate for a resource.
#[must_use]
pub fn tls_secret(slug: &str, cert: Uuid) -> String {
    format!("{slug}-tls-{}", short_id(cert))
}

/// Base name of a domain's IngressRoutes and Middlewares.
#[must_use]
pub fn domain(slug: &str, domain: Uuid) -> String {
    format!("{slug}-d-{}", short_id(domain))
}

/// Suffixes Kubeify appends to a resource's slug for the objects it
/// renders (tracks, the published Service, pull Secret, configuration and
/// hook workloads). A slug ending in one would name another resource's
/// objects in the same namespace, so Kubernetes environments refuse them.
pub const GENERATED_SUFFIXES: [&str; 11] = [
    "-public",
    "-blue",
    "-green",
    "-canary",
    "-pull",
    "-env",
    "-secret-env",
    "-files",
    "-secret-files",
    "-prehook",
    "-posthook",
];

/// Why a slug cannot be used in a Kubernetes environment (`None`: fine).
#[must_use]
pub fn slug_problem(slug: &str) -> Option<String> {
    GENERATED_SUFFIXES
        .iter()
        .find(|s| slug.ends_with(*s))
        .map(|s| {
            format!(
                "in a Kubernetes environment a slug cannot end in {s}: Kubeify names the objects of other resources that way"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::deploy::kubernetes::is_dns_label;

    #[test]
    fn object_names_fit() {
        let slug = "a".repeat(40);
        let id = Uuid::from_u128(u128::MAX);
        assert!(cron_job(&slug, id).len() <= 52);
        assert!(hook_job(&slug, "pre", id).len() <= 63);
        assert!(is_dns_label(&tls_secret("web", id)));
        assert!(is_dns_label(&domain("web", id)));
    }

    #[test]
    fn generated_suffixes_are_refused() {
        for bad in [
            "web-public",
            "api-blue",
            "x-green",
            "x-canary",
            "web-pull",
            "web-env",
            "a-posthook",
        ] {
            assert!(slug_problem(bad).is_some(), "{bad}");
        }
        for ok in [
            "web",
            "public",
            "blue-web",
            "web-api",
            "greenhouse",
            "canary-shop",
        ] {
            assert!(slug_problem(ok).is_none(), "{ok}");
        }
    }
}
