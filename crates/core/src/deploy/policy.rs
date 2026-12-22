//! Runtime policies (spec §4 "Controlling what gets deployed"): the single
//! pre-start check every user workload passes before the agent starts it.
//!
//! [`RuntimePolicy::default`] is the built-in policy: privileged
//! containers, the host network, host path mounts and Docker socket mounts
//! are blocked. Orgs toggle each rule and projects override them; the
//! control plane resolves the effective [`RuntimePolicy`]
//! (`kubeify_server::deploy::policy::effective`) and calls [`check`].

use serde::{Deserialize, Serialize};

use super::spec::ResourceSpec;
use crate::validate::ImageRef;

/// The effective runtime policy for one workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RuntimePolicy {
    /// Block `privileged: true`.
    pub block_privileged: bool,
    /// Block `host_network: true`.
    pub block_host_network: bool,
    /// Block host path mounts.
    pub block_host_path_mounts: bool,
    /// Block mounts that expose a container runtime socket (always checked
    /// separately from host paths, so allowing host paths does not allow
    /// the Docker socket).
    pub block_docker_socket_mounts: bool,
    /// Block workloads that run as root: an explicit non-root `user` is
    /// required (the image's default user is not inspected; off by
    /// default).
    pub block_root_user: bool,
    /// Block images that are not pinned by digest *in the configuration*
    /// (deploys always pin the digest they resolved; off by default).
    pub require_pinned_digest: bool,
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        Self {
            block_privileged: true,
            block_host_network: true,
            block_host_path_mounts: true,
            block_docker_socket_mounts: true,
            block_root_user: false,
            require_pinned_digest: false,
        }
    }
}

/// A violated rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Violation {
    /// Stable rule identifier (e.g. `block_privileged`).
    pub rule: String,
    /// The offending field.
    pub field: String,
    /// What was violated, in plain language.
    pub message: String,
}

impl Violation {
    fn new(rule: &str, field: &str, message: &str) -> Self {
        Self {
            rule: rule.to_owned(),
            field: field.to_owned(),
            message: message.to_owned(),
        }
    }
}

/// Socket paths (and their parent directories) that give control over a
/// container runtime.
const RUNTIME_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/run/k3s/containerd/containerd.sock",
    "/run/podman/podman.sock",
];

fn normalize(p: &str) -> String {
    let mut parts = Vec::new();
    for s in p.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether mounting `host_path` exposes a container runtime socket (the
/// socket itself, or a directory containing it).
#[must_use]
pub fn exposes_runtime_socket(host_path: &str) -> bool {
    let p = normalize(host_path);
    if p.ends_with(".sock")
        && (p.contains("docker") || p.contains("containerd") || p.contains("podman"))
    {
        return true;
    }
    RUNTIME_SOCKETS
        .iter()
        .any(|s| *s == p || s.starts_with(&format!("{}/", p.trim_end_matches('/'))) || p == "/")
}

/// Host directories never mounted, whatever the policy: the kernel's view
/// of every process (`/proc/1/root` is the host's whole filesystem, as
/// root), sysfs and devices.
const FORBIDDEN_HOST_DIRS: [&str; 3] = ["/proc", "/sys", "/dev"];

/// Whether `host_path` is (or is inside) `/proc`, `/sys` or `/dev`.
/// Refused even when the policy allows host paths.
#[must_use]
pub fn forbidden_host_path(host_path: &str) -> bool {
    let p = normalize(host_path);
    FORBIDDEN_HOST_DIRS
        .iter()
        .any(|d| p == *d || p.starts_with(&format!("{d}/")))
}

fn is_root_user(user: &str) -> bool {
    let u = user.split(':').next().unwrap_or(user);
    u == "0" || u == "root"
}

/// Checks a workload against `policy`. Returns every violation (empty =
/// allowed).
#[must_use]
pub fn check(policy: &RuntimePolicy, spec: &ResourceSpec) -> Vec<Violation> {
    let mut out = Vec::new();
    if policy.block_privileged && spec.privileged {
        out.push(Violation::new(
            "block_privileged",
            "spec/privileged",
            "Safety rules block apps from taking full control of the server (privileged container).",
        ));
    }
    if policy.block_host_network && spec.host_network {
        out.push(Violation::new(
            "block_host_network",
            "spec/host_network",
            "Safety rules block apps from using the server’s network directly (host network).",
        ));
    }
    for (i, m) in spec.host_mounts.iter().enumerate() {
        let field = format!("spec/host_mounts/{i}/host_path");
        if forbidden_host_path(&m.host_path) {
            out.push(Violation::new(
                "host_path_forbidden",
                &field,
                &format!(
                    "Kubeify can’t use {}. Folders under /proc, /sys and /dev expose the server regardless of safety rules.",
                    m.host_path
                ),
            ));
        } else if policy.block_docker_socket_mounts && exposes_runtime_socket(&m.host_path) {
            out.push(Violation::new(
                "block_docker_socket_mounts",
                &field,
                &format!(
                    "Using {} could let the app control Docker or other apps on this server. Safety rules block this access.",
                    m.host_path
                ),
            ));
        } else if policy.block_host_path_mounts {
            out.push(Violation::new(
                "block_host_path_mounts",
                &field,
                &format!(
                    "Safety rules block access to folders on the server (host path {}).",
                    m.host_path
                ),
            ));
        }
    }
    if policy.block_root_user {
        match spec.user.as_deref() {
            Some(u) if is_root_user(u) => out.push(Violation::new(
                "block_root_user",
                "spec/user",
                "Safety rules block running with administrator access.",
            )),
            Some(_) => {}
            // The image's own USER is not known before the container
            // starts: the policy needs an explicit non-root user.
            None => out.push(Violation::new(
                "block_root_user",
                "spec/user",
                "Safety rules require a user without administrator access. Set user to a non-root uid[:gid]. Kubeify doesn’t check the image’s default user.",
            )),
        }
    }
    if policy.require_pinned_digest
        && let Some(image) = spec.image()
        && ImageRef::parse(image).is_ok_and(|r| !r.is_pinned())
    {
        out.push(Violation::new(
            "require_pinned_digest",
            "spec/source/image",
            "Safety rules require an exact image version. Use image@sha256:...",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(json: serde_json::Value) -> ResourceSpec {
        let mut base = serde_json::json!({"source": {"type": "image", "image": "nginx:alpine"}});
        if let (Some(b), Some(extra)) = (base.as_object_mut(), json.as_object()) {
            b.extend(extra.clone());
        }
        serde_json::from_value(base).unwrap()
    }

    fn rules(v: &[Violation]) -> Vec<&str> {
        v.iter().map(|x| x.rule.as_str()).collect()
    }

    #[test]
    fn default_policy_blocks_the_dangerous_four() {
        let p = RuntimePolicy::default();
        assert!(check(&p, &spec(serde_json::json!({}))).is_empty());
        let cases = [
            (serde_json::json!({"privileged": true}), "block_privileged"),
            (
                serde_json::json!({"host_network": true}),
                "block_host_network",
            ),
            (
                serde_json::json!({"host_mounts": [{"host_path": "/srv/data", "path": "/data"}]}),
                "block_host_path_mounts",
            ),
            (
                serde_json::json!({"host_mounts": [{"host_path": "/var/run/docker.sock", "path": "/s"}]}),
                "block_docker_socket_mounts",
            ),
            (
                serde_json::json!({"host_mounts": [{"host_path": "/var/run", "path": "/s"}]}),
                "block_docker_socket_mounts",
            ),
            (
                serde_json::json!({"host_mounts": [{"host_path": "/run/../var/run/./docker.sock", "path": "/s"}]}),
                "block_docker_socket_mounts",
            ),
            (
                serde_json::json!({"host_mounts": [{"host_path": "/", "path": "/host"}]}),
                "block_docker_socket_mounts",
            ),
        ];
        for (json, rule) in cases {
            let v = check(&p, &spec(json.clone()));
            assert_eq!(rules(&v), vec![rule], "{json}");
            assert!(!v[0].message.is_empty());
        }
    }

    #[test]
    fn toggles() {
        let allow_paths = RuntimePolicy {
            block_host_path_mounts: false,
            ..RuntimePolicy::default()
        };
        assert!(
            check(
                &allow_paths,
                &spec(serde_json::json!({"host_mounts": [{"host_path": "/srv", "path": "/d"}]}))
            )
            .is_empty()
        );
        // Allowing host paths does not allow the socket.
        assert_eq!(
            rules(&check(
                &allow_paths,
                &spec(
                    serde_json::json!({"host_mounts": [{"host_path": "/var/run/docker.sock", "path": "/d"}]})
                )
            )),
            vec!["block_docker_socket_mounts"]
        );
        let strict = RuntimePolicy {
            block_root_user: true,
            require_pinned_digest: true,
            ..RuntimePolicy::default()
        };
        assert_eq!(
            rules(&check(&strict, &spec(serde_json::json!({"user": "0:0"})))),
            vec!["block_root_user", "require_pinned_digest"]
        );
        // Table: user → violates block_root_user.
        let no_digest = RuntimePolicy {
            block_root_user: true,
            ..RuntimePolicy::default()
        };
        for (user, violates) in [
            (serde_json::Value::Null, true),
            (serde_json::json!("root"), true),
            (serde_json::json!("0"), true),
            (serde_json::json!("root:root"), true),
            (serde_json::json!("1000"), false),
            (serde_json::json!("1000:1000"), false),
            (serde_json::json!("app"), false),
        ] {
            let v = check(&no_digest, &spec(serde_json::json!({"user": user})));
            assert_eq!(rules(&v) == vec!["block_root_user"], violates, "{user}");
        }
        // Pinned images satisfy the digest rule.
        let pinned = spec(serde_json::json!({"source": {"type": "image",
            "image": format!("nginx@sha256:{}", "a".repeat(64))}, "user": "101"}));
        assert!(check(&strict, &pinned).is_empty());
        let open = RuntimePolicy {
            block_privileged: false,
            block_host_network: false,
            block_host_path_mounts: false,
            block_docker_socket_mounts: false,
            block_root_user: false,
            require_pinned_digest: false,
        };
        assert!(
            check(
                &open,
                &spec(serde_json::json!({"privileged": true, "host_network": true,
                    "host_mounts": [{"host_path": "/var/run/docker.sock", "path": "/d"}]}))
            )
            .is_empty()
        );
    }

    /// Sec B #5: `/proc/1/root` and friends are refused even with host
    /// paths allowed and the socket rule off.
    #[test]
    fn proc_sys_dev_are_never_mounted() {
        let open = RuntimePolicy {
            block_privileged: false,
            block_host_network: false,
            block_host_path_mounts: false,
            block_docker_socket_mounts: false,
            block_root_user: false,
            require_pinned_digest: false,
        };
        for path in [
            "/proc/1/root",
            "/proc",
            "/proc/1/cwd",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/sda",
            "/srv/../proc/1/root",
            "//proc//self",
        ] {
            let s =
                spec(serde_json::json!({"host_mounts": [{"host_path": path, "path": "/host"}]}));
            let v = check(&open, &s);
            assert_eq!(v.len(), 1, "{path}");
            assert_eq!(v[0].rule, "host_path_forbidden", "{path}");
        }
        for ok in ["/srv/data", "/process", "/devices", "/var/lib/app"] {
            assert!(!forbidden_host_path(ok), "{ok}");
        }
    }
}
