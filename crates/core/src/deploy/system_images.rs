//! The images Kubeify pulls for its own containers on a server (the edge
//! router, probes and file helpers, BuildKit, the managed registry, the
//! vulnerability scanner), pinned by digest. The server's configuration
//! may override some (`deploy.*_image`); these are the defaults.
//! `kubeify uninstall --purge` removes them by these references when no
//! container uses them any more (their containers may be gone already:
//! scans and idle BuildKit daemons are short-lived).

/// Default edge router image (Traefik v3.8.0, multi-arch index digest).
pub const DEFAULT_EDGE_IMAGE: &str = "mirror.gcr.io/library/traefik:v3.8.0@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17";
/// Default probe helper image (busybox 1.37, multi-arch index digest); the
/// backup and file helpers use the same image.
pub const DEFAULT_PROBE_IMAGE: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
/// Default BuildKit image (v0.23.2, multi-arch index digest).
pub const DEFAULT_BUILDKIT_IMAGE: &str = "mirror.gcr.io/moby/buildkit:v0.23.2@sha256:ddd1ca44b21eda906e81ab14a3d467fa6c39cd73b9a39df1196210edcb8db59e";
/// Default managed registry image (distribution 3.0.0, multi-arch index
/// digest).
pub const DEFAULT_REGISTRY_IMAGE: &str = "mirror.gcr.io/library/registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e";

/// Every image Kubeify pulls for its own containers by default.
#[must_use]
pub fn defaults() -> [&'static str; 5] {
    [
        DEFAULT_EDGE_IMAGE,
        DEFAULT_PROBE_IMAGE,
        DEFAULT_BUILDKIT_IMAGE,
        DEFAULT_REGISTRY_IMAGE,
        crate::vulnscan::TRIVY_IMAGE,
    ]
}

/// `name:tag@sha256:…` → `name@sha256:…`: what Docker stores for an image
/// pulled by digest (the tag is not kept), so it can be removed by it.
/// References without a digest are returned as they are.
#[must_use]
pub fn by_digest(reference: &str) -> String {
    let Some((name, digest)) = reference.split_once('@') else {
        return reference.to_owned();
    };
    let last = name.rfind('/').map_or(0, |i| i + 1);
    let name = match name[last..].find(':') {
        Some(i) => &name[..last + i],
        None => name,
    };
    format!("{name}@{digest}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_by_digest_drop_the_tag_only() {
        assert_eq!(
            by_digest("mirror.gcr.io/library/traefik:v3.8.0@sha256:abc"),
            "mirror.gcr.io/library/traefik@sha256:abc"
        );
        assert_eq!(
            by_digest("localhost:5000/x/y@sha256:abc"),
            "localhost:5000/x/y@sha256:abc"
        );
        assert_eq!(by_digest("busybox:1.37"), "busybox:1.37");
        for i in defaults() {
            assert!(by_digest(i).contains("@sha256:"), "{i}");
        }
    }
}
