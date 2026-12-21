//! Shared build cache and build insights (decision n87).
//!
//! ```text
//!  backend    auto (omitted): registry on the managed registry, local on
//!             an external one; `local` / `registry` force one; untrusted
//!             builds (a fork's pull request) always use local
//!  key        resource / component / branch / arch
//!   local     /cache/<branch key>[-<arch hash>]/<component> in the
//!             resource's cache volume on one build server
//!   registry  <image repository>/cache:<branch key>-<arch> (managed) or
//!             <image repository>:buildcache-<branch key>-<arch> (external)
//!  import     this branch's cache, then the default branch's
//!  cap        `build.cache_mb` per resource: oldest branches evicted first
//! ```
//!
//! Everything here is pure; the control plane stores entries and the agent
//! runs BuildKit with the refs it is given.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What an agent announces when it understands `BuildImageSpec.cache_imports`
/// / `cache_export` (BuildKit registry cache) and reports build steps.
/// Agents without it get the local cache only.
pub const CAPABILITY: &str = "build_cache_registry";

/// Where a resource's build cache lives (`build.cache_backend`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CacheBackend {
    /// Shared in the registry when the org pushes to the managed registry,
    /// local otherwise (no surprise cache tags on an external registry).
    #[default]
    Auto,
    /// On the build server that ran the build (one volume per resource).
    Local,
    /// In the registry the org pushes to, shared by every build server.
    Registry,
}

impl CacheBackend {
    /// Whether this is the default (omitted from stored specs).
    #[must_use]
    pub fn is_auto(&self) -> bool {
        *self == Self::Auto
    }

    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Local => "local",
            Self::Registry => "registry",
        }
    }
}

/// The backend a build actually uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Resolved {
    /// A directory in the resource's cache volume on the build server.
    Local,
    /// BuildKit's registry cache in the push registry.
    Registry,
}

impl Resolved {
    /// Stable name (stored in `build_cache_entries.backend`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Registry => "registry",
        }
    }

    /// Parses [`Self::as_str`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "local" => Some(Self::Local),
            "registry" => Some(Self::Registry),
            _ => None,
        }
    }
}

/// The backend of a build: `None` when the cache is off (`cache_mb` 0).
/// `managed` is whether the org pushes to the managed registry. Untrusted
/// code never touches the shared registry cache (n5, n87): it neither
/// reads what trusted builds wrote nor writes what they read.
#[must_use]
pub fn resolve_backend(
    setting: CacheBackend,
    cache_mb: u32,
    managed: bool,
    untrusted: bool,
) -> Option<Resolved> {
    if cache_mb == 0 {
        return None;
    }
    if untrusted {
        return Some(Resolved::Local);
    }
    Some(match setting {
        CacheBackend::Auto if managed => Resolved::Registry,
        CacheBackend::Auto | CacheBackend::Local => Resolved::Local,
        CacheBackend::Registry => Resolved::Registry,
    })
}

fn sha_hex(s: &str) -> String {
    use std::fmt::Write as _;
    Sha256::digest(s.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// The cache key of a branch (a Git ref as configured): 16 hex digits of
/// its SHA-256, the same key local caches have always used. Untrusted
/// builds get a key of their own, so a trusted build of the same branch
/// never imports what untrusted code wrote.
#[must_use]
pub fn branch_key(git_ref: &str, untrusted: bool) -> String {
    if untrusted {
        sha_hex(&format!("untrusted\0{git_ref}"))[..16].to_owned()
    } else {
        sha_hex(git_ref)[..16].to_owned()
    }
}

/// A branch name without `refs/heads/` (to compare with a default branch).
#[must_use]
pub fn normalize_branch(git_ref: &str) -> &str {
    git_ref.strip_prefix("refs/heads/").unwrap_or(git_ref)
}

/// The branches a new branch falls back to: the repository's default
/// branch when Kubeify knows it (GitHub), else `main` then `master`.
#[must_use]
pub fn fallback_branches(default_branch: Option<&str>) -> Vec<String> {
    match default_branch.filter(|b| !b.is_empty()) {
        Some(b) => vec![normalize_branch(b).to_owned()],
        None => vec!["main".to_owned(), "master".to_owned()],
    }
}

/// Docker's architecture name of a server's `uname -m` (`x86_64` →
/// `amd64`, `aarch64` → `arm64`; others lowercased and kept to
/// `[a-z0-9]`).
#[must_use]
pub fn docker_arch(machine: &str) -> String {
    match machine {
        "x86_64" | "amd64" => "amd64".to_owned(),
        "aarch64" | "arm64" => "arm64".to_owned(),
        "armv7l" => "arm-v7".to_owned(),
        "armv6l" => "arm-v6".to_owned(),
        "i386" | "i686" => "386".to_owned(),
        other => other
            .to_ascii_lowercase()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(16)
            .collect(),
    }
}

/// The architecture part of a cache key: the target platforms
/// (`linux/arm/v7` → `arm-v7`, several sorted and joined by `_`), or the
/// build server's own architecture when none are listed. One build per
/// native architecture gets one key each.
#[must_use]
pub fn arch_key(platforms: &[String], server_machine: &str) -> String {
    if platforms.is_empty() {
        return docker_arch(server_machine);
    }
    let mut parts: Vec<String> = platforms
        .iter()
        .map(|p| {
            p.strip_prefix("linux/")
                .unwrap_or(p)
                .chars()
                .map(|c| if c == '/' { '-' } else { c })
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect()
        })
        .collect();
    parts.sort();
    parts.dedup();
    let out = parts.join("_");
    if out.len() > 40 {
        // Too long for a tag part: a stable digest of it.
        sha_hex(&out)[..12].to_owned()
    } else {
        out
    }
}

/// The directory (under the resource's cache volume) of a local cache:
/// the branch key for the build server's own architecture (the layout of
/// earlier releases, so existing caches stay warm), else the branch key
/// plus a digest of the architecture.
#[must_use]
pub fn local_dir_key(branch_key: &str, arch: &str, server_machine: &str) -> String {
    if arch == docker_arch(server_machine) {
        branch_key.to_owned()
    } else {
        format!("{branch_key}-{}", &sha_hex(arch)[..8])
    }
}

/// The repository registry cache goes to: `<image repository>/cache` on
/// the managed registry (its own token scope; never a repository a
/// resource may pull as an image), the image repository itself on an
/// external registry (most of them allow no nested paths).
#[must_use]
pub fn cache_repository(image_repository: &str, managed: bool) -> String {
    if managed {
        format!("{image_repository}/cache")
    } else {
        image_repository.to_owned()
    }
}

/// The tag of a registry cache entry.
#[must_use]
pub fn cache_tag(branch_key: &str, arch: &str, managed: bool) -> String {
    if managed {
        format!("{branch_key}-{arch}")
    } else {
        format!("buildcache-{branch_key}-{arch}")
    }
}

/// Whether `repository` is a cache repository of the managed registry
/// (`<org>/<resource>[-<component>]/cache`).
#[must_use]
pub fn is_cache_repository(repository: &str) -> bool {
    repository.ends_with("/cache") && repository.matches('/').count() == 2
}

/// An entry that holds cache space (for [`evict_plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sized<K> {
    /// Identifies the entry.
    pub key: K,
    /// Bytes it holds (0: unknown, never evicted for size).
    pub size: u64,
    /// When a build last used it (Unix seconds).
    pub last_used: i64,
    /// Used by the build that just finished: kept.
    pub current: bool,
}

/// The entries to evict so the rest fit `max_bytes`: least recently used
/// first, never a `current` one. Ties go by key order.
#[must_use]
pub fn evict_plan<K: Clone + Ord>(entries: &[Sized<K>], max_bytes: u64) -> Vec<K> {
    let mut total: u64 = entries.iter().map(|e| e.size).sum();
    let mut order: Vec<&Sized<K>> = entries.iter().filter(|e| !e.current).collect();
    order.sort_by(|a, b| a.last_used.cmp(&b.last_used).then(a.key.cmp(&b.key)));
    let mut out = Vec::new();
    for e in order {
        if total <= max_bytes {
            break;
        }
        if e.size == 0 {
            continue;
        }
        total = total.saturating_sub(e.size);
        out.push(e.key.clone());
    }
    out
}

/// A step's identity across builds, for "time saved": the instruction
/// without BuildKit's `[stage n/m]` counter (which moves when the
/// Dockerfile gains a step), keeping the stage name and the platform.
#[must_use]
pub fn step_key(name: &str) -> String {
    let name = name.trim();
    let Some(rest) = name.strip_prefix('[') else {
        return name.to_owned();
    };
    let Some((inside, tail)) = rest.split_once(']') else {
        return name.to_owned();
    };
    // `linux/arm64 build 2/4` → `linux/arm64 build`; `2/4` → ``.
    let words: Vec<&str> = inside
        .split_whitespace()
        .filter(|w| {
            !w.split_once('/').is_some_and(|(a, b)| {
                !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().all(|c| c.is_ascii_digit())
                    && b.bytes().all(|c| c.is_ascii_digit())
            })
        })
        .collect();
    let tail = tail.trim();
    if words.is_empty() {
        tail.to_owned()
    } else {
        format!("[{}] {tail}", words.join(" "))
    }
}

/// Whether a step is one of BuildKit's own (`[internal] load ...`,
/// exporting, cache import/export): shown, but not counted as a build step
/// for cache hit rates.
#[must_use]
pub fn is_internal_step(name: &str) -> bool {
    let n = name.trim_start();
    n.starts_with("[internal]") || !n.starts_with('[')
}

/// A server that may build (for [`prefer_affinity`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffinityCandidate {
    /// Server ID.
    pub id: uuid::Uuid,
    /// Online with Docker, capable, not another org's.
    pub ready: bool,
    /// A dedicated build server.
    pub build_server: bool,
    /// Builds running there.
    pub running_builds: u32,
}

/// Cache affinity for the local backend: the server that holds this
/// resource's warmest local cache (`last`), when [`super::build::pick_builder`]
/// could have picked it anyway and it is not busier than the least busy
/// alternative by more than one build. `None`: no preference (the usual
/// choice applies). A chosen build server always wins over affinity.
#[must_use]
pub fn prefer_affinity(
    candidates: &[AffinityCandidate],
    last: Option<uuid::Uuid>,
    chosen: Option<uuid::Uuid>,
    app_server: Option<uuid::Uuid>,
    require_build_server: bool,
) -> Option<uuid::Uuid> {
    if chosen.is_some() {
        return None;
    }
    let last = candidates.iter().find(|c| Some(c.id) == last && c.ready)?;
    // The tier pick_builder would choose from: ready dedicated build
    // servers (other than the app's), else the app's own server (or, in
    // Kubernetes mode, any ready server).
    let builders: Vec<&AffinityCandidate> = candidates
        .iter()
        .filter(|c| c.ready && c.build_server && Some(c.id) != app_server)
        .collect();
    let eligible = if !builders.is_empty() {
        last.build_server && Some(last.id) != app_server
    } else if require_build_server {
        false
    } else {
        app_server.is_none_or(|a| a == last.id)
    };
    if !eligible {
        return None;
    }
    let least = candidates
        .iter()
        .filter(|c| {
            c.ready && (builders.is_empty() || (c.build_server && Some(c.id) != app_server))
        })
        .map(|c| c.running_builds)
        .min()
        .unwrap_or(0);
    (last.running_builds <= least.saturating_add(1)).then_some(last.id)
}

/// The `p`-th percentile (0–100) of `values` by linear interpolation
/// between closest ranks (Postgres' `percentile_cont`); `None` when empty.
#[must_use]
pub fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v: Vec<f64> = values.to_vec();
    v.sort_by(f64::total_cmp);
    let rank = (p / 100.0).clamp(0.0, 1.0) * (v.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    Some(v[lo] + (v[hi] - v[lo]) * (rank - lo as f64))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn backend_defaults() {
        use CacheBackend::{Auto, Local, Registry};
        assert_eq!(
            resolve_backend(Auto, 4096, true, false),
            Some(Resolved::Registry)
        );
        assert_eq!(
            resolve_backend(Auto, 4096, false, false),
            Some(Resolved::Local)
        );
        assert_eq!(
            resolve_backend(Registry, 4096, false, false),
            Some(Resolved::Registry)
        );
        assert_eq!(
            resolve_backend(Local, 4096, true, false),
            Some(Resolved::Local)
        );
        // Untrusted code never uses the shared cache; 0 MiB is off.
        assert_eq!(
            resolve_backend(Registry, 4096, true, true),
            Some(Resolved::Local)
        );
        assert_eq!(resolve_backend(Registry, 0, true, false), None);
    }

    #[test]
    fn keys() {
        // The key local caches always used.
        assert_eq!(branch_key("main", false), &sha_hex("main")[..16]);
        assert_ne!(branch_key("main", true), branch_key("main", false));
        assert_eq!(branch_key("main", false).len(), 16);
        assert_eq!(normalize_branch("refs/heads/dev"), "dev");
        assert_eq!(fallback_branches(Some("trunk")), vec!["trunk"]);
        assert_eq!(fallback_branches(None), vec!["main", "master"]);
        assert_eq!(arch_key(&[], "x86_64"), "amd64");
        assert_eq!(arch_key(&[], "aarch64"), "arm64");
        assert_eq!(arch_key(&["linux/arm/v7".into()], "x86_64"), "arm-v7");
        assert_eq!(
            arch_key(&["linux/arm64".into(), "linux/amd64".into()], "x86_64"),
            "amd64_arm64"
        );
        let many: Vec<String> = crate::deploy::build::PLATFORMS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(arch_key(&many, "x86_64").len(), 12);
        assert_eq!(local_dir_key("abc", "amd64", "x86_64"), "abc");
        let other = local_dir_key("abc", "arm64", "x86_64");
        assert!(other.starts_with("abc-") && other.len() == 12, "{other}");
        assert_eq!(cache_repository("o/r", true), "o/r/cache");
        assert_eq!(cache_repository("ns/r", false), "ns/r");
        assert_eq!(cache_tag("k", "amd64", true), "k-amd64");
        assert_eq!(cache_tag("k", "amd64", false), "buildcache-k-amd64");
        assert!(is_cache_repository("o/r/cache"));
        assert!(is_cache_repository("o/r-web/cache"));
        assert!(!is_cache_repository("o/r"));
        assert!(!is_cache_repository("o/cache"));
        // Tags stay valid registry tags.
        assert!(crate::deploy::build::valid_registry_path(
            &cache_tag(&branch_key("x", false), &arch_key(&many, "x86_64"), false),
            false
        ));
    }

    #[test]
    fn eviction_order() {
        let e = |k: &str, size, last_used, current| Sized {
            key: k.to_owned(),
            size,
            last_used,
            current,
        };
        let list = vec![
            e("a", 400, 1, false),
            e("b", 400, 2, false),
            e("c", 400, 3, true),
            e("d", 0, 0, false),
        ];
        assert_eq!(evict_plan(&list, 1200), Vec::<String>::new());
        assert_eq!(evict_plan(&list, 1000), vec!["a"]);
        assert_eq!(evict_plan(&list, 500), vec!["a", "b"]);
        // The current entry stays even when it alone is over the cap.
        assert_eq!(evict_plan(&list, 0), vec!["a", "b"]);
        assert!(evict_plan::<String>(&[], 0).is_empty());
    }

    #[test]
    fn step_keys() {
        assert_eq!(step_key("[2/4] RUN npm ci"), "RUN npm ci");
        assert_eq!(step_key("[3/5] RUN npm ci"), "RUN npm ci");
        assert_eq!(step_key("[build 2/4] RUN make"), "[build] RUN make");
        assert_eq!(
            step_key("[linux/arm64 build 2/4] RUN make"),
            "[linux/arm64 build] RUN make"
        );
        assert_eq!(
            step_key("[internal] load build definition from Dockerfile"),
            "[internal] load build definition from Dockerfile"
        );
        assert_eq!(step_key("exporting to image"), "exporting to image");
        assert_eq!(step_key("[unclosed"), "[unclosed");
        assert!(is_internal_step("[internal] load metadata"));
        assert!(is_internal_step("exporting to image"));
        assert!(!is_internal_step("[1/2] FROM busybox"));
    }

    #[test]
    fn affinity() {
        let id = |n: u128| uuid::Uuid::from_u128(n);
        let c = |n, ready, build_server, running_builds| AffinityCandidate {
            id: id(n),
            ready,
            build_server,
            running_builds,
        };
        let builders = [
            c(1, true, true, 1),
            c(2, true, true, 0),
            c(9, true, false, 0),
        ];
        // The last builder wins when it is ready and not much busier.
        assert_eq!(
            prefer_affinity(&builders, Some(id(1)), None, Some(id(9)), false),
            Some(id(1))
        );
        // A chosen server, an unknown or offline one: no preference.
        assert_eq!(
            prefer_affinity(&builders, Some(id(1)), Some(id(2)), Some(id(9)), false),
            None
        );
        assert_eq!(
            prefer_affinity(&builders, Some(id(7)), None, Some(id(9)), false),
            None
        );
        let offline = [c(1, false, true, 0), c(2, true, true, 0)];
        assert_eq!(
            prefer_affinity(&offline, Some(id(1)), None, None, false),
            None
        );
        // Busier by two: no preference.
        let busy = [c(1, true, true, 2), c(2, true, true, 0)];
        assert_eq!(prefer_affinity(&busy, Some(id(1)), None, None, false), None);
        // The app server built last, but a build server is ready now: the
        // build server tier wins (n54).
        assert_eq!(
            prefer_affinity(&builders, Some(id(9)), None, Some(id(9)), false),
            None
        );
        // No build server: the app server's cache is used.
        let alone = [c(9, true, false, 3)];
        assert_eq!(
            prefer_affinity(&alone, Some(id(9)), None, Some(id(9)), false),
            Some(id(9))
        );
        assert_eq!(
            prefer_affinity(&alone, Some(id(9)), None, Some(id(9)), true),
            None
        );
        // Kubernetes mode (no app server): any ready server.
        let k8s = [c(3, true, false, 0), c(4, true, false, 0)];
        assert_eq!(
            prefer_affinity(&k8s, Some(id(4)), None, None, false),
            Some(id(4))
        );
    }

    #[test]
    fn percentiles() {
        assert_eq!(percentile(&[], 50.0), None);
        assert_eq!(percentile(&[5.0], 95.0), Some(5.0));
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 50.0), Some(2.5));
        let p95 = percentile(&(1..=100).map(f64::from).collect::<Vec<_>>(), 95.0).unwrap();
        assert!((p95 - 95.05).abs() < 1e-9, "{p95}");
    }
}
