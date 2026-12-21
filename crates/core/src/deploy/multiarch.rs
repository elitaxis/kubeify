//! Native multi-architecture builds and build server capacity (decision
//! n86).
//!
//! ```text
//!  target platforms   build.platforms, else the platform of the servers the
//!                     resource deploys to (x86_64 → linux/amd64, aarch64 →
//!                     linux/arm64); unknown arch → the build server's own
//!  native groups      each platform builds where it runs natively: a server
//!                     of exactly that platform, else one that runs it natively
//!                     (amd64 runs 386; arm64 runs arm/v7 and arm/v6); none →
//!                     emulation (QEMU) on a server whose kernel has it
//!  one build/group    in parallel, each on its own server, pushed by digest;
//!                     several groups → one OCI image index under the tag
//!  capacity           each server runs at most `limit` builds (setting, else
//!                     automatic: half its CPU cores, 1–8); full → wait
//! ```

use std::collections::BTreeSet;

use super::build::BuilderError;

/// Agent capability: `PushImageIndex` and the build daemon's CPU and
/// memory limits (`BuildImage.builder_cpu_millis` / `builder_memory_bytes`).
pub const CAPABILITY: &str = "multiarch_builds";

/// Most concurrent builds a server may be set to.
pub const MAX_BUILD_CONCURRENCY: u32 = 64;
/// Smallest memory limit of a server's build daemons (MiB).
pub const MIN_BUILDER_MEMORY_MB: u32 = 512;
/// Largest memory limit of a server's build daemons (MiB, 4 TiB).
pub const MAX_BUILDER_MEMORY_MB: u32 = 4 * 1024 * 1024;
/// Smallest CPU limit of a server's build daemons (millicores).
pub const MIN_BUILDER_CPU_MILLIS: u32 = 100;
/// Largest CPU limit of a server's build daemons (millicores, 1024 CPUs).
pub const MAX_BUILDER_CPU_MILLIS: u32 = 1024 * 1000;

/// Builds a server runs at once when nothing is set: half its CPU cores,
/// at least 1 and at most 8 (1 when the cores are unknown). A build uses
/// every core it can get; two builds per core pair keeps a server
/// responsive (an app server keeps serving its apps) while short builds
/// still overlap.
#[must_use]
pub fn auto_build_concurrency(cpu_cores: Option<u32>) -> u32 {
    match cpu_cores {
        Some(c) if c > 0 => (c / 2).clamp(1, 8),
        _ => 1,
    }
}

/// The platform (`linux/<arch>[/<variant>]`) a server runs natively, from
/// the architecture its agent reports (Rust's `std::env::consts::ARCH`, or
/// `uname -m`). `None` for an unknown or empty architecture.
#[must_use]
pub fn server_platform(arch: &str) -> Option<&'static str> {
    Some(match arch.trim() {
        "x86_64" | "amd64" => "linux/amd64",
        "aarch64" | "arm64" => "linux/arm64",
        "x86" | "i386" | "i686" | "386" => "linux/386",
        "armv7l" | "armv7" | "arm" => "linux/arm/v7",
        "armv6l" | "armv6" => "linux/arm/v6",
        // Rust reports little-endian POWER as "powerpc64".
        "powerpc64" | "powerpc64le" | "ppc64le" => "linux/ppc64le",
        "s390x" => "linux/s390x",
        "riscv64" | "riscv64gc" => "linux/riscv64",
        _ => return None,
    })
}

/// The server platforms that run `platform` natively, best first (the
/// platform itself, then the ones whose CPUs run it without emulation).
/// arm64 CPUs without 32-bit support (some server parts) fail such a build
/// with `platform_unsupported` on the agent.
#[must_use]
pub fn native_hosts(platform: &str) -> Vec<&str> {
    let mut out = vec![platform];
    match platform {
        "linux/386" => out.push("linux/amd64"),
        "linux/arm/v7" => out.push("linux/arm64"),
        "linux/arm/v6" => out.extend(["linux/arm/v7", "linux/arm64"]),
        _ => {}
    }
    out
}

/// The platforms a build targets: `explicit` (`build.platforms`) when set,
/// else the platforms of the servers the resource deploys to (in order,
/// without repeats). Empty when there is none or one of them has an
/// unknown architecture: the build server's own platform, as before n86.
#[must_use]
pub fn target_platforms(explicit: &[String], deploy_arches: &[&str]) -> Vec<String> {
    if !explicit.is_empty() {
        return explicit.to_vec();
    }
    let mut out: Vec<String> = Vec::new();
    for a in deploy_arches {
        let Some(p) = server_platform(a) else {
            return Vec::new();
        };
        if !out.iter().any(|o| o == p) {
            out.push(p.to_owned());
        }
    }
    out
}

/// A server that could run a build, as placement sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildCandidate {
    /// Server ID.
    pub id: uuid::Uuid,
    /// Online with Docker running (and not dedicated to another org); with
    /// every agent capability the build needs.
    pub ready: bool,
    /// A dedicated build server.
    pub build_server: bool,
    /// The platform it runs natively (`None`: unknown architecture).
    pub platform: Option<String>,
    /// Platforms its kernel runs by emulation (QEMU through binfmt_misc).
    pub emulates: Vec<String>,
    /// Builds (and source detections) running there now.
    pub running: u32,
    /// Most builds it runs at once.
    pub limit: u32,
}

impl BuildCandidate {
    fn natively_runs(&self, platform: &str) -> bool {
        self.platform
            .as_deref()
            .is_some_and(|own| native_hosts(platform).contains(&own))
    }

    fn free(&self) -> bool {
        self.running < self.limit
    }
}

/// Platforms built together on one server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformGroup {
    /// The platform of the servers that build it natively, or the emulated
    /// target platform (`native: false`). Empty for a build without
    /// platforms (the build server's own).
    pub key: String,
    /// Target platforms (empty: the build server's own).
    pub platforms: Vec<String>,
    /// Built natively (`false`: by emulation).
    pub native: bool,
}

impl PlatformGroup {
    /// The group of a build that names no platform.
    #[must_use]
    pub fn own() -> Self {
        Self {
            key: String::new(),
            platforms: Vec::new(),
            native: true,
        }
    }

    /// A short label for logs and stage messages (`linux/amd64+linux/386`).
    #[must_use]
    pub fn label(&self) -> String {
        if self.platforms.is_empty() {
            "the build server's platform".to_owned()
        } else {
            self.platforms.join("+")
        }
    }

    /// Whether `c` can build this group (natively, or by emulation for an
    /// emulated group).
    #[must_use]
    pub fn buildable_on(&self, c: &BuildCandidate) -> bool {
        if self.platforms.is_empty() {
            return true;
        }
        if self.native {
            c.platform.as_deref() == Some(self.key.as_str())
        } else {
            self.platforms
                .iter()
                .all(|p| c.natively_runs(p) || c.emulates.iter().any(|e| e == p))
        }
    }

    /// A tag-safe suffix naming the group (`linux-amd64`), for the
    /// per-group image pushed before the index.
    #[must_use]
    pub fn tag_suffix(&self) -> String {
        let base = if self.key.is_empty() {
            "own"
        } else {
            self.key.as_str()
        };
        base.chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect()
    }
}

/// Which servers may build for a resource (decision n54, per platform):
/// dedicated build servers, and the resource's own server unless the
/// environment requires a build server. In Kubernetes mode (no own server)
/// any server may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pool {
    /// The resource's own server (`None`: Kubernetes mode).
    pub app_server: Option<uuid::Uuid>,
    /// The environment requires a dedicated build server.
    pub require_build_server: bool,
}

impl Pool {
    fn admits(&self, c: &BuildCandidate) -> bool {
        if self.require_build_server {
            return c.build_server;
        }
        c.build_server || self.app_server.is_none_or(|a| a == c.id)
    }
}

/// Groups target platforms by the servers that build them: a platform
/// joins the group of the first [`native_hosts`] platform that the chosen
/// server runs, else that some ready server of the pool runs; with none it
/// is built by emulation (a group of its own).
#[must_use]
pub fn plan_groups(
    platforms: &[String],
    candidates: &[BuildCandidate],
    chosen: Option<uuid::Uuid>,
    pool: Pool,
) -> Vec<PlatformGroup> {
    if platforms.is_empty() {
        return vec![PlatformGroup::own()];
    }
    let chosen_platform = chosen
        .and_then(|id| candidates.iter().find(|c| c.id == id))
        .and_then(|c| c.platform.clone());
    let available: BTreeSet<&str> = candidates
        .iter()
        .filter(|c| c.ready && pool.admits(c))
        .filter_map(|c| c.platform.as_deref())
        .collect();
    let mut groups: Vec<PlatformGroup> = Vec::new();
    for p in platforms {
        let hosts = native_hosts(p);
        let host = chosen_platform
            .as_deref()
            .filter(|c| hosts.contains(c))
            .or_else(|| hosts.iter().copied().find(|h| available.contains(h)));
        match host {
            Some(h) => match groups.iter_mut().find(|g| g.native && g.key == h) {
                Some(g) => g.platforms.push(p.clone()),
                None => groups.push(PlatformGroup {
                    key: h.to_owned(),
                    platforms: vec![p.clone()],
                    native: true,
                }),
            },
            None => groups.push(PlatformGroup {
                key: p.clone(),
                platforms: vec![p.clone()],
                native: false,
            }),
        }
    }
    groups
}

/// Why a group cannot be placed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlacementError {
    /// The rules of decision n54 (chosen server offline, build server
    /// required, nothing online).
    #[error(transparent)]
    Builder(#[from] BuilderError),
    /// Servers are online, but none builds these platforms natively and
    /// none can emulate them.
    #[error(
        "no build server can build {platforms}: none runs it natively and none has QEMU emulation for it; add a {platforms} server (a dedicated build server, Servers, the server, Settings, Purpose), install emulation on a build server (`docker run --privileged --rm tonistiigi/binfmt --install all`), or change the resource's build platforms"
    )]
    NoBuilderForPlatform {
        /// The platforms (`linux/ppc64le`).
        platforms: String,
    },
    /// Railpack needs every platform built natively, one per server.
    #[error(
        "Railpack builds each platform natively on a server of that platform, and {platforms} has none; add such a server, list only platforms your servers run, or add a Dockerfile"
    )]
    RailpackNotNative {
        /// The platforms without a native server.
        platforms: String,
    },
}

impl PlacementError {
    /// Stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Builder(e) => e.code(),
            Self::NoBuilderForPlatform { .. } => "no_builder_for_platform",
            Self::RailpackNotNative { .. } => "railpack_single_platform",
        }
    }
}

/// Railpack builds several platforms only one per group, each on a server
/// of exactly that platform (its tools are per architecture and it plans
/// for the host it runs on).
pub fn check_railpack(groups: &[PlatformGroup]) -> Result<(), PlacementError> {
    if groups.len() <= 1 && groups.iter().all(|g| g.platforms.len() <= 1) {
        return Ok(());
    }
    let bad: Vec<String> = groups
        .iter()
        .filter(|g| !g.native || g.platforms.len() != 1 || g.platforms[0] != g.key)
        .flat_map(|g| {
            g.platforms
                .iter()
                .filter(|p| !g.native || **p != g.key)
                .cloned()
                .collect::<Vec<_>>()
        })
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(PlacementError::RailpackNotNative {
            platforms: bad.join(", "),
        })
    }
}

/// Where one group builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// On this server (`emulated`: through QEMU).
    Build {
        /// Server.
        server: uuid::Uuid,
        /// Built by emulation.
        emulated: bool,
    },
    /// Every server that may build it runs as many builds as it may: wait.
    Wait,
}

/// Places one group: the chosen server when it builds this group (it must
/// be ready, and a build server when the environment requires one), else
/// the least busy dedicated build server other than the resource's own
/// server, else its own server (Kubernetes mode: the least busy ready
/// server); only servers that can build the group count. With
/// `respect_capacity`, a server running its limit is skipped, and when every
/// eligible server is full the answer is [`Placement::Wait`] (a native group
/// waits for a native server rather than fall back to emulation).
pub fn place(
    candidates: &[BuildCandidate],
    group: &PlatformGroup,
    chosen: Option<uuid::Uuid>,
    pool: Pool,
    respect_capacity: bool,
) -> Result<Placement, PlacementError> {
    let emulated = !group.native;
    let fits = |c: &BuildCandidate| !respect_capacity || c.free();
    if let Some(id) = chosen
        && let Some(c) = candidates.iter().find(|c| c.id == id)
        && (group.buildable_on(c) || (c.platform.is_none() && group.native))
    {
        if !c.ready {
            return Err(BuilderError::ChosenUnavailable.into());
        }
        if pool.require_build_server && !c.build_server {
            return Err(BuilderError::ChosenNotBuildServer.into());
        }
        return Ok(if fits(c) {
            Placement::Build {
                server: c.id,
                emulated,
            }
        } else {
            Placement::Wait
        });
    }
    if let Some(id) = chosen
        && !candidates.iter().any(|c| c.id == id)
    {
        return Err(BuilderError::ChosenUnavailable.into());
    }
    let eligible: Vec<&BuildCandidate> = candidates
        .iter()
        .filter(|c| c.ready && pool.admits(c) && group.buildable_on(c))
        .collect();
    if eligible.is_empty() {
        let any_ready = candidates.iter().any(|c| c.ready && pool.admits(c));
        return Err(if !any_ready && pool.require_build_server {
            BuilderError::BuildServerRequired.into()
        } else if !any_ready || group.platforms.is_empty() {
            BuilderError::NoneAvailable.into()
        } else {
            PlacementError::NoBuilderForPlatform {
                platforms: group.platforms.join(", "),
            }
        });
    }
    let least_busy = |build_servers_only: bool| {
        eligible
            .iter()
            .filter(|c| fits(c))
            .filter(|c| c.build_server || !build_servers_only)
            .filter(|c| Some(c.id) != pool.app_server)
            .min_by_key(|c| (c.running, c.id))
            .map(|c| c.id)
    };
    let found = least_busy(true).or_else(|| match pool.app_server {
        Some(app) => eligible
            .iter()
            .find(|c| c.id == app && fits(c))
            .map(|c| c.id),
        None => least_busy(false),
    });
    Ok(found.map_or(Placement::Wait, |server| Placement::Build {
        server,
        emulated,
    }))
}

/// Free build slots among the servers that may take `group` now: the
/// chosen server's alone when it builds the group, else those of every
/// ready server of the pool that can build it.
#[must_use]
pub fn free_slots(
    candidates: &[BuildCandidate],
    group: &PlatformGroup,
    chosen: Option<uuid::Uuid>,
    pool: Pool,
) -> u32 {
    let free = |c: &BuildCandidate| c.limit.saturating_sub(c.running);
    if let Some(id) = chosen
        && let Some(c) = candidates.iter().find(|c| c.id == id)
        && (group.buildable_on(c) || (c.platform.is_none() && group.native))
    {
        return if c.ready { free(c) } else { 0 };
    }
    candidates
        .iter()
        .filter(|c| c.ready && pool.admits(c) && group.buildable_on(c))
        .map(free)
        .sum()
}

/// Cache affinity within a group (n87 over n86): the server holding the
/// resource's most recently used local cache of this group's architecture
/// (`last`), when it may take the group now (ready, in the pool, builds the
/// group natively or as the group requires, has a free slot) and
/// [`crate::deploy::build_cache::prefer_affinity`] accepts it among the
/// group's free servers. `None`: keep [`place`]'s choice. A chosen build
/// server always wins.
#[must_use]
pub fn prefer_cached(
    candidates: &[BuildCandidate],
    group: &PlatformGroup,
    chosen: Option<uuid::Uuid>,
    pool: Pool,
    last: Option<uuid::Uuid>,
) -> Option<uuid::Uuid> {
    if chosen.is_some() || last.is_none() {
        return None;
    }
    let list: Vec<crate::deploy::build_cache::AffinityCandidate> = candidates
        .iter()
        .filter(|c| pool.admits(c) && group.buildable_on(c) && c.free())
        .map(|c| crate::deploy::build_cache::AffinityCandidate {
            id: c.id,
            ready: c.ready,
            build_server: c.build_server,
            running_builds: c.running,
        })
        .collect();
    crate::deploy::build_cache::prefer_affinity(
        &list,
        last,
        None,
        pool.app_server,
        pool.require_build_server,
    )
}

/// The servers that may take `group` whatever their load: the chosen
/// server alone when it builds the group (none while it is not ready),
/// else every ready server of the pool that can build it (what
/// [`free_slots`] counts). Two waiting builds compete only when these
/// overlap: a busy server of one org never holds up a build that only
/// another org's idle server may take.
#[must_use]
pub fn eligible_servers(
    candidates: &[BuildCandidate],
    group: &PlatformGroup,
    chosen: Option<uuid::Uuid>,
    pool: Pool,
) -> Vec<uuid::Uuid> {
    if let Some(id) = chosen
        && let Some(c) = candidates.iter().find(|c| c.id == id)
        && (group.buildable_on(c) || (c.platform.is_none() && group.native))
    {
        return if c.ready { vec![c.id] } else { Vec::new() };
    }
    candidates
        .iter()
        .filter(|c| c.ready && pool.admits(c) && group.buildable_on(c))
        .map(|c| c.id)
        .collect()
}

/// Splits inferred target platforms (no `build.platforms`: the platforms
/// of the servers a resource deploys to) into those some server may build
/// now and those none may. `native_only` (Railpack): a platform counts
/// only when a server builds it natively. Explicit platforms are never
/// split: they fail with the placement's error instead.
#[must_use]
pub fn buildable_platforms(
    platforms: &[String],
    candidates: &[BuildCandidate],
    chosen: Option<uuid::Uuid>,
    pool: Pool,
    native_only: bool,
) -> (Vec<String>, Vec<String>) {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for p in platforms {
        let one = std::slice::from_ref(p);
        let ok = plan_groups(one, candidates, chosen, pool)
            .first()
            .is_some_and(|g| {
                (g.native || !native_only)
                    && matches!(
                        place(candidates, g, chosen, pool, false),
                        Ok(Placement::Build { .. })
                    )
            });
        if ok {
            kept.push(p.clone());
        } else {
            dropped.push(p.clone());
        }
    }
    (kept, dropped)
}

/// The candidates as a waiting group may claim them: each server's slots
/// held for the older builds that wait and may use it (`ahead`, per
/// server), so [`place`] with capacity respected only picks a server with
/// more free slots than older waiters for that very server. First come,
/// first served per server: an older build waiting for a full server never
/// holds up a free one it cannot use.
#[must_use]
pub fn reserve_for_waiters(
    candidates: &[BuildCandidate],
    ahead: &[(uuid::Uuid, u32)],
) -> Vec<BuildCandidate> {
    candidates
        .iter()
        .map(|c| {
            let held = ahead
                .iter()
                .filter(|(id, _)| *id == c.id)
                .map(|(_, n)| *n)
                .sum::<u32>();
            BuildCandidate {
                running: c.running.saturating_add(held),
                ..c.clone()
            }
        })
        .collect()
}

/// Whether a waiting group may take a free slot now: first come, first
/// served per server: only when more slots are free among its servers
/// than older builds wait that may use one of the same servers
/// ([`eligible_servers`]).
#[must_use]
pub const fn may_claim(free_slots: u32, older_waiting: u32) -> bool {
    free_slots > older_waiting
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(n)
    }

    fn cand(n: u128, platform: &str, build_server: bool) -> BuildCandidate {
        BuildCandidate {
            id: id(n),
            ready: true,
            build_server,
            platform: server_platform(platform).map(str::to_owned),
            emulates: Vec::new(),
            running: 0,
            limit: 2,
        }
    }

    fn pl(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    const DOCKER: Pool = Pool {
        app_server: Some(uuid::Uuid::from_u128(1)),
        require_build_server: false,
    };

    #[test]
    fn auto_concurrency_is_half_the_cores_between_1_and_8() {
        assert_eq!(auto_build_concurrency(None), 1);
        assert_eq!(auto_build_concurrency(Some(0)), 1);
        assert_eq!(auto_build_concurrency(Some(1)), 1);
        assert_eq!(auto_build_concurrency(Some(2)), 1);
        assert_eq!(auto_build_concurrency(Some(4)), 2);
        assert_eq!(auto_build_concurrency(Some(8)), 4);
        assert_eq!(auto_build_concurrency(Some(16)), 8);
        assert_eq!(auto_build_concurrency(Some(96)), 8);
    }

    #[test]
    fn server_arches_map_to_platforms() {
        assert_eq!(server_platform("x86_64"), Some("linux/amd64"));
        assert_eq!(server_platform("aarch64"), Some("linux/arm64"));
        assert_eq!(server_platform("powerpc64"), Some("linux/ppc64le"));
        assert_eq!(server_platform("i686"), Some("linux/386"));
        assert_eq!(server_platform(""), None);
        assert_eq!(server_platform("mips"), None);
        for p in crate::deploy::build::PLATFORMS {
            assert_eq!(native_hosts(p)[0], *p);
        }
    }

    #[test]
    fn targets_default_to_the_deploy_servers_arch() {
        assert_eq!(target_platforms(&[], &["aarch64"]), pl(&["linux/arm64"]));
        assert_eq!(
            target_platforms(&[], &["x86_64", "aarch64", "x86_64"]),
            pl(&["linux/amd64", "linux/arm64"])
        );
        // Explicit wins; unknown arches keep the build server's own.
        assert_eq!(
            target_platforms(&pl(&["linux/386"]), &["aarch64"]),
            pl(&["linux/386"])
        );
        assert!(target_platforms(&[], &["x86_64", "mips"]).is_empty());
        assert!(target_platforms(&[], &[]).is_empty());
    }

    #[test]
    fn platforms_group_by_native_server() {
        let c = vec![
            cand(1, "x86_64", false),
            cand(2, "aarch64", true),
            cand(3, "x86_64", true),
        ];
        let g = plan_groups(
            &pl(&["linux/amd64", "linux/arm64", "linux/386", "linux/arm/v7"]),
            &c,
            None,
            DOCKER,
        );
        assert_eq!(
            g,
            vec![
                PlatformGroup {
                    key: "linux/amd64".into(),
                    platforms: pl(&["linux/amd64", "linux/386"]),
                    native: true
                },
                PlatformGroup {
                    key: "linux/arm64".into(),
                    platforms: pl(&["linux/arm64", "linux/arm/v7"]),
                    native: true
                },
            ]
        );
        // A 386 server of its own takes 386.
        let mut c2 = c.clone();
        c2.push(cand(4, "i686", true));
        let g = plan_groups(&pl(&["linux/amd64", "linux/386"]), &c2, None, DOCKER);
        assert_eq!(g.len(), 2);
        assert_eq!(g[1].key, "linux/386");
        // No native server: emulated, a group per platform.
        let g = plan_groups(&pl(&["linux/s390x"]), &c, None, DOCKER);
        assert_eq!(
            g,
            vec![PlatformGroup {
                key: "linux/s390x".into(),
                platforms: pl(&["linux/s390x"]),
                native: false
            }]
        );
        // No platforms: one group, the build server's own.
        assert_eq!(
            plan_groups(&[], &c, None, DOCKER),
            vec![PlatformGroup::own()]
        );
    }

    #[test]
    fn grouping_ignores_servers_outside_the_pool() {
        // An arm64 app server of another resource never builds here.
        let c = vec![cand(1, "x86_64", false), cand(9, "aarch64", false)];
        let g = plan_groups(&pl(&["linux/arm64"]), &c, None, DOCKER);
        assert!(!g[0].native);
        // Kubernetes mode: any ready server may.
        let k8s = Pool {
            app_server: None,
            require_build_server: false,
        };
        let g = plan_groups(&pl(&["linux/arm64"]), &c, None, k8s);
        assert!(g[0].native);
        // Offline servers do not count.
        let mut off = c[1].clone();
        off.ready = false;
        let g = plan_groups(&pl(&["linux/arm64"]), &[c[0].clone(), off], None, k8s);
        assert!(!g[0].native);
    }

    #[test]
    fn the_chosen_server_takes_its_own_platforms() {
        let c = vec![
            cand(1, "x86_64", false),
            cand(2, "aarch64", true),
            cand(3, "x86_64", true),
            cand(4, "i686", true),
        ];
        // Chosen amd64 server: 386 builds there too, not on the 386 server.
        let g = plan_groups(&pl(&["linux/amd64", "linux/386"]), &c, Some(id(3)), DOCKER);
        assert_eq!(g.len(), 1);
        let p = place(&c, &g[0], Some(id(3)), DOCKER, true).unwrap();
        assert_eq!(
            p,
            Placement::Build {
                server: id(3),
                emulated: false
            }
        );
        // Its arm64 platform is placed automatically.
        let g = plan_groups(&pl(&["linux/arm64"]), &c, Some(id(3)), DOCKER);
        assert_eq!(
            place(&c, &g[0], Some(id(3)), DOCKER, true).unwrap(),
            Placement::Build {
                server: id(2),
                emulated: false
            }
        );
        // An offline chosen server that builds the group fails as before.
        let mut off = c.clone();
        off[2].ready = false;
        let g = plan_groups(&pl(&["linux/amd64"]), &off, Some(id(3)), DOCKER);
        assert_eq!(
            place(&off, &g[0], Some(id(3)), DOCKER, true),
            Err(PlacementError::Builder(BuilderError::ChosenUnavailable))
        );
        // An unknown chosen server too.
        assert_eq!(
            place(&c, &g[0], Some(id(77)), DOCKER, true),
            Err(PlacementError::Builder(BuilderError::ChosenUnavailable))
        );
    }

    #[test]
    fn per_arch_pick_prefers_build_servers_then_the_app_server() {
        let c = vec![
            cand(1, "aarch64", false),
            cand(2, "x86_64", true),
            cand(3, "x86_64", true),
        ];
        let amd = PlatformGroup {
            key: "linux/amd64".into(),
            platforms: pl(&["linux/amd64"]),
            native: true,
        };
        let mut busy = c.clone();
        busy[1].running = 1;
        assert_eq!(
            place(&busy, &amd, None, DOCKER, true).unwrap(),
            Placement::Build {
                server: id(3),
                emulated: false
            }
        );
        // arm64: no arm64 build server, the app server builds.
        let arm = PlatformGroup {
            key: "linux/arm64".into(),
            platforms: pl(&["linux/arm64"]),
            native: true,
        };
        assert_eq!(
            place(&c, &arm, None, DOCKER, true).unwrap(),
            Placement::Build {
                server: id(1),
                emulated: false
            }
        );
        // ... unless the environment requires a build server.
        let req = Pool {
            require_build_server: true,
            ..DOCKER
        };
        assert_eq!(
            place(&c, &arm, None, req, true),
            Err(PlacementError::NoBuilderForPlatform {
                platforms: "linux/arm64".into()
            })
        );
    }

    #[test]
    fn emulation_is_the_fallback_and_says_so() {
        let mut c = vec![cand(1, "x86_64", false), cand(2, "x86_64", true)];
        let s390 = PlatformGroup {
            key: "linux/s390x".into(),
            platforms: pl(&["linux/s390x"]),
            native: false,
        };
        assert_eq!(
            place(&c, &s390, None, DOCKER, true),
            Err(PlacementError::NoBuilderForPlatform {
                platforms: "linux/s390x".into()
            })
        );
        assert_eq!(
            PlacementError::NoBuilderForPlatform {
                platforms: String::new()
            }
            .code(),
            "no_builder_for_platform"
        );
        c[1].emulates = pl(&["linux/s390x", "linux/arm64"]);
        assert_eq!(
            place(&c, &s390, None, DOCKER, true).unwrap(),
            Placement::Build {
                server: id(2),
                emulated: true
            }
        );
    }

    #[test]
    fn capacity_makes_builds_wait_not_fall_back() {
        let mut c = vec![
            cand(1, "x86_64", false),
            cand(2, "x86_64", true),
            cand(3, "aarch64", true),
        ];
        c[1].running = 2;
        c[1].limit = 2;
        let amd = PlatformGroup {
            key: "linux/amd64".into(),
            platforms: pl(&["linux/amd64"]),
            native: true,
        };
        // The build server is full: the app server takes it.
        assert_eq!(
            place(&c, &amd, None, DOCKER, true).unwrap(),
            Placement::Build {
                server: id(1),
                emulated: false
            }
        );
        // Everything full: wait (never the arm64 server by emulation).
        c[0].running = 1;
        c[0].limit = 1;
        c[2].emulates = pl(&["linux/amd64"]);
        assert_eq!(
            place(&c, &amd, None, DOCKER, true).unwrap(),
            Placement::Wait
        );
        // Without capacity (choosing where to resolve Git) it still picks.
        assert!(matches!(
            place(&c, &amd, None, DOCKER, false).unwrap(),
            Placement::Build { .. }
        ));
        // A full chosen server waits too.
        assert_eq!(
            place(&c, &amd, Some(id(2)), DOCKER, true).unwrap(),
            Placement::Wait
        );
    }

    #[test]
    fn no_server_at_all_keeps_the_n54_codes() {
        let mut c = vec![cand(1, "x86_64", false)];
        c[0].ready = false;
        let own = PlatformGroup::own();
        assert_eq!(
            place(&c, &own, None, DOCKER, true).unwrap_err().code(),
            "no_build_server"
        );
        let req = Pool {
            require_build_server: true,
            ..DOCKER
        };
        assert_eq!(
            place(&c, &own, None, req, true),
            Err(PlacementError::Builder(BuilderError::BuildServerRequired))
        );
        // A chosen non-build server when one is required.
        c[0].ready = true;
        assert_eq!(
            place(&c, &own, Some(id(1)), req, true),
            Err(PlacementError::Builder(BuilderError::ChosenNotBuildServer))
        );
    }

    #[test]
    fn railpack_needs_one_native_platform_per_group() {
        let g = |key: &str, ps: &[&str], native: bool| PlatformGroup {
            key: key.into(),
            platforms: pl(ps),
            native,
        };
        assert!(check_railpack(&[PlatformGroup::own()]).is_ok());
        assert!(check_railpack(&[g("linux/amd64", &["linux/386"], true)]).is_ok());
        assert!(
            check_railpack(&[
                g("linux/amd64", &["linux/amd64"], true),
                g("linux/arm64", &["linux/arm64"], true)
            ])
            .is_ok()
        );
        let e = check_railpack(&[
            g("linux/amd64", &["linux/amd64", "linux/386"], true),
            g("linux/arm64", &["linux/arm64"], true),
        ])
        .unwrap_err();
        assert_eq!(e.code(), "railpack_single_platform");
        assert!(e.to_string().contains("linux/386"), "{e}");
        assert!(
            check_railpack(&[
                g("linux/amd64", &["linux/amd64"], true),
                g("linux/s390x", &["linux/s390x"], false)
            ])
            .is_err()
        );
    }

    #[test]
    fn group_labels_and_tag_suffixes() {
        let g = PlatformGroup {
            key: "linux/arm/v7".into(),
            platforms: pl(&["linux/arm/v7"]),
            native: true,
        };
        assert_eq!(g.tag_suffix(), "linux-arm-v7");
        assert_eq!(PlatformGroup::own().tag_suffix(), "own");
        assert_eq!(g.label(), "linux/arm/v7");
    }

    #[test]
    fn free_slots_count_only_servers_that_may_build_the_group() {
        let mut c = vec![
            cand(1, "x86_64", false),
            cand(2, "x86_64", true),
            cand(3, "aarch64", true),
            cand(4, "x86_64", false),
        ];
        c[1].running = 1;
        let amd = PlatformGroup {
            key: "linux/amd64".into(),
            platforms: pl(&["linux/amd64"]),
            native: true,
        };
        // App server 1 (2 free) + build server 2 (1 free); not 3 or 4.
        assert_eq!(free_slots(&c, &amd, None, DOCKER), 3);
        assert_eq!(free_slots(&c, &amd, Some(id(2)), DOCKER), 1);
        c[1].ready = false;
        assert_eq!(free_slots(&c, &amd, Some(id(2)), DOCKER), 0);
    }

    #[test]
    fn eligible_servers_are_the_pool_that_builds_the_group() {
        let mut c = vec![
            cand(1, "x86_64", true),
            cand(2, "x86_64", true),
            cand(3, "aarch64", true),
        ];
        let amd = PlatformGroup {
            key: "linux/amd64".into(),
            platforms: pl(&["linux/amd64"]),
            native: true,
        };
        c[0].running = c[0].limit;
        // Busy or not, both amd64 build servers may take it; not arm64.
        assert_eq!(eligible_servers(&c, &amd, None, DOCKER), [id(1), id(2)]);
        assert_eq!(eligible_servers(&c, &amd, Some(id(2)), DOCKER), [id(2)]);
        // A server of another org (not ready for this org) is never one.
        c[1].ready = false;
        assert_eq!(eligible_servers(&c, &amd, None, DOCKER), [id(1)]);
        assert!(eligible_servers(&c, &amd, Some(id(2)), DOCKER).is_empty());
    }

    #[test]
    fn inferred_platforms_keep_what_some_server_builds() {
        let mut c = vec![cand(1, "x86_64", true)];
        let all = pl(&["linux/amd64", "linux/arm64"]);
        // No arm64 server and no emulation: arm64 is dropped.
        let (kept, dropped) = buildable_platforms(&all, &c, None, DOCKER, false);
        assert_eq!(
            (kept, dropped),
            (pl(&["linux/amd64"]), pl(&["linux/arm64"]))
        );
        // With QEMU it builds by emulation, unless only native counts.
        c[0].emulates = vec!["linux/arm64".into()];
        let (kept, _) = buildable_platforms(&all, &c, None, DOCKER, false);
        assert_eq!(kept, all);
        let (kept, dropped) = buildable_platforms(&all, &c, None, DOCKER, true);
        assert_eq!(
            (kept, dropped),
            (pl(&["linux/amd64"]), pl(&["linux/arm64"]))
        );
    }

    #[test]
    fn older_waiters_hold_only_the_servers_they_may_use() {
        // BS1 (id 1) full, BS2 (id 2) free; an older build waits pinned to
        // BS1 only. A build that may use both takes BS2 at once.
        let mut c = vec![cand(1, "x86_64", true), cand(2, "x86_64", true)];
        c[0].limit = 1;
        c[0].running = 1;
        c[1].limit = 1;
        let amd = PlatformGroup {
            key: "linux/amd64".into(),
            platforms: pl(&["linux/amd64"]),
            native: true,
        };
        let pool = Pool {
            app_server: None,
            require_build_server: true,
        };
        let r = reserve_for_waiters(&c, &[(id(1), 1), (id(2), 0)]);
        assert_eq!(
            place(&r, &amd, None, pool, true).unwrap(),
            Placement::Build {
                server: id(2),
                emulated: false
            }
        );
        // An older waiter that may use BS2 too keeps BS2 for itself.
        let r = reserve_for_waiters(&c, &[(id(1), 1), (id(2), 1)]);
        assert_eq!(place(&r, &amd, None, pool, true).unwrap(), Placement::Wait);
    }

    #[test]
    fn claims_are_first_come_first_served() {
        assert!(may_claim(1, 0));
        assert!(!may_claim(1, 1));
        assert!(may_claim(3, 2));
        assert!(!may_claim(0, 0));
    }

    #[test]
    fn cache_affinity_stays_within_the_group() {
        let k8s = Pool {
            app_server: None,
            require_build_server: false,
        };
        let amd = PlatformGroup {
            key: "linux/amd64".into(),
            platforms: pl(&["linux/amd64"]),
            native: true,
        };
        let mut a = cand(10, "x86_64", true);
        let b = cand(11, "x86_64", true);
        let arm = cand(12, "aarch64", true);
        let list = vec![a.clone(), b.clone(), arm.clone()];
        // The server with the cache, when it builds the group.
        assert_eq!(
            prefer_cached(&list, &amd, None, k8s, Some(b.id)),
            Some(b.id)
        );
        // Never a server of another architecture.
        assert_eq!(prefer_cached(&list, &amd, None, k8s, Some(arm.id)), None);
        // A chosen build server wins; no cache, no preference.
        assert_eq!(
            prefer_cached(&list, &amd, Some(a.id), k8s, Some(b.id)),
            None
        );
        assert_eq!(prefer_cached(&list, &amd, None, k8s, None), None);
        // Full: not preferred (capacity first).
        let mut full = b.clone();
        full.running = full.limit;
        assert_eq!(
            prefer_cached(&[a.clone(), full.clone()], &amd, None, k8s, Some(full.id)),
            None
        );
        // Two builds busier than the least busy alternative: not preferred.
        a.running = 0;
        let mut busy = b;
        busy.limit = 8;
        busy.running = 2;
        assert_eq!(
            prefer_cached(&[a, busy.clone()], &amd, None, k8s, Some(busy.id)),
            None
        );
    }
}
