//! The shared build cache of a build (decision n87): which backend, which
//! refs or directories to import and export, the registry scopes the push
//! token needs, what the build did with it, and the per-resource cap.
//!
//! ```text
//!  plan     backend (spec, registry kind, untrusted, agent capability)
//!           ├─ local     <resource>/<branch key>[-<arch>]; fallback: the
//!           │            default branch's directory (agent checks it exists)
//!           └─ registry  export <image repo>/cache:<branch>-<arch>; import it
//!                        and the default branch's when Kubeify recorded them
//!  record   entries upserted from the agent's report; over `cache_mb` the
//!           least recently used are evicted (registry tags go at the next
//!           registry garbage collection)
//! ```
//!
//! A build server picked per architecture gets its own plan (one key per
//! arch), so a build split by architecture caches each part separately.

use kubeify_core::ServerId;
use kubeify_core::deploy::build_cache::{self as bc, CacheBackend, Resolved};
use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_db::build_insights as idb;
use kubeify_db::deploy::Resource;
use kubeify_db::servers as servers_db;
use kubeify_proto::agent::v1 as pb;

use super::registry::{Access, Target};
use crate::state::AppState;

/// The cache of one image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageCache {
    /// Compose service ("" for single-image builds).
    pub component: String,
    /// Registry refs to import, in order.
    pub imports: Vec<String>,
    /// Registry ref to export to ("" for local caches).
    pub export: String,
    /// Registry: the cache repository and tag.
    pub repository: String,
    pub tag: String,
}

/// The cache of a build.
#[derive(Debug, Clone, Default)]
pub struct CachePlan {
    /// `None`: no cache (`cache_mb` 0).
    pub backend: Option<Resolved>,
    pub git_ref: String,
    pub branch_key: String,
    pub arch: String,
    pub untrusted: bool,
    /// Local: `<resource>/<directory>`, and the default branch's.
    pub local_key: String,
    pub fallback_key: String,
    /// Per image, in the order of the build's images.
    pub images: Vec<ImageCache>,
    /// The push registry (`managed` / `external`) and its address.
    pub registry_kind: String,
    pub registry: String,
    /// Lines for the deployment log.
    pub notes: Vec<String>,
}

impl CachePlan {
    /// The backend as stored on the build (`none`, `local`, `registry`).
    #[must_use]
    pub fn backend_str(&self) -> &'static str {
        self.backend.map_or("none", Resolved::as_str)
    }

    /// Extra scopes the managed registry's push token needs: pull and push
    /// on each image's cache repository.
    #[must_use]
    pub fn token_access(&self) -> Vec<Access> {
        if self.backend != Some(Resolved::Registry) || self.registry_kind != "managed" {
            return Vec::new();
        }
        let mut repos: Vec<&str> = self.images.iter().map(|i| i.repository.as_str()).collect();
        repos.sort_unstable();
        repos.dedup();
        repos
            .into_iter()
            .filter(|r| !r.is_empty())
            .map(|r| Access {
                repository: r.to_owned(),
                actions: vec!["pull", "push"],
            })
            .collect()
    }

    /// `BuildImage.cache_key` (local caches only).
    #[must_use]
    pub fn cache_key(&self) -> String {
        if self.backend == Some(Resolved::Local) {
            self.local_key.clone()
        } else {
            String::new()
        }
    }

    /// The registry refs of an image (empty for local caches).
    #[must_use]
    pub fn refs_for(&self, component: &str) -> (Vec<String>, String) {
        self.images
            .iter()
            .find(|i| i.component == component)
            .map(|i| (i.imports.clone(), i.export.clone()))
            .unwrap_or_default()
    }

    /// Puts this plan's cache into one build command (a group's copy when
    /// the build is split by architecture, n86): the images' registry refs
    /// and the local directory keys.
    pub fn apply(&self, cmd: &mut pb::BuildImage) {
        for img in &mut cmd.images {
            let (imports, export) = self.refs_for(&img.component);
            img.cache_imports = imports;
            img.cache_export = export;
        }
        cmd.cache_key = self.cache_key();
        cmd.cache_fallback_key = if cmd.cache_key.is_empty() {
            String::new()
        } else {
            self.fallback_key.clone()
        };
    }
}

/// What every architecture's cache plan of one build shares (the input of
/// [`plan`] that does not depend on the build server).
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// The Git ref built (its branch key and default-branch fallback).
    pub git_ref: String,
    pub untrusted: bool,
    /// Refs whose caches a new `git_ref` imports before the default
    /// branch's (read only; an upload from `kubeify build` names the
    /// resource's own branch, n88).
    pub fallback_refs: Vec<String>,
    /// `(component, image repository)` of each image, in build order.
    pub images: Vec<(String, String)>,
}

/// The backend a build of `spec` would use before any build server is
/// known (an outdated agent may still downgrade it to local, see [`plan`]).
#[must_use]
pub fn expected_backend(spec: &ResourceSpec, untrusted: bool, target: &Target) -> Option<Resolved> {
    bc::resolve_backend(
        spec.build.cache_backend,
        spec.build.cache_mb,
        target.kind == "managed",
        untrusted,
    )
}

/// The extra scopes the managed registry's push token needs for the
/// registry cache of every image, whichever build servers the build lands
/// on (a superset of each architecture's [`CachePlan::token_access`]: the
/// cache repository does not depend on the architecture).
#[must_use]
pub fn token_access_for(
    spec: &ResourceSpec,
    untrusted: bool,
    target: &Target,
    images: &[(String, String)],
) -> Vec<Access> {
    if target.kind != "managed"
        || expected_backend(spec, untrusted, target) != Some(Resolved::Registry)
    {
        return Vec::new();
    }
    let mut repos: Vec<String> = images
        .iter()
        .map(|(_, r)| bc::cache_repository(r, true))
        .collect();
    repos.sort_unstable();
    repos.dedup();
    repos
        .into_iter()
        .map(|repository| Access {
            repository,
            actions: vec!["pull", "push"],
        })
        .collect()
}

/// The repository's default branch when Kubeify knows it (GitHub App
/// sources).
async fn default_branch(state: &AppState, spec: &ResourceSpec) -> Option<String> {
    let g = spec.source.as_ref().and_then(Source::github)?;
    kubeify_db::github::repository_by_name(&state.pool, g.installation_id, &g.repository)
        .await
        .ok()
        .flatten()
        .map(|r| r.default_branch)
}

/// Whether the org pushes to the managed registry (no external registry
/// configured).
async fn managed_registry(state: &AppState, resource: &Resource) -> bool {
    !matches!(
        kubeify_db::builds::org_registry(&state.pool, resource.org_id).await,
        Ok(Some(r)) if r.mode == "external"
    )
}

/// The cache of a build of `resource` on `builder` (`req`: the ref, trust
/// and images of the build; `platforms` the target platforms of this
/// build server's part, empty = the builder's own).
pub async fn plan(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    req: &Request,
    platforms: &[String],
    builder: &servers_db::Server,
    target: &Target,
) -> Result<CachePlan, kubeify_db::DbError> {
    let git_ref = req.git_ref.as_str();
    let untrusted = req.untrusted;
    let components = req.images.as_slice();
    let managed = target.kind == "managed";
    let mut backend = bc::resolve_backend(
        spec.build.cache_backend,
        spec.build.cache_mb,
        managed,
        untrusted,
    );
    let mut notes = Vec::new();
    if untrusted
        && spec.build.cache_mb > 0
        && (spec.build.cache_backend == CacheBackend::Registry
            || (managed && spec.build.cache_backend == CacheBackend::Auto))
    {
        notes.push("[cache] untrusted code: the shared build cache is neither read nor written; the build uses its own local cache".to_owned());
    }
    if backend == Some(Resolved::Registry)
        && !servers_db::with_capability(&state.pool, bc::CAPABILITY)
            .await?
            .contains(&builder.id)
    {
        notes.push(format!(
            "[cache] the agent on {} is too old for the shared build cache; using its local cache (update the agent to share it)",
            builder.name
        ));
        backend = Some(Resolved::Local);
    }
    let arch = bc::arch_key(platforms, &builder.arch);
    let branch_key = bc::branch_key(git_ref, untrusted);
    let mut out = CachePlan {
        backend,
        git_ref: git_ref.to_owned(),
        branch_key: branch_key.clone(),
        arch: arch.clone(),
        untrusted,
        registry_kind: target.kind.to_owned(),
        registry: target.address.clone(),
        notes,
        ..CachePlan::default()
    };
    let Some(backend) = backend else {
        return Ok(out);
    };
    let live = idb::live_entries(&state.pool, resource.id.as_uuid()).await?;
    // A new branch starts from the default branch's cache; untrusted code
    // never reads a trusted build's.
    let fallbacks: Vec<String> = if untrusted {
        Vec::new()
    } else {
        let mut list: Vec<String> = req
            .fallback_refs
            .iter()
            .map(|r| bc::normalize_branch(r).to_owned())
            .collect();
        for b in bc::fallback_branches(default_branch(state, spec).await.as_deref()) {
            if !list.contains(&b) {
                list.push(b);
            }
        }
        list.retain(|b| b != bc::normalize_branch(git_ref));
        list
    };
    let fallback_entry = |e: &&idb::CacheEntry| {
        !e.untrusted
            && e.arch == arch
            && fallbacks
                .iter()
                .any(|b| b == bc::normalize_branch(&e.branch))
    };
    // The fallback branch's ref as configured (`main` or `refs/heads/main`).
    let fallback_order = |e: &idb::CacheEntry| {
        fallbacks
            .iter()
            .position(|b| b == bc::normalize_branch(&e.branch))
            .unwrap_or(usize::MAX)
    };
    let res = resource.id.as_uuid().simple().to_string();
    match backend {
        Resolved::Local => {
            out.local_key = format!(
                "{res}/{}",
                bc::local_dir_key(&branch_key, &arch, &builder.arch)
            );
            let mut cands: Vec<&idb::CacheEntry> = live
                .iter()
                .filter(|e| e.backend == "local")
                .filter(fallback_entry)
                .collect();
            // This server's own copy first, then the configured order.
            cands.sort_by_key(|e| (e.server_id != Some(builder.id.as_uuid()), fallback_order(e)));
            let fb_ref = cands
                .first()
                .map(|e| e.branch.clone())
                .or_else(|| fallbacks.first().cloned());
            if let Some(b) = fb_ref {
                out.fallback_key = format!(
                    "{res}/{}",
                    bc::local_dir_key(&bc::branch_key(&b, false), &arch, &builder.arch)
                );
            }
            out.images = components
                .iter()
                .map(|(c, _)| ImageCache {
                    component: c.clone(),
                    ..ImageCache::default()
                })
                .collect();
        }
        Resolved::Registry => {
            let tag = bc::cache_tag(&branch_key, &arch, managed);
            for (component, repo) in components {
                let repository = bc::cache_repository(repo, managed);
                let export = format!("{}/{repository}:{tag}", target.address);
                let mine = |e: &&idb::CacheEntry| {
                    e.backend == "registry"
                        && e.registry == target.address
                        && e.component == *component
                        && e.repository == repository
                };
                let mut imports = Vec::new();
                if live.iter().filter(mine).any(|e| e.location == export) {
                    imports.push(export.clone());
                }
                let mut fb: Vec<&idb::CacheEntry> =
                    live.iter().filter(mine).filter(fallback_entry).collect();
                fb.sort_by_key(|e| fallback_order(e));
                if let Some(e) = fb.first()
                    && e.location != export
                {
                    imports.push(e.location.clone());
                }
                out.images.push(ImageCache {
                    component: component.clone(),
                    imports,
                    export,
                    repository,
                    tag: tag.clone(),
                });
            }
        }
    }
    Ok(out)
}

/// Records what a build did with its cache, then applies the resource's
/// cap (`cache_mb`): least recently used entries are evicted, never one
/// this build used. Errors are logged, never fail the deployment.
pub async fn record(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    plan: &CachePlan,
    builder: ServerId,
    result: &pb::BuildImageResult,
) -> Vec<String> {
    match record_inner(state, resource, spec, plan, builder, result).await {
        Ok(lines) => lines,
        Err(e) => {
            tracing::warn!(error = %e, resource = %resource.id, "cannot record the build cache");
            Vec::new()
        }
    }
}

async fn record_inner(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    plan: &CachePlan,
    builder: ServerId,
    result: &pb::BuildImageResult,
) -> Result<Vec<String>, kubeify_db::DbError> {
    let Some(backend) = plan.backend else {
        return Ok(Vec::new());
    };
    let mut lines = Vec::new();
    let mut used = Vec::new();
    for img in &plan.images {
        let report = result.cache.iter().find(|c| c.component == img.component);
        // Agents of earlier releases report nothing: their local export
        // always ran.
        let (hit, exported, size) = match report {
            Some(c) => (c.imported, c.exported, c.size_bytes),
            None if backend == Resolved::Local && result.cache.is_empty() => (false, true, 0),
            None => continue,
        };
        let (mut cached, mut total) = (0_i64, 0_i64);
        for s in result.steps.iter().filter(|s| s.component == img.component) {
            if !bc::is_internal_step(&s.name) {
                total += 1;
                cached += i64::from(s.cached);
            }
        }
        let local_dir = plan
            .local_key
            .split_once('/')
            .map_or(plan.local_key.as_str(), |(_, d)| d);
        let (server_id, location) = match backend {
            Resolved::Local => (Some(builder.as_uuid()), local_dir.to_owned()),
            Resolved::Registry => (None, img.export.clone()),
        };
        let id = idb::record_cache_use(
            &state.pool,
            &idb::CacheUse {
                org_id: resource.org_id.as_uuid(),
                resource_id: resource.id.as_uuid(),
                component: &img.component,
                branch: &plan.git_ref,
                branch_key: &plan.branch_key,
                arch: &plan.arch,
                backend: backend.as_str(),
                server_id,
                location: &location,
                registry: if backend == Resolved::Registry {
                    &plan.registry
                } else {
                    ""
                },
                registry_kind: if backend == Resolved::Registry {
                    &plan.registry_kind
                } else {
                    ""
                },
                repository: &img.repository,
                tag: &img.tag,
                untrusted: plan.untrusted,
                size_bytes: i64::try_from(size).unwrap_or(i64::MAX),
                hit,
                cached_steps: cached,
                total_steps: total,
                exported,
            },
        )
        .await?;
        used.extend(id);
    }
    // The cap.
    let max = u64::from(spec.build.cache_mb) * 1024 * 1024;
    let live = idb::live_entries(&state.pool, resource.id.as_uuid()).await?;
    let scope: Vec<&idb::CacheEntry> = live
        .iter()
        .filter(|e| e.backend == backend.as_str())
        .filter(|e| match backend {
            Resolved::Local => e.server_id == Some(builder.as_uuid()),
            Resolved::Registry => e.registry == plan.registry,
        })
        .collect();
    let sized: Vec<bc::Sized<uuid::Uuid>> = scope
        .iter()
        .map(|e| bc::Sized {
            key: e.id,
            size: u64::try_from(e.size_bytes).unwrap_or(0),
            last_used: e.last_used_at.unix_timestamp(),
            current: used.contains(&e.id),
        })
        .collect();
    let evict = bc::evict_plan(&sized, max);
    if !evict.is_empty() {
        match backend {
            // The agent already removed those directories (same order).
            Resolved::Local => {
                idb::delete_entries(&state.pool, &evict).await?;
            }
            Resolved::Registry => {
                idb::evict(&state.pool, &evict).await?;
                lines.push(format!(
                    "[cache] {} older cache entr{} over the {} MiB cap evicted (removed at the next registry garbage collection)",
                    evict.len(),
                    if evict.len() == 1 { "y" } else { "ies" },
                    spec.build.cache_mb
                ));
            }
        }
    }
    Ok(lines)
}

/// Cache affinity for the local backend: the server holding this
/// resource's most recently used local cache, when it is ready and
/// [`kubeify_core::deploy::build::pick_builder`] could have picked it (see
/// [`bc::prefer_affinity`]). `arch`: only caches of that architecture
/// (`None`: any).
#[allow(clippy::too_many_arguments)]
pub async fn affinity(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    untrusted: bool,
    candidates: &[kubeify_core::deploy::build::BuilderCandidate],
    app_server: Option<uuid::Uuid>,
    require_build_server: bool,
    arch: Option<&str>,
) -> Option<ServerId> {
    if spec.build.server_id.is_some() {
        return None;
    }
    let last = last_local_builder(state, resource, spec, untrusted, arch).await?;
    let list: Vec<bc::AffinityCandidate> = candidates
        .iter()
        .map(|c| bc::AffinityCandidate {
            id: c.id,
            ready: c.ready,
            build_server: c.build_server,
            running_builds: c.running_builds,
        })
        .collect();
    bc::prefer_affinity(&list, Some(last), None, app_server, require_build_server)
        .map(ServerId::from_uuid)
}

/// The server holding this resource's most recently used local cache of
/// `arch` (`None`: any architecture) when the build would use the local
/// backend; `None` otherwise. Per-architecture placement (n86) applies it
/// with [`kubeify_core::deploy::multiarch::prefer_cached`].
pub async fn last_local_builder(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    untrusted: bool,
    arch: Option<&str>,
) -> Option<uuid::Uuid> {
    let managed = managed_registry(state, resource).await;
    if bc::resolve_backend(
        spec.build.cache_backend,
        spec.build.cache_mb,
        managed,
        untrusted,
    ) != Some(Resolved::Local)
    {
        return None;
    }
    idb::last_local_builder(&state.pool, resource.id.as_uuid(), arch)
        .await
        .ok()
        .flatten()
}
