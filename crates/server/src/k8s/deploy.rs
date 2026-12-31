//! Kubernetes-mode rollouts: what the `deploy.run` job does once the
//! release is built and its image pinned, when the resource's environment
//! is bound to a cluster.
//!
//! Every deploy still enters through `deploy::ops::start` (freeze windows,
//! allowed sources, runtime policies, quotas, approvals are unchanged).
//!
//! # Strategies (new releases: deploy, redeploy, rollback)
//!
//! - **Rolling** (default): pre-deploy hook Job → apply the new release on
//!   the workload (`<slug>`) → wait until every replica of the new template
//!   is available (readiness probes) → post-deploy hook Job → prune.
//! - **Blue-green**: the new release starts on the idle color
//!   (`<slug>-blue` / `<slug>-green`) at full size next to the serving one;
//!   once every pod is ready the Service selector (and so every
//!   IngressRoute) switches to it. The old color keeps its pods until the
//!   post-deploy hook passed — a failed hook switches back instantly (and
//!   only to a color whose pods are ready) — then is scaled to zero and
//!   kept for a later switch back.
//! - **Canary**: the new release runs as `<slug>-canary` behind its own
//!   Service; IngressRoutes split traffic by weight (Traefik weighted
//!   services) through the configured steps. Each step holds while the
//!   canary's pods stay ready without restarts and, with a threshold, while
//!   its 5xx rate (Traefik metrics, [`super::metrics`]) stays below it.
//!   After the last step the stable workload takes the new release, then
//!   the canary is removed. Rollbacks of canary resources roll (no steps).
//!
//! Any failure (hook, readiness, crash loop, deadline, error rate,
//! cancellation) re-applies the previous release — automatic rollback —
//! and the deployment fails with "the previous release keeps serving".

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use futures::future::BoxFuture;
use kubeify_core::deploy::kubernetes::{
    CanaryPhase, ErrorRateVerdict, RolloutStrategy, canary_phase, judge_error_rate,
};
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{
    DeploymentState, ResourceKind, RuntimePolicy, Stage, StageState, Trigger,
};
use kubeify_core::routing::HttpRoute;
use kubeify_core::{DeploymentId, EnvironmentId, Error as CoreError};
use kubeify_db::deploy::{self as ddb, Deployment, Resource};
use kubeify_db::deploy_controls as dc;
use kubeify_db::queue::{JobContext, JobError};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::access::EnvironmentTarget;
use super::apply::{self, Progress};
use super::labels as l;
use super::lock;
use super::overrides::{self, OverridePatch};
use super::render::{
    self, Cron, EnvironmentInput, Kind, NamespaceQuota, Object, PullAuth, Release, ResourceInput,
    SharedVolume, Tls, Track,
};
use crate::deploy::job::{End, log};
use crate::deploy::snapshot::{self, SecretBundle};
use crate::deploy::{set_stage, snapshot::spec_of};
use crate::state::AppState;

fn unavailable(msg: impl Into<String>) -> CoreError {
    CoreError::Unavailable(msg.into())
}

/// Where an environment deploys (`None`: Docker mode, or no cluster
/// access installed).
pub async fn target(
    state: &AppState,
    env: EnvironmentId,
) -> Result<Option<EnvironmentTarget>, CoreError> {
    match state.k8s.access() {
        Some(a) => a.environment_target(env).await,
        None => Ok(None),
    }
}

/// A client for a cluster.
pub async fn client(state: &AppState, cluster: Uuid) -> Result<kube::Client, CoreError> {
    // kube's rustls client uses the process-wide crypto provider (the
    // dependency graph enables two; Kubeify uses ring everywhere).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let a = state
        .k8s
        .access()
        .ok_or_else(|| unavailable("Set up access to a Kubernetes cluster."))?;
    a.client(cluster).await
}

/// One release, decrypted.
#[derive(Debug, Clone)]
pub struct LoadedRelease {
    /// The release (deployment ID whose snapshot it is).
    pub id: DeploymentId,
    /// Spec.
    pub spec: ResourceSpec,
    /// Pinned image.
    pub image: String,
    /// Secrets.
    pub bundle: SecretBundle,
    /// Override patches of the release.
    pub overrides: Vec<OverridePatch>,
}

impl LoadedRelease {
    fn release(&self) -> Release<'_> {
        Release {
            release_id: self.id.as_uuid(),
            spec: &self.spec,
            image: &self.image,
            env: &self.bundle.env,
            secret_env: &self.bundle.secret_env,
            files: &self.bundle.files,
        }
    }
}

/// The overrides stored in a snapshot (none when the snapshot has no
/// Kubernetes part).
///
/// # Errors
///
/// A snapshot whose patches cannot be read: the release must not run
/// without the patches it was approved with.
pub fn snapshot_overrides(config: &Value) -> Result<Vec<OverridePatch>, CoreError> {
    match &config["kubernetes"]["overrides"] {
        Value::Null => Ok(Vec::new()),
        v => serde_json::from_value(v.clone()).map_err(|e| {
            CoreError::Conflict(format!(
                "Check the changes to Kubernetes settings and deploy again. Kubeify couldn’t read them. Details: {e}"
            ))
        }),
    }
}

/// Loads a release from its deployment row (`image`: the pinned image).
pub async fn load_release(state: &AppState, d: &Deployment) -> Result<LoadedRelease, CoreError> {
    let spec = spec_of(&d.config)?;
    let image = d.image_digest.clone().ok_or_else(|| {
        CoreError::Conflict("This version has no exact image version set.".into())
    })?;
    let ct = d
        .secrets_ciphertext
        .as_deref()
        .ok_or_else(|| CoreError::Conflict("This version has no saved settings.".into()))?;
    let bundle = snapshot::open_bundle(&state.keyring, d.org_id, d.resource_id, ct).await?;
    Ok(LoadedRelease {
        id: d.release_id.unwrap_or(d.id),
        spec,
        image,
        bundle,
        overrides: snapshot_overrides(&d.config)?,
    })
}

/// Everything rendering needs besides the releases.
#[derive(Debug, Clone)]
pub struct Context {
    /// The resource.
    pub resource: Resource,
    /// Its kind.
    pub kind: ResourceKind,
    /// Where it runs.
    pub target: EnvironmentTarget,
    /// The resource's runtime policy (per kind).
    pub policy: RuntimePolicy,
    /// The project's runtime policy (namespace Pod Security).
    pub project_policy: RuntimePolicy,
    /// Namespace quota.
    pub quota: NamespaceQuota,
    /// Domains.
    pub routes: Vec<HttpRoute>,
    /// Named middlewares the domains use (decision n61), by key.
    pub middlewares: BTreeMap<String, kubeify_core::routing::MiddlewareConfig>,
    /// Certificates for them.
    pub tls: Vec<Tls>,
    /// Mounted volume resources.
    pub shared: Vec<SharedVolume>,
    /// Pull credentials.
    pub pull: Vec<PullAuth>,
    /// Cron jobs.
    pub crons: Vec<Cron>,
    /// PriorityClasses the namespace's pods may not use (the system ones;
    /// [`apply::high_priority_classes`] adds the cluster's own).
    pub priority_classes: Vec<String>,
    /// The project is Tailscale only (decision n94): no object may open it
    /// to the internet, a patched one included.
    pub tailscale_only: bool,
}

fn min_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl Context {
    /// [`Context::load`], boxed (a large future; see [`Run::apply`]).
    pub fn load_boxed<'a>(
        state: &'a AppState,
        resource: &'a Resource,
        target: EnvironmentTarget,
        spec: &'a ResourceSpec,
        image: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Self, CoreError>> {
        Box::pin(Self::load(state, resource, target, spec, image))
    }

    /// Loads the context of a resource deployed to `target`. `image`:
    /// the image whose pull credentials to render.
    pub async fn load(
        state: &AppState,
        resource: &Resource,
        target: EnvironmentTarget,
        spec: &ResourceSpec,
        image: Option<&str>,
    ) -> Result<Self, CoreError> {
        let kind = resource.kind()?;
        // The environment's cluster is the target (instance ceiling).
        let project_policy = crate::deploy::policy::effective(
            &state.pool,
            resource.org_id,
            resource.project_id,
            resource.environment_id,
            None,
        )
        .await?;
        let policy = crate::deploy::policy::for_kind(project_policy, Some(kind), spec);
        let env_q = dc::quota(
            &state.pool,
            resource.project_id,
            Some(resource.environment_id),
        )
        .await?;
        let proj_q = dc::quota(&state.pool, resource.project_id, None).await?;
        let pick = |f: fn(&dc::QuotaLimits) -> Option<i64>| {
            min_opt(env_q.as_ref().and_then(f), proj_q.as_ref().and_then(f))
        };
        let quota = NamespaceQuota {
            cpu_millicores: pick(|q| q.max_cpu_millicores),
            memory_mb: pick(|q| q.max_memory_mb),
            storage_mb: pick(|q| q.max_storage_mb),
        };
        // Domains of the resource itself (compose stacks do not run in
        // Kubernetes mode).
        let mut routes = Vec::new();
        let mut middlewares = BTreeMap::new();
        let list = kubeify_db::routing::list_for_resource(&state.pool, resource.id).await?;
        let ids: Vec<uuid::Uuid> = list.iter().map(|d| d.id).collect();
        let attached = kubeify_db::middlewares::attached(&state.pool, &ids).await?;
        'domains: for d in list {
            // A database's domain is never an HTTP route, and a
            // Tailscale-only one never a cluster's (decision n94).
            if d.component.is_empty() && resource.kind != "database" && !d.tailscale() {
                let mut route = crate::routing::http_route(state, &d).await?;
                // Named middlewares become Middleware objects (n61); a
                // domain whose middleware cannot be rendered is left out,
                // never served without it.
                for a in attached.iter().filter(|a| a.domain_id == d.id) {
                    let key = a.middleware_id.to_string();
                    if !middlewares.contains_key(&key) {
                        let cfg = match kubeify_db::middlewares::get(&state.pool, a.middleware_id)
                            .await?
                        {
                            Some(m) => crate::routing::document_middleware(state, &m).await?,
                            None => None,
                        };
                        let Some(cfg) = cfg else {
                            tracing::warn!(domain = %d.id, "domain skipped: invalid middleware");
                            continue 'domains;
                        };
                        middlewares.insert(key.clone(), cfg);
                    }
                    route.middlewares.push(key);
                }
                match route.validate() {
                    Ok(()) => routes.push(route),
                    Err(e) => {
                        tracing::warn!(domain = %d.id, error = %e, "domain skipped: invalid route")
                    }
                }
            }
        }
        let tls = certificates(state, resource, &routes).await?;
        let mut shared = Vec::new();
        if spec.volumes.iter().any(|v| v.shared) {
            let all = ddb::list_resources(&state.pool, resource.environment_id, false).await?;
            for v in spec.volumes.iter().filter(|v| v.shared) {
                if let Some(vr) = all
                    .iter()
                    .find(|r| r.slug == v.name && r.kind == ResourceKind::Volume.as_str())
                {
                    let vs: ResourceSpec =
                        serde_json::from_value(vr.spec.clone()).unwrap_or_default();
                    if !shared.iter().any(|s: &SharedVolume| s.slug == vr.slug) {
                        shared.push(SharedVolume {
                            resource_id: vr.id.as_uuid(),
                            slug: vr.slug.clone(),
                            storage_mb: vs.storage_mb,
                            kubernetes: vs.kubernetes,
                        });
                    }
                }
            }
        }
        let mut pull = Vec::new();
        if let Some(image) = image {
            // Imported clusters' nodes are not on the mesh and do not trust
            // the internal CA: the managed registry is out of their reach
            // (built images go to the org's external registry there).
            if !target.cluster.provisioned
                && crate::clusters::registry::in_managed_registry(state, image).await?
            {
                return Err(CoreError::Conflict(format!(
                    "Only clusters set up by Kubeify can download {image} from its image registry. For an imported cluster, set up an external image registry in the organization’s settings and deploy again."
                )));
            }
            let own = crate::deploy::build::own_auth_for(state, resource, image).await?;
            if let Some(a) = crate::deploy::build::pull_auth(state, resource, image, own).await?
                && a.registry_token.is_empty()
                && !a.username.is_empty()
            {
                pull.push(PullAuth {
                    server: a.server.clone(),
                    username: a.username.clone(),
                    password: a.password.clone(),
                });
            }
        }
        let crons = kubeify_db::ops::list_cron_jobs(&state.pool, resource.id.as_uuid())
            .await?
            .into_iter()
            .map(|c| Cron {
                id: c.id,
                slug: c.slug,
                schedule: c.schedule,
                timezone: c.timezone,
                command: c.command,
                concurrency: c.concurrency,
                timeout_seconds: u32::try_from(c.timeout_seconds).unwrap_or(300),
                starting_deadline_seconds: u32::try_from(c.starting_deadline_seconds).unwrap_or(60),
                enabled: c.enabled,
            })
            .collect();
        Ok(Self {
            resource: resource.clone(),
            kind,
            target,
            policy,
            project_policy,
            quota,
            routes,
            middlewares,
            tls,
            shared,
            pull,
            crons,
            priority_classes: render::SYSTEM_PRIORITY_CLASSES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            tailscale_only: kubeify_db::tailscale::project_only(&state.pool, resource.project_id)
                .await?,
        })
    }

    /// The environment's objects.
    #[must_use]
    pub fn environment_objects(&self) -> Vec<Object> {
        render::environment(&EnvironmentInput {
            org: self.resource.org_id.as_uuid(),
            project: self.resource.project_id.as_uuid(),
            env: self.resource.environment_id.as_uuid(),
            namespace: &self.target.namespace,
            policy: self.project_policy,
            quota: self.quota,
            cluster: &self.target.cluster,
            blocked_priority_classes: &self.priority_classes,
        })
    }

    fn input<'a>(&'a self, tracks: Vec<Track<'a>>, layout: &'a Layout) -> ResourceInput<'a> {
        ResourceInput {
            org: self.resource.org_id.as_uuid(),
            project: self.resource.project_id.as_uuid(),
            env: self.resource.environment_id.as_uuid(),
            resource: self.resource.id.as_uuid(),
            slug: &self.resource.slug,
            kind: self.kind,
            namespace: &self.target.namespace,
            policy: self.policy,
            tracks,
            weights: layout.weights.clone(),
            routes: &self.routes,
            middlewares: &self.middlewares,
            tls: &self.tls,
            shared_volumes: &self.shared,
            pull: &self.pull,
            crons: &self.crons,
            restart_nonce: layout.restart_nonce.as_deref(),
            cluster: &self.target.cluster,
        }
    }

    /// Renders a layout and applies each release's own override patches to
    /// the workloads that run it ([`release_patches`]); every object is
    /// checked against the runtime policy.
    pub fn render(
        &self,
        releases: &[&LoadedRelease],
        layout: &Layout,
    ) -> Result<Vec<Object>, String> {
        let tracks: Vec<Track<'_>> = layout
            .tracks
            .iter()
            .filter_map(|t| {
                releases.get(t.release).map(|r| Track {
                    workload: t.workload.clone(),
                    release: r.release(),
                    replicas: t.replicas,
                    labels: t.labels.clone(),
                })
            })
            .collect();
        let objects = render::resource(&self.input(tracks, layout));
        let patches = release_patches(releases, layout, &self.resource.slug);
        let objects = overrides::apply(&objects, &patches, &self.policy).map_err(|errors| {
            errors
                .iter()
                .map(|e| format!("{}: {}", e.field, e.message))
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        let mut violations: Vec<String> = objects
            .iter()
            .flat_map(|o| {
                super::policy::check_object(o.kind.as_str(), &o.body, &self.policy)
                    .into_iter()
                    .map(move |v| format!("{}: {} ({})", o.key(), v.message, v.rule))
            })
            .collect();
        violations.extend(self.check_rendered(releases, &objects));
        if violations.is_empty() {
            Ok(objects)
        } else {
            Err(violations.join("; "))
        }
    }

    /// The final checks of a rendered (and patched) set: images are the
    /// releases' images (pinned by digest under `require_pinned_digest`,
    /// for releases that were deployed), pods reference only the
    /// resource's Secrets, Services carry no external addresses.
    #[must_use]
    pub fn check_rendered(&self, releases: &[&LoadedRelease], objects: &[Object]) -> Vec<String> {
        let images: Vec<&str> = releases.iter().map(|r| r.image.as_str()).collect();
        // A never-deployed resource renders its saved spec (the YAML view):
        // its image is resolved and pinned at deploy.
        let deployed = releases.iter().all(|r| !r.id.as_uuid().is_nil());
        let mut out = super::policy::check_rendered(
            objects,
            &images,
            deployed && self.policy.require_pinned_digest,
        );
        if self.tailscale_only {
            out.extend(super::policy::openings(objects).into_iter().map(|o| {
                format!("This project is Tailscale only, so nothing in it can be open to the internet: {o}")
            }));
        }
        out
    }
}

/// Refuses a rendered set whose names another resource of the namespace
/// owns (DS F7: e.g. resource `web`'s published Service `web-public` and a
/// resource whose slug is `web-public`).
///
/// # Errors
///
/// The sentence for the deployment log.
pub async fn check_foreign(
    client: &kube::Client,
    ns: &str,
    resource: Uuid,
    objects: &[Object],
) -> Result<(), String> {
    let taken = apply::foreign(client, ns, resource, objects)
        .await
        .map_err(|e| format!("checking object names: {e}"))?;
    if taken.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Another resource in this environment already uses {}. Rename this resource, its scheduled jobs or its storage volumes.",
            taken.join(", ")
        ))
    }
}

/// Workload names derived from a resource's slug (`<slug>-blue`, …).
pub const TRACK_SUFFIXES: [&str; 3] = ["-blue", "-green", "-canary"];

fn is_main_workload(kind: &str) -> bool {
    matches!(kind, "Deployment" | "StatefulSet")
}

/// Patch targets as stored: a workload (or canary Service) of one track —
/// `Deployment/<slug>-blue`, `-green`, `-canary`, as the YAML view lists
/// them during a blue-green or canary rollout — is the resource's main
/// workload `Deployment/<slug>`, so the patch follows every track and
/// survives a change of strategy.
#[must_use]
pub fn normalize_targets(patches: &[OverridePatch], slug: &str) -> Vec<OverridePatch> {
    patches
        .iter()
        .map(|p| {
            let Some((kind, name)) = p.target.split_once('/') else {
                return p.clone();
            };
            let derived = TRACK_SUFFIXES
                .iter()
                .any(|sfx| name.strip_suffix(sfx) == Some(slug));
            if derived && (is_main_workload(kind) || kind == "Service") {
                OverridePatch {
                    target: format!("{kind}/{slug}"),
                    ..p.clone()
                }
            } else {
                p.clone()
            }
        })
        .collect()
}

/// Patches aimed at the resource's main workload (`Deployment/<slug>` or
/// `StatefulSet/<slug>`, after [`normalize_targets`]) apply to every
/// workload of that kind in `objects` (blue, green, canary), so they
/// survive color switches. Used to validate patches against the current
/// layout.
#[must_use]
pub fn expand_overrides(
    patches: &[OverridePatch],
    slug: &str,
    objects: &[Object],
) -> Vec<OverridePatch> {
    let mut out = Vec::new();
    for p in normalize_targets(patches, slug) {
        let kind = p.target.split('/').next().unwrap_or_default();
        if is_main_workload(kind) && p.target == format!("{kind}/{slug}") {
            for o in objects.iter().filter(|o| o.kind.as_str() == kind) {
                out.push(OverridePatch {
                    target: o.key(),
                    ..p.clone()
                });
            }
        } else {
            out.push(p);
        }
    }
    out
}

/// The patches of a layout: each release's main-workload patches apply to
/// the workloads running that release (the canary gets the new release's,
/// the stable track the current one's, each color its own release's);
/// every other patch (Services, routes, autoscaler, claims, …) comes from
/// the release of the primary track, whose spec rendered those objects.
#[must_use]
pub fn release_patches(
    releases: &[&LoadedRelease],
    layout: &Layout,
    slug: &str,
) -> Vec<OverridePatch> {
    let primary = layout.tracks.first().map(|t| t.release);
    let mut out = Vec::new();
    for (i, r) in releases.iter().enumerate() {
        let workloads: Vec<&str> = layout
            .tracks
            .iter()
            .filter(|t| t.release == i)
            .map(|t| t.workload.as_str())
            .collect();
        for p in normalize_targets(&r.overrides, slug) {
            let kind = p.target.split('/').next().unwrap_or_default();
            if is_main_workload(kind) && p.target == format!("{kind}/{slug}") {
                for w in &workloads {
                    out.push(OverridePatch {
                        target: format!("{kind}/{w}"),
                        ..p.clone()
                    });
                }
            } else if Some(i) == primary {
                out.push(p);
            }
        }
    }
    out
}

async fn certificates(
    state: &AppState,
    resource: &Resource,
    routes: &[HttpRoute],
) -> Result<Vec<Tls>, CoreError> {
    if routes.is_empty() {
        return Ok(Vec::new());
    }
    // Only the org's own certificates are delivered into its namespace:
    // instance-owned ones (served to every org) stay in the ingress
    // namespace behind Traefik's default TLSStore (`edge`), so no workload
    // can mount their keys.
    let all: Vec<_> = kubeify_db::certs::list_all_certificates(&state.pool)
        .await?
        .into_iter()
        .filter(|c| c.org_id.is_some())
        .collect();
    let now = OffsetDateTime::now_utc();
    let mut out: Vec<Tls> = Vec::new();
    let mut names = Vec::new();
    for r in routes {
        names.push(r.hostname.clone());
        if let Some(a) = kubeify_core::routing::model::www_alias(&r.hostname, r.www_redirect) {
            names.push(a);
        }
    }
    for host in names {
        let Some(c) = crate::certs::select::best_for(&host, Some(resource.org_id), &all, now)
        else {
            continue;
        };
        if out.iter().any(|t| t.certificate_id == c.id) {
            continue;
        }
        let (Some(chain), Some(key_ct)) = (&c.chain_pem, &c.key_ciphertext) else {
            continue;
        };
        let key = state
            .keyring
            .decrypt(&crate::certs::acme::key_context(c.org_id, c.id), key_ct)
            .await
            .map_err(CoreError::from)?;
        out.push(Tls {
            certificate_id: c.id,
            names: crate::certs::select::served_names(c).to_vec(),
            chain_pem: chain.clone(),
            key_pem: String::from_utf8_lossy(key.expose()).into_owned(),
        });
    }
    Ok(out)
}

/// One workload of a layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackPlan {
    /// Workload name.
    pub workload: String,
    /// Index into the releases passed to [`Context::render`].
    pub release: usize,
    /// Replicas (`None`: autoscaled).
    pub replicas: Option<u32>,
    /// Extra labels.
    pub labels: BTreeMap<String, String>,
}

/// What runs: the workloads and the traffic split.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// Workloads (first: the one the main Service selects).
    pub tracks: Vec<TrackPlan>,
    /// Traffic split for routes.
    pub weights: Vec<(String, u32)>,
    /// Restart nonce.
    pub restart_nonce: Option<String>,
}

/// Blue-green color names.
pub const COLORS: [&str; 2] = ["blue", "green"];

/// The other color.
#[must_use]
pub fn other_color(c: &str) -> &'static str {
    if c == "blue" { "green" } else { "blue" }
}

fn track(
    workload: String,
    release: usize,
    replicas: Option<u32>,
    label: Option<(&str, &str)>,
) -> TrackPlan {
    TrackPlan {
        workload,
        release,
        replicas,
        labels: label
            .map(|(k, v)| [(k.to_owned(), v.to_owned())].into_iter().collect())
            .unwrap_or_default(),
    }
}

/// Canary replicas for a weight: the share of the stable count, at least
/// one.
#[must_use]
pub fn canary_replicas(stable: u32, weight: u32) -> u32 {
    (stable * weight).div_ceil(100).max(1)
}

/// The workload name serving now, from the recorded state.
#[must_use]
pub fn serving_workload(slug: &str, w: Option<&kubeify_db::k8s::Workload>) -> String {
    match w.and_then(|w| w.active_color.as_deref()) {
        Some(c) if w.is_some_and(|w| w.strategy == "blue_green") => format!("{slug}-{c}"),
        _ => slug.to_owned(),
    }
}

/// The rendered `objects` to apply while restores replace the claims
/// `planned` ([`kubeify_db::backups::restore_planned_claims`]): a stop
/// applies everything but those claims (it scales down and never creates
/// one); anything else that renders one of them is refused until the
/// restore finished (or its recovery was abandoned).
///
/// # Errors
///
/// Why a rollout waits.
fn restore_held(
    objects: &[Object],
    planned: &[String],
    stopping: bool,
) -> Result<Vec<Object>, String> {
    let held = |o: &Object| o.kind == Kind::PersistentVolumeClaim && planned.contains(&o.name);
    if !stopping && let Some(o) = objects.iter().find(|o| held(o)) {
        return Err(format!(
            "A restore is replacing storage volume {} from a snapshot. Wait for it to finish or abandon recovery, then deploy.",
            o.name
        ));
    }
    Ok(objects.iter().filter(|o| !held(o)).cloned().collect())
}

/// Takes the locks of the volume claims among `objects`
/// ([`lock::ResourceLock::claims`]), waiting up to `wait`.
///
/// # Errors
///
/// A claim still locked then (a restore recording its plan to replace
/// it), or a database error.
pub async fn claim_locks(
    pool: &sqlx::PgPool,
    environment: Uuid,
    objects: &[Object],
    wait: Duration,
) -> Result<lock::ResourceLock, String> {
    let claims: Vec<&str> = objects
        .iter()
        .filter(|o| o.kind == Kind::PersistentVolumeClaim)
        .map(|o| o.name.as_str())
        .collect();
    lock::ResourceLock::claims(pool, environment, &claims, wait)
        .await
        .map_err(|e| format!("volume claim locks: {e}"))?
        .ok_or_else(|| {
            format!(
                "A restore is still using storage volumes ({}). Try again later.",
                claims.join(", ")
            )
        })
}

/// The per-deployment runner.
struct Run<'a> {
    state: &'a AppState,
    d: &'a Deployment,
    ctx: Context,
    client: kube::Client,
    cancel: CancellationToken,
    stages: &'a mut Value,
    timeout: Duration,
    /// A stop: scales to zero and never creates a volume claim.
    stopping: bool,
}

impl Run<'_> {
    async fn log(&self, line: &str) {
        log(self.state, self.d.id, "system", line).await;
    }

    async fn stage(&mut self, msg: &str) {
        set_stage(self.stages, Stage::RollOut, StageState::Running, Some(msg));
        let _ = ddb::set_deployment_state(
            &self.state.pool,
            self.d.id,
            DeploymentState::Deploying,
            self.stages,
        )
        .await;
    }

    fn ns(&self) -> &str {
        &self.ctx.target.namespace
    }

    fn workload_kind(&self) -> Kind {
        if self.ctx.kind == ResourceKind::Database {
            Kind::StatefulSet
        } else {
            Kind::Deployment
        }
    }

    /// Applies the environment's objects (namespace, policies, quota).
    fn apply_environment(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(self.apply_environment_inner())
    }

    async fn apply_environment_inner(&self) -> Result<(), String> {
        let env = self.ctx.environment_objects();
        apply::apply_all(&self.client, &env, false)
            .await
            .map_err(|(k, e)| format!("applying {k}: {e}"))?;
        let selector = l::environment_selector(self.ctx.resource.environment_id.as_uuid());
        apply::prune(
            &self.client,
            self.ns(),
            &selector,
            &[Kind::ResourceQuota, Kind::LimitRange, Kind::NetworkPolicy],
            &env,
            &BTreeSet::new(),
        )
        .await
        .map_err(|e| format!("pruning the environment: {e}"))?;
        Ok(())
    }

    /// Renders and applies a layout (prunes with `prune`).
    ///
    /// The heavy steps of a rollout return boxed futures: in debug builds
    /// every awaited future is first built on the caller's stack, and the
    /// strategies await many of them, which overflowed 2 MiB worker stacks.
    fn apply<'s>(
        &'s self,
        releases: &'s [&'s LoadedRelease],
        layout: &'s Layout,
        prune: bool,
    ) -> BoxFuture<'s, Result<String, String>> {
        Box::pin(self.apply_inner(releases, layout, prune))
    }

    async fn apply_inner(
        &self,
        releases: &[&LoadedRelease],
        layout: &Layout,
        prune: bool,
    ) -> Result<String, String> {
        let mut objects = self.ctx.render(releases, layout)?;
        let held = apply::hold_renamed_cron_jobs(&self.client, self.ns(), &mut objects)
            .await
            .map_err(|e| format!("checking renamed cron jobs: {e}"))?;
        // Allowed sources once more on what runs (the rendered images are
        // the releases' images, `check_rendered`): pulled images only —
        // built ones came from a repository the deploy entry checked.
        for r in releases {
            if crate::deploy::snapshot::needs_build(&r.spec) {
                continue;
            }
            match crate::deploy::controls::sources::image_refusal(
                self.state,
                &self.ctx.resource,
                &r.image,
            )
            .await
            {
                Ok(None) => {}
                Ok(Some(m)) => return Err(format!("allowed sources: {m}")),
                Err(e) => return Err(format!("allowed sources: {e}")),
            }
        }
        check_foreign(
            &self.client,
            self.ns(),
            self.ctx.resource.id.as_uuid(),
            &objects,
        )
        .await?;
        // A CSI snapshot restore replacing one of these claims (recorded
        // before it touches the original): a rollout waits for it, a stop
        // leaves the claims alone — neither may create an empty claim
        // under the name (final council round 3, Sol #2). The claims'
        // locks are held from the check through the apply, so a restore
        // that records its plan meanwhile waits for this apply (round 4).
        let environment = self.ctx.resource.environment_id.as_uuid();
        let lock = claim_locks(&self.state.pool, environment, &objects, lock::CLAIM_WAIT).await?;
        let applied = async {
            let planned =
                kubeify_db::backups::restore_planned_claims(&self.state.pool, environment)
                    .await
                    .map_err(|e| format!("checking for restores: {e}"))?;
            let applied = restore_held(&objects, &planned, self.stopping)?;
            apply::apply_all(&self.client, &applied, false)
                .await
                .map_err(|(k, e)| format!("applying {k}: {e}"))
        }
        .await;
        lock.release().await;
        applied?;
        if prune {
            let deleted = apply::prune(
                &self.client,
                self.ns(),
                &l::resource_selector(self.ctx.resource.id.as_uuid()),
                &Kind::PRUNED,
                &objects,
                &held,
            )
            .await
            .map_err(|e| format!("pruning: {e}"))?;
            if !deleted.is_empty() {
                self.log(&format!("removed {}", deleted.join(", "))).await;
            }
        }
        Ok(apply::set_hash(&objects))
    }

    fn wait<'s>(&'s self, workload: &'s str) -> BoxFuture<'s, Progress> {
        Box::pin(self.wait_inner(workload))
    }

    async fn wait_inner(&self, workload: &str) -> Progress {
        let kind = self.workload_kind();
        let state = self.state;
        let id = self.d.id;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let waiter = apply::wait_workload(
            &self.client,
            self.ns(),
            kind,
            workload,
            self.ctx.resource.id.as_uuid(),
            self.timeout,
            &self.cancel,
            |m| {
                let _ = tx.send(m.to_owned());
            },
        );
        tokio::pin!(waiter);
        loop {
            tokio::select! {
                p = &mut waiter => {
                    while let Ok(m) = rx.try_recv() {
                        log(state, id, "system", &format!("{workload}: {m}")).await;
                    }
                    return p;
                }
                Some(m) = rx.recv() => log(state, id, "system", &format!("{workload}: {m}")).await,
            }
        }
    }

    /// Refuses a rollout of `rel` early when a restore replaces one of the
    /// claims it renders (the apply checks again, under the claims'
    /// locks). A rendering error is left to the apply to report.
    async fn restore_precheck(&self, rel: &LoadedRelease) -> Result<(), String> {
        let layout = Layout {
            tracks: vec![track(self.ctx.resource.slug.clone(), 0, Some(0), None)],
            ..Layout::default()
        };
        let Ok(objects) = self.ctx.render(&[rel], &layout) else {
            return Ok(());
        };
        let planned = kubeify_db::backups::restore_planned_claims(
            &self.state.pool,
            self.ctx.resource.environment_id.as_uuid(),
        )
        .await
        .map_err(|e| format!("checking for restores: {e}"))?;
        restore_held(&objects, &planned, false).map(drop)
    }

    /// Runs a hook Job of `release` (pre/post); `Err` aborts the rollout.
    fn hook<'s>(
        &'s mut self,
        rel: &'s LoadedRelease,
        phase: &'s str,
    ) -> BoxFuture<'s, Result<(), String>> {
        Box::pin(self.hook_inner(rel, phase))
    }

    async fn hook_inner(&mut self, rel: &LoadedRelease, phase: &str) -> Result<(), String> {
        let hook = match phase {
            "pre" => rel.spec.pre_deploy.clone(),
            _ => rel.spec.post_deploy.clone(),
        };
        let Some(hook) = hook else {
            return Ok(());
        };
        self.stage(&format!("Running the {phase}-deploy command"))
            .await;
        let layout = Layout {
            tracks: vec![track(
                format!("{}-{phase}hook", self.ctx.resource.slug),
                0,
                Some(0),
                None,
            )],
            ..Layout::default()
        };
        let tracks = vec![Track {
            workload: layout.tracks[0].workload.clone(),
            release: rel.release(),
            replicas: Some(0),
            labels: BTreeMap::new(),
        }];
        let input = self.ctx.input(tracks, &layout);
        let (config, job) =
            render::hook_job(&input, &input.tracks[0], phase, self.d.id.as_uuid(), &hook);
        for o in config.iter().chain(std::iter::once(&job)) {
            let v = super::policy::check_object(o.kind.as_str(), &o.body, &self.ctx.policy);
            if let Some(v) = v.first() {
                return Err(format!("{}: {}", o.key(), v.message));
            }
        }
        apply::apply_all(&self.client, &config, false)
            .await
            .map_err(|(k, e)| format!("applying {k}: {e}"))?;
        // A deployment job runs again from the start when its server
        // stopped (a Kubeify upgrade restarts it): its hook Job is then
        // found by name and waited for, never started twice. One started
        // before the upgrade has its 1.4.5 name (hook Jobs were renamed in
        // 1.4.6): wait for that one too, so a migration does not run twice.
        let legacy = l::legacy_hook_job(&self.ctx.resource.slug, phase, self.d.id.as_uuid());
        let started_before = legacy != job.name
            && apply::api_for(&self.client, Kind::Job, Some(self.ns()))
                .get_opt(&legacy)
                .await
                .map_err(|e| format!("checking for the {phase}-deploy hook Job {legacy}: {e}"))?
                .is_some();
        let job_name = if started_before {
            self.log(&format!(
                "The {phase}-deploy command ({legacy}) started before the Kubeify update. Waiting for it to finish to avoid running it twice."
            ))
            .await;
            legacy
        } else {
            apply::apply_all(&self.client, std::slice::from_ref(&job), false)
                .await
                .map_err(|(k, e)| format!("applying {k}: {e}"))?;
            job.name.clone()
        };
        let timeout = Duration::from_secs(u64::from(hook.timeout_seconds) + 120);
        let p = apply::wait_job(&self.client, self.ns(), &job_name, timeout, &self.cancel).await;
        // Hook output joins the deployment log, scrubbed of the release's
        // secret values.
        let scrub = crate::deploy::job::scrubber(self.state, self.d).await;
        for line in apply::job_logs(&self.client, self.ns(), &job_name).await {
            log(self.state, self.d.id, "stdout", &scrub.scrub(&line)).await;
        }
        // The hook's own configuration objects are not part of the release.
        for o in &config {
            let api = apply::api_for(&self.client, o.kind, o.namespace.as_deref());
            let _ = api
                .delete(&o.name, &kube::api::DeleteParams::default())
                .await;
        }
        match p {
            Progress::Ready => {
                self.log(&format!("The {phase}-deploy command finished."))
                    .await;
                Ok(())
            }
            Progress::Failed(m) | Progress::Waiting(m) => {
                Err(format!("The {phase}-deploy command failed. Details: {m}"))
            }
        }
    }
}

/// The outcome of a strategy.
struct Outcome {
    end: End,
    /// What to record (None: leave the recorded state).
    record: Option<Recorded>,
}

#[derive(Debug, Clone)]
struct Recorded {
    release: Option<DeploymentId>,
    strategy: &'static str,
    active_color: Option<&'static str>,
    standby: Option<DeploymentId>,
    replicas: u32,
    stopped: bool,
    restart_nonce: Option<String>,
    hash: String,
}

fn ok_end() -> End {
    End {
        state: DeploymentState::Succeeded,
        code: None,
        message: None,
        kept_previous: false,
        result: None,
    }
}

fn failed(code: &str, msg: impl Into<String>, kept: bool) -> Outcome {
    Outcome {
        end: End::failed(code, msg, kept),
        record: None,
    }
}

/// Runs a Kubernetes-mode deployment. `image`: the pinned image of a new
/// release (ignored for operational triggers, which reuse the recorded
/// releases).
pub async fn run(
    state: &AppState,
    resource: &Resource,
    d: &Deployment,
    stages: &mut Value,
    job: &JobContext,
    target: EnvironmentTarget,
) -> Result<End, JobError> {
    let trigger = d.trigger()?;
    let retry = |e: CoreError| JobError::retryable(e.to_string());
    let client = client(state, target.cluster.cluster_id)
        .await
        .map_err(retry)?;
    // The drift reconciler never applies this resource while the run holds
    // its lock (taken before the recorded state is read).
    let lock = lock::ResourceLock::acquire(&state.pool, resource.id.as_uuid())
        .await
        .map_err(|e| JobError::retryable(format!("resource lock: {e}")))?;
    let end = Box::pin(run_locked(
        state, resource, d, stages, job, target, trigger, client,
    ))
    .await;
    lock.release().await;
    end
}

#[allow(
    clippy::too_many_arguments,
    reason = "the run's inputs, split off for the lock"
)]
async fn run_locked(
    state: &AppState,
    resource: &Resource,
    d: &Deployment,
    stages: &mut Value,
    job: &JobContext,
    target: EnvironmentTarget,
    trigger: Trigger,
    client: kube::Client,
) -> Result<End, JobError> {
    let retry = |e: CoreError| JobError::retryable(e.to_string());
    let recorded = kubeify_db::k8s::get(&state.pool, resource.id).await?;
    let new_release = match d.image_digest.is_some() {
        true => Some(
            load_release(state, d)
                .await
                .map_err(|e| JobError::permanent(e.to_string()))?,
        ),
        false => None,
    };
    // The release that serves now (rollback source).
    let current = match recorded
        .as_ref()
        .and_then(|w| w.release_id)
        .or(resource.current_deployment_id)
    {
        Some(id)
            if Some(id) != new_release.as_ref().map(|r| r.id) || !trigger.creates_release() =>
        {
            match ddb::get_deployment(&state.pool, id).await? {
                Some(cd) if cd.image_digest.is_some() => load_release(state, &cd).await.ok(),
                _ => None,
            }
        }
        _ => None,
    };
    let spec_for_ctx = new_release
        .as_ref()
        .or(current.as_ref())
        .map(|r| r.spec.clone())
        .unwrap_or_default();
    let image = new_release
        .as_ref()
        .or(current.as_ref())
        .map(|r| r.image.clone());
    let ctx = Context::load_boxed(
        state,
        resource,
        target.clone(),
        &spec_for_ctx,
        image.as_deref(),
    )
    .await
    .map_err(retry)?;
    let mut ctx = ctx;
    ctx.priority_classes = apply::high_priority_classes(&client).await;
    let cancel = job.cancellation_token().child_token();
    let mut run = Run {
        state,
        d,
        ctx,
        client,
        cancel,
        stages,
        timeout: state.config.deploy.rollout_timeout,
        stopping: trigger == Trigger::Stop,
    };
    run.log(&format!(
        "Kubernetes cluster {} (namespace {})",
        target.cluster.cluster_id, target.namespace
    ))
    .await;
    if let Err(m) = run.apply_environment().await {
        return Ok(End::failed("kubernetes_apply_failed", m, true));
    }
    // Published ports: reserved ports, node port range, and no other
    // resource of the cluster publishing the same port.
    let publishing = match trigger {
        Trigger::Deploy | Trigger::Redeploy | Trigger::Rollback => new_release.as_ref(),
        Trigger::Start | Trigger::Scale | Trigger::Restart => current.as_ref(),
        _ => None,
    };
    let published_now = publishing
        .map(|r| super::edge::published_of(&r.spec))
        .unwrap_or_default();
    if let Some(r) = publishing
        && !published_now.is_empty()
    {
        let taken =
            super::edge::published_ports(state, target.cluster.cluster_id, Some(resource.id))
                .await
                .map_err(retry)?;
        if let Err(m) = super::edge::check_published(&r.spec, target.cluster.load_balancer, &taken)
        {
            return Ok(End::failed("port_conflict", m, true));
        }
    }
    let first_release = recorded.is_none() && current.is_none();
    let out = match trigger {
        // Build-only deployments end after the push (deploy job).
        Trigger::Build => {
            return Ok(End::failed(
                "deploy_failed",
                "Build only. Nothing will be deployed.",
                true,
            ));
        }
        Trigger::Deploy | Trigger::Redeploy | Trigger::Rollback => {
            let Some(new) = new_release else {
                return Ok(End::failed(
                    "deploy_failed",
                    "This version has no exact image version set.",
                    true,
                ));
            };
            release(&mut run, trigger, &new, current.as_ref(), recorded.as_ref()).await
        }
        Trigger::Stop | Trigger::Start | Trigger::Scale | Trigger::Restart => {
            let Some(cur) = current.or(new_release) else {
                return Ok(End::failed(
                    "no_release",
                    "Deploy this resource to the cluster first.",
                    true,
                ));
            };
            operate(&mut run, trigger, &cur, recorded.as_ref()).await
        }
    };
    // A first release that failed (nothing recorded, nothing to roll back
    // to) must not leave its objects behind: no row means neither the
    // reconciler nor a teardown would ever find them, and a crash-looping
    // workload would hold quota forever. Claims stay (they may hold data
    // a retry reuses; the resource's teardown removes them).
    if out.record.is_none()
        && out.end.state != DeploymentState::Succeeded
        && first_release
        && trigger.creates_release()
    {
        match apply::remove_all(&run.client, &target.namespace, resource.id.as_uuid(), false).await
        {
            Ok(removed) if !removed.is_empty() => {
                run.log(&format!(
                    "The first deploy failed. Kubeify removed what it created ({}).",
                    removed.join(", ")
                ))
                .await;
            }
            Ok(_) => {}
            Err(e) => {
                run.log(&format!(
                    "The first deploy failed. Delete the resource to remove what Kubeify couldn’t clean up. Details: {e}"
                ))
                .await;
            }
        }
    }
    if let Some(r) = &out.record {
        kubeify_db::k8s::put(
            &state.pool,
            &kubeify_db::k8s::WorkloadWrite {
                resource_id: resource.id,
                cluster_id: target.cluster.cluster_id,
                namespace: &target.namespace,
                release_id: r.release,
                deployment_id: d.id,
                strategy: r.strategy,
                active_color: r.active_color,
                standby_release_id: r.standby,
                replicas: i32::try_from(r.replicas).unwrap_or(1),
                stopped: r.stopped,
                restart_nonce: r.restart_nonce.as_deref(),
                applied_hash: &r.hash,
            },
        )
        .await?;
        // Its published ports reach the nodes' firewalls without waiting
        // for the next clusters round (DS 6 N2).
        crate::clusters::registry::wake();
        // The check above and a concurrent deploy's can both pass
        // (`decisions.md` n38 (3)): name a collision now that both are
        // recorded, on the deployment and in the cluster's events.
        if !published_now.is_empty()
            && let Ok(taken) =
                super::edge::published_ports(state, target.cluster.cluster_id, Some(resource.id))
                    .await
        {
            for m in super::edge::lost_races(&published_now, &taken) {
                run.log(&format!("warning: {m}")).await;
                let _ = kubeify_db::clusters::insert_event(
                    &state.pool,
                    kubeify_core::cluster::ClusterId::from_uuid(target.cluster.cluster_id),
                    None,
                    "warning",
                    &format!(
                        "Another resource ({}) uses this port. Details: {m}",
                        resource.id
                    ),
                )
                .await;
            }
        }
    }
    super::status::record(state, &run.client, &target.namespace, resource).await;
    if job.cancel_reason().is_some() && out.end.state != DeploymentState::Succeeded {
        return Ok(End::cancelled(
            "cancelled",
            "Cancelled. The previous version is still live.",
        ));
    }
    Ok(out.end)
}

fn replicas_of(spec: &ResourceSpec, replicas: u32) -> Option<u32> {
    spec.kubernetes.autoscaling.is_none().then_some(replicas)
}

/// Stop, start, scale and restart: re-apply what runs with the new
/// replica count (or a restart nonce).
fn operate<'s, 'r>(
    run: &'s mut Run<'r>,
    trigger: Trigger,
    cur: &'s LoadedRelease,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
) -> BoxFuture<'s, Outcome> {
    Box::pin(operate_inner(run, trigger, cur, recorded))
}

async fn operate_inner(
    run: &mut Run<'_>,
    trigger: Trigger,
    cur: &LoadedRelease,
    recorded: Option<&kubeify_db::k8s::Workload>,
) -> Outcome {
    let slug = run.ctx.resource.slug.clone();
    let replicas = u32::try_from(run.d.replicas.max(0)).unwrap_or(0);
    let stopped = trigger == Trigger::Stop;
    let mut rel = cur.clone();
    if stopped {
        // Zero replicas: the autoscaler would scale it back up.
        rel.spec.kubernetes.autoscaling = None;
    }
    let workload = serving_workload(&slug, recorded);
    let color = recorded
        .filter(|w| w.strategy == "blue_green")
        .and_then(|w| w.active_color.clone());
    let nonce = if trigger == Trigger::Restart {
        Some(OffsetDateTime::now_utc().unix_timestamp().to_string())
    } else {
        recorded.and_then(|w| w.restart_nonce.clone())
    };
    let n = if stopped {
        Some(0)
    } else {
        replicas_of(&rel.spec, replicas)
    };
    let mut layout = Layout {
        tracks: vec![track(
            workload.clone(),
            0,
            n,
            color.as_deref().map(|c| (l::COLOR, c)),
        )],
        weights: Vec::new(),
        restart_nonce: nonce.clone(),
    };
    // Blue-green keeps its standby color (at zero) through operations.
    let mut releases = vec![rel.clone()];
    if let (Some(c), Some(sid)) = (
        color.as_deref(),
        recorded.and_then(|w| w.standby_release_id),
    ) && let Ok(Some(sd)) = ddb::get_deployment(&run.state.pool, sid).await
        && let Ok(sr) = load_release(run.state, &sd).await
    {
        releases.push(sr);
        layout.tracks.push(track(
            format!("{slug}-{}", other_color(c)),
            1,
            Some(0),
            Some((l::COLOR, other_color(c))),
        ));
    }
    let refs: Vec<&LoadedRelease> = releases.iter().collect();
    run.stage(&format!("{} {workload}", trigger.as_str())).await;
    // The render is the whole desired set: prune (e.g. the autoscaler of a
    // stopped resource).
    let hash = match run.apply(&refs, &layout, true).await {
        Ok(h) => h,
        Err(m) => return failed("kubernetes_apply_failed", m, true),
    };
    if !stopped {
        match run.wait(&workload).await {
            Progress::Ready => {}
            Progress::Failed(m) | Progress::Waiting(m) => {
                return failed("rollout_failed", m, false);
            }
        }
    }
    let strategy = recorded.map_or("rolling", |w| match w.strategy.as_str() {
        "blue_green" => "blue_green",
        "canary" => "canary",
        _ => "rolling",
    });
    Outcome {
        end: ok_end(),
        record: Some(Recorded {
            release: Some(cur.id),
            strategy,
            active_color: color
                .as_deref()
                .map(|c| if c == "green" { "green" } else { "blue" }),
            standby: recorded.and_then(|w| w.standby_release_id),
            replicas: if stopped {
                recorded.map_or(replicas, |w| u32::try_from(w.replicas).unwrap_or(1))
            } else {
                replicas
            },
            stopped,
            restart_nonce: nonce,
            hash,
        }),
    }
}

/// Deploy, redeploy and rollback.
fn release<'s, 'r>(
    run: &'s mut Run<'r>,
    trigger: Trigger,
    new: &'s LoadedRelease,
    current: Option<&'s LoadedRelease>,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
) -> BoxFuture<'s, Outcome> {
    Box::pin(release_inner(run, trigger, new, current, recorded))
}

async fn release_inner(
    run: &mut Run<'_>,
    trigger: Trigger,
    new: &LoadedRelease,
    current: Option<&LoadedRelease>,
    recorded: Option<&kubeify_db::k8s::Workload>,
) -> Outcome {
    let replicas = u32::try_from(run.d.replicas.max(0)).unwrap_or(1);
    let strategy = match (&new.spec.kubernetes.rollout, trigger) {
        // Rollbacks of canary resources roll: no steps when going back.
        (RolloutStrategy::Canary(_), Trigger::Rollback) => RolloutStrategy::default(),
        (s, _) => s.clone(),
    };
    // A restore replacing one of the release's claims refuses the rollout
    // where it applies; a pre-deploy hook must not run before that.
    if new.spec.pre_deploy.is_some()
        && let Err(m) = run.restore_precheck(new).await
    {
        return failed("kubernetes_apply_failed", m, true);
    }
    if let Err(m) = run.hook(new, "pre").await {
        return failed("pre_deploy_failed", m, true);
    }
    let serving = serving_workload(&run.ctx.resource.slug, recorded);
    if !matches!(strategy, RolloutStrategy::BlueGreen {}) && serving != run.ctx.resource.slug {
        run.log("The new version starts alongside the running version and takes over when ready.")
            .await;
        let target = SwitchTarget {
            name: run.ctx.resource.slug.clone(),
            color: None,
            keep_standby: false,
            strategy: if matches!(strategy, RolloutStrategy::Canary(_)) {
                "canary"
            } else {
                "rolling"
            },
        };
        return switch_to(run, new, current, recorded, replicas, target).await;
    }
    match strategy {
        RolloutStrategy::BlueGreen {} => blue_green(run, new, current, recorded, replicas).await,
        RolloutStrategy::Canary(c) => match current {
            Some(cur) => canary(run, new, cur, recorded, replicas, &c).await,
            None => rolling(run, new, None, recorded, replicas, "canary").await,
        },
        RolloutStrategy::Rolling { .. } => {
            rolling(run, new, current, recorded, replicas, "rolling").await
        }
    }
}

/// The workload serving when a blue-green rollback starts (the new color,
/// which keeps serving until the previous color is ready again).
struct ServingNow<'a> {
    release: &'a LoadedRelease,
    workload: &'a str,
    color: Option<&'static str>,
}

/// Re-applies `prev` as the only workload (automatic rollback). With
/// `serving_now` (blue-green), the previous color is first brought to its
/// full size next to the serving one and traffic switches back only once
/// its pods are ready.
fn roll_back<'s>(
    run: &'s Run<'_>,
    prev: Option<&'s LoadedRelease>,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
    replicas: u32,
    why: &'s str,
    serving_now: Option<ServingNow<'s>>,
) -> BoxFuture<'s, bool> {
    Box::pin(roll_back_inner(
        run,
        prev,
        recorded,
        replicas,
        why,
        serving_now,
    ))
}

async fn roll_back_inner(
    run: &Run<'_>,
    prev: Option<&LoadedRelease>,
    recorded: Option<&kubeify_db::k8s::Workload>,
    replicas: u32,
    why: &str,
    serving_now: Option<ServingNow<'_>>,
) -> bool {
    let Some(prev) = prev else {
        run.log(&format!(
            "There’s no previous version to restore. Details: {why}"
        ))
        .await;
        return false;
    };
    run.log(&format!("Restoring the previous version. Details: {why}"))
        .await;
    let workload = serving_workload(&run.ctx.resource.slug, recorded);
    let color = recorded
        .filter(|w| w.strategy == "blue_green")
        .and_then(|w| w.active_color.clone());
    let layout = Layout {
        tracks: vec![track(
            workload.clone(),
            0,
            replicas_of(&prev.spec, replicas),
            color.as_deref().map(|c| (l::COLOR, c)),
        )],
        weights: Vec::new(),
        restart_nonce: recorded.and_then(|w| w.restart_nonce.clone()),
    };
    // Rollback must not be cut short by the cancellation that caused it.
    let restore = Run {
        state: run.state,
        d: run.d,
        ctx: run.ctx.clone(),
        client: run.client.clone(),
        cancel: CancellationToken::new(),
        stages: &mut Value::Null,
        timeout: run.timeout,
        stopping: false,
    };
    // Blue-green: the previous color must be ready before the Service
    // points at it again (it normally still is: it keeps its pods until
    // the post-deploy hook passed).
    if let (Some(now), Some(c)) = (serving_now, color.as_deref()) {
        let both = Layout {
            tracks: vec![
                track(
                    now.workload.to_owned(),
                    0,
                    replicas_of(&now.release.spec, replicas),
                    now.color.map(|nc| (l::COLOR, nc)),
                ),
                track(
                    workload.clone(),
                    1,
                    replicas_of(&prev.spec, replicas),
                    Some((l::COLOR, c)),
                ),
            ],
            weights: Vec::new(),
            restart_nonce: layout.restart_nonce.clone(),
        };
        if let Err(m) = restore.apply(&[now.release, prev], &both, false).await {
            // The two-color layout itself cannot be applied: fall back to
            // restoring the previous release alone (below).
            restore
                .log(&format!(
                    "Kubeify couldn’t start the previous version alongside {}. Restoring the previous version alone. Details: {m}",
                    now.workload
                ))
                .await;
        } else if let Progress::Failed(m) | Progress::Waiting(m) = restore.wait(&workload).await {
            restore
                .log(&format!(
                    "The previous version isn’t ready ({m}). {} is still live.",
                    now.workload
                ))
                .await;
            return false;
        }
    }
    match restore.apply(&[prev], &layout, true).await {
        Ok(_) => match restore.wait(&workload).await {
            Progress::Ready => {
                restore.log("The previous version is live again.").await;
                true
            }
            Progress::Failed(m) | Progress::Waiting(m) => {
                restore
                    .log(&format!(
                        "The previous version also failed its health check. Details: {m}"
                    ))
                    .await;
                true
            }
        },
        Err(m) => {
            restore
                .log(&format!("The rollback failed. Details: {m}"))
                .await;
            false
        }
    }
}

fn rolling<'s, 'r>(
    run: &'s mut Run<'r>,
    new: &'s LoadedRelease,
    current: Option<&'s LoadedRelease>,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
    replicas: u32,
    strategy: &'static str,
) -> BoxFuture<'s, Outcome> {
    Box::pin(rolling_inner(
        run, new, current, recorded, replicas, strategy,
    ))
}

async fn rolling_inner(
    run: &mut Run<'_>,
    new: &LoadedRelease,
    current: Option<&LoadedRelease>,
    recorded: Option<&kubeify_db::k8s::Workload>,
    replicas: u32,
    strategy: &'static str,
) -> Outcome {
    let slug = run.ctx.resource.slug.clone();
    let layout = Layout {
        tracks: vec![track(
            slug.clone(),
            0,
            replicas_of(&new.spec, replicas),
            None,
        )],
        weights: Vec::new(),
        restart_nonce: None,
    };
    run.stage("Starting the new version").await;
    // Switching from blue-green: keep the serving color until the rolling
    // workload is ready (prune removes it afterwards).
    let hash = match run.apply(&[new], &layout, false).await {
        Ok(h) => h,
        Err(m) => return failed("kubernetes_apply_failed", m, true),
    };
    if let Progress::Failed(m) | Progress::Waiting(m) = run.wait(&slug).await {
        let kept = roll_back(
            run,
            current,
            recorded,
            replicas,
            &format!("The new version didn’t become ready. Details: {m}"),
            None,
        )
        .await;
        return failed("rollout_failed", m, kept);
    }
    if let Err(m) = run.hook(new, "post").await {
        let kept = roll_back(run, current, recorded, replicas, &m, None).await;
        return failed("post_deploy_failed", m, kept);
    }
    let hash = match run.apply(&[new], &layout, true).await {
        Ok(h) => h,
        Err(_) => hash,
    };
    Outcome {
        end: ok_end(),
        record: Some(Recorded {
            release: Some(new.id),
            strategy,
            active_color: None,
            standby: None,
            replicas,
            stopped: false,
            restart_nonce: None,
            hash,
        }),
    }
}

/// Where a switch moves traffic.
struct SwitchTarget {
    /// The workload that will serve.
    name: String,
    /// Its blue-green color (`None`: the plain `<slug>` workload).
    color: Option<&'static str>,
    /// Keep the old color at zero replicas (blue-green).
    keep_standby: bool,
    /// The strategy recorded afterwards.
    strategy: &'static str,
}

fn blue_green<'s, 'r>(
    run: &'s mut Run<'r>,
    new: &'s LoadedRelease,
    current: Option<&'s LoadedRelease>,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
    replicas: u32,
) -> BoxFuture<'s, Outcome> {
    Box::pin(blue_green_inner(run, new, current, recorded, replicas))
}

async fn blue_green_inner(
    run: &mut Run<'_>,
    new: &LoadedRelease,
    current: Option<&LoadedRelease>,
    recorded: Option<&kubeify_db::k8s::Workload>,
    replicas: u32,
) -> Outcome {
    let slug = run.ctx.resource.slug.clone();
    let active = recorded
        .filter(|w| w.strategy == "blue_green")
        .and_then(|w| w.active_color.clone());
    let new_color: &'static str = match active.as_deref() {
        Some(c) => other_color(c),
        None => "blue",
    };
    let target = SwitchTarget {
        name: format!("{slug}-{new_color}"),
        color: Some(new_color),
        keep_standby: true,
        strategy: "blue_green",
    };
    switch_to(run, new, current, recorded, replicas, target).await
}

/// Starts `new` on the target workload next to the serving one, switches
/// the Service once it is ready, then drops (or, blue-green, scales to
/// zero) the old workload. Also how a resource leaves blue-green for a
/// rolling or canary strategy (no canary steps on that deploy).
fn switch_to<'s, 'r>(
    run: &'s mut Run<'r>,
    new: &'s LoadedRelease,
    current: Option<&'s LoadedRelease>,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
    replicas: u32,
    target: SwitchTarget,
) -> BoxFuture<'s, Outcome> {
    Box::pin(switch_to_inner(
        run, new, current, recorded, replicas, target,
    ))
}

async fn switch_to_inner(
    run: &mut Run<'_>,
    new: &LoadedRelease,
    current: Option<&LoadedRelease>,
    recorded: Option<&kubeify_db::k8s::Workload>,
    replicas: u32,
    target: SwitchTarget,
) -> Outcome {
    let slug = run.ctx.resource.slug.clone();
    let active = recorded
        .filter(|w| w.strategy == "blue_green")
        .and_then(|w| w.active_color.clone());
    let new_color = target.color;
    let new_label = new_color.map(|c| (l::COLOR, c));
    let new_name = target.name.clone();
    let serving = serving_workload(&slug, recorded);
    let n = replicas_of(&new.spec, replicas);
    // 1. Start the new color next to the serving workload.
    let mut releases: Vec<&LoadedRelease> = vec![new];
    let mut start = Layout::default();
    if let Some(cur) = current {
        releases = vec![cur, new];
        start.tracks.push(track(
            serving.clone(),
            0,
            replicas_of(&cur.spec, replicas),
            active.as_deref().map(|c| (l::COLOR, c)),
        ));
        start.tracks.push(track(new_name.clone(), 1, n, new_label));
    } else {
        start.tracks.push(track(new_name.clone(), 0, n, new_label));
    }
    start.restart_nonce = recorded.and_then(|w| w.restart_nonce.clone());
    run.stage(&format!("Starting {new_name}")).await;
    if let Err(m) = run.apply(&releases, &start, false).await {
        return failed("kubernetes_apply_failed", m, true);
    }
    if let Progress::Failed(m) | Progress::Waiting(m) = run.wait(&new_name).await {
        let kept = roll_back(
            run,
            current,
            recorded,
            replicas,
            &format!("{new_name} didn’t become ready. Details: {m}"),
            None,
        )
        .await;
        return failed("rollout_failed", m, kept);
    }
    // 2. Switch the Service to the new color. A blue-green standby keeps
    //    its pods until the post-deploy hook passed, so switching back is
    //    instant; then it goes to zero (kept for a later switch back).
    run.stage(&format!("Sending traffic to {new_name}")).await;
    let mut switch = Layout {
        tracks: vec![track(new_name.clone(), 0, n, new_label)],
        ..Layout::default()
    };
    let mut switch_releases: Vec<&LoadedRelease> = vec![new];
    let mut standby = None;
    if let (Some(cur), Some(c), true) = (current, active.as_deref(), target.keep_standby) {
        switch.tracks.push(track(
            serving.clone(),
            1,
            replicas_of(&cur.spec, replicas),
            Some((l::COLOR, c)),
        ));
        switch_releases.push(cur);
        standby = Some(cur.id);
    }
    let hash = match run.apply(&switch_releases, &switch, true).await {
        Ok(h) => h,
        Err(m) => {
            let kept = roll_back(run, current, recorded, replicas, &m, None).await;
            return failed("kubernetes_apply_failed", m, kept);
        }
    };
    // The switch re-renders the new workload as the primary track: it must
    // still be ready (a changed template would roll its pods) before the
    // release counts as serving.
    if let Progress::Failed(m) | Progress::Waiting(m) = run.wait(&new_name).await {
        let now = ServingNow {
            release: new,
            workload: &new_name,
            color: new_color,
        };
        let why = format!("{new_name} wasn’t ready after the switch. Details: {m}");
        let kept = roll_back(run, current, recorded, replicas, &why, Some(now)).await;
        return failed("rollout_failed", m, kept);
    }
    run.log(&format!("Traffic now goes to {new_name}.")).await;
    if let Err(m) = run.hook(new, "post").await {
        // Switch back to the old color (still at full size).
        let now = ServingNow {
            release: new,
            workload: &new_name,
            color: new_color,
        };
        let kept = roll_back(run, current, recorded, replicas, &m, Some(now)).await;
        return failed("post_deploy_failed", m, kept);
    }
    let hash = if standby.is_some() {
        if let Some(t) = switch.tracks.get_mut(1) {
            t.replicas = Some(0);
        }
        match run.apply(&switch_releases, &switch, true).await {
            Ok(h) => {
                run.log(&format!(
                    "Stopped all copies of {serving}. It’s on standby."
                ))
                .await;
                h
            }
            Err(m) => {
                run.log(&format!(
                    "Kubeify couldn’t stop all copies of {serving}. Details: {m}"
                ))
                .await;
                hash
            }
        }
    } else {
        hash
    };
    Outcome {
        end: ok_end(),
        record: Some(Recorded {
            release: Some(new.id),
            strategy: target.strategy,
            active_color: new_color,
            standby,
            replicas,
            stopped: false,
            restart_nonce: start.restart_nonce,
            hash,
        }),
    }
}

fn canary<'s, 'r>(
    run: &'s mut Run<'r>,
    new: &'s LoadedRelease,
    cur: &'s LoadedRelease,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
    replicas: u32,
    c: &'s kubeify_core::deploy::kubernetes::Canary,
) -> BoxFuture<'s, Outcome> {
    Box::pin(canary_inner(run, new, cur, recorded, replicas, c))
}

async fn canary_inner(
    run: &mut Run<'_>,
    new: &LoadedRelease,
    cur: &LoadedRelease,
    recorded: Option<&kubeify_db::k8s::Workload>,
    replicas: u32,
    c: &kubeify_core::deploy::kubernetes::Canary,
) -> Outcome {
    let slug = run.ctx.resource.slug.clone();
    let stable = serving_workload(&slug, recorded);
    let canary_name = format!("{slug}-canary");
    // Every port the routes target (each is its own Traefik service).
    let mut ports: Vec<u16> = run.ctx.routes.iter().map(|r| r.target_port).collect();
    if ports.is_empty() {
        ports.push(new.spec.ports.first().map_or(80, |p| p.container_port));
    }
    let svc = super::metrics::traefik_services(run.ns(), &canary_name, &ports);
    let mut completed = 0;
    let mut metrics_noted = false;
    let nonce = recorded.and_then(|w| w.restart_nonce.clone());
    while let CanaryPhase::Step {
        weight,
        pause_seconds: pause,
        ..
    } = canary_phase(c, completed)
    {
        let layout = Layout {
            tracks: vec![
                track(
                    stable.clone(),
                    0,
                    replicas_of(&cur.spec, replicas),
                    Some((l::TRACK, "stable")),
                ),
                track(
                    canary_name.clone(),
                    1,
                    Some(canary_replicas(replicas.max(1), weight)),
                    Some((l::TRACK, "canary")),
                ),
            ],
            weights: vec![
                (stable.clone(), 100 - weight),
                (canary_name.clone(), weight),
            ],
            restart_nonce: nonce.clone(),
        };
        run.stage(&format!(
            "Trial step {}: {weight}% of traffic",
            completed + 1
        ))
        .await;
        if let Err(m) = run.apply(&[cur, new], &layout, false).await {
            let _ = abort_canary(run, cur, recorded, replicas, &m).await;
            return failed("kubernetes_apply_failed", m, true);
        }
        if let Progress::Failed(m) | Progress::Waiting(m) = run.wait(&canary_name).await {
            let kept = abort_canary(
                run,
                cur,
                recorded,
                replicas,
                &format!("The trial version didn’t become ready. Details: {m}"),
            )
            .await;
            return failed("canary_failed", m, kept);
        }
        run.log(&format!(
            "Sending {weight}% of traffic to the trial version for {pause} seconds."
        ))
        .await;
        let before =
            super::metrics::read(&run.client, &run.ctx.target.cluster.ingress_namespace, &svc)
                .await;
        let restarts_before = canary_restarts(run, &canary_name).await;
        let until = tokio::time::Instant::now() + Duration::from_secs(u64::from(pause));
        while tokio::time::Instant::now() < until {
            tokio::select! {
                () = run.cancel.cancelled() => {
                    let kept = abort_canary(run, cur, recorded, replicas, "cancelled").await;
                    return failed("cancelled", "cancelled", kept);
                }
                () = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
            let p = apply::workload_progress(
                &run.client,
                run.ns(),
                Kind::Deployment,
                &canary_name,
                run.ctx.resource.id.as_uuid(),
            )
            .await;
            let restarts = super::status::restarts_since(
                &restarts_before,
                &canary_restarts(run, &canary_name).await,
            );
            let unhealthy = match p {
                Ok(Progress::Failed(m)) => Some(m),
                Ok(Progress::Waiting(m)) => Some(format!(
                    "The trial version is no longer ready. Details: {m}"
                )),
                _ if restarts > 0 => Some(format!("The trial version restarted {restarts} times.")),
                _ => None,
            };
            if let Some(m) = unhealthy {
                let kept = abort_canary(run, cur, recorded, replicas, &m).await;
                return failed("canary_failed", m, kept);
            }
        }
        if let Some(max) = c.max_error_rate_percent {
            let after =
                super::metrics::read(&run.client, &run.ctx.target.cluster.ingress_namespace, &svc)
                    .await;
            match (before, after) {
                (Some(b), Some(a)) => match judge_error_rate(b, a, max, c.min_requests) {
                    ErrorRateVerdict::Fail {
                        rate_percent,
                        requests,
                    } => {
                        let m = format!(
                            "The trial version failed {rate_percent:.1}% of {requests} requests. The limit is {max}%."
                        );
                        let kept = abort_canary(run, cur, recorded, replicas, &m).await;
                        return failed("canary_error_rate", m, kept);
                    }
                    ErrorRateVerdict::Pass {
                        rate_percent,
                        requests,
                    } => {
                        run.log(&format!(
                            "Errors on {rate_percent:.1}% of {requests} requests."
                        ))
                        .await;
                    }
                    ErrorRateVerdict::TooFewRequests { requests } => {
                        run.log(&format!(
                            "Only {requests} requests reached the trial version. Kubeify used health checks to decide whether to continue."
                        ))
                        .await;
                    }
                },
                _ if !metrics_noted => {
                    metrics_noted = true;
                    run.log("Kubeify couldn’t read web traffic measurements. Only copy health checks will determine whether the trial continues.").await;
                }
                _ => {}
            }
        }
        completed += 1;
    }
    // Promote: the stable workload takes the new release while the canary
    // keeps its share, then the canary goes.
    run.stage("Switching to the trial version").await;
    let last = c.steps.last().map_or(50, |s| s.weight_percent);
    let promote = Layout {
        tracks: vec![
            track(
                stable.clone(),
                0,
                replicas_of(&new.spec, replicas),
                Some((l::TRACK, "stable")),
            ),
            track(
                canary_name.clone(),
                0,
                Some(canary_replicas(replicas.max(1), last)),
                Some((l::TRACK, "canary")),
            ),
        ],
        weights: vec![(stable.clone(), 100 - last), (canary_name.clone(), last)],
        restart_nonce: nonce.clone(),
    };
    if let Err(m) = run.apply(&[new], &promote, false).await {
        let kept = abort_canary(run, cur, recorded, replicas, &m).await;
        return failed("kubernetes_apply_failed", m, kept);
    }
    if let Progress::Failed(m) | Progress::Waiting(m) = run.wait(&stable).await {
        let kept = abort_canary(run, cur, recorded, replicas, &m).await;
        return failed("rollout_failed", m, kept);
    }
    let done = Layout {
        tracks: vec![track(
            stable.clone(),
            0,
            replicas_of(&new.spec, replicas),
            Some((l::TRACK, "stable")),
        )],
        weights: Vec::new(),
        restart_nonce: nonce.clone(),
    };
    let hash = match run.apply(&[new], &done, true).await {
        Ok(h) => h,
        Err(m) => return failed("kubernetes_apply_failed", m, false),
    };
    if let Err(m) = run.hook(new, "post").await {
        let kept = roll_back(run, Some(cur), recorded, replicas, &m, None).await;
        return failed("post_deploy_failed", m, kept);
    }
    Outcome {
        end: ok_end(),
        record: Some(Recorded {
            release: Some(new.id),
            strategy: "canary",
            active_color: None,
            standby: None,
            replicas,
            stopped: false,
            restart_nonce: nonce,
            hash,
        }),
    }
}

async fn canary_restarts(run: &Run<'_>, workload: &str) -> std::collections::BTreeMap<String, i64> {
    super::status::restarts(
        &run.client,
        run.ns(),
        run.ctx.resource.id.as_uuid(),
        workload,
    )
    .await
}

/// Sends all traffic back to the stable release and removes the canary.
fn abort_canary<'s>(
    run: &'s Run<'_>,
    cur: &'s LoadedRelease,
    recorded: Option<&'s kubeify_db::k8s::Workload>,
    replicas: u32,
    why: &'s str,
) -> BoxFuture<'s, bool> {
    Box::pin(abort_canary_inner(run, cur, recorded, replicas, why))
}

async fn abort_canary_inner(
    run: &Run<'_>,
    cur: &LoadedRelease,
    recorded: Option<&kubeify_db::k8s::Workload>,
    replicas: u32,
    why: &str,
) -> bool {
    run.log(&format!(
        "Sending all traffic back to the stable version. Details: {why}"
    ))
    .await;
    let stable = serving_workload(&run.ctx.resource.slug, recorded);
    let layout = Layout {
        tracks: vec![track(
            stable,
            0,
            replicas_of(&cur.spec, replicas),
            Some((l::TRACK, "stable")),
        )],
        weights: Vec::new(),
        restart_nonce: recorded.and_then(|w| w.restart_nonce.clone()),
    };
    let restore = Run {
        state: run.state,
        d: run.d,
        ctx: run.ctx.clone(),
        client: run.client.clone(),
        cancel: CancellationToken::new(),
        stages: &mut Value::Null,
        timeout: run.timeout,
        stopping: false,
    };
    match restore.apply(&[cur], &layout, true).await {
        Ok(_) => {
            restore
                .log("Kubeify removed the trial version. All traffic goes to the stable version.")
                .await;
            true
        }
        Err(m) => {
            restore
                .log(&format!(
                    "Kubeify couldn’t remove the trial version. Details: {m}"
                ))
                .await;
            false
        }
    }
}

/// The objects a resource's current release renders to (YAML view,
/// override validation, the drift reconciler). `patches`: override the
/// release's own patches (validation of new patches).
pub async fn current_objects(
    state: &AppState,
    resource: &Resource,
    target: EnvironmentTarget,
    patches: Option<Vec<OverridePatch>>,
) -> Result<(Context, Vec<Object>, Vec<Object>), CoreError> {
    let recorded = kubeify_db::k8s::get(&state.pool, resource.id).await?;
    let release_id = recorded
        .as_ref()
        .and_then(|w| w.release_id)
        .or(resource.current_deployment_id);
    let d = match release_id {
        Some(id) => ddb::get_deployment(&state.pool, id).await?,
        None => None,
    };
    let spec: ResourceSpec =
        serde_json::from_value(resource.spec.clone()).map_err(CoreError::internal)?;
    let mut rel = match &d {
        Some(d) if d.image_digest.is_some() => load_release(state, d).await?,
        // Never deployed: render the saved spec with an empty environment
        // (what the next deploy would create, minus variables).
        _ => LoadedRelease {
            id: DeploymentId::from_uuid(Uuid::nil()),
            image: spec.image().unwrap_or("<built at deploy>").to_owned(),
            spec: spec.clone(),
            bundle: SecretBundle::default(),
            overrides: snapshot_overrides(&json!({"kubernetes": {"overrides":
                kubeify_db::k8s::overrides(&state.pool, resource.id)
                    .await?
                    .map_or(Value::Null, |o| o.patches)}}))?,
        },
    };
    if let Some(p) = patches {
        rel.overrides = p;
    }
    let mut ctx = Context::load_boxed(state, resource, target, &rel.spec, Some(&rel.image)).await?;
    // The cluster's own high PriorityClasses (as a deploy applies them): the
    // YAML view, validation and the reconciler show the same quota.
    if let Ok(client) = client(state, ctx.target.cluster.cluster_id).await {
        ctx.priority_classes = apply::high_priority_classes(&client).await;
    }
    let w = recorded.as_ref();
    let workload = serving_workload(&resource.slug, w);
    let color = w
        .filter(|w| w.strategy == "blue_green")
        .and_then(|w| w.active_color.clone());
    let stopped = w.is_some_and(|w| w.stopped) || resource.desired_state == "stopped";
    let replicas = w.map_or(rel.spec.replicas, |w| {
        u32::try_from(w.replicas).unwrap_or(1)
    });
    if stopped {
        rel.spec.kubernetes.autoscaling = None;
    }
    let mut releases = vec![rel];
    let mut layout = Layout {
        tracks: vec![track(
            workload,
            0,
            if stopped {
                Some(0)
            } else {
                replicas_of(&releases[0].spec, replicas)
            },
            color.as_deref().map(|c| (l::COLOR, c)),
        )],
        weights: Vec::new(),
        restart_nonce: w.and_then(|w| w.restart_nonce.clone()),
    };
    // Blue-green keeps the standby color at zero.
    if let (Some(c), Some(sid)) = (color.as_deref(), w.and_then(|w| w.standby_release_id))
        && let Some(sd) = ddb::get_deployment(&state.pool, sid).await?
        && let Ok(sr) = load_release(state, &sd).await
    {
        releases.push(sr);
        layout.tracks.push(track(
            format!("{}-{}", resource.slug, other_color(c)),
            1,
            Some(0),
            Some((l::COLOR, other_color(c))),
        ));
    }
    let refs: Vec<&LoadedRelease> = releases.iter().collect();
    let objects = ctx.render(&refs, &layout).map_err(|m| {
        CoreError::InvalidInput(vec![kubeify_core::error::FieldError {
            field: "patches".into(),
            code: "render_failed".into(),
            message: m,
        }])
    })?;
    let env = ctx.environment_objects();
    Ok((ctx, env, objects))
}

/// The server a Kubernetes-mode deployment uses for builds and image
/// pinning (`deployments.server_id`): the resource's build server, else
/// any online server with Docker (dedicated build servers first). Refuses
/// compose stacks (Docker mode only) and environments without a cluster.
pub async fn anchor_server(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
) -> Result<kubeify_core::ServerId, crate::error::ApiError> {
    let not_placed = || -> crate::error::ApiError {
        CoreError::Conflict("Choose a server for this resource first.".into()).into()
    };
    if target(state, resource.environment_id).await?.is_none() {
        return Err(not_placed());
    }
    if matches!(spec.source, Some(kubeify_core::deploy::Source::Compose(_))) {
        return Err(CoreError::Conflict(
            "Compose needs Docker mode. Deploy each service separately in Kubernetes.".into(),
        )
        .into());
    }
    // Image sources only pin the image's digest: any server with Docker
    // that may hold the org's registry credentials (a dedicated build
    // server first).
    if !crate::deploy::snapshot::needs_build(spec) {
        let servers = kubeify_db::servers::list_servers(&state.pool, false).await?;
        return pick_pull_server(&servers, resource.org_id).ok_or_else(|| {
            crate::error::ApiError::from(CoreError::Conflict(
                "To find the image, connect a shared server or one reserved for this organization with Docker running."
                    .into(),
            ))
        });
    }
    crate::deploy::build::choose_builder(state, resource, spec, None)
        .await
        .map_err(|(code, msg)| {
            crate::error::ApiError::from(CoreError::Conflict(format!(
                "No server can build or download this image for the cluster ({code}). Details: {msg}"
            )))
        })
}

/// The server that resolves an image's digest for a Kubernetes-mode
/// release: online, Docker running, and shared or dedicated to `org` (it
/// receives the org's registry credentials); dedicated build servers
/// first.
#[must_use]
pub fn pick_pull_server(
    servers: &[kubeify_db::servers::Server],
    org: kubeify_core::OrgId,
) -> Option<kubeify_core::ServerId> {
    let mut ready: Vec<_> = servers
        .iter()
        .filter(|s| {
            s.status == kubeify_db::servers::ServerStatus::Online
                && s.dedicated_org_id.is_none_or(|o| o == org)
                && s.facts
                    .as_ref()
                    .is_some_and(|f| f["docker"]["state"] == "running")
        })
        .collect();
    ready.sort_by_key(|s| s.purpose != kubeify_core::deploy::build::ServerPurpose::Builds);
    ready.first().map(|s| s.id)
}

/// Adds the Kubernetes parts of a new snapshot: the resource's override
/// patches (so approvals cover them and rollbacks re-apply them).
pub async fn snapshot_extras(
    state: &AppState,
    resource: &Resource,
    config: &mut Value,
) -> Result<(), crate::error::ApiError> {
    if target(state, resource.environment_id).await?.is_none() {
        return Ok(());
    }
    let patches = kubeify_db::k8s::overrides(&state.pool, resource.id)
        .await?
        .map_or(Value::Array(Vec::new()), |o| o.patches);
    config["kubernetes"] = json!({"overrides": patches});
    Ok(())
}

/// JSON for the result column of a Kubernetes deployment.
#[must_use]
pub fn result_json(namespace: &str, strategy: &str) -> Value {
    json!({"kubernetes": {"namespace": namespace, "strategy": strategy}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_planned_claims_are_never_created_by_a_rollout() {
        let obj = |kind, name: &str| Object {
            kind,
            name: name.to_owned(),
            namespace: Some("ns".into()),
            body: json!({}),
            sensitive: false,
            legacy_name: None,
        };
        let objects = vec![
            obj(Kind::PersistentVolumeClaim, "files-data"),
            obj(Kind::PersistentVolumeClaim, "files-cache"),
            obj(Kind::Deployment, "files"),
        ];
        let planned = vec!["files-data".to_owned()];
        // Nothing planned: everything applies.
        assert_eq!(restore_held(&objects, &[], false).unwrap(), objects);
        // A rollout waits (final council round 3, Sol #2).
        let e = restore_held(&objects, &planned, false).unwrap_err();
        assert!(e.contains("files-data"), "{e}");
        // A stop scales down without the claim a restore replaces.
        let names: Vec<String> = restore_held(&objects, &planned, true)
            .unwrap()
            .into_iter()
            .map(|o| o.name)
            .collect();
        assert_eq!(names, ["files-cache", "files"]);
        // A Deployment named like the claim is not held.
        let other = vec![obj(Kind::Deployment, "files-data")];
        assert_eq!(restore_held(&other, &planned, false).unwrap(), other);
    }

    #[test]
    fn canary_replica_counts() {
        assert_eq!(canary_replicas(4, 10), 1);
        assert_eq!(canary_replicas(4, 50), 2);
        assert_eq!(canary_replicas(10, 25), 3);
        assert_eq!(canary_replicas(1, 99), 1);
    }

    #[test]
    fn colors() {
        assert_eq!(other_color("blue"), "green");
        assert_eq!(other_color("green"), "blue");
        assert_eq!(serving_workload("web", None), "web");
    }

    #[test]
    fn main_workload_patches_follow_colors() {
        let p = OverridePatch {
            target: "Deployment/web".into(),
            patch_type: overrides::PatchType::Merge,
            patch: json!({}),
        };
        let mk = |name: &str| Object {
            kind: Kind::Deployment,
            name: name.into(),
            namespace: None,
            body: json!({}),
            sensitive: false,
            legacy_name: None,
        };
        let out = expand_overrides(
            std::slice::from_ref(&p),
            "web",
            &[mk("web-blue"), mk("web-green")],
        );
        assert_eq!(
            out.iter().map(|p| p.target.as_str()).collect::<Vec<_>>(),
            vec!["Deployment/web-blue", "Deployment/web-green"]
        );
        let same = expand_overrides(&[p], "web", &[mk("web")]);
        assert_eq!(same[0].target, "Deployment/web");
    }

    fn rel(n: u8, patches: Vec<OverridePatch>) -> LoadedRelease {
        LoadedRelease {
            id: DeploymentId::from_uuid(Uuid::from_bytes([n; 16])),
            spec: ResourceSpec::default(),
            image: format!("img:{n}"),
            bundle: SecretBundle::default(),
            overrides: patches,
        }
    }

    fn mem(target: &str, mi: u32) -> OverridePatch {
        OverridePatch {
            target: target.into(),
            patch_type: overrides::PatchType::Merge,
            patch: json!({"metadata": {"annotations": {"mem": mi.to_string()}}}),
        }
    }

    fn targets(p: &[OverridePatch]) -> Vec<(String, Value)> {
        let mut v: Vec<(String, Value)> = p
            .iter()
            .map(|p| {
                (
                    p.target.clone(),
                    p.patch["metadata"]["annotations"]["mem"].clone(),
                )
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// GLM F1 / DS F3: a canary runs the new release's patches, the stable
    /// track the current release's; non-workload patches follow the
    /// primary track.
    #[test]
    fn canary_tracks_get_their_own_release_patches() {
        let cur = rel(1, vec![mem("Deployment/web", 256), mem("Service/web", 1)]);
        let new = rel(2, vec![mem("Deployment/web", 512), mem("Service/web", 2)]);
        let layout = Layout {
            tracks: vec![
                track("web".into(), 0, Some(2), None),
                track("web-canary".into(), 1, Some(1), None),
            ],
            ..Layout::default()
        };
        let p = release_patches(&[&cur, &new], &layout, "web");
        assert_eq!(
            targets(&p),
            vec![
                ("Deployment/web".into(), json!("256")),
                ("Deployment/web-canary".into(), json!("512")),
                ("Service/web".into(), json!("1")),
            ]
        );
    }

    /// Blue-green with changed patches: each color keeps its release's
    /// patches through the start, switch and roll-back layouts.
    #[test]
    fn blue_green_colors_keep_their_release_patches() {
        let old = rel(1, vec![mem("Deployment/web", 256)]);
        let new = rel(2, vec![mem("Deployment/web", 1024)]);
        // Start: blue (old) serves, green (new) starts.
        let start = Layout {
            tracks: vec![
                track("web-blue".into(), 0, Some(2), None),
                track("web-green".into(), 1, Some(2), None),
            ],
            ..Layout::default()
        };
        let p = release_patches(&[&old, &new], &start, "web");
        assert_eq!(
            targets(&p),
            vec![
                ("Deployment/web-blue".into(), json!("256")),
                ("Deployment/web-green".into(), json!("1024")),
            ]
        );
        // Switch: green first; the template of green does not change.
        let switch = Layout {
            tracks: vec![
                track("web-green".into(), 0, Some(2), None),
                track("web-blue".into(), 1, Some(0), None),
            ],
            ..Layout::default()
        };
        let p2 = release_patches(&[&new, &old], &switch, "web");
        assert_eq!(targets(&p), targets(&p2));
    }

    /// DS F6: a patch saved for a color (or the canary) is the main
    /// workload's: it applies after a switch to rolling, where only
    /// `Deployment/web` exists.
    #[test]
    fn color_targeted_patches_survive_a_strategy_change() {
        let r = rel(
            1,
            vec![
                mem("Deployment/web-blue", 300),
                mem("Deployment/web-canary", 9),
            ],
        );
        assert_eq!(
            normalize_targets(&r.overrides, "web")
                .iter()
                .map(|p| p.target.as_str())
                .collect::<Vec<_>>(),
            vec!["Deployment/web", "Deployment/web"]
        );
        let rolling = Layout {
            tracks: vec![track("web".into(), 0, Some(1), None)],
            ..Layout::default()
        };
        let p = release_patches(&[&r], &rolling, "web");
        assert!(p.iter().all(|p| p.target == "Deployment/web"), "{p:?}");
        // Another resource's names are left alone.
        let other = normalize_targets(&[mem("Deployment/webx-blue", 1)], "web");
        assert_eq!(other[0].target, "Deployment/webx-blue");
    }
}
