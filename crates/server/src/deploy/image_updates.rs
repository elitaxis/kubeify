//! Image updates (decision n68): an opt-in, per resource watch of the image
//! tags a resource runs, rolled out through the normal deploy pipeline when
//! a tag points at a new digest.
//!
//! ```text
//!  housekeeping (maintenance leader, every tick)
//!    └─ claim due watches (next check = now + interval × 0.9–1.1)
//!         └─ job `image_update.check` per resource (any instance)
//!              ├─ eligible?   image source by tag, or compose services by tag;
//!              │              never digests, built images or databases
//!              ├─ HEAD /v2/<repo>/manifests/<tag>   (registry credentials;
//!              │              bearer/basic challenge; 429 → Retry-After)
//!              └─ new digest → ops::start(Deploy, origin image_update)
//!                   snapshot = the current release's, only the checked
//!                   services re-pinned (`image_update.{base,pins}`);
//!                   freeze windows, allowed sources, policies, quotas,
//!                   approvals, health gate and automatic rollback apply
//!  execution  (deploy job, also after an approval delay)
//!              ├─ the release it was made from still current and still
//!              │   running the checked tags? else skipped
//!              │   (`configuration_changed`; the watch shows `skipped`)
//!              ├─ no build: built services keep the release's images
//!              └─ pulls `repo:tag@sha256:<checked>`: exactly what was checked
//! ```
//!
//! - Only the tag the current release was deployed from is watched, and an
//!   update ships only that: its deployment is the running release's
//!   snapshot (compose file, built images, environment and settings as
//!   deployed) with the checked services re-pinned. Settings saved but not
//!   deployed (another service's image, variables) are never shipped by an
//!   image update.
//! - The deployment pulls the digests the check found (pinned in its
//!   snapshot as `image_update.pins`), never what the tag points at later.
//! - A digest set is deployed once: when its deployment fails, the next
//!   new digest starts another (no retry loop against a broken image).
//! - Registry requests go through the notification channels' SSRF guard
//!   (no loopback, link-local, metadata or Kubeify's own networks unless
//!   allowed) and never follow redirects. `HEAD` manifest requests do not
//!   count against Docker Hub's pull limit.
//! - Credentials only go to the registry's own origin (scheme, host and
//!   port). A bearer token realm on another origin receives them only when
//!   it is the known token service of that registry ([`TOKEN_SERVICES`]);
//!   any other realm is asked for an anonymous token.

use std::time::Duration;

use base64::Engine as _;
use kubeify_core::authz::Actor;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeployOrigin, OriginKind, ResourceKind, Source, Trigger};
use kubeify_core::validate::image::ImageRef;
use kubeify_core::{DeploymentId, Error as CoreError, ResourceId};
use kubeify_db::DbError;
use kubeify_db::deploy::{self as db, Resource};
use kubeify_db::image_updates::{self as watches, CheckResult, Watch};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use url::Url;

use crate::actor::{Caller, RequestMeta};
use crate::audit::{AuditEntry, record_system};
use crate::error::ApiError;
use crate::notify::net::{SendError, guarded_request};
use crate::state::AppState;

/// Who image update deployments are requested by.
pub const ACTOR_LABEL: &str = "system:image-updates";
/// Default time between checks.
pub const DEFAULT_INTERVAL_SECONDS: i32 = 3600;
/// Shortest interval (registries rate-limit; a tag rarely moves faster).
pub const MIN_INTERVAL_SECONDS: i32 = 300;
/// Longest interval.
pub const MAX_INTERVAL_SECONDS: i32 = 7 * 86_400;
/// Most watches one housekeeping tick queues.
const CHECKS_PER_TICK: i64 = 25;
/// The manifest types asked for: an index (multi-platform) digest is what
/// `docker pull` records, so it is preferred.
const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
                      application/vnd.docker.distribution.manifest.list.v2+json, \
                      application/vnd.oci.image.manifest.v1+json, \
                      application/vnd.docker.distribution.manifest.v2+json";
/// Largest manifest read when a registry sends no digest header.
const MAX_MANIFEST: usize = 4 * 1024 * 1024;

/// Checks one resource's watched images.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageCheckJob {
    /// The resource.
    pub resource_id: ResourceId,
}

impl Job for ImageCheckJob {
    const KIND: &'static str = "image_update.check";
    // The next check comes at the next interval anyway.
    const MAX_ATTEMPTS: u32 = 1;
}

/// Handler for [`ImageCheckJob`].
#[derive(Debug, Clone)]
pub struct ImageCheckHandler {
    /// Server state.
    pub state: AppState,
}

impl JobHandler for ImageCheckHandler {
    type Job = ImageCheckJob;

    async fn handle(&self, job: ImageCheckJob, _ctx: JobContext) -> Result<(), JobError> {
        check(&self.state, job.resource_id, false)
            .await
            .map_err(|e| JobError::permanent(problem_text(&e)))
    }
}

/// Queues the checks that are due (maintenance leader).
pub async fn schedule(state: &AppState) -> Result<usize, DbError> {
    let due = watches::claim_due(&state.pool, CHECKS_PER_TICK).await?;
    let stamp = OffsetDateTime::now_utc().unix_timestamp();
    for id in &due {
        state
            .queue
            .enqueue(
                &ImageCheckJob { resource_id: *id },
                EnqueueOptions::new().idempotency_key(format!("image-check:{id}:{stamp}")),
            )
            .await?;
    }
    Ok(due.len())
}

/// One image a resource's watch follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Watched {
    /// Compose stacks: the service.
    pub service: Option<String>,
    /// The reference as configured (a tag).
    pub image: String,
    /// The digest the current release runs (`sha256:…`).
    pub current_digest: Option<String>,
}

/// A digest an image update checked: its deployment pulls exactly this
/// (kept in the snapshot as `image_update.pins`, also while it waits for
/// approval).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePin {
    /// Compose stacks: the service.
    pub service: Option<String>,
    /// The reference as configured (a tag).
    pub image: String,
    /// The digest the check found (`sha256:…`).
    pub digest: String,
}

/// The snapshot key the pins are kept under (with `base`, the release the
/// deployment re-pins).
pub const PINS_KEY: &str = "image_update";

/// The pins of an image update's snapshot (`None`: not an image update).
#[must_use]
pub fn pins_of(config: &Value) -> Option<Vec<ImagePin>> {
    serde_json::from_value(config.get(PINS_KEY)?.get("pins")?.clone()).ok()
}

/// The release an image update's snapshot was made from.
#[must_use]
pub fn base_of(config: &Value) -> Option<DeploymentId> {
    serde_json::from_value(config.get(PINS_KEY)?.get("base")?.clone()).ok()
}

/// `repo:tag@sha256:…`: the tag as configured, pulled by the checked
/// digest.
#[must_use]
pub fn pinned_reference(pin: &ImagePin) -> Option<String> {
    let d = kubeify_core::validate::image::Digest::parse(&pin.digest).ok()?;
    Some(ImageRef::parse(&pin.image).ok()?.with_digest(d).to_string())
}

/// The code a skipped image update ends with.
pub const CONFIGURATION_CHANGED: &str = "configuration_changed";

/// The code of an image update's request skipped because the resource was
/// scaled while it waited (Sol R4 L1).
pub const REPLICAS_CHANGED: &str = "replicas_changed";

/// Turns `config`, the snapshot of the release `base` (as it was deployed:
/// its compose services, built images, environment and settings), into an
/// image update's: only the checked services pull again, by the checked
/// digests (the deploy job pins them, [`pinned_reference`]); every other
/// service keeps the exact image the release runs and nothing is built.
/// Settings saved since `base` but not deployed are not part of it.
///
/// # Errors
///
/// The message to skip the update with: the release does not run a
/// checked service or tag.
pub fn repin_snapshot(
    config: &mut Value,
    base: DeploymentId,
    pins: &[ImagePin],
    key: Option<&str>,
) -> Result<(), String> {
    let changed =
        |what: String| format!("Skipped because settings changed after the image check. {what}");
    if let Some(services) = config["compose"]["services"].as_array_mut() {
        for p in pins {
            let Some(name) = p.service.as_deref() else {
                return Err(changed(
                    "Choose an image for each service in the Compose file.".into(),
                ));
            };
            let svc = services
                .iter_mut()
                .find(|s| s["name"].as_str() == Some(name))
                .ok_or_else(|| changed(format!("This version has no service named {name}.")))?;
            if svc["built"].as_bool() == Some(true)
                || svc["requested_image"].as_str() != Some(p.image.as_str())
            {
                return Err(changed(format!(
                    "Service {name} in this version doesn’t download {}.",
                    p.image
                )));
            }
            // Pulled again by the deploy job, by the checked digest.
            svc["image"] = Value::String(p.image.clone());
        }
    } else if pins.len() != 1 || pins[0].service.is_some() {
        return Err(changed("This version doesn’t use Compose.".into()));
    }
    if let Some(o) = config.as_object_mut() {
        o.remove("image_digest");
    }
    config[PINS_KEY] = json!({ "base": base, "pins": pins });
    if let Some(k) = key {
        config[PINS_KEY]["key"] = Value::String(k.to_owned());
    }
    Ok(())
}

/// The watch key an image update's snapshot was started for (see
/// [`skipped`]).
#[must_use]
pub fn key_of(config: &Value) -> Option<String> {
    config
        .get(PINS_KEY)?
        .get("key")?
        .as_str()
        .map(str::to_owned)
}

fn pin_set(pins: &[ImagePin]) -> std::collections::BTreeSet<(Option<String>, String)> {
    pins.iter()
        .map(|p| (p.service.clone(), p.image.clone()))
        .collect()
}

fn describe(set: &std::collections::BTreeSet<(Option<String>, String)>) -> String {
    if set.is_empty() {
        return "nothing".into();
    }
    set.iter()
        .map(|(s, i)| {
            s.as_ref()
                .map_or_else(|| i.clone(), |s| format!("{s}: {i}"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether an image update's deployment (snapshot `config`) still applies
/// to `r`: the release it was made from is still the current one and still
/// runs the checked tags; else why not.
///
/// # Errors
///
/// Database errors; `Ok(Err(message))` when it no longer applies.
pub async fn still_current(
    state: &AppState,
    r: &Resource,
    config: &Value,
    pins: &[ImagePin],
) -> Result<Result<(), String>, DbError> {
    if base_of(config).is_none() || base_of(config) != r.current_deployment_id {
        return Ok(Err(
            "Skipped because a deploy, rollback or update replaced the running version after the image check."
                .into(),
        ));
    }
    check_current(state, r, pins).await
}

/// Whether the resource's current release still runs the tags the image
/// update checked (no deploy or settings change of its images happened
/// since); else why not.
///
/// # Errors
///
/// Database errors; `Ok(Err(message))` when it changed.
pub async fn check_current(
    state: &AppState,
    r: &Resource,
    pins: &[ImagePin],
) -> Result<Result<(), String>, DbError> {
    let watched = match watched(state, r).await? {
        Ok(w) => w,
        Err(why) => {
            return Ok(Err(format!(
                "Skipped because settings changed after the image check. {why}"
            )));
        }
    };
    let now: std::collections::BTreeSet<_> =
        watched.into_iter().map(|w| (w.service, w.image)).collect();
    let want = pin_set(pins);
    Ok(if now == want {
        Ok(())
    } else {
        Err(format!(
            "Skipped because settings changed. Kubeify checked {}, but {} is running now.",
            describe(&want),
            describe(&now)
        ))
    })
}

/// Records on the watch that its deployment (or request) did not run
/// (`skipped`) and releases its key `key` (Sol R3 F1): the digest set was
/// never rolled out, so a later check that finds it again (once the
/// release runs the watched tags again) starts another update.
pub async fn skipped(state: &AppState, id: ResourceId, message: &str, key: Option<&str>) {
    let done = async {
        let mut tx = state.pool.begin().await?;
        skip_in(&mut tx, id, message, key).await?;
        tx.commit().await?;
        Ok::<_, DbError>(())
    }
    .await;
    if let Err(e) = done {
        tracing::warn!(resource = %id, error = %e, "cannot record a skipped image update");
    }
}

/// Reason code returned when an in-flight image update check finds that the
/// watch was turned off before a deployment or approval request was stored.
pub const WATCH_DISABLED: &str = "image_updates_disabled";

/// Verifies under the caller's resource lock that automatic image updates are
/// still enabled before inserting an image-update deployment or approval
/// request. Non-image-update operations are unaffected.
///
/// # Errors
///
/// Returns a conflict with reason [`WATCH_DISABLED`] if the watch was disabled,
/// or a database error.
pub async fn ensure_enabled_in(
    conn: &mut sqlx::PgConnection,
    id: ResourceId,
    trigger: Trigger,
    config: &Value,
) -> Result<(), ApiError> {
    if started_key(trigger, config).is_none() {
        return Ok(());
    }
    if watches::get(&mut *conn, id)
        .await?
        .is_some_and(|w| w.enabled)
    {
        return Ok(());
    }
    Err(crate::auth::with_reason(
        CoreError::Conflict("Automatic image updates were turned off.".into()),
        WATCH_DISABLED,
    ))
}

/// Records that an image update started the digest set of `config` (the
/// snapshot of the deployment or request being created, with its
/// `trigger`; nothing when it is not an image update — a restart, stop,
/// scale, redeploy or rollback reuses a release's snapshot, which keeps the
/// key of the image update that made it), in the transaction that creates
/// it: a crash
/// between creating the deployment and recording this could otherwise
/// lose the record (the next check starts the digest set again; replayed
/// by its idempotency key, but then a skip in between leaves it marked) or
/// keep it after the deployment was rolled back. Both or neither persist.
///
/// # Errors
///
/// Database errors.
pub async fn started_in(
    conn: &mut sqlx::PgConnection,
    id: ResourceId,
    trigger: Trigger,
    config: &Value,
    deployment: Option<DeploymentId>,
) -> Result<(), DbError> {
    let Some(key) = started_key(trigger, config) else {
        return Ok(());
    };
    watches::record(
        &mut *conn,
        id,
        &CheckResult {
            result: "update_found",
            message: Some("An update to a new image version is in progress."),
            latest: None,
            triggered: Some(&key),
            deployment,
        },
    )
    .await
}

/// The watch key `config` starts as an image update: only a deploy with
/// pins is one (see [`started_in`]).
fn started_key(trigger: Trigger, config: &Value) -> Option<String> {
    (trigger == Trigger::Deploy && pins_of(config).is_some())
        .then(|| key_of(config))
        .flatten()
}

/// [`skipped`] in `conn`'s transaction: called in the transaction that
/// ends the deployment or request (Sol R4 L2), so a crash between the two
/// cannot leave the digest set marked as rolled out.
///
/// # Errors
///
/// Database errors.
pub async fn skip_in(
    conn: &mut sqlx::PgConnection,
    id: ResourceId,
    message: &str,
    key: Option<&str>,
) -> Result<(), DbError> {
    watches::record(
        &mut *conn,
        id,
        &CheckResult {
            result: "skipped",
            message: Some(message),
            latest: None,
            triggered: None,
            deployment: None,
        },
    )
    .await?;
    if let Some(k) = key {
        watches::release(&mut *conn, id, k, &request_key(k)).await?;
    }
    Ok(())
}

/// The idempotency key of the deployment (or request) an image update of
/// the digest set `key` starts.
#[must_use]
pub fn request_key(key: &str) -> String {
    format!(
        "image-update:{}",
        hex::encode(&Sha256::digest(key.as_bytes())[..12])
    )
}

fn digest_of(pinned: &str) -> Option<String> {
    pinned
        .split_once('@')
        .map(|(_, d)| d.to_owned())
        .filter(|d| d.starts_with("sha256:"))
}

/// What a resource's watch follows, or why it follows nothing (checked
/// without contacting a registry).
pub async fn watched(
    state: &AppState,
    r: &Resource,
) -> Result<Result<Vec<Watched>, String>, DbError> {
    let Ok(kind) = r.kind() else {
        return Ok(Err("This resource doesn’t use images.".into()));
    };
    if kind == ResourceKind::Database {
        return Ok(Err(
            "Change database versions in the database settings.".into()
        ));
    }
    if !kind.runs_containers() {
        return Ok(Err("This resource doesn’t use images.".into()));
    }
    let Ok(spec) = serde_json::from_value::<ResourceSpec>(r.spec.clone()) else {
        return Ok(Err("Kubeify couldn’t read this resource’s settings.".into()));
    };
    let current = match r.current_deployment_id {
        Some(id) => db::get_deployment(&state.pool, id).await?,
        None => None,
    };
    match &spec.source {
        Some(Source::Image { image }) => {
            let Ok(parsed) = ImageRef::parse(image) else {
                return Ok(Err("Check the image name and version.".into()));
            };
            if parsed.is_pinned() {
                return Ok(Err("This image uses an exact version and won’t update automatically.".into()));
            }
            let Some(d) = current else {
                return Ok(Err("Deploy once to start checking for updates.".into()));
            };
            if d.image.as_deref() != Some(image.as_str()) {
                return Ok(Err(
                    "The image changed since the last deploy. Deploy again to watch the new version tag."
                        .into(),
                ));
            }
            Ok(Ok(vec![Watched {
                service: None,
                image: image.clone(),
                current_digest: d.image_digest.as_deref().and_then(digest_of),
            }]))
        }
        Some(Source::Compose(_)) => {
            let Some(d) = current else {
                return Ok(Err("Deploy once to start checking for updates.".into()));
            };
            let mut out = Vec::new();
            for svc in d.config["compose"]["services"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if svc["built"].as_bool() == Some(true) {
                    continue;
                }
                // Releases from before image updates did not keep the tag.
                let Some(requested) = svc["requested_image"].as_str() else {
                    continue;
                };
                if ImageRef::parse(requested).is_ok_and(|i| i.is_pinned()) {
                    continue;
                }
                out.push(Watched {
                    service: svc["name"].as_str().map(str::to_owned),
                    image: requested.to_owned(),
                    current_digest: svc["image"].as_str().and_then(digest_of),
                });
            }
            if out.is_empty() {
                return Ok(Err(
                    "No service in this version downloads an image by version tag. Deploy one to start checking for updates.".into(),
                ));
            }
            Ok(Ok(out))
        }
        _ => Ok(Err(
            "Built images change with their source. Kubeify only checks downloaded images for updates.".into(),
        )),
    }
}

/// A registry check that failed.
#[derive(Debug, Clone)]
pub struct RegistryError {
    /// What happened (no credentials).
    pub message: String,
    /// The registry asked to wait (429).
    pub retry_after: Option<Duration>,
}

impl RegistryError {
    fn new(m: impl Into<String>) -> Self {
        Self {
            message: m.into(),
            retry_after: None,
        }
    }
}

impl From<SendError> for RegistryError {
    fn from(e: SendError) -> Self {
        match e {
            SendError::Transient {
                message,
                retry_after,
            } => Self {
                message,
                retry_after,
            },
            SendError::Permanent(m) => Self::new(m),
        }
    }
}

/// `registry-1.docker.io` for Docker Hub, else the reference's registry.
fn api_host(r: &ImageRef) -> String {
    if r.registry() == "docker.io" {
        "registry-1.docker.io".to_owned()
    } else {
        r.registry().to_owned()
    }
}

/// Registries on loopback speak plain HTTP (as the Docker Engine assumes).
fn scheme_for(host: &str) -> &'static str {
    let (bare, _) = kubeify_core::validate::net::split_registry_host(host);
    if bare == "localhost"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        "http"
    } else {
        "https"
    }
}

/// Registries whose token service is on another origin: (registry host,
/// token service host). Their realms receive the registry's credentials
/// over HTTPS on the default port. Docker Hub's registry hosts use
/// `auth.docker.io`; GitLab's registry uses `gitlab.com`. GHCR, Quay,
/// GCR/Artifact Registry, ACR and public ECR serve their token endpoint on
/// the registry host itself (the same origin).
pub const TOKEN_SERVICES: &[(&str, &str)] = &[
    ("registry-1.docker.io", "auth.docker.io"),
    ("index.docker.io", "auth.docker.io"),
    ("registry.gitlab.com", "gitlab.com"),
];

/// Scheme, host and port of a URL (the default port when none is given).
fn origin(u: &Url) -> Option<(String, String, u16)> {
    Some((
        u.scheme().to_owned(),
        u.host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase(),
        u.port_or_known_default()?,
    ))
}

/// Whether a token realm may receive the registry credentials: the
/// registry's exact origin (scheme, host and port), or the known token
/// service of the registry ([`TOKEN_SERVICES`], HTTPS on port 443).
fn realm_trusted(realm: &Url, registry_host: &str) -> bool {
    let scheme = scheme_for(registry_host);
    let Some(registry) = Url::parse(&format!("{scheme}://{registry_host}/"))
        .ok()
        .as_ref()
        .and_then(origin)
    else {
        return false;
    };
    let Some(realm) = origin(realm) else {
        return false;
    };
    if realm == registry {
        return true;
    }
    realm.0 == "https"
        && realm.2 == 443
        && registry.0 == "https"
        && registry.2 == 443
        && TOKEN_SERVICES
            .iter()
            .any(|(reg, svc)| *reg == registry.1 && *svc == realm.1)
}

/// Parses a `WWW-Authenticate` challenge: the scheme and its parameters.
fn parse_challenge(h: &str) -> (String, Vec<(String, String)>) {
    let (scheme, rest) = h.trim().split_once(' ').unwrap_or((h.trim(), ""));
    let mut params = Vec::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let Some((k, after)) = s.split_once('=') else {
            break;
        };
        let k = k.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let after = after.trim_start();
        let (v, rest) = if let Some(q) = after.strip_prefix('"') {
            match q.find('"') {
                Some(i) => (&q[..i], &q[i + 1..]),
                None => (q, ""),
            }
        } else {
            match after.find(',') {
                Some(i) => (&after[..i], &after[i..]),
                None => (after, ""),
            }
        };
        params.push((k, v.to_owned()));
        s = rest.trim_start().trim_start_matches(',').trim_start();
    }
    (scheme.to_ascii_lowercase(), params)
}

fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.clamp(60, 86_400)))
}

fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The digest a tag points at now (a `HEAD` manifest request).
pub async fn remote_digest(
    state: &AppState,
    image: &ImageRef,
    auth: Option<&pb::RegistryAuth>,
) -> Result<String, RegistryError> {
    let tag = image
        .effective_tag()
        .filter(|_| !image.is_pinned())
        .ok_or_else(|| {
            RegistryError::new("This image uses an exact version and won’t update automatically.")
        })?;
    let host = api_host(image);
    let scheme = scheme_for(&host);
    let url = Url::parse(&format!(
        "{scheme}://{host}/v2/{}/manifests/{tag}",
        image.repository()
    ))
    .map_err(|_| RegistryError::new("Check the image registry address."))?;
    let ua = concat!("Kubeify-Image-Updates/", env!("CARGO_PKG_VERSION")).to_owned();
    let basic = auth
        .filter(|a| !a.username.is_empty() && !a.password.is_empty())
        .map(|a| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", a.username, a.password))
            )
        });
    let mut authorization = auth
        .filter(|a| !a.registry_token.is_empty())
        .map(|a| format!("Bearer {}", a.registry_token));
    // At most one auth challenge and one fallback from HEAD to GET,
    // in either order. Both requests respect the same backoff.
    let mut method = reqwest::Method::HEAD;
    let mut challenged = false;
    loop {
        let mut headers = vec![("accept", ACCEPT.to_owned()), ("user-agent", ua.clone())];
        if let Some(a) = &authorization {
            headers.push(("authorization", a.clone()));
        }
        let resp = guarded_request(state, method.clone(), &url, &headers).await?;
        let status = resp.status().as_u16();
        match status {
            200 => {
                if let Some(d) = resp
                    .headers()
                    .get("docker-content-digest")
                    .and_then(|v| v.to_str().ok())
                    .filter(|d| valid_digest(d))
                {
                    return Ok(d.to_owned());
                }
                if method == reqwest::Method::HEAD {
                    method = reqwest::Method::GET;
                    continue;
                }
                // Never deploy a hash of an error page or truncated download.
                let body = crate::outbound::read_capped(resp, MAX_MANIFEST)
                    .await
                    .map_err(|_| RegistryError::new("The image registry didn’t return a complete manifest within the size limit."))?;
                if !serde_json::from_slice::<Value>(&body).is_ok_and(|v| v["schemaVersion"] == 2) {
                    return Err(RegistryError::new(
                        "The image registry returned an invalid manifest.",
                    ));
                }
                return Ok(format!("sha256:{}", hex::encode(Sha256::digest(&body))));
            }
            405 | 501 if method == reqwest::Method::HEAD => method = reqwest::Method::GET,
            401 if !challenged => {
                challenged = true;
                let challenge = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                let (kind, params) = parse_challenge(&challenge);
                let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                authorization = match kind.as_str() {
                    "bearer" => Some(format!(
                        "Bearer {}",
                        token(
                            state,
                            &host,
                            image,
                            get("realm"),
                            get("service"),
                            get("scope"),
                            basic.as_deref(),
                            &ua
                        )
                        .await?
                    )),
                    "basic" => Some(basic.clone().ok_or_else(|| {
                        RegistryError::new(
                            "Add sign-in details in the resource’s image registry settings.",
                        )
                    })?),
                    _ => {
                        return Err(RegistryError::new(
                            "The image registry requires a sign-in method Kubeify doesn’t support.",
                        ));
                    }
                };
            }
            401 | 403 => {
                return Err(RegistryError::new(
                    "The image registry rejected the sign-in details. Check the resource’s image registry settings.",
                ));
            }
            404 => {
                return Err(RegistryError::new(format!(
                    "Kubeify couldn’t find version tag {tag} in {}.",
                    image.repository()
                )));
            }
            429 => {
                return Err(RegistryError {
                    message: "The image registry received too many requests. Kubeify will check again later.".into(),
                    retry_after: retry_after(&resp).or(Some(Duration::from_secs(3600))),
                });
            }
            s => {
                return Err(RegistryError {
                    message: format!(
                        "The image registry couldn’t complete the request. Response: {s}"
                    ),
                    retry_after: (s >= 500).then_some(Duration::from_secs(600)),
                });
            }
        }
    }
}

/// A bearer token from the registry's token service (Docker's token
/// authentication).
#[allow(clippy::too_many_arguments)]
async fn token(
    state: &AppState,
    registry_host: &str,
    image: &ImageRef,
    realm: Option<String>,
    service: Option<String>,
    scope: Option<String>,
    basic: Option<&str>,
    ua: &str,
) -> Result<String, RegistryError> {
    let realm = realm
        .and_then(|r| Url::parse(&r).ok())
        .filter(|u| matches!(u.scheme(), "https" | "http"))
        .ok_or_else(|| {
            RegistryError::new("The image registry didn’t provide a usable sign-in address.")
        })?;
    if realm.scheme() == "http" && scheme_for(registry_host) == "https" {
        return Err(RegistryError::new(
            "The image registry’s sign-in service needs HTTPS.",
        ));
    }
    let mut url = realm.clone();
    {
        let mut q = url.query_pairs_mut();
        if let Some(s) = &service {
            q.append_pair("service", s);
        }
        q.append_pair(
            "scope",
            &scope.unwrap_or_else(|| format!("repository:{}:pull", image.repository())),
        );
    }
    let mut headers = vec![("user-agent", ua.to_owned())];
    // Credentials only go to the registry's origin or its known token
    // service; another realm is asked for an anonymous token.
    let trusted = realm_trusted(&realm, registry_host);
    let withheld = basic.is_some() && !trusted;
    if let Some(b) = basic.filter(|_| trusted) {
        headers.push(("authorization", b.to_owned()));
    }
    let resp = guarded_request(state, reqwest::Method::GET, &url, &headers).await?;
    let status = resp.status().as_u16();
    if status == 429 {
        return Err(RegistryError {
            message:
                "The image registry’s sign-in service received too many requests. Try again later."
                    .into(),
            retry_after: retry_after(&resp).or(Some(Duration::from_secs(3600))),
        });
    }
    if withheld && matches!(status, 401 | 403) {
        return Err(RegistryError::new(format!(
            "The sign-in service ({}) uses a different address from the image registry. Kubeify won’t send it your sign-in details, and it refused access without them.",
            realm.host_str().unwrap_or_default()
        )));
    }
    if !(200..300).contains(&status) {
        return Err(RegistryError::new(if matches!(status, 401 | 403) {
            "The image registry rejected the sign-in details. Check the resource’s image registry settings."
                .to_owned()
        } else {
            format!(
                "The image registry’s sign-in service couldn’t complete the request. Response: {status}"
            )
        }));
    }
    let body = crate::outbound::read_prefix(resp, 64 * 1024).await;
    let v: Value = serde_json::from_slice(&body).map_err(|_| {
        RegistryError::new("The image registry’s sign-in service didn’t send a token.")
    })?;
    v["token"]
        .as_str()
        .or_else(|| v["access_token"].as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            RegistryError::new("The image registry’s sign-in service didn’t send a token.")
        })
}

/// Checks a resource's watched images and starts a deployment when a tag
/// moved. `manual`: asked for through the API (runs even when the watch is
/// off; never deploys then).
///
/// # Errors
///
/// Database errors only; registry and deploy refusals are recorded on the
/// watch.
pub async fn check(state: &AppState, id: ResourceId, manual: bool) -> Result<(), ApiError> {
    let Some(watch) = watches::get(&state.pool, id).await? else {
        return Ok(());
    };
    let Some(r) = db::get_resource(&state.pool, id).await? else {
        return Ok(());
    };
    if r.deleted_at.is_some() || !(watch.enabled || manual) {
        return Ok(());
    }
    if r.desired_state == "stopped" {
        watches::record(
            &state.pool,
            id,
            &CheckResult {
                result: "not_eligible",
                message: Some("Start this resource to resume image updates."),
                latest: None,
                triggered: None,
                deployment: None,
            },
        )
        .await?;
        return Ok(());
    }
    let list = match watched(state, &r).await? {
        Ok(l) => l,
        Err(why) => {
            watches::record(
                &state.pool,
                id,
                &CheckResult {
                    result: "not_eligible",
                    message: Some(&why),
                    latest: Some(&json!([])),
                    triggered: None,
                    deployment: None,
                },
            )
            .await?;
            return Ok(());
        }
    };
    let mut latest = Vec::new();
    let mut pins: Vec<ImagePin> = Vec::new();
    let mut changed: Vec<(&Watched, String)> = Vec::new();
    for w in &list {
        let what = w
            .service
            .as_ref()
            .map_or_else(String::new, |s| format!("service {s}: "));
        let digest = match lookup(state, &r, &w.image).await {
            Ok(d) => d,
            Err(e) => {
                let mut tx = state.pool.begin().await.map_err(DbError::from)?;
                watches::lock_row(&mut *tx, id).await?;
                if let Some(wait) = e.retry_after {
                    watches::defer(
                        &mut *tx,
                        id,
                        OffsetDateTime::now_utc()
                            + time::Duration::try_from(wait).unwrap_or(time::Duration::HOUR),
                    )
                    .await?;
                }
                let msg = format!("{what}{}", e.message);
                watches::record(
                    &mut *tx,
                    id,
                    &CheckResult {
                        result: "error",
                        message: Some(&msg),
                        latest: None,
                        triggered: None,
                        deployment: None,
                    },
                )
                .await?;
                tx.commit().await.map_err(DbError::from)?;
                return Ok(());
            }
        };
        latest.push(json!({"service": w.service, "image": w.image, "digest": digest}));
        pins.push(ImagePin {
            service: w.service.clone(),
            image: w.image.clone(),
            digest: digest.clone(),
        });
        if w.current_digest.as_deref() != Some(digest.as_str()) {
            changed.push((w, digest));
        }
    }
    let latest = Value::Array(latest);
    if changed.is_empty() {
        watches::record(
            &state.pool,
            id,
            &CheckResult {
                result: "up_to_date",
                message: None,
                latest: Some(&latest),
                triggered: None,
                deployment: None,
            },
        )
        .await?;
        return Ok(());
    }
    let fingerprint = changed
        .iter()
        .map(|(w, d)| format!("{}={d}", w.service.as_deref().unwrap_or("")))
        .collect::<Vec<_>>()
        .join(";");
    let Some(current_watch) = watches::get(&state.pool, id).await? else {
        return Ok(());
    };
    if !watch.enabled || !current_watch.enabled {
        watches::record(
            &state.pool,
            id,
            &CheckResult {
                result: "update_found",
                message: Some(
                    "A new image version is available. Turn on image updates or deploy to use it.",
                ),
                latest: Some(&latest),
                triggered: None,
                deployment: None,
            },
        )
        .await?;
        return Ok(());
    }
    if current_watch.last_triggered.as_deref() == Some(fingerprint.as_str()) {
        watches::record(&state.pool, id, &CheckResult {
            result: "update_found",
            message: Some(
                "An update for this version was already attempted. Kubeify will try again when a new version appears.",
            ),
            latest: Some(&latest),
            triggered: None,
            deployment: None,
        })
        .await?;
        return Ok(());
    }
    let (first, first_digest) = &changed[0];
    let parsed = ImageRef::parse(&first.image).ok();
    let origin = DeployOrigin {
        kind: OriginKind::ImageUpdate,
        provider: "registry".into(),
        repository: parsed.as_ref().map_or_else(
            || first.image.clone(),
            |p| format!("{}/{}", p.registry(), p.repository()),
        ),
        branch: parsed
            .as_ref()
            .and_then(|p| p.effective_tag().map(str::to_owned))
            .unwrap_or_default(),
        digest: Some(first_digest.clone()),
        ..DeployOrigin::default()
    };
    let summary = changed
        .iter()
        .map(|(w, d)| {
            format!(
                "{}{} → {}",
                w.service
                    .as_ref()
                    .map_or_else(String::new, |s| format!("{s}: ")),
                w.image,
                short(d)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let started = start(state, &r, origin, pins, &fingerprint, &summary).await?;
    let awaiting = matches!(started, Started::Request(_));
    match started {
        Started::Deploy(d) | Started::Request(d) => {
            let mut tx = state.pool.begin().await.map_err(DbError::from)?;
            record_system(
                &mut tx,
                AuditEntry::new(
                    "resource.image_update",
                    crate::deploy::ops::resource_audit(&r),
                )
                .metadata(json!({
                    // `to` is what the deployment pulls (pinned).
                    "images": changed.iter().map(|(w, d)| json!({
                        "service": w.service, "image": w.image,
                        "from": w.current_digest, "to": d,
                    })).collect::<Vec<_>>(),
                    "deployment_id": d.0,
                    "deployment_request_id": d.1,
                })),
            )
            .await?;
            tx.commit().await.map_err(DbError::from)?;
            let msg = if awaiting {
                format!("{summary}: waiting for approval")
            } else {
                summary.clone()
            };
            watches::record(
                &state.pool,
                id,
                &CheckResult {
                    result: "update_found",
                    message: Some(&msg),
                    latest: Some(&latest),
                    // Recorded with the deployment or request itself
                    // ([`started_in`]); setting it again here could undo a
                    // skip that freed it meanwhile.
                    triggered: None,
                    deployment: d.0,
                },
            )
            .await?;
            // A deployment skipped before this was recorded (its job records
            // `skipped` after ending it): keep that the latest result.
            if let Some(dep) = d.0
                && let Some(x) = db::get_deployment(&state.pool, dep).await?
                && x.error_code.as_deref() == Some(CONFIGURATION_CHANGED)
            {
                skipped(
                    state,
                    id,
                    x.error_message.as_deref().unwrap_or_default(),
                    Some(&fingerprint),
                )
                .await;
            }
            // Likewise a request that went stale before this was recorded.
            if let Some(req) = d.1
                && let Some(x) = kubeify_db::deploy_controls::get_request(&state.pool, req).await?
                && x.state == "stale"
            {
                skipped(
                    state,
                    id,
                    x.error_message.as_deref().unwrap_or_default(),
                    Some(&fingerprint),
                )
                .await;
            }
        }
        Started::Waiting(why) => {
            watches::record(
                &state.pool,
                id,
                &CheckResult {
                    result: "waiting",
                    message: Some(&format!("{summary}: {why}")),
                    latest: Some(&latest),
                    triggered: None,
                    deployment: None,
                },
            )
            .await?;
        }
        Started::Skipped(why) => {
            watches::record(
                &state.pool,
                id,
                &CheckResult {
                    result: "skipped",
                    message: Some(&format!("{summary}: {why}")),
                    latest: Some(&latest),
                    triggered: None,
                    deployment: None,
                },
            )
            .await?;
        }
        Started::Disabled => {
            watches::record(
                &state.pool,
                id,
                &CheckResult {
                    result: "update_found",
                    message: Some(
                        "A new image version is available. Turn on image updates or deploy to use it.",
                    ),
                    latest: Some(&latest),
                    triggered: None,
                    deployment: None,
                },
            )
            .await?;
        }
        Started::Refused(why) => {
            watches::record(
                &state.pool,
                id,
                &CheckResult {
                    result: "error",
                    message: Some(&format!("{summary}: {why}")),
                    latest: Some(&latest),
                    triggered: None,
                    deployment: None,
                },
            )
            .await?;
        }
    }
    Ok(())
}

fn problem_text(e: &ApiError) -> String {
    let p = e.to_problem();
    p.detail.unwrap_or(p.title)
}

fn short(digest: &str) -> String {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    format!("sha256:{}", &hex[..hex.len().min(12)])
}

/// The registry credentials for `image` (the resource's own, the org's
/// external registry or the managed registry), then its digest.
async fn lookup(state: &AppState, r: &Resource, image: &str) -> Result<String, RegistryError> {
    let parsed = ImageRef::parse(image)
        .map_err(|_| RegistryError::new("Check the image name and version."))?;
    crate::api::resources::check_image_host(state, "image", image)
        .await
        .map_err(|e| RegistryError::new(crate::deploy::registry_refusal(&e)))?;
    let own = super::build::own_auth_for(state, r, image)
        .await
        .map_err(|e| {
            RegistryError::new(format!(
                "Kubeify couldn’t use the image registry sign-in details. Details: {e}"
            ))
        })?;
    let auth = super::build::pull_auth(state, r, image, own)
        .await
        .map_err(|e| RegistryError::new(crate::deploy::registry_refusal(&e)))?;
    remote_digest(state, &parsed, auth.as_ref()).await
}

/// What starting an image update did: (deployment, deployment request).
enum Started {
    Deploy((Option<DeploymentId>, Option<uuid::Uuid>)),
    Request((Option<DeploymentId>, Option<uuid::Uuid>)),
    /// Not now (a freeze window, another deployment in flight).
    Waiting(String),
    /// Refused by the deploy controls (policy, allowed sources, quotas).
    Refused(String),
    /// The saved settings no longer run the checked tags.
    Skipped(String),
    /// Automatic image updates were turned off before the deploy was stored.
    Disabled,
}

async fn start(
    state: &AppState,
    r: &Resource,
    origin: DeployOrigin,
    pins: Vec<ImagePin>,
    fingerprint: &str,
    summary: &str,
) -> Result<Started, ApiError> {
    use crate::deploy::ops::{Outcome, Request};
    let Some(project) = kubeify_db::tenancy::get_project(&state.pool, r.project_id).await? else {
        return Ok(Started::Refused("This project no longer exists.".into()));
    };
    let Some(env) = kubeify_db::tenancy::get_environment(&state.pool, r.environment_id).await?
    else {
        return Ok(Started::Refused(
            "This environment no longer exists.".into(),
        ));
    };
    let caller = Caller::new(Actor::system(), ACTOR_LABEL, RequestMeta::default());
    let req = Request {
        origin: Some(origin),
        idempotency_key: Some(request_key(fingerprint)),
        reason: Some(format!("image update: {summary}")),
        only_if_running: true,
        image_pins: pins,
        image_update_key: Some(fingerprint.to_owned()),
        ..Request::new(Trigger::Deploy)
    };
    match crate::deploy::ops::start(state, &caller, r, &project, &env, req).await {
        Ok(Outcome::Queued { deployment, .. }) => Ok(Started::Deploy((Some(deployment.id), None))),
        Ok(Outcome::AwaitingApproval { request, .. }) => {
            Ok(Started::Request((None, Some(request.id))))
        }
        Err(e) => {
            let reason = e.reason();
            let message = problem_text(&e);
            if reason == Some(WATCH_DISABLED) {
                Ok(Started::Disabled)
            } else if reason == Some(CONFIGURATION_CHANGED) {
                Ok(Started::Skipped(message))
            } else if reason == Some("frozen") || e.status() == http::StatusCode::CONFLICT {
                Ok(Started::Waiting(message))
            } else if e.status().is_server_error() {
                Err(e)
            } else {
                Ok(Started::Refused(message))
            }
        }
    }
}

/// The current state of a watch, for the API.
pub async fn current(
    state: &AppState,
    r: &Resource,
) -> Result<(Option<Watch>, Result<Vec<Watched>, String>), DbError> {
    Ok((
        watches::get(&state.pool, r.id).await?,
        watched(state, r).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an image update starts a digest set; operations reusing its
    /// release's snapshot (which keeps the key) do not.
    #[test]
    fn only_an_image_update_starts_its_digest_set() {
        let config = json!({"image_update": {"key": "=sha256:aa", "base": null,
            "pins": [{"service": null, "image": "nginx:stable", "digest": "sha256:aa"}]}});
        assert_eq!(
            started_key(Trigger::Deploy, &config).as_deref(),
            Some("=sha256:aa")
        );
        for t in [
            Trigger::Redeploy,
            Trigger::Rollback,
            Trigger::Restart,
            Trigger::Start,
            Trigger::Stop,
            Trigger::Scale,
        ] {
            assert_eq!(started_key(t, &config), None, "{t:?}");
        }
        assert_eq!(started_key(Trigger::Deploy, &json!({})), None);
    }

    #[test]
    fn challenges_parse() {
        let (k, p) = parse_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull""#,
        );
        assert_eq!(k, "bearer");
        assert_eq!(
            p,
            vec![
                (
                    "realm".to_owned(),
                    "https://auth.docker.io/token".to_owned()
                ),
                ("service".to_owned(), "registry.docker.io".to_owned()),
                (
                    "scope".to_owned(),
                    "repository:library/nginx:pull".to_owned()
                ),
            ]
        );
        let (k, p) = parse_challenge(r#"Basic realm="Registry Realm""#);
        assert_eq!(k, "basic");
        assert_eq!(p[0].1, "Registry Realm");
        let (_, p) = parse_challenge("Bearer realm=https://r.example/t, service=reg");
        assert_eq!(p[0].1, "https://r.example/t");
        assert_eq!(p[1].1, "reg");
    }

    #[test]
    fn credentials_only_go_to_the_registry_origin() {
        let u = |s: &str| Url::parse(s).unwrap();
        // Docker Hub's and GitLab's known token services.
        assert!(realm_trusted(
            &u("https://auth.docker.io/token"),
            "registry-1.docker.io"
        ));
        assert!(realm_trusted(
            &u("https://auth.docker.io/token"),
            "index.docker.io"
        ));
        assert!(realm_trusted(
            &u("https://gitlab.com/jwt/auth"),
            "registry.gitlab.com"
        ));
        // The same origin.
        assert!(realm_trusted(&u("https://ghcr.io/token"), "ghcr.io"));
        assert!(realm_trusted(&u("https://quay.io/v2/auth"), "quay.io"));
        assert!(realm_trusted(
            &u("https://reg.example.com:5000/t"),
            "reg.example.com:5000"
        ));
        assert!(realm_trusted(
            &u("http://127.0.0.1:5000/token"),
            "127.0.0.1:5000"
        ));
        // Another host.
        assert!(!realm_trusted(&u("https://evil.io/token"), "ghcr.io"));
        assert!(!realm_trusted(&u("https://ghcr.io.evil.io/t"), "ghcr.io"));
        // A shared public suffix is no common owner.
        assert!(!realm_trusted(
            &u("https://auth.other.co.uk/token"),
            "registry.example.co.uk"
        ));
        assert!(!realm_trusted(
            &u("https://evil.co.uk/token"),
            "registry.example.co.uk"
        ));
        // Same registrable domain, other host: not without an entry.
        assert!(!realm_trusted(
            &u("https://auth.example.com/token"),
            "registry.example.com"
        ));
        // Another port or scheme on the registry host.
        assert!(!realm_trusted(
            &u("https://reg.example.com:8443/t"),
            "reg.example.com:5000"
        ));
        assert!(!realm_trusted(
            &u("https://reg.example.com/t"),
            "reg.example.com:5000"
        ));
        assert!(!realm_trusted(
            &u("https://reg.example.com:5000/t"),
            "reg.example.com"
        ));
        assert!(!realm_trusted(&u("http://ghcr.io/token"), "ghcr.io"));
        // The known token service only for its registry, on HTTPS:443.
        assert!(!realm_trusted(
            &u("https://auth.docker.io/token"),
            "ghcr.io"
        ));
        assert!(!realm_trusted(
            &u("https://auth.docker.io:8443/token"),
            "registry-1.docker.io"
        ));
        assert!(!realm_trusted(
            &u("http://auth.docker.io/token"),
            "registry-1.docker.io"
        ));
    }

    #[test]
    fn loopback_registries_use_http() {
        assert_eq!(scheme_for("127.0.0.1:5000"), "http");
        assert_eq!(scheme_for("localhost:5000"), "http");
        assert_eq!(scheme_for("[::1]:5000"), "http");
        assert_eq!(scheme_for("registry-1.docker.io"), "https");
        assert_eq!(scheme_for("reg.example.com:5000"), "https");
        assert_eq!(
            api_host(&ImageRef::parse("nginx:1").unwrap()),
            "registry-1.docker.io"
        );
    }

    #[test]
    fn an_update_re_pins_only_the_checked_services_of_the_release() {
        let d = format!("sha256:{}", "ab".repeat(32));
        let a = format!("mirror.gcr.io/library/busybox@sha256:{}", "aa".repeat(32));
        let base = DeploymentId::generate();
        let pin = |s: Option<&str>, i: &str| ImagePin {
            service: s.map(str::to_owned),
            image: i.to_owned(),
            digest: d.clone(),
        };
        // The release as deployed: a watched tag, a pinned image and a
        // built service.
        let release = json!({
            "spec": {},
            "image_digest": "docker.io/library/nginx:stable@sha256:00",
            "build": {"images": ["registry.local/app@sha256:11"]},
            "compose": {"services": [
                {"name": "web", "image": "docker.io/library/nginx:stable@sha256:00",
                 "requested_image": "nginx:stable", "built": false},
                {"name": "side", "image": a, "requested_image": a, "built": false},
                {"name": "api", "image": "registry.local/app@sha256:11",
                 "requested_image": null, "built": true},
            ]},
        });
        let pins = vec![pin(Some("web"), "nginx:stable")];
        let mut config = release.clone();
        assert_eq!(pins_of(&config), None);
        repin_snapshot(&mut config, base, &pins, Some("web=k")).unwrap();
        assert_eq!(key_of(&config).as_deref(), Some("web=k"));
        assert_eq!(pins_of(&config).as_deref(), Some(&pins[..]));
        assert_eq!(base_of(&config), Some(base));
        assert!(config.get("image_digest").is_none(), "{config}");
        let svc = |n: &str| {
            config["compose"]["services"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == n)
                .unwrap()
                .clone()
        };
        // Only the watched service pulls again; the others run what the
        // release runs (no build).
        assert_eq!(svc("web")["image"], "nginx:stable");
        assert_eq!(svc("side")["image"], a.as_str());
        assert_eq!(svc("api")["image"], "registry.local/app@sha256:11");
        assert_eq!(config["build"], release["build"]);
        assert_eq!(
            pinned_reference(&pins[0]).as_deref(),
            Some(format!("docker.io/library/nginx:stable@{d}").as_str())
        );
        // The release does not run what was checked.
        for bad in [
            pin(Some("web"), "nginx:1.30"),
            pin(Some("api"), "nginx:stable"),
            pin(Some("gone"), "nginx:stable"),
            pin(None, "nginx:stable"),
        ] {
            let mut c = release.clone();
            let e = repin_snapshot(&mut c, base, &[bad], None).unwrap_err();
            assert!(e.starts_with("Skipped because settings changed"), "{e}");
        }
        // A single image.
        let mut single = json!({"spec": {}, "image_digest": "nginx@sha256:00"});
        repin_snapshot(&mut single, base, &[pin(None, "nginx:stable")], None).unwrap();
        assert_eq!(key_of(&single), None);
        assert!(single.get("image_digest").is_none());
        assert!(
            repin_snapshot(
                &mut json!({}),
                base,
                &[pin(Some("web"), "nginx:stable")],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn digests() {
        assert_eq!(digest_of("nginx@sha256:aa").as_deref(), Some("sha256:aa"));
        assert_eq!(digest_of("nginx:1"), None);
        assert!(valid_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_digest("sha256:zz"));
        assert_eq!(
            short(&format!("sha256:{}", "ab".repeat(32))),
            "sha256:abababababab"
        );
    }
}
