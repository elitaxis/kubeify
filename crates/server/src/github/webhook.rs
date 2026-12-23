//! `POST /api/v1/github/webhooks/{app_id}` and the `github.webhook` job.
//!
//! The route is public (GitHub calls it) and does as little as possible
//! before trusting the request: per-client-IP rate limit → the app must
//! exist (its webhook secret is cached decrypted for a minute) → the body
//! is streamed (at most GitHub's 25 MB; `server.body_limit` does not apply
//! here, a few deliveries are read at a time, two per client address with
//! further ones from it waiting their turn, and each body must arrive
//! within 15 seconds) through HMAC-SHA256 with the
//! app's webhook secret → `X-Hub-Signature-256` compared in constant time →
//! per-app rate limit (signed deliveries only, so unsigned junk cannot use
//! up GitHub's budget) → header and JSON checks → the delivery is recorded
//! and a job queued in the same transaction. All work (deploys, previews,
//! installation bookkeeping) happens in the job, retried on transient
//! failures.
//!
//! **Replays**: the signature covers the body only, not the
//! `X-GitHub-Delivery` header, so a captured delivery could be sent again
//! under a new delivery ID. Kubeify therefore also deduplicates on the
//! SHA-256 of the signed body (kept 90 days) and refuses `push` and
//! `pull_request` payloads whose GitHub-set event time
//! (`repository.pushed_at`, `pull_request.updated_at`) is older than that.
//! A replay can only repeat what the original delivery asked for, and only
//! after the 90 days for events without such a time.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use futures::StreamExt as _;
use hmac::Mac as _;
use http::{HeaderMap, StatusCode};
use kubeify_core::ErrorCode;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeployOrigin, OriginKind};
use kubeify_db::github::{self as gdb, GithubApp, InstallationWrite, RepositoryWrite};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::events;
use super::{app, preview, source, trigger};
use crate::error::{ApiError, ApiPath, Problem};
use crate::http::rate_limit::{KeyedLimiter, bucket, client_ip_behind};
use crate::state::AppState;

/// Largest delivery accepted (GitHub caps payloads at 25 MB).
pub const MAX_BODY: usize = 25 * 1024 * 1024;
/// Deliveries read at the same time (bounds memory: each may be 25 MB).
const CONCURRENT_READS: usize = 8;
/// Deliveries read at the same time from one client address (IPv6: one
/// /64), so a few slow senders cannot hold every read slot. More from the
/// same address wait for one of these (at most [`SLOT_WAIT`]).
const PER_CLIENT_READS: usize = 2;
/// How long a delivery may wait for its read slots (its address's, then a
/// shared one) before it is refused. GitHub itself gives up on a delivery
/// after 10 seconds.
const SLOT_WAIT: Duration = Duration::from_secs(10);
/// The whole body must arrive within this time once its read starts
/// (`server.request_timeout` alone would let a slow sender hold a read
/// slot far longer). GitHub sends a 25 MB payload in well under that.
pub const READ_DEADLINE: Duration = Duration::from_secs(15);
/// How long a decrypted webhook secret is cached.
const SECRET_TTL: Duration = Duration::from_secs(60);

/// What the webhook endpoint answers.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookAck {
    /// `queued`, `duplicate`, `ignored` or `pong`.
    pub result: String,
    /// The recorded delivery (when queued).
    pub delivery_id: Option<Uuid>,
}

/// Whether `path` is the webhook receiver (exempt from the router-wide
/// body limit: the handler caps the body itself).
#[must_use]
pub fn is_webhook_path(path: &str) -> bool {
    path.strip_prefix("/api/v1/github/webhooks/")
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
}

fn app_limiter() -> &'static KeyedLimiter<Uuid> {
    static L: OnceLock<KeyedLimiter<Uuid>> = OnceLock::new();
    L.get_or_init(|| {
        KeyedLimiter::per_minute(
            NonZeroU32::new(600).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(300).unwrap_or(NonZeroU32::MIN),
        )
    })
}

fn ip_limiter() -> &'static KeyedLimiter<IpAddr> {
    static L: OnceLock<KeyedLimiter<IpAddr>> = OnceLock::new();
    L.get_or_init(|| {
        KeyedLimiter::per_minute(
            NonZeroU32::new(600).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(300).unwrap_or(NonZeroU32::MIN),
        )
    })
}

fn reads() -> &'static tokio::sync::Semaphore {
    static S: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    S.get_or_init(|| tokio::sync::Semaphore::new(CONCURRENT_READS))
}

fn client_reads() -> &'static Mutex<HashMap<IpAddr, ClientSlots>> {
    static C: OnceLock<Mutex<HashMap<IpAddr, ClientSlots>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// One client address's [`PER_CLIENT_READS`] read slots, and how many of
/// its deliveries hold or wait for one (the entry goes when none do).
struct ClientSlots {
    slots: Arc<tokio::sync::Semaphore>,
    users: usize,
}

/// A delivery's place in its client address's read queue: it holds one of
/// the address's [`PER_CLIENT_READS`] slots once [`Self::acquire`] returns,
/// and gives it back on drop.
struct ClientRead {
    client: IpAddr,
    slots: Arc<tokio::sync::Semaphore>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ClientRead {
    fn join(client: IpAddr) -> Self {
        let mut m = client_reads()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let e = m.entry(client).or_insert_with(|| ClientSlots {
            slots: Arc::new(tokio::sync::Semaphore::new(PER_CLIENT_READS)),
            users: 0,
        });
        e.users += 1;
        Self {
            client,
            slots: Arc::clone(&e.slots),
            permit: None,
        }
    }

    /// Waits for one of the address's slots (in arrival order).
    async fn acquire(&mut self) -> bool {
        self.permit = Arc::clone(&self.slots).acquire_owned().await.ok();
        self.permit.is_some()
    }
}

impl Drop for ClientRead {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut m = client_reads()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(e) = m.get_mut(&self.client) {
            e.users = e.users.saturating_sub(1);
            if e.users == 0 {
                m.remove(&self.client);
            }
        }
    }
}

struct CachedSecret {
    secret: Zeroizing<String>,
    updated_at: time::OffsetDateTime,
    until: Instant,
}

fn secrets() -> &'static Mutex<HashMap<Uuid, CachedSecret>> {
    static C: OnceLock<Mutex<HashMap<Uuid, CachedSecret>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drops an app's cached webhook secret (credentials rotated, app
/// removed).
pub fn forget_secret(app: Uuid) {
    if let Ok(mut c) = secrets().lock() {
        c.remove(&app);
    }
}

/// The app's webhook secret (decrypted at most once a minute, and again
/// whenever the app row changed).
async fn webhook_secret(state: &AppState, a: &GithubApp) -> Result<Zeroizing<String>, ApiError> {
    if let Ok(mut c) = secrets().lock() {
        let now = Instant::now();
        c.retain(|_, v| v.until > now);
        if let Some(v) = c.get(&a.id).filter(|v| v.updated_at == a.updated_at) {
            return Ok(v.secret.clone());
        }
    }
    let creds = app::open(state, a).await?;
    let secret = creds.webhook_secret.clone();
    if let Ok(mut c) = secrets().lock() {
        c.insert(
            a.id,
            CachedSecret {
                secret: secret.clone(),
                updated_at: a.updated_at,
                until: Instant::now() + SECRET_TTL,
            },
        );
    }
    Ok(secret)
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn too_large() -> ApiError {
    ApiError::http(
        StatusCode::PAYLOAD_TOO_LARGE,
        Some(format!("the delivery is larger than {MAX_BODY} bytes")),
    )
}

fn rate_limited(after: u64) -> ApiError {
    ApiError::new(
        ErrorCode::RateLimited,
        format!("too many deliveries; retry in {after}s"),
    )
}

/// Receives a GitHub webhook delivery. **Public** (called by GitHub):
/// authenticated by the `X-Hub-Signature-256` HMAC of the body with the
/// app's webhook secret. Deliveries are deduplicated by
/// `X-GitHub-Delivery` and by the signed body, and processed
/// asynchronously. Bodies up to 25 MB.
#[utoipa::path(
    post, path = "/api/v1/github/webhooks/{app_id}", tag = "github", operation_id = "receiveGithubWebhook",
    params(
        ("app_id" = Uuid, Path, description = "Kubeify GitHub App ID (from the app's webhook URL)"),
        ("X-GitHub-Event" = String, Header, description = "Event name"),
        ("X-GitHub-Delivery" = String, Header, description = "Delivery GUID"),
        ("X-Hub-Signature-256" = String, Header, description = "`sha256=` HMAC of the body"),
    ),
    request_body(content = Object, content_type = "application/json", description = "The event payload (raw body, at most 25 MB)."),
    responses(
        (status = 200, description = "Already received (replay) or `ping`.", body = WebhookAck),
        (status = 202, description = "Queued for processing.", body = WebhookAck),
        (status = 401, description = "Missing or invalid signature.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such app.", body = Problem, content_type = "application/problem+json"),
        (status = 408, description = "The body did not arrive within 15 seconds.", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Body too large.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Malformed headers or payload, or an event older than 90 days.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many deliveries from this address or for this app, or two from this address still being read after 10 seconds of waiting.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Too many deliveries being read (no read slot within 10 seconds); retry.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn receive(
    State(state): State<AppState>,
    ApiPath(app_id): ApiPath<Uuid>,
    req: Request,
) -> Result<(StatusCode, Json<WebhookAck>), ApiError> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    let client = bucket(client_ip_behind(
        peer,
        req.headers(),
        &state.config.server.rate_limit.trusted_proxies,
        &state.cloudflare_trust,
    ));
    // Per address first: an unauthenticated sender cannot use up the app's
    // budget (that is only counted for signed deliveries, below).
    ip_limiter().check(&client).map_err(rate_limited)?;
    let not_found = || {
        ApiError::from(kubeify_core::Error::NotFound {
            kind: "github_app",
            id: app_id.to_string(),
        })
    };
    let app = gdb::get_app(&state.pool, app_id)
        .await?
        .filter(|a| a.state == "active")
        .ok_or_else(not_found)?;
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    if header(&headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > MAX_BODY)
    {
        return Err(too_large());
    }
    let secret = webhook_secret(&state, &app).await?;
    let Some(mut mac) = events::new_mac(secret.as_bytes()) else {
        return Err(signature_invalid(&app));
    };
    drop(secret);
    // Read (and hash) the body, a bounded number of deliveries at a time,
    // at most PER_CLIENT_READS of them from one address (more wait their
    // turn: GitHub sends bursts from a few addresses and does not retry a
    // refused delivery), each within READ_DEADLINE.
    let slot_deadline = tokio::time::Instant::now() + SLOT_WAIT;
    let mut client_slot = ClientRead::join(client);
    if !tokio::time::timeout_at(slot_deadline, client_slot.acquire())
        .await
        .unwrap_or(false)
    {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            "too many deliveries being read from this address; retry the delivery",
        ));
    }
    let _permit = tokio::time::timeout_at(slot_deadline, reads().acquire())
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "busy; retry the delivery"))?;
    let mut raw = Vec::new();
    let mut digest = Sha256::new();
    let read = async {
        let mut stream = body.into_data_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| {
                ApiError::invalid_field("body", "body_invalid", "the body could not be read")
            })?;
            if raw.len() + chunk.len() > MAX_BODY {
                return Err(too_large());
            }
            mac.update(&chunk);
            digest.update(&chunk);
            raw.extend_from_slice(&chunk);
        }
        Ok::<(), ApiError>(())
    };
    tokio::time::timeout(READ_DEADLINE, read)
        .await
        .map_err(|_| {
            ApiError::http(
                StatusCode::REQUEST_TIMEOUT,
                Some(format!(
                    "the delivery did not arrive within {}s",
                    READ_DEADLINE.as_secs()
                )),
            )
        })??;
    if !events::verify_mac(mac, header(&headers, "x-hub-signature-256")) {
        return Err(signature_invalid(&app));
    }
    app_limiter().check(&app.id).map_err(rate_limited)?;
    let body_hash = hex::encode(digest.finalize());
    let event = header(&headers, "x-github-event").unwrap_or_default();
    let delivery = header(&headers, "x-github-delivery").unwrap_or_default();
    if !events::valid_event(event) {
        return Err(ApiError::invalid_field(
            "X-GitHub-Event",
            "header_invalid",
            "missing or malformed",
        ));
    }
    if !events::valid_delivery_id(delivery) {
        return Err(ApiError::invalid_field(
            "X-GitHub-Delivery",
            "header_invalid",
            "missing or malformed",
        ));
    }
    if event == "ping" {
        return Ok((
            StatusCode::OK,
            Json(WebhookAck {
                result: "pong".into(),
                delivery_id: None,
            }),
        ));
    }
    let payload: Value = serde_json::from_slice(&raw)
        .map_err(|_| ApiError::invalid_field("body", "json_invalid", "not a JSON document"))?;
    drop(raw);
    // Older than the replay window: never a fresh delivery.
    let oldest = time::OffsetDateTime::now_utc().unix_timestamp()
        - i64::from(gdb::DELIVERY_HASH_DAYS) * 86_400;
    if events::payload_time(event, &payload).is_some_and(|t| t < oldest) {
        return Err(ApiError::invalid_field(
            "body",
            "delivery_stale",
            "the event is older than 90 days (a replayed delivery?)",
        ));
    }
    // Most workflow events belong to other pools. Authenticate them
    // before filtering, but do not queue or retain their payloads.
    let payload = if event == "workflow_job" {
        let job = &payload["workflow_job"];
        if !matches!(
            payload["action"].as_str(),
            Some("queued" | "in_progress" | "completed")
        ) || super::runners::pool(&job["labels"]).is_none()
        {
            return Ok((
                StatusCode::OK,
                Json(WebhookAck {
                    result: "ignored".into(),
                    delivery_id: None,
                }),
            ));
        }
        // Keep only scheduling and timing data, never steps, source refs or arbitrary URLs.
        let field = |key: &str, limit: usize| {
            job[key]
                .as_str()
                .map(|s| s.chars().take(limit).collect::<String>())
        };
        json!({
            "action":payload["action"], "installation":{"id":payload["installation"]["id"]},
            "repository":{"id":payload["repository"]["id"],"full_name":payload["repository"]["full_name"]},
            "workflow_job":{
                "id":job["id"], "labels":job["labels"], "runner_name":field("runner_name", 128),
                "name":field("name", 256), "run_id":job["run_id"].as_i64(),
                "created_at":field("created_at", 50), "started_at":field("started_at", 50),
                "completed_at":field("completed_at", 50), "conclusion":field("conclusion", 32)
            }
        })
    } else {
        payload
    };
    let action = payload["action"]
        .as_str()
        .map(|s| s.chars().take(64).collect::<String>());
    let repository = payload["repository"]["full_name"]
        .as_str()
        .map(|s| s.chars().take(200).collect::<String>());
    let id = Uuid::now_v7();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let duplicate = || {
        Ok((
            StatusCode::OK,
            Json(WebhookAck {
                result: "duplicate".into(),
                delivery_id: None,
            }),
        ))
    };
    let inserted = gdb::insert_delivery(
        &mut tx,
        &gdb::NewDelivery {
            id,
            app_ref: app.id,
            org_id: app.org_id,
            delivery_id: delivery,
            event,
            action: action.as_deref(),
            installation_id: payload["installation"]["id"].as_i64(),
            repository: repository.as_deref(),
            payload: &payload,
        },
    )
    .await?;
    if inserted.is_none() {
        return duplicate();
    }
    // The same signed body under another delivery ID: a replay.
    if !gdb::insert_delivery_hash(&mut tx, app.id, &body_hash).await? {
        tracing::warn!(app = %app.id, delivery, "GitHub webhook body replayed under a new delivery ID");
        return duplicate();
    }
    state
        .queue
        .enqueue_in(
            &mut tx,
            &WebhookJob { delivery: id },
            EnqueueOptions::new().idempotency_key(format!("github-delivery:{id}")),
        )
        .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(WebhookAck {
            result: "queued".into(),
            delivery_id: Some(id),
        }),
    ))
}

fn signature_invalid(app: &GithubApp) -> ApiError {
    tracing::warn!(app = %app.id, "GitHub webhook with a missing or invalid signature");
    ApiError::new(
        ErrorCode::Unauthenticated,
        "the webhook signature is missing or invalid",
    )
    .with_extension("reason", json!("webhook_signature_invalid"))
}

/// Processes one recorded delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookJob {
    /// The delivery row.
    pub delivery: Uuid,
}

impl Job for WebhookJob {
    const KIND: &'static str = "github.webhook";
    const MAX_ATTEMPTS: u32 = 5;
}

/// Handler for [`WebhookJob`].
#[derive(Debug, Clone)]
pub struct WebhookHandler {
    /// Server state.
    pub state: AppState,
}

/// How processing ended.
enum Outcome {
    Processed(String),
    Ignored(String),
}

impl JobHandler for WebhookHandler {
    type Job = WebhookJob;

    async fn handle(&self, job: WebhookJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(d) = gdb::get_delivery(&state.pool, job.delivery).await? else {
            return Ok(());
        };
        let Some(app) = gdb::get_app(&state.pool, d.app_ref).await? else {
            return Ok(());
        };
        let ev = trigger::Event {
            delivery_id: d.delivery_id.clone(),
            received_at: d.received_at,
        };
        let result = process(state, &app, &d.event, &d.payload, &ev).await;
        let (st, text) = match result {
            Ok(Outcome::Processed(t)) => ("processed", t),
            Ok(Outcome::Ignored(t)) => ("ignored", t),
            Err(e) if ctx.attempt() < WebhookJob::MAX_ATTEMPTS => {
                gdb::finish_delivery(&state.pool, d.id, "queued", &format!("Trying again. {e}"))
                    .await?;
                return Err(JobError::retryable(e.to_string()));
            }
            Err(e) => ("failed", e.to_string()),
        };
        let text: String = text.chars().take(2000).collect();
        gdb::finish_delivery(&state.pool, d.id, st, &text).await?;
        Ok(())
    }
}

async fn observe_workflow_job(
    state: &AppState,
    app: Uuid,
    payload: &Value,
) -> Result<bool, kubeify_db::DbError> {
    use kubeify_db::github_runner_analytics::{self as analytics, Observation};
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;

    let job = &payload["workflow_job"];
    let (Some(installation), Some(repository), Some(id), Some(label), Some(status)) = (
        payload["installation"]["id"].as_i64(),
        payload["repository"]["id"].as_i64(),
        job["id"].as_i64(),
        super::runners::pool(&job["labels"]),
        payload["action"]
            .as_str()
            .filter(|s| matches!(*s, "queued" | "in_progress" | "completed")),
    ) else {
        return Ok(false);
    };
    let queued = status == "queued";
    let runner = job["runner_name"]
        .as_str()
        .filter(|_| !queued)
        .and_then(|s| s.strip_prefix("kubeify-"))
        .and_then(|s| Uuid::parse_str(s).ok());
    let mut tx = state.pool.begin().await?;
    let tracked = kubeify_db::github_runner_jobs::observe(
        &mut *tx,
        app,
        installation,
        repository,
        id,
        label == "kubeify-docker",
        label == "kubeify-services",
        queued,
        runner,
    )
    .await?;
    let timestamp = |key: &str| OffsetDateTime::parse(job[key].as_str()?, &Rfc3339).ok();
    let event = Observation {
        app,
        installation,
        repository,
        job: id,
        run_id: job["run_id"].as_i64(),
        name: job["name"].as_str().filter(|s| !s.is_empty()),
        label,
        status,
        conclusion: job["conclusion"].as_str().filter(|_| status == "completed"),
        created_at: timestamp("created_at"),
        // GitHub can send a placeholder started_at on the queued event.
        started_at: timestamp("started_at").filter(|_| !queued),
        completed_at: timestamp("completed_at").filter(|_| status == "completed"),
        runner,
    };
    let recorded = (tracked || !queued) && analytics::observe(&mut tx, &event).await?;
    tx.commit().await?;
    Ok(recorded)
}

async fn process(
    state: &AppState,
    app: &GithubApp,
    event: &str,
    payload: &Value,
    ev: &trigger::Event,
) -> Result<Outcome, kubeify_core::Error> {
    match event {
        "installation" => installation(state, app, payload).await,
        "installation_repositories" => installation_repositories(state, app, payload).await,
        "push" => push(state, app, payload, ev).await,
        "workflow_job" => {
            if observe_workflow_job(state, app.id, payload).await? {
                Ok(Outcome::Processed(
                    "Updated the GitHub Actions runners.".into(),
                ))
            } else {
                Ok(Outcome::Ignored("No runners here match this job.".into()))
            }
        }
        "pull_request" => {
            let Some(pr) = events::pull_request(payload) else {
                return Ok(Outcome::Ignored(format!(
                    "Kubeify doesn’t use this pull request event ({}).",
                    payload["action"].as_str().unwrap_or("?")
                )));
            };
            let Some(inst) =
                gdb::installation_by_github_id(&state.pool, app.id, pr.installation_id).await?
            else {
                return Ok(Outcome::Ignored(
                    "Kubeify doesn’t know this GitHub installation.".into(),
                ));
            };
            // A suspended installation previews nothing, but a pull request
            // closed meanwhile still tears its previews down.
            if inst.suspended && pr.action != events::PrAction::Close {
                return Ok(Outcome::Ignored(
                    "The GitHub App is suspended for this account.".into(),
                ));
            }
            preview::on_pull_request(state, app, &inst, &pr, ev)
                .await
                .map(Outcome::Processed)
        }
        other => Ok(Outcome::Ignored(format!(
            "Kubeify doesn’t use this event ({other})."
        ))),
    }
}

/// "1 preview", "3 previews".
pub(super) fn counted(n: impl TryInto<u64>, one: &str, many: &str) -> String {
    let n = n.try_into().unwrap_or(u64::MAX);
    format!("{n} {}", if n == 1 { one } else { many })
}

fn repo_writes(repos: &[events::RepoInfo]) -> Vec<RepositoryWrite<'_>> {
    repos
        .iter()
        .map(|r| RepositoryWrite {
            repository_id: r.id,
            full_name: &r.full_name,
            private: r.private,
            default_branch: &r.default_branch,
            clone_url: &r.clone_url,
            html_url: &r.html_url,
            archived: r.archived,
            pushed_at: r.pushed_at,
        })
        .collect()
}

async fn record_installation(
    state: &AppState,
    app: &GithubApp,
    v: &Value,
) -> Result<Option<gdb::Installation>, kubeify_core::Error> {
    let Some(info) = events::installation(v) else {
        return Ok(None);
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let inst = gdb::upsert_installation(
        &mut tx,
        app,
        &InstallationWrite {
            installation_id: info.id,
            account_login: &info.account_login,
            account_type: &info.account_type,
            repository_selection: &info.repository_selection,
            suspended: info.suspended,
        },
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(Some(inst))
}

async fn installation(
    state: &AppState,
    app: &GithubApp,
    payload: &Value,
) -> Result<Outcome, kubeify_core::Error> {
    let action = payload["action"].as_str().unwrap_or_default();
    let Some(gh_id) = payload["installation"]["id"].as_i64() else {
        return Ok(Outcome::Ignored(
            "The event doesn’t say which GitHub installation it’s for.".into(),
        ));
    };
    match action {
        "deleted" => {
            // Its previews go first (their rows go with the installation).
            let mut tx = state
                .pool
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            let ids = gdb::active_previews_of_app(&mut *tx, app.id, Some(gh_id)).await?;
            let n = preview::close_previews(state, &mut tx, &ids, "the GitHub App was uninstalled")
                .await?;
            gdb::delete_installation(&mut *tx, app.id, gh_id).await?;
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            super::client::forget_app(app.id);
            Ok(Outcome::Processed(format!(
                "The GitHub App was uninstalled. Removed {}.",
                counted(n, "preview", "previews")
            )))
        }
        "suspend" => {
            // Suspended: nothing of it keeps running or waiting — its
            // previews are closed, its waiting deploys dropped, and the
            // cached app credentials forgotten.
            let mut tx = state
                .pool
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            gdb::set_installation_suspended(&mut *tx, app.id, gh_id, true).await?;
            let ids = gdb::active_previews_of_app(&mut *tx, app.id, Some(gh_id)).await?;
            let n = preview::close_previews(
                state,
                &mut tx,
                &ids,
                "the GitHub App installation was suspended",
            )
            .await?;
            let waiting = match gdb::installation_by_github_id(&mut *tx, app.id, gh_id).await? {
                Some(i) => gdb::delete_pending_deploys_of_installation(&mut *tx, i.id).await?,
                None => 0,
            };
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            super::client::forget_app(app.id);
            Ok(Outcome::Processed(format!(
                "The GitHub App was suspended. Removed {} and cancelled {}.",
                counted(n, "preview", "previews"),
                counted(waiting, "waiting deploy", "waiting deploys")
            )))
        }
        "unsuspend" => {
            gdb::set_installation_suspended(&state.pool, app.id, gh_id, false).await?;
            Ok(Outcome::Processed("The GitHub App works again.".into()))
        }
        _ => {
            let Some(inst) = record_installation(state, app, &payload["installation"]).await?
            else {
                return Ok(Outcome::Ignored(
                    "Kubeify couldn’t read the installation in this event.".into(),
                ));
            };
            let repos: Vec<events::RepoInfo> = payload["repositories"]
                .as_array()
                .map(|a| a.iter().filter_map(events::repo).collect())
                .unwrap_or_default();
            let mut tx = state
                .pool
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            gdb::upsert_repositories(&mut tx, inst.id, &repo_writes(&repos)).await?;
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            // Clone URLs come from a listing (best effort here; saving a
            // resource retries).
            let synced = match source::sync_repositories(state, app, &inst).await {
                Ok(n) => format!("Found {}.", counted(n, "repository", "repositories")),
                Err(e) => format!(
                    "Couldn’t list its repositories. {}",
                    e.to_problem().detail.unwrap_or_default()
                ),
            };
            Ok(Outcome::Processed(format!(
                "Updated the GitHub App on {}. {synced}",
                inst.account_login
            )))
        }
    }
}

async fn installation_repositories(
    state: &AppState,
    app: &GithubApp,
    payload: &Value,
) -> Result<Outcome, kubeify_core::Error> {
    let Some(inst) = record_installation(state, app, &payload["installation"]).await? else {
        return Ok(Outcome::Ignored(
            "Kubeify couldn’t read the installation in this event.".into(),
        ));
    };
    let added: Vec<events::RepoInfo> = payload["repositories_added"]
        .as_array()
        .map(|a| a.iter().filter_map(events::repo).collect())
        .unwrap_or_default();
    let removed: Vec<i64> = payload["repositories_removed"]
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["id"].as_i64()).collect())
        .unwrap_or_default();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    gdb::upsert_repositories(&mut tx, inst.id, &repo_writes(&added)).await?;
    gdb::remove_repositories(&mut *tx, inst.id, &removed).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    if !added.is_empty() {
        let _ = source::sync_repositories(state, app, &inst).await;
    }
    Ok(Outcome::Processed(format!(
        "Added {} and removed {}.",
        counted(added.len(), "repository", "repositories"),
        counted(removed.len(), "repository", "repositories")
    )))
}

async fn push(
    state: &AppState,
    app: &GithubApp,
    payload: &Value,
    ev: &trigger::Event,
) -> Result<Outcome, kubeify_core::Error> {
    let Some(p) = events::push(payload) else {
        return Ok(Outcome::Ignored("This push isn’t to a branch.".into()));
    };
    if p.deleted {
        return Ok(Outcome::Ignored(format!(
            "The branch {} was deleted.",
            p.branch
        )));
    }
    let Some(inst) = gdb::installation_by_github_id(&state.pool, app.id, p.installation_id).await?
    else {
        return Ok(Outcome::Ignored(
            "Kubeify doesn’t know this GitHub installation.".into(),
        ));
    };
    if inst.suspended {
        return Ok(Outcome::Ignored(
            "The GitHub App is suspended for this account.".into(),
        ));
    }
    // The repository list sorts by last push (GitHub sets `pushed_at`).
    if let Some(at) = events::pushed_at(&payload["repository"]["pushed_at"]) {
        gdb::record_push(&state.pool, inst.id, p.repository_id, at).await?;
    }
    let candidates =
        gdb::resources_for_repository(&state.pool, inst.org_id, inst.id, p.repository_id).await?;
    let targets: Vec<_> = candidates
        .into_iter()
        .filter(|r| {
            serde_json::from_value::<ResourceSpec>(r.spec.clone())
                .ok()
                .and_then(|s| s.source)
                .and_then(|s| s.github().cloned())
                .is_some_and(|g| g.auto_deploy && g.git_ref == p.branch)
        })
        .collect();
    if targets.is_empty() {
        return Ok(Outcome::Ignored(format!(
            "Nothing deploys when {} gets a push to {}.",
            p.repository, p.branch
        )));
    }
    if events::skip_requested(&p.message) {
        return Ok(Outcome::Ignored(format!(
            "The commit message asks to skip deploys. Skipped {}.",
            counted(targets.len(), "app", "apps")
        )));
    }
    let origin = DeployOrigin {
        kind: OriginKind::Push,
        provider: "github".into(),
        repository: p.repository.clone(),
        repository_id: Some(p.repository_id),
        branch: p.branch.clone(),
        base_branch: None,
        commit: p.after.clone(),
        pull_request: None,
        actor: p.sender.clone(),
        fork: false,
        web_url: Some(app.web_url.clone()),
        digest: None,
    };
    let mut out = Vec::new();
    for r in targets {
        let name = kubeify_db::deploy::get_resource(&state.pool, r.id)
            .await?
            .map_or_else(|| "A deleted app".to_owned(), |r| r.name);
        // Preview copies track pull request refs and never match a branch.
        let started = trigger::deploy(state, r.id, inst.id, origin.clone(), ev).await?;
        out.push(match started {
            trigger::Started::Queued(_) => format!("{name}: deploy started."),
            trigger::Started::AwaitingApproval(_) => format!("{name}: waiting for approval."),
            trigger::Started::Refused(_, m) => {
                format!(
                    "{name}: not deployed. {}.",
                    m.trim_end().trim_end_matches('.')
                )
            }
            trigger::Started::Waiting => {
                format!("{name}: waiting for the running deploy to finish.")
            }
            trigger::Started::Superseded => {
                format!("{name}: skipped for a newer push.")
            }
        });
    }
    Ok(Outcome::Processed(out.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_paths() {
        assert!(is_webhook_path(
            "/api/v1/github/webhooks/0190a0a0-0000-7000-8000-000000000000"
        ));
        assert!(!is_webhook_path("/api/v1/github/webhooks/"));
        assert!(!is_webhook_path("/api/v1/github/webhooks/x/y"));
        assert!(!is_webhook_path("/api/v1/github/apps"));
    }

    #[tokio::test]
    async fn each_client_reads_at_most_its_share() {
        let a: IpAddr = "203.0.113.70".parse().unwrap();
        let b: IpAddr = "203.0.113.71".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..PER_CLIENT_READS {
            let mut r = ClientRead::join(a);
            assert!(r.acquire().await);
            held.push(r);
        }
        // A further delivery from the same address waits its turn.
        let mut waiting = ClientRead::join(a);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), waiting.acquire())
                .await
                .is_err()
        );
        // Another address is not affected.
        let mut other = ClientRead::join(b);
        assert!(other.acquire().await);
        // A released slot goes to the waiting delivery.
        drop(held.pop());
        assert!(
            tokio::time::timeout(Duration::from_secs(5), waiting.acquire())
                .await
                .unwrap()
        );
        // Released on drop, and the entries removed.
        drop((held, waiting, other));
        let m = client_reads().lock().unwrap();
        assert!(!m.contains_key(&a) && !m.contains_key(&b));
    }
}
