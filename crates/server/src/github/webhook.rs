//! `POST /api/v1/github/webhooks/{app_id}` and the `github.webhook` job.
//!
//! The route is public (GitHub calls it) and does as little as possible
//! before trusting the request: per-app rate limit → the app must exist →
//! `X-Hub-Signature-256` over the raw body (HMAC-SHA256 with the app's
//! webhook secret, constant-time compare) → header and JSON checks → the
//! delivery is recorded (unique per app and `X-GitHub-Delivery`, so
//! replays and redeliveries are acknowledged and ignored) and a job is
//! queued in the same transaction. All work (deploys, previews,
//! installation bookkeeping) happens in the job, retried on transient
//! failures. Body size is capped by `server.body_limit` (default 2 MiB).

use std::num::NonZeroU32;
use std::sync::OnceLock;

use axum::Json;
use axum::extract::State;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use kubeify_core::ErrorCode;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeployOrigin, OriginKind};
use kubeify_db::github::{self as gdb, GithubApp, InstallationWrite, RepositoryWrite};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;
use uuid::Uuid;

use super::events;
use super::{app, preview, source, trigger};
use crate::error::{ApiError, ApiPath, Problem};
use crate::http::rate_limit::KeyedLimiter;
use crate::state::AppState;

/// What the webhook endpoint answers.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookAck {
    /// `queued`, `duplicate` or `pong`.
    pub result: String,
    /// The recorded delivery (when queued).
    pub delivery_id: Option<Uuid>,
}

fn limiter() -> &'static KeyedLimiter<Uuid> {
    static L: OnceLock<KeyedLimiter<Uuid>> = OnceLock::new();
    L.get_or_init(|| {
        KeyedLimiter::per_minute(
            NonZeroU32::new(600).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(300).unwrap_or(NonZeroU32::MIN),
        )
    })
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Receives a GitHub webhook delivery. **Public** (called by GitHub):
/// authenticated by the `X-Hub-Signature-256` HMAC of the body with the
/// app's webhook secret. Deliveries are deduplicated by
/// `X-GitHub-Delivery` and processed asynchronously.
#[utoipa::path(
    post, path = "/api/v1/github/webhooks/{app_id}", tag = "github", operation_id = "receiveGithubWebhook",
    params(
        ("app_id" = Uuid, Path, description = "Kubeify GitHub App ID (from the app's webhook URL)"),
        ("X-GitHub-Event" = String, Header, description = "Event name"),
        ("X-GitHub-Delivery" = String, Header, description = "Delivery GUID"),
        ("X-Hub-Signature-256" = String, Header, description = "`sha256=` HMAC of the body"),
    ),
    request_body(content = Object, content_type = "application/json", description = "The event payload (raw body)."),
    responses(
        (status = 200, description = "Already received (replay) or `ping`.", body = WebhookAck),
        (status = 202, description = "Queued for processing.", body = WebhookAck),
        (status = 401, description = "Missing or invalid signature.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such app.", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Body too large.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Malformed headers or payload.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many deliveries for this app.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn receive(
    State(state): State<AppState>,
    ApiPath(app_id): ApiPath<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<WebhookAck>), ApiError> {
    if let Err(after) = limiter().check(&app_id) {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            format!("too many deliveries; retry in {after}s"),
        ));
    }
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
    let creds = app::open(&state, &app).await?;
    if !events::verify_signature(
        creds.webhook_secret.as_bytes(),
        &body,
        header(&headers, "x-hub-signature-256"),
    ) {
        tracing::warn!(app = %app.id, "GitHub webhook with a missing or invalid signature");
        return Err(ApiError::new(
            ErrorCode::Unauthenticated,
            "the webhook signature is missing or invalid",
        )
        .with_extension("reason", json!("webhook_signature_invalid")));
    }
    drop(creds);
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
    let payload: Value = serde_json::from_slice(&body)
        .map_err(|_| ApiError::invalid_field("body", "json_invalid", "not a JSON document"))?;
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
        return Ok((
            StatusCode::OK,
            Json(WebhookAck {
                result: "duplicate".into(),
                delivery_id: None,
            }),
        ));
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
        let result = process(state, &app, &d.event, &d.payload).await;
        let (st, text) = match result {
            Ok(Outcome::Processed(t)) => ("processed", t),
            Ok(Outcome::Ignored(t)) => ("ignored", t),
            Err(e) if ctx.attempt() < WebhookJob::MAX_ATTEMPTS => {
                gdb::finish_delivery(&state.pool, d.id, "queued", &format!("retrying: {e}"))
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

async fn process(
    state: &AppState,
    app: &GithubApp,
    event: &str,
    payload: &Value,
) -> Result<Outcome, kubeify_core::Error> {
    match event {
        "installation" => installation(state, app, payload).await,
        "installation_repositories" => installation_repositories(state, app, payload).await,
        "push" => push(state, app, payload).await,
        "pull_request" => {
            let Some(pr) = events::pull_request(payload) else {
                return Ok(Outcome::Ignored(format!(
                    "pull_request action '{}' is not used",
                    payload["action"].as_str().unwrap_or("?")
                )));
            };
            let Some(inst) =
                gdb::installation_by_github_id(&state.pool, app.id, pr.installation_id).await?
            else {
                return Ok(Outcome::Ignored("unknown installation".into()));
            };
            if inst.suspended {
                return Ok(Outcome::Ignored("the installation is suspended".into()));
            }
            preview::on_pull_request(state, app, &inst, &pr)
                .await
                .map(Outcome::Processed)
        }
        other => Ok(Outcome::Ignored(format!("event '{other}' is not used"))),
    }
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
        return Ok(Outcome::Ignored("no installation in the payload".into()));
    };
    match action {
        "deleted" => {
            gdb::delete_installation(&state.pool, app.id, gh_id).await?;
            super::client::forget_app(app.id);
            Ok(Outcome::Processed(format!("installation {gh_id} removed")))
        }
        "suspend" | "unsuspend" => {
            gdb::set_installation_suspended(&state.pool, app.id, gh_id, action == "suspend")
                .await?;
            Ok(Outcome::Processed(format!(
                "installation {gh_id} {action}ed"
            )))
        }
        _ => {
            let Some(inst) = record_installation(state, app, &payload["installation"]).await?
            else {
                return Ok(Outcome::Ignored("malformed installation".into()));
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
                Ok(n) => format!(", {n} repositories listed"),
                Err(e) => format!(
                    ", listing failed: {}",
                    e.to_problem().detail.unwrap_or_default()
                ),
            };
            Ok(Outcome::Processed(format!(
                "installation {gh_id} on {} recorded ({action}){synced}",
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
        return Ok(Outcome::Ignored("malformed installation".into()));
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
        "{} repositories added, {} removed",
        added.len(),
        removed.len()
    )))
}

async fn push(
    state: &AppState,
    app: &GithubApp,
    payload: &Value,
) -> Result<Outcome, kubeify_core::Error> {
    let Some(p) = events::push(payload) else {
        return Ok(Outcome::Ignored("not a branch push".into()));
    };
    if p.deleted {
        return Ok(Outcome::Ignored(format!("branch {} deleted", p.branch)));
    }
    let Some(inst) = gdb::installation_by_github_id(&state.pool, app.id, p.installation_id).await?
    else {
        return Ok(Outcome::Ignored("unknown installation".into()));
    };
    if inst.suspended {
        return Ok(Outcome::Ignored("the installation is suspended".into()));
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
            "no resource deploys {} on push to {}",
            p.repository, p.branch
        )));
    }
    if events::skip_requested(&p.message) {
        return Ok(Outcome::Ignored(format!(
            "skipped by the commit message ({} resource(s))",
            targets.len()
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
    };
    let mut out = Vec::new();
    for r in targets {
        // Preview copies track pull request refs and never match a branch.
        let started = trigger::deploy(state, r.id, inst.id, origin.clone()).await?;
        out.push(match started {
            trigger::Started::Queued(d) => format!("{}: deployment {d} queued", r.id),
            trigger::Started::AwaitingApproval(q) => format!("{}: awaiting approval ({q})", r.id),
            trigger::Started::Refused(c, m) => format!("{}: refused {c}: {m}", r.id),
            trigger::Started::Waiting => {
                format!("{}: waiting for the running deploy", r.id)
            }
        });
    }
    Ok(Outcome::Processed(out.join("; ")))
}
