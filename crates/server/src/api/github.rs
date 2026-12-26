//! GitHub App integration (Phase 4): app registration (manifest flow or
//! import), installations and their repositories, webhook deliveries
//! (with local redelivery), the vulnerability pull request/issue policy,
//! and pull request preview settings.
//!
//! Permissions: registering, changing and removing apps, syncing, setting
//! the vulnerability policy, and reading deliveries need `provider:manage`
//! on the org (owners and admins); listing apps, installations and
//! repositories and reading the policy needs only membership (`org:read`)
//! so maintainers can pick a repository for a resource. Preview settings
//! need `settings:manage` on the template environment (`env:read_secret`
//! as well to turn `include_secrets` on); a change takes effect on live
//! previews at once (previews or fork previews turned off close the
//! previews they no longer allow; secret copying turned off blanks the
//! copied secrets at the next housekeeping).
//! The webhook receiver itself is in [`crate::github::webhook`].

use std::collections::HashSet;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{Permission, Target};
use kubeify_core::{EnvironmentId, Error as CoreError, ErrorCode, OrgId};
use kubeify_db::github::{self as gdb, GithubApp, Installation, PreviewSettings};
use kubeify_db::queue::EnqueueOptions;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::common::{
    ConfirmRequest, check_confirm, environment_target, load_environment, load_org,
};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::github::{app, client, source};
use crate::state::AppState;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn org_target(org: OrgId) -> Target {
    Target::Org { org_id: org }
}

fn unavailable(e: &client::GithubError) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, e.to_string())
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

// ------------------------------------------------------------------- views

/// A registered GitHub App (no secrets).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GithubAppView {
    /// Kubeify ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// `pending` (manifest flow running) or `active`.
    pub state: String,
    /// Name.
    pub name: String,
    /// GitHub's app ID.
    pub app_id: Option<i64>,
    /// Slug.
    pub slug: Option<String>,
    /// GitHub (or GitHub Enterprise Server) URL.
    pub web_url: String,
    /// REST API URL.
    pub api_url: String,
    /// GitHub account the app belongs to.
    pub owner_login: Option<String>,
    /// The app's settings page on GitHub.
    pub html_url: Option<String>,
    /// Where GitHub delivers webhooks (needs `server.public_base_url`).
    pub webhook_url: Option<String>,
    /// Page that installs the app on accounts and repositories.
    pub install_url: Option<String>,
    /// The last check of the app's webhook URL at GitHub against
    /// `webhook_url` (at start-up, or `POST …/webhook/sync`); none yet.
    pub webhook_sync: Option<WebhookSyncView>,
    /// Created.
    pub created_at: String,
}

/// The last check of an app's webhook URL at GitHub.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookSyncView {
    /// `ok` (GitHub had Kubeify's URL), `updated` (Kubeify changed it),
    /// `foreign` (it points somewhere Kubeify didn't set; left alone) or
    /// `failed` (not read or not changed): warn on the last two.
    pub outcome: String,
    /// The URL GitHub had before the check (none: it couldn't be read).
    pub github_url: Option<String>,
    /// The URL Kubeify serves the app's webhooks on.
    pub expected_url: String,
    /// What went wrong (failed, foreign).
    pub message: Option<String>,
    /// When.
    pub checked_at: String,
}

fn sync_view(s: &gdb::WebhookSync) -> WebhookSyncView {
    WebhookSyncView {
        outcome: s.outcome.clone(),
        github_url: s.github_url.clone(),
        expected_url: s.expected_url.clone(),
        message: s.message.clone(),
        checked_at: rfc3339(s.checked_at),
    }
}

/// Views of `apps` with their last webhook URL checks.
async fn app_views(state: &AppState, apps: &[GithubApp]) -> Result<Vec<GithubAppView>, ApiError> {
    let ids: Vec<Uuid> = apps.iter().map(|a| a.id).collect();
    let syncs = gdb::webhook_syncs(&state.pool, &ids).await?;
    Ok(apps
        .iter()
        .map(|a| {
            let mut v = app_view(state, a);
            v.webhook_sync = syncs.iter().find(|s| s.app_id == a.id).map(sync_view);
            v
        })
        .collect())
}

fn app_view(state: &AppState, a: &GithubApp) -> GithubAppView {
    let install_url = a
        .slug
        .as_ref()
        .map(|s| format!("{}/apps/{s}/installations/new", a.web_url));
    GithubAppView {
        id: a.id,
        org_id: a.org_id.as_uuid(),
        state: a.state.clone(),
        name: a.name.clone(),
        app_id: a.app_id,
        slug: a.slug.clone(),
        web_url: a.web_url.clone(),
        api_url: a.api_url.clone(),
        owner_login: a.owner_login.clone(),
        html_url: a.html_url.clone(),
        webhook_url: state
            .config
            .server
            .public_base_url
            .as_deref()
            .map(|b| app::webhook_url(b, a.id)),
        install_url,
        webhook_sync: None,
        created_at: rfc3339(a.created_at),
    }
}

fn app_audit(a: &GithubApp) -> AuditTarget {
    AuditTarget::org(
        a.org_id,
        "github_app",
        a.id,
        a.slug.clone().unwrap_or_else(|| a.name.clone()),
    )
}

/// Apps of an org.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubAppList {
    /// Apps.
    pub items: Vec<GithubAppView>,
}

/// An installation of an app.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GithubInstallationView {
    /// Kubeify ID (used in resource sources as `installation_id`).
    pub id: Uuid,
    /// App (Kubeify ID).
    pub app_id: Uuid,
    /// GitHub's installation ID.
    pub installation_id: i64,
    /// Account login.
    pub account_login: String,
    /// `User` or `Organization`.
    pub account_type: String,
    /// `all` or `selected`.
    pub repository_selection: String,
    /// Suspended on GitHub.
    pub suspended: bool,
    /// Last repository listing.
    pub repositories_synced_at: Option<String>,
    /// Repositories it can access (from the last listing and webhooks).
    pub repository_count: i64,
    /// The account on GitHub (the app's web URL).
    pub account_url: Option<String>,
}

impl From<Installation> for GithubInstallationView {
    fn from(i: Installation) -> Self {
        Self {
            id: i.id,
            app_id: i.app_ref,
            installation_id: i.installation_id,
            account_login: i.account_login,
            account_type: i.account_type,
            repository_selection: i.repository_selection,
            suspended: i.suspended,
            repositories_synced_at: i.repositories_synced_at.map(rfc3339),
            repository_count: 0,
            account_url: None,
        }
    }
}

/// Installations.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubInstallationList {
    /// Installations.
    pub items: Vec<GithubInstallationView>,
}

/// A repository an installation can access.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GithubRepositoryView {
    /// GitHub's repository ID.
    pub repository_id: i64,
    /// `owner/name` (use as `repository` in a resource source).
    pub full_name: String,
    /// Private.
    pub private: bool,
    /// Default branch.
    pub default_branch: String,
    /// Web page.
    pub html_url: String,
    /// Archived.
    pub archived: bool,
    /// Last push to any branch (GitHub's `pushed_at`), recorded when the
    /// repository list is synced and on push webhooks; `null` until known.
    pub pushed_at: Option<String>,
}

/// How a repository list is ordered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RepositorySort {
    /// By `owner/name` (default).
    #[default]
    Name,
    /// Latest push first; repositories whose last push is unknown come
    /// last, by name.
    Pushed,
}

/// Repository list options.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RepositoryListQuery {
    /// `name` (default) or `pushed` (latest push first).
    #[serde(default)]
    #[param(inline)]
    pub sort: Option<RepositorySort>,
}

/// Repositories.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRepositoryList {
    /// Repositories.
    pub items: Vec<GithubRepositoryView>,
}

// ---------------------------------------------------------------- loaders

async fn load_app(state: &AppState, caller: &Caller, id: Uuid) -> Result<GithubApp, ApiError> {
    let a = gdb::get_app(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("github_app", id))?;
    if !caller.actor.is_member_of(a.org_id) {
        return Err(not_found("github_app", id));
    }
    Ok(a)
}

async fn load_installation(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<(Installation, GithubApp), ApiError> {
    let i = gdb::get_installation(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("github_installation", id))?;
    if !caller.actor.is_member_of(i.org_id) {
        return Err(not_found("github_installation", id));
    }
    let a = gdb::get_app(&state.pool, i.app_ref)
        .await?
        .ok_or_else(|| not_found("github_installation", id))?;
    Ok((i, a))
}

// ------------------------------------------------------------------- apps

/// Lists an org's GitHub Apps (members).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/github/apps", tag = "github", operation_id = "listGithubApps",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Apps.", body = GithubAppList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_apps(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<GithubAppList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgRead, &org_target(org.id))?;
    let apps = gdb::list_apps(&state.pool, org.id).await?;
    Ok(Json(GithubAppList {
        items: app_views(&state, &apps).await?,
    }))
}

/// Fetches a GitHub App (members).
#[utoipa::path(
    get, path = "/api/v1/github/apps/{app_id}", tag = "github", operation_id = "getGithubApp",
    params(("app_id" = Uuid, Path, description = "Kubeify GitHub App ID")),
    responses(
        (status = 200, description = "The app.", body = GithubAppView),
        (status = 404, description = "No such app (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_app(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(app_id): ApiPath<Uuid>,
) -> Result<Json<GithubAppView>, ApiError> {
    let a = load_app(&state, &caller, app_id).await?;
    caller.authorize(Permission::OrgRead, &org_target(a.org_id))?;
    let mut views = app_views(&state, std::slice::from_ref(&a)).await?;
    Ok(Json(views.remove(0)))
}

/// Checks the app's webhook URL at GitHub and points it at Kubeify's
/// (`provider:manage`; app JWT, `PATCH /app/hook/config`). Unlike the
/// start-up check, a URL Kubeify didn't set is replaced too. A GitHub
/// failure is recorded and returned in `webhook_sync` (`failed`).
#[utoipa::path(
    post, path = "/api/v1/github/apps/{app_id}/webhook/sync", tag = "github", operation_id = "syncGithubWebhookUrl",
    params(("app_id" = Uuid, Path, description = "Kubeify GitHub App ID")),
    responses(
        (status = 200, description = "The app with the check's outcome in `webhook_sync`.", body = GithubAppView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such app (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The app is not registered yet, or server.public_base_url is not set.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn sync_webhook_url(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(app_id): ApiPath<Uuid>,
) -> Result<Json<GithubAppView>, ApiError> {
    let a = load_app(&state, &caller, app_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(a.org_id))?;
    if a.state != "active" {
        return Err(CoreError::Conflict("Register the GitHub App first.".into()).into());
    }
    if state.config.server.public_base_url.is_none() {
        return Err(CoreError::Conflict(
            "Set a public web address for Kubeify before connecting GitHub.".into(),
        )
        .into());
    }
    let checked = crate::github::hook::check(&state, &a, crate::github::hook::Trigger::Admin)
        .await?
        .ok_or_else(|| not_found("github_app", a.id))?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    let entry = if checked.replaced.is_some() {
        crate::github::hook::audit_entry(&a, &checked, "admin")
    } else {
        AuditEntry::new("github_app.webhook_check", app_audit(&a))
            .metadata(json!({"outcome": checked.sync.outcome}))
    };
    m.commit(entry).await?;
    let mut v = app_view(&state, &a);
    v.webhook_sync = Some(sync_view(&checked.sync));
    Ok(Json(v))
}

/// Starts the manifest flow.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartManifestRequest {
    /// Request Actions read, Administration write and workflow_job events
    /// for repository runners. Server capacity is enabled separately.
    #[serde(default)]
    pub runners: bool,
    /// App name on GitHub (unique on GitHub; default `Kubeify (<org slug>)`).
    #[serde(default)]
    pub name: Option<String>,
    /// GitHub organization to create the app under (default: the signed-in
    /// GitHub user's account).
    #[serde(default)]
    pub organization: Option<String>,
    /// GitHub Enterprise Server URL (default github.com).
    #[serde(default)]
    pub web_url: Option<String>,
    /// GitHub Enterprise Server API URL (default `<web_url>/api/v3`).
    #[serde(default)]
    pub api_url: Option<String>,
}

/// What the dashboard needs to send the browser to GitHub.
#[derive(Debug, Serialize, ToSchema)]
pub struct ManifestFlow {
    /// The pending app.
    pub app: GithubAppView,
    /// POST a form with one field, `manifest` (the JSON below as a string),
    /// to this URL in the browser.
    pub post_url: String,
    /// The manifest.
    pub manifest: Value,
    /// One-time state (also in `post_url`); GitHub returns it to the
    /// redirect page with `code`. Valid for one hour.
    pub state: String,
    /// Expires.
    pub expires_at: String,
}

fn valid_login(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 39
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Starts registering a GitHub App with the manifest flow
/// (`provider:manage`). Needs `server.public_base_url`: GitHub must reach
/// the webhook URL. The dashboard POSTs `manifest` to `post_url`; GitHub
/// creates the app and redirects to
/// `<public_base_url>/settings/integrations/github/callback?code=…&state=…`,
/// which completes the flow with `POST /github/apps/manifest/complete`.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/github/apps/manifest", tag = "github", operation_id = "startGithubManifest",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = StartManifestRequest,
    responses(
        (status = 201, description = "Pending app and manifest.", body = ManifestFlow),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "server.public_base_url is not set.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn start_manifest(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<StartManifestRequest>,
) -> Result<(StatusCode, Json<ManifestFlow>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProviderManage, &org_target(org.id))?;
    let Some(base) = state.config.server.public_base_url.clone() else {
        return Err(CoreError::Conflict(
            "GitHub needs a public address to send updates to Kubeify. Ask a Kubeify admin to run kubeify install again with --public-url https://<panel domain>.".into(),
        )
        .into());
    };
    let ep = app::endpoints(req.web_url.as_deref(), req.api_url.as_deref())
        .map_err(|(f, m)| ApiError::invalid_field(f, "url_invalid", m))?;
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("Kubeify ({})", org.slug), str::to_owned);
    if name.chars().count() > 34 || name.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "name",
            "name_invalid",
            "Use up to 34 characters, GitHub’s limit.",
        ));
    }
    let owner = req
        .organization
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if owner.is_some_and(|o| !valid_login(o)) {
        return Err(ApiError::invalid_field(
            "organization",
            "github_login_invalid",
            "Enter the GitHub organization’s account name.",
        ));
    }
    let (st, hash) = app::new_state()?;
    let id = Uuid::now_v7();
    let expires = OffsetDateTime::now_utc() + app::MANIFEST_TTL;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let a = gdb::insert_pending_app(
        m.conn(),
        &gdb::NewPendingApp {
            id,
            org_id: org.id,
            name: &name,
            web_url: &ep.web_url,
            api_url: &ep.api_url,
            owner_login: owner,
            state_hash: &hash,
            expires_at: expires,
            created_by: caller.user_id(),
        },
    )
    .await?;
    m.commit(
        AuditEntry::new("github_app.manifest_start", app_audit(&a))
            .metadata(json!({"web_url": a.web_url, "organization": owner, "name": name})),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(ManifestFlow {
            app: app_view(&state, &a),
            post_url: app::manifest_post_url(&ep.web_url, owner, &st),
            manifest: app::manifest(&name, &base, id, req.runners),
            state: st.to_string(),
            expires_at: rfc3339(expires),
        }),
    ))
}

/// Completes the manifest flow.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteManifestRequest {
    /// `state` from the redirect.
    pub state: String,
    /// `code` from the redirect (valid one hour, once).
    pub code: String,
}

/// Completes the manifest flow (`provider:manage` on the pending app's
/// org): exchanges `code` for the app's credentials and stores them
/// encrypted.
#[utoipa::path(
    post, path = "/api/v1/github/apps/manifest/complete", tag = "github", operation_id = "completeGithubManifest",
    request_body = CompleteManifestRequest,
    responses(
        (status = 200, description = "The registered app; install it next (`install_url`).", body = GithubAppView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or expired state.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "GitHub refused the code or is unreachable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn complete_manifest(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CompleteManifestRequest>,
) -> Result<Json<GithubAppView>, ApiError> {
    let hash = app::hash_state(req.state.trim());
    let pending = gdb::app_by_state_hash(&state.pool, &hash)
        .await?
        .filter(|a| {
            a.state == "pending"
                && a.manifest_expires_at
                    .is_some_and(|t| t > OffsetDateTime::now_utc())
                && caller.actor.is_member_of(a.org_id)
        })
        .ok_or_else(|| not_found("github_manifest_flow", "state"))?;
    caller.authorize(Permission::ProviderManage, &org_target(pending.org_id))?;
    let conv = client::convert_manifest(&state, &pending, req.code.trim())
        .await
        .map_err(|e| unavailable(&e))?;
    let creds = app::Credentials {
        pem: conv.pem.clone(),
        webhook_secret: conv.webhook_secret.clone().unwrap_or_default(),
        client_secret: conv.client_secret.clone().unwrap_or_default(),
    };
    if creds.webhook_secret.is_empty() {
        return Err(ApiError::new(
            ErrorCode::Unavailable,
            "GitHub returned no webhook secret",
        ));
    }
    app::AppKey::from_pem(&creds.pem).map_err(|m| {
        ApiError::new(
            ErrorCode::Unavailable,
            format!("GitHub returned an unusable key: {m}"),
        )
    })?;
    let sealed = app::seal(&state, pending.org_id, pending.id, &creds).await?;
    let owner = conv
        .owner
        .as_ref()
        .and_then(|o| o["login"].as_str())
        .map(str::to_owned);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let a = gdb::activate_app(
        m.conn(),
        pending.id,
        &gdb::AppCredentials {
            app_id: conv.id,
            slug: &conv.slug,
            name: &conv.name,
            client_id: conv.client_id.as_deref(),
            html_url: conv.html_url.as_deref(),
            owner_login: owner.as_deref(),
            credentials: &sealed,
        },
    )
    .await
    .map_err(|e| {
        if e.unique_violation().is_some() {
            ApiError::from(CoreError::Conflict(
                "this GitHub App is already registered".into(),
            ))
        } else {
            e.into()
        }
    })?
    .ok_or_else(|| not_found("github_app", pending.id))?;
    // The manifest registered Kubeify's webhook URL: start-up may move it
    // when the public URL changes (n84).
    if let Some(base) = state.config.server.public_base_url.as_deref() {
        let url = app::webhook_url(base, a.id);
        gdb::put_webhook_sync(m.conn(), a.id, &url, Some(&url), "ok", None, Some(&url)).await?;
    }
    m.commit(
        AuditEntry::new("github_app.register", app_audit(&a))
            .metadata(json!({"app_id": a.app_id, "slug": a.slug, "method": "manifest"})),
    )
    .await?;
    Ok(Json(app_view(&state, &a)))
}

/// Registers an existing GitHub App.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportAppRequest {
    /// GitHub's app ID.
    pub app_id: i64,
    /// The app's private key (PEM).
    pub private_key: String,
    /// The app's webhook secret.
    pub webhook_secret: String,
    /// GitHub Enterprise Server URL (default github.com).
    #[serde(default)]
    pub web_url: Option<String>,
    /// API URL (default derived from `web_url`).
    #[serde(default)]
    pub api_url: Option<String>,
}

/// Registers an existing GitHub App by its ID, private key and webhook
/// secret (`provider:manage`), e.g. one created by hand on GitHub
/// Enterprise Server. The credentials are checked against GitHub
/// (`GET /app`) and stored encrypted. Set the app's webhook URL on GitHub
/// to `webhook_url` from the answer.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/github/apps", tag = "github", operation_id = "importGithubApp",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = ImportAppRequest,
    responses(
        (status = 201, description = "Registered.", body = GithubAppView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already registered.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "GitHub refused the credentials or is unreachable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn import_app(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ImportAppRequest>,
) -> Result<(StatusCode, Json<GithubAppView>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProviderManage, &org_target(org.id))?;
    let ep = app::endpoints(req.web_url.as_deref(), req.api_url.as_deref())
        .map_err(|(f, m)| ApiError::invalid_field(f, "url_invalid", m))?;
    if req.app_id <= 0 {
        return Err(ApiError::invalid_field(
            "app_id",
            "required",
            "GitHub's app ID",
        ));
    }
    let pem = Zeroizing::new(req.private_key);
    app::AppKey::from_pem(&pem)
        .map_err(|m| ApiError::invalid_field("private_key", "key_invalid", m))?;
    let secret = Zeroizing::new(req.webhook_secret);
    if secret.len() < 16 || secret.len() > 256 {
        return Err(ApiError::invalid_field(
            "webhook_secret",
            "secret_invalid",
            "16–256 characters",
        ));
    }
    let id = Uuid::now_v7();
    let creds = app::Credentials {
        pem,
        webhook_secret: secret,
        client_secret: Zeroizing::new(String::new()),
    };
    let sealed = app::seal(&state, org.id, id, &creds).await?;
    // A transient pending row lets the client authenticate as the app.
    let probe = GithubApp {
        id,
        org_id: org.id,
        state: "active".into(),
        name: String::new(),
        web_url: ep.web_url.clone(),
        api_url: ep.api_url.clone(),
        owner_login: None,
        app_id: Some(req.app_id),
        slug: None,
        client_id: None,
        html_url: None,
        credentials: Some(sealed.clone()),
        manifest_state_hash: None,
        manifest_expires_at: None,
        created_by: None,
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let info = client::get_app(&state, &probe)
        .await
        .map_err(|e| unavailable(&e))?;
    let slug = info["slug"].as_str().unwrap_or_default().to_owned();
    let name = info["name"].as_str().unwrap_or(&slug).to_owned();
    if slug.is_empty() {
        return Err(ApiError::new(
            ErrorCode::Unavailable,
            "GitHub didn’t return the app’s short name.",
        ));
    }
    let (_, hash) = app::new_state()?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    gdb::insert_pending_app(
        m.conn(),
        &gdb::NewPendingApp {
            id,
            org_id: org.id,
            name: &name,
            web_url: &ep.web_url,
            api_url: &ep.api_url,
            owner_login: None,
            state_hash: &hash,
            expires_at: OffsetDateTime::now_utc(),
            created_by: caller.user_id(),
        },
    )
    .await?;
    let a = gdb::activate_app(
        m.conn(),
        id,
        &gdb::AppCredentials {
            app_id: req.app_id,
            slug: &slug,
            name: &name,
            client_id: info["client_id"].as_str(),
            html_url: info["html_url"].as_str(),
            owner_login: info["owner"]["login"].as_str(),
            credentials: &sealed,
        },
    )
    .await
    .map_err(|e| {
        if e.unique_violation().is_some() {
            ApiError::from(CoreError::Conflict(
                "this GitHub App is already registered".into(),
            ))
        } else {
            e.into()
        }
    })?
    .ok_or_else(|| not_found("github_app", id))?;
    m.commit(
        AuditEntry::new("github_app.register", app_audit(&a))
            .metadata(json!({"app_id": a.app_id, "slug": a.slug, "method": "import"})),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(app_view(&state, &a))))
}

/// New credentials for an app (each optional).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateCredentialsRequest {
    /// A new private key (PEM), after generating one on GitHub.
    #[serde(default)]
    pub private_key: Option<String>,
    /// A new webhook secret, after changing it on GitHub.
    #[serde(default)]
    pub webhook_secret: Option<String>,
}

/// Replaces an app's private key and/or webhook secret
/// (`provider:manage`), e.g. after rotating them on GitHub.
#[utoipa::path(
    put, path = "/api/v1/github/apps/{app_id}/credentials", tag = "github", operation_id = "rotateGithubAppCredentials",
    params(("app_id" = Uuid, Path, description = "Kubeify GitHub App ID")),
    request_body = RotateCredentialsRequest,
    responses(
        (status = 200, description = "Stored.", body = GithubAppView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid key or secret.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn rotate_credentials(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(app_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RotateCredentialsRequest>,
) -> Result<Json<GithubAppView>, ApiError> {
    let a = load_app(&state, &caller, app_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(a.org_id))?;
    let mut creds = app::open(&state, &a).await?;
    let mut changed = Vec::new();
    if let Some(k) = req.private_key {
        let k = Zeroizing::new(k);
        app::AppKey::from_pem(&k)
            .map_err(|m| ApiError::invalid_field("private_key", "key_invalid", m))?;
        creds.pem = k;
        changed.push("private_key");
    }
    if let Some(s) = req.webhook_secret {
        let s = Zeroizing::new(s);
        if s.len() < 16 || s.len() > 256 {
            return Err(ApiError::invalid_field(
                "webhook_secret",
                "secret_invalid",
                "16–256 characters",
            ));
        }
        creds.webhook_secret = s;
        changed.push("webhook_secret");
    }
    let sealed = app::seal(&state, a.org_id, a.id, &creds).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    gdb::set_app_credentials(m.conn(), a.id, &sealed).await?;
    m.commit(
        AuditEntry::new("github_app.credentials", app_audit(&a))
            .metadata(json!({"changed": changed})),
    )
    .await?;
    client::forget_app(a.id);
    Ok(Json(app_view(&state, &a)))
}

/// Removes an app registration (`provider:manage`; type the app's slug,
/// or its name while pending). Its active pull request previews are torn
/// down first; its installations, deliveries, previews and statuses go
/// with it; resources built from its repositories stop deploying.
/// Uninstall or delete the app on GitHub separately.
#[utoipa::path(
    delete, path = "/api/v1/github/apps/{app_id}", tag = "github", operation_id = "deleteGithubApp",
    params(("app_id" = Uuid, Path, description = "Kubeify GitHub App ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 204, description = "Removed."),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_app(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(app_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    let a = load_app(&state, &caller, app_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(a.org_id))?;
    check_confirm(&req.confirm, a.slug.as_deref().unwrap_or(&a.name))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Its pull request previews go first (their rows go with the app).
    let previews = gdb::active_previews_of_app(m.conn(), a.id, None).await?;
    let removed = crate::github::preview::close_previews(
        &state,
        m.conn(),
        &previews,
        "the GitHub App was removed from Kubeify",
    )
    .await?;
    gdb::delete_app(m.conn(), a.id).await?;
    m.commit(
        AuditEntry::new("github_app.delete", app_audit(&a))
            .metadata(json!({"app_id": a.app_id, "previews_removed": removed})),
    )
    .await?;
    client::forget_app(a.id);
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------- installations

/// Lists the org's installations (members).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/github/installations", tag = "github", operation_id = "listGithubInstallations",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Installations.", body = GithubInstallationList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_installations(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<GithubInstallationList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgRead, &org_target(org.id))?;
    Ok(Json(installation_list(&state, org.id, None).await?))
}

/// An org's installations (of one app) with repository counts and links.
async fn installation_list(
    state: &AppState,
    org: OrgId,
    app: Option<Uuid>,
) -> Result<GithubInstallationList, ApiError> {
    let counts: std::collections::HashMap<Uuid, i64> = gdb::repository_counts(&state.pool, org)
        .await?
        .into_iter()
        .collect();
    let webs: std::collections::HashMap<Uuid, String> = gdb::list_apps(&state.pool, org)
        .await?
        .into_iter()
        .map(|a| (a.id, a.web_url))
        .collect();
    Ok(GithubInstallationList {
        items: gdb::list_installations(&state.pool, org, app)
            .await?
            .into_iter()
            .map(|i| {
                let id = i.id;
                let account_url = webs
                    .get(&i.app_ref)
                    .map(|w| format!("{}/{}", w.trim_end_matches('/'), i.account_login));
                GithubInstallationView {
                    repository_count: counts.get(&id).copied().unwrap_or(0),
                    account_url,
                    ..i.into()
                }
            })
            .collect(),
    })
}

/// Fetches the app's installations from GitHub and refreshes their
/// repositories (`provider:manage`) — for when webhooks were missed.
#[utoipa::path(
    post, path = "/api/v1/github/apps/{app_id}/installations/sync", tag = "github", operation_id = "syncGithubInstallations",
    params(("app_id" = Uuid, Path, description = "Kubeify GitHub App ID")),
    responses(
        (status = 200, description = "The app's installations.", body = GithubInstallationList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "GitHub is unreachable or refused.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn sync_installations(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(app_id): ApiPath<Uuid>,
) -> Result<Json<GithubInstallationList>, ApiError> {
    let a = load_app(&state, &caller, app_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(a.org_id))?;
    if a.state != "active" {
        return Err(CoreError::Conflict("Register the GitHub App first.".into()).into());
    }
    let found = client::list_app_installations(&state, &a)
        .await
        .map_err(|e| unavailable(&e))?;
    let infos: Vec<_> = found
        .iter()
        .filter_map(crate::github::events::installation)
        .collect();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let mut recorded = Vec::new();
    for i in &infos {
        recorded.push(
            gdb::upsert_installation(
                m.conn(),
                &a,
                &gdb::InstallationWrite {
                    installation_id: i.id,
                    account_login: &i.account_login,
                    account_type: &i.account_type,
                    repository_selection: &i.repository_selection,
                    suspended: i.suspended,
                },
            )
            .await?,
        );
    }
    m.commit(
        AuditEntry::new("github_app.sync", app_audit(&a))
            .metadata(json!({"installations": infos.len()})),
    )
    .await?;
    for inst in &recorded {
        if !inst.suspended
            && let Err(e) = source::sync_repositories(&state, &a, inst).await
        {
            tracing::debug!(installation = %inst.id, error = ?e.to_problem().detail, "repository listing failed");
        }
    }
    Ok(Json(installation_list(&state, a.org_id, Some(a.id)).await?))
}

/// Lists the repositories an installation can access (members).
#[utoipa::path(
    get, path = "/api/v1/github/installations/{installation_id}/repositories", tag = "github", operation_id = "listGithubRepositories",
    params(("installation_id" = Uuid, Path, description = "Kubeify installation ID"), RepositoryListQuery),
    responses(
        (status = 200, description = "Repositories.", body = GithubRepositoryList),
        (status = 404, description = "No such installation (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_repositories(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(installation_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<RepositoryListQuery>,
) -> Result<Json<GithubRepositoryList>, ApiError> {
    let (i, _) = load_installation(&state, &caller, installation_id).await?;
    caller.authorize(Permission::OrgRead, &org_target(i.org_id))?;
    Ok(Json(
        repo_list(&state, i.id, q.sort.unwrap_or_default()).await?,
    ))
}

async fn repo_list(
    state: &AppState,
    installation: Uuid,
    sort: RepositorySort,
) -> Result<GithubRepositoryList, ApiError> {
    let order = match sort {
        RepositorySort::Name => gdb::RepositoryOrder::Name,
        RepositorySort::Pushed => gdb::RepositoryOrder::Pushed,
    };
    Ok(GithubRepositoryList {
        items: gdb::list_repositories(&state.pool, installation, order)
            .await?
            .into_iter()
            .map(|r| GithubRepositoryView {
                repository_id: r.repository_id,
                full_name: r.full_name,
                private: r.private,
                default_branch: r.default_branch,
                html_url: r.html_url,
                archived: r.archived,
                pushed_at: r.pushed_at.map(rfc3339),
            })
            .collect(),
    })
}

/// Refreshes an installation's repository list from GitHub (members with
/// `resource:create` anywhere in the org would need it to pick a new
/// repository; requires `provider:manage` or is done implicitly when a
/// resource names an unknown repository).
#[utoipa::path(
    post, path = "/api/v1/github/installations/{installation_id}/repositories/sync", tag = "github", operation_id = "syncGithubRepositories",
    params(("installation_id" = Uuid, Path, description = "Kubeify installation ID")),
    responses(
        (status = 200, description = "Repositories.", body = GithubRepositoryList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "GitHub is unreachable or refused.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn sync_repositories(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(installation_id): ApiPath<Uuid>,
) -> Result<Json<GithubRepositoryList>, ApiError> {
    let (i, a) = load_installation(&state, &caller, installation_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(i.org_id))?;
    let n = source::sync_repositories(&state, &a, &i).await?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new(
            "github_installation.sync",
            AuditTarget::org(i.org_id, "github_installation", i.id, &i.account_login),
        )
        .metadata(json!({"repositories": n})),
    )
    .await?;
    Ok(Json(repo_list(&state, i.id, RepositorySort::Name).await?))
}

// ---------------------------------------------- vulnerability remediation

/// Which repositories of an installation automatically get pull requests
/// and issues for image vulnerabilities (GitHub repository IDs).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GithubRemediationPolicy {
    /// Echo the revision from GET on PUT to reject stale changes.
    pub revision: Option<String>,
    /// Whether repositories in neither list are enabled, including ones the
    /// installation gets access to later.
    pub default_enabled: bool,
    /// Repositories that are always enabled.
    pub included: Vec<i64>,
    /// Repositories that are never enabled.
    pub excluded: Vec<i64>,
}

impl From<gdb::RemediationPolicy> for GithubRemediationPolicy {
    fn from(p: gdb::RemediationPolicy) -> Self {
        use sha2::{Digest as _, Sha256};
        // Include the bootstrap list, which can change without a database write.
        let contents = json!([p.default_enabled, p.included, p.excluded]);
        Self {
            revision: Some(hex::encode(Sha256::digest(contents.to_string()))),
            default_enabled: p.default_enabled,
            included: p.included,
            excluded: p.excluded,
        }
    }
}

/// The saved policy, or until the first save the repositories in
/// `deploy.vulnerability_remediation`.
async fn remediation_policy<'e>(
    state: &AppState,
    e: impl sqlx::PgExecutor<'e>,
    installation: Uuid,
) -> Result<GithubRemediationPolicy, ApiError> {
    if let Some(p) = gdb::remediation_policy(e, installation).await? {
        return Ok(p.into());
    }
    let mut included: Vec<i64> = state
        .config
        .deploy
        .vulnerability_remediation
        .iter()
        .filter(|(i, _)| *i == installation)
        .map(|&(_, repository)| repository)
        .collect();
    included.sort_unstable();
    included.dedup();
    Ok(gdb::RemediationPolicy {
        default_enabled: false,
        included,
        excluded: Vec::new(),
    }
    .into())
}

/// Which repositories of an installation automatically get pull requests
/// and issues for image vulnerabilities (members). Until first set, the
/// repositories in the server's `deploy.vulnerability_remediation`.
#[utoipa::path(
    get, path = "/api/v1/github/installations/{installation_id}/vulnerability-remediation", tag = "github", operation_id = "getGithubRemediationPolicy",
    params(("installation_id" = Uuid, Path, description = "Kubeify installation ID")),
    responses(
        (status = 200, description = "Policy.", body = GithubRemediationPolicy),
        (status = 404, description = "No such installation (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_remediation_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(installation_id): ApiPath<Uuid>,
) -> Result<Json<GithubRemediationPolicy>, ApiError> {
    let (i, _) = load_installation(&state, &caller, installation_id).await?;
    caller.authorize(Permission::OrgRead, &org_target(i.org_id))?;
    Ok(Json(remediation_policy(&state, &state.pool, i.id).await?))
}

/// Sets which repositories of an installation automatically get pull
/// requests and issues for image vulnerabilities (`provider:manage`).
/// Replaces the whole policy, including the repositories in the server's
/// `deploy.vulnerability_remediation`. Repositories already in the policy
/// may stay while they are missing from the installation's list.
#[utoipa::path(
    put, path = "/api/v1/github/installations/{installation_id}/vulnerability-remediation", tag = "github", operation_id = "setGithubRemediationPolicy",
    params(("installation_id" = Uuid, Path, description = "Kubeify installation ID")),
    request_body = GithubRemediationPolicy,
    responses(
        (status = 200, description = "Stored.", body = GithubRemediationPolicy),
        (status = 409, description = "The policy has changed since the supplied revision.", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such installation (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A repository is in both lists, or not one of the installation's.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_remediation_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(installation_id): ApiPath<Uuid>,
    ApiJson(mut req): ApiJson<GithubRemediationPolicy>,
) -> Result<Json<GithubRemediationPolicy>, ApiError> {
    let (i, _) = load_installation(&state, &caller, installation_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(i.org_id))?;
    for ids in [&mut req.included, &mut req.excluded] {
        ids.sort_unstable();
        ids.dedup();
    }
    if let Some(id) = req
        .excluded
        .iter()
        .find(|id| req.included.binary_search(id).is_ok())
    {
        return Err(ApiError::invalid_field(
            "excluded",
            "overlap",
            format!("repository {id} is also in `included`"),
        ));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !gdb::lock_remediation_policy(m.conn(), i.id).await? {
        return Err(not_found("github_installation", i.id));
    }
    let before = remediation_policy(&state, m.conn(), i.id).await?;
    if req.revision.is_some() && req.revision != before.revision {
        return Err(CoreError::Conflict(
            "These settings changed. Reload the policy and review the repository choices before saving.".into(),
        ).into());
    }
    let requested = [req.included.as_slice(), req.excluded.as_slice()].concat();
    let mut allowed: HashSet<i64> = gdb::known_repository_ids(m.conn(), i.id, &requested)
        .await?
        .into_iter()
        .collect();
    allowed.extend(before.included.iter().chain(&before.excluded));
    for (field, ids) in [("included", &req.included), ("excluded", &req.excluded)] {
        if let Some(id) = ids.iter().find(|id| **id <= 0 || !allowed.contains(*id)) {
            return Err(ApiError::invalid_field(
                field,
                "unknown_repository",
                format!("the installation has no repository {id}; sync its repositories first"),
            ));
        }
    }
    let policy = gdb::RemediationPolicy {
        default_enabled: req.default_enabled,
        included: req.included,
        excluded: req.excluded,
    };
    gdb::put_remediation_policy(m.conn(), i.id, &policy).await?;
    let saved = GithubRemediationPolicy::from(policy);
    m.commit(
        AuditEntry::new(
            "github_installation.vulnerability_remediation",
            AuditTarget::org(i.org_id, "github_installation", i.id, &i.account_login),
        )
        .diff(Some(&before), Some(&saved)),
    )
    .await?;
    Ok(Json(saved))
}

// ------------------------------------------------------------- deliveries

/// A webhook delivery.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GithubDeliveryView {
    /// Kubeify ID.
    pub id: Uuid,
    /// `X-GitHub-Delivery`.
    pub delivery_id: String,
    /// Event.
    pub event: String,
    /// Action.
    pub action: Option<String>,
    /// Repository.
    pub repository: Option<String>,
    /// `queued`, `processed`, `ignored` or `failed`.
    pub state: String,
    /// What processing did.
    pub result: String,
    /// Processing attempts.
    pub attempts: i32,
    /// Received.
    pub received_at: String,
    /// Processed.
    pub processed_at: Option<String>,
    /// The payload (only when fetching one delivery).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

fn delivery_view(d: gdb::Delivery, payload: bool) -> GithubDeliveryView {
    GithubDeliveryView {
        id: d.id,
        delivery_id: d.delivery_id,
        event: d.event,
        action: d.action,
        repository: d.repository,
        state: d.state,
        result: d.result,
        attempts: d.attempts,
        received_at: rfc3339(d.received_at),
        processed_at: d.processed_at.map(rfc3339),
        payload: payload.then_some(d.payload),
    }
}

/// Deliveries.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubDeliveryList {
    /// Newest first.
    pub items: Vec<GithubDeliveryView>,
    /// Pass as `before` for the next page.
    pub next_before: Option<String>,
}

/// Delivery list query.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeliveryQuery {
    /// Only deliveries received before this RFC 3339 time.
    #[serde(default)]
    pub before: Option<String>,
    /// Page size (1–200, default 50).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Lists an app's recent webhook deliveries (`provider:manage`; kept 14
/// days, at most 2000 per app).
#[utoipa::path(
    get, path = "/api/v1/github/apps/{app_id}/deliveries", tag = "github", operation_id = "listGithubDeliveries",
    params(("app_id" = Uuid, Path, description = "Kubeify GitHub App ID"), DeliveryQuery),
    responses(
        (status = 200, description = "Deliveries.", body = GithubDeliveryList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_deliveries(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(app_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DeliveryQuery>,
) -> Result<Json<GithubDeliveryList>, ApiError> {
    let a = load_app(&state, &caller, app_id).await?;
    caller.authorize(Permission::ProviderManage, &org_target(a.org_id))?;
    let before = match q.before.as_deref() {
        Some(s) => Some(
            OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).map_err(
                |_| {
                    ApiError::invalid_field(
                        "before",
                        "time_invalid",
                        "Enter a date and time with a time zone, such as 2026-01-01T12:00:00Z.",
                    )
                },
            )?,
        ),
        None => None,
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let rows = gdb::list_deliveries(&state.pool, a.id, before, limit).await?;
    let next_before = (rows.len() == usize::try_from(limit).unwrap_or(usize::MAX))
        .then(|| rows.last().map(|d| rfc3339(d.received_at)))
        .flatten();
    Ok(Json(GithubDeliveryList {
        items: rows.into_iter().map(|d| delivery_view(d, false)).collect(),
        next_before,
    }))
}

async fn load_delivery(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<gdb::Delivery, ApiError> {
    let d = gdb::get_delivery(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("github_delivery", id))?;
    if !caller.actor.is_member_of(d.org_id) {
        return Err(not_found("github_delivery", id));
    }
    caller.authorize(Permission::ProviderManage, &org_target(d.org_id))?;
    Ok(d)
}

/// Fetches one delivery with its payload (`provider:manage`).
#[utoipa::path(
    get, path = "/api/v1/github/deliveries/{delivery_id}", tag = "github", operation_id = "getGithubDelivery",
    params(("delivery_id" = Uuid, Path, description = "Kubeify delivery ID")),
    responses(
        (status = 200, description = "The delivery.", body = GithubDeliveryView),
        (status = 404, description = "No such delivery (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_delivery(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(delivery_id): ApiPath<Uuid>,
) -> Result<Json<GithubDeliveryView>, ApiError> {
    let d = load_delivery(&state, &caller, delivery_id).await?;
    Ok(Json(delivery_view(d, true)))
}

/// Processes a recorded delivery again (`provider:manage`), e.g. after a
/// failure was fixed. Deploys are deduplicated per commit, so a delivery
/// that already deployed does not deploy twice.
#[utoipa::path(
    post, path = "/api/v1/github/deliveries/{delivery_id}/redeliver", tag = "github", operation_id = "redeliverGithubDelivery",
    params(("delivery_id" = Uuid, Path, description = "Kubeify delivery ID")),
    responses(
        (status = 202, description = "Queued again.", body = GithubDeliveryView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn redeliver(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(delivery_id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<GithubDeliveryView>), ApiError> {
    let d = load_delivery(&state, &caller, delivery_id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    gdb::requeue_delivery(m.conn(), d.id).await?;
    state
        .queue
        .enqueue_in(
            m.conn(),
            &crate::github::webhook::WebhookJob { delivery: d.id },
            EnqueueOptions::new().idempotency_key(format!(
                "github-delivery:{}:{}",
                d.id,
                OffsetDateTime::now_utc().unix_timestamp_nanos()
            )),
        )
        .await?;
    m.commit(
        AuditEntry::new(
            "github_delivery.redeliver",
            AuditTarget::org(d.org_id, "github_delivery", d.id, &d.delivery_id),
        )
        .metadata(json!({"event": d.event, "action": d.action})),
    )
    .await?;
    let d = gdb::get_delivery(&state.pool, d.id)
        .await?
        .ok_or_else(|| not_found("github_delivery", delivery_id))?;
    Ok((StatusCode::ACCEPTED, Json(delivery_view(d, false))))
}

// ---------------------------------------------------------------- previews

/// Pull request preview settings of a template environment.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewSettingsView {
    /// Create a preview environment per pull request.
    pub enabled: bool,
    /// Copy secret values into previews of same-repository pull requests
    /// (previews of forks never get secrets). Turning it on needs
    /// `env:read_secret`.
    #[serde(default)]
    pub include_secrets: bool,
    /// Preview pull requests from forks too (their code runs on your
    /// servers; they never get secrets).
    #[serde(default)]
    pub fork_previews: bool,
    /// Most concurrent previews of this environment (1–50, default 5).
    #[serde(default = "default_max")]
    pub max_previews: i32,
    /// Remove a preview after this many hours without new commits (1–720,
    /// default 72).
    #[serde(default = "default_ttl")]
    pub ttl_hours: i32,
}

const fn default_max() -> i32 {
    5
}
const fn default_ttl() -> i32 {
    72
}

impl From<&PreviewSettings> for PreviewSettingsView {
    fn from(s: &PreviewSettings) -> Self {
        Self {
            enabled: s.enabled,
            include_secrets: s.include_secrets,
            fork_previews: s.fork_previews,
            max_previews: s.max_previews,
            ttl_hours: s.ttl_hours,
        }
    }
}

/// An environment's pull request preview settings.
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/github/preview-settings", tag = "github", operation_id = "getPreviewSettings",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "Settings (defaults when never set).", body = PreviewSettingsView),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_preview_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<PreviewSettingsView>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::ProjectRead, &environment_target(&env))?;
    Ok(Json(
        match gdb::preview_settings(&state.pool, env.id).await? {
            Some(s) => (&s).into(),
            None => PreviewSettingsView {
                enabled: false,
                include_secrets: false,
                fork_previews: false,
                max_previews: default_max(),
                ttl_hours: default_ttl(),
            },
        },
    ))
}

/// Sets an environment's pull request preview settings
/// (`settings:manage`; `env:read_secret` to include secrets). Live previews
/// the new settings no longer allow are closed in the same transaction
/// (previews off: all of them; fork previews off: those of forks); with
/// `include_secrets` turned off, housekeeping blanks the secrets copied
/// into the remaining ones.
#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/github/preview-settings", tag = "github", operation_id = "setPreviewSettings",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = PreviewSettingsView,
    responses(
        (status = 200, description = "Stored.", body = PreviewSettingsView),
        (status = 403, description = "Missing settings:manage (or env:read_secret).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The environment is itself a preview.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_preview_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<PreviewSettingsView>,
) -> Result<Json<PreviewSettingsView>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    let target = environment_target(&env);
    // Previews run pull request code (forks too) with copies of the
    // environment: a settings change, not an environment edit.
    caller.authorize(Permission::SettingsManage, &target)?;
    if req.include_secrets {
        caller.authorize(Permission::EnvReadSecret, &target)?;
    }
    if !(1..=50).contains(&req.max_previews) {
        return Err(ApiError::invalid_field(
            "max_previews",
            "out_of_range",
            "1–50",
        ));
    }
    if !(1..=720).contains(&req.ttl_hours) {
        return Err(ApiError::invalid_field(
            "ttl_hours",
            "out_of_range",
            "1–720 hours",
        ));
    }
    if gdb::preview_of_environment(&state.pool, env.id)
        .await?
        .is_some()
    {
        return Err(CoreError::Conflict(
            "Choose a regular environment as the preview template.".into(),
        )
        .into());
    }
    let before = gdb::preview_settings(&state.pool, env.id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Serialized with pull request events creating previews of this
    // template: none is created under the old settings after this closes.
    gdb::lock_preview_template(m.conn(), env.id).await?;
    let s = gdb::put_preview_settings(
        m.conn(),
        &PreviewSettings {
            environment_id: env.id,
            org_id: env.org_id,
            enabled: req.enabled,
            include_secrets: req.include_secrets,
            fork_previews: req.fork_previews,
            max_previews: req.max_previews,
            ttl_hours: req.ttl_hours,
            updated_by: caller.user_id(),
            updated_at: OffsetDateTime::now_utc(),
        },
    )
    .await?;
    let view: PreviewSettingsView = (&s).into();
    // Secret copying (or previews) turned off: the live previews' copies
    // are blanked in this transaction, under the template lock, so no pull
    // request event deploys them in between (DS P4 N2).
    let withdrawn =
        crate::github::preview::withdraw_template_secrets(&state, m.conn(), env.id).await?;
    let outside = gdb::previews_outside_settings(m.conn(), Some(env.id)).await?;
    let closed = crate::github::preview::close_previews(
        &state,
        m.conn(),
        &outside,
        if s.enabled {
            "Previews of forks are off for this template environment."
        } else {
            "Previews are off for this template environment."
        },
    )
    .await?;
    let mut entry = AuditEntry::new(
        "environment.preview_settings",
        AuditTarget::org(env.org_id, "environment", env.id, &env.slug)
            .in_project(env.project_id)
            .in_environment(env.id),
    )
    .diff(
        before.as_ref().map(PreviewSettingsView::from).as_ref(),
        Some(&view),
    );
    if closed > 0 || withdrawn > 0 {
        entry = entry.metadata(json!({"previews_closed": closed, "secrets_withdrawn": withdrawn}));
    }
    m.commit(entry).await?;
    Ok(Json(view))
}

/// A pull request preview.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PreviewView {
    /// ID.
    pub id: Uuid,
    /// The preview environment (while it exists).
    pub environment_id: Option<Uuid>,
    /// `owner/name`.
    pub repository: String,
    /// Pull request number.
    pub pull_request: i32,
    /// Head commit.
    pub head_sha: String,
    /// Head branch.
    pub head_ref: String,
    /// From a fork.
    pub fork: bool,
    /// Secret values were copied.
    pub secrets_included: bool,
    /// `active`, `closed`, `expired` or `skipped`.
    pub state: String,
    /// Details.
    pub note: String,
    /// Preview domain URL (arrives with preview domains).
    pub url: Option<String>,
    /// The pull request on GitHub (`github.com` or the GitHub Enterprise
    /// Server the app belongs to).
    pub pull_request_url: Option<String>,
    /// Last event.
    pub last_event_at: String,
    /// Created.
    pub created_at: String,
}

/// Previews.
#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewList {
    /// Newest first.
    pub items: Vec<PreviewView>,
}

/// Lists the pull request previews of a template environment.
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/github/previews", tag = "github", operation_id = "listPreviews",
    params(("environment_id" = Uuid, Path, description = "Template environment ID")),
    responses(
        (status = 200, description = "Previews.", body = PreviewList),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_previews(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<PreviewList>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::ProjectRead, &environment_target(&env))?;
    let mut webs: std::collections::HashMap<Uuid, Option<String>> =
        std::collections::HashMap::new();
    let previews = gdb::list_previews(&state.pool, env.id).await?;
    for p in &previews {
        if webs.contains_key(&p.installation_ref) {
            continue;
        }
        let web = match gdb::get_installation(&state.pool, p.installation_ref).await? {
            Some(i) => gdb::get_app(&state.pool, i.app_ref)
                .await?
                .map(|a| a.web_url),
            None => None,
        };
        webs.insert(p.installation_ref, web);
    }
    Ok(Json(PreviewList {
        items: previews
            .into_iter()
            .map(|p| PreviewView {
                pull_request_url: webs.get(&p.installation_ref).cloned().flatten().map(|w| {
                    format!(
                        "{}/{}/pull/{}",
                        w.trim_end_matches('/'),
                        p.repository,
                        p.pull_request
                    )
                }),
                id: p.id,
                environment_id: p.environment_id.map(|e| e.as_uuid()),
                repository: p.repository,
                pull_request: p.pull_request,
                head_sha: p.head_sha,
                head_ref: p.head_ref,
                fork: p.fork,
                secrets_included: p.secrets_included,
                state: p.state,
                note: p.note,
                url: p.url,
                last_event_at: rfc3339(p.last_event_at),
                created_at: rfc3339(p.created_at),
            })
            .collect(),
    }))
}
