//! GitHub App integration data access (Phase 4): registered apps (their
//! credentials arrive here already encrypted), installations and their
//! repositories, webhook deliveries, preview settings and previews, and
//! commit statuses to report.

use kubeify_core::{DeploymentId, EnvironmentId, OrgId, ProjectId, ResourceId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------------- apps

/// A registered GitHub App.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubApp {
    /// Kubeify ID (also the webhook path segment).
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// `pending` (manifest flow running) or `active`.
    pub state: String,
    /// Name.
    pub name: String,
    /// `https://github.com` or a GitHub Enterprise Server URL.
    pub web_url: String,
    /// REST API base URL.
    pub api_url: String,
    /// GitHub organization the app is created under (manifest flow).
    pub owner_login: Option<String>,
    /// GitHub's app ID.
    pub app_id: Option<i64>,
    /// Slug.
    pub slug: Option<String>,
    /// OAuth client ID.
    pub client_id: Option<String>,
    /// App page.
    pub html_url: Option<String>,
    /// Encrypted credentials.
    pub credentials: Option<Vec<u8>>,
    /// SHA-256 of the manifest flow's one-time state.
    pub manifest_state_hash: Option<String>,
    /// When the manifest flow expires.
    pub manifest_expires_at: Option<OffsetDateTime>,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// A pending app (manifest flow started).
#[derive(Debug, Clone)]
pub struct NewPendingApp<'a> {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Requested name.
    pub name: &'a str,
    /// Web URL.
    pub web_url: &'a str,
    /// API URL.
    pub api_url: &'a str,
    /// GitHub organization.
    pub owner_login: Option<&'a str>,
    /// Hashed state.
    pub state_hash: &'a str,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a pending app.
pub async fn insert_pending_app(
    conn: &mut PgConnection,
    a: &NewPendingApp<'_>,
) -> Result<GithubApp, DbError> {
    Ok(sqlx::query_as!(
        GithubApp,
        r#"INSERT INTO github_apps (id, org_id, state, name, web_url, api_url, owner_login,
                                    manifest_state_hash, manifest_expires_at, created_by)
           VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8, $9)
           RETURNING id, org_id AS "org_id: OrgId", state, name, web_url, api_url, owner_login,
                     app_id, slug, client_id, html_url, credentials, manifest_state_hash,
                     manifest_expires_at, created_by AS "created_by: UserId", created_at, updated_at"#,
        a.id,
        a.org_id as OrgId,
        a.name,
        a.web_url,
        a.api_url,
        a.owner_login,
        a.state_hash,
        a.expires_at,
        a.created_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// What GitHub returned for an app (manifest conversion or import).
#[derive(Debug, Clone)]
pub struct AppCredentials<'a> {
    /// GitHub's app ID.
    pub app_id: i64,
    /// Slug.
    pub slug: &'a str,
    /// Name.
    pub name: &'a str,
    /// OAuth client ID.
    pub client_id: Option<&'a str>,
    /// App page.
    pub html_url: Option<&'a str>,
    /// Owner login.
    pub owner_login: Option<&'a str>,
    /// Encrypted credentials.
    pub credentials: &'a [u8],
}

/// Activates an app with its credentials (clears the manifest state).
pub async fn activate_app(
    conn: &mut PgConnection,
    id: Uuid,
    c: &AppCredentials<'_>,
) -> Result<Option<GithubApp>, DbError> {
    Ok(sqlx::query_as!(
        GithubApp,
        r#"UPDATE github_apps SET state = 'active', app_id = $2, slug = $3, name = $4,
                  client_id = $5, html_url = $6, owner_login = COALESCE($7, owner_login),
                  credentials = $8, manifest_state_hash = NULL, manifest_expires_at = NULL,
                  updated_at = now()
           WHERE id = $1
           RETURNING id, org_id AS "org_id: OrgId", state, name, web_url, api_url, owner_login,
                     app_id, slug, client_id, html_url, credentials, manifest_state_hash,
                     manifest_expires_at, created_by AS "created_by: UserId", created_at, updated_at"#,
        id,
        c.app_id,
        c.slug,
        c.name,
        c.client_id,
        c.html_url,
        c.owner_login,
        c.credentials,
    )
    .fetch_optional(conn)
    .await?)
}

/// Replaces an app's encrypted credentials.
pub async fn set_app_credentials(
    conn: &mut PgConnection,
    id: Uuid,
    credentials: &[u8],
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "UPDATE github_apps SET credentials = $2, updated_at = now() WHERE id = $1 AND state = 'active'",
        id,
        credentials,
    )
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// An app by ID.
pub async fn get_app<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<GithubApp>, DbError> {
    Ok(sqlx::query_as!(
        GithubApp,
        r#"SELECT id, org_id AS "org_id: OrgId", state, name, web_url, api_url, owner_login,
                  app_id, slug, client_id, html_url, credentials, manifest_state_hash,
                  manifest_expires_at, created_by AS "created_by: UserId", created_at, updated_at
           FROM github_apps WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Apps of an org (pending ones whose flow expired are left out).
pub async fn list_apps<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<Vec<GithubApp>, DbError> {
    Ok(sqlx::query_as!(
        GithubApp,
        r#"SELECT id, org_id AS "org_id: OrgId", state, name, web_url, api_url, owner_login,
                  app_id, slug, client_id, html_url, credentials, manifest_state_hash,
                  manifest_expires_at, created_by AS "created_by: UserId", created_at, updated_at
           FROM github_apps
           WHERE org_id = $1 AND (state = 'active' OR manifest_expires_at > now())
           ORDER BY created_at, id"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?)
}

/// Deletes an app (and, by cascade, its installations, deliveries,
/// previews and statuses).
pub async fn delete_app(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!("DELETE FROM github_apps WHERE id = $1", id)
        .execute(conn)
        .await?
        .rows_affected()
        == 1)
}

/// Removes pending apps whose manifest flow expired more than a day ago.
pub async fn purge_expired_pending<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_apps WHERE state = 'pending' AND manifest_expires_at < now() - interval '1 day'"
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Every active app (all orgs), oldest first.
pub async fn active_apps<'e>(e: impl PgExecutor<'e>) -> Result<Vec<GithubApp>, DbError> {
    Ok(sqlx::query_as!(
        GithubApp,
        r#"SELECT id, org_id AS "org_id: OrgId", state, name, web_url, api_url, owner_login,
                  app_id, slug, client_id, html_url, credentials, manifest_state_hash,
                  manifest_expires_at, created_by AS "created_by: UserId", created_at, updated_at
           FROM github_apps WHERE state = 'active'
           ORDER BY created_at, id"#,
    )
    .fetch_all(e)
    .await?)
}

/// The last check of an app's webhook URL at GitHub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSync {
    /// App (Kubeify ID).
    pub app_id: Uuid,
    /// The URL Kubeify serves the app's webhooks on.
    pub expected_url: String,
    /// The URL GitHub had before the check (None: not read).
    pub github_url: Option<String>,
    /// `ok`, `updated`, `foreign` or `failed`.
    pub outcome: String,
    /// Plain-language detail.
    pub message: Option<String>,
    /// When.
    pub checked_at: OffsetDateTime,
    /// The last webhook URL Kubeify itself gave GitHub (registered or
    /// changed) or found there as its own; kept by failed and foreign
    /// checks. Start-up changes GitHub's URL only when it is this one.
    pub own_url: Option<String>,
}

/// Records the check of an app's webhook URL (replacing the previous one).
/// `own_url`: the URL GitHub now has from Kubeify ([`WebhookSync::own_url`];
/// `None` keeps the recorded one). Nothing is recorded for an app removed
/// meanwhile.
pub async fn put_webhook_sync<'e>(
    e: impl PgExecutor<'e>,
    app: Uuid,
    expected_url: &str,
    github_url: Option<&str>,
    outcome: &str,
    message: Option<&str>,
    own_url: Option<&str>,
) -> Result<Option<WebhookSync>, DbError> {
    Ok(sqlx::query_as!(
        WebhookSync,
        r#"INSERT INTO github_app_webhook_sync
               (app_id, expected_url, github_url, outcome, message, checked_at, own_url)
           SELECT id, $2, $3, $4, $5, now(), $6 FROM github_apps WHERE id = $1
           ON CONFLICT (app_id) DO UPDATE SET
               expected_url = EXCLUDED.expected_url, github_url = EXCLUDED.github_url,
               outcome = EXCLUDED.outcome, message = EXCLUDED.message,
               checked_at = EXCLUDED.checked_at,
               own_url = COALESCE(EXCLUDED.own_url, github_app_webhook_sync.own_url)
           RETURNING app_id, expected_url, github_url, outcome, message, checked_at, own_url"#,
        app,
        expected_url,
        github_url,
        outcome,
        message,
        own_url,
    )
    .fetch_optional(e)
    .await?)
}

/// The last webhook URL checks of `apps`.
pub async fn webhook_syncs<'e>(
    e: impl PgExecutor<'e>,
    apps: &[Uuid],
) -> Result<Vec<WebhookSync>, DbError> {
    Ok(sqlx::query_as!(
        WebhookSync,
        r#"SELECT app_id, expected_url, github_url, outcome, message, checked_at, own_url
           FROM github_app_webhook_sync WHERE app_id = ANY($1)"#,
        apps,
    )
    .fetch_all(e)
    .await?)
}

// ---------------------------------------------------------- installations

/// An installation of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    /// Kubeify ID.
    pub id: Uuid,
    /// App.
    pub app_ref: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// GitHub's installation ID.
    pub installation_id: i64,
    /// Account (user or organization) login.
    pub account_login: String,
    /// `User` or `Organization`.
    pub account_type: String,
    /// `all` or `selected`.
    pub repository_selection: String,
    /// Suspended on GitHub.
    pub suspended: bool,
    /// Last full repository listing.
    pub repositories_synced_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// An installation to record.
#[derive(Debug, Clone)]
pub struct InstallationWrite<'a> {
    /// GitHub's installation ID.
    pub installation_id: i64,
    /// Account login.
    pub account_login: &'a str,
    /// Account type.
    pub account_type: &'a str,
    /// Repository selection.
    pub repository_selection: &'a str,
    /// Suspended.
    pub suspended: bool,
}

/// Records (upserts) an installation of an app.
pub async fn upsert_installation(
    conn: &mut PgConnection,
    app: &GithubApp,
    w: &InstallationWrite<'_>,
) -> Result<Installation, DbError> {
    Ok(sqlx::query_as!(
        Installation,
        r#"INSERT INTO github_installations (id, app_ref, org_id, installation_id, account_login,
                                             account_type, repository_selection, suspended)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (app_ref, installation_id) DO UPDATE
           SET account_login = EXCLUDED.account_login, account_type = EXCLUDED.account_type,
               repository_selection = EXCLUDED.repository_selection,
               suspended = EXCLUDED.suspended, updated_at = now()
           RETURNING id, app_ref, org_id AS "org_id: OrgId", installation_id, account_login,
                     account_type, repository_selection, suspended, repositories_synced_at,
                     created_at, updated_at"#,
        Uuid::now_v7(),
        app.id,
        app.org_id as OrgId,
        w.installation_id,
        w.account_login,
        w.account_type,
        w.repository_selection,
        w.suspended,
    )
    .fetch_one(conn)
    .await?)
}

/// Sets the suspended flag.
pub async fn set_installation_suspended<'e>(
    e: impl PgExecutor<'e>,
    app: Uuid,
    installation_id: i64,
    suspended: bool,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "UPDATE github_installations SET suspended = $3, updated_at = now()
         WHERE app_ref = $1 AND installation_id = $2",
        app,
        installation_id,
        suspended,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Removes an installation (uninstalled on GitHub).
pub async fn delete_installation<'e>(
    e: impl PgExecutor<'e>,
    app: Uuid,
    installation_id: i64,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_installations WHERE app_ref = $1 AND installation_id = $2",
        app,
        installation_id,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// An installation by Kubeify ID.
pub async fn get_installation<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Installation>, DbError> {
    Ok(sqlx::query_as!(
        Installation,
        r#"SELECT id, app_ref, org_id AS "org_id: OrgId", installation_id, account_login,
                  account_type, repository_selection, suspended, repositories_synced_at,
                  created_at, updated_at
           FROM github_installations WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// An installation by app and GitHub installation ID.
pub async fn installation_by_github_id<'e>(
    e: impl PgExecutor<'e>,
    app: Uuid,
    installation_id: i64,
) -> Result<Option<Installation>, DbError> {
    Ok(sqlx::query_as!(
        Installation,
        r#"SELECT id, app_ref, org_id AS "org_id: OrgId", installation_id, account_login,
                  account_type, repository_selection, suspended, repositories_synced_at,
                  created_at, updated_at
           FROM github_installations WHERE app_ref = $1 AND installation_id = $2"#,
        app,
        installation_id,
    )
    .fetch_optional(e)
    .await?)
}

/// Whether any GitHub App installation exists (the reporter idles
/// otherwise).
pub async fn any_installation<'e>(e: impl PgExecutor<'e>) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar!(r#"SELECT EXISTS (SELECT 1 FROM github_installations) AS "any!""#)
            .fetch_one(e)
            .await?,
    )
}

/// Installations of an org (optionally of one app).
pub async fn list_installations<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    app: Option<Uuid>,
) -> Result<Vec<Installation>, DbError> {
    Ok(sqlx::query_as!(
        Installation,
        r#"SELECT id, app_ref, org_id AS "org_id: OrgId", installation_id, account_login,
                  account_type, repository_selection, suspended, repositories_synced_at,
                  created_at, updated_at
           FROM github_installations
           WHERE org_id = $1 AND ($2::uuid IS NULL OR app_ref = $2)
           ORDER BY account_login, id"#,
        org as OrgId,
        app,
    )
    .fetch_all(e)
    .await?)
}

// ----------------------------------------------------------- repositories

/// A repository an installation can access.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Repository {
    /// Installation.
    pub installation_ref: Uuid,
    /// GitHub's repository ID.
    pub repository_id: i64,
    /// `owner/name`.
    pub full_name: String,
    /// Private.
    pub private: bool,
    /// Default branch.
    pub default_branch: String,
    /// HTTPS clone URL.
    pub clone_url: String,
    /// Web page.
    pub html_url: String,
    /// Archived.
    pub archived: bool,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Last push (GitHub's `pushed_at`; unknown until a listing or push
    /// reports it).
    pub pushed_at: Option<OffsetDateTime>,
}

/// A repository to record.
#[derive(Debug, Clone)]
pub struct RepositoryWrite<'a> {
    /// ID.
    pub repository_id: i64,
    /// `owner/name`.
    pub full_name: &'a str,
    /// Private.
    pub private: bool,
    /// Default branch.
    pub default_branch: &'a str,
    /// Clone URL.
    pub clone_url: &'a str,
    /// Web page.
    pub html_url: &'a str,
    /// Archived.
    pub archived: bool,
    /// Last push, when the source reports it (`None` keeps the stored one,
    /// and so does an older one: a listing fetched before a push webhook
    /// arrived must not move it back).
    pub pushed_at: Option<OffsetDateTime>,
}

/// How [`list_repositories`] orders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RepositoryOrder {
    /// By `owner/name`, case-insensitive.
    #[default]
    Name,
    /// Latest push first (never-pushed last, then by name).
    Pushed,
}

/// Records (upserts) repositories of an installation.
pub async fn upsert_repositories(
    conn: &mut PgConnection,
    installation: Uuid,
    repos: &[RepositoryWrite<'_>],
) -> Result<(), DbError> {
    for r in repos {
        sqlx::query!(
            r#"INSERT INTO github_repositories (installation_ref, repository_id, full_name, private,
                                                default_branch, clone_url, html_url, archived,
                                                pushed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
               ON CONFLICT (installation_ref, repository_id) DO UPDATE
               SET full_name = EXCLUDED.full_name, private = EXCLUDED.private,
                   default_branch = EXCLUDED.default_branch,
                   clone_url = CASE WHEN EXCLUDED.clone_url = '' THEN github_repositories.clone_url
                                    ELSE EXCLUDED.clone_url END,
                   html_url = CASE WHEN EXCLUDED.html_url = '' THEN github_repositories.html_url
                                   ELSE EXCLUDED.html_url END,
                   archived = EXCLUDED.archived,
                   pushed_at = GREATEST(EXCLUDED.pushed_at, github_repositories.pushed_at),
                   updated_at = now()"#,
            installation,
            r.repository_id,
            r.full_name,
            r.private,
            r.default_branch,
            r.clone_url,
            r.html_url,
            r.archived,
            r.pushed_at,
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Replaces the full repository list of an installation (a listing).
pub async fn replace_repositories(
    conn: &mut PgConnection,
    installation: Uuid,
    repos: &[RepositoryWrite<'_>],
) -> Result<(), DbError> {
    let keep: Vec<i64> = repos.iter().map(|r| r.repository_id).collect();
    sqlx::query!(
        "DELETE FROM github_repositories WHERE installation_ref = $1 AND NOT (repository_id = ANY($2))",
        installation,
        &keep,
    )
    .execute(&mut *conn)
    .await?;
    upsert_repositories(conn, installation, repos).await?;
    sqlx::query!(
        "UPDATE github_installations SET repositories_synced_at = now(), updated_at = now() WHERE id = $1",
        installation,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Removes repositories from an installation.
pub async fn remove_repositories<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    ids: &[i64],
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_repositories WHERE installation_ref = $1 AND repository_id = ANY($2)",
        installation,
        ids,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Repositories of an installation.
pub async fn list_repositories<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    order: RepositoryOrder,
) -> Result<Vec<Repository>, DbError> {
    Ok(sqlx::query_as!(
        Repository,
        r#"SELECT installation_ref, repository_id, full_name, private, default_branch, clone_url,
                  html_url, archived, updated_at, pushed_at
           FROM github_repositories WHERE installation_ref = $1
           ORDER BY CASE WHEN $2 THEN pushed_at END DESC NULLS LAST, lower(full_name)"#,
        installation,
        order == RepositoryOrder::Pushed,
    )
    .fetch_all(e)
    .await?)
}

/// Records a push to a repository (a later `pushed_at` only).
pub async fn record_push<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
    pushed_at: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "UPDATE github_repositories SET pushed_at = $3
         WHERE installation_ref = $1 AND repository_id = $2
           AND (pushed_at IS NULL OR pushed_at < $3)",
        installation,
        repository_id,
        pushed_at,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// A repository of an installation by `owner/name` (case-insensitive).
pub async fn repository_by_name<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    full_name: &str,
) -> Result<Option<Repository>, DbError> {
    Ok(sqlx::query_as!(
        Repository,
        r#"SELECT installation_ref, repository_id, full_name, private, default_branch, clone_url,
                  html_url, archived, updated_at, pushed_at
           FROM github_repositories WHERE installation_ref = $1 AND lower(full_name) = lower($2)"#,
        installation,
        full_name,
    )
    .fetch_optional(e)
    .await?)
}

// ----------------------------------------------------------- deliveries

/// A webhook delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivery {
    /// Kubeify ID.
    pub id: Uuid,
    /// App.
    pub app_ref: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// `X-GitHub-Delivery`.
    pub delivery_id: String,
    /// `X-GitHub-Event`.
    pub event: String,
    /// Payload `action`.
    pub action: Option<String>,
    /// Payload installation ID.
    pub installation_id: Option<i64>,
    /// Payload repository `owner/name`.
    pub repository: Option<String>,
    /// Payload.
    pub payload: Value,
    /// `queued`, `processed`, `ignored`, `failed`.
    pub state: String,
    /// What processing did.
    pub result: String,
    /// Processing attempts.
    pub attempts: i32,
    /// Received.
    pub received_at: OffsetDateTime,
    /// Processed.
    pub processed_at: Option<OffsetDateTime>,
}

/// A delivery to record.
#[derive(Debug, Clone)]
pub struct NewDelivery<'a> {
    /// ID.
    pub id: Uuid,
    /// App.
    pub app_ref: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Delivery ID.
    pub delivery_id: &'a str,
    /// Event.
    pub event: &'a str,
    /// Action.
    pub action: Option<&'a str>,
    /// Installation ID.
    pub installation_id: Option<i64>,
    /// Repository.
    pub repository: Option<&'a str>,
    /// Payload.
    pub payload: &'a Value,
}

/// Records a delivery; `None` when the delivery ID was already recorded
/// for the app (a replay or redelivery).
pub async fn insert_delivery(
    conn: &mut PgConnection,
    d: &NewDelivery<'_>,
) -> Result<Option<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"INSERT INTO github_deliveries (id, app_ref, org_id, delivery_id, event, action,
                                          installation_id, repository, payload)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           ON CONFLICT (app_ref, delivery_id) DO NOTHING
           RETURNING id"#,
        d.id,
        d.app_ref,
        d.org_id as OrgId,
        d.delivery_id,
        d.event,
        d.action,
        d.installation_id,
        d.repository,
        d.payload,
    )
    .fetch_optional(conn)
    .await?)
}

/// A delivery by ID.
pub async fn get_delivery<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Delivery>, DbError> {
    Ok(sqlx::query_as!(
        Delivery,
        r#"SELECT id, app_ref, org_id AS "org_id: OrgId", delivery_id, event, action,
                  installation_id, repository, payload, state, result, attempts, received_at,
                  processed_at
           FROM github_deliveries WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// A page of an app's deliveries, newest first (`before`: a received
/// timestamp cursor).
pub async fn list_deliveries<'e>(
    e: impl PgExecutor<'e>,
    app: Uuid,
    before: Option<OffsetDateTime>,
    limit: i64,
) -> Result<Vec<Delivery>, DbError> {
    Ok(sqlx::query_as!(
        Delivery,
        r#"SELECT id, app_ref, org_id AS "org_id: OrgId", delivery_id, event, action,
                  installation_id, repository, payload, state, result, attempts, received_at,
                  processed_at
           FROM github_deliveries
           WHERE app_ref = $1 AND ($2::timestamptz IS NULL OR received_at < $2)
           ORDER BY received_at DESC, id DESC LIMIT $3"#,
        app,
        before,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Largest payload kept after processing (bytes of its JSON text); larger
/// ones are replaced by a marker with their size and SHA-256.
pub const MAX_STORED_PAYLOAD: i32 = 1024 * 1024;

/// Records the outcome of processing a delivery. Once processed (not when
/// queued for a retry), a payload over [`MAX_STORED_PAYLOAD`] is replaced
/// by `{"truncated": true, "bytes": n, "sha256": "…"}`.
pub async fn finish_delivery<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &str,
    result: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE github_deliveries SET state = $2, result = $3, attempts = attempts + 1,
                processed_at = now(),
                payload = CASE
                    WHEN $2 <> 'queued' AND octet_length(payload::text) > $4
                    THEN jsonb_build_object(
                        'truncated', true,
                        'bytes', octet_length(payload::text),
                        'sha256', encode(sha256(convert_to(payload::text, 'UTF8')), 'hex'))
                    ELSE payload END
           WHERE id = $1"#,
        id,
        state,
        result,
        MAX_STORED_PAYLOAD,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a delivery queued again (redelivery).
pub async fn requeue_delivery<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE github_deliveries SET state = 'queued', result = '' WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Drops deliveries older than `days`, and all but the newest `keep` of
/// each app.
pub async fn prune_deliveries<'e>(
    e: impl PgExecutor<'e>,
    days: i32,
    keep: i64,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"DELETE FROM github_deliveries WHERE id IN (
               SELECT id FROM github_deliveries WHERE received_at < now() - make_interval(days => $1)
               UNION
               SELECT id FROM (
                   SELECT id, row_number() OVER (PARTITION BY app_ref ORDER BY received_at DESC) AS n
                   FROM github_deliveries) ranked
               WHERE n > $2)"#,
        days,
        keep,
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------- resources by repository

/// A resource whose source is a GitHub repository.
#[derive(Debug, Clone, PartialEq)]
pub struct GithubResource {
    /// Resource.
    pub id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Spec.
    pub spec: Value,
}

/// Live resources of an org built from repository `repository_id` of
/// installation `installation` (any environment).
pub async fn resources_for_repository<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    installation: Uuid,
    repository_id: i64,
) -> Result<Vec<GithubResource>, DbError> {
    Ok(sqlx::query_as!(
        GithubResource,
        r#"SELECT r.id AS "id: ResourceId", r.org_id AS "org_id: OrgId",
                  r.project_id AS "project_id: ProjectId",
                  r.environment_id AS "environment_id: EnvironmentId", r.spec
           FROM resources r
           JOIN environments e ON e.id = r.environment_id AND e.deleted_at IS NULL
           JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
           WHERE r.org_id = $1 AND r.deleted_at IS NULL
             AND r.spec #>> '{source,repository,type}' = 'github'
             AND r.spec #>> '{source,repository,installation_id}' = $2::uuid::text
             AND r.spec #>> '{source,repository,repository_id}' = $3::bigint::text
           ORDER BY r.created_at, r.id"#,
        org as OrgId,
        installation,
        repository_id,
    )
    .fetch_all(e)
    .await?)
}

// --------------------------------------------------------- preview settings

/// Preview settings of a template environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewSettings {
    /// Template environment.
    pub environment_id: EnvironmentId,
    /// Org.
    pub org_id: OrgId,
    /// Previews on.
    pub enabled: bool,
    /// Copy secret values for same-repository pull requests.
    pub include_secrets: bool,
    /// Preview pull requests from forks.
    pub fork_previews: bool,
    /// Most concurrent previews.
    pub max_previews: i32,
    /// Hours a preview lives without new commits.
    pub ttl_hours: i32,
    /// Last writer.
    pub updated_by: Option<UserId>,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// The preview settings of an environment.
pub async fn preview_settings<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<Option<PreviewSettings>, DbError> {
    Ok(sqlx::query_as!(
        PreviewSettings,
        r#"SELECT environment_id AS "environment_id: EnvironmentId", org_id AS "org_id: OrgId",
                  enabled, include_secrets, fork_previews, max_previews, ttl_hours,
                  updated_by AS "updated_by: UserId", updated_at
           FROM github_preview_settings WHERE environment_id = $1"#,
        env as EnvironmentId,
    )
    .fetch_optional(e)
    .await?)
}

/// Stores preview settings.
pub async fn put_preview_settings(
    conn: &mut PgConnection,
    s: &PreviewSettings,
) -> Result<PreviewSettings, DbError> {
    Ok(sqlx::query_as!(
        PreviewSettings,
        r#"INSERT INTO github_preview_settings (environment_id, org_id, enabled, include_secrets,
                                                fork_previews, max_previews, ttl_hours, updated_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (environment_id) DO UPDATE
           SET enabled = EXCLUDED.enabled, include_secrets = EXCLUDED.include_secrets,
               fork_previews = EXCLUDED.fork_previews, max_previews = EXCLUDED.max_previews,
               ttl_hours = EXCLUDED.ttl_hours, updated_by = EXCLUDED.updated_by, updated_at = now()
           RETURNING environment_id AS "environment_id: EnvironmentId", org_id AS "org_id: OrgId",
                     enabled, include_secrets, fork_previews, max_previews, ttl_hours,
                     updated_by AS "updated_by: UserId", updated_at"#,
        s.environment_id as EnvironmentId,
        s.org_id as OrgId,
        s.enabled,
        s.include_secrets,
        s.fork_previews,
        s.max_previews,
        s.ttl_hours,
        s.updated_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

// ----------------------------------------------------------------- previews

/// A pull request preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Template environment.
    pub template_environment_id: EnvironmentId,
    /// The preview environment.
    pub environment_id: Option<EnvironmentId>,
    /// Installation.
    pub installation_ref: Uuid,
    /// Repository ID.
    pub repository_id: i64,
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
    /// `active`, `closed`, `expired`, `skipped`.
    pub state: String,
    /// Why (skipped previews) or what happened.
    pub note: String,
    /// The pull request comment Kubeify maintains.
    pub comment_id: Option<i64>,
    /// Hash of the comment body last posted.
    pub comment_hash: Option<String>,
    /// Preview domain URL (Phase 5).
    pub url: Option<String>,
    /// Last webhook event.
    pub last_event_at: OffsetDateTime,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Closed.
    pub closed_at: Option<OffsetDateTime>,
}

/// A preview to create or update for an event.
#[derive(Debug, Clone)]
pub struct PreviewWrite<'a> {
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Template.
    pub template_environment_id: EnvironmentId,
    /// Installation.
    pub installation_ref: Uuid,
    /// Repository ID.
    pub repository_id: i64,
    /// Repository.
    pub repository: &'a str,
    /// Pull request.
    pub pull_request: i32,
    /// Head commit.
    pub head_sha: &'a str,
    /// Head branch.
    pub head_ref: &'a str,
    /// Fork.
    pub fork: bool,
}

/// Locks (creating if needed) the preview row of a pull request.
pub async fn lock_preview(
    conn: &mut PgConnection,
    w: &PreviewWrite<'_>,
) -> Result<Preview, DbError> {
    sqlx::query!(
        r#"INSERT INTO github_previews (id, org_id, project_id, template_environment_id,
                                        installation_ref, repository_id, repository, pull_request,
                                        head_sha, head_ref, fork, state)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'skipped')
           ON CONFLICT (template_environment_id, repository_id, pull_request) DO NOTHING"#,
        Uuid::now_v7(),
        w.org_id as OrgId,
        w.project_id as ProjectId,
        w.template_environment_id as EnvironmentId,
        w.installation_ref,
        w.repository_id,
        w.repository,
        w.pull_request,
        w.head_sha,
        w.head_ref,
        w.fork,
    )
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews
           WHERE template_environment_id = $1 AND repository_id = $2 AND pull_request = $3
           FOR UPDATE"#,
        w.template_environment_id as EnvironmentId,
        w.repository_id,
        w.pull_request,
    )
    .fetch_one(conn)
    .await?)
}

/// Updates a preview after an event.
#[allow(clippy::too_many_arguments)]
pub async fn update_preview(
    conn: &mut PgConnection,
    id: Uuid,
    environment: Option<EnvironmentId>,
    head_sha: &str,
    head_ref: &str,
    fork: bool,
    secrets_included: bool,
    state: &str,
    note: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE github_previews
           SET environment_id = $2, head_sha = $3, head_ref = $4, fork = $5,
               secrets_included = $6, state = $7, note = $8, last_event_at = now(),
               updated_at = now(),
               closed_at = CASE WHEN $7 IN ('closed', 'expired') THEN now() ELSE NULL END
           WHERE id = $1"#,
        id,
        environment as Option<EnvironmentId>,
        head_sha,
        head_ref,
        fork,
        secrets_included,
        state,
        note,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Replaces the note of a preview that is still active (a closed preview
/// is never made active again by a late write).
pub async fn set_active_preview_note<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    note: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "UPDATE github_previews SET note = $2, updated_at = now() WHERE id = $1 AND state = 'active'",
        id,
        note,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Active previews holding copied secret values that their template's
/// settings no longer allow (previews or secret copying turned off).
pub async fn previews_with_withdrawn_secrets<'e>(
    e: impl PgExecutor<'e>,
    template: Option<EnvironmentId>,
) -> Result<Vec<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT p.id, p.org_id AS "org_id: OrgId", p.project_id AS "project_id: ProjectId",
                  p.template_environment_id AS "template_environment_id: EnvironmentId",
                  p.environment_id AS "environment_id: EnvironmentId", p.installation_ref,
                  p.repository_id, p.repository, p.pull_request, p.head_sha, p.head_ref, p.fork,
                  p.secrets_included, p.state, p.note, p.comment_id, p.comment_hash, p.url,
                  p.last_event_at, p.created_at, p.updated_at, p.closed_at
           FROM github_previews p
           LEFT JOIN github_preview_settings s ON s.environment_id = p.template_environment_id
           WHERE p.state = 'active' AND p.secrets_included
             AND (s.environment_id IS NULL OR NOT s.enabled OR NOT s.include_secrets)
             AND ($1::uuid IS NULL OR p.template_environment_id = $1)
           LIMIT 100"#,
        template.map(|t| t.as_uuid()),
    )
    .fetch_all(e)
    .await?)
}

/// Marks a preview's secrets withdrawn (`false`: already done, or the
/// preview is no longer active). Call in the transaction that blanks them.
pub async fn mark_secrets_withdrawn(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE github_previews SET secrets_included = FALSE, updated_at = now(),
                  note = 'Kubeify removed the secret values because the template no longer copies secrets.'
           WHERE id = $1 AND state = 'active' AND secrets_included"#,
        id,
    )
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Active previews of a template environment.
pub async fn count_active_previews<'e>(
    e: impl PgExecutor<'e>,
    template: EnvironmentId,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM github_previews
           WHERE template_environment_id = $1 AND state = 'active'"#,
        template as EnvironmentId,
    )
    .fetch_one(e)
    .await?)
}

/// A preview by ID.
pub async fn get_preview<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// The preview whose ephemeral environment is `env`.
pub async fn preview_of_environment<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<Option<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews WHERE environment_id = $1"#,
        env as EnvironmentId,
    )
    .fetch_optional(e)
    .await?)
}

/// Previews of a template environment (newest first).
pub async fn list_previews<'e>(
    e: impl PgExecutor<'e>,
    template: EnvironmentId,
) -> Result<Vec<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews WHERE template_environment_id = $1
           ORDER BY created_at DESC, id DESC LIMIT 200"#,
        template as EnvironmentId,
    )
    .fetch_all(e)
    .await?)
}

/// Previews whose comment may need posting: active ones and ones closed
/// in the last day.
pub async fn previews_to_comment<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews
           WHERE state = 'active' OR last_event_at > now() - interval '1 day'
           ORDER BY last_event_at LIMIT 500"#,
    )
    .fetch_all(e)
    .await?)
}

/// Active previews idle longer than their template's TTL.
pub async fn expired_previews<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT p.id, p.org_id AS "org_id: OrgId", p.project_id AS "project_id: ProjectId",
                  p.template_environment_id AS "template_environment_id: EnvironmentId",
                  p.environment_id AS "environment_id: EnvironmentId", p.installation_ref,
                  p.repository_id, p.repository, p.pull_request, p.head_sha, p.head_ref, p.fork,
                  p.secrets_included, p.state, p.note, p.comment_id, p.comment_hash, p.url,
                  p.last_event_at, p.created_at, p.updated_at, p.closed_at
           FROM github_previews p
           LEFT JOIN github_preview_settings s ON s.environment_id = p.template_environment_id
           WHERE p.state = 'active'
             AND p.last_event_at < now() - make_interval(hours => COALESCE(s.ttl_hours, 72))
           LIMIT 100"#,
    )
    .fetch_all(e)
    .await?)
}

/// Claims a preview's comment work for two minutes (one statement; no
/// transaction stays open while GitHub is called): another instance skips
/// it meanwhile, and a failed post is retried after the claim lapses.
/// `None`: claimed elsewhere, or gone.
pub async fn claim_preview_comment<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"UPDATE github_previews SET comment_claimed_until = now() + interval '2 minutes'
           WHERE id = $1
             AND (comment_claimed_until IS NULL OR comment_claimed_until <= now())
           RETURNING id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// When the current comment claim of a preview ends (`None`: unclaimed).
/// The value identifies the claim for [`refresh_preview_comment_claim`].
pub async fn preview_comment_claim<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT comment_claimed_until FROM github_previews
           WHERE id = $1 AND comment_claimed_until > now()"#,
        id,
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Extends a comment claim for another two minutes, only while it is
/// still the claim that ended at `held` (not lapsed and taken by another
/// worker). Returns the new end (`None`: the claim was lost; do not call
/// GitHub).
pub async fn refresh_preview_comment_claim<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    held: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE github_previews SET comment_claimed_until = now() + interval '2 minutes'
           WHERE id = $1 AND comment_claimed_until = $2 AND comment_claimed_until > now()
           RETURNING comment_claimed_until AS "until!""#,
        id,
        held,
    )
    .fetch_optional(e)
    .await?)
}

/// Ends a comment claim without posting (nothing changed).
pub async fn release_preview_comment<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE github_previews SET comment_claimed_until = NULL WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the comment posted for a preview (and ends the claim).
pub async fn set_preview_comment<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    comment_id: i64,
    hash: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE github_previews SET comment_id = $2, comment_hash = $3, comment_claimed_until = NULL
         WHERE id = $1",
        id,
        comment_id,
        hash,
    )
    .execute(e)
    .await?;
    Ok(())
}

// ---------------------------------------------------------- commit statuses

/// A commit status Kubeify reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitStatus {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Installation.
    pub installation_ref: Uuid,
    /// `owner/name`.
    pub repository: String,
    /// Commit.
    pub sha: String,
    /// Status context.
    pub context: String,
    /// Resource.
    pub resource_id: Option<ResourceId>,
    /// Deployment (None while a request awaits approval).
    pub deployment_id: Option<DeploymentId>,
    /// State to report.
    pub desired_state: String,
    /// Description to report.
    pub desired_description: String,
    /// Link.
    pub target_url: Option<String>,
    /// Last reported state.
    pub reported_state: Option<String>,
    /// Last reported description.
    pub reported_description: Option<String>,
    /// Last report.
    pub reported_at: Option<OffsetDateTime>,
    /// Failed attempts since the last success.
    pub attempts: i32,
    /// Next attempt.
    pub next_attempt_at: OffsetDateTime,
    /// Last error.
    pub last_error: Option<String>,
}

/// A status to record.
#[derive(Debug, Clone)]
pub struct StatusWrite<'a> {
    /// Org.
    pub org_id: OrgId,
    /// Installation.
    pub installation_ref: Uuid,
    /// Repository.
    pub repository: &'a str,
    /// Commit.
    pub sha: &'a str,
    /// Context.
    pub context: &'a str,
    /// Resource.
    pub resource_id: ResourceId,
    /// Deployment.
    pub deployment_id: Option<DeploymentId>,
    /// State.
    pub state: &'a str,
    /// Description.
    pub description: &'a str,
    /// Link.
    pub target_url: Option<&'a str>,
}

/// Records (upserts) the status of a commit and context. A newer
/// deployment of the same commit and context takes the row over.
pub async fn upsert_status<'e>(e: impl PgExecutor<'e>, w: &StatusWrite<'_>) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO github_commit_statuses (id, org_id, installation_ref, repository, sha, context,
                                               resource_id, deployment_id, desired_state,
                                               desired_description, target_url)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           ON CONFLICT (installation_ref, repository, sha, context) DO UPDATE
           SET deployment_id = COALESCE(EXCLUDED.deployment_id, github_commit_statuses.deployment_id),
               resource_id = EXCLUDED.resource_id,
               desired_state = EXCLUDED.desired_state,
               desired_description = EXCLUDED.desired_description,
               target_url = COALESCE(EXCLUDED.target_url, github_commit_statuses.target_url),
               attempts = 0, next_attempt_at = now(), updated_at = now()
           -- An older deployment of the same commit never takes the row back
           -- from a newer one (a commit deployed again, e.g. a force-push back).
           WHERE EXCLUDED.deployment_id IS NULL
              OR github_commit_statuses.deployment_id IS NULL
              OR (SELECT created_at FROM deployments WHERE id = EXCLUDED.deployment_id)
                 >= (SELECT created_at FROM deployments WHERE id = github_commit_statuses.deployment_id)"#,
        Uuid::now_v7(),
        w.org_id as OrgId,
        w.installation_ref,
        w.repository,
        w.sha,
        w.context,
        w.resource_id as ResourceId,
        w.deployment_id as Option<DeploymentId>,
        w.state,
        w.description,
        w.target_url,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A deployment of a GitHub-sourced resource whose status is not tracked
/// yet (manual deploys, and deploys that waited for approval).
#[derive(Debug, Clone, PartialEq)]
pub struct UntrackedDeployment {
    /// Deployment.
    pub id: DeploymentId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Snapshot.
    pub config: Value,
    /// Built commit.
    pub commit_sha: Option<String>,
    /// State.
    pub state: String,
}

/// Recent GitHub-sourced deployments (`deploy` trigger) with a known
/// commit and no status row pointing at them.
pub async fn untracked_deployments<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<UntrackedDeployment>, DbError> {
    Ok(sqlx::query_as!(
        UntrackedDeployment,
        r#"SELECT d.id AS "id: DeploymentId", d.resource_id AS "resource_id: ResourceId",
                  d.org_id AS "org_id: OrgId", d.config, d.commit_sha, d.state
           FROM deployments d
           WHERE d.created_at > now() - interval '1 day'
             AND d.trigger = 'deploy'
             AND d.config #>> '{source,repository,type}' = 'github'
             AND (d.commit_sha IS NOT NULL OR d.config #>> '{origin,commit}' IS NOT NULL)
             AND NOT EXISTS (SELECT 1 FROM github_commit_statuses s WHERE s.deployment_id = d.id)
             AND NOT EXISTS (SELECT 1 FROM github_commit_statuses s
                             JOIN deployments n ON n.id = s.deployment_id
                             WHERE s.resource_id = d.resource_id
                               AND s.sha = COALESCE(d.config #>> '{origin,commit}', d.commit_sha)
                               AND n.created_at > d.created_at)
           ORDER BY d.created_at LIMIT 200"#,
    )
    .fetch_all(e)
    .await?)
}

/// Updates the desired state of tracked deployments that changed state.
/// Returns how many rows changed.
pub async fn sync_status_states<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"WITH x AS (
               SELECT s.id,
                      CASE d.state WHEN 'succeeded' THEN 'success'
                                   WHEN 'failed' THEN 'failure'
                                   WHEN 'cancelled' THEN 'error'
                                   ELSE 'pending' END AS state,
                      CASE d.state WHEN 'succeeded' THEN 'Deployed'
                                   WHEN 'failed' THEN left('Deploy failed: ' || COALESCE(d.error_message, d.error_code, 'see Kubeify'), 140)
                                   WHEN 'cancelled' THEN 'Deploy cancelled'
                                   WHEN 'queued' THEN 'Deploy queued'
                                   WHEN 'building' THEN 'Building'
                                   WHEN 'pushing' THEN 'Pushing the image'
                                   ELSE 'Deploying' END AS description
               FROM github_commit_statuses s JOIN deployments d ON d.id = s.deployment_id
               -- Recent statuses, and any still waiting for a terminal state
               -- (a deployment may finish days after its status was created).
               WHERE s.created_at > now() - interval '2 days' OR s.desired_state = 'pending')
           UPDATE github_commit_statuses s
           SET desired_state = x.state, desired_description = x.description,
               attempts = 0, next_attempt_at = now(), updated_at = now()
           FROM x
           WHERE s.id = x.id
             AND (s.desired_state <> x.state OR s.desired_description <> x.description)"#,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Locks up to `limit` statuses due for reporting (skipping rows another
/// instance holds).
pub async fn due_statuses(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<CommitStatus>, DbError> {
    Ok(sqlx::query_as!(
        CommitStatus,
        r#"SELECT id, org_id AS "org_id: OrgId", installation_ref, repository, sha, context,
                  resource_id AS "resource_id: ResourceId",
                  deployment_id AS "deployment_id: DeploymentId", desired_state,
                  desired_description, target_url, reported_state, reported_description,
                  reported_at, attempts, next_attempt_at, last_error
           FROM github_commit_statuses
           WHERE (reported_state IS DISTINCT FROM desired_state
                  OR reported_description IS DISTINCT FROM desired_description)
             AND next_attempt_at <= now() AND attempts < 10
           ORDER BY next_attempt_at LIMIT $1
           FOR UPDATE SKIP LOCKED"#,
        limit,
    )
    .fetch_all(conn)
    .await?)
}

/// Statuses due for reporting (IDs only; see [`claim_status`]).
pub async fn due_status_ids<'e>(e: impl PgExecutor<'e>, limit: i64) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id FROM github_commit_statuses
           WHERE (reported_state IS DISTINCT FROM desired_state
                  OR reported_description IS DISTINCT FROM desired_description)
             AND next_attempt_at <= now() AND attempts < 10
           ORDER BY next_attempt_at LIMIT $1"#,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Claims a due status for two minutes (one statement, no transaction held
/// while GitHub is called): another instance skips it meanwhile. `None`:
/// not due any more, or claimed elsewhere.
pub async fn claim_status<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<CommitStatus>, DbError> {
    Ok(sqlx::query_as!(
        CommitStatus,
        r#"UPDATE github_commit_statuses SET next_attempt_at = now() + interval '2 minutes'
           WHERE id = $1
             AND (reported_state IS DISTINCT FROM desired_state
                  OR reported_description IS DISTINCT FROM desired_description)
             AND next_attempt_at <= now() AND attempts < 10
           RETURNING id, org_id AS "org_id: OrgId", installation_ref, repository, sha, context,
                     resource_id AS "resource_id: ResourceId",
                     deployment_id AS "deployment_id: DeploymentId", desired_state,
                     desired_description, target_url, reported_state, reported_description,
                     reported_at, attempts, next_attempt_at, last_error"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Records a successful report (a change made meanwhile is due at once).
pub async fn status_reported<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &str,
    description: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE github_commit_statuses SET reported_state = $2, reported_description = $3,
                  reported_at = now(), attempts = 0, last_error = NULL, next_attempt_at = now()
           WHERE id = $1"#,
        id,
        state,
        description,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a failed report (exponential backoff, at most 10 attempts).
pub async fn status_failed<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    error: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE github_commit_statuses SET attempts = attempts + 1, last_error = left($2, 500),
                  next_attempt_at = now() + make_interval(secs => least(3600, 5 * power(2, attempts)))
           WHERE id = $1"#,
        id,
        error,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Statuses of a commit (for the API).
pub async fn statuses_of_deployment<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
) -> Result<Vec<CommitStatus>, DbError> {
    Ok(sqlx::query_as!(
        CommitStatus,
        r#"SELECT id, org_id AS "org_id: OrgId", installation_ref, repository, sha, context,
                  resource_id AS "resource_id: ResourceId",
                  deployment_id AS "deployment_id: DeploymentId", desired_state,
                  desired_description, target_url, reported_state, reported_description,
                  reported_at, attempts, next_attempt_at, last_error
           FROM github_commit_statuses WHERE deployment_id = $1"#,
        deployment as DeploymentId,
    )
    .fetch_all(e)
    .await?)
}

/// Drops statuses older than 30 days.
pub async fn prune_statuses<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_commit_statuses WHERE updated_at < now() - interval '30 days'"
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------------- preview overview

/// The latest deployment of each live resource of an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDeployState {
    /// Resource.
    pub resource_id: ResourceId,
    /// Slug.
    pub slug: String,
    /// Kind.
    pub kind: String,
    /// Latest deployment.
    pub deployment_id: Option<DeploymentId>,
    /// Its state.
    pub state: Option<String>,
    /// Its error.
    pub error_message: Option<String>,
    /// Its commit.
    pub commit_sha: Option<String>,
}

/// Latest deployment per live resource of `env`.
pub async fn environment_deploy_states<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<Vec<ResourceDeployState>, DbError> {
    Ok(sqlx::query_as!(
        ResourceDeployState,
        r#"SELECT r.id AS "resource_id: ResourceId", r.slug, r.kind,
                  d.id AS "deployment_id?: DeploymentId", d.state AS "state?",
                  d.error_message AS "error_message?", d.commit_sha AS "commit_sha?"
           FROM resources r
           LEFT JOIN LATERAL (
               SELECT id, state, error_message, commit_sha FROM deployments
               WHERE resource_id = r.id ORDER BY created_at DESC LIMIT 1) d ON TRUE
           WHERE r.environment_id = $1 AND r.deleted_at IS NULL
           ORDER BY r.slug"#,
        env as EnvironmentId,
    )
    .fetch_all(e)
    .await?)
}

/// Locks a preview row for comment work (`None`: another instance holds
/// it, or it is gone).
pub async fn try_lock_preview(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews WHERE id = $1 FOR UPDATE SKIP LOCKED"#,
        id,
    )
    .fetch_optional(conn)
    .await?)
}

/// Forgets a preview's comment (deleted on GitHub; a new one is posted).
pub async fn clear_preview_comment<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE github_previews SET comment_id = NULL, comment_hash = NULL,
                comment_claimed_until = NULL WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A pending app by the hash of its manifest `state`.
pub async fn app_by_state_hash<'e>(
    e: impl PgExecutor<'e>,
    hash: &str,
) -> Result<Option<GithubApp>, DbError> {
    Ok(sqlx::query_as!(
        GithubApp,
        r#"SELECT id, org_id AS "org_id: OrgId", state, name, web_url, api_url, owner_login,
                  app_id, slug, client_id, html_url, credentials, manifest_state_hash,
                  manifest_expires_at, created_by AS "created_by: UserId", created_at, updated_at
           FROM github_apps WHERE manifest_state_hash = $1"#,
        hash,
    )
    .fetch_optional(e)
    .await?)
}

// ------------------------------------------------- preview bookkeeping

/// Marks `env` as a pull request preview environment Kubeify created.
pub async fn mark_preview_environment<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
    org: OrgId,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO github_preview_environments (environment_id, org_id) VALUES ($1, $2)
           ON CONFLICT DO NOTHING"#,
        env as EnvironmentId,
        org as OrgId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Whether `env` was created as a pull request preview (even when its
/// preview row is gone).
pub async fn is_preview_environment<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM github_preview_environments WHERE environment_id = $1) AS "x!""#,
        env as EnvironmentId,
    )
    .fetch_one(e)
    .await?)
}

/// Which of `ids` are pull request preview environments.
pub async fn preview_environments_among<'e>(
    e: impl PgExecutor<'e>,
    ids: &[Uuid],
) -> Result<Vec<Uuid>, DbError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_scalar!(
        "SELECT environment_id FROM github_preview_environments WHERE environment_id = ANY($1)",
        ids,
    )
    .fetch_all(e)
    .await?)
}

/// Live preview environments no active preview tracks any more (their app,
/// installation or template went away).
pub async fn orphaned_preview_environments<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<EnvironmentId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT m.environment_id AS "id: EnvironmentId"
           FROM github_preview_environments m
           JOIN environments e ON e.id = m.environment_id AND e.deleted_at IS NULL
           WHERE NOT EXISTS (SELECT 1 FROM github_previews p
                             WHERE p.environment_id = m.environment_id AND p.state = 'active')
           LIMIT 100"#,
    )
    .fetch_all(e)
    .await?)
}

/// Active previews whose template environment was deleted.
pub async fn previews_of_deleted_templates<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT p.id FROM github_previews p
           LEFT JOIN environments t ON t.id = p.template_environment_id
           WHERE p.state = 'active' AND (t.id IS NULL OR t.deleted_at IS NOT NULL)
           LIMIT 100"#,
    )
    .fetch_all(e)
    .await?)
}

/// Active previews their template's settings no longer allow: previews
/// turned off (or the settings gone), or a fork's preview with fork
/// previews turned off. `template`: one template only.
pub async fn previews_outside_settings<'e>(
    e: impl PgExecutor<'e>,
    template: Option<EnvironmentId>,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT p.id FROM github_previews p
           LEFT JOIN github_preview_settings s ON s.environment_id = p.template_environment_id
           WHERE p.state = 'active'
             AND ($1::uuid IS NULL OR p.template_environment_id = $1)
             AND (s.environment_id IS NULL OR NOT s.enabled OR (p.fork AND NOT s.fork_previews))
           LIMIT 200"#,
        template as Option<EnvironmentId>,
    )
    .fetch_all(e)
    .await?)
}

/// Active previews of a template environment.
pub async fn active_previews_of_template<'e>(
    e: impl PgExecutor<'e>,
    template: EnvironmentId,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM github_previews WHERE template_environment_id = $1 AND state = 'active'",
        template as EnvironmentId,
    )
    .fetch_all(e)
    .await?)
}

/// Active previews of an app's installations (`installation_id`: one
/// installation by GitHub ID only).
pub async fn active_previews_of_app<'e>(
    e: impl PgExecutor<'e>,
    app: Uuid,
    installation_id: Option<i64>,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT p.id FROM github_previews p
           JOIN github_installations i ON i.id = p.installation_ref
           WHERE i.app_ref = $1 AND ($2::bigint IS NULL OR i.installation_id = $2)
             AND p.state = 'active'"#,
        app,
        installation_id,
    )
    .fetch_all(e)
    .await?)
}

/// Locks a preview row by ID (waits for other holders).
pub async fn lock_preview_by_id(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<Preview>, DbError> {
    Ok(sqlx::query_as!(
        Preview,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  template_environment_id AS "template_environment_id: EnvironmentId",
                  environment_id AS "environment_id: EnvironmentId", installation_ref,
                  repository_id, repository, pull_request, head_sha, head_ref, fork,
                  secrets_included, state, note, comment_id, comment_hash, url, last_event_at,
                  created_at, updated_at, closed_at
           FROM github_previews WHERE id = $1 FOR UPDATE"#,
        id,
    )
    .fetch_optional(conn)
    .await?)
}

/// Previews of a pull request (any template), for teardown on close.
pub async fn previews_of_pull_request<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
    pull_request: i32,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id FROM github_previews
           WHERE installation_ref = $1 AND repository_id = $2 AND pull_request = $3"#,
        installation,
        repository_id,
        pull_request,
    )
    .fetch_all(e)
    .await?)
}

/// Serializes preview creation per template (transaction-scoped advisory
/// lock), so two pull requests cannot both take the last slot.
pub async fn lock_preview_template(
    conn: &mut PgConnection,
    template: EnvironmentId,
) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.previews:' || $1, 0))",
        template.to_string(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Repositories cached per installation of an org.
pub async fn repository_counts<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<(Uuid, i64)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT i.id, count(r.repository_id) AS "n!"
           FROM github_installations i
           LEFT JOIN github_repositories r ON r.installation_ref = i.id
           WHERE i.org_id = $1 GROUP BY i.id"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.n)).collect())
}

// --------------------------------------------------- waiting deploys

/// The latest GitHub deploy waiting for a resource and key.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingDeploy {
    /// Resource.
    pub resource_id: ResourceId,
    /// `branch:<name>` or `pr:<number>`.
    pub key: String,
    /// Identifies the row's current life (the waiting job).
    pub generation: Uuid,
    /// Bumped by every newer event.
    pub version: i32,
    /// Org.
    pub org_id: OrgId,
    /// Installation.
    pub installation_ref: Uuid,
    /// Delivery GUID of the event.
    pub delivery_id: String,
    /// When the delivery was received.
    pub received_at: OffsetDateTime,
    /// The event (`DeployOrigin` JSON).
    pub origin: Value,
    /// `pending` or `done`.
    pub state: String,
}

/// A waiting deploy to record.
#[derive(Debug, Clone)]
pub struct PendingWrite<'a> {
    /// Resource.
    pub resource_id: ResourceId,
    /// Key.
    pub key: &'a str,
    /// Org.
    pub org_id: OrgId,
    /// Installation.
    pub installation_ref: Uuid,
    /// Delivery GUID.
    pub delivery_id: &'a str,
    /// Received.
    pub received_at: OffsetDateTime,
    /// Origin JSON.
    pub origin: &'a Value,
}

/// Records an event as the latest for its resource and key unless a newer
/// one (by receipt time) is already recorded; the same delivery again
/// (redelivery) is accepted. `None`: a newer event wins.
pub async fn upsert_pending_deploy<'e>(
    e: impl PgExecutor<'e>,
    w: &PendingWrite<'_>,
) -> Result<Option<PendingDeploy>, DbError> {
    Ok(sqlx::query_as!(
        PendingDeploy,
        r#"INSERT INTO github_pending_deploys (resource_id, key, generation, org_id,
               installation_ref, delivery_id, received_at, origin)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (resource_id, key) DO UPDATE SET
               generation = CASE WHEN github_pending_deploys.state = 'done'
                                 THEN EXCLUDED.generation ELSE github_pending_deploys.generation END,
               version = github_pending_deploys.version + 1,
               installation_ref = EXCLUDED.installation_ref,
               delivery_id = EXCLUDED.delivery_id,
               received_at = EXCLUDED.received_at,
               origin = EXCLUDED.origin,
               state = 'pending',
               updated_at = now()
           WHERE github_pending_deploys.received_at < EXCLUDED.received_at
              OR github_pending_deploys.delivery_id = EXCLUDED.delivery_id
           RETURNING resource_id AS "resource_id: ResourceId", key, generation, version,
                     org_id AS "org_id: OrgId", installation_ref, delivery_id, received_at,
                     origin, state"#,
        w.resource_id as ResourceId,
        w.key,
        Uuid::now_v7(),
        w.org_id as OrgId,
        w.installation_ref,
        w.delivery_id,
        w.received_at,
        w.origin,
    )
    .fetch_optional(e)
    .await?)
}

/// The waiting deploy of a resource and key.
pub async fn get_pending_deploy<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    key: &str,
) -> Result<Option<PendingDeploy>, DbError> {
    Ok(sqlx::query_as!(
        PendingDeploy,
        r#"SELECT resource_id AS "resource_id: ResourceId", key, generation, version,
                  org_id AS "org_id: OrgId", installation_ref, delivery_id, received_at,
                  origin, state
           FROM github_pending_deploys WHERE resource_id = $1 AND key = $2"#,
        resource as ResourceId,
        key,
    )
    .fetch_optional(e)
    .await?)
}

/// Marks a waiting deploy done if no newer event replaced it since
/// `version` was read (`false`: a newer one is waiting).
pub async fn finish_pending_deploy<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    key: &str,
    version: i32,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE github_pending_deploys SET state = 'done', updated_at = now()
           WHERE resource_id = $1 AND key = $2 AND version = $3"#,
        resource as ResourceId,
        key,
        version,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Drops the waiting deploys of an installation (it was suspended: they
/// must not deploy once it comes back). Finished rows stay: they still
/// order later events. Returns how many.
pub async fn delete_pending_deploys_of_installation<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_pending_deploys WHERE installation_ref = $1 AND state = 'pending'",
        installation,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Drops finished waiting-deploy rows older than 90 days.
pub async fn prune_pending_deploys<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_pending_deploys WHERE state = 'done' AND updated_at < now() - interval '90 days'"
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------- replay protection

/// Records the SHA-256 of a signed webhook body (`false`: seen before).
pub async fn insert_delivery_hash(
    conn: &mut PgConnection,
    app: Uuid,
    body_sha256: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"INSERT INTO github_delivery_hashes (app_ref, body_sha256) VALUES ($1, $2)
           ON CONFLICT DO NOTHING"#,
        app,
        body_sha256,
    )
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Days a signed body is remembered (and the oldest event accepted).
pub const DELIVERY_HASH_DAYS: i32 = 90;

/// Drops body hashes older than [`DELIVERY_HASH_DAYS`].
pub async fn prune_delivery_hashes<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM github_delivery_hashes WHERE received_at < now() - make_interval(days => $1)",
        DELIVERY_HASH_DAYS,
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ---------------------------------------------------------- remediations

/// Attempts at reporting one set of findings before giving up on it.
const REMEDIATION_ATTEMPTS: i32 = 10;

/// A repository of an installation by GitHub's repository ID.
pub async fn repository_by_id<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
) -> Result<Option<Repository>, DbError> {
    Ok(sqlx::query_as::<_, Repository>(
        "SELECT installation_ref, repository_id, full_name, private, default_branch, clone_url,
                html_url, archived, updated_at, pushed_at
         FROM github_repositories WHERE installation_ref = $1 AND repository_id = $2",
    )
    .bind(installation)
    .bind(repository_id)
    .fetch_optional(e)
    .await?)
}

/// Hashes already covered by any report to this repository.
pub async fn reported_findings<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT unnest(findings) FROM github_remediations
         WHERE installation_ref = $1 AND repository_id = $2 AND delivered_at IS NOT NULL",
    )
    .bind(installation)
    .bind(repository_id)
    .fetch_all(e)
    .await?)
}

/// Claims reporting the findings `key` (their hashes: `findings`) to a
/// repository for 15 minutes, counting an attempt. Returns the keys of
/// overlapping unresolved attempts to check at GitHub. None when already
/// delivered (even in another set), another attempt holds the
/// claim, the retry is not due, or the attempts are used up.
pub async fn claim_remediation<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
    key: &str,
    findings: &[String],
) -> Result<Option<Vec<String>>, DbError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO github_remediations AS g
             (installation_ref, repository_id, key, findings, attempts, next_attempt_at)
         SELECT $1::uuid, $2::bigint, $3::text, $4::text[], 1, now() + interval '15 minutes'
         WHERE NOT EXISTS (SELECT 1 FROM github_remediations p
                           WHERE p.installation_ref = $1 AND p.repository_id = $2
                             AND (p.delivered_at IS NOT NULL OR (p.next_attempt_at > now()))
                             AND p.findings && $4)
         ON CONFLICT (installation_ref, repository_id, key) DO UPDATE
             SET attempts = g.attempts + 1, next_attempt_at = EXCLUDED.next_attempt_at
           WHERE g.delivered_at IS NULL AND g.next_attempt_at <= now() AND g.attempts < $5
         RETURNING ARRAY(SELECT p.key FROM github_remediations p
                         WHERE p.installation_ref = $1 AND p.repository_id = $2
                           AND p.delivered_at IS NULL AND p.key <> $3 AND p.findings && $4)",
    )
    .bind(installation)
    .bind(repository_id)
    .bind(key)
    .bind(findings)
    .bind(REMEDIATION_ATTEMPTS)
    .fetch_optional(e)
    .await?)
}

/// Records what was opened for a claimed set of findings.
pub async fn remediation_delivered<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
    key: &str,
    kind: &str,
    number: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE github_remediations
         SET kind = $4, number = $5, delivered_at = now(), last_error = NULL
         WHERE installation_ref = $1 AND repository_id = $2 AND key = $3",
    )
    .bind(installation)
    .bind(repository_id)
    .bind(key)
    .bind(kind)
    .bind(number)
    .execute(e)
    .await?;
    Ok(())
}

/// A policy change stopped publication. Undo the claim without losing
/// the finding history needed to reconcile an earlier attempt.
pub async fn release_remediation<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
    key: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE github_remediations SET attempts = attempts - 1, next_attempt_at = now()
         WHERE installation_ref = $1 AND repository_id = $2 AND key = $3
           AND delivered_at IS NULL AND attempts > 0",
    )
    .bind(installation)
    .bind(repository_id)
    .bind(key)
    .execute(e)
    .await?;
    Ok(())
}

/// Records a failed attempt: a transient error is retried with exponential
/// backoff (10 minutes to 6 hours), any other (a missing permission) a day
/// later.
pub async fn remediation_failed<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    repository_id: i64,
    key: &str,
    error: &str,
    transient: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE github_remediations
         SET last_error = left($4, 500),
             next_attempt_at = now() + CASE WHEN $5
                 THEN make_interval(secs => least(21600, 300 * power(2, attempts)))
                 ELSE interval '1 day' END
         WHERE installation_ref = $1 AND repository_id = $2 AND key = $3
           AND delivered_at IS NULL",
    )
    .bind(installation)
    .bind(repository_id)
    .bind(key)
    .bind(error)
    .bind(transient)
    .execute(e)
    .await?;
    Ok(())
}

/// Which repositories of an installation get vulnerability pull requests
/// and issues (GitHub repository IDs).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RemediationPolicy {
    /// Repositories in neither list are enabled.
    pub default_enabled: bool,
    /// Always enabled.
    pub included: Vec<i64>,
    /// Never enabled.
    pub excluded: Vec<i64>,
}

impl RemediationPolicy {
    /// An exclusion wins even if an invalid policy contains both overrides.
    #[must_use]
    pub fn allows(&self, repository: i64) -> bool {
        !self.excluded.contains(&repository)
            && (self.default_enabled || self.included.contains(&repository))
    }
}

/// The saved policy of an installation (None: never saved).
pub async fn remediation_policy<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
) -> Result<Option<RemediationPolicy>, DbError> {
    Ok(sqlx::query_as::<_, RemediationPolicy>(
        "SELECT default_enabled, included, excluded
         FROM github_remediation_policies WHERE installation_ref = $1",
    )
    .bind(installation)
    .fetch_optional(e)
    .await?)
}

/// Serializes policy changes of an installation until the transaction ends.
/// False when the installation is gone.
pub async fn lock_remediation_policy<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
) -> Result<bool, DbError> {
    Ok(
        sqlx::query("SELECT 1 FROM github_installations WHERE id = $1 FOR NO KEY UPDATE")
            .bind(installation)
            .fetch_optional(e)
            .await?
            .is_some(),
    )
}

/// Saves the policy of an installation.
pub async fn put_remediation_policy<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    policy: &RemediationPolicy,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO github_remediation_policies
             (installation_ref, default_enabled, included, excluded)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (installation_ref) DO UPDATE
         SET default_enabled = EXCLUDED.default_enabled, included = EXCLUDED.included,
             excluded = EXCLUDED.excluded",
    )
    .bind(installation)
    .bind(policy.default_enabled)
    .bind(&policy.included)
    .bind(&policy.excluded)
    .execute(e)
    .await?;
    Ok(())
}

/// Those of `ids` that are recorded repositories of an installation.
pub async fn known_repository_ids<'e>(
    e: impl PgExecutor<'e>,
    installation: Uuid,
    ids: &[i64],
) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT repository_id FROM github_repositories
         WHERE installation_ref = $1 AND repository_id = ANY($2)",
    )
    .bind(installation)
    .bind(ids)
    .fetch_all(e)
    .await?)
}
