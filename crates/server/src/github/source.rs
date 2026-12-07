//! The `github` repository of a resource source: filled in when the
//! resource is saved (the installation must belong to the resource's org
//! and reach the repository; the repository ID and HTTPS clone URL come
//! from GitHub, never from the caller), and cloned with a short-lived
//! installation token scoped to that one repository with `contents: read`.
//! The token reaches the build server sealed, lives in the build
//! container's tmpfs credential helper (never argv, URLs or logs) and is
//! scrubbed from build output.

use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::{Error as CoreError, FieldError, OrgId, ResourceId};
use kubeify_db::github::{self as gdb, GithubApp, Installation, RepositoryWrite};
use zeroize::Zeroizing;

use super::{app, client, events};
use crate::error::ApiError;
use crate::state::AppState;

const FIELD: &str = "spec/source/repository";

fn invalid(field: &str, code: &str, message: impl Into<String>) -> ApiError {
    CoreError::InvalidInput(vec![FieldError {
        field: format!("{FIELD}/{field}"),
        code: code.to_owned(),
        message: message.into(),
    }])
    .into()
}

/// Lists an installation's repositories on GitHub and replaces the cache.
pub async fn sync_repositories(
    state: &AppState,
    app: &GithubApp,
    inst: &Installation,
) -> Result<usize, ApiError> {
    let repos = client::installation_repositories(state, app, inst.installation_id)
        .await
        .map_err(|e| ApiError::new(kubeify_core::ErrorCode::Unavailable, e.to_string()))?;
    let parsed: Vec<events::RepoInfo> = repos.iter().filter_map(events::repo).collect();
    let writes: Vec<RepositoryWrite<'_>> = parsed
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
        .collect();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    gdb::replace_repositories(&mut tx, inst.id, &writes).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(writes.len())
}

/// The installation and app of a GitHub source, checked against the org.
pub async fn installation_of(
    state: &AppState,
    org: OrgId,
    installation: uuid::Uuid,
) -> Result<Option<(Installation, GithubApp)>, CoreError> {
    let Some(inst) = gdb::get_installation(&state.pool, installation).await? else {
        return Ok(None);
    };
    if inst.org_id != org {
        return Ok(None);
    }
    let Some(app) = gdb::get_app(&state.pool, inst.app_ref)
        .await?
        .filter(|a| a.state == "active")
    else {
        return Ok(None);
    };
    Ok(Some((inst, app)))
}

/// Fills in a GitHub source's repository ID and clone URL (`422` when the
/// installation is not the org's or cannot reach the repository).
pub async fn prepare(
    state: &AppState,
    org: OrgId,
    spec: &mut ResourceSpec,
) -> Result<(), ApiError> {
    let Some(g) = spec.source.as_mut().and_then(|s| s.github_mut()) else {
        return Ok(());
    };
    let Some((inst, app)) = installation_of(state, org, g.installation_id).await? else {
        return Err(invalid(
            "installation_id",
            "github_installation_not_found",
            "no GitHub installation with this ID in the organization",
        ));
    };
    if inst.suspended {
        return Err(invalid(
            "installation_id",
            "github_installation_suspended",
            format!(
                "the installation on {} is suspended on GitHub",
                inst.account_login
            ),
        ));
    }
    let mut repo = gdb::repository_by_name(&state.pool, inst.id, &g.repository).await?;
    if repo.as_ref().is_none_or(|r| r.clone_url.is_empty()) {
        // Not cached (or only known from a webhook): ask GitHub.
        sync_repositories(state, &app, &inst).await?;
        repo = gdb::repository_by_name(&state.pool, inst.id, &g.repository).await?;
    }
    let Some(repo) = repo else {
        return Err(invalid(
            "repository",
            "github_repository_not_found",
            format!(
                "the installation on {} cannot access {} (grant it access on GitHub)",
                inst.account_login, g.repository
            ),
        ));
    };
    if !app::clone_url_allowed(&app.web_url, &repo.clone_url) {
        return Err(invalid(
            "repository",
            "github_clone_url_invalid",
            "GitHub reported a clone URL outside the app's GitHub host",
        ));
    }
    g.repository.clone_from(&repo.full_name);
    g.repository_id = Some(repo.repository_id);
    g.url.clone_from(&repo.clone_url);
    Ok(())
}

/// Clone credentials of a resource built from a GitHub repository: an
/// installation token scoped to the repository (`None`: not a GitHub
/// source).
pub async fn clone_credentials(
    state: &AppState,
    org: OrgId,
    resource: ResourceId,
) -> Result<Option<crate::deploy::git::Secrets>, CoreError> {
    let Some(r) = kubeify_db::deploy::get_resource(&state.pool, resource).await? else {
        return Ok(None);
    };
    let Ok(spec) = serde_json::from_value::<ResourceSpec>(r.spec) else {
        return Ok(None);
    };
    let Some(g) = spec.source.as_ref().and_then(|s| s.github()) else {
        return Ok(None);
    };
    repository_credentials(state, org, g).await.map(Some)
}

/// Clone credentials for a GitHub repository of the org's installation
/// (filled in by [`prepare`]): an installation token scoped to it.
pub async fn repository_credentials(
    state: &AppState,
    org: OrgId,
    g: &kubeify_core::deploy::spec::GithubRepository,
) -> Result<crate::deploy::git::Secrets, CoreError> {
    let (inst, app) = installation_of(state, org, g.installation_id)
        .await?
        .ok_or_else(|| {
            CoreError::Conflict("the resource's GitHub installation no longer exists".into())
        })?;
    if inst.suspended {
        return Err(CoreError::Conflict(format!(
            "the GitHub installation on {} is suspended",
            inst.account_login
        )));
    }
    let token = client::installation_token(state, &app, inst.installation_id, g.repository_id)
        .await
        .map_err(|e| CoreError::Conflict(format!("cannot get a GitHub token: {e}")))?;
    Ok(crate::deploy::git::Secrets {
        ssh_private_key: Zeroizing::new(String::new()),
        https_token: token,
        https_user: "x-access-token".to_owned(),
    })
}
