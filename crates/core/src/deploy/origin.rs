//! Where a deployment request came from (Phase 4): a person or API client
//! (`manual`), a push to a Git branch, or a pull request. Deploy controls
//! (allowed sources, approvals) read it; the GitHub integration fills it
//! for the deploys it triggers and pins the build to `commit`.

use serde::{Deserialize, Serialize};

/// What triggered a deployment request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OriginKind {
    /// A person or API client (the dashboard, the CLI, the REST API).
    #[default]
    Manual,
    /// A push to a branch (GitHub `push` webhook).
    Push,
    /// A pull request was opened or updated (preview deployments).
    PullRequest,
}

impl OriginKind {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Push => "push",
            Self::PullRequest => "pull_request",
        }
    }
}

/// The source event behind a deployment request (`None` on a request
/// means [`OriginKind::Manual`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeployOrigin {
    /// What happened.
    pub kind: OriginKind,
    /// Source provider (`github`).
    pub provider: String,
    /// The (base) repository, `owner/name`.
    pub repository: String,
    /// The provider's numeric repository ID (stable across renames).
    #[serde(default)]
    pub repository_id: Option<i64>,
    /// The pushed branch; for pull requests the head branch name.
    pub branch: String,
    /// Pull requests: the branch the pull request targets.
    #[serde(default)]
    pub base_branch: Option<String>,
    /// Full 40-character commit SHA the build is pinned to.
    pub commit: String,
    /// Pull request number.
    #[serde(default)]
    pub pull_request: Option<u64>,
    /// The provider account that caused the event (GitHub login).
    #[serde(default)]
    pub actor: Option<String>,
    /// Pull requests: the head repository is a fork of the base repository
    /// (untrusted code; never receives secrets).
    #[serde(default)]
    pub fork: bool,
    /// The provider's web URL (`https://github.com` or a GitHub Enterprise
    /// Server URL): allowed sources match `<host>/<owner>/<name>`, and links
    /// point there. `None` (older events): `https://github.com`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

impl DeployOrigin {
    /// The host repositories of this origin live on (`github.com` unless
    /// the event came from a GitHub Enterprise Server).
    #[must_use]
    pub fn host(&self) -> String {
        self.web_url
            .as_deref()
            .and_then(|u| u.split_once("://").map(|(_, r)| r).or(Some(u)))
            .map(|r| r.split(['/', '?', '#']).next().unwrap_or_default())
            .map(|h| h.split(':').next().unwrap_or_default().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "github.com".to_owned())
    }

    /// The web page of the repository (`None` without a repository).
    #[must_use]
    pub fn repository_url(&self) -> Option<String> {
        if self.repository.is_empty() {
            return None;
        }
        let base = self
            .web_url
            .as_deref()
            .unwrap_or("https://github.com")
            .trim_end_matches('/');
        Some(format!("{base}/{}", self.repository))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_shape() {
        let o = DeployOrigin {
            kind: OriginKind::PullRequest,
            provider: "github".into(),
            repository: "acme/api".into(),
            repository_id: Some(7),
            branch: "feature".into(),
            base_branch: Some("main".into()),
            commit: "a".repeat(40),
            pull_request: Some(12),
            actor: Some("octocat".into()),
            fork: true,
            web_url: None,
        };
        let v = serde_json::to_value(&o).unwrap_or_default();
        assert_eq!(v["kind"], "pull_request");
        assert_eq!(v["pull_request"], 12);
        let back: DeployOrigin = serde_json::from_value(v).unwrap_or_default();
        assert_eq!(back, o);
        assert_eq!(OriginKind::default(), OriginKind::Manual);
        assert_eq!(OriginKind::Push.as_str(), "push");
        assert_eq!(o.host(), "github.com");
        assert_eq!(
            o.repository_url().as_deref(),
            Some("https://github.com/acme/api")
        );
        let ghes = DeployOrigin {
            web_url: Some("https://GHE.example.com:8443/".into()),
            ..o
        };
        assert_eq!(ghes.host(), "ghe.example.com");
        assert_eq!(
            ghes.repository_url().as_deref(),
            Some("https://GHE.example.com:8443/acme/api")
        );
        // Older events (no web URL) still parse.
        let v = serde_json::json!({"kind": "push", "provider": "github", "repository": "a/b",
                                   "branch": "main", "commit": "x"});
        let old: DeployOrigin = serde_json::from_value(v).unwrap_or_default();
        assert_eq!(old.host(), "github.com");
    }
}
