//! Allowed sources (spec §4): which repositories and branches, and which
//! image registries and repositories, may deploy into an environment.
//!
//! - **Repositories** (builds: Git URLs, GitHub repositories, GitHub push
//!   and pull request deploys): rules `{repository, branches}`. A
//!   repository is `host/owner/name` (lowercase, no scheme, port or
//!   `.git`); patterns without a host mean `github.com`
//!   (`acme/*` = `github.com/acme/*`). `branches` empty = any branch.
//!   Manual Git builds match their configured ref (a tag or commit only
//!   matches `*` patterns); GitHub deploys match the pushed branch (for
//!   pull requests the head branch). Pull requests from forks are refused
//!   unless `allow_fork_pull_requests`.
//! - **Images** (image sources): patterns over `registry/repository`
//!   (tags and digests are not part of the match). Patterns without a
//!   registry are Docker Hub (`nginx` = `docker.io/library/nginx`). The
//!   keyword `managed` matches the Kubeify-managed registry. Images that
//!   Kubeify builds are governed by the repository rules, not these.
//!
//! Glob syntax: `*` matches within one path segment (no `/`), `**` matches
//! across segments; everything else is literal.

use kubeify_core::FieldError;
use kubeify_core::deploy::origin::authority_host;
use kubeify_core::deploy::spec::{Repository, ResourceSpec, Source};
use kubeify_core::deploy::{DeployOrigin, OriginKind};
use kubeify_core::validate::ImageRef;
use kubeify_db::deploy_controls::{self as dc, EnvironmentControls};
use kubeify_db::tenancy::Environment;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::ApiError;
use crate::state::AppState;

/// Most rules per list.
pub const MAX_RULES: usize = 100;
/// The keyword for the managed registry.
pub const MANAGED: &str = "managed";

/// A repository rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RepositoryRule {
    /// Repository pattern, e.g. `github.com/acme/*` or `acme/api`.
    pub repository: String,
    /// Branch patterns (empty = any branch), e.g. `main`, `release/*`.
    #[serde(default)]
    pub branches: Vec<String>,
}

/// Most `*` in one pattern.
pub const MAX_STARS: usize = 16;

/// Glob match (`*` within a segment, `**` across segments). Linear in the
/// pattern times the text (no backtracking): a row of "pattern prefix
/// matches text prefix" flags per pattern token.
#[must_use]
pub fn glob(pattern: &str, text: &str) -> bool {
    enum Tok {
        Lit(u8),
        Star,
        Deep,
    }
    let p = pattern.as_bytes();
    let mut toks = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        if p[i] == b'*' {
            if p.get(i + 1) == Some(&b'*') {
                toks.push(Tok::Deep);
                i += 2;
            } else {
                toks.push(Tok::Star);
                i += 1;
            }
        } else {
            toks.push(Tok::Lit(p[i]));
            i += 1;
        }
    }
    let t = text.as_bytes();
    let n = t.len();
    let mut cur = vec![false; n + 1];
    cur[0] = true;
    let mut next = vec![false; n + 1];
    for tok in &toks {
        next.iter_mut().for_each(|x| *x = false);
        match tok {
            Tok::Lit(c) => {
                for j in 0..n {
                    if cur[j] && t[j] == *c {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Star | Tok::Deep => {
                let deep = matches!(tok, Tok::Deep);
                for j in 0..=n {
                    next[j] = cur[j] || (j > 0 && next[j - 1] && (deep || t[j - 1] != b'/'));
                }
            }
        }
        std::mem::swap(&mut cur, &mut next);
        if !cur.iter().any(|x| *x) {
            return false;
        }
    }
    cur[n]
}

/// Normalizes a repository pattern (`acme/*` → `github.com/acme/*`).
#[must_use]
pub fn normalize_repository_pattern(p: &str) -> String {
    let p = p.trim().trim_end_matches('/').to_ascii_lowercase();
    let p = p.strip_suffix(".git").unwrap_or(&p).to_owned();
    match p.split_once('/') {
        Some((first, _)) if first.contains('.') || first.contains(':') => p,
        _ => format!("github.com/{p}"),
    }
}

/// `host/owner/name` of a Git URL (`https://`, `ssh://`, `git@host:path`).
/// An `http(s)` URL keeps a non-default port in the host (two GitHub
/// Enterprise Servers on one host are different servers; see
/// [`authority_host`]); SSH ports are dropped.
#[must_use]
pub fn repository_of_url(url: &str) -> Option<String> {
    let url = url.trim();
    let (host, path) = match url.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = rest.split_once('/')?;
            (authority_host(scheme, authority), path)
        }
        // scp-like: user@host:path
        None => {
            let (host, path) = url.split_once(':')?;
            (authority_host("ssh", host), path)
        }
    };
    let path = path.trim_matches('/').to_ascii_lowercase();
    let path = path.strip_suffix(".git").unwrap_or(&path);
    (!host.is_empty() && !path.is_empty()).then(|| format!("{host}/{path}"))
}

/// Normalizes an image pattern (`nginx` → `docker.io/library/nginx`).
#[must_use]
pub fn normalize_image_pattern(p: &str) -> String {
    let p = p.trim();
    if p == MANAGED {
        return p.to_owned();
    }
    let (first, rest) = p.split_once('/').unwrap_or(("", p));
    let has_registry = first.contains('.') || first.contains(':') || first == "localhost";
    if has_registry {
        let reg = first.to_ascii_lowercase();
        let reg = if reg == "index.docker.io" {
            "docker.io".to_owned()
        } else {
            reg
        };
        format!("{reg}/{rest}")
    } else if p.contains('/') {
        format!("docker.io/{p}")
    } else {
        format!("docker.io/library/{p}")
    }
}

/// Validates the rules (patterns are printable, bounded and non-empty).
#[must_use]
pub fn validate(repositories: &[RepositoryRule], images: &[String]) -> Vec<FieldError> {
    let mut out = Vec::new();
    let bad = |s: &str| {
        s.trim().is_empty()
            || s.len() > 255
            || s.chars().any(|c| c.is_control() || c.is_whitespace())
            || s.matches('*').count() > MAX_STARS
    };
    let mut push = |field: String, message: &str| {
        out.push(FieldError {
            field,
            code: "pattern_invalid".into(),
            message: message.into(),
        });
    };
    if repositories.len() > MAX_RULES {
        push("repositories".into(), "at most 100 rules");
    }
    if images.len() > MAX_RULES {
        push("images".into(), "at most 100 patterns");
    }
    for (i, r) in repositories.iter().enumerate() {
        if bad(&r.repository) || r.repository.contains("://") || r.repository.contains('@') {
            push(
                format!("repositories/{i}/repository"),
                "Use a repository pattern like github.com/acme/* or acme/api. Leave out the protocol and username.",
            );
        }
        if r.branches.len() > MAX_RULES {
            push(
                format!("repositories/{i}/branches"),
                "at most 100 branch patterns",
            );
        }
        for (j, b) in r.branches.iter().enumerate() {
            if bad(b) || b.starts_with("refs/") {
                push(
                    format!("repositories/{i}/branches/{j}"),
                    "Use a branch pattern like main or release/* without refs/heads/.",
                );
            }
        }
    }
    for (i, p) in images.iter().enumerate() {
        if bad(p) || p.contains('@') || p.contains("://") {
            push(
                format!("images/{i}"),
                "Use an image repository like ghcr.io/acme/* or nginx, or enter “managed”. Leave out the version.",
            );
        }
    }
    out
}

/// What is about to deploy, as matched against the rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidate {
    /// `host/owner/name` of the built repository, if a build.
    pub repository: Option<String>,
    /// The branch (or ref) built.
    pub branch: Option<String>,
    /// A pull request from a fork.
    pub fork_pull_request: bool,
    /// `registry/repository` of a pulled image.
    pub image: Option<String>,
    /// The image's registry.
    pub image_registry: Option<String>,
}

/// A refused source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAllowed {
    /// `repository`, `branch`, `image` or `fork`.
    pub kind: &'static str,
    /// The offending value.
    pub value: String,
    /// Explanation.
    pub message: String,
}

/// Evaluates a candidate against an environment's rules.
pub fn evaluate(
    c: &EnvironmentControls,
    candidate: &Candidate,
    managed_registry: Option<&str>,
) -> Result<(), NotAllowed> {
    if candidate.fork_pull_request && !c.allow_fork_pull_requests {
        return Err(NotAllowed {
            kind: "fork",
            value: candidate.repository.clone().unwrap_or_default(),
            message: "This environment blocks deploys from pull requests made from forks.".into(),
        });
    }
    if c.restrict_repositories
        && let Some(repo) = &candidate.repository
    {
        let rules: Vec<RepositoryRule> =
            serde_json::from_value(c.repositories.clone()).unwrap_or_default();
        let matching: Vec<&RepositoryRule> = rules
            .iter()
            .filter(|r| glob(&normalize_repository_pattern(&r.repository), repo))
            .collect();
        if matching.is_empty() {
            return Err(NotAllowed {
                kind: "repository",
                value: repo.clone(),
                message: format!("This environment blocks deploys from {repo}."),
            });
        }
        let branch = candidate.branch.clone().unwrap_or_default();
        let branch_ok = matching
            .iter()
            .any(|r| r.branches.is_empty() || r.branches.iter().any(|b| glob(b, &branch)));
        if !branch_ok {
            return Err(NotAllowed {
                kind: "branch",
                value: branch.clone(),
                message: format!(
                    "This environment blocks deploys from branch “{branch}” of {repo}."
                ),
            });
        }
    }
    if c.restrict_images
        && let Some(image) = &candidate.image
    {
        let patterns: Vec<String> = serde_json::from_value(c.images.clone()).unwrap_or_default();
        let ok = patterns.iter().any(|p| {
            if p.trim() == MANAGED {
                managed_registry.is_some()
                    && candidate.image_registry.as_deref() == managed_registry
            } else {
                glob(&normalize_image_pattern(p), image)
            }
        });
        if !ok {
            return Err(NotAllowed {
                kind: "image",
                value: image.clone(),
                message: format!("This environment blocks image {image}."),
            });
        }
    }
    Ok(())
}

/// Repository and ref of a GitHub repository source (read from its JSON so
/// this module does not depend on the integration's field layout). The
/// host comes from the clone URL Kubeify stored when the resource was saved
/// (GitHub Enterprise Server repositories are not `github.com`).
fn github_repository(repo: &Repository) -> (Option<String>, Option<String>) {
    let v = serde_json::to_value(repo).unwrap_or_default();
    let pick = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| v.get(*k).and_then(serde_json::Value::as_str))
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let host = pick(&["url", "clone_url"])
        .and_then(|u| repository_of_url(&u))
        .and_then(|r| r.split_once('/').map(|(h, _)| h.to_owned()));
    let name = pick(&["repository", "full_name", "repo"]).map(|r| match &host {
        Some(h) => format!(
            "{h}/{}",
            r.trim().trim_end_matches('/').to_ascii_lowercase()
        ),
        None => normalize_repository_pattern(&r),
    });
    let branch = pick(&["branch", "git_ref", "ref"]);
    (name, branch)
}

/// The candidate for a workload spec and its (optional) origin.
#[must_use]
pub fn candidate(
    spec: &ResourceSpec,
    image: Option<&str>,
    origin: Option<&DeployOrigin>,
) -> Candidate {
    let mut c = Candidate::default();
    let strip = |r: &str| r.strip_prefix("refs/heads/").unwrap_or(r).to_owned();
    let repo_of = |r: &Repository| match r {
        Repository::Git { url, git_ref } => (repository_of_url(url), Some(strip(git_ref))),
        other @ Repository::Github(_) => github_repository(other),
    };
    match &spec.source {
        Some(Source::Image { image: i }) => {
            let i = image.unwrap_or(i);
            if let Ok(r) = ImageRef::parse(i) {
                c.image = Some(format!("{}/{}", r.registry(), r.repository()));
                c.image_registry = Some(r.registry().to_owned());
            } else {
                c.image = Some(i.to_owned());
            }
        }
        Some(Source::Git(g)) => {
            c.repository = repository_of_url(&g.url);
            c.branch = Some(strip(&g.git_ref));
        }
        Some(Source::Dockerfile(d)) => (c.repository, c.branch) = repo_of(&d.repository),
        Some(Source::Compose(cs)) => {
            if let Some(r) = &cs.repository {
                (c.repository, c.branch) = repo_of(r);
            }
        }
        None => {}
    }
    // Git events name the repository and branch that is built; an image
    // update deploys the configured image (checked as above).
    if let Some(o) = origin
        && matches!(o.kind, OriginKind::Push | OriginKind::PullRequest)
    {
        let host = if o.provider.is_empty() || o.provider == "github" {
            o.host()
        } else {
            o.provider.clone()
        };
        c.repository = Some(format!("{host}/{}", o.repository.to_ascii_lowercase()));
        c.branch = Some(o.branch.clone());
        c.fork_pull_request = o.kind == OriginKind::PullRequest && o.fork;
    }
    c
}

/// Refuses with `source_not_allowed` when `spec` (and `origin`) may not
/// deploy into `env`.
pub async fn enforce(
    state: &AppState,
    env: &Environment,
    spec: &ResourceSpec,
    image: Option<&str>,
    origin: Option<&DeployOrigin>,
) -> Result<(), ApiError> {
    let controls = dc::environment_controls(&state.pool, env.id)
        .await?
        .unwrap_or_else(|| EnvironmentControls::defaults(env.org_id, env.id));
    let cand = candidate(spec, image, origin);
    let managed = if controls.restrict_images {
        kubeify_db::builds::managed_registry(&state.pool)
            .await?
            .address
    } else {
        None
    };
    evaluate(&controls, &cand, managed.as_deref()).map_err(|n| super::source_not_allowed(env, &n))
}

/// Why a pulled image (e.g. a compose service's) may not run in the
/// resource's environment (`None`: allowed).
pub async fn image_refusal(
    state: &AppState,
    resource: &kubeify_db::deploy::Resource,
    image: &str,
) -> Result<Option<String>, kubeify_db::DbError> {
    let Some(controls) = dc::environment_controls(&state.pool, resource.environment_id).await?
    else {
        return Ok(None);
    };
    if !controls.restrict_images {
        return Ok(None);
    }
    let managed = kubeify_db::builds::managed_registry(&state.pool)
        .await?
        .address;
    let spec = ResourceSpec {
        source: Some(Source::Image {
            image: image.to_owned(),
        }),
        ..ResourceSpec::default()
    };
    Ok(
        evaluate(&controls, &candidate(&spec, None, None), managed.as_deref())
            .err()
            .map(|n| n.message),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::{EnvironmentId, OrgId};
    use serde_json::json;

    fn controls(repos: serde_json::Value, images: serde_json::Value) -> EnvironmentControls {
        EnvironmentControls {
            restrict_repositories: true,
            repositories: repos,
            restrict_images: true,
            images,
            ..EnvironmentControls::defaults(OrgId::generate(), EnvironmentId::generate())
        }
    }

    #[test]
    fn glob_table() {
        let cases = [
            ("main", "main", true),
            ("main", "mainline", false),
            ("release/*", "release/1.2", true),
            ("release/*", "release/1/2", false),
            ("release/**", "release/1/2", true),
            ("*", "feature/x", false),
            ("**", "feature/x", true),
            ("github.com/acme/*", "github.com/acme/api", true),
            ("github.com/acme/*", "github.com/acme/api/sub", false),
            ("github.com/acme/*", "github.com/acmecorp/api", false),
            ("docker.io/library/nginx", "docker.io/library/nginx", true),
            ("ghcr.io/*/api", "ghcr.io/acme/api", true),
            ("", "", true),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXbY", false),
            ("**/x", "a/b/x", true),
            ("a/**/b", "a/b", false),
            ("a/**", "a/", true),
            ("*/*", "a/b", true),
            ("*/*", "a/b/c", false),
            ("**b", "a/b", true),
        ];
        for (p, t, want) in cases {
            assert_eq!(glob(p, t), want, "{p} vs {t}");
        }
    }

    #[test]
    fn glob_never_backtracks_exponentially() {
        // a*a*a*...a*b against aaaa...a: exponential with backtracking.
        let pattern = format!("{}b", "a*".repeat(MAX_STARS));
        let text = "a".repeat(255);
        let started = std::time::Instant::now();
        for _ in 0..100 {
            assert!(!glob(&pattern, &text));
            assert!(!glob(&format!("{}b", "a**".repeat(MAX_STARS)), &text));
        }
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
        // Longer patterns are refused when saved.
        let too_many = "a*".repeat(MAX_STARS + 1);
        assert_eq!(
            validate(&[], std::slice::from_ref(&too_many))[0].field,
            "images/0"
        );
        let rules = vec![RepositoryRule {
            repository: "acme/*".into(),
            branches: vec![too_many],
        }];
        assert_eq!(validate(&rules, &[])[0].field, "repositories/0/branches/0");
    }

    #[test]
    fn github_enterprise_repositories_are_not_github_com() {
        let c = controls(json!([{"repository": "ghe.example.com/acme/*"}]), json!([]));
        let ghes: ResourceSpec = serde_json::from_value(json!({
            "source": {"type": "dockerfile", "repository": {"type": "github",
                "installation_id": "00000000-0000-0000-0000-000000000001",
                "repository": "Acme/API", "ref": "main",
                "url": "https://ghe.example.com/acme/api.git"}}
        }))
        .unwrap();
        let cand = candidate(&ghes, None, None);
        assert_eq!(cand.repository.as_deref(), Some("ghe.example.com/acme/api"));
        assert!(evaluate(&c, &cand, None).is_ok());
        // A github.com rule does not admit the GHES repository, and vice versa.
        let gh = controls(json!([{"repository": "acme/*"}]), json!([]));
        assert_eq!(evaluate(&gh, &cand, None).unwrap_err().kind, "repository");
        // Events carry the app's web URL.
        let push = DeployOrigin {
            kind: OriginKind::Push,
            provider: "github".into(),
            repository: "acme/api".into(),
            branch: "main".into(),
            commit: "a".repeat(40),
            web_url: Some("https://ghe.example.com".into()),
            ..DeployOrigin::default()
        };
        let cand = candidate(&ghes, None, Some(&push));
        assert_eq!(cand.repository.as_deref(), Some("ghe.example.com/acme/api"));
        assert!(evaluate(&c, &cand, None).is_ok());
        assert_eq!(evaluate(&gh, &cand, None).unwrap_err().kind, "repository");
        let dotcom = DeployOrigin {
            web_url: None,
            ..push
        };
        let cand = candidate(&ghes, None, Some(&dotcom));
        assert_eq!(cand.repository.as_deref(), Some("github.com/acme/api"));
        // P4 R1: a GHES on a non-default port: the clone URL and the event
        // agree on `host:port`, and a rule for another port does not match.
        let ported: ResourceSpec = serde_json::from_value(json!({
            "source": {"type": "dockerfile", "repository": {"type": "github",
                "installation_id": "00000000-0000-0000-0000-000000000001",
                "repository": "acme/api", "ref": "main",
                "url": "https://ghe.example.com:8443/acme/api.git"}}
        }))
        .unwrap();
        let on_8443 = DeployOrigin {
            web_url: Some("https://ghe.example.com:8443".into()),
            ..dotcom.clone()
        };
        let cand = candidate(&ported, None, Some(&on_8443));
        assert_eq!(
            cand.repository.as_deref(),
            Some("ghe.example.com:8443/acme/api")
        );
        assert_eq!(candidate(&ported, None, None).repository, cand.repository);
        let r8443 = controls(
            json!([{"repository": "ghe.example.com:8443/acme/*"}]),
            json!([]),
        );
        let r9443 = controls(
            json!([{"repository": "ghe.example.com:9443/acme/*"}]),
            json!([]),
        );
        assert!(evaluate(&r8443, &cand, None).is_ok());
        assert_eq!(
            evaluate(&r9443, &cand, None).unwrap_err().kind,
            "repository"
        );
        // A github.com source without a stored clone URL stays github.com.
        let plain: ResourceSpec = serde_json::from_value(json!({
            "source": {"type": "dockerfile", "repository": {"type": "github",
                "installation_id": "00000000-0000-0000-0000-000000000001",
                "repository": "acme/api"}}
        }))
        .unwrap();
        assert_eq!(
            candidate(&plain, None, None).repository.as_deref(),
            Some("github.com/acme/api")
        );
    }

    #[test]
    fn normalization() {
        assert_eq!(
            normalize_repository_pattern("Acme/API.git"),
            "github.com/acme/api"
        );
        assert_eq!(
            normalize_repository_pattern("gitlab.com/acme/*"),
            "gitlab.com/acme/*"
        );
        assert_eq!(
            repository_of_url("https://github.com/Acme/api.git").as_deref(),
            Some("github.com/acme/api")
        );
        assert_eq!(
            repository_of_url("git@github.com:acme/api.git").as_deref(),
            Some("github.com/acme/api")
        );
        assert_eq!(
            repository_of_url("ssh://git@git.example.com:2222/team/app").as_deref(),
            Some("git.example.com/team/app")
        );
        assert_eq!(
            repository_of_url("https://tok:x@host.io/a/b/").as_deref(),
            Some("host.io/a/b")
        );
        // P4 R1: GHES ports tell servers apart (default ports do not).
        assert_eq!(
            repository_of_url("https://GHE:8443/acme/api.git").as_deref(),
            Some("ghe:8443/acme/api")
        );
        assert_ne!(
            repository_of_url("https://ghe:8443/acme/api.git"),
            repository_of_url("https://ghe:9443/acme/api.git")
        );
        assert_eq!(
            repository_of_url("https://ghe:443/acme/api").as_deref(),
            Some("ghe/acme/api")
        );
        assert_eq!(normalize_image_pattern("nginx"), "docker.io/library/nginx");
        assert_eq!(normalize_image_pattern("acme/*"), "docker.io/acme/*");
        assert_eq!(normalize_image_pattern("GHCR.io/acme/*"), "ghcr.io/acme/*");
        assert_eq!(
            normalize_image_pattern("localhost:5000/x"),
            "localhost:5000/x"
        );
        assert_eq!(normalize_image_pattern("managed"), "managed");
    }

    #[test]
    fn evaluation_table() {
        let c = controls(
            json!([{"repository": "acme/*", "branches": ["main", "release/*"]},
                   {"repository": "gitlab.com/ops/tools"}]),
            json!(["ghcr.io/acme/*", "nginx", "managed"]),
        );
        let repo = |r: &str, b: &str| Candidate {
            repository: Some(r.into()),
            branch: Some(b.into()),
            ..Candidate::default()
        };
        let image = |i: &str| {
            let r = ImageRef::parse(i).unwrap();
            Candidate {
                image: Some(format!("{}/{}", r.registry(), r.repository())),
                image_registry: Some(r.registry().into()),
                ..Candidate::default()
            }
        };
        let managed = Some("10.200.0.1:5000");
        let cases: Vec<(Candidate, Option<&str>)> = vec![
            (repo("github.com/acme/api", "main"), None),
            (repo("github.com/acme/api", "release/2.0"), None),
            (repo("github.com/acme/api", "feature/x"), Some("branch")),
            (repo("github.com/other/api", "main"), Some("repository")),
            (repo("gitlab.com/ops/tools", "anything"), None),
            (image("ghcr.io/acme/web:1.2"), None),
            (image("nginx:1.29-alpine"), None),
            (
                image(&format!(
                    "docker.io/library/nginx@sha256:{}",
                    "b".repeat(64)
                )),
                None,
            ),
            (image("redis:7"), Some("image")),
            (image("ghcr.io/evil/web:1"), Some("image")),
            (image("10.200.0.1:5000/kubeify/org/app:abc"), None),
            (
                Candidate {
                    fork_pull_request: true,
                    ..repo("github.com/acme/api", "main")
                },
                Some("fork"),
            ),
            (Candidate::default(), None),
        ];
        for (cand, want) in cases {
            let got = evaluate(&c, &cand, managed).err().map(|e| e.kind);
            assert_eq!(got, want, "{cand:?}");
        }
        // Unrestricted environments allow everything but fork PRs.
        let open = EnvironmentControls::defaults(OrgId::generate(), EnvironmentId::generate());
        assert!(evaluate(&open, &repo("github.com/x/y", "z"), None).is_ok());
        assert!(evaluate(&open, &image("redis:7"), None).is_ok());
        let fork = Candidate {
            fork_pull_request: true,
            ..Candidate::default()
        };
        assert_eq!(evaluate(&open, &fork, None).unwrap_err().kind, "fork");
        let forks_ok = EnvironmentControls {
            allow_fork_pull_requests: true,
            ..open
        };
        assert!(evaluate(&forks_ok, &fork, None).is_ok());
        // "managed" without a managed registry matches nothing.
        assert_eq!(
            evaluate(&c, &image("10.200.0.1:5000/kubeify/org/app:abc"), None)
                .unwrap_err()
                .kind,
            "image"
        );
    }

    #[test]
    fn candidates_from_specs_and_origins() {
        let spec: ResourceSpec = serde_json::from_value(json!({
            "source": {"type": "git", "url": "https://github.com/Acme/api.git", "ref": "refs/heads/main"}
        }))
        .unwrap();
        let c = candidate(&spec, None, None);
        assert_eq!(c.repository.as_deref(), Some("github.com/acme/api"));
        assert_eq!(c.branch.as_deref(), Some("main"));
        assert!(c.image.is_none());
        let origin = DeployOrigin {
            kind: OriginKind::PullRequest,
            provider: "github".into(),
            repository: "Acme/Web".into(),
            branch: "feature".into(),
            commit: "a".repeat(40),
            fork: true,
            ..DeployOrigin::default()
        };
        let c = candidate(&spec, None, Some(&origin));
        assert_eq!(c.repository.as_deref(), Some("github.com/acme/web"));
        assert_eq!(c.branch.as_deref(), Some("feature"));
        assert!(c.fork_pull_request);
        let img: ResourceSpec =
            serde_json::from_value(json!({"source": {"type": "image", "image": "nginx:1"}}))
                .unwrap();
        let c = candidate(&img, None, None);
        assert_eq!(c.image.as_deref(), Some("docker.io/library/nginx"));
        // A rollback checks the release's image.
        let c = candidate(&img, Some("ghcr.io/acme/web:2"), None);
        assert_eq!(c.image.as_deref(), Some("ghcr.io/acme/web"));
    }

    #[test]
    fn validation() {
        let ok = vec![RepositoryRule {
            repository: "acme/*".into(),
            branches: vec!["main".into()],
        }];
        assert!(validate(&ok, &["nginx".into(), "managed".into()]).is_empty());
        let bad = vec![RepositoryRule {
            repository: "https://github.com/acme".into(),
            branches: vec!["refs/heads/main".into(), " ".into()],
        }];
        let errs = validate(&bad, &["nginx@sha256:x".into(), String::new()]);
        let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(
            fields,
            vec![
                "repositories/0/repository",
                "repositories/0/branches/0",
                "repositories/0/branches/1",
                "images/0",
                "images/1"
            ]
        );
    }
}
