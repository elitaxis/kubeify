//! Proposes fixes for scan findings at GitHub: a pull request when a
//! dependency file can be edited safely, otherwise an issue.
//!
//! Commits are built through the Git Data API and appear with the creation
//! of a new branch. No existing ref is ever moved. Branch name, commit message and body
//! marker derive from the finding set's key: a retry after an unknown
//! outcome finds what the earlier attempt created.

mod patch;
pub(super) use patch::pin;

use base64::Engine as _;
use kubeify_core::vulnscan::Finding;
use kubeify_db::github::{GithubApp, Repository};
use serde_json::{Value, json};

use super::client::{GithubError, RepositoryApi};
use super::remediation_delivery::FindingSet;
use crate::state::AppState;

/// Editable root files, each with the files that rule an edit out: lock
/// files it would no longer match, or sources it is generated from.
const MANIFESTS: [(&str, &[&str]); 2] = [
    (
        "requirements.txt",
        &[
            "requirements.in",
            "Pipfile.lock",
            "pdm.lock",
            "poetry.lock",
            "uv.lock",
        ],
    ),
    (
        "package.json",
        &[
            "bun.lock",
            "bun.lockb",
            "npm-shrinkwrap.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
        ],
    ),
];

/// Largest file edited, in bytes.
const MAX_FILE: u64 = 512 * 1024;
/// At most five 128-byte fields and one 300-byte URL per row, plus
/// status and Markdown. All rows fit under GitHub's 65536-character limit.
pub(super) const MAX_ROWS: usize = 50;

struct Target<'a> {
    state: &'a AppState,
    app: &'a GithubApp,
    installation: i64,
    repo: &'a Repository,
    default_branch: String,
    set: &'a FindingSet,
    current: &'a [(Finding, bool)],
}

struct Edit {
    path: &'static str,
    mode: String,
    patch: patch::Patch,
}

impl<'a> Target<'a> {
    // A policy can change while GitHub lookups or commit preparation run.
    // An exclusion must also stop the fallback to an issue.
    async fn check_policy(&self) -> Result<(), GithubError> {
        match super::remediation_delivery::enabled(self.state, self.repo).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(GithubError::RemediationPaused),
            Err(e) => {
                tracing::warn!(error = %e, "could not verify GitHub remediation policy");
                Err(GithubError::RemediationPaused)
            }
        }
    }

    async fn open(&self, permissions: &[(&str, &str)]) -> Result<RepositoryApi<'a>, GithubError> {
        RepositoryApi::open(
            self.state,
            self.app,
            self.installation,
            self.repo,
            permissions,
        )
        .await
    }

    fn branch(&self) -> String {
        format!("kubeify/security-{}", &self.set.key[..16])
    }

    fn marker(&self) -> String {
        format!("<!-- kubeify-findings:{} -->", self.set.key)
    }
}

/// Opens a pull request or an issue for the high and critical `findings`,
/// or returns the one already opened for `key` (SHA-256 hex of the finding
/// set), whatever its state. Returns the kind, number and actual report key.
///
/// The caller has checked that the installation and `repo` belong to the
/// org and that it opted in. After a transient error
/// ([`GithubError::is_transient`]) the outcome may be unknown; calling
/// again with the same `key` looks before creating anything.
pub(super) async fn publish(
    state: &AppState,
    app: &GithubApp,
    installation_id: i64,
    repo: &Repository,
    set: &FindingSet,
    current: &[(Finding, bool)],
) -> Result<(&'static str, i64, String), GithubError> {
    let mut t = Target {
        state,
        app,
        installation: installation_id,
        repo,
        default_branch: String::new(),
        set,
        current,
    };
    t.default_branch = default_branch(&t).await?;

    let pull = settled(find_existing(&t, true).await)?;
    if let Ok(Some((n, key))) = pull {
        return Ok(("pull_request", n, key));
    }
    let issue = settled(find_existing(&t, false).await)?;
    if let Ok(Some((n, key))) = issue {
        return Ok(("issue", n, key));
    }
    let proposed = match pull {
        Ok(_) => settled(propose(&t).await)?,
        Err(e) => Err(e),
    };
    let reason = match proposed {
        Ok(Some(n)) => return Ok(("pull_request", n, set.key.clone())),
        Ok(None) => {
            "No safe automatic edit was found. Check whether the default branch already has the fix before changing dependencies."
        }
        Err(e) => {
            tracing::info!(error = %e, repository = %repo.full_name, "no vulnerability pull request; opening an issue");
            "It could not open a pull request. That needs write access to contents and pull requests, and rules that let the app create branches."
        }
    };
    // Without a look at the existing issues a new one could be a duplicate.
    issue?;
    open_issue(&t, reason)
        .await
        .map(|n| ("issue", n, set.key.clone()))
}

/// Keeps GitHub's definite refusals (missing permission, feature disabled,
/// branch rules) as the inner result; anything else, where trying another
/// way could act twice, ends the attempt.
fn settled<T>(r: Result<T, GithubError>) -> Result<Result<T, GithubError>, GithubError> {
    match r {
        Err(e) if e.is_transient() || !matches!(e, GithubError::Status { .. }) => Err(e),
        r => Ok(r),
    }
}

/// Checks that the name still belongs to the recorded repository and
/// returns its current default branch.
async fn default_branch(t: &Target<'_>) -> Result<String, GithubError> {
    let live = t.open(&[("metadata", "read")]).await?.get("").await?;
    let (Some(id), Some(name), Some(private), Some(archived), Some(branch)) = (
        live["id"].as_i64(),
        live["full_name"].as_str(),
        live["private"].as_bool(),
        live["archived"].as_bool(),
        live["default_branch"].as_str().filter(|b| !b.is_empty()),
    ) else {
        return Err(GithubError::InvalidAnswer);
    };
    if id != t.repo.repository_id || !name.eq_ignore_ascii_case(&t.repo.full_name) {
        return Err(GithubError::Other("the GitHub repository changed".into()));
    }
    if archived {
        return Err(GithubError::Other(
            "the GitHub repository is archived".into(),
        ));
    }
    // Findings meant for a private repository are not published.
    if t.repo.private && !private {
        return Err(GithubError::Other(
            "the GitHub repository became public".into(),
        ));
    }
    Ok(branch.to_owned())
}

/// Check the latest 300 items for this app's marker. After a lost
/// response the next scan may have regrouped the same findings, so
/// match earlier unresolved claims as well as the current batch.
async fn find_existing(t: &Target<'_>, pull: bool) -> Result<Option<(i64, String)>, GithubError> {
    let (path, scope) = if pull {
        ("pulls", "pull_requests")
    } else {
        ("issues", "issues")
    };
    let api = t.open(&[(scope, "read")]).await?;
    let login = t.app.slug.as_ref().map(|s| format!("{s}[bot]"));
    for page in 1..=6 {
        let rows = api
            .get(&format!(
                "/{path}?state=all&sort=created&direction=desc&per_page=50&page={page}"
            ))
            .await?;
        let rows = rows.as_array().ok_or(GithubError::InvalidAnswer)?;
        for row in rows {
            let by_app = row["performed_via_github_app"]["id"].as_i64();
            let by = row["user"]["login"].as_str();
            let ours = (by_app.is_some() && by_app == t.app.app_id)
                || (by.is_some() && by == login.as_deref());
            if !ours || (!pull && !row["pull_request"].is_null()) {
                continue;
            }
            let Some(key) = row["body"]
                .as_str()
                .and_then(|s| s.rsplit_once("<!-- kubeify-findings:"))
                .and_then(|(_, tail)| tail.split_once(" -->"))
                .map(|(key, _)| key)
                .filter(|key| *key == t.set.key || t.set.previous.iter().any(|p| p == key))
            else {
                continue;
            };
            if pull
                && (row["head"]["repo"]["id"] != t.repo.repository_id
                    || !row["head"]["ref"].as_str().is_some_and(|r| {
                        r.starts_with(&format!("kubeify/security-{}-", &key[..16]))
                    }))
            {
                continue;
            }
            return Ok(Some((number(row)?, key.to_owned())));
        }
        if rows.len() < 50 {
            break;
        }
    }
    Ok(None)
}

/// Opens a pull request with every safe edit (`None`: there is none).
async fn propose(t: &Target<'_>) -> Result<Option<i64>, GithubError> {
    if !t.set.root
        || !t.set.findings.iter().any(|f| {
            f.fixed.is_some()
                && matches!(f.source.as_str(), "python-pkg" | "pip" | "node-pkg" | "npm")
        })
    {
        return Ok(None);
    }
    let api = t.open(&[("contents", "read")]).await?;
    let parent = branch_sha(&api, &t.default_branch).await?;
    let commit = api.get(&format!("/git/commits/{parent}")).await?;
    let root = sha(&commit["tree"])?;
    let edits = edits(t, &api, root).await?;
    if edits.is_empty() {
        return Ok(None);
    }

    let api = t
        .open(&[("contents", "write"), ("pull_requests", "write")])
        .await?;
    let entries: Vec<Value> = edits
        .iter()
        .map(
            |e| json!({"path": e.path, "mode": e.mode, "type": "blob", "content": e.patch.content}),
        )
        .collect();
    t.check_policy().await?;
    let tree = api
        .post("/git/trees", &json!({"base_tree": root, "tree": entries}))
        .await?;
    let paths: Vec<&str> = edits.iter().map(|e| e.path).collect();
    let message = format!(
        "Update vulnerable dependencies in {}\n\nKubeify-Finding-Set: {}",
        paths.join(" and "),
        t.set.key
    );
    t.check_policy().await?;
    let commit = api
        .post(
            "/git/commits",
            &json!({"message": message, "tree": sha(&tree)?, "parents": [parent]}),
        )
        .await?;
    // Retry from a new base without moving the branch of an earlier attempt.
    let branch = format!("{}-{}", t.branch(), &parent[..12]);
    t.check_policy().await?;
    create_branch(&api, &branch, sha(&commit)?, sha(&tree)?, &parent).await?;

    let body = body(
        t,
        "Kubeify found high or critical vulnerabilities in deployed images. This changes matching dependency pins and may include major upgrades. Check compatibility, review outstanding findings and rescan after deploying. Each image summary includes up to 50 findings.",
        |f| {
            if edits.iter().any(|e| e.patch.addresses(f)) {
                "pin updated in this PR"
            } else {
                "review manually"
            }
        },
    );
    t.check_policy().await?;
    let opened = api
        .post(
            "/pulls",
            &json!({
                "title": "Update vulnerable dependencies",
                "head": branch,
                "base": t.default_branch,
                "body": body,
            }),
        )
        .await;
    match settled(opened)? {
        Ok(p) => number(&p).map(Some),
        // Also the answer when another attempt was faster.
        Err(e) => find_existing(t, true)
            .await?
            .filter(|(_, key)| *key == t.set.key)
            .map_or(Err(e), |(n, _)| Ok(Some(n))),
    }
}

/// The edits to files in the root tree. Only regular files count: a
/// symlink's blob holds its target path.
async fn edits(
    t: &Target<'_>,
    api: &RepositoryApi<'_>,
    root: &str,
) -> Result<Vec<Edit>, GithubError> {
    let tree = api.get(&format!("/git/trees/{root}")).await?;
    let entries = tree["tree"].as_array().ok_or(GithubError::InvalidAnswer)?;
    let mut out = Vec::new();
    // A lock file could be among the entries left out.
    if tree["truncated"] != false {
        return Ok(out);
    }
    let entry = |path: &str| entries.iter().find(|e| e["path"] == path);
    for (path, blockers) in MANIFESTS {
        let Some(file) = entry(path) else { continue };
        let Some(mode @ ("100644" | "100755")) = file["mode"].as_str() else {
            continue;
        };
        if file["size"].as_u64().is_none_or(|n| n > MAX_FILE)
            || blockers.iter().any(|b| entry(b).is_some())
        {
            continue;
        }
        let blob = api.get(&format!("/git/blobs/{}", sha(file)?)).await?;
        let encoded: String = blob["content"]
            .as_str()
            .filter(|_| blob["encoding"] == "base64")
            .ok_or(GithubError::InvalidAnswer)?
            .split_ascii_whitespace()
            .collect();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| GithubError::InvalidAnswer)?;
        let Ok(before) = String::from_utf8(raw) else {
            continue;
        };
        if let Some(patch) = patch::patch(path, &before, &t.set.findings, t.current) {
            out.push(Edit {
                path,
                mode: mode.to_owned(),
                patch,
            });
        }
    }
    Ok(out)
}

/// Reuse a branch only if it has exactly the proposed tree and parent.
/// A retry may create a new commit ID because its timestamp differs.
async fn create_branch(
    api: &RepositoryApi<'_>,
    branch: &str,
    commit: &str,
    tree: &str,
    parent: &str,
) -> Result<(), GithubError> {
    let body = json!({"ref": format!("refs/heads/{branch}"), "sha": commit});
    let refused = match api.post("/git/refs", &body).await {
        Ok(_) => return Ok(()),
        Err(e @ GithubError::Status { status: 422, .. }) => e,
        Err(e) => return Err(e),
    };
    let head = match branch_sha(api, branch).await {
        Ok(head) => head,
        Err(e) if e.is_not_found() => return Err(refused),
        Err(e) => return Err(e),
    };
    let existing = api.get(&format!("/git/commits/{head}")).await?;
    if existing["tree"]["sha"] == tree
        && existing["parents"]
            .as_array()
            .is_some_and(|p| p.len() == 1 && p[0]["sha"] == parent)
    {
        Ok(())
    } else {
        Err(refused)
    }
}

async fn open_issue(t: &Target<'_>, reason: &str) -> Result<i64, GithubError> {
    let intro = format!(
        "Kubeify found high or critical vulnerabilities in deployed images. {reason} For `os` packages, check the base image and installed system packages. Rebuild and rescan after updating. Each image summary includes up to 50 findings."
    );
    let body = body(t, &intro, |f| {
        if f.fixed.is_some() {
            "fix available"
        } else {
            "no fix yet"
        }
    });
    let title = "Vulnerable dependencies need attention";
    let api = t.open(&[("issues", "write")]).await?;
    t.check_policy().await?;
    let issue = api
        .post("/issues", &json!({"title": title, "body": body}))
        .await?;
    number(&issue)
}

async fn branch_sha(api: &RepositoryApi<'_>, branch: &str) -> Result<String, GithubError> {
    let encoded: Vec<String> = branch
        .split('/')
        .map(|s| url::form_urlencoded::byte_serialize(s.as_bytes()).collect())
        .collect();
    let r = api
        .get(&format!("/git/ref/heads/{}", encoded.join("/")))
        .await?;
    sha(&r["object"]).map(str::to_owned)
}

/// An object's `sha`, checked since it goes into request paths.
fn sha(v: &Value) -> Result<&str, GithubError> {
    v["sha"]
        .as_str()
        .filter(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(GithubError::InvalidAnswer)
}

fn number(v: &Value) -> Result<i64, GithubError> {
    v["number"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or(GithubError::InvalidAnswer)
}

/// The text of a pull request or issue: findings only, nothing about where
/// or how the image runs.
fn body(t: &Target<'_>, intro: &str, status: impl Fn(&Finding) -> &'static str) -> String {
    format!(
        "{intro}\n\n{}\n{}\n",
        table(&t.set.findings, status),
        t.marker()
    )
}

fn table(findings: &[Finding], status: impl Fn(&Finding) -> &'static str) -> String {
    let mut out = String::from(
        "| Severity | Advisory | Package | Type | Installed | Fixed in | Status |\n| --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for f in findings {
        let row = format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            f.severity.as_str(),
            advisory(f),
            code(&f.package),
            code(&f.source),
            code(&f.installed),
            f.fixed.as_deref().map_or_else(|| "none".to_owned(), code),
            status(f),
        );
        out.push_str(&row);
    }
    out
}

fn advisory(f: &Finding) -> String {
    let id = code(&f.id);
    let plain = |c: char| c.is_ascii_alphanumeric() || "-._~/:?=&%#+".contains(c);
    match f.url.as_deref() {
        Some(u) if u.starts_with("https://") && u.len() <= 300 && u.chars().all(plain) => {
            format!("[{id}]({u})")
        }
        _ => id,
    }
}

/// Scanner text as a code span, where mentions, links and HTML stay inert.
/// It cannot end the span or its table cell.
fn code(s: &str) -> String {
    let s: String = s
        .chars()
        .take(128)
        .map(|c| match c {
            '`' | '|' => '?',
            ' ' => c,
            c if c.is_ascii_graphic() => c,
            _ => '?',
        })
        .collect();
    match s.trim() {
        "" => "unknown".into(),
        s => format!("`{s}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::vulnscan::Severity;

    fn finding(id: &str, severity: Severity) -> Finding {
        Finding {
            id: id.into(),
            severity,
            package: "lib".into(),
            installed: "1.0".into(),
            fixed: None,
            source: "os".into(),
            title: None,
            url: Some(format!("https://avd.aquasec.com/nvd/{id}")),
        }
    }

    #[test]
    fn scanner_text_stays_inert() {
        assert_eq!(code("a`|\n@org"), "`a???@org`");
        assert_eq!(code(" \u{202e} "), "`?`");
        assert_eq!(code(""), "unknown");
        let mut f = finding("CVE-1", Severity::High);
        assert_eq!(advisory(&f), "[`CVE-1`](https://avd.aquasec.com/nvd/CVE-1)");
        f.url = Some("https://x.test/) @org [".into());
        assert_eq!(advisory(&f), "`CVE-1`");
        f.url = Some("javascript:alert(1)".into());
        assert_eq!(advisory(&f), "`CVE-1`");
    }

    #[test]
    fn a_full_report_fits_without_losing_rows() {
        let mut f = finding(&"a".repeat(128), Severity::Critical);
        f.url = Some(format!("https://{}", "x".repeat(292)));
        f.package = f.id.clone();
        f.source = f.id.clone();
        f.installed = f.id.clone();
        f.fixed = Some(f.id.clone());
        let text = table(&vec![f; MAX_ROWS], |_| "pin updated in this PR");
        assert!(text.len() < 60_000);
        assert_eq!(text.lines().count(), MAX_ROWS + 2);
    }

    #[test]
    fn only_definite_refusals_allow_another_way() {
        let status = |status, message: &str| {
            settled::<()>(Err(GithubError::Status {
                status,
                message: message.into(),
            }))
        };
        assert!(status(403, "Resource not accessible by integration").is_ok());
        assert!(status(422, "permissions not granted").is_ok());
        assert!(status(403, "API rate limit exceeded").is_err());
        assert!(status(502, "").is_err());
        assert!(settled::<()>(Err(GithubError::InvalidAnswer)).is_err());
        assert!(settled::<()>(Err(GithubError::Other("x".into()))).is_err());
    }
}
