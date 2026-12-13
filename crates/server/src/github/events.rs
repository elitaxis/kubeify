//! Webhook payloads: signature verification and the parts of `push`,
//! `pull_request`, `installation` and `installation_repositories` events
//! Kubeify uses. Pure functions, unit-tested.

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;

/// Commit message markers that skip an automatic deploy (case-insensitive,
/// anywhere in the head commit's message).
pub const SKIP_MARKERS: &[&str] = &["[skip deploy]", "[deploy skip]", "[skip ci]", "[ci skip]"];

/// The HMAC-SHA256 of a webhook body, fed as the body streams in
/// (`None`: an empty secret, which never verifies).
#[must_use]
pub fn new_mac(secret: &[u8]) -> Option<Hmac<Sha256>> {
    if secret.is_empty() {
        return None;
    }
    <Hmac<Sha256> as KeyInit>::new_from_slice(secret).ok()
}

/// Checks a finished MAC against `X-Hub-Signature-256` (`sha256=<hex>`),
/// in constant time (`Mac::verify_slice`).
#[must_use]
pub fn verify_mac(mac: Hmac<Sha256>, header: Option<&str>) -> bool {
    let Some(hex_sig) = header.and_then(|h| h.trim().strip_prefix("sha256=")) else {
        return false;
    };
    if hex_sig.len() != 64 {
        return false;
    }
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    mac.verify_slice(&sig).is_ok()
}

/// Verifies `X-Hub-Signature-256` (`sha256=<hex>`) over the raw body.
/// The comparison is constant time (`Mac::verify_slice`).
#[must_use]
pub fn verify_signature(secret: &[u8], body: &[u8], header: Option<&str>) -> bool {
    let Some(mut mac) = new_mac(secret) else {
        return false;
    };
    mac.update(body);
    verify_mac(mac, header)
}

/// When the event a payload describes happened, where the payload says so
/// reliably (GitHub sets it, the sender cannot): `push` →
/// `repository.pushed_at`; `pull_request` → `pull_request.updated_at`.
/// Unix seconds.
#[must_use]
pub fn payload_time(event: &str, v: &Value) -> Option<i64> {
    match event {
        "push" => {
            pushed_at(&v["repository"]["pushed_at"]).map(time::OffsetDateTime::unix_timestamp)
        }
        "workflow_job" => v["workflow_job"]["created_at"].as_str().and_then(rfc3339),
        "pull_request" => v["pull_request"]["updated_at"].as_str().and_then(rfc3339),
        _ => None,
    }
}

fn rfc3339(s: &str) -> Option<i64> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp)
}

/// The signature header GitHub would send (tests and docs).
#[must_use]
pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// A delivery ID is a GUID-like token (`X-GitHub-Delivery`).
#[must_use]
pub fn valid_delivery_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// An event name (`X-GitHub-Event`).
#[must_use]
pub fn valid_event(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_lowercase() || c == '_')
}

/// Whether a commit message asks to skip the deploy.
#[must_use]
pub fn skip_requested(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    SKIP_MARKERS.iter().any(|k| m.contains(k))
}

fn is_sha(s: &str) -> bool {
    kubeify_core::deploy::build::is_commit_sha(s)
}

/// A push to a branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    /// Installation.
    pub installation_id: i64,
    /// Repository ID.
    pub repository_id: i64,
    /// `owner/name`.
    pub repository: String,
    /// Branch (`refs/heads/` stripped).
    pub branch: String,
    /// New head commit.
    pub after: String,
    /// The branch was deleted.
    pub deleted: bool,
    /// Head commit message.
    pub message: String,
    /// Who pushed.
    pub sender: Option<String>,
}

/// Parses a `push` event (`None`: not a branch push, or malformed).
#[must_use]
pub fn push(v: &Value) -> Option<Push> {
    let branch = v["ref"].as_str()?.strip_prefix("refs/heads/")?.to_owned();
    let after = v["after"].as_str()?.to_owned();
    let deleted = v["deleted"].as_bool().unwrap_or(false) || after.chars().all(|c| c == '0');
    if !deleted && !is_sha(&after) {
        return None;
    }
    Some(Push {
        installation_id: v["installation"]["id"].as_i64()?,
        repository_id: v["repository"]["id"].as_i64()?,
        repository: v["repository"]["full_name"].as_str()?.to_owned(),
        branch,
        after,
        deleted,
        message: v["head_commit"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        sender: v["sender"]["login"].as_str().map(str::to_owned),
    })
}

/// What a pull request event asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrAction {
    /// Opened, reopened or new commits: create or update the preview.
    Update,
    /// Closed or merged: tear the preview down.
    Close,
}

/// A pull request event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    /// What to do.
    pub action: PrAction,
    /// Installation.
    pub installation_id: i64,
    /// Base repository ID.
    pub repository_id: i64,
    /// Base repository `owner/name`.
    pub repository: String,
    /// Number.
    pub number: i64,
    /// Head commit.
    pub head_sha: String,
    /// Head branch.
    pub head_ref: String,
    /// Base branch.
    pub base_ref: String,
    /// The head repository is not the base repository (a fork, or a
    /// deleted head repository).
    pub fork: bool,
    /// Merged (on close).
    pub merged: bool,
    /// Who acted.
    pub sender: Option<String>,
    /// Title.
    pub title: String,
}

/// Whether a pull request's head comes from another repository. A missing
/// head repository (deleted fork) counts as a fork.
#[must_use]
pub fn is_fork(pr: &Value, base_repository_id: i64) -> bool {
    pr["head"]["repo"]["id"].as_i64() != Some(base_repository_id)
}

/// Parses a `pull_request` event (`None`: an action Kubeify ignores).
#[must_use]
pub fn pull_request(v: &Value) -> Option<PullRequest> {
    let action = match v["action"].as_str()? {
        "opened" | "reopened" | "synchronize" => PrAction::Update,
        "closed" => PrAction::Close,
        _ => return None,
    };
    let pr = &v["pull_request"];
    let repository_id = v["repository"]["id"].as_i64()?;
    let head_sha = pr["head"]["sha"].as_str()?.to_owned();
    if !is_sha(&head_sha) {
        return None;
    }
    Some(PullRequest {
        action,
        installation_id: v["installation"]["id"].as_i64()?,
        repository_id,
        repository: v["repository"]["full_name"].as_str()?.to_owned(),
        number: v["number"].as_i64().or_else(|| pr["number"].as_i64())?,
        head_sha,
        head_ref: pr["head"]["ref"].as_str().unwrap_or_default().to_owned(),
        base_ref: pr["base"]["ref"].as_str().unwrap_or_default().to_owned(),
        fork: is_fork(pr, repository_id),
        merged: pr["merged"].as_bool().unwrap_or(false),
        sender: v["sender"]["login"].as_str().map(str::to_owned),
        title: pr["title"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect(),
    })
}

/// A repository in an installation payload or listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInfo {
    /// ID.
    pub id: i64,
    /// `owner/name`.
    pub full_name: String,
    /// Private.
    pub private: bool,
    /// Default branch (listings only).
    pub default_branch: String,
    /// Clone URL (listings only; empty in webhook payloads).
    pub clone_url: String,
    /// Web page.
    pub html_url: String,
    /// Archived.
    pub archived: bool,
    /// Last push (`pushed_at`: RFC 3339 in API listings, Unix seconds in
    /// push payloads; absent in installation events).
    pub pushed_at: Option<time::OffsetDateTime>,
}

/// A `pushed_at` value as GitHub sends it (RFC 3339 string or Unix
/// seconds).
#[must_use]
pub fn pushed_at(v: &Value) -> Option<time::OffsetDateTime> {
    let secs = match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => rfc3339(s),
        _ => None,
    }?;
    time::OffsetDateTime::from_unix_timestamp(secs).ok()
}

/// Parses a repository object.
#[must_use]
pub fn repo(v: &Value) -> Option<RepoInfo> {
    let full_name = v["full_name"].as_str()?.to_owned();
    if !kubeify_core::deploy::spec::valid_github_repository(&full_name) {
        return None;
    }
    Some(RepoInfo {
        id: v["id"].as_i64()?,
        full_name,
        private: v["private"].as_bool().unwrap_or(true),
        default_branch: v["default_branch"].as_str().unwrap_or("main").to_owned(),
        clone_url: v["clone_url"].as_str().unwrap_or_default().to_owned(),
        html_url: v["html_url"].as_str().unwrap_or_default().to_owned(),
        archived: v["archived"].as_bool().unwrap_or(false),
        pushed_at: pushed_at(&v["pushed_at"]),
    })
}

/// An installation object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationInfo {
    /// ID.
    pub id: i64,
    /// Account login.
    pub account_login: String,
    /// `User` / `Organization`.
    pub account_type: String,
    /// `all` / `selected`.
    pub repository_selection: String,
    /// Suspended.
    pub suspended: bool,
}

/// Parses an installation object.
#[must_use]
pub fn installation(v: &Value) -> Option<InstallationInfo> {
    Some(InstallationInfo {
        id: v["id"].as_i64()?,
        account_login: v["account"]["login"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        account_type: v["account"]["type"].as_str().unwrap_or("User").to_owned(),
        repository_selection: v["repository_selection"]
            .as_str()
            .unwrap_or("selected")
            .to_owned(),
        suspended: !v["suspended_at"].is_null(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn pushed_at_in_both_forms() {
        let iso = pushed_at(&serde_json::json!("2026-12-01T09:30:00Z")).unwrap();
        assert_eq!(iso.unix_timestamp(), 1_796_117_400);
        let secs = pushed_at(&serde_json::json!(1_796_117_400_i64)).unwrap();
        assert_eq!(iso, secs);
        assert!(pushed_at(&Value::Null).is_none());
        assert!(pushed_at(&serde_json::json!("yesterday")).is_none());
        let r = repo(
            &serde_json::json!({"id": 1, "full_name": "a/b", "pushed_at": "2026-12-01T09:30:00Z"}),
        )
        .unwrap();
        assert_eq!(r.pushed_at, Some(iso));
        let r = repo(&serde_json::json!({"id": 1, "full_name": "a/b"})).unwrap();
        assert_eq!(r.pushed_at, None);
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn signatures() {
        let body = br#"{"zen":"Keep it logically awesome."}"#;
        let sig = sign(b"s3cr3t", body);
        assert!(sig.starts_with("sha256=") && sig.len() == 71);
        assert!(verify_signature(b"s3cr3t", body, Some(&sig)));
        // Wrong secret, changed body, wrong algorithm, malformed headers.
        assert!(!verify_signature(b"other", body, Some(&sig)));
        assert!(!verify_signature(b"s3cr3t", b"{}", Some(&sig)));
        assert!(!verify_signature(b"s3cr3t", body, None));
        assert!(!verify_signature(
            b"s3cr3t",
            body,
            Some(&sig.replace("sha256=", "sha1="))
        ));
        assert!(!verify_signature(b"s3cr3t", body, Some("sha256=zz")));
        assert!(!verify_signature(
            b"s3cr3t",
            body,
            Some(&format!("{sig}00"))
        ));
        assert!(!verify_signature(b"", body, Some(&sign(b"", body))));
        // One flipped hex digit anywhere fails.
        let hex_part = &sig[7..];
        for i in 0..hex_part.len() {
            let mut chars: Vec<char> = hex_part.chars().collect();
            chars[i] = if chars[i] == '0' { '1' } else { '0' };
            let bad: String = chars.into_iter().collect();
            assert!(!verify_signature(
                b"s3cr3t",
                body,
                Some(&format!("sha256={bad}"))
            ));
        }
        // GitHub's documented example (Validating webhook deliveries).
        assert!(verify_signature(
            b"It's a Secret to Everybody",
            b"Hello, World!",
            Some("sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"),
        ));
    }

    #[test]
    fn streamed_mac_and_event_times() {
        let body = br#"{"a":1}"#;
        let mut mac = new_mac(b"k").unwrap();
        mac.update(&body[..3]);
        mac.update(&body[3..]);
        assert!(verify_mac(mac, Some(&sign(b"k", body))));
        assert!(new_mac(b"").is_none());
        assert_eq!(
            payload_time("push", &json!({"repository": {"pushed_at": 1_700_000_000}})),
            Some(1_700_000_000)
        );
        assert_eq!(
            payload_time(
                "pull_request",
                &json!({"pull_request": {"updated_at": "2026-01-02T03:04:05Z"}})
            ),
            Some(1_767_323_045)
        );
        assert_eq!(payload_time("installation", &json!({})), None);
        assert_eq!(payload_time("push", &json!({})), None);
    }

    #[test]
    fn headers() {
        assert!(valid_delivery_id("72d3162e-cc78-11e3-81ab-4c9367dc0958"));
        assert!(!valid_delivery_id(""));
        assert!(!valid_delivery_id("a b"));
        assert!(!valid_delivery_id(&"a".repeat(65)));
        assert!(valid_event("pull_request"));
        assert!(!valid_event("Push"));
    }

    #[test]
    fn skip_markers() {
        assert!(skip_requested("docs: typo [skip deploy]"));
        assert!(skip_requested("WIP [Skip CI]"));
        assert!(skip_requested("[ci skip] bump"));
        assert!(skip_requested("x\n\n[deploy skip]"));
        assert!(!skip_requested("skip deploy without brackets"));
        assert!(!skip_requested("fix: deploy"));
    }

    fn push_payload() -> Value {
        json!({
            "ref": "refs/heads/main", "after": SHA, "deleted": false,
            "installation": {"id": 9}, "repository": {"id": 5, "full_name": "acme/api"},
            "head_commit": {"message": "feat: x"}, "sender": {"login": "octocat"}
        })
    }

    #[test]
    fn push_events() {
        let p = push(&push_payload()).unwrap();
        assert_eq!(p.branch, "main");
        assert_eq!(p.after, SHA);
        assert_eq!(p.installation_id, 9);
        assert_eq!(p.sender.as_deref(), Some("octocat"));
        assert!(!p.deleted);
        let mut tag = push_payload();
        tag["ref"] = json!("refs/tags/v1");
        assert!(push(&tag).is_none());
        let mut del = push_payload();
        del["after"] = json!("0".repeat(40));
        del["deleted"] = json!(true);
        assert!(push(&del).unwrap().deleted);
        let mut bad = push_payload();
        bad["after"] = json!("not-a-sha");
        assert!(push(&bad).is_none());
    }

    fn pr_payload(action: &str, head_repo: Value) -> Value {
        json!({
            "action": action, "number": 12,
            "installation": {"id": 9}, "repository": {"id": 5, "full_name": "acme/api"},
            "pull_request": {"number": 12, "title": "Add x", "merged": false,
                "head": {"sha": SHA, "ref": "feature", "repo": head_repo},
                "base": {"ref": "main", "repo": {"id": 5}}},
            "sender": {"login": "octocat"}
        })
    }

    #[test]
    fn pull_request_events_and_forks() {
        let same = pull_request(&pr_payload("opened", json!({"id": 5}))).unwrap();
        assert_eq!(same.action, PrAction::Update);
        assert!(!same.fork);
        assert_eq!(same.number, 12);
        assert_eq!(same.base_ref, "main");
        assert_eq!(same.head_ref, "feature");
        let fork = pull_request(&pr_payload("synchronize", json!({"id": 77}))).unwrap();
        assert!(fork.fork);
        // A deleted head repository is treated as a fork.
        let gone = pull_request(&pr_payload("reopened", Value::Null)).unwrap();
        assert!(gone.fork);
        assert_eq!(
            pull_request(&pr_payload("closed", json!({"id": 5})))
                .unwrap()
                .action,
            PrAction::Close
        );
        assert!(pull_request(&pr_payload("labeled", json!({"id": 5}))).is_none());
        assert!(pull_request(&pr_payload("edited", json!({"id": 5}))).is_none());
    }

    #[test]
    fn installation_objects() {
        let i = installation(
            &json!({"id": 3, "account": {"login": "acme", "type": "Organization"},
            "repository_selection": "all", "suspended_at": null}),
        )
        .unwrap();
        assert_eq!(i.account_login, "acme");
        assert!(!i.suspended);
        let r = repo(&json!({"id": 5, "full_name": "acme/api", "private": false,
            "clone_url": "https://github.com/acme/api.git"}))
        .unwrap();
        assert_eq!(r.default_branch, "main");
        assert!(!r.private);
        assert!(repo(&json!({"id": 5, "full_name": "../x"})).is_none());
    }
}
