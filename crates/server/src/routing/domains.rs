//! Domain writes: validation against the target resource, basic-auth
//! hashing and sealing, and instance-wide conflict checks.

use std::collections::BTreeMap;

use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_core::error::FieldError;
use kubeify_core::routing::model::{DomainConfig, valid_basic_auth_user, www_alias};
use kubeify_core::{Error as CoreError, OrgId};
use kubeify_db::deploy::Resource;
use kubeify_db::routing as db;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::state::AppState;

/// bcrypt cost of basic-auth passwords (Traefik checks them on every
/// request, so this stays moderate).
pub const BCRYPT_COST: u32 = 10;

/// A basic-auth user in a request.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct BasicAuthUser {
    /// User name (letters, digits, `._@-`).
    pub username: String,
    /// New password (8–128 characters). Omit to keep the user's current
    /// password.
    #[serde(default)]
    pub password: Option<String>,
}

/// Create or replace a domain.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct DomainRequest {
    /// Routing options.
    #[serde(flatten)]
    pub config: DomainConfig,
    /// Basic-auth users (replaces the list; empty = no basic auth).
    #[serde(default)]
    pub basic_auth: Vec<BasicAuthUser>,
}

/// Rate limit in a view.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RateLimitView {
    /// Requests per second.
    pub average: i32,
    /// Burst.
    pub burst: i32,
}

/// A domain as the API shows it (no password hashes).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DomainView {
    /// ID.
    pub id: Uuid,
    /// Resource.
    pub resource_id: Uuid,
    /// Compose service (null for single-workload resources).
    pub component: Option<String>,
    /// Host name.
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// The prefix is removed before the request reaches the app.
    pub strip_prefix: bool,
    /// Container port.
    pub target_port: i32,
    /// Plain HTTP redirects to HTTPS.
    pub https_redirect: bool,
    /// `none`, `www_to_apex`, `apex_to_www`.
    pub www_redirect: String,
    /// The name that redirects to this one (www ↔ apex), if any.
    pub www_alias: Option<String>,
    /// Request headers.
    pub request_headers: BTreeMap<String, String>,
    /// Response headers.
    pub response_headers: BTreeMap<String, String>,
    /// Allowed client CIDRs (empty = everyone).
    pub ip_allowlist: Vec<String>,
    /// Per-client rate limit.
    pub rate_limit: Option<RateLimitView>,
    /// Basic-auth user names.
    pub basic_auth_users: Vec<String>,
    /// `custom`, `generated` or `preview`.
    pub kind: String,
    /// The URL (`https://host/prefix`, `http://` without the redirect when
    /// only plain HTTP is guaranteed).
    pub url: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: time::OffsetDateTime,
}

impl From<&db::Domain> for DomainView {
    fn from(d: &db::Domain) -> Self {
        let www = kubeify_core::routing::WwwRedirect::parse(&d.www_redirect);
        let path = if d.path_prefix == "/" {
            String::new()
        } else {
            d.path_prefix.clone()
        };
        // Generated names without the HTTPS redirect are sslip.io-style
        // names (whatever suffix the instance configured): plain HTTP is
        // what is guaranteed there.
        let scheme = if d.https_redirect || d.kind == "custom" {
            "https"
        } else {
            "http"
        };
        Self {
            id: d.id,
            resource_id: d.resource_id.as_uuid(),
            component: (!d.component.is_empty()).then(|| d.component.clone()),
            hostname: d.hostname.clone(),
            path_prefix: d.path_prefix.clone(),
            strip_prefix: d.strip_prefix,
            target_port: d.target_port,
            https_redirect: d.https_redirect,
            www_redirect: d.www_redirect.clone(),
            www_alias: www_alias(&d.hostname, www),
            request_headers: serde_json::from_value(d.request_headers.clone()).unwrap_or_default(),
            response_headers: serde_json::from_value(d.response_headers.clone())
                .unwrap_or_default(),
            ip_allowlist: d.ip_allowlist.clone(),
            rate_limit: d
                .rate_limit_average
                .zip(d.rate_limit_burst)
                .map(|(average, burst)| RateLimitView { average, burst }),
            basic_auth_users: d.basic_auth_users.clone(),
            kind: d.kind.clone(),
            url: format!(
                "{scheme}://{}{path}",
                d.hostname.replace("*.", "<subdomain>.")
            ),
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

fn invalid(errors: Vec<FieldError>) -> CoreError {
    CoreError::InvalidInput(errors)
}

fn field(field: &str, code: &str, message: impl Into<String>) -> FieldError {
    FieldError {
        field: field.to_owned(),
        code: code.to_owned(),
        message: message.into(),
    }
}

/// Container ports of a resource (empty: unknown, e.g. compose) and
/// whether it is a compose stack.
#[must_use]
pub fn target_ports(r: &Resource) -> (Vec<u16>, bool) {
    let Ok(spec) = serde_json::from_value::<ResourceSpec>(r.spec.clone()) else {
        return (Vec::new(), false);
    };
    let compose = matches!(spec.source, Some(Source::Compose(_)));
    let ports = spec
        .ports
        .iter()
        .filter(|p| p.protocol == "tcp")
        .map(|p| p.container_port)
        .collect();
    (ports, compose)
}

/// Validates a request for `r` and builds the row (basic auth hashed and
/// sealed for domain `id`; users without a password keep their hash from
/// `existing`).
pub async fn prepare(
    state: &AppState,
    r: &Resource,
    id: Uuid,
    existing: Option<&db::Domain>,
    mut req: DomainRequest,
) -> Result<db::DomainWrite, CoreError> {
    let (ports, compose) = target_ports(r);
    // Compose services' ports live in the compose file: any port.
    let ports = if compose { Vec::new() } else { ports };
    let mut errors = req.config.normalize(&ports, compose);
    if r.kind == "volume" {
        errors.push(field("", "not_routable", "volumes cannot have domains"));
    }
    if req.basic_auth.len() > kubeify_core::routing::model::MAX_BASIC_AUTH_USERS {
        errors.push(field("basic_auth", "too_many", "at most 20 users"));
    }
    let old_lines: BTreeMap<String, String> = match existing {
        Some(d) => crate::routing::basic_auth_lines(state, d)
            .await?
            .into_iter()
            .filter_map(|l| {
                let (u, _) = l.split_once(':')?;
                Some((u.to_owned(), l))
            })
            .collect(),
        None => BTreeMap::new(),
    };
    let mut users = Vec::new();
    let mut lines = Zeroizing::new(String::new());
    for (i, u) in req.basic_auth.iter().enumerate() {
        if !valid_basic_auth_user(&u.username) {
            errors.push(field(
                &format!("basic_auth/{i}/username"),
                "username_invalid",
                "letters, digits and . _ @ - only, at most 64",
            ));
            continue;
        }
        if users.contains(&u.username) {
            errors.push(field(
                &format!("basic_auth/{i}/username"),
                "duplicate",
                "listed twice",
            ));
            continue;
        }
        let line = match u.password.as_deref() {
            Some(p) if (8..=128).contains(&p.chars().count()) => {
                let pw = Zeroizing::new(p.to_owned());
                let hashed = tokio::task::spawn_blocking(move || {
                    bcrypt::hash_with_result(pw.as_bytes(), BCRYPT_COST)
                        .map(|h| h.format_for_version(bcrypt::Version::TwoY))
                })
                .await
                .map_err(CoreError::internal)?
                .map_err(CoreError::internal)?;
                format!("{}:{hashed}", u.username)
            }
            Some(_) => {
                errors.push(field(
                    &format!("basic_auth/{i}/password"),
                    "password_length",
                    "between 8 and 128 characters",
                ));
                continue;
            }
            None => match old_lines.get(&u.username) {
                Some(l) => l.clone(),
                None => {
                    errors.push(field(
                        &format!("basic_auth/{i}/password"),
                        "required",
                        "a new user needs a password",
                    ));
                    continue;
                }
            },
        };
        users.push(u.username.clone());
        lines.push_str(&line);
        lines.push('\n');
    }
    if !errors.is_empty() {
        return Err(invalid(errors));
    }
    let sealed = if users.is_empty() {
        None
    } else {
        Some(
            state
                .keyring
                .encrypt(
                    &crate::routing::basic_auth_context(r.org_id, id),
                    lines.as_bytes(),
                )
                .await
                .map_err(CoreError::internal)?,
        )
    };
    let c = &req.config;
    Ok(db::DomainWrite {
        component: c.component.clone().unwrap_or_default(),
        hostname: c.hostname.clone(),
        path_prefix: c.path_prefix.clone(),
        strip_prefix: c.strip_prefix,
        target_port: i32::from(c.target_port.unwrap_or(80)),
        https_redirect: c.https_redirect,
        www_redirect: c.www_redirect.as_str().to_owned(),
        request_headers: serde_json::to_value(&c.request_headers).map_err(CoreError::internal)?,
        response_headers: serde_json::to_value(&c.response_headers).map_err(CoreError::internal)?,
        ip_allowlist: c.ip_allowlist.clone(),
        rate_limit_average: c.rate_limit.map(|r| i32::try_from(r.average).unwrap_or(1)),
        rate_limit_burst: c.rate_limit.map(|r| i32::try_from(r.burst).unwrap_or(1)),
        basic_auth_users: users,
        basic_auth_sealed: sealed,
    })
}

fn taken(what: &str) -> CoreError {
    CoreError::Conflict(format!("{what} is already in use"))
}

/// The wildcard that would cover `name` (`a.b.c` → `*.b.c`), if any.
#[must_use]
pub fn covering_wildcard(name: &str) -> Option<String> {
    if name.starts_with("*.") {
        return None;
    }
    let (_, parent) = name.split_once('.')?;
    parent.contains('.').then(|| format!("*.{parent}"))
}

/// Whether `pattern` (`*.base` or a name) covers `name` (one label under a
/// wildcard's base).
#[must_use]
pub fn wildcard_covers(pattern: &str, name: &str) -> bool {
    pattern == name || covering_wildcard(name).as_deref() == Some(pattern)
}

/// Name ownership across orgs and the instance: an org's wildcard must not
/// cover another org's names or the instance's (panel domain, wildcard
/// bases), and an org's name must not sit under another org's wildcard or
/// a base where Kubeify generates names for others. Ownership of a name
/// is not verified (see `docs/decisions.md`).
async fn check_ownership(
    conn: &mut PgConnection,
    org: OrgId,
    name: &str,
    settings: &db::RoutingSettings,
) -> Result<(), CoreError> {
    let conflict = |msg: String| Err(CoreError::Conflict(msg));
    let instance_names = settings
        .panel_domain
        .iter()
        .chain(settings.panel_domain_pending.iter());
    if let Some(base) = name.strip_prefix("*.") {
        for p in instance_names {
            if wildcard_covers(name, p) {
                return conflict(format!(
                    "'{name}' would cover '{p}', the panel domain of this Kubeify instance"
                ));
            }
        }
        if settings.preview_base_domain.as_deref() == Some(base) {
            return conflict(format!(
                "'{name}' is where this Kubeify instance generates names for every organization"
            ));
        }
        if db::other_org_with_base(&mut *conn, base, org)
            .await?
            .is_some()
        {
            return conflict(format!("'{name}' is another organization's wildcard base"));
        }
        if let Some(other) = db::other_org_name_under(&mut *conn, base, org).await? {
            return conflict(format!(
                "'{name}' would cover '{other}', which another organization uses"
            ));
        }
        return Ok(());
    }
    let Some(wildcard) = covering_wildcard(name) else {
        return Ok(());
    };
    if db::by_hostname(&mut *conn, &wildcard)
        .await?
        .iter()
        .any(|d| d.org_id != org)
    {
        return conflict(format!(
            "'{name}' is covered by another organization's wildcard domain"
        ));
    }
    let parent = &wildcard[2..];
    if settings.preview_base_domain.as_deref() == Some(parent) {
        return conflict(format!(
            "'{name}' is under '{parent}', where this Kubeify instance generates names; pick a name outside it"
        ));
    }
    if db::other_org_with_base(&mut *conn, parent, org)
        .await?
        .is_some()
    {
        return conflict(format!(
            "'{name}' is under another organization's wildcard base"
        ));
    }
    Ok(())
}

/// Instance-wide conflicts of `w` for domain `id` of `org` (locks the names
/// for the rest of the transaction).
pub async fn check_conflicts(
    conn: &mut PgConnection,
    org: OrgId,
    id: Uuid,
    w: &db::DomainWrite,
) -> Result<(), CoreError> {
    let www = kubeify_core::routing::WwwRedirect::parse(&w.www_redirect);
    let alias = www_alias(&w.hostname, www);
    let mut names: Vec<&str> = vec![w.hostname.as_str()];
    if let Some(a) = &alias {
        names.push(a);
    }
    names.sort_unstable();
    // Lock each name and the wildcard that would cover it, in one global
    // order (a wildcard write locks `*.base`, an exact write `name` and
    // `*.<parent>`: the two serialize).
    let mut locks: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    locks.extend(names.iter().filter_map(|n| covering_wildcard(n)));
    locks.sort_unstable();
    locks.dedup();
    for n in &locks {
        db::lock_hostname(conn, n).await?;
    }
    let settings = db::settings(&mut *conn).await?;
    // Names this domain already had passed these checks when they were
    // set (generated names live under the wildcard base by design).
    let existing = db::get(&mut *conn, id).await?;
    let new_names: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| {
            existing.as_ref().is_none_or(|d| {
                let old_alias = www_alias(
                    &d.hostname,
                    kubeify_core::routing::WwwRedirect::parse(&d.www_redirect),
                );
                d.hostname != *n && old_alias.as_deref() != Some(*n)
            })
        })
        .collect();
    for n in &new_names {
        check_ownership(conn, org, n, &settings).await?;
    }
    if names.iter().any(|n| {
        settings.panel_domain.as_deref() == Some(*n)
            || settings.panel_domain_pending.as_deref() == Some(*n)
    }) {
        return Err(CoreError::Conflict(
            "this name is the panel domain of this Kubeify instance".into(),
        ));
    }
    for d in db::by_hostname(&mut *conn, &w.hostname).await? {
        if d.id == id {
            continue;
        }
        if d.org_id != org {
            return Err(taken(&format!("'{}'", w.hostname)));
        }
        if d.path_prefix == w.path_prefix {
            return Err(taken(&format!(
                "'{}{}'",
                w.hostname,
                if w.path_prefix == "/" {
                    ""
                } else {
                    &w.path_prefix
                }
            )));
        }
    }
    // Another domain redirects this name (its www alias).
    if db::alias_owners(&mut *conn, &w.hostname)
        .await?
        .iter()
        .any(|d| d.id != id)
    {
        return Err(taken(&format!(
            "'{}' (another domain redirects it)",
            w.hostname
        )));
    }
    if let Some(a) = &alias
        && (db::by_hostname(&mut *conn, a)
            .await?
            .iter()
            .any(|d| d.id != id)
            || db::alias_owners(&mut *conn, a)
                .await?
                .iter()
                .any(|d| d.id != id))
    {
        return Err(taken(&format!("the redirect name '{a}'")));
    }
    Ok(())
}
