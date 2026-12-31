//! Domain writes: validation against the target resource, basic-auth
//! hashing and sealing, and instance-wide conflict checks.

use std::collections::BTreeMap;

use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_core::error::FieldError;
use kubeify_core::routing::model::{DomainAccess, DomainConfig, valid_basic_auth_user, www_alias};
use kubeify_core::{Error as CoreError, OrgId, ServerId};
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
    /// The org's named middlewares to apply, in order (replaces the list;
    /// omit to keep it). See `PUT /domains/{id}/middlewares`.
    #[serde(default)]
    pub middlewares: Option<Vec<Uuid>>,
    /// Cloudflare's proxy for the name when Kubeify manages its record
    /// through a Cloudflare connection (decision n78): `auto` (default),
    /// `on` or `off`. Omit to keep it. Database domains are always DNS
    /// only.
    #[serde(default)]
    pub cloudflare_proxy: Option<crate::cloudflare::dns::ProxyChoice>,
    /// Who can reach it (decision n94): `public` (default) or `tailscale`,
    /// only devices on the tailnet of the server that runs the app. Omit on
    /// update to keep it. Every path of one host name has the same access:
    /// changing it on one changes the others.
    #[serde(default)]
    pub access: Option<DomainAccess>,
}

/// Where a domain's effective access comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DomainAccessSource {
    /// Its own choice.
    Domain,
    /// Its project is Tailscale only.
    Project,
}

/// A named middleware attached to a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AttachedMiddleware {
    /// Middleware ID.
    pub id: Uuid,
    /// Its name.
    pub name: String,
    /// Its kind (`forward_auth`, `basic_auth`, `ip_allow_list`, `headers`,
    /// `rate_limit`, `redirect_regex`).
    pub kind: String,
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
    /// Backend protocol: `http` or `https`.
    pub upstream_scheme: kubeify_core::routing::UpstreamScheme,
    /// With `https`: the backend's certificate is not verified.
    pub upstream_insecure_skip_verify: bool,
    /// Named middlewares applied after the domain's own allowlist, rate
    /// limit and basic auth, in this order.
    pub middlewares: Vec<AttachedMiddleware>,
    /// The URL (`https://host/prefix`, `http://` without the redirect when
    /// only plain HTTP is guaranteed).
    pub url: String,
    /// Cloudflare's proxy setting (decision n78; applies when a Cloudflare
    /// connection manages the name's record).
    pub cloudflare_proxy: crate::cloudflare::dns::ProxyChoice,
    /// The records Kubeify manages at Cloudflare for the name and its www
    /// alias (empty: no connection holds its zone, or not synced yet).
    pub cloudflare: Vec<crate::cloudflare::dns::NameView>,
    /// Who can reach it, as chosen on the domain.
    pub access: DomainAccess,
    /// Who can reach it: Tailscale only when its project is.
    pub effective_access: DomainAccess,
    /// Whether that is the domain's own choice or its project's.
    pub access_source: DomainAccessSource,
    /// Tailscale only: that it may still be public, or why nobody can reach
    /// it now (null: neither).
    pub access_problem: Option<crate::tailscale::AccessProblem>,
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
            upstream_scheme: kubeify_core::routing::UpstreamScheme::parse(&d.upstream_scheme),
            upstream_insecure_skip_verify: d.upstream_insecure,
            middlewares: Vec::new(),
            cloudflare_proxy: crate::cloudflare::dns::ProxyChoice::Auto,
            cloudflare: Vec::new(),
            access: DomainAccess::parse(&d.access),
            effective_access: if d.tailscale() {
                DomainAccess::Tailscale
            } else {
                DomainAccess::Public
            },
            access_source: if d.project_tailscale_only {
                DomainAccessSource::Project
            } else {
                DomainAccessSource::Domain
            },
            access_problem: None,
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
) -> Result<db::DomainWrite, crate::error::ApiError> {
    let (ports, compose) = target_ports(r);
    // Compose services' ports live in the compose file: any port.
    let ports = if compose { Vec::new() } else { ports };
    // A database's domain names its public port (TCP through the edge, no
    // HTTP routing): only the name is configurable.
    let database = if r.kind == "database" {
        Some(database_domain_target(state, r, id).await?)
    } else {
        None
    };
    let ports = match database {
        Some(port) => vec![port],
        None => ports,
    };
    let mut errors = req.config.normalize(&ports, compose);
    // Kubernetes mode renders no ServersTransport (decision n62).
    if req.config.upstream_insecure_skip_verify
        && crate::k8s::deploy::target(state, r.environment_id)
            .await?
            .is_some()
    {
        errors.push(field(
            "upstream_insecure_skip_verify",
            "unsupported_in_kubernetes",
            "Kubernetes checks HTTPS certificates. Use a certificate the cluster trusts for the app.",
        ));
    }
    if r.kind == "volume" {
        errors.push(field("", "not_routable", "volumes cannot have domains"));
    }
    if database.is_some() {
        errors.extend(database_domain_errors(&req));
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
                "Use up to 64 letters, numbers or these characters: . _ @ -",
            ));
            continue;
        }
        if users.contains(&u.username) {
            errors.push(field(
                &format!("basic_auth/{i}/username"),
                "duplicate",
                "Remove the duplicate entry.",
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
                        "Enter a password for the new user.",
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
        return Err(invalid(errors).into());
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
        upstream_scheme: c.upstream_scheme.as_str().to_owned(),
        upstream_insecure: c.upstream_insecure_skip_verify,
        access: req.access.map_or_else(
            || {
                existing.map_or_else(
                    || DomainAccess::Public.as_str().to_owned(),
                    |d| d.access.clone(),
                )
            },
            |a| a.as_str().to_owned(),
        ),
    })
}

/// What a domain write asks for about access, next to its row.
#[derive(Debug, Clone, Copy)]
pub struct AccessWrite<'a> {
    /// The domain being updated (`None`: a new one).
    pub existing: Option<&'a db::Domain>,
    /// The request's `access`.
    pub requested: Option<DomainAccess>,
    /// The request's `cloudflare_proxy`.
    pub proxy: Option<crate::cloudflare::dns::ProxyChoice>,
}

/// The access rules of domain `id` of `r` about to be written as `w`
/// (decision n94), in the write's transaction after [`check_conflicts`]
/// (which holds the host name's lock). `project_only`: the project's switch,
/// read with its row held (`kubeify_db::tailscale::share_project`) before
/// any other lock.
///
/// Every path of one host name has the same access, stored and effective.
/// Changing it on one path changes the others with it when the caller may
/// manage them (`may_manage`); their rows as they were are returned, for the
/// audit log and to sync their servers.
///
/// # Errors
///
/// `InvalidInput` on `access` (or `cloudflare_proxy`), or
/// `project_tailscale_only`; database errors.
pub async fn check_access(
    conn: &mut PgConnection,
    r: &Resource,
    id: Uuid,
    w: &mut db::DomainWrite,
    asked: AccessWrite<'_>,
    project_only: bool,
    may_manage: impl Fn(&Resource) -> bool,
) -> Result<Vec<(db::Domain, Resource)>, crate::error::ApiError> {
    let refuse =
        |code: &str, message: String| Err(invalid(vec![field("access", code, message)]).into());
    let siblings: Vec<db::Domain> = db::by_hostname(&mut *conn, &w.hostname)
        .await?
        .into_iter()
        .filter(|d| d.id != id)
        .collect();
    // Inside a Tailscale-only project the stored choice changes nothing
    // now: a new path takes its host name's.
    if asked.existing.is_none()
        && asked.requested.is_none()
        && project_only
        && let Some(s) = siblings.first()
    {
        w.access.clone_from(&s.access);
    }
    let private = project_only || w.access != "public";
    if private {
        private_rules(conn, r, asked.existing, w, asked.proxy, project_only).await?;
    }
    let renamed = asked.existing.is_none_or(|d| d.hostname != w.hostname);
    let mut others = Vec::new();
    for s in siblings {
        let target = kubeify_db::deploy::get_resource(&mut *conn, s.resource_id).await?;
        // Only the server a path runs on serves it to the tailnet: nothing
        // forwards a private name to another server.
        if private
            && let Some(t) = &target
            && t.deleted_at.is_none()
            && servers_differ(t.server_id, r.server_id)
        {
            return refuse(
                "tailscale_split_servers",
                format!(
                    "Apps on different servers share “{}” by path. A Tailscale-only domain needs all of them on one server.",
                    w.hostname
                ),
            );
        }
        if s.access == w.access && s.tailscale() == private {
            continue;
        }
        let follows = !renamed
            && asked.requested.is_some()
            && s.project_tailscale_only == project_only
            && target
                .as_ref()
                .is_some_and(|t| t.deleted_at.is_none() && may_manage(t));
        let Some(t) = target.filter(|_| follows) else {
            return refuse(
                "tailscale_mixed_access",
                format!(
                    "Another path of “{}” is {}. Every path of a domain needs the same access.",
                    w.hostname,
                    if s.tailscale() {
                        "Tailscale only"
                    } else {
                        "public"
                    }
                ),
            );
        };
        if private {
            private_rules(conn, &t, Some(&s), w, None, project_only).await?;
        }
        others.push((s, t));
    }
    if !others.is_empty() {
        kubeify_db::tailscale::set_access_of_name(conn, &w.hostname, id, &w.access).await?;
    }
    Ok(others)
}

fn servers_differ(a: Option<ServerId>, b: Option<ServerId>) -> bool {
    a.zip(b).is_some_and(|(a, b)| a != b)
}

/// What cannot be Tailscale only (decision n94).
async fn private_rules(
    conn: &mut PgConnection,
    r: &Resource,
    existing: Option<&db::Domain>,
    w: &db::DomainWrite,
    proxy: Option<crate::cloudflare::dns::ProxyChoice>,
    project_only: bool,
) -> Result<(), crate::error::ApiError> {
    let refuse = |f: &str, code: &str, message: String| {
        Err(crate::error::ApiError::from(invalid(vec![field(
            f, code, message,
        )])))
    };
    let by_project = if project_only {
        "This project is Tailscale only. "
    } else {
        ""
    };
    if r.kind == "database" {
        return refuse(
            "access",
            "tailscale_database",
            format!(
                "{by_project}A database domain points to its public port, so it can’t be Tailscale only."
            ),
        );
    }
    if kubeify_db::clusters::environment_cluster(&mut *conn, r.environment_id)
        .await?
        .is_some()
    {
        return refuse(
            "access",
            "tailscale_kubernetes",
            format!("{by_project}Kubernetes environments can’t serve Tailscale-only domains."),
        );
    }
    let settings = db::settings(&mut *conn).await?;
    if existing.is_some_and(|d| d.kind != "custom")
        && crate::routing::origin::sslip_name(&settings, &w.hostname)
    {
        return refuse(
            "access",
            "tailscale_instant_address",
            format!(
                "{by_project}Instant addresses ({}) always lead to the server’s public address. Set a domain for generated addresses, or add your own.",
                settings.sslip_suffix
            ),
        );
    }
    let mut origins = vec![w.hostname.as_str()];
    origins.extend(existing.map(|d| d.hostname.as_str()));
    for h in origins {
        if kubeify_db::custom_hostnames::origin_users(&mut *conn, r.id, h).await? {
            return refuse(
                "access",
                "tailscale_customer_domains",
                format!(
                    "Customer domains reach the app through “{h}”, so it has to stay public. Turn them off or move them to another address first."
                ),
            );
        }
    }
    // Cloudflare's proxy is on the internet, not on the tailnet. A stored
    // "On" of a domain in a Tailscale-only project just does not apply.
    let on = Some(crate::cloudflare::dns::ProxyChoice::On);
    let stored_on = !project_only
        && proxy.is_none()
        && match existing {
            Some(d) => {
                kubeify_db::cloudflare_dns::domain_proxied(&mut *conn, d.id).await? == Some(true)
            }
            None => false,
        };
    if proxy == on || stored_on {
        return refuse(
            "cloudflare_proxy",
            "tailscale_only",
            format!(
                "{by_project}Cloudflare can’t reach a Tailscale-only domain. Set Cloudflare to Automatic or Direct (DNS only)."
            ),
        );
    }
    Ok(())
}

/// Hashes basic-auth users for storage: `user:bcrypt` lines (sealed by the
/// caller) and the user names. Users without a password keep their line
/// from `old` (by user name). Problems are reported under `field`.
pub async fn hash_users(
    users: &[BasicAuthUser],
    old: &BTreeMap<String, String>,
    field_prefix: &str,
) -> Result<(Vec<String>, Zeroizing<String>, Vec<FieldError>), CoreError> {
    let mut names = Vec::new();
    let mut lines = Zeroizing::new(String::new());
    let mut errors = Vec::new();
    if users.len() > kubeify_core::routing::model::MAX_BASIC_AUTH_USERS {
        errors.push(field(field_prefix, "too_many", "at most 20 users"));
    }
    for (i, u) in users.iter().enumerate() {
        let at = |f: &str| format!("{field_prefix}/{i}/{f}");
        if !valid_basic_auth_user(&u.username) {
            errors.push(field(
                &at("username"),
                "username_invalid",
                "Use up to 64 letters, numbers or these characters: . _ @ -",
            ));
            continue;
        }
        if names.contains(&u.username) {
            errors.push(field(
                &at("username"),
                "duplicate",
                "Remove the duplicate entry.",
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
                    &at("password"),
                    "password_length",
                    "between 8 and 128 characters",
                ));
                continue;
            }
            None => match old.get(&u.username) {
                Some(l) => l.clone(),
                None => {
                    errors.push(field(
                        &at("password"),
                        "required",
                        "Enter a password for the new user.",
                    ));
                    continue;
                }
            },
        };
        names.push(u.username.clone());
        lines.push_str(&line);
        lines.push('\n');
    }
    Ok((names, lines, errors))
}

/// Fills the `middlewares` of domain views (one query).
///
/// # Errors
///
/// Database errors.
pub async fn with_middlewares<'e>(
    e: impl sqlx::PgExecutor<'e>,
    views: &mut [DomainView],
) -> Result<(), kubeify_db::DbError> {
    let ids: Vec<Uuid> = views.iter().map(|v| v.id).collect();
    for a in kubeify_db::middlewares::attached(e, &ids).await? {
        if let Some(v) = views.iter_mut().find(|v| v.id == a.domain_id) {
            v.middlewares.push(AttachedMiddleware {
                id: a.middleware_id,
                name: a.name,
                kind: a.kind,
            });
        }
    }
    Ok(())
}

/// Fills the Cloudflare part of domain views (n78): the proxy setting and
/// the managed records of each name.
///
/// # Errors
///
/// Database errors.
pub async fn with_cloudflare(
    conn: &mut PgConnection,
    views: &mut [DomainView],
) -> Result<(), kubeify_db::DbError> {
    use kubeify_db::cloudflare_dns as cf;
    let ids: Vec<Uuid> = views.iter().map(|v| v.id).collect();
    let prefs = cf::domains_proxied(&mut *conn, &ids).await?;
    let names = cf::names_for_domains(&mut *conn, &ids).await?;
    let (zones, origins) = if names.is_empty() {
        (Vec::new(), std::collections::BTreeSet::new())
    } else {
        (
            cf::list_zone_states(&mut *conn).await?,
            kubeify_db::custom_hostnames::origin_hostnames(&mut *conn)
                .await?
                .into_iter()
                .collect(),
        )
    };
    for v in views.iter_mut() {
        v.cloudflare_proxy = crate::cloudflare::dns::ProxyChoice::from_pref(
            prefs
                .iter()
                .find(|(id, _)| *id == v.id)
                .and_then(|(_, p)| *p),
        );
        v.cloudflare = names
            .iter()
            .filter(|n| n.domain_id == Some(v.id))
            .map(|n| crate::cloudflare::dns::name_view(n, &zones, origins.contains(&n.hostname)))
            .collect();
    }
    Ok(())
}

/// Checks an ordered middleware list for a domain of `org`: at most
/// [`kubeify_core::routing::middleware::MAX_PER_DOMAIN`], no duplicates,
/// every one the org's. A database's domain takes none (it routes no
/// HTTP).
///
/// # Errors
///
/// `InvalidInput` naming the offending entry; database errors.
pub async fn check_middleware_list(
    conn: &mut PgConnection,
    org: OrgId,
    is_database: bool,
    list: &[Uuid],
) -> Result<(), crate::error::ApiError> {
    use kubeify_core::routing::middleware::MAX_PER_DOMAIN;
    let mut errors = Vec::new();
    if is_database && !list.is_empty() {
        errors.push(field(
            "middlewares",
            "database_domain",
            "Database domains only point to a public port. You can’t add web access rules.",
        ));
    }
    if list.len() > MAX_PER_DOMAIN {
        errors.push(field(
            "middlewares",
            "too_many",
            format!("Use up to {MAX_PER_DOMAIN} access rules per domain."),
        ));
    }
    for (i, id) in list.iter().enumerate() {
        if list[..i].contains(id) {
            errors.push(field(
                &format!("middlewares/{i}"),
                "duplicate",
                "Remove the duplicate entry.",
            ));
            continue;
        }
        match kubeify_db::middlewares::get(&mut *conn, *id).await? {
            Some(m) if m.org_id == org => {}
            _ => errors.push(field(
                &format!("middlewares/{i}"),
                "not_found",
                "Choose an access rule from this organization.",
            )),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(invalid(errors).into())
    }
}

/// The public port a database's domain names, after checking that it may
/// have one: public (exposure on), without another domain (`id` is the
/// domain being written) and on a server (Docker mode; Kubernetes
/// environments publish databases through the cluster).
async fn database_domain_target(
    state: &AppState,
    r: &Resource,
    id: Uuid,
) -> Result<u16, crate::error::ApiError> {
    let conflict = |reason: &'static str, msg: String| {
        crate::auth::with_reason(CoreError::Conflict(msg), reason)
    };
    let settings = kubeify_db::ops::get_database(&state.pool, r.id.as_uuid()).await?;
    let engine = settings
        .as_ref()
        .and_then(|s| kubeify_core::ops::database::Engine::parse(&s.engine))
        .ok_or_else(|| CoreError::NotFound {
            kind: "database",
            id: r.id.to_string(),
        })?;
    // Checked again under the resource row lock when the domain is written
    // ([`lock_database_domain`]).
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    database_domain_rules(&mut conn, r, id).await?;
    drop(conn);
    if r.server_id.is_none()
        || crate::k8s::deploy::target(state, r.environment_id)
            .await?
            .is_some()
    {
        return Err(conflict(
            "database_domain_unsupported",
            "Databases in Kubernetes environments don’t support domains yet.".to_owned(),
        ));
    }
    Ok(engine.public_port())
}

/// The rules of a database's domain that depend on other writes: the
/// database is public (exposure on) and has no other domain (`id` is the
/// domain being written).
async fn database_domain_rules(
    conn: &mut PgConnection,
    r: &Resource,
    id: Uuid,
) -> Result<(), crate::error::ApiError> {
    let conflict = |reason: &'static str, msg: &str| {
        crate::auth::with_reason(CoreError::Conflict(msg.to_owned()), reason)
    };
    if !kubeify_db::ops::get_database(&mut *conn, r.id.as_uuid())
        .await?
        .is_some_and(|s| s.public)
    {
        return Err(conflict(
            "database_private",
            "A database domain points to its public port. Turn on public access first.",
        ));
    }
    if db::list_for_resource(&mut *conn, r.id)
        .await?
        .iter()
        .any(|d| d.id != id)
    {
        return Err(conflict(
            "database_domain_exists",
            "A database can have one domain. Change or remove the current one first.",
        ));
    }
    Ok(())
}

/// In the transaction that writes domain `id` of `r`: for a database, locks
/// its resource row (`SELECT … FOR UPDATE`) and checks its domain rules
/// again under the lock. Two concurrent writes of a domain for one database
/// (or a domain and an exposure change, which locks the same row) are
/// serialized, so a database never ends up with two domains, or one while
/// private. (A unique index cannot say this: the domains table does not
/// know which resources are databases.) Other resources: nothing.
pub async fn lock_database_domain(
    conn: &mut PgConnection,
    r: &Resource,
    id: Uuid,
) -> Result<(), crate::error::ApiError> {
    if r.kind != "database" {
        return Ok(());
    }
    kubeify_db::deploy::lock_resource(&mut *conn, r.id)
        .await?
        .filter(|l| l.deleted_at.is_none())
        .ok_or_else(|| CoreError::NotFound {
            kind: "resource",
            id: r.id.to_string(),
        })?;
    database_domain_rules(conn, r, id).await
}

/// What a database's domain may not set: it routes no HTTP (no paths,
/// headers, redirects, basic auth, rate limits or allowlists) and needs
/// one name its certificate can cover over HTTP-01 or DNS-01 (no
/// wildcard).
#[must_use]
pub fn database_domain_errors(req: &DomainRequest) -> Vec<FieldError> {
    let c = &req.config;
    let mut errors = Vec::new();
    let not_http = |f: &str| {
        field(
            f,
            "database_domain",
            "Database domains only point to a public port. You can’t set web traffic options.",
        )
    };
    if c.hostname.starts_with("*.") {
        errors.push(field(
            "hostname",
            "database_domain",
            "Enter one database domain without a wildcard.",
        ));
    }
    if c.path_prefix != "/" {
        errors.push(not_http("path_prefix"));
    }
    if c.strip_prefix {
        errors.push(not_http("strip_prefix"));
    }
    if c.component.as_deref().is_some_and(|s| !s.is_empty()) {
        errors.push(not_http("component"));
    }
    if c.www_redirect != kubeify_core::routing::WwwRedirect::None {
        errors.push(not_http("www_redirect"));
    }
    if !c.request_headers.is_empty() {
        errors.push(not_http("request_headers"));
    }
    if !c.response_headers.is_empty() {
        errors.push(not_http("response_headers"));
    }
    if !c.ip_allowlist.is_empty() {
        errors.push(not_http("ip_allowlist"));
    }
    if c.rate_limit.is_some() {
        errors.push(not_http("rate_limit"));
    }
    if !req.basic_auth.is_empty() {
        errors.push(not_http("basic_auth"));
    }
    if c.upstream_scheme != kubeify_core::routing::UpstreamScheme::Http
        || c.upstream_insecure_skip_verify
    {
        errors.push(not_http("upstream_scheme"));
    }
    if req.middlewares.as_ref().is_some_and(|m| !m.is_empty()) {
        errors.push(not_http("middlewares"));
    }
    errors
}

fn taken(what: &str) -> CoreError {
    CoreError::Conflict(format!("{what} is already in use. Choose another address."))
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

/// The names the instance keeps for itself: the panel domain (and the one
/// being prepared) and the host of `server.public_base_url`.
#[must_use]
pub fn instance_names<'a>(
    settings: &'a db::RoutingSettings,
    public_host: Option<&'a str>,
) -> Vec<&'a str> {
    settings
        .panel_domain
        .iter()
        .chain(settings.panel_domain_pending.iter())
        .map(String::as_str)
        .chain(public_host)
        .collect()
}

/// Whether `name` is one label under `base` (what `*.base` covers).
#[must_use]
pub fn one_label_under(name: &str, base: &str) -> bool {
    !name.starts_with("*.") && wildcard_covers(&format!("*.{base}"), name)
}

/// The shared instance-name check of an org-owned name (`name`, or a
/// wildcard `*.base`): domain create/update and an org's wildcard base
/// (its apex and its wildcard) all go through here. An org's wildcard must
/// not cover another org's names or the instance's (panel domain, the
/// public base URL's host, wildcard bases), and an org's name must not be
/// the instance's, a wildcard base itself, or sit under another org's
/// wildcard or a base where Kubeify generates names for others. Callers
/// hold the hostname locks of `name` and its covering wildcard. Ownership
/// of a name is not verified (see `docs/decisions.md`).
pub async fn check_ownership(
    conn: &mut PgConnection,
    org: OrgId,
    name: &str,
    settings: &db::RoutingSettings,
    public_host: Option<&str>,
) -> Result<(), CoreError> {
    ownership(conn, org, name, settings, public_host, false, false).await
}

/// [`check_ownership`] of an org's wildcard base `*.base` (generated names
/// one label under it). On an instance with a single organization the base
/// may cover the instance's own names (decision n63: `elitaxis.com` as the
/// base with the panel at `cloud.elitaxis.com`): generated names skip the
/// instance's names, and no other organization exists whose names or
/// certificates the rule protects. With several organizations the rule
/// stays.
///
/// # Errors
///
/// `Conflict` as [`check_ownership`]; database errors.
pub async fn check_org_base(
    conn: &mut PgConnection,
    org: OrgId,
    name: &str,
    settings: &db::RoutingSettings,
    public_host: Option<&str>,
) -> Result<(), CoreError> {
    let single = kubeify_db::tenancy::count_orgs(&mut *conn).await? <= 1;
    ownership(conn, org, name, settings, public_host, false, single).await
}

/// [`check_ownership`]; `routed_here`: the org itself routes `name` (a
/// certificate for it), so a name one label under the instance's wildcard
/// base — where the org's own generated names live — is allowed (DS 5 R3
/// #1). Every other rule applies.
async fn ownership(
    conn: &mut PgConnection,
    org: OrgId,
    name: &str,
    settings: &db::RoutingSettings,
    public_host: Option<&str>,
    routed_here: bool,
    may_cover_instance: bool,
) -> Result<(), CoreError> {
    let conflict = |msg: String| Err(CoreError::Conflict(msg));
    let reserved = instance_names(settings, public_host);
    let instance_base = settings.preview_base_domain.as_deref();
    if let Some(base) = name.strip_prefix("*.") {
        for p in &reserved {
            if wildcard_covers(name, p) && !may_cover_instance {
                return conflict(format!(
                    "“{name}” would include “{p}”, which this Kubeify uses for its dashboard or public address."
                ));
            }
        }
        if instance_base == Some(base) {
            return conflict(format!(
                "This Kubeify uses “{name}” for generated addresses. Choose another domain."
            ));
        }
        if db::other_org_with_base(&mut *conn, base, org)
            .await?
            .is_some()
        {
            return conflict(format!(
                "Another organization uses “{name}” for generated addresses."
            ));
        }
        if let Some(other) = db::other_org_name_under(&mut *conn, base, org).await? {
            return conflict(format!(
                "“{name}” would include another organization’s domain, “{other}”."
            ));
        }
        // A customer domain (n79) is routed by exact name, which outranks
        // a wildcard: another org's wildcard over it would silently not
        // apply there, so it is refused like another org's domain.
        if let Some(other) =
            kubeify_db::custom_hostnames::other_org_under(&mut *conn, base, org).await?
        {
            return conflict(format!(
                "“{name}” would include another organization’s customer domain, “{other}”."
            ));
        }
        return Ok(());
    }
    if reserved.contains(&name) {
        return conflict(format!(
            "This Kubeify already uses “{name}” for its dashboard or public address."
        ));
    }
    if instance_base == Some(name) {
        return conflict(format!(
            "This Kubeify uses “{name}” for generated addresses. Choose another domain."
        ));
    }
    if db::other_org_with_base(&mut *conn, name, org)
        .await?
        .is_some()
    {
        return conflict(format!(
            "Another organization uses “{name}” for generated addresses."
        ));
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
            "Another organization’s wildcard domain includes “{name}”."
        ));
    }
    let parent = &wildcard[2..];
    if instance_base == Some(parent) && !routed_here {
        return conflict(format!(
            "Choose a domain outside “{parent}”. This Kubeify generates addresses there, including “{name}”."
        ));
    }
    if db::other_org_with_base(&mut *conn, parent, org)
        .await?
        .is_some()
    {
        return conflict(format!(
            "Another organization generates addresses under a domain that includes “{name}”."
        ));
    }
    Ok(())
}

/// The names an org may order a certificate for (DS 5 #1): not a name
/// another organization routes (a domain or a redirect), and nothing
/// [`check_ownership`] refuses (the instance's names and bases, names
/// under another org's wildcard or base). The shared HTTP-01 responder
/// answers for any name, so without this an org could get certificates
/// issued for others' exact name sets and use up the CA's duplicate limit
/// for them. Names nobody routes stay allowed (ownership is not verified,
/// see `docs/decisions.md`). A name the org routes itself passes the
/// rule against names under the instance's wildcard base (its generated
/// names live there; the routing layer checked them). Takes the hostname
/// locks of every name and its covering wildcard, as one sorted set, and
/// reads the routing settings (panel domain, bases) only then, so a
/// concurrent settings write is either seen or waits (DS 5 R3 #2).
///
/// # Errors
///
/// `Conflict` naming the refused name; database errors.
pub async fn check_certificate_names(
    conn: &mut PgConnection,
    org: OrgId,
    names: &[String],
    public_host: Option<&str>,
) -> Result<(), CoreError> {
    let mut locks: Vec<String> = names
        .iter()
        .flat_map(|n| std::iter::once(n.clone()).chain(covering_wildcard(n)))
        .collect();
    locks.sort_unstable();
    locks.dedup();
    for n in &locks {
        db::lock_hostname(conn, n).await?;
    }
    let settings = db::settings(&mut *conn).await?;
    for name in names {
        let routed = db::by_hostname(&mut *conn, name).await?;
        let aliased = db::alias_owners(&mut *conn, name).await?;
        if routed.iter().chain(aliased.iter()).any(|d| d.org_id != org) {
            return Err(CoreError::Conflict(format!(
                "Only the organization handling traffic for “{name}” can request its certificate."
            )));
        }
        let routed_here = !routed.is_empty() || !aliased.is_empty();
        ownership(conn, org, name, &settings, public_host, routed_here, false)
            .await
            .map_err(|e| match e {
                CoreError::Conflict(m) => CoreError::Conflict(format!(
                    "Kubeify couldn’t get a certificate for “{name}”. Details: {m}"
                )),
                other => other,
            })?;
    }
    Ok(())
}

/// The instance-name check of a name the instance takes for itself (panel
/// domain, pending panel domain, wildcard base): refused when an org
/// already owns it or would serve it (an org's domain with that name or
/// that redirects it, an org wildcard covering it, an org's wildcard base
/// equal to it or one label above it). Locks `name` and its covering
/// wildcard (the same locks domain writes take) for the transaction.
pub async fn check_instance_name(conn: &mut PgConnection, name: &str) -> Result<(), CoreError> {
    let wildcard = covering_wildcard(name);
    let mut locks: Vec<&str> = std::iter::once(name).chain(wildcard.as_deref()).collect();
    locks.sort_unstable();
    for n in locks {
        db::lock_hostname(conn, n).await?;
    }
    let conflict = |msg: String| Err(CoreError::Conflict(msg));
    if !db::by_hostname(&mut *conn, name).await?.is_empty()
        || !db::alias_owners(&mut *conn, name).await?.is_empty()
    {
        return conflict(format!(
            "An app uses “{name}”. Remove the domain from that app first."
        ));
    }
    // A customer domain (n79) of an org's app has that exact name (Sol
    // L5): it would keep being routed to the app.
    if kubeify_db::custom_hostnames::by_hostname(&mut *conn, name)
        .await?
        .is_some()
    {
        return conflict(format!(
            "An app uses “{name}” as a customer domain. Remove it there first."
        ));
    }
    if let Some(w) = &wildcard {
        if !db::by_hostname(&mut *conn, w).await?.is_empty() {
            return conflict(format!(
                "“{name}” falls under another organization’s wildcard domain “{w}”. That organization would receive the traffic."
            ));
        }
        // One label under an org's base: fine on a single-org instance
        // (n63, generated names skip the instance's names).
        if db::any_org_with_base(&mut *conn, &w[2..]).await?
            && kubeify_db::tenancy::count_orgs(&mut *conn).await? > 1
        {
            return conflict(format!(
                "An organization generates addresses under “{}”, including “{name}”.",
                &w[2..]
            ));
        }
    }
    if db::any_org_with_base(&mut *conn, name).await? {
        return conflict(format!(
            "An organization uses “{name}” for generated addresses."
        ));
    }
    Ok(())
}

/// The instance-name check of a new wildcard base for generated names
/// (`base`, generated names one label under it): refused when an org owns
/// the apex (a domain or a redirect), has the wildcard `*.base` (it would
/// serve every generated name before it exists) or uses `base` as its own
/// wildcard base. Returns warnings: organizations' custom names already one
/// label under `base` keep working (exact names win; generated names avoid
/// them). Locks `base` and `*.base` for the transaction.
pub async fn check_instance_base(
    conn: &mut PgConnection,
    base: &str,
) -> Result<Vec<String>, CoreError> {
    let wildcard = format!("*.{base}");
    let mut locks = [base, wildcard.as_str()];
    locks.sort_unstable();
    for n in locks {
        db::lock_hostname(conn, n).await?;
    }
    let conflict = |msg: String| Err(CoreError::Conflict(msg));
    if !db::by_hostname(&mut *conn, base).await?.is_empty()
        || !db::alias_owners(&mut *conn, base).await?.is_empty()
    {
        return conflict(format!(
            "An organization uses “{base}”. Choose an unused domain."
        ));
    }
    if !db::by_hostname(&mut *conn, &wildcard).await?.is_empty() {
        return conflict(format!(
            "An organization’s wildcard domain “{wildcard}” would receive traffic for the generated addresses."
        ));
    }
    if db::any_org_with_base(&mut *conn, base).await? {
        return conflict(format!(
            "An organization uses “{base}” for generated addresses."
        ));
    }
    if kubeify_db::custom_hostnames::by_hostname(&mut *conn, base)
        .await?
        .is_some()
    {
        return conflict(format!(
            "An app uses “{base}” as a customer domain. Choose an unused domain."
        ));
    }
    let mut taken = db::names_under(&mut *conn, base, 21).await?;
    // Customer domains (n79) one label under the base are exact names too
    // (Sol L5): they keep working; generated names avoid them.
    if let Some(c) = kubeify_db::custom_hostnames::any_org_under(&mut *conn, base).await? {
        taken.push(c);
    }
    if taken.is_empty() {
        return Ok(Vec::new());
    }
    let more = if taken.len() > 20 { ", …" } else { "" };
    let shown: Vec<&str> = taken.iter().take(20).map(String::as_str).collect();
    Ok(vec![format!(
        "Organizations already use addresses under {base}: {}{more}. These keep working and take priority over generated addresses.",
        shown.join(", ")
    )])
}

/// Refuses removing (or renaming, or moving off `/`) a domain that
/// customer domains use as their origin (decision n79): Cloudflare sends
/// them to it. `after`: the domain's new host name and path, None when it
/// is deleted.
pub async fn check_origin_kept(
    conn: &mut PgConnection,
    d: &db::Domain,
    after: Option<(&str, &str)>,
) -> Result<(), CoreError> {
    if after.is_some_and(|(h, p)| h == d.hostname && p == d.path_prefix) || d.path_prefix != "/" {
        return Ok(());
    }
    if kubeify_db::custom_hostnames::origin_users(&mut *conn, d.resource_id, &d.hostname).await? {
        return Err(CoreError::Conflict(format!(
            "Customer domains point to “{}”. Turn them off or move them to another address first.",
            d.hostname
        )));
    }
    Ok(())
}

/// Customer domains (n79) need their origin proxied by Cloudflare: its
/// proxy cannot be switched off (`cloudflare_proxy: off`) while they use it.
pub async fn check_origin_proxy(
    conn: &mut PgConnection,
    d: &db::Domain,
    proxy: Option<crate::cloudflare::dns::ProxyChoice>,
) -> Result<(), CoreError> {
    if proxy == Some(crate::cloudflare::dns::ProxyChoice::Off)
        && kubeify_db::custom_hostnames::origin_users(&mut *conn, d.resource_id, &d.hostname)
            .await?
    {
        return Err(CoreError::Conflict(format!(
            "Customer domains point to “{}” through Cloudflare. Turn them off or move them to another address before switching to direct traffic.",
            d.hostname
        )));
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
    public_host: Option<&str>,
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
        check_ownership(conn, org, n, &settings, public_host).await?;
        // A customer domain (n79) is never also a domain.
        if kubeify_db::custom_hostnames::by_hostname(&mut *conn, n)
            .await?
            .is_some()
        {
            return Err(CoreError::Conflict(format!(
                "An app already uses “{n}” as a customer domain through Cloudflare for SaaS. It can’t also be a regular domain."
            )));
        }
    }
    if names.iter().any(|n| {
        settings.panel_domain.as_deref() == Some(*n)
            || settings.panel_domain_pending.as_deref() == Some(*n)
    }) {
        return Err(CoreError::Conflict(
            "This Kubeify uses that address for the dashboard.".into(),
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
