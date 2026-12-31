//! Domains and projects behind Tailscale (decision n94).
//!
//! A domain is Tailscale only by its own choice (`domains.access`) or its
//! project's (`projects.tailscale_only`). Its route travels in the routing
//! document's own section ([`TailscaleIngress`]) to agents that announce
//! [`TAILSCALE_INGRESS_CAPABILITY`]; every other reader of domains leaves it
//! out. When its server cannot serve it (no Tailscale, an old agent) it is
//! reachable by nobody, and [`problem`] says why: it never becomes public.
//!
//! While a project is Tailscale only, nothing in it may be opened to the
//! internet another way. Every write that could do that calls
//! [`guard_spec`], [`guard_config`] or [`guard`] in its transaction, which
//! hold the project's row; turning the switch on ([`switch`]) locks that row
//! and refuses while anything is open. So whichever commits first is seen by
//! the other.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use kubeify_core::deploy::exposure::ComposeReach;
use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_core::routing::model::{TAILNET_RANGES, TAILSCALE_INGRESS_CAPABILITY, parse_cidr};
use kubeify_core::{EnvironmentId, Error as CoreError, ProjectId, ResourceId, ServerId};
use kubeify_db::tailscale as db;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::routing::domains::DomainView;
use crate::state::AppState;

/// The feature of control planes that know Tailscale-only domains,
/// announced with their heartbeat.
pub const CONTROL_PLANE_FEATURE: &str = "tailscale_access";

/// `reason` of a refusal because the project is Tailscale only.
pub const PROJECT_ONLY: &str = "project_tailscale_only";

// ------------------------------------------------------------------ views

/// Whether a server can answer Tailscale-only domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TailscaleState {
    /// The `tailscale` command is missing.
    NotInstalled,
    /// Installed, but the server is not connected to a tailnet.
    LoggedOut,
    /// Older than 1.92, which cannot say who is connecting.
    TooOld,
    /// Something else uses the tailnet address's port 80 or 443, or Funnel
    /// is on for them.
    Conflict,
    /// Tailscale-only domains work here.
    Ready,
    /// The server has not said yet (its agent is too old or was never
    /// connected since).
    Unknown,
}

impl TailscaleState {
    fn parse(s: &str) -> Self {
        match s {
            "not_installed" => Self::NotInstalled,
            "logged_out" => Self::LoggedOut,
            "too_old" => Self::TooOld,
            "conflict" => Self::Conflict,
            "ready" => Self::Ready,
            _ => Self::Unknown,
        }
    }
}

/// Tailscale on a server.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ServerTailscale)]
pub struct ServerTailscaleView {
    /// Whether it can answer Tailscale-only domains.
    pub state: TailscaleState,
    /// Installed version (null: none, or unknown).
    pub version: Option<String>,
    /// The server's tailnet addresses (IPv4 first).
    pub addresses: Vec<String>,
    /// Its MagicDNS name.
    pub dns_name: Option<String>,
    /// What is wrong and what to do, in plain words (null when ready).
    pub message: Option<String>,
}

impl From<Option<&db::ServerTailscale>> for ServerTailscaleView {
    fn from(s: Option<&db::ServerTailscale>) -> Self {
        let text = |t: &str| (!t.is_empty()).then(|| t.to_owned());
        match s {
            Some(s) => Self {
                state: TailscaleState::parse(&s.state),
                version: text(&s.version),
                addresses: s.addresses.clone(),
                dns_name: text(&s.dns_name),
                message: text(&s.message),
            },
            None => Self {
                state: TailscaleState::Unknown,
                version: None,
                addresses: Vec::new(),
                dns_name: None,
                message: None,
            },
        }
    }
}

/// Tailscale on the server a resource runs on: what a Tailscale-only domain
/// of it points at.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = DomainTailscale)]
pub struct DomainTailscaleView {
    /// Whether the server can answer Tailscale-only domains.
    pub state: TailscaleState,
    /// The server's tailnet addresses (IPv4 first): the DNS records of a
    /// Tailscale-only domain.
    pub addresses: Vec<String>,
    /// Its MagicDNS name.
    pub dns_name: Option<String>,
    /// What is wrong and what to do, in plain words (null when ready).
    pub message: Option<String>,
}

impl From<ServerTailscaleView> for DomainTailscaleView {
    fn from(s: ServerTailscaleView) -> Self {
        Self {
            state: s.state,
            addresses: s.addresses,
            dns_name: s.dns_name,
            message: s.message,
        }
    }
}

/// What is wrong with a Tailscale-only domain now: it may still be public
/// (`not_applied`), or nobody can reach it (every other code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = DomainAccessProblem)]
pub struct AccessProblem {
    /// `not_applied`: a server has not confirmed yet that it stopped
    /// answering the name on the internet, so the name may still be public.
    /// It comes before every other: `tailscale_not_installed`,
    /// `tailscale_logged_out`, `tailscale_too_old`, `tailscale_conflict`,
    /// `agent_too_old` or `server_unknown`.
    pub code: String,
    /// What to do, in plain words.
    pub message: String,
}

/// What keeps a Tailscale-only domain on `server` from being reached, if
/// anything. `capable`: the server's agent knows Tailscale-only routes.
#[must_use]
pub fn problem(
    server: Option<ServerId>,
    capable: bool,
    status: Option<&db::ServerTailscale>,
) -> Option<AccessProblem> {
    let p = |code: &str, message: &str| {
        Some(AccessProblem {
            code: code.to_owned(),
            message: message.to_owned(),
        })
    };
    if server.is_none() {
        return p(
            "server_unknown",
            "Kubeify hasn’t chosen a server for this app yet. Deploy it first.",
        );
    }
    if !capable {
        return p(
            "agent_too_old",
            "The Kubeify agent on this server is too old for Tailscale-only domains. Update it. Until then, nobody can reach this domain.",
        );
    }
    let Some(s) = status else {
        return p(
            "server_unknown",
            "Kubeify doesn’t know yet whether Tailscale works on this server. Check that the server is online.",
        );
    };
    let told = |fallback: &str| {
        if s.message.is_empty() {
            fallback.to_owned()
        } else {
            s.message.clone()
        }
    };
    match TailscaleState::parse(&s.state) {
        TailscaleState::Ready => None,
        TailscaleState::NotInstalled => p(
            "tailscale_not_installed",
            &told("Install Tailscale on this server, then run `tailscale up`."),
        ),
        TailscaleState::LoggedOut => p(
            "tailscale_logged_out",
            &told("Connect this server to your tailnet with `tailscale up`."),
        ),
        TailscaleState::TooOld => p(
            "tailscale_too_old",
            &told("Update Tailscale on this server to 1.92 or newer."),
        ),
        TailscaleState::Conflict => p(
            "tailscale_conflict",
            &told("Something else uses `tailscale serve` on port 80 or 443 of this server."),
        ),
        TailscaleState::Unknown => p(
            "server_unknown",
            "Kubeify doesn’t know yet whether Tailscale works on this server.",
        ),
    }
}

/// What a server's agent last said about Tailscale.
pub async fn status(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<Option<db::ServerTailscale>, kubeify_db::DbError> {
    Ok(db::statuses(&mut *conn, Some(&[server])).await?.pop())
}

/// Tailscale on the server a resource is placed on (`None`: not placed).
pub async fn of_server(
    conn: &mut PgConnection,
    server: Option<ServerId>,
) -> Result<DomainTailscaleView, kubeify_db::DbError> {
    let row = match server {
        Some(s) => status(conn, s).await?,
        None => None,
    };
    Ok(ServerTailscaleView::from(row.as_ref()).into())
}

/// The problem of a name that `servers` may still answer on the internet.
fn not_applied(servers: &[&str]) -> AccessProblem {
    let (verb, them) = if servers.len() == 1 {
        ("hasn’t", "it’s")
    } else {
        ("haven’t", "they’re")
    };
    AccessProblem {
        code: "not_applied".to_owned(),
        message: format!(
            "{} {verb} confirmed the change yet, so this name may still be open to the internet. If this doesn’t go away within a minute, check that {them} online.",
            servers.join(", ")
        ),
    }
}

/// Fills in what is wrong with Tailscale-only domains now: that they may
/// still be public, else why nobody can reach them.
///
/// # Errors
///
/// Database errors.
pub async fn with_problems(
    conn: &mut PgConnection,
    views: &mut [DomainView],
) -> Result<(), kubeify_db::DbError> {
    let private =
        |v: &DomainView| v.effective_access == kubeify_core::routing::DomainAccess::Tailscale;
    let ids: Vec<ResourceId> = views
        .iter()
        .filter(|v| private(v))
        .map(|v| ResourceId::from_uuid(v.resource_id))
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let servers: BTreeMap<Uuid, Option<ServerId>> =
        kubeify_db::deploy::get_resources(&mut *conn, &ids)
            .await?
            .into_iter()
            .map(|r| (r.id.as_uuid(), r.server_id))
            .collect();
    let capable =
        kubeify_db::servers::with_capability(&mut *conn, TAILSCALE_INGRESS_CAPABILITY).await?;
    let placed: Vec<ServerId> = servers.values().copied().flatten().collect();
    let statuses = db::statuses(&mut *conn, Some(&placed)).await?;
    let names = |v: &DomainView| -> Vec<String> {
        std::iter::once(v.hostname.clone())
            .chain(v.www_alias.clone())
            .collect()
    };
    let asked: Vec<String> = views
        .iter()
        .filter(|v| private(v))
        .flat_map(names)
        .collect();
    let public = db::maybe_public(&mut *conn, &asked).await?;
    for v in views.iter_mut().filter(|v| private(v)) {
        let own = names(v);
        let mut on: Vec<&str> = public
            .iter()
            .filter(|(n, _)| own.contains(n))
            .map(|(_, s)| s.as_str())
            .collect();
        if !on.is_empty() {
            on.sort_unstable();
            on.dedup();
            v.access_problem = Some(not_applied(&on));
            continue;
        }
        let server = servers.get(&v.resource_id).copied().flatten();
        v.access_problem = problem(
            server,
            server.is_some_and(|s| capable.contains(&s)),
            statuses.iter().find(|s| Some(s.server_id) == server),
        );
    }
    Ok(())
}

/// A server's tailnet addresses: what the DNS records of its Tailscale-only
/// domains name (empty: Tailscale is not connected there, or unknown).
pub async fn addresses(
    state: &AppState,
    server: ServerId,
) -> Result<Vec<IpAddr>, kubeify_db::DbError> {
    Ok(db::statuses(&state.pool, Some(&[server]))
        .await?
        .pop()
        .map(|s| s.addresses.iter().filter_map(|a| a.parse().ok()).collect())
        .unwrap_or_default())
}

/// The client addresses a Tailscale-only route answers: the ranges
/// Tailscale gives its devices, plus `agent.mesh.tailscale_prefixes`
/// (Headscale with its own prefixes).
#[must_use]
pub fn clients(state: &AppState) -> Vec<String> {
    let configured: Vec<String> = state
        .agents
        .as_ref()
        .map(|a| {
            a.config()
                .mesh
                .tailscale_prefixes
                .iter()
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    TAILNET_RANGES
        .iter()
        .map(|r| (*r).to_owned())
        .chain(configured)
        .filter_map(|c| parse_cidr(&c))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn needs_upgrade(message: String) -> ApiError {
    crate::auth::with_reason(CoreError::Conflict(message), "tailscale_needs_upgrade")
}

/// Refuses making anything Tailscale only while a control plane that does
/// not know it could still publish it (`409 tailscale_needs_upgrade`): a
/// recent instance without the feature, and any main server (offline ones
/// included: it would come back on its old release) or recent instance that
/// is not on this release ([`contract_blockers`]).
///
/// [`contract_blockers`]: crate::selfupdate::run::contract_blockers
///
/// # Errors
///
/// The refusal, or a database error.
pub async fn check_control_planes(state: &AppState) -> Result<(), ApiError> {
    let since = time::OffsetDateTime::now_utc()
        - time::Duration::try_from(crate::selfupdate::run::CONTRACT_INSTANCE_GRACE)
            .unwrap_or(time::Duration::HOUR);
    let mut old: Vec<String> =
        kubeify_db::servers::live_instances_without(&state.pool, since, CONTROL_PLANE_FEATURE)
            .await?
            .iter()
            .map(|(h, v)| format!("Kubeify on {h} runs version {v}"))
            .collect();
    old.extend(crate::selfupdate::run::contract_blockers(
        &crate::selfupdate::run::contract_instances(&state.pool).await?,
        // Without those declared gone for good.
        &kubeify_db::servers::list_servers(&state.pool, false).await?,
        &[],
        &crate::selfupdate::current_version().to_string(),
    ));
    let mut seen = BTreeSet::new();
    old.retain(|o| seen.insert(o.clone()));
    if old.is_empty() {
        return Ok(());
    }
    Err(needs_upgrade(format!(
        "Every main Kubeify server must run this version before you make something Tailscale only: an older one would open it to the internet. {}. Update it. If a main server is gone for good, mark it as gone in its settings (Servers).",
        old.join(". ")
    )))
}

/// Refuses the same while the control plane is being updated or rolled back
/// (`409 tailscale_needs_upgrade`), and keeps one from starting until this
/// transaction ends. So nothing is Tailscale only when a failed update
/// returns to a release that does not know it.
///
/// # Errors
///
/// The refusal, or a database error.
pub async fn check_no_replacement(conn: &mut PgConnection) -> Result<(), ApiError> {
    if crate::selfupdate::admin::replacing(conn).await? {
        return Err(needs_upgrade(
            "Kubeify is being updated or rolled back. Wait for that to finish before you make something Tailscale only.".to_owned(),
        ));
    }
    Ok(())
}

/// What is Tailscale only and has to change before the control plane goes
/// back to a release that would open it to the internet. `None`: nothing.
///
/// # Errors
///
/// Database errors.
pub async fn blocks_rollback(
    conn: &mut PgConnection,
) -> Result<Option<String>, kubeify_db::DbError> {
    let (projects, domains) = db::private_things(conn).await?;
    let named = |what: &str, all: &[String]| {
        let shown: Vec<&str> = all.iter().take(5).map(String::as_str).collect();
        let more = all.len().saturating_sub(shown.len());
        let rest = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        (!all.is_empty()).then(|| format!("{what} {}{rest}", shown.join(", ")))
    };
    let parts: Vec<String> = named("the projects", &projects)
        .into_iter()
        .chain(named("the domains", &domains))
        .collect();
    Ok((!parts.is_empty()).then(|| {
        format!(
            "doesn’t know Tailscale-only domains and would open them to the internet. First turn off Tailscale only for {}, or delete those domains.",
            parts.join(" and ")
        )
    }))
}

/// Why the control plane cannot go back to `version` now, if it cannot
/// because of Tailscale-only domains.
///
/// # Errors
///
/// Database errors.
pub async fn refuses_rollback(
    conn: &mut PgConnection,
    version: &str,
) -> Result<Option<String>, kubeify_db::DbError> {
    if kubeify_db::servers::releases_with(&mut *conn, CONTROL_PLANE_FEATURE)
        .await?
        .iter()
        .any(|v| v == version)
    {
        return Ok(None);
    }
    Ok(blocks_rollback(conn)
        .await?
        .map(|why| format!("Version {version} {why}")))
}

// ---------------------------------------------------------------- project

/// What opens a resource to the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpeningKind {
    /// A published host port.
    Port,
    /// The host's network.
    HostNetwork,
    /// A public database.
    Database,
    /// Customer domains (Cloudflare for SaaS).
    CustomerDomain,
    /// Domains served by a Kubernetes cluster.
    Kubernetes,
}

/// One thing in the way of making a project Tailscale only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Blocker {
    /// Resource.
    pub resource_id: Uuid,
    /// Its name.
    pub resource_name: String,
    /// What it is.
    pub kind: OpeningKind,
    /// In plain words.
    pub detail: String,
}

fn list(items: &[String]) -> String {
    items.join(", ")
}

/// How a spec (and, for a stack, what its services ask for) opens a
/// resource to the internet.
fn spec_openings(spec: &ResourceSpec, stack: Option<&ComposeReach>) -> Vec<(OpeningKind, String)> {
    let mut out = Vec::new();
    if spec.host_network {
        out.push((
            OpeningKind::HostNetwork,
            "It uses the server’s network directly.".to_owned(),
        ));
    }
    let ports: Vec<String> = spec
        .published()
        .iter()
        .map(|(port, proto, host)| match host {
            Some(h) => format!("{h}/{proto}"),
            None => format!("{port}/{proto}"),
        })
        .collect();
    if !ports.is_empty() {
        out.push((
            OpeningKind::Port,
            format!("It publishes port {} on the server.", list(&ports)),
        ));
    }
    if let Some(c) = stack {
        if !c.host_network.is_empty() {
            out.push((
                OpeningKind::HostNetwork,
                format!(
                    "Compose service {} uses the server’s network directly.",
                    list(&c.host_network)
                ),
            ));
        }
        if !c.published_services.is_empty() {
            out.push((
                OpeningKind::Port,
                format!(
                    "Compose service {} publishes a port on the server.",
                    list(&c.published_services)
                ),
            ));
        }
    }
    out
}

/// [`spec_openings`] of a stored spec: an inline compose file is read as it
/// is written (a repository's file is checked when a deploy has read it).
fn stored_openings(spec: &ResourceSpec) -> Vec<(OpeningKind, String)> {
    let stack = match &spec.source {
        Some(Source::Compose(c)) => c.inline.as_deref().map(ComposeReach::from_compose_text),
        _ => None,
    };
    spec_openings(spec, stack.as_ref())
}

/// [`spec_openings`] of a release's or deployment's configuration.
fn config_openings(config: &Value) -> Vec<(OpeningKind, String)> {
    let stack = ComposeReach::from_release_config(config);
    let spec = crate::deploy::snapshot::spec_of(config).unwrap_or_default();
    if stack.is_some() {
        spec_openings(&spec, stack.as_ref())
    } else {
        stored_openings(&spec)
    }
}

/// Why something that should be closed still runs, and what ends that.
fn still_running(o: &db::Opening) -> String {
    let on = o.server.as_deref().unwrap_or("its cluster");
    if o.deleted {
        if o.offline {
            return format!(
                "It was deleted, but {on} is offline, so its containers may still run there. Kubeify removes them when {on} is back. If it’s gone for good, remove it from Kubeify (mark a main server as gone)."
            );
        }
        return match &o.teardown_error {
            Some(e) => {
                let e: String = e.chars().take(200).collect();
                format!(
                    "It was deleted, but removing its containers from {on} failed. Kubeify tries again within an hour.{}",
                    if e.is_empty() {
                        String::new()
                    } else {
                        format!(" Details: {e}")
                    }
                )
            }
            None => format!("It was deleted, and its containers are being removed from {on}."),
        };
    }
    match (o.stopping, o.offline) {
        (true, true) => format!(
            "It’s still running: {on} is offline, so it couldn’t be stopped. Stop it again when {on} is back online."
        ),
        (true, false) => "It’s still running: the stop hasn’t finished, or it failed (its Deployments tab says which). Stop it again if nothing is under way.".to_owned(),
        (false, true) => {
            format!("Its running version still does. Deploy it again when {on} is back online.")
        }
        (false, false) => "Its running version still does. Deploy it again.".to_owned(),
    }
}

/// What in a resource keeps its project from being Tailscale only.
fn blockers_of(o: &db::Opening) -> Vec<Blocker> {
    let mut out: Vec<Blocker> = Vec::new();
    let mut add = |kind: OpeningKind, detail: String| {
        if !out.iter().any(|b| b.kind == kind) {
            out.push(Blocker {
                resource_id: o.resource_id.as_uuid(),
                resource_name: o.name.clone(),
                kind,
                detail,
            });
        }
    };
    if o.public_database && !o.deleted {
        add(
            OpeningKind::Database,
            "The database is open to the internet. Turn off public access.".to_owned(),
        );
    }
    let spec: ResourceSpec = serde_json::from_value(o.spec.clone()).unwrap_or_default();
    let database = o.kind == "database";
    // A public database publishes its port: one entry says it.
    let port = |k: OpeningKind| !(o.public_database && !o.deleted && k == OpeningKind::Port);
    if !o.deleted {
        for (kind, detail) in stored_openings(&spec) {
            if port(kind) {
                add(kind, detail);
            }
        }
    }
    let running = still_running(o);
    for (config, what) in [
        (&o.running, running.as_str()),
        (&o.inflight, "A deploy in progress does."),
    ] {
        for (kind, detail) in config.as_ref().map(config_openings).unwrap_or_default() {
            if !port(kind) {
                continue;
            }
            if database && kind == OpeningKind::Port {
                add(
                    OpeningKind::Database,
                    format!("The database is still open to the internet. {what}"),
                );
            } else {
                add(kind, format!("{detail} {what}"));
            }
        }
    }
    if o.customer_domains && !o.deleted {
        add(
            OpeningKind::CustomerDomain,
            "Customer domains are on, or a server still answers them. Turn them off, and try again in a minute if they already are.".to_owned(),
        );
    }
    if o.kubernetes && o.domains > 0 && !o.public_database && !o.deleted {
        add(
            OpeningKind::Kubernetes,
            "Its domains are served by a Kubernetes cluster, which can’t serve Tailscale-only domains.".to_owned(),
        );
    }
    out
}

/// Turns a project's switch in the caller's transaction, holding the
/// project's row from here on. Turning it on is refused with
/// `project_has_public_access` and the `blockers` while anything in the
/// project is open to the internet; either way every row of one host name
/// must keep the same access (`project_shared_names`).
///
/// # Errors
///
/// The refusals; database errors.
pub async fn switch(conn: &mut PgConnection, project: ProjectId, on: bool) -> Result<(), ApiError> {
    if db::lock_project(&mut *conn, project).await?.is_none() {
        return Err(CoreError::NotFound {
            kind: "project",
            id: project.to_string(),
        }
        .into());
    }
    if on {
        let blockers: Vec<Blocker> = db::openings(&mut *conn, project, None, None)
            .await?
            .iter()
            .flat_map(blockers_of)
            .collect();
        if !blockers.is_empty() {
            let mut names: Vec<String> = blockers.iter().map(|b| b.resource_name.clone()).collect();
            names.dedup();
            return Err(crate::auth::with_reason(
                CoreError::Conflict(format!(
                    "Parts of this project are open to the internet another way: {}. Close them first.",
                    list(&names)
                )),
                "project_has_public_access",
            )
            .with_extension("blockers", json!(blockers)));
        }
    }
    // The same locks as a domain write in another project, so neither
    // misses the other's row.
    let own = db::project_names(&mut *conn, project).await?;
    for (name, _) in &own {
        kubeify_db::routing::lock_hostname(conn, name).await?;
    }
    let mut mixed: Vec<String> = Vec::new();
    for (name, tailscale) in db::shared_names(&mut *conn, project).await? {
        let after = on || own.iter().any(|(n, a)| *n == name && a != "public");
        if tailscale != after && !mixed.contains(&name) {
            mixed.push(name);
        }
    }
    if !mixed.is_empty() {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "Another project uses paths of the same domain, and every path of a domain needs the same access: {}. Change it there first.",
                list(&mixed)
            )),
            "project_shared_names",
        )
        .with_extension("hostnames", json!(mixed)));
    }
    db::set_project(conn, project, on).await?;
    Ok(())
}

fn refused(kind: OpeningKind, detail: &str) -> ApiError {
    crate::auth::with_reason(
        CoreError::Conflict(format!(
            "This project is Tailscale only, so nothing in it can be open to the internet. {detail}"
        )),
        PROJECT_ONLY,
    )
    .with_extension("kind", json!(kind))
}

/// Refuses opening something of `kind` in a Tailscale-only project
/// (`409 project_tailscale_only`). Holds the project's row for the rest of
/// the transaction, so the switch cannot turn on in between.
///
/// # Errors
///
/// The refusal; database errors.
pub async fn guard(
    conn: &mut PgConnection,
    project: ProjectId,
    kind: OpeningKind,
    detail: &str,
) -> Result<(), ApiError> {
    if db::share_project(conn, project).await? {
        return Err(refused(kind, detail));
    }
    Ok(())
}

/// [`guard`] for a resource's spec about to be stored.
///
/// # Errors
///
/// The refusal; database errors.
pub async fn guard_spec(
    conn: &mut PgConnection,
    project: ProjectId,
    spec: &ResourceSpec,
) -> Result<(), ApiError> {
    match stored_openings(spec).first() {
        Some((kind, detail)) => guard(conn, project, *kind, detail).await,
        // Still held: the row's lock orders this write against the switch.
        None => {
            db::share_project(conn, project).await?;
            Ok(())
        }
    }
}

/// [`guard`] for the configuration of a deployment about to run (a new
/// release, or an older one that still published something).
///
/// # Errors
///
/// The refusal; database errors.
pub async fn guard_config(
    conn: &mut PgConnection,
    project: ProjectId,
    config: &Value,
) -> Result<(), ApiError> {
    let first = config_openings(config).into_iter().next();
    if db::share_project(conn, project).await?
        && let Some((kind, detail)) = first
    {
        return Err(refused(kind, &detail));
    }
    Ok(())
}

/// Why the deploy job must not start `config` (its compose file may have
/// been read from the repository only now), if it must not.
pub async fn deploy_refusal(
    conn: &mut PgConnection,
    project: ProjectId,
    config: &Value,
) -> Result<Option<String>, kubeify_db::DbError> {
    let first = config_openings(config).into_iter().next();
    let only = db::share_project(conn, project).await?;
    Ok(first.filter(|_| only).map(|(_, detail)| {
        format!(
            "This project is Tailscale only, so nothing in it can be open to the internet. {detail}"
        )
    }))
}

/// [`guard`] for a resource, or a whole environment, about to be restored:
/// what it was before counts again.
///
/// # Errors
///
/// The refusal; database errors.
pub async fn guard_restore(
    conn: &mut PgConnection,
    project: ProjectId,
    environment: Option<EnvironmentId>,
    resource: Option<ResourceId>,
) -> Result<(), ApiError> {
    if !db::share_project(&mut *conn, project).await? {
        return Ok(());
    }
    let found = db::openings(&mut *conn, project, environment, resource).await?;
    match found.iter().flat_map(blockers_of).next() {
        Some(b) => Err(refused(
            b.kind,
            &format!("{}: {}", b.resource_name, b.detail),
        )),
        None => Ok(()),
    }
}

/// The message for certificates of names HTTP-01 cannot validate.
#[must_use]
pub fn needs_dns(name: &str) -> String {
    format!(
        "Only your tailnet reaches {name}, so the certificate provider can’t check it over the web. It needs a DNS provider or your own certificate. Connect Cloudflare in Settings → Cloudflare, add the DNS provider in Settings → Domains and certificates, or upload a certificate."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(state: &str) -> db::ServerTailscale {
        db::ServerTailscale {
            server_id: ServerId::generate(),
            state: state.into(),
            version: "1.98.1".into(),
            addresses: vec!["100.64.0.7".into()],
            dns_name: String::new(),
            message: String::new(),
        }
    }

    #[test]
    fn every_state_but_ready_has_a_reason() {
        let s = Some(ServerId::generate());
        let code = |server, capable, r: Option<&db::ServerTailscale>| {
            problem(server, capable, r).map(|p| p.code)
        };
        assert_eq!(code(s, true, Some(&row("ready"))), None);
        for (state, want) in [
            ("not_installed", "tailscale_not_installed"),
            ("logged_out", "tailscale_logged_out"),
            ("too_old", "tailscale_too_old"),
            ("conflict", "tailscale_conflict"),
        ] {
            assert_eq!(code(s, true, Some(&row(state))).as_deref(), Some(want));
        }
        assert_eq!(code(s, true, None).as_deref(), Some("server_unknown"));
        assert_eq!(code(None, true, None).as_deref(), Some("server_unknown"));
        // An old agent, whatever an earlier one reported.
        assert_eq!(
            code(s, false, Some(&row("ready"))).as_deref(),
            Some("agent_too_old")
        );
    }

    #[test]
    fn openings_of_specs_stacks_and_releases() {
        let spec = |v: Value| -> ResourceSpec { serde_json::from_value(v).unwrap() };
        let kinds = |v: Vec<(OpeningKind, String)>| -> Vec<OpeningKind> {
            v.into_iter().map(|(k, _)| k).collect()
        };
        assert!(stored_openings(&spec(json!({"ports": [{"container_port": 80}]}))).is_empty());
        assert_eq!(
            kinds(stored_openings(&spec(
                json!({"ports": [{"container_port": 80, "publish": {}}]})
            ))),
            [OpeningKind::Port]
        );
        assert_eq!(
            kinds(stored_openings(&spec(json!({"host_network": true})))),
            [OpeningKind::HostNetwork]
        );
        let inline = "services:\n  a:\n    image: x\n    network_mode: host\n  b:\n    image: y\n    ports: ['${P}:80']\n";
        assert_eq!(
            kinds(stored_openings(&spec(
                json!({"source": {"type": "compose", "inline": inline}})
            ))),
            [OpeningKind::HostNetwork, OpeningKind::Port]
        );
        // A repository's compose file, known once a deploy read it.
        let config = json!({
            "spec": {"source": {"type": "image", "image": "x"}},
            "compose": {"services": [{"name": "web", "spec": {"ports": [
                {"container_port": 80, "publish": {"host_port": 8080}}]}}]},
        });
        assert_eq!(kinds(config_openings(&config)), [OpeningKind::Port]);
    }
}
