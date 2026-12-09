//! Kubeify-built images on cluster nodes (Phase 6): node credentials and
//! the managed registry's token endpoint.
//!
//! ```text
//!  k3s node (containerd)                         control plane
//!  registries.yaml (0600):                       cluster_registry_credentials
//!    <registry>: auth {user, password}  ──┐        (hash + sealed copy, per cluster)
//!                tls  {ca_file}           │
//!  pull <registry>/<org>/<resource>@sha   │
//!    → 401 Bearer realm=http://<cp mesh>:8445/registry/token
//!    → POST/GET realm (basic credentials) ─┴──▶ /registry/token (mesh entrypoint only)
//!                                               check the login, rate limit, audit
//!                                               scope ∩ repositories of resources in
//!                                               environments bound to the cluster
//!    ◀── ES256 pull token (5 min, `sub` = cluster:<id>) ◀─┘
//! ```
//!
//! - One credential per provisioned cluster (`kc-<cluster>-<8 hex>`, a
//!   random 256-bit password); it can only ever be exchanged for **pull**
//!   tokens of repositories `<org>/<resource>[-<service>]` whose resource
//!   lives in an environment bound to that cluster — never another
//!   cluster's or org's (scopes outside that set are dropped from the token,
//!   and the registry refuses them).
//! - The clusters leader rotates it every `clusters.registry_credential_rotation`
//!   (30 days): the new credential becomes current, the previous one keeps
//!   working until every node was reconfigured (a `reconfigure` operation,
//!   node by node: `K3sInstall{reconfigure}` rewrites `registries.yaml` and
//!   restarts k3s when it changed), then expires within 10 minutes (at the
//!   latest 7 days after the rotation). Deleting the cluster revokes it.
//! - Imported clusters get none: their nodes are not on the mesh and do not
//!   trust the internal CA, so the managed registry is unreachable for them;
//!   they pull from the org's external registry (`decisions.md`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::OnceLock;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequest as _, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use kubeify_core::cluster::ClusterId;
use kubeify_core::{Error as CoreError, OrgId, ResourceId};
use kubeify_db::cluster_registry as db;
use kubeify_proto::agent::v1 as pb;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::deploy::registry::{self as reg, Access};
use crate::http::rate_limit::{KeyedLimiter, client_ip};
use crate::secrets::SecretContext;
use crate::state::AppState;

/// Lifetime of a node's pull token (containerd fetches one per pull).
pub const NODE_PULL_TOKEN_TTL: Duration = Duration::from_secs(300);
/// How long a superseded credential keeps working at most.
const PREVIOUS_GRACE: time::Duration = time::Duration::days(7);
/// How long a superseded credential keeps working once every node has the
/// new one (pulls in flight).
const PREVIOUS_AFTER_RECONFIGURE: time::Duration = time::Duration::minutes(10);
/// Largest number of scopes honoured in one request.
const MAX_SCOPES: usize = 16;

/// Encryption context of a cluster's node credential.
#[must_use]
pub fn credential_context(cluster: ClusterId) -> SecretContext {
    SecretContext::instance("cluster.registry_credential").for_object(cluster)
}

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::internal(std::io::Error::other(e.to_string()))
}

/// SHA-256 of a password.
fn hash(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

/// Creates a new current credential for `cluster` (the previous one stays
/// valid until `previous_until`). Returns the user name.
async fn issue(
    state: &AppState,
    cluster: ClusterId,
    previous_until: OffsetDateTime,
) -> Result<String, CoreError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(internal)?;
    let password =
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_ref()));
    let mut suffix = [0u8; 4];
    getrandom::fill(&mut suffix).map_err(internal)?;
    let username = format!("kc-{}-{}", cluster.as_uuid().simple(), hex::encode(suffix));
    let sealed = state
        .keyring
        .encrypt(&credential_context(cluster), password.as_bytes())
        .await
        .map_err(CoreError::from)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    db::rotate(
        &mut tx,
        cluster,
        Uuid::now_v7(),
        &username,
        &hash(&password),
        &sealed,
        previous_until,
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(username)
}

/// The cluster's current credential, created when it has none.
///
/// # Errors
///
/// Database and keyring failures.
pub async fn ensure_credential(
    state: &AppState,
    cluster: ClusterId,
) -> Result<db::Credential, CoreError> {
    if let Some(c) = db::current(&state.pool, cluster).await? {
        return Ok(c);
    }
    let created = issue(state, cluster, OffsetDateTime::now_utc()).await;
    // Another instance may have created one at the same time (unique
    // index on the current credential): use it.
    match (db::current(&state.pool, cluster).await?, created) {
        (Some(c), _) => Ok(c),
        (None, Err(e)) => Err(e),
        (None, Ok(_)) => Err(internal("no registry credential after creating one")),
    }
}

/// Starts a rotation: a new current credential; the old one keeps working
/// until the nodes were reconfigured (at most 7 days).
///
/// # Errors
///
/// Database and keyring failures.
pub async fn rotate(state: &AppState, cluster: ClusterId) -> Result<String, CoreError> {
    issue(state, cluster, OffsetDateTime::now_utc() + PREVIOUS_GRACE).await
}

/// Every node has the current credential: the previous one expires soon.
///
/// # Errors
///
/// Database failures.
pub async fn retire_previous(state: &AppState, cluster: ClusterId) -> Result<(), CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    db::retire_previous(
        &mut conn,
        cluster,
        OffsetDateTime::now_utc() + PREVIOUS_AFTER_RECONFIGURE,
    )
    .await?;
    Ok(())
}

/// What every node of a provisioned cluster is configured with for pulls
/// and the HTTP-01 relay.
#[derive(Default)]
pub struct NodeRegistry {
    /// CA of the managed registry.
    pub cas: Vec<pb::K3sRegistryCa>,
    /// The node credential for it.
    pub auths: Vec<pb::K3sRegistryAuth>,
    /// The control plane's HTTP-01 responders on the mesh (`ip:port`).
    pub acme_upstreams: Vec<String>,
    /// Ports the cluster's resources publish (`5432/tcp`): every node's
    /// firewall lets them through (ServiceLB / MetalLB / node ports).
    pub public_ports: Vec<String>,
    /// Digest of the above (credential by ID, not by value).
    pub hash: String,
}

impl std::fmt::Debug for NodeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeRegistry")
            .field(
                "hosts",
                &self.cas.iter().map(|c| &c.host).collect::<Vec<_>>(),
            )
            .field("acme_upstreams", &self.acme_upstreams)
            .field("public_ports", &self.public_ports)
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

/// The control plane's responders on the mesh as `ip:port`
/// (`clusters.acme_upstreams` overrides them for tests).
///
/// # Errors
///
/// Database failures.
pub async fn acme_upstreams(state: &AppState) -> Result<Vec<String>, CoreError> {
    if !state.config.clusters.acme_upstreams.is_empty() {
        return Ok(state.config.clusters.acme_upstreams.clone());
    }
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let mut out: Vec<String> = crate::routing::acme_mesh_urls(&mut conn)
        .await?
        .into_iter()
        .filter_map(|u| u.strip_prefix("http://").map(ToOwned::to_owned))
        .filter(|u| u.parse::<SocketAddr>().is_ok())
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// The realm the managed registry sends clients to for tokens: the token
/// endpoint on the first control-plane host's mesh entrypoint
/// (`deploy.registry_token_realm` overrides it). Clients that bring their
/// own token (Docker-mode pulls and pushes) never use it.
///
/// # Errors
///
/// Database failures.
pub async fn realm(state: &AppState) -> Result<String, CoreError> {
    if let Some(r) = &state.config.deploy.registry_token_realm {
        return Ok(r.clone());
    }
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let urls = crate::routing::acme_mesh_urls(&mut conn).await?;
    Ok(urls.first().map_or_else(
        || format!("https://{}/token-not-served", reg::REGISTRY_NAME),
        |u| format!("{u}{}", kubeify_core::routing::traefik::REGISTRY_TOKEN_PATH),
    ))
}

/// The registry configuration and relay settings for `cluster`'s nodes
/// (ensures the cluster has a credential when the managed registry runs).
///
/// # Errors
///
/// Database and keyring failures.
pub async fn node_registry(
    state: &AppState,
    cluster: ClusterId,
) -> Result<NodeRegistry, CoreError> {
    let mut out = NodeRegistry {
        acme_upstreams: acme_upstreams(state).await?,
        public_ports: crate::k8s::edge::published_ports(state, cluster.as_uuid(), None)
            .await?
            .into_keys()
            .map(|(port, proto)| format!("{port}/{proto}"))
            .collect(),
        ..NodeRegistry::default()
    };
    let mut h = Sha256::new();
    let managed = kubeify_db::builds::managed_registry(&state.pool).await?;
    if let (true, Some(address), Some(hub)) = (managed.enabled, managed.address, &state.agents) {
        let ca = hub.ca().trust_bundle_pem();
        let cred = ensure_credential(state, cluster).await?;
        let password = state
            .keyring
            .decrypt_str(&credential_context(cluster), &cred.secret_ciphertext)
            .await
            .map_err(CoreError::from)?;
        for part in [address.as_str(), ca.as_str(), &cred.id.to_string()] {
            h.update(part.as_bytes());
            h.update([0]);
        }
        out.cas.push(pb::K3sRegistryCa {
            host: address.clone(),
            ca_pem: ca.into_bytes(),
        });
        out.auths.push(pb::K3sRegistryAuth {
            host: address,
            username: cred.username,
            password: password.expose().to_owned(),
        });
    }
    h.update(b"acme\0");
    for u in &out.acme_upstreams {
        h.update(u.as_bytes());
        h.update([0]);
    }
    if !out.public_ports.is_empty() {
        h.update(b"ports\0");
        for p in &out.public_ports {
            h.update(p.as_bytes());
            h.update([0]);
        }
    }
    out.hash = hex::encode(&h.finalize()[..16]);
    Ok(out)
}

static WAKE: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

/// A Kubernetes release was recorded (it may publish new ports): the
/// clusters leader, when it runs in this process, refreshes the nodes'
/// registry at once instead of on its next round (DS 6 N2). A leader in
/// another instance picks it up on its next round
/// (`clusters.health_interval`).
pub fn wake() {
    WAKE.notify_one();
}

/// Resolves after [`wake`].
pub async fn woken() {
    WAKE.notified().await;
}

/// Clusters leader, every round: provisioned clusters rotate their node
/// credential when due, and their nodes are reconfigured (an operation)
/// when what they should hold changed, or when Kubeify's own token expired
/// or is rejected (the reconfigure reissues it with a server's admin
/// kubeconfig) — at most one attempt per 10 minutes after a failed one,
/// never while another operation runs.
///
/// # Errors
///
/// Database and keyring failures.
pub async fn maintain(state: &AppState) -> Result<(), CoreError> {
    maintain_clusters(
        state,
        &kubeify_db::clusters::list_clusters(&state.pool).await?,
    )
    .await
}

/// [`maintain`] over `clusters` (as listed).
///
/// # Errors
///
/// Database and keyring failures.
pub(crate) async fn maintain_clusters(
    state: &AppState,
    clusters: &[kubeify_db::clusters::Cluster],
) -> Result<(), CoreError> {
    let now = OffsetDateTime::now_utc();
    let rotation = time::Duration::try_from(state.config.clusters.registry_credential_rotation)
        .unwrap_or(time::Duration::days(30));
    for c in clusters {
        if c.kind != "k3s"
            || !c.has_credentials
            || !matches!(c.status.as_str(), "ready" | "degraded" | "unreachable")
            || kubeify_db::clusters::active_operation(&state.pool, c.id)
                .await?
                .is_some()
        {
            continue;
        }
        // Kubeify's own token is lost (it expired while the control plane
        // was down, or the API server rejects it): renewing needs a valid
        // token, so a reconfigure reissues it with a server's admin
        // kubeconfig (the cluster then reports unreachable until it ran).
        if let Some(why) = token_lost(state, c, now).await {
            if !reconfigure_failed_recently(state, c.id, now).await?
                && queue_reconfigure(state, c.id).await?
            {
                let _ = kubeify_db::clusters::insert_event(
                    &state.pool,
                    c.id,
                    None,
                    "warning",
                    match why {
                        super::provision::AdminRecovery::Rejected => {
                            "The cluster rejects Kubeify's access token; reconfiguring the \
                             nodes to reissue it with a server's admin credentials"
                        }
                        _ => {
                            "Kubeify's access token expired; reconfiguring the nodes to \
                             reissue it with a server's admin credentials"
                        }
                    },
                )
                .await;
            }
            continue;
        }
        if c.status == "unreachable" {
            continue;
        }
        if let Some(cur) = db::current(&state.pool, c.id).await?
            && now - cur.created_at >= rotation
        {
            rotate(state, c.id).await?;
            let _ = kubeify_db::clusters::insert_event(
                &state.pool,
                c.id,
                None,
                "info",
                "Rotating the nodes' registry credential",
            )
            .await;
        }
        // Kubeify's own token: renewed with itself before it expires.
        if let Some(expires) = c.credential_expires_at
            && expires - now
                < time::Duration::try_from(super::provision::TOKEN_RENEW_BEFORE)
                    .unwrap_or(time::Duration::days(30))
        {
            match super::provision::rotate_credential(state, c).await {
                Ok(()) => {
                    let _ = kubeify_db::clusters::insert_event(
                        &state.pool,
                        c.id,
                        None,
                        "info",
                        "Renewed Kubeify's access token",
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!(cluster = %c.id, error = %e.0, "renewing Kubeify's cluster token")
                }
            }
        }
        // A cluster still on the long-lived token Secret: its next
        // reconfigure moves it to short-lived tokens.
        let legacy_token = c.credential_expires_at.is_none();
        let desired = node_registry(state, c.id).await?;
        let applied = db::node_config_hash(&state.pool, c.id).await?;
        if !legacy_token
            && desired.cas.is_empty()
            && desired.acme_upstreams.is_empty()
            && desired.public_ports.is_empty()
            && applied.is_none()
        {
            // Nothing to give the nodes (no managed registry, no mesh, no
            // published port) and nothing given before.
            continue;
        }
        if !legacy_token && applied.as_deref() == Some(desired.hash.as_str()) {
            continue;
        }
        if reconfigure_failed_recently(state, c.id, now).await? {
            continue;
        }
        queue_reconfigure(state, c.id).await?;
    }
    Ok(())
}

/// Whether Kubeify's token for a provisioned cluster is lost: expired
/// (or about to), or answered `401` while the cluster reports unreachable.
/// `None` for a legacy Secret token (no expiry; its reconfigure is queued
/// anyway) and a working token.
async fn token_lost(
    state: &AppState,
    c: &kubeify_db::clusters::Cluster,
    now: OffsetDateTime,
) -> Option<super::provision::AdminRecovery> {
    let expires = c.credential_expires_at?;
    // Probe only a cluster that already looks unreachable (a 401 is
    // reported that way): no extra request per round for a healthy one.
    let client = if c.status == "unreachable" {
        crate::kube_access::client(state, c.id).await.ok()
    } else {
        None
    };
    super::provision::admin_recovery(Some(expires), now, client.as_ref()).await
}

/// At most one reconfigure attempt per 10 minutes after a failed one.
async fn reconfigure_failed_recently(
    state: &AppState,
    cluster: ClusterId,
    now: OffsetDateTime,
) -> Result<bool, CoreError> {
    let ops = kubeify_db::clusters::list_operations(&state.pool, cluster, 10).await?;
    Ok(ops
        .iter()
        .find(|o| o.kind == "reconfigure")
        .is_some_and(|last| {
            last.state != "succeeded"
                && last
                    .finished_at
                    .is_some_and(|t| now - t < time::Duration::minutes(10))
        }))
}

/// Queues a reconfigure; `false` when another operation won the race.
async fn queue_reconfigure(state: &AppState, cluster: ClusterId) -> Result<bool, CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    match super::queue_operation(
        state,
        &mut conn,
        cluster,
        &super::OpRequest::Reconfigure,
        None,
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(CoreError::Conflict(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether `image` lives in the managed registry.
///
/// # Errors
///
/// Database failures.
pub async fn in_managed_registry(state: &AppState, image: &str) -> Result<bool, CoreError> {
    let Ok(r) = kubeify_core::validate::ImageRef::parse(image) else {
        return Ok(false);
    };
    let reg = kubeify_db::builds::managed_registry(&state.pool).await?;
    Ok(reg.address.as_deref() == Some(r.registry()))
}

// ---------------------------------------------------------------- scopes

/// `(org, resource)` of a managed-registry repository
/// (`<org>/<resource>[-<service>]`, IDs in simple form).
#[must_use]
pub fn repository_owner(repository: &str) -> Option<(Uuid, Uuid)> {
    let (org, rest) = repository.split_once('/')?;
    let resource = rest.get(..32)?;
    let org = Uuid::try_parse(org).ok()?;
    let resource = Uuid::try_parse(resource).ok()?;
    if org.simple().to_string() != repository.split('/').next()?
        || !kubeify_core::deploy::naming::owns_registry_repository(org, resource, repository)
    {
        return None;
    }
    Some((org, resource))
}

/// A `repository:<name>:<actions>` scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Repository.
    pub repository: String,
    /// Requested actions.
    pub actions: Vec<String>,
}

/// Parses the `scope` parameters (repeated, or space-separated in the
/// OAuth form). Scopes of other types are ignored.
#[must_use]
pub fn parse_scopes(raw: &[String]) -> Vec<Scope> {
    let mut out = Vec::new();
    for s in raw.iter().flat_map(|s| s.split(' ')) {
        let Some(rest) = s.strip_prefix("repository:") else {
            continue;
        };
        let Some((name, actions)) = rest.rsplit_once(':') else {
            continue;
        };
        if name.is_empty() || name.len() > 255 {
            continue;
        }
        out.push(Scope {
            repository: name.to_owned(),
            actions: actions.split(',').map(ToOwned::to_owned).collect(),
        });
        if out.len() >= MAX_SCOPES {
            break;
        }
    }
    out
}

/// What a cluster's node credential may be granted: `pull` on repositories
/// of the bound resources, nothing else. Returns (granted, refused).
#[must_use]
pub fn grant(scopes: &[Scope], bound: &BTreeSet<(Uuid, Uuid)>) -> (Vec<Access>, Vec<String>) {
    let mut granted: Vec<Access> = Vec::new();
    let mut refused = Vec::new();
    for s in scopes {
        let allowed = repository_owner(&s.repository).is_some_and(|o| bound.contains(&o));
        let wants_pull = s.actions.iter().any(|a| a == "pull");
        let other: Vec<&String> = s.actions.iter().filter(|a| *a != "pull").collect();
        if allowed && wants_pull {
            if !granted.iter().any(|g| g.repository == s.repository) {
                granted.push(Access {
                    repository: s.repository.clone(),
                    actions: vec!["pull"],
                });
            }
            for a in other {
                refused.push(format!("{}:{a}", s.repository));
            }
        } else {
            refused.push(format!("{}:{}", s.repository, s.actions.join(",")));
        }
    }
    (granted, refused)
}

// ---------------------------------------------------------------- endpoint

fn limiter() -> &'static KeyedLimiter<String> {
    static L: OnceLock<KeyedLimiter<String>> = OnceLock::new();
    // Per client address and per credential: a node fetches one token per
    // image pull.
    L.get_or_init(|| {
        KeyedLimiter::per_minute(
            NonZeroU32::new(120).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(60).unwrap_or(NonZeroU32::MIN),
        )
    })
}

fn problem(status: StatusCode, code: &str, message: &str) -> Response {
    let mut r = (
        status,
        axum::Json(json!({"errors": [{"code": code, "message": message}]})),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Basic realm=\"kubeify-registry\""),
        );
    }
    r
}

/// Basic credentials from the `Authorization` header.
fn basic(headers: &HeaderMap) -> Option<(String, Zeroizing<String>)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = v
        .strip_prefix("Basic ")
        .or_else(|| v.strip_prefix("basic "))?;
    let raw = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()?,
    );
    let text = std::str::from_utf8(&raw).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_owned(), Zeroizing::new(p.to_owned())))
}

/// One token request, whatever its form.
struct TokenRequest {
    service: Option<String>,
    scopes: Vec<String>,
    username: String,
    password: Zeroizing<String>,
}

fn from_pairs(pairs: &[(String, String)], headers: &HeaderMap) -> Result<TokenRequest, Response> {
    let get = |k: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let scopes = pairs
        .iter()
        .filter(|(k, _)| k == "scope")
        .map(|(_, v)| v.clone())
        .collect();
    let (username, password) = match get("grant_type").as_deref() {
        // OAuth 2 password grant (containerd's first attempt).
        Some("password") => match (get("username"), get("password")) {
            (Some(u), Some(p)) => (u, Zeroizing::new(p)),
            _ => {
                return Err(problem(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "username and password are required",
                ));
            }
        },
        Some(_) => {
            return Err(problem(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "only the password grant is supported",
            ));
        }
        // Docker token auth: basic credentials.
        None => basic(headers).ok_or_else(|| {
            problem(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "credentials required",
            )
        })?,
    };
    Ok(TokenRequest {
        service: get("service"),
        scopes,
        username,
        password,
    })
}

fn peer_of(req: &Request) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip())
}

/// `GET /registry/token` (Docker token authentication with basic
/// credentials) and `POST /registry/token` (OAuth 2 password grant, form
/// encoded). Reached only through the control-plane Traefik's `mesh`
/// entrypoint.
pub async fn endpoint(State(state): State<AppState>, req: Request) -> Response {
    let client = client_ip(
        peer_of(&req),
        req.headers(),
        &state.config.server.rate_limit.trusted_proxies,
    );
    if limiter().check(&format!("ip:{client}")).is_err() {
        return problem(
            StatusCode::TOO_MANY_REQUESTS,
            "TOOMANYREQUESTS",
            "too many token requests",
        );
    }
    let headers = req.headers().clone();
    let parsed = if req.method() == http::Method::POST {
        match axum::extract::Form::<Vec<(String, String)>>::from_request(req, &()).await {
            Ok(axum::extract::Form(p)) => from_pairs(&p, &headers),
            Err(_) => Err(problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "expected a form-encoded body",
            )),
        }
    } else {
        match Query::<Vec<(String, String)>>::try_from_uri(req.uri()) {
            Ok(Query(p)) => from_pairs(&p, &headers),
            Err(_) => Err(problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "unreadable query",
            )),
        }
    };
    let r = match parsed {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if r.service.as_deref().is_some_and(|s| s != reg::SERVICE) {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "unknown service",
        );
    }
    if limiter().check(&format!("user:{}", r.username)).is_err() {
        return problem(
            StatusCode::TOO_MANY_REQUESTS,
            "TOOMANYREQUESTS",
            "too many token requests",
        );
    }
    match issue_token(&state, &r, client).await {
        Ok(resp) => resp,
        Err(e) => {
            tracing::warn!(error = %e, "registry token endpoint");
            problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "UNAVAILABLE",
                "the token service is unavailable",
            )
        }
    }
}

async fn audit(
    state: &AppState,
    action: &str,
    cluster: Option<ClusterId>,
    meta: serde_json::Value,
) {
    let Ok(mut conn) = state.pool.acquire().await else {
        return;
    };
    let target = crate::audit::AuditTarget::instance(
        "cluster",
        cluster.map(|c| c.to_string()),
        cluster.map_or_else(|| "registry".to_owned(), |c| c.to_string()),
    );
    if let Err(e) = crate::audit::record_system(
        &mut conn,
        crate::audit::AuditEntry::new(action, target).metadata(meta),
    )
    .await
    {
        tracing::warn!(error = %e, "cannot audit a registry token request");
    }
}

async fn issue_token(
    state: &AppState,
    r: &TokenRequest,
    client: IpAddr,
) -> Result<Response, CoreError> {
    let login = if r.username.len() <= 80 {
        db::login(&state.pool, &r.username).await?
    } else {
        None
    };
    let ok = login.as_ref().is_some_and(|l| {
        kubeify_core::secret::constant_time_eq(&l.secret_hash, &hash(&r.password))
    });
    let Some(login) = login.filter(|_| ok) else {
        audit(
            state,
            "registry.token.denied",
            None,
            json!({"username": r.username.chars().take(80).collect::<String>(),
                   "client": client.to_string()}),
        )
        .await;
        return Ok(problem(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "invalid credentials",
        ));
    };
    let _ = db::touch(&state.pool, login.id).await;
    let bound: BTreeSet<(Uuid, Uuid)> = db::bound_resources(&state.pool, login.cluster_id)
        .await?
        .into_iter()
        .map(|(o, r): (OrgId, ResourceId)| (o.as_uuid(), r.as_uuid()))
        .collect();
    let scopes = parse_scopes(&r.scopes);
    let (granted, refused) = grant(&scopes, &bound);
    let token = reg::token_for(
        state,
        &format!("cluster:{}", login.cluster_id),
        &granted,
        NODE_PULL_TOKEN_TTL,
    )
    .await?;
    if !scopes.is_empty() {
        audit(
            state,
            "registry.token.issue",
            Some(login.cluster_id),
            json!({"credential_id": login.id.to_string(),
                   "granted": granted.iter().map(|g| g.repository.clone()).collect::<Vec<_>>(),
                   "refused": refused,
                   "client": client.to_string()}),
        )
        .await;
    }
    let issued_at = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut resp = axum::Json(json!({
        "token": token.as_str(),
        "access_token": token.as_str(),
        "expires_in": NODE_PULL_TOKEN_TTL.as_secs(),
        "issued_at": issued_at,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(org: Uuid, res: Uuid, svc: &str) -> String {
        kubeify_core::deploy::naming::registry_repository(org, res, svc)
    }

    #[test]
    fn repository_owners() {
        let (o, r) = (Uuid::now_v7(), Uuid::now_v7());
        assert_eq!(repository_owner(&repo(o, r, "")), Some((o, r)));
        assert_eq!(repository_owner(&repo(o, r, "web")), Some((o, r)));
        for bad in [
            String::new(),
            format!("{}", o.simple()),
            format!("{}/{}/x", o.simple(), r.simple()),
            format!("{}/{}x", o.simple(), r.simple()),
            format!("{o}/{}", r.simple()),
            format!("{}/{}-", o.simple(), r.simple()),
            "library/busybox".to_owned(),
        ] {
            assert_eq!(repository_owner(&bad), None, "{bad}");
        }
    }

    #[test]
    fn scopes_parse() {
        let s = parse_scopes(&[
            "repository:a/b:pull,push repository:c/d:pull".into(),
            "registry:catalog:*".into(),
            "repository:e/f:pull".into(),
            "repository::pull".into(),
            "garbage".into(),
        ]);
        assert_eq!(
            s,
            vec![
                Scope {
                    repository: "a/b".into(),
                    actions: vec!["pull".into(), "push".into()]
                },
                Scope {
                    repository: "c/d".into(),
                    actions: vec!["pull".into()]
                },
                Scope {
                    repository: "e/f".into(),
                    actions: vec!["pull".into()]
                },
            ]
        );
        let many: Vec<String> = (0..40).map(|i| format!("repository:r/{i}:pull")).collect();
        assert_eq!(parse_scopes(&many).len(), MAX_SCOPES);
    }

    /// The node credential of a cluster reaches only the repositories of
    /// resources bound to it, and only for pulls.
    #[test]
    fn grants_only_bound_repositories_and_pulls() {
        let (org_a, org_b) = (Uuid::now_v7(), Uuid::now_v7());
        let (mine, other_cluster, other_org) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let bound: BTreeSet<(Uuid, Uuid)> = [(org_a, mine)].into();
        let scopes = parse_scopes(&[
            format!("repository:{}:pull", repo(org_a, mine, "")),
            format!("repository:{}:pull,push", repo(org_a, mine, "api")),
            format!("repository:{}:pull", repo(org_a, other_cluster, "")),
            format!("repository:{}:pull", repo(org_b, other_org, "")),
            // The right resource under another org's prefix.
            format!("repository:{}:pull", repo(org_b, mine, "")),
            format!("repository:{}:push", repo(org_a, mine, "")),
            "repository:library/busybox:pull".to_owned(),
        ]);
        let (granted, refused) = grant(&scopes, &bound);
        assert_eq!(
            granted,
            vec![
                Access {
                    repository: repo(org_a, mine, ""),
                    actions: vec!["pull"]
                },
                Access {
                    repository: repo(org_a, mine, "api"),
                    actions: vec!["pull"]
                },
            ]
        );
        assert!(refused.contains(&format!("{}:push", repo(org_a, mine, "api"))));
        assert!(refused.contains(&format!("{}:pull", repo(org_a, other_cluster, ""))));
        assert!(refused.contains(&format!("{}:pull", repo(org_b, other_org, ""))));
        assert!(refused.contains(&format!("{}:pull", repo(org_b, mine, ""))));
        assert!(refused.contains(&format!("{}:push", repo(org_a, mine, ""))));
        assert_eq!(refused.len(), 6);
        // Nothing bound: nothing granted.
        assert!(grant(&scopes, &BTreeSet::new()).0.is_empty());
    }

    #[test]
    fn token_requests() {
        let mut h = HeaderMap::new();
        let b = base64::engine::general_purpose::STANDARD.encode("kc-x:pw:with:colons");
        h.insert(header::AUTHORIZATION, format!("Basic {b}").parse().unwrap());
        let r = from_pairs(
            &[
                ("service".into(), "kubeify-registry".into()),
                ("scope".into(), "repository:a/b:pull".into()),
                ("scope".into(), "repository:c/d:pull".into()),
            ],
            &h,
        )
        .ok()
        .unwrap();
        assert_eq!(r.username, "kc-x");
        assert_eq!(r.password.as_str(), "pw:with:colons");
        assert_eq!(r.scopes.len(), 2);
        // OAuth password grant (form).
        let r = from_pairs(
            &[
                ("grant_type".into(), "password".into()),
                ("username".into(), "kc-y".into()),
                ("password".into(), "p".into()),
                (
                    "scope".into(),
                    "repository:a/b:pull repository:c/d:pull".into(),
                ),
            ],
            &HeaderMap::new(),
        )
        .ok()
        .unwrap();
        assert_eq!(r.username, "kc-y");
        assert_eq!(parse_scopes(&r.scopes).len(), 2);
        // No credentials: 401 with a Basic challenge; other grants: 400.
        let e = from_pairs(&[], &HeaderMap::new()).err().unwrap();
        assert_eq!(e.status(), StatusCode::UNAUTHORIZED);
        assert!(e.headers().contains_key(header::WWW_AUTHENTICATE));
        let e = from_pairs(
            &[("grant_type".into(), "refresh_token".into())],
            &HeaderMap::new(),
        )
        .err()
        .unwrap();
        assert_eq!(e.status(), StatusCode::BAD_REQUEST);
    }
}

#[cfg(test)]
mod wake_tests {
    /// Council R2 (DS 6 N2): a recorded release wakes the registry refresh
    /// (the permit is kept when the leader is busy).
    #[tokio::test]
    async fn a_recorded_release_wakes_the_refresh() {
        super::wake();
        tokio::time::timeout(std::time::Duration::from_secs(1), super::woken())
            .await
            .unwrap();
    }
}
