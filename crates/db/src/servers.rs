//! The server pool: the internal CA's certificates, servers, their
//! certificates, join tokens, control-plane instances, agent commands
//! (the cross-instance routing record), health history and server events.
//!
//! The cryptography and the gRPC session live in `kubeify-server`
//! (`ca`, `agents`); this module only persists rows.

use kubeify_core::deploy::build::ServerPurpose;
use kubeify_core::{
    AgentCommandId, CaCertificateId, InstanceId, JoinTokenId, OrgId, ServerId, UserId,
};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// `NOTIFY` channel: a command was queued for an agent (payload: command ID).
pub const CHANNEL_COMMANDS: &str = "kubeify_agent_commands";
/// `NOTIFY` channel: a command changed (payload: command ID).
pub const CHANNEL_COMMAND_EVENTS: &str = "kubeify_agent_command_events";
/// `NOTIFY` channel: a server's trust changed (removed/revoked; payload:
/// server ID), so every instance refreshes its revocation set.
pub const CHANNEL_SERVERS: &str = "kubeify_servers";
/// [`CHANNEL_SERVERS`] payload asking every instance to re-sync routing
/// (e.g. `kubeify-server admin open-bootstrap`, run from another process).
pub const ROUTING_CHANGED: &str = "routing";

/// Sends `NOTIFY channel, payload` (delivered on commit when inside a
/// transaction).
pub async fn notify<'e>(
    e: impl PgExecutor<'e>,
    channel: &str,
    payload: &str,
) -> Result<(), DbError> {
    sqlx::query!("SELECT pg_notify($1, $2)", channel, payload)
        .execute(e)
        .await?;
    Ok(())
}

// ------------------------------------------------------------------- CA

/// Kind of CA certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaKind {
    /// Self-signed root (trust anchor; its fingerprint is pinned by join
    /// tokens).
    Root,
    /// Signs node and listener certificates.
    Intermediate,
}

impl CaKind {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Intermediate => "intermediate",
        }
    }

    fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "root" => Ok(Self::Root),
            "intermediate" => Ok(Self::Intermediate),
            other => Err(DbError::Decode(format!("unknown CA kind '{other}'"))),
        }
    }
}

/// A stored CA certificate (private key still encrypted).
#[derive(Debug, Clone)]
pub struct CaCertificate {
    /// ID.
    pub id: CaCertificateId,
    /// Root or intermediate.
    pub kind: CaKind,
    /// Issuer (None for the root).
    pub parent_id: Option<CaCertificateId>,
    /// Installation trust domain (node identity URIs).
    pub trust_domain: String,
    /// DER certificate.
    pub cert_der: Vec<u8>,
    /// Private key (PKCS#8 DER) encrypted by the keyring.
    pub key_ciphertext: Vec<u8>,
    /// SHA-256 of `cert_der`.
    pub fingerprint_sha256: Vec<u8>,
    /// Validity start.
    pub not_before: OffsetDateTime,
    /// Validity end.
    pub not_after: OffsetDateTime,
    /// Whether it is the one used for new signatures.
    pub active: bool,
    /// Created.
    pub created_at: OffsetDateTime,
}

struct CaRow {
    id: CaCertificateId,
    kind: String,
    parent_id: Option<CaCertificateId>,
    trust_domain: String,
    cert_der: Vec<u8>,
    key_ciphertext: Vec<u8>,
    fingerprint_sha256: Vec<u8>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    active: bool,
    created_at: OffsetDateTime,
}

impl TryFrom<CaRow> for CaCertificate {
    type Error = DbError;
    fn try_from(r: CaRow) -> Result<Self, DbError> {
        Ok(Self {
            id: r.id,
            kind: CaKind::parse(&r.kind)?,
            parent_id: r.parent_id,
            trust_domain: r.trust_domain,
            cert_der: r.cert_der,
            key_ciphertext: r.key_ciphertext,
            fingerprint_sha256: r.fingerprint_sha256,
            not_before: r.not_before,
            not_after: r.not_after,
            active: r.active,
            created_at: r.created_at,
        })
    }
}

/// The active CA certificate of `kind`.
pub async fn ca_active<'e>(
    e: impl PgExecutor<'e>,
    kind: CaKind,
) -> Result<Option<CaCertificate>, DbError> {
    sqlx::query_as!(
        CaRow,
        r#"SELECT id AS "id: CaCertificateId", kind, parent_id AS "parent_id: CaCertificateId",
                  trust_domain, cert_der, key_ciphertext, fingerprint_sha256, not_before,
                  not_after, active, created_at
           FROM ca_certificates WHERE kind = $1 AND active"#,
        kind.as_str(),
    )
    .fetch_optional(e)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Every CA certificate that has not expired (active and retired): the
/// trust bundle and the intermediates that may still have signed valid
/// certificates.
pub async fn ca_unexpired<'e>(e: impl PgExecutor<'e>) -> Result<Vec<CaCertificate>, DbError> {
    sqlx::query_as!(
        CaRow,
        r#"SELECT id AS "id: CaCertificateId", kind, parent_id AS "parent_id: CaCertificateId",
                  trust_domain, cert_der, key_ciphertext, fingerprint_sha256, not_before,
                  not_after, active, created_at
           FROM ca_certificates WHERE not_after > now()
           ORDER BY kind DESC, active DESC, created_at DESC"#,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

/// Serializes CA creation/rotation across instances (transaction-scoped).
pub async fn ca_lock(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock($1, hashtext('kubeify.ca'))",
        crate::lock::NAMESPACE,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A CA certificate to insert.
#[derive(Debug, Clone)]
pub struct NewCaCertificate<'a> {
    /// ID.
    pub id: CaCertificateId,
    /// Kind.
    pub kind: CaKind,
    /// Issuer.
    pub parent_id: Option<CaCertificateId>,
    /// Trust domain.
    pub trust_domain: &'a str,
    /// DER certificate.
    pub cert_der: &'a [u8],
    /// Encrypted private key.
    pub key_ciphertext: &'a [u8],
    /// SHA-256 of the certificate.
    pub fingerprint_sha256: &'a [u8],
    /// Validity start.
    pub not_before: OffsetDateTime,
    /// Validity end.
    pub not_after: OffsetDateTime,
}

/// Retires the active certificate of `kind` (if any) and inserts `new` as
/// the active one. Call after [`ca_lock`] in the same transaction.
pub async fn ca_insert_active(
    conn: &mut PgConnection,
    new: &NewCaCertificate<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE ca_certificates SET active = FALSE, retired_at = now() WHERE kind = $1 AND active",
        new.kind.as_str(),
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"INSERT INTO ca_certificates (id, kind, parent_id, trust_domain, cert_der,
                                        key_ciphertext, fingerprint_sha256, not_before, not_after)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
        new.id as CaCertificateId,
        new.kind.as_str(),
        new.parent_id as Option<CaCertificateId>,
        new.trust_domain,
        new.cert_der,
        new.key_ciphertext,
        new.fingerprint_sha256,
        new.not_before,
        new.not_after,
    )
    .execute(conn)
    .await?;
    Ok(())
}

// --------------------------------------------------------------- servers

/// Lifecycle state of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerStatus {
    /// Enrolled, never connected yet.
    Pending,
    /// The agent's control stream is open.
    Online,
    /// The agent is not connected.
    Offline,
    /// Removed from the pool; its certificates are rejected.
    Removed,
}

impl ServerStatus {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Removed => "removed",
        }
    }

    fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "pending" => Ok(Self::Pending),
            "online" => Ok(Self::Online),
            "offline" => Ok(Self::Offline),
            "removed" => Ok(Self::Removed),
            other => Err(DbError::Decode(format!("unknown server status '{other}'"))),
        }
    }
}

/// A server row.
#[derive(Debug, Clone)]
pub struct Server {
    /// ID (also in its certificate's URI SAN).
    pub id: ServerId,
    /// Display name (unique among servers in the pool).
    pub name: String,
    /// Status.
    pub status: ServerStatus,
    /// Whether this is a control-plane host (its agent was enrolled by
    /// `kubeify install`).
    pub is_control_plane: bool,
    /// Labels (JSON object of strings).
    pub labels: Value,
    /// Host name reported by the agent.
    pub hostname: String,
    /// `/etc/machine-id`.
    pub machine_id: String,
    /// Agent version.
    pub agent_version: String,
    /// OS ID (os-release).
    pub os_id: String,
    /// OS version.
    pub os_version: String,
    /// CPU architecture.
    pub arch: String,
    /// Latest host facts (JSON).
    pub facts: Option<Value>,
    /// When the facts were collected.
    pub facts_at: Option<OffsetDateTime>,
    /// Address the agent enrolled from.
    pub enrolled_from: String,
    /// Mesh allocator state.
    pub mesh: Value,
    /// Serial of the current certificate.
    pub cert_serial: Option<String>,
    /// Expiry of the current certificate.
    pub cert_not_after: Option<OffsetDateTime>,
    /// Instance holding the agent's stream.
    pub session_instance: Option<InstanceId>,
    /// The stream's ID.
    pub session_id: Option<Uuid>,
    /// When the stream opened.
    pub session_started_at: Option<OffsetDateTime>,
    /// Last heartbeat or message.
    pub last_seen_at: Option<OffsetDateTime>,
    /// Token it enrolled with.
    pub join_token_id: Option<JoinTokenId>,
    /// Who created the token.
    pub created_by: Option<UserId>,
    /// Enrollment time.
    pub enrolled_at: OffsetDateTime,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Removal time.
    pub removed_at: Option<OffsetDateTime>,
    /// Who removed it.
    pub removed_by: Option<UserId>,
    /// Org the server is dedicated to (`None`: the shared pool).
    pub dedicated_org_id: Option<OrgId>,
    /// What the server is for (apps, or builds only).
    pub purpose: ServerPurpose,
    /// A main server declared gone for good ([`declare_gone`]) that has not
    /// reported in since.
    pub gone: bool,
    /// When it was last declared gone.
    pub declared_gone_at: Option<OffsetDateTime>,
    /// Why.
    pub declared_gone_reason: String,
}

struct ServerRow {
    id: ServerId,
    name: String,
    status: String,
    is_control_plane: bool,
    labels: Value,
    hostname: String,
    machine_id: String,
    agent_version: String,
    os_id: String,
    os_version: String,
    arch: String,
    facts: Option<Value>,
    facts_at: Option<OffsetDateTime>,
    enrolled_from: String,
    mesh: Value,
    cert_serial: Option<String>,
    cert_not_after: Option<OffsetDateTime>,
    session_instance: Option<InstanceId>,
    session_id: Option<Uuid>,
    session_started_at: Option<OffsetDateTime>,
    last_seen_at: Option<OffsetDateTime>,
    join_token_id: Option<JoinTokenId>,
    created_by: Option<UserId>,
    enrolled_at: OffsetDateTime,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    removed_at: Option<OffsetDateTime>,
    removed_by: Option<UserId>,
    dedicated_org_id: Option<OrgId>,
    purpose: String,
    gone: bool,
    declared_gone_at: Option<OffsetDateTime>,
    declared_gone_reason: String,
}

impl TryFrom<ServerRow> for Server {
    type Error = DbError;
    fn try_from(r: ServerRow) -> Result<Self, DbError> {
        Ok(Self {
            id: r.id,
            name: r.name,
            status: ServerStatus::parse(&r.status)?,
            is_control_plane: r.is_control_plane,
            labels: r.labels,
            hostname: r.hostname,
            machine_id: r.machine_id,
            agent_version: r.agent_version,
            os_id: r.os_id,
            os_version: r.os_version,
            arch: r.arch,
            facts: r.facts,
            facts_at: r.facts_at,
            enrolled_from: r.enrolled_from,
            mesh: r.mesh,
            cert_serial: r.cert_serial,
            cert_not_after: r.cert_not_after,
            session_instance: r.session_instance,
            session_id: r.session_id,
            session_started_at: r.session_started_at,
            last_seen_at: r.last_seen_at,
            join_token_id: r.join_token_id,
            created_by: r.created_by,
            enrolled_at: r.enrolled_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
            removed_at: r.removed_at,
            removed_by: r.removed_by,
            dedicated_org_id: r.dedicated_org_id,
            purpose: parse_purpose(&r.purpose)?,
            gone: r.gone,
            declared_gone_at: r.declared_gone_at,
            declared_gone_reason: r.declared_gone_reason,
        })
    }
}

/// A server to create at enrollment.
#[derive(Debug, Clone)]
pub struct NewServer<'a> {
    /// ID.
    pub id: ServerId,
    /// Display name.
    pub name: &'a str,
    /// Control-plane host.
    pub is_control_plane: bool,
    /// Labels.
    pub labels: &'a Value,
    /// Host name.
    pub hostname: &'a str,
    /// Machine ID.
    pub machine_id: &'a str,
    /// Agent version.
    pub agent_version: &'a str,
    /// OS ID.
    pub os_id: &'a str,
    /// OS version.
    pub os_version: &'a str,
    /// Architecture.
    pub arch: &'a str,
    /// Peer address.
    pub enrolled_from: &'a str,
    /// Mesh state.
    pub mesh: &'a Value,
    /// Token used.
    pub join_token_id: JoinTokenId,
    /// Token creator.
    pub created_by: Option<UserId>,
    /// What the server is for.
    pub purpose: ServerPurpose,
}

fn parse_purpose(s: &str) -> Result<ServerPurpose, DbError> {
    ServerPurpose::parse(s).ok_or_else(|| DbError::Decode(format!("unknown server purpose '{s}'")))
}

/// Inserts a server (status `pending`).
pub async fn insert_server(conn: &mut PgConnection, s: &NewServer<'_>) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO servers (id, name, is_control_plane, labels, hostname, machine_id,
                                agent_version, os_id, os_version, arch, enrolled_from, mesh,
                                join_token_id, created_by, purpose)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        s.id as ServerId,
        s.name,
        s.is_control_plane,
        s.labels,
        s.hostname,
        s.machine_id,
        s.agent_version,
        s.os_id,
        s.os_version,
        s.arch,
        s.enrolled_from,
        s.mesh,
        s.join_token_id as JoinTokenId,
        s.created_by as Option<UserId>,
        s.purpose.as_str(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether a server in the pool (not removed) already uses `name`
/// (case-insensitive).
pub async fn name_taken<'e>(e: impl PgExecutor<'e>, name: &str) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM servers WHERE lower(name) = lower($1)
                          AND removed_at IS NULL) AS "taken!""#,
        name
    )
    .fetch_one(e)
    .await?)
}

/// A server by ID (including removed ones).
pub async fn get_server<'e>(
    e: impl PgExecutor<'e>,
    id: ServerId,
) -> Result<Option<Server>, DbError> {
    sqlx::query_as!(
        ServerRow,
        r#"SELECT id AS "id: ServerId", name, status, is_control_plane, labels, hostname, machine_id,
           agent_version, os_id, os_version, arch, facts, facts_at, enrolled_from, mesh,
           cert_serial, cert_not_after, session_instance AS "session_instance: InstanceId",
           session_id, session_started_at, last_seen_at,
           join_token_id AS "join_token_id: JoinTokenId", created_by AS "created_by: UserId",
           enrolled_at, created_at, updated_at, removed_at, removed_by AS "removed_by: UserId",
           dedicated_org_id AS "dedicated_org_id: OrgId", purpose,
           gone AS "gone!", declared_gone_at, declared_gone_reason FROM servers WHERE id = $1"#,
        id as ServerId,
    )
    .fetch_optional(e)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Locks a server row for update.
pub async fn lock_server(conn: &mut PgConnection, id: ServerId) -> Result<Option<Server>, DbError> {
    sqlx::query_as!(
        ServerRow,
        r#"SELECT id AS "id: ServerId", name, status, is_control_plane, labels, hostname, machine_id,
           agent_version, os_id, os_version, arch, facts, facts_at, enrolled_from, mesh,
           cert_serial, cert_not_after, session_instance AS "session_instance: InstanceId",
           session_id, session_started_at, last_seen_at,
           join_token_id AS "join_token_id: JoinTokenId", created_by AS "created_by: UserId",
           enrolled_at, created_at, updated_at, removed_at, removed_by AS "removed_by: UserId",
           dedicated_org_id AS "dedicated_org_id: OrgId", purpose,
           gone AS "gone!", declared_gone_at, declared_gone_reason FROM servers WHERE id = $1 FOR UPDATE"#,
        id as ServerId,
    )
    .fetch_optional(conn)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Reads a server row under a share lock, which waits for (and then
/// sees) a concurrent [`lock_server`] holder's change and keeps it from
/// changing the row until the caller's transaction ends: placement uses it
/// so a resource cannot land on a server that is becoming a build server.
pub async fn share_lock_server(
    conn: &mut PgConnection,
    id: ServerId,
) -> Result<Option<Server>, DbError> {
    sqlx::query_as!(
        ServerRow,
        r#"SELECT id AS "id: ServerId", name, status, is_control_plane, labels, hostname, machine_id,
           agent_version, os_id, os_version, arch, facts, facts_at, enrolled_from, mesh,
           cert_serial, cert_not_after, session_instance AS "session_instance: InstanceId",
           session_id, session_started_at, last_seen_at,
           join_token_id AS "join_token_id: JoinTokenId", created_by AS "created_by: UserId",
           enrolled_at, created_at, updated_at, removed_at, removed_by AS "removed_by: UserId",
           dedicated_org_id AS "dedicated_org_id: OrgId", purpose,
           gone AS "gone!", declared_gone_at, declared_gone_reason FROM servers WHERE id = $1 FOR SHARE"#,
        id as ServerId,
    )
    .fetch_optional(conn)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Servers in the pool (control-plane hosts first, then by name), or every
/// server including removed ones.
pub async fn list_servers<'e>(
    e: impl PgExecutor<'e>,
    include_removed: bool,
) -> Result<Vec<Server>, DbError> {
    sqlx::query_as!(
        ServerRow,
        r#"SELECT id AS "id: ServerId", name, status, is_control_plane, labels, hostname, machine_id,
           agent_version, os_id, os_version, arch, facts, facts_at, enrolled_from, mesh,
           cert_serial, cert_not_after, session_instance AS "session_instance: InstanceId",
           session_id, session_started_at, last_seen_at,
           join_token_id AS "join_token_id: JoinTokenId", created_by AS "created_by: UserId",
           enrolled_at, created_at, updated_at, removed_at, removed_by AS "removed_by: UserId",
           dedicated_org_id AS "dedicated_org_id: OrgId", purpose,
           gone AS "gone!", declared_gone_at, declared_gone_reason FROM servers WHERE ($1 OR removed_at IS NULL)
         ORDER BY is_control_plane DESC, lower(name), id"#,
        include_removed,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

/// Changes name and labels.
pub async fn update_server_meta(
    conn: &mut PgConnection,
    id: ServerId,
    name: &str,
    labels: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET name = $2, labels = $3, updated_at = now() WHERE id = $1",
        id as ServerId,
        name,
        labels,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Sets what a server is for.
pub async fn set_purpose(
    conn: &mut PgConnection,
    id: ServerId,
    purpose: ServerPurpose,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET purpose = $2, updated_at = now() WHERE id = $1",
        id as ServerId,
        purpose.as_str(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Live resources placed on a server (deleted ones excluded), by slug,
/// and deployments in flight there: what keeps it from becoming a
/// dedicated build server.
pub async fn workloads_placed_on<'e>(
    e: impl PgExecutor<'e>,
    id: ServerId,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT slug AS "slug!" FROM resources WHERE server_id = $1 AND deleted_at IS NULL
           UNION
           SELECT r.slug FROM deployments d JOIN resources r ON r.id = d.resource_id
           WHERE d.server_id = $1 AND d.state IN ('queued', 'building', 'pushing', 'deploying')
           ORDER BY 1"#,
        id as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// Who would be left without a place to run apps if `except` stopped
/// running them (see [`apps_remain_without`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppsRemain {
    /// Every org that could use `except` keeps a server or cluster.
    Yes,
    /// Nothing else runs apps at all.
    Nowhere,
    /// Other servers or clusters run apps, but only for other orgs: these
    /// orgs (names, sorted) would have none.
    NotFor(Vec<String>),
}

/// Whether every org that could run apps on `except` would still have
/// somewhere to run them without it: another non-removed server whose
/// purpose is `apps`, or a cluster that is not being deleted (Kubernetes
/// mode runs apps on clusters; unreachable ones count, like offline
/// servers, since they run apps again once back). A server or cluster
/// dedicated to an org counts only for that org: a shared `except` needs
/// a shared replacement or one dedicated to each org, a dedicated `except`
/// one shared or dedicated to its own org.
///
/// Takes the purpose lock first, so two servers becoming build servers at
/// the same time cannot both see the other as the remaining app server.
pub async fn apps_remain_without(
    conn: &mut PgConnection,
    except: ServerId,
) -> Result<AppsRemain, DbError> {
    sqlx::query!("SELECT pg_advisory_xact_lock(hashtextextended('kubeify.server_purpose', 0))")
        .execute(&mut *conn)
        .await?;
    let r = sqlx::query!(
        r#"WITH targets AS (
               SELECT dedicated_org_id AS org FROM servers
                WHERE id <> $1 AND removed_at IS NULL AND purpose = 'apps'
               UNION ALL
               SELECT dedicated_org_id FROM clusters
                WHERE deleted_at IS NULL AND status <> 'deleting'
           )
           SELECT EXISTS (SELECT 1 FROM targets) AS "any!",
                  EXISTS (SELECT 1 FROM targets WHERE org IS NULL) AS "shared!""#,
        except as ServerId,
    )
    .fetch_one(&mut *conn)
    .await?;
    if r.shared {
        return Ok(AppsRemain::Yes);
    }
    if !r.any {
        return Ok(AppsRemain::Nowhere);
    }
    let left: Vec<String> = sqlx::query_scalar!(
        r#"WITH targets AS (
               SELECT dedicated_org_id AS org FROM servers
                WHERE id <> $1 AND removed_at IS NULL AND purpose = 'apps'
               UNION ALL
               SELECT dedicated_org_id FROM clusters
                WHERE deleted_at IS NULL AND status <> 'deleting'
           ), mine AS (SELECT dedicated_org_id AS org FROM servers WHERE id = $1)
           SELECT o.name AS "name!" FROM orgs o, mine
            WHERE (mine.org IS NULL OR mine.org = o.id)
              AND NOT EXISTS (SELECT 1 FROM targets t WHERE t.org = o.id)
            ORDER BY o.name"#,
        except as ServerId,
    )
    .fetch_all(conn)
    .await?;
    Ok(if left.is_empty() {
        AppsRemain::Yes
    } else {
        AppsRemain::NotFor(left)
    })
}

/// Marks a server removed and revokes its certificates. Returns false if it
/// was already removed.
pub async fn mark_removed(
    conn: &mut PgConnection,
    id: ServerId,
    by: Option<UserId>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE servers SET status = 'removed', removed_at = now(), removed_by = $2,
                              updated_at = now()
           WHERE id = $1 AND removed_at IS NULL"#,
        id as ServerId,
        by as Option<UserId>,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query!(
        "UPDATE server_certificates SET revoked_at = now() WHERE server_id = $1 AND revoked_at IS NULL",
        id as ServerId,
    )
    .execute(&mut *conn)
    .await?;
    // Removal is a soft delete. Remove the grants too, so this server
    // cannot create demand or bar another GitHub App from taking over.
    // Live leases remain independent until their commands terminate.
    crate::github_runners::lock_grants(conn).await?;
    sqlx::query!(
        "DELETE FROM github_runner_servers WHERE server_id=$1",
        id as ServerId
    )
    .execute(conn)
    .await?;
    Ok(n == 1)
}

/// IDs of removed servers (rejected at the TLS handshake).
pub async fn removed_server_ids<'e>(e: impl PgExecutor<'e>) -> Result<Vec<ServerId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: ServerId" FROM servers WHERE removed_at IS NOT NULL"#
    )
    .fetch_all(e)
    .await?)
}

/// A certificate issued to a server.
#[derive(Debug, Clone)]
pub struct NewServerCertificate<'a> {
    /// Hex serial.
    pub serial: &'a str,
    /// Server.
    pub server_id: ServerId,
    /// SHA-256 of the DER certificate.
    pub fingerprint_sha256: &'a [u8],
    /// Issuing intermediate.
    pub issuer_id: CaCertificateId,
    /// Validity start.
    pub not_before: OffsetDateTime,
    /// Validity end.
    pub not_after: OffsetDateTime,
    /// `enroll` or `renew`.
    pub reason: &'a str,
}

/// Records an issued certificate and makes it the server's current one.
pub async fn record_certificate(
    conn: &mut PgConnection,
    c: &NewServerCertificate<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO server_certificates (serial, server_id, fingerprint_sha256, issuer_id,
                                            not_before, not_after, reason)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
        c.serial,
        c.server_id as ServerId,
        c.fingerprint_sha256,
        c.issuer_id as CaCertificateId,
        c.not_before,
        c.not_after,
        c.reason,
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"UPDATE servers SET cert_serial = $2, cert_not_after = $3, updated_at = now()
           WHERE id = $1"#,
        c.server_id as ServerId,
        c.serial,
        c.not_after,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// One issued node certificate (`server_certificates`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    /// Hex serial.
    pub serial: String,
    /// When it was issued.
    pub issued_at: OffsetDateTime,
}

/// The certificate of `server` with SHA-256 `fingerprint`, if it was
/// issued to that server.
pub async fn certificate_by_fingerprint<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    fingerprint: &[u8],
) -> Result<Option<IssuedCertificate>, DbError> {
    Ok(sqlx::query_as!(
        IssuedCertificate,
        r#"SELECT serial, issued_at FROM server_certificates
           WHERE server_id = $1 AND fingerprint_sha256 = $2"#,
        server as ServerId,
        fingerprint,
    )
    .fetch_optional(e)
    .await?)
}

/// The two most recently issued certificates of `server`, newest first.
pub async fn latest_certificates<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Vec<IssuedCertificate>, DbError> {
    Ok(sqlx::query_as!(
        IssuedCertificate,
        r#"SELECT serial, issued_at FROM server_certificates
           WHERE server_id = $1 ORDER BY issued_at DESC, serial DESC LIMIT 2"#,
        server as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// Facts the agent reports when its stream opens.
#[derive(Debug, Clone)]
pub struct SessionOpen<'a> {
    /// Server.
    pub server_id: ServerId,
    /// Holding instance.
    pub instance: InstanceId,
    /// Stream ID.
    pub session_id: Uuid,
    /// Agent version.
    pub agent_version: &'a str,
    /// Host name.
    pub hostname: &'a str,
    /// OS ID.
    pub os_id: &'a str,
    /// OS version.
    pub os_version: &'a str,
    /// Architecture.
    pub arch: &'a str,
    /// Optional features the agent announced.
    pub capabilities: &'a [String],
}

/// What a server row held before [`open_session`] updated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOpened {
    /// Its status.
    pub previous: ServerStatus,
    /// The capabilities its agent announced the time before.
    pub previous_capabilities: Vec<String>,
}

/// Records that `instance` now holds the server's stream (status online).
/// Returns what the row held before, or None if the server is removed or
/// unknown (the stream must then be refused).
pub async fn open_session(
    conn: &mut PgConnection,
    s: &SessionOpen<'_>,
) -> Result<Option<SessionOpened>, DbError> {
    let Some(row) = sqlx::query!(
        "SELECT status, agent_capabilities FROM servers
         WHERE id = $1 AND removed_at IS NULL FOR UPDATE",
        s.server_id as ServerId,
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    sqlx::query!(
        r#"UPDATE servers SET status = 'online', session_instance = $2, session_id = $3,
                              session_started_at = now(), last_seen_at = now(),
                              agent_version = $4,
                              hostname = CASE WHEN $5 = '' THEN hostname ELSE $5 END,
                              os_id = CASE WHEN $6 = '' THEN os_id ELSE $6 END,
                              os_version = CASE WHEN $7 = '' THEN os_version ELSE $7 END,
                              arch = CASE WHEN $8 = '' THEN arch ELSE $8 END,
                              agent_capabilities = $9,
                              updated_at = now()
           WHERE id = $1"#,
        s.server_id as ServerId,
        s.instance as InstanceId,
        s.session_id,
        s.agent_version,
        s.hostname,
        s.os_id,
        s.os_version,
        s.arch,
        s.capabilities,
    )
    .execute(conn)
    .await?;
    Ok(Some(SessionOpened {
        previous: ServerStatus::parse(&row.status)?,
        previous_capabilities: row.agent_capabilities,
    }))
}

/// Declares an offline main server gone for good (`servers.gone`, until its
/// agent reports in again). False when it is no such server.
pub async fn declare_gone<'e>(
    e: impl PgExecutor<'e>,
    id: ServerId,
    reason: &str,
    by: Option<Uuid>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE servers SET declared_gone_at = now(), declared_gone_reason = $2,
                  declared_gone_by = $3, updated_at = now()
           WHERE id = $1 AND is_control_plane AND removed_at IS NULL AND status <> 'online'"#,
        id as ServerId,
        reason,
        by,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Servers whose agent announced `capability` when it last connected.
pub async fn with_capability<'e>(
    e: impl PgExecutor<'e>,
    capability: &str,
) -> Result<Vec<ServerId>, DbError> {
    let ids = sqlx::query_scalar!(
        r#"SELECT id AS "id: ServerId" FROM servers
           WHERE removed_at IS NULL AND $1 = ANY(agent_capabilities)"#,
        capability,
    )
    .fetch_all(e)
    .await?;
    Ok(ids)
}

/// Heartbeat: bumps `last_seen_at` if `session_id` is still the server's
/// current stream. Returns false when another stream took over (the caller
/// should close its stream).
pub async fn touch_session<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    session_id: Uuid,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE servers SET last_seen_at = now(), status = 'online'
           WHERE id = $1 AND session_id = $2 AND removed_at IS NULL"#,
        server_id as ServerId,
        session_id,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Ends the stream `session_id` (status offline) if it is still current.
/// Returns whether it was.
pub async fn close_session<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    session_id: Uuid,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE servers SET status = CASE WHEN removed_at IS NULL THEN 'offline' ELSE status END,
                              session_instance = NULL, session_id = NULL,
                              session_started_at = NULL, updated_at = now()
           WHERE id = $1 AND session_id = $2"#,
        server_id as ServerId,
        session_id,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Marks offline every online server whose stream holder is gone (not a
/// live instance) or that has not been seen since `cutoff`. Returns the
/// affected servers.
pub async fn mark_stale_offline<'e>(
    e: impl PgExecutor<'e>,
    cutoff: OffsetDateTime,
    live_since: OffsetDateTime,
) -> Result<Vec<(ServerId, String)>, DbError> {
    let rows = sqlx::query!(
        r#"UPDATE servers SET status = 'offline', session_instance = NULL, session_id = NULL,
                              session_started_at = NULL, updated_at = now()
           WHERE status = 'online'
             AND (last_seen_at IS NULL OR last_seen_at < $1
                  OR session_instance IS NULL
                  OR session_instance NOT IN (SELECT id FROM control_plane_instances
                                              WHERE heartbeat_at >= $2))
           RETURNING id AS "id: ServerId", name"#,
        cutoff,
        live_since,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.name)).collect())
}

/// Stores the latest host facts and the summary columns derived from them.
pub async fn set_facts<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    facts: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE servers SET facts = $2, facts_at = now() WHERE id = $1"#,
        server_id as ServerId,
        facts,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The interface addresses every control-plane host reported with its
/// facts (`facts.host_addresses`; a host whose agent has not reported them
/// yet adds none). Every host, not only the first: in an HA control plane
/// any of them may serve the request (DS 5 #4).
pub async fn control_plane_host_addresses<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<String>, DbError> {
    let rows: Vec<Option<Value>> = sqlx::query_scalar!(
        r#"SELECT facts -> 'host_addresses' AS "a" FROM servers
           WHERE is_control_plane AND removed_at IS NULL
           ORDER BY created_at"#
    )
    .fetch_all(e)
    .await?;
    let mut out: Vec<String> = rows
        .iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Servers in the pool whose current certificate expires before `before`.
pub async fn certificates_expiring<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<Vec<(ServerId, String, OffsetDateTime)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: ServerId", name, cert_not_after AS "cert_not_after!"
           FROM servers
           WHERE removed_at IS NULL AND cert_not_after IS NOT NULL AND cert_not_after < $1"#,
        before,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.id, r.name, r.cert_not_after))
        .collect())
}

// ----------------------------------------------------------- join tokens

/// A join token row (the secret itself is never stored).
#[derive(Debug, Clone)]
pub struct JoinTokenRow {
    /// ID.
    pub id: JoinTokenId,
    /// Pinned CA root fingerprint.
    pub ca_fingerprint: Vec<u8>,
    /// Join address embedded in the token.
    pub join_address: String,
    /// Name to give the server (else its host name).
    pub server_name: Option<String>,
    /// Labels for the server.
    pub labels: Value,
    /// Enrolls a control-plane host.
    pub is_control_plane: bool,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// When it was used.
    pub used_at: Option<OffsetDateTime>,
    /// The server it enrolled.
    pub used_by_server_id: Option<ServerId>,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
    /// What the enrolled server is for.
    pub purpose: ServerPurpose,
}

/// A join token row as stored.
#[derive(Debug, Clone)]
struct TokenRow {
    id: JoinTokenId,
    ca_fingerprint: Vec<u8>,
    join_address: String,
    server_name: Option<String>,
    labels: Value,
    is_control_plane: bool,
    created_by: Option<UserId>,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    used_at: Option<OffsetDateTime>,
    used_by_server_id: Option<ServerId>,
    revoked_at: Option<OffsetDateTime>,
    purpose: String,
}

impl TryFrom<TokenRow> for JoinTokenRow {
    type Error = DbError;
    fn try_from(r: TokenRow) -> Result<Self, DbError> {
        Ok(Self {
            id: r.id,
            ca_fingerprint: r.ca_fingerprint,
            join_address: r.join_address,
            server_name: r.server_name,
            labels: r.labels,
            is_control_plane: r.is_control_plane,
            created_by: r.created_by,
            created_at: r.created_at,
            expires_at: r.expires_at,
            used_at: r.used_at,
            used_by_server_id: r.used_by_server_id,
            revoked_at: r.revoked_at,
            purpose: parse_purpose(&r.purpose)?,
        })
    }
}

/// A join token to create.
#[derive(Debug, Clone)]
pub struct NewJoinToken<'a> {
    /// ID.
    pub id: JoinTokenId,
    /// SHA-256 of the secret.
    pub secret_hash: &'a [u8],
    /// Pinned CA fingerprint.
    pub ca_fingerprint: &'a [u8],
    /// Join address.
    pub join_address: &'a str,
    /// Server name.
    pub server_name: Option<&'a str>,
    /// Labels.
    pub labels: &'a Value,
    /// Control-plane host.
    pub is_control_plane: bool,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// What the enrolled server is for.
    pub purpose: ServerPurpose,
}

/// Inserts a join token.
pub async fn insert_join_token(
    conn: &mut PgConnection,
    t: &NewJoinToken<'_>,
) -> Result<JoinTokenRow, DbError> {
    sqlx::query_as!(
        TokenRow,
        r#"INSERT INTO join_tokens (id, secret_hash, ca_fingerprint, join_address, server_name,
                                    labels, is_control_plane, created_by, expires_at, purpose)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           RETURNING id AS "id: JoinTokenId", ca_fingerprint, join_address, server_name, labels,
           is_control_plane, created_by AS "created_by: UserId", created_at, expires_at, used_at,
           used_by_server_id AS "used_by_server_id: ServerId", revoked_at, purpose"#,
        t.id as JoinTokenId,
        t.secret_hash,
        t.ca_fingerprint,
        t.join_address,
        t.server_name,
        t.labels,
        t.is_control_plane,
        t.created_by as Option<UserId>,
        t.expires_at,
        t.purpose.as_str(),
    )
    .fetch_one(conn)
    .await?
    .try_into()
}

/// Recent join tokens, newest first.
pub async fn list_join_tokens<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<JoinTokenRow>, DbError> {
    sqlx::query_as!(
        TokenRow,
        r#"SELECT id AS "id: JoinTokenId", ca_fingerprint, join_address, server_name, labels,
           is_control_plane, created_by AS "created_by: UserId", created_at, expires_at, used_at,
           used_by_server_id AS "used_by_server_id: ServerId", revoked_at, purpose FROM join_tokens ORDER BY created_at DESC, id DESC LIMIT $1"#,
        limit,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

/// A join token by ID.
pub async fn get_join_token<'e>(
    e: impl PgExecutor<'e>,
    id: JoinTokenId,
) -> Result<Option<JoinTokenRow>, DbError> {
    sqlx::query_as!(
        TokenRow,
        r#"SELECT id AS "id: JoinTokenId", ca_fingerprint, join_address, server_name, labels,
           is_control_plane, created_by AS "created_by: UserId", created_at, expires_at, used_at,
           used_by_server_id AS "used_by_server_id: ServerId", revoked_at, purpose FROM join_tokens WHERE id = $1"#,
        id as JoinTokenId,
    )
    .fetch_optional(e)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Revokes an unused, unexpired, unrevoked token. Returns whether it did.
pub async fn revoke_join_token(
    conn: &mut PgConnection,
    id: JoinTokenId,
    by: Option<UserId>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE join_tokens SET revoked_at = now(), revoked_by = $2
           WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL"#,
        id as JoinTokenId,
        by as Option<UserId>,
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Atomically consumes a valid token by its secret hash: unused, not
/// revoked, not expired. Returns None otherwise (a replay, an expired or
/// revoked token, or an unknown secret: deliberately indistinguishable).
pub async fn consume_join_token(
    conn: &mut PgConnection,
    secret_hash: &[u8],
) -> Result<Option<JoinTokenRow>, DbError> {
    sqlx::query_as!(
        TokenRow,
        r#"UPDATE join_tokens SET used_at = now()
           WHERE secret_hash = $1 AND used_at IS NULL AND revoked_at IS NULL
             AND expires_at > now()
           RETURNING id AS "id: JoinTokenId", ca_fingerprint, join_address, server_name, labels,
           is_control_plane, created_by AS "created_by: UserId", created_at, expires_at, used_at,
           used_by_server_id AS "used_by_server_id: ServerId", revoked_at, purpose"#,
        secret_hash,
    )
    .fetch_optional(conn)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Records the join question's answer chosen for a token (see the
/// `join_tokens.shared` column).
pub async fn set_token_shared<'e>(
    e: impl PgExecutor<'e>,
    id: JoinTokenId,
    shared: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE join_tokens SET shared = $2 WHERE id = $1",
        id as JoinTokenId,
        shared
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The join question's answer chosen for a token (`None`: not recorded).
pub async fn token_shared<'e>(
    e: impl PgExecutor<'e>,
    id: JoinTokenId,
) -> Result<Option<bool>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT shared FROM join_tokens WHERE id = $1",
        id as JoinTokenId
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Links a consumed token to the server it enrolled.
pub async fn set_token_server(
    conn: &mut PgConnection,
    id: JoinTokenId,
    server: ServerId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE join_tokens SET used_by_server_id = $2 WHERE id = $1",
        id as JoinTokenId,
        server as ServerId,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Deletes tokens that expired (or were used/revoked) before `before`.
pub async fn purge_join_tokens<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"DELETE FROM join_tokens
           WHERE expires_at < $1 AND (used_at IS NULL OR used_at < $1)"#,
        before,
    )
    .execute(e)
    .await?
    .rows_affected())
}

// --------------------------------------------- control-plane instances

/// Registers or refreshes this instance's heartbeat.
pub async fn instance_heartbeat<'e>(
    e: impl PgExecutor<'e>,
    id: InstanceId,
    hostname: &str,
    version: &str,
    features: &[&str],
) -> Result<(), DbError> {
    let features: Vec<String> = features.iter().map(|f| (*f).to_owned()).collect();
    sqlx::query!(
        r#"INSERT INTO control_plane_instances (id, hostname, version, features, features_at,
                                                heartbeat_at)
           VALUES ($1, $2, $3, $4, now(), now())
           ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), hostname = EXCLUDED.hostname,
                                          version = EXCLUDED.version,
                                          features = EXCLUDED.features,
                                          features_at = now()"#,
        id as InstanceId,
        hostname,
        version,
        &features,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Remembers what this release understands (`control_plane_releases`), for
/// a later rollback to it.
pub async fn record_release<'e>(
    e: impl PgExecutor<'e>,
    version: &str,
    features: &[&str],
) -> Result<(), DbError> {
    let features: Vec<String> = features.iter().map(|f| (*f).to_owned()).collect();
    sqlx::query!(
        r#"INSERT INTO control_plane_releases (version, features) VALUES ($1, $2)
           ON CONFLICT (version) DO UPDATE SET features = EXCLUDED.features, seen_at = now()"#,
        version,
        &features,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The releases that ran here and announced `feature`.
pub async fn releases_with<'e>(
    e: impl PgExecutor<'e>,
    feature: &str,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT version FROM control_plane_releases WHERE $1 = ANY(features) ORDER BY version",
        feature,
    )
    .fetch_all(e)
    .await?)
}

/// Live instances (heartbeat at or after `since`) whose release does not
/// announce `feature`: releases before the column write none, and
/// features count only while written with the last heartbeat
/// (`features_at = heartbeat_at`: an older release heartbeating under the
/// same instance ID leaves them behind).
pub async fn live_instances_without<'e>(
    e: impl PgExecutor<'e>,
    since: OffsetDateTime,
    feature: &str,
) -> Result<Vec<(String, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT hostname, version FROM control_plane_instances
           WHERE heartbeat_at >= $1
             AND (features IS NULL OR features_at IS DISTINCT FROM heartbeat_at
                  OR NOT ($2 = ANY(features)))
           ORDER BY started_at"#,
        since,
        feature,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.hostname, r.version))
    .collect())
}

/// Removes this instance's row (clean shutdown).
pub async fn instance_remove<'e>(e: impl PgExecutor<'e>, id: InstanceId) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM control_plane_instances WHERE id = $1",
        id as InstanceId
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Deletes instances whose heartbeat is older than `cutoff`.
pub async fn purge_stale_instances<'e>(
    e: impl PgExecutor<'e>,
    cutoff: OffsetDateTime,
) -> Result<Vec<InstanceId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"DELETE FROM control_plane_instances WHERE heartbeat_at < $1
           RETURNING id AS "id: InstanceId""#,
        cutoff,
    )
    .fetch_all(e)
    .await?)
}

/// Live instances (heartbeat at or after `since`).
pub async fn live_instances<'e>(
    e: impl PgExecutor<'e>,
    since: OffsetDateTime,
) -> Result<Vec<(InstanceId, String, OffsetDateTime)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: InstanceId", hostname, heartbeat_at FROM control_plane_instances
           WHERE heartbeat_at >= $1 ORDER BY started_at"#,
        since,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.id, r.hostname, r.heartbeat_at))
        .collect())
}

// ------------------------------------------------------------ commands

/// State of an agent command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandState {
    /// Queued, not delivered to the agent yet.
    Pending,
    /// Delivered; the agent is executing it.
    Running,
    /// Finished successfully.
    Succeeded,
    /// Finished with an error.
    Failed,
    /// Cancelled.
    Cancelled,
    /// Ran past its deadline.
    TimedOut,
    /// The agent does not know the command kind.
    Unsupported,
}

impl CommandState {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Unsupported => "unsupported",
        }
    }

    /// Parses the database value.
    pub fn parse(s: &str) -> Result<Self, DbError> {
        Ok(match s {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "timed_out" => Self::TimedOut,
            "unsupported" => Self::Unsupported,
            other => return Err(DbError::Decode(format!("unknown command state '{other}'"))),
        })
    }

    /// Whether the command has finished.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Running)
    }
}

/// An agent command row.
#[derive(Debug, Clone)]
pub struct CommandRecord {
    /// ID (the envelope `request_id`).
    pub id: AgentCommandId,
    /// Target server.
    pub server_id: ServerId,
    /// Kind (`ping`, `host_facts`, ...).
    pub kind: String,
    /// Encoded `Command`.
    pub payload: Vec<u8>,
    /// Idempotency key.
    pub idempotency_key: Option<String>,
    /// State.
    pub state: CommandState,
    /// Instance relaying it.
    pub holder_instance: Option<InstanceId>,
    /// Who asked.
    pub requested_by: String,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Delivery deadline.
    pub deliver_by: OffsetDateTime,
    /// Overall deadline.
    pub deadline: Option<OffsetDateTime>,
    /// Delivered at.
    pub started_at: Option<OffsetDateTime>,
    /// Finished at.
    pub finished_at: Option<OffsetDateTime>,
    /// Cancellation requested at.
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// Cancellation reason.
    pub cancel_reason: Option<String>,
    /// Progress percent.
    pub progress_percent: Option<i16>,
    /// Progress message.
    pub progress_message: Option<String>,
    /// Encoded `CommandResult`.
    pub result: Option<Vec<u8>>,
    /// Error code.
    pub error_code: Option<String>,
    /// Error message.
    pub error_message: Option<String>,
    /// Bytes of stored output.
    pub log_bytes: i64,
}

struct CommandRow {
    id: AgentCommandId,
    server_id: ServerId,
    kind: String,
    payload: Vec<u8>,
    idempotency_key: Option<String>,
    state: String,
    holder_instance: Option<InstanceId>,
    requested_by: String,
    created_at: OffsetDateTime,
    deliver_by: OffsetDateTime,
    deadline: Option<OffsetDateTime>,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    cancel_requested_at: Option<OffsetDateTime>,
    cancel_reason: Option<String>,
    progress_percent: Option<i16>,
    progress_message: Option<String>,
    result: Option<Vec<u8>>,
    error_code: Option<String>,
    error_message: Option<String>,
    log_bytes: i64,
}

impl TryFrom<CommandRow> for CommandRecord {
    type Error = DbError;
    fn try_from(r: CommandRow) -> Result<Self, DbError> {
        Ok(Self {
            id: r.id,
            server_id: r.server_id,
            kind: r.kind,
            payload: r.payload,
            idempotency_key: r.idempotency_key,
            state: CommandState::parse(&r.state)?,
            holder_instance: r.holder_instance,
            requested_by: r.requested_by,
            created_at: r.created_at,
            deliver_by: r.deliver_by,
            deadline: r.deadline,
            started_at: r.started_at,
            finished_at: r.finished_at,
            cancel_requested_at: r.cancel_requested_at,
            cancel_reason: r.cancel_reason,
            progress_percent: r.progress_percent,
            progress_message: r.progress_message,
            result: r.result,
            error_code: r.error_code,
            error_message: r.error_message,
            log_bytes: r.log_bytes,
        })
    }
}

/// A command to queue.
#[derive(Debug, Clone)]
pub struct NewCommand<'a> {
    /// ID.
    pub id: AgentCommandId,
    /// Target.
    pub server_id: ServerId,
    /// Kind.
    pub kind: &'a str,
    /// Encoded `Command`.
    pub payload: &'a [u8],
    /// Idempotency key.
    pub idempotency_key: Option<&'a str>,
    /// Who asked (audit-style label).
    pub requested_by: &'a str,
    /// Delivery deadline.
    pub deliver_by: OffsetDateTime,
    /// Overall deadline.
    pub deadline: Option<OffsetDateTime>,
    /// The payload is encrypted (instance data key).
    pub sealed: bool,
    /// The org whose data the payload carries (purged with the org).
    pub org_id: Option<OrgId>,
}

/// Queues a command, or returns the existing one with the same
/// idempotency key for that server (`(record, created)`).
pub async fn insert_command(
    conn: &mut PgConnection,
    c: &NewCommand<'_>,
) -> Result<(CommandRecord, bool), DbError> {
    let inserted = sqlx::query_as!(
        CommandRow,
        r#"INSERT INTO agent_commands (id, server_id, kind, payload, idempotency_key,
                                       requested_by, deliver_by, deadline, payload_sealed, org_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (server_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
           RETURNING id AS "id: AgentCommandId", server_id AS "server_id: ServerId", kind, payload,
           idempotency_key, state, holder_instance AS "holder_instance: InstanceId", requested_by,
           created_at, deliver_by, deadline, started_at, finished_at, cancel_requested_at,
           cancel_reason, progress_percent, progress_message, result, error_code, error_message,
           log_bytes"#,
        c.id as AgentCommandId,
        c.server_id as ServerId,
        c.kind,
        c.payload,
        c.idempotency_key,
        c.requested_by,
        c.deliver_by,
        c.deadline,
        c.sealed,
        c.org_id.map(|o| o.as_uuid()),
    )
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(row) = inserted {
        return Ok((row.try_into()?, true));
    }
    let existing = sqlx::query_as!(
        CommandRow,
        r#"SELECT id AS "id: AgentCommandId", server_id AS "server_id: ServerId", kind, payload,
           idempotency_key, state, holder_instance AS "holder_instance: InstanceId", requested_by,
           created_at, deliver_by, deadline, started_at, finished_at, cancel_requested_at,
           cancel_reason, progress_percent, progress_message, result, error_code, error_message,
           log_bytes FROM agent_commands
         WHERE server_id = $1 AND idempotency_key = $2"#,
        c.server_id as ServerId,
        c.idempotency_key,
    )
    .fetch_one(conn)
    .await?;
    Ok((existing.try_into()?, false))
}

/// Whether a command's payload is sealed (encrypted with the instance data
/// key).
pub async fn command_sealed<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT payload_sealed FROM agent_commands WHERE id = $1",
        id as AgentCommandId,
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// A command by ID.
pub async fn get_command<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
) -> Result<Option<CommandRecord>, DbError> {
    sqlx::query_as!(
        CommandRow,
        r#"SELECT id AS "id: AgentCommandId", server_id AS "server_id: ServerId", kind, payload,
           idempotency_key, state, holder_instance AS "holder_instance: InstanceId", requested_by,
           created_at, deliver_by, deadline, started_at, finished_at, cancel_requested_at,
           cancel_reason, progress_percent, progress_message, result, error_code, error_message,
           log_bytes FROM agent_commands WHERE id = $1"#,
        id as AgentCommandId,
    )
    .fetch_optional(e)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// The command queued for `server` with an idempotency key, if any (a
/// caller that crashed between dispatching and recording it).
pub async fn command_id_by_key<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    key: &str,
) -> Result<Option<AgentCommandId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: AgentCommandId" FROM agent_commands
           WHERE server_id = $1 AND idempotency_key = $2"#,
        server as ServerId,
        key,
    )
    .fetch_optional(e)
    .await?)
}

/// The newest command with an idempotency key, on any server and in any
/// state (what an interrupted job's last attempt dispatched).
pub async fn last_command_by_key<'e>(
    e: impl PgExecutor<'e>,
    key: &str,
) -> Result<Option<CommandRecord>, DbError> {
    sqlx::query_as!(
        CommandRow,
        r#"SELECT id AS "id: AgentCommandId", server_id AS "server_id: ServerId", kind, payload,
           idempotency_key, state, holder_instance AS "holder_instance: InstanceId", requested_by,
           created_at, deliver_by, deadline, started_at, finished_at, cancel_requested_at,
           cancel_reason, progress_percent, progress_message, result, error_code, error_message,
           log_bytes FROM agent_commands
         WHERE idempotency_key = $1 ORDER BY created_at DESC LIMIT 1"#,
        key,
    )
    .fetch_optional(e)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// A pending or running command with an idempotency key, on any server
/// (an earlier attempt of a job whose runner may have changed since).
pub async fn live_command_by_key<'e>(
    e: impl PgExecutor<'e>,
    key: &str,
) -> Result<Option<AgentCommandId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: AgentCommandId" FROM agent_commands
           WHERE state IN ('pending', 'running') AND idempotency_key = $1
           ORDER BY created_at DESC LIMIT 1"#,
        key,
    )
    .fetch_optional(e)
    .await?)
}

/// Claims a pending command for delivery by `instance` over the agent
/// stream `session` (state `running`). Only succeeds while that stream is
/// the server's current one (`servers.session_instance` /
/// `servers.session_id`), so an instance holding a stale stream cannot
/// claim work it cannot deliver. None if another instance claimed it, it
/// was cancelled, it expired, or the stream is not current.
pub async fn claim_command<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
    instance: InstanceId,
    session: Uuid,
) -> Result<Option<CommandRecord>, DbError> {
    sqlx::query_as!(
        CommandRow,
        r#"UPDATE agent_commands SET state = 'running', holder_instance = $2, holder_session = $3,
                                     detached_at = NULL, started_at = now()
           WHERE id = $1 AND state = 'pending' AND cancel_requested_at IS NULL
             AND deliver_by > now()
             AND (kind <> 'github_runner' OR EXISTS (
                 SELECT 1 FROM github_runner_deliverable d WHERE d.command_id = agent_commands.id))
             AND (kind <> 'github_runner_maintenance' OR EXISTS (
                 SELECT 1 FROM github_runner_servers g
                 WHERE g.maintenance_command=agent_commands.id
                   AND (NOT g.maintenance_probe OR g.maintenance_session=$3)))
             AND EXISTS (SELECT 1 FROM servers s
                         WHERE s.id = agent_commands.server_id AND s.removed_at IS NULL
                           AND s.session_instance = $2 AND s.session_id = $3)
           RETURNING id AS "id: AgentCommandId", server_id AS "server_id: ServerId", kind, payload,
           idempotency_key, state, holder_instance AS "holder_instance: InstanceId", requested_by,
           created_at, deliver_by, deadline, started_at, finished_at, cancel_requested_at,
           cancel_reason, progress_percent, progress_message, result, error_code, error_message,
           log_bytes"#,
        id as AgentCommandId,
        instance as InstanceId,
        session,
    )
    .fetch_optional(e)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// IDs of deliverable pending commands for a server, oldest first.
pub async fn pending_commands<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
) -> Result<Vec<AgentCommandId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: AgentCommandId" FROM agent_commands
           WHERE server_id = $1 AND state = 'pending' AND deliver_by > now()
           ORDER BY created_at, id"#,
        server_id as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// After a reconnect: commands the agent still runs (`in_flight`) are
/// re-attached to `instance` and the new stream `session` (also ones that
/// were put back to `pending` because the old stream never acknowledged
/// them); other `running` commands of the server were lost with the old
/// stream and fail. Returns (re-attached, failed).
pub async fn reattach_commands(
    conn: &mut PgConnection,
    server_id: ServerId,
    instance: InstanceId,
    session: Uuid,
    in_flight: &[Uuid],
) -> Result<(Vec<CommandRecord>, Vec<AgentCommandId>), DbError> {
    let reattached = sqlx::query_as!(
        CommandRow,
        r#"UPDATE agent_commands
           SET state = 'running', holder_instance = $2, holder_session = $4, detached_at = NULL,
               started_at = COALESCE(started_at, now())
           WHERE server_id = $1 AND state IN ('running', 'pending') AND id = ANY($3)
           RETURNING id AS "id: AgentCommandId", server_id AS "server_id: ServerId", kind, payload,
           idempotency_key, state, holder_instance AS "holder_instance: InstanceId", requested_by,
           created_at, deliver_by, deadline, started_at, finished_at, cancel_requested_at,
           cancel_reason, progress_percent, progress_message, result, error_code, error_message,
           log_bytes"#,
        server_id as ServerId,
        instance as InstanceId,
        in_flight,
        session,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect::<Result<Vec<CommandRecord>, DbError>>()?;
    let failed = sqlx::query_scalar!(
        r#"UPDATE agent_commands
           SET state = 'failed', finished_at = now(), error_code = 'agent_lost_command',
               error_message = 'The server reconnected without reporting this command. Check whether it ran before trying again.'
           WHERE server_id = $1 AND state = 'running' AND NOT (id = ANY($2))
           RETURNING id AS "id: AgentCommandId""#,
        server_id as ServerId,
        in_flight,
    )
    .fetch_all(conn)
    .await?;
    Ok((reattached, failed))
}

/// Requests cancellation. A pending command is cancelled immediately;
/// a running one is flagged for its holder. Returns the command's state
/// after the request (None if unknown).
pub async fn request_cancel(
    conn: &mut PgConnection,
    id: AgentCommandId,
    reason: &str,
) -> Result<Option<CommandState>, DbError> {
    let state = sqlx::query_scalar!(
        r#"UPDATE agent_commands
           SET cancel_requested_at = COALESCE(cancel_requested_at, now()),
               cancel_reason = COALESCE(cancel_reason, $2),
               state = CASE WHEN state = 'pending' THEN 'cancelled' ELSE state END,
               finished_at = CASE WHEN state = 'pending' THEN now() ELSE finished_at END,
               error_code = CASE WHEN state = 'pending' THEN 'cancelled' ELSE error_code END,
               error_message = CASE WHEN state = 'pending' THEN $2 ELSE error_message END
           WHERE id = $1
           RETURNING state"#,
        id as AgentCommandId,
        reason,
    )
    .fetch_optional(conn)
    .await?;
    state.as_deref().map(CommandState::parse).transpose()
}

/// Records that a running command started a write that must finish
/// (first report wins). Returns false when the command is not running.
pub async fn mark_write_started<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE agent_commands SET write_started_at = COALESCE(write_started_at, now())
           WHERE id = $1 AND state = 'running'"#,
        id as AgentCommandId,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// When a command reported a write that must finish, with its deadline
/// (`None` when it never did, or the command is unknown).
pub async fn write_started<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
) -> Result<Option<WriteStarted>, DbError> {
    Ok(sqlx::query_as!(
        WriteStarted,
        r#"SELECT write_started_at AS "at!", deadline FROM agent_commands
           WHERE id = $1 AND write_started_at IS NOT NULL"#,
        id as AgentCommandId,
    )
    .fetch_optional(e)
    .await?)
}

/// See [`write_started`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteStarted {
    /// When the agent reported it.
    pub at: OffsetDateTime,
    /// The command's overall deadline.
    pub deadline: Option<OffsetDateTime>,
}

/// Records progress of a running command.
pub async fn set_progress<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
    percent: Option<i16>,
    message: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE agent_commands SET progress_percent = $2, progress_message = $3
           WHERE id = $1 AND state = 'running'"#,
        id as AgentCommandId,
        percent,
        message,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Appends output if the command stays under `cap` bytes of stored
/// output. Returns false when the cap was reached (the chunk is dropped).
pub async fn append_log(
    conn: &mut PgConnection,
    id: AgentCommandId,
    stream: &str,
    data: &[u8],
    cap: i64,
) -> Result<bool, DbError> {
    let len = i64::try_from(data.len()).unwrap_or(i64::MAX);
    let seq = sqlx::query_scalar!(
        r#"UPDATE agent_commands SET log_bytes = log_bytes + $2
           WHERE id = $1 AND log_bytes + $2 <= $3
           RETURNING (SELECT COALESCE(max(seq), 0) + 1 FROM agent_command_logs
                      WHERE command_id = $1) AS "seq!""#,
        id as AgentCommandId,
        len,
        cap,
    )
    .fetch_optional(&mut *conn)
    .await?;
    let Some(seq) = seq else {
        return Ok(false);
    };
    sqlx::query!(
        "INSERT INTO agent_command_logs (command_id, seq, stream, data) VALUES ($1, $2, $3, $4)",
        id as AgentCommandId,
        seq,
        stream,
        data,
    )
    .execute(conn)
    .await?;
    Ok(true)
}

/// Replaces the data of one stored output chunk (used to scrub secret
/// values out of it).
pub async fn replace_log_chunk(
    conn: &mut PgConnection,
    id: AgentCommandId,
    seq: i32,
    data: &[u8],
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE agent_command_logs SET data = $3 WHERE command_id = $1 AND seq = $2",
        id as AgentCommandId,
        seq,
        data,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// One stored output chunk.
#[derive(Debug, Clone)]
pub struct CommandLog {
    /// Sequence number (1-based).
    pub seq: i32,
    /// `stdout`, `stderr` or `system`.
    pub stream: String,
    /// Bytes.
    pub data: Vec<u8>,
    /// When it arrived.
    pub at: OffsetDateTime,
}

/// Output chunks after `after_seq`.
pub async fn command_logs<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
    after_seq: i32,
) -> Result<Vec<CommandLog>, DbError> {
    Ok(sqlx::query_as!(
        CommandLog,
        r#"SELECT seq, stream, data, at FROM agent_command_logs
           WHERE command_id = $1 AND seq > $2 ORDER BY seq"#,
        id as AgentCommandId,
        after_seq,
    )
    .fetch_all(e)
    .await?)
}

/// The terminal outcome of a command.
#[derive(Debug, Clone)]
pub struct CommandOutcome<'a> {
    /// Terminal state.
    pub state: CommandState,
    /// Encoded `CommandResult`.
    pub result: Option<&'a [u8]>,
    /// Error code.
    pub error_code: Option<&'a str>,
    /// Error message.
    pub error_message: Option<&'a str>,
}

/// Finishes a command that has not finished yet. Returns whether it did.
pub async fn finish_command<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
    o: &CommandOutcome<'_>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE agent_commands
           SET state = $2, result = $3, error_code = $4, error_message = $5, finished_at = now()
           WHERE id = $1 AND state IN ('pending', 'running')"#,
        id as AgentCommandId,
        o.state.as_str(),
        o.result,
        o.error_code,
        o.error_message,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Records the result of a command the agent finished while its stream was
/// down (delivered from its outbox on a later stream, possibly to another
/// instance). Applies to the server's own commands that have not finished,
/// or that were failed only because the stream ended. Returns whether it
/// did.
pub async fn finish_orphan<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    id: AgentCommandId,
    o: &CommandOutcome<'_>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE agent_commands
           SET state = $3, result = $4, error_code = $5, error_message = $6, finished_at = now()
           WHERE id = $1 AND server_id = $2
             AND (state IN ('pending', 'running')
                  OR (state = 'failed'
                      AND error_code IN ('agent_lost_command', 'agent_disconnected')))"#,
        id as AgentCommandId,
        server_id as ServerId,
        o.state.as_str(),
        o.result,
        o.error_code,
        o.error_message,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Backstop run by the leader: fails pending commands nobody could deliver
/// in time, times out running commands past `deadline + grace`, fails
/// running commands whose holder instance is gone, and fails running
/// commands whose agent stream ended (or was superseded) more than
/// `detach_grace` ago without the agent re-attaching them on its current
/// stream (`agent_disconnected`). Returns the IDs touched.
///
/// A running command that reported a write that must finish
/// (`write_started_at`, a restore writing its target) is left alone until
/// `write_hold` past its deadline: the agent never drops such a write, so
/// the control plane waits for its answer instead of declaring it over
/// while it still writes (DS 7–8 N6).
pub async fn expire_commands<'e>(
    e: impl PgExecutor<'e>,
    grace: time::Duration,
    detach_grace: time::Duration,
    live_since: OffsetDateTime,
    write_hold: time::Duration,
) -> Result<Vec<AgentCommandId>, DbError> {
    let grace_secs = grace.as_seconds_f64();
    let detach_secs = detach_grace.as_seconds_f64();
    let hold_secs = write_hold.as_seconds_f64();
    Ok(sqlx::query_scalar!(
        r#"WITH due AS (
               SELECT c.id,
                      CASE
                          WHEN c.state = 'pending' THEN
                              CASE WHEN c.deliver_by < now() THEN 'agent_unavailable' END
                          WHEN c.write_started_at IS NOT NULL
                               AND COALESCE(c.deadline, c.write_started_at)
                                   + make_interval(secs => $4) >= now()
                              THEN NULL
                          WHEN c.deadline IS NOT NULL
                               AND c.deadline + make_interval(secs => $1) < now()
                              THEN 'timed_out'
                          -- A runner continues processing GitHub work without the control
                          -- stream. Preserve its lease and dedication guard until the next
                          -- Hello reconciles in-flight IDs, or its bounded deadline passes.
                          WHEN c.kind = 'github_runner' AND c.deadline IS NOT NULL THEN NULL
                          WHEN c.started_at < now() - make_interval(secs => $1)
                               AND (c.holder_instance IS NULL OR c.holder_instance NOT IN
                                    (SELECT id FROM control_plane_instances
                                     WHERE heartbeat_at >= $3))
                              THEN 'control_plane_instance_lost'
                          WHEN c.holder_session IS NOT NULL
                               AND c.holder_session IS DISTINCT FROM s.session_id
                               AND COALESCE(c.detached_at, c.started_at)
                                   < now() - make_interval(secs => $2)
                              THEN 'agent_disconnected'
                          WHEN c.detached_at IS NOT NULL
                               AND c.detached_at < now() - make_interval(secs => $2)
                              THEN 'agent_disconnected'
                      END AS code
               FROM agent_commands c
               LEFT JOIN servers s ON s.id = c.server_id
               WHERE c.state IN ('pending', 'running')
           )
           UPDATE agent_commands a
           SET state = CASE WHEN due.code = 'timed_out' THEN 'timed_out' ELSE 'failed' END,
               error_code = due.code,
               error_message = CASE due.code
                   WHEN 'agent_unavailable'
                       THEN 'The server didn’t connect in time to receive the command.'
                   WHEN 'timed_out' THEN 'The command timed out.'
                   WHEN 'control_plane_instance_lost'
                       THEN 'The main Kubeify server stopped while sending this command.'
                   ELSE 'The server disconnected and didn’t resume this command.' END,
               finished_at = now()
           FROM due
           WHERE a.id = due.id AND due.code IS NOT NULL AND a.state IN ('pending', 'running')
           RETURNING a.id AS "id: AgentCommandId""#,
        grace_secs,
        detach_secs,
        live_since,
        hold_secs,
    )
    .fetch_all(e)
    .await?)
}

/// An org is being deleted: its pending commands are cancelled (never
/// delivered) and its running ones lose their payload and are asked to
/// stop, so none of its secrets outlive it in `agent_commands` (finished
/// commands keep no payload at all: a trigger empties it). Returns the
/// running commands to signal.
pub async fn purge_org_commands(
    conn: &mut PgConnection,
    org_id: OrgId,
) -> Result<Vec<AgentCommandId>, DbError> {
    sqlx::query!(
        r#"UPDATE agent_commands
           SET state = 'cancelled', error_code = 'org_deleted',
               error_message = 'The organization was deleted.', finished_at = now()
           WHERE org_id = $1 AND state = 'pending'"#,
        org_id.as_uuid(),
    )
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_scalar!(
        r#"UPDATE agent_commands
           SET payload = ''::bytea,
               cancel_requested_at = COALESCE(cancel_requested_at, now()),
               cancel_reason = COALESCE(cancel_reason, 'The organization was deleted.')
           WHERE org_id = $1 AND state = 'running'
           RETURNING id AS "id: AgentCommandId""#,
        org_id.as_uuid(),
    )
    .fetch_all(&mut *conn)
    .await?)
}

/// Deletes finished commands (and their output) older than `before`.
pub async fn prune_commands<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM agent_commands WHERE finished_at IS NOT NULL AND finished_at < $1",
        before,
    )
    .execute(e)
    .await?
    .rows_affected())
}

// ------------------------------------------------------------- metrics

/// One health sample.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricsSample {
    /// Server.
    pub server_id: ServerId,
    /// Sample time.
    pub at: OffsetDateTime,
    /// CPU utilisation (0–100).
    pub cpu_percent: f32,
    /// 1-minute load average.
    pub load_1: f32,
    /// Memory total.
    pub memory_total_bytes: i64,
    /// Memory available.
    pub memory_available_bytes: i64,
    /// Root filesystem size.
    pub disk_total_bytes: i64,
    /// Root filesystem free.
    pub disk_available_bytes: i64,
    /// Docker data size, if measured.
    pub docker_disk_bytes: Option<i64>,
    /// Docker reclaimable bytes, if measured.
    pub docker_reclaimable_bytes: Option<i64>,
}

/// Stores a sample (a duplicate timestamp is ignored).
pub async fn insert_metrics<'e>(e: impl PgExecutor<'e>, m: &MetricsSample) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO server_metrics (server_id, at, cpu_percent, load_1, memory_total_bytes,
                                       memory_available_bytes, disk_total_bytes,
                                       disk_available_bytes, docker_disk_bytes,
                                       docker_reclaimable_bytes)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (server_id, at) DO NOTHING"#,
        m.server_id as ServerId,
        m.at,
        m.cpu_percent,
        m.load_1,
        m.memory_total_bytes,
        m.memory_available_bytes,
        m.disk_total_bytes,
        m.disk_available_bytes,
        m.docker_disk_bytes,
        m.docker_reclaimable_bytes,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Samples of a server since `since`, oldest first, at most `limit`
/// (the most recent ones).
pub async fn metrics_since<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    since: OffsetDateTime,
    limit: i64,
) -> Result<Vec<MetricsSample>, DbError> {
    let mut rows = sqlx::query_as!(
        MetricsSample,
        r#"SELECT server_id AS "server_id: ServerId", at, cpu_percent, load_1,
                  memory_total_bytes, memory_available_bytes, disk_total_bytes,
                  disk_available_bytes, docker_disk_bytes, docker_reclaimable_bytes
           FROM server_metrics WHERE server_id = $1 AND at >= $2
           ORDER BY at DESC LIMIT $3"#,
        server_id as ServerId,
        since,
        limit,
    )
    .fetch_all(e)
    .await?;
    rows.reverse();
    Ok(rows)
}

/// The latest sample of each server.
pub async fn latest_metrics<'e>(e: impl PgExecutor<'e>) -> Result<Vec<MetricsSample>, DbError> {
    Ok(sqlx::query_as!(
        MetricsSample,
        // One index probe per server (primary key `(server_id, at)`), not a
        // sort of every sample of the last day: with 100 servers and the
        // default 60 s interval that was ~144k rows per `GET /servers`
        // (93 ms vs 2 ms measured, Phase 10 load test).
        r#"SELECT m.server_id AS "server_id: ServerId", m.at, m.cpu_percent, m.load_1,
                  m.memory_total_bytes, m.memory_available_bytes, m.disk_total_bytes,
                  m.disk_available_bytes, m.docker_disk_bytes, m.docker_reclaimable_bytes
           FROM servers s
           CROSS JOIN LATERAL (
               SELECT * FROM server_metrics sm
               WHERE sm.server_id = s.id AND sm.at > now() - interval '1 day'
               ORDER BY sm.at DESC
               LIMIT 1
           ) m
           ORDER BY m.server_id"#,
    )
    .fetch_all(e)
    .await?)
}

/// Deletes samples older than `before`.
pub async fn prune_metrics<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM server_metrics WHERE at < $1", before)
            .execute(e)
            .await?
            .rows_affected(),
    )
}

// -------------------------------------------------------------- events

/// A server lifecycle event.
#[derive(Debug, Clone)]
pub struct ServerEvent {
    /// Sequence ID.
    pub id: i64,
    /// Server.
    pub server_id: ServerId,
    /// `enrolled`, `online`, `offline`, `cert_renewed`, `cert_expiring`,
    /// `removed`, `decommissioned`.
    pub kind: String,
    /// Plain-language detail.
    pub message: String,
    /// When.
    pub at: OffsetDateTime,
    /// Recording instance.
    pub instance: Option<InstanceId>,
}

/// Records an event.
pub async fn insert_event<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    kind: &str,
    message: &str,
    instance: Option<InstanceId>,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO server_events (server_id, kind, message, instance) VALUES ($1, $2, $3, $4)",
        server_id as ServerId,
        kind,
        message,
        instance as Option<InstanceId>,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the server's `decommissioned` event unless it has one: a
/// removed server is decommissioned once, however many instances (or
/// concurrent revocations) saw its stream. Serialized on the server's row
/// (the check runs after the lock, in its own snapshot). Returns whether
/// it was recorded.
pub async fn insert_decommissioned_once(
    conn: &mut PgConnection,
    server_id: ServerId,
    message: &str,
    instance: Option<InstanceId>,
) -> Result<bool, DbError> {
    use sqlx::Connection as _;
    let mut tx = conn.begin().await?;
    sqlx::query!(
        "SELECT id FROM servers WHERE id = $1 FOR NO KEY UPDATE",
        server_id as ServerId
    )
    .fetch_optional(&mut *tx)
    .await?;
    let inserted = sqlx::query!(
        "INSERT INTO server_events (server_id, kind, message, instance)
         SELECT $1, 'decommissioned', $2, $3
          WHERE NOT EXISTS (SELECT 1 FROM server_events
                             WHERE server_id = $1 AND kind = 'decommissioned')",
        server_id as ServerId,
        message,
        instance as Option<InstanceId>,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    tx.commit().await?;
    Ok(inserted)
}

/// Recent events of a server, newest first.
pub async fn list_events<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    limit: i64,
) -> Result<Vec<ServerEvent>, DbError> {
    Ok(sqlx::query_as!(
        ServerEvent,
        r#"SELECT id, server_id AS "server_id: ServerId", kind, message, at,
                  instance AS "instance: InstanceId"
           FROM server_events WHERE server_id = $1 ORDER BY at DESC, id DESC LIMIT $2"#,
        server_id as ServerId,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// When the last event of `kind` was recorded for a server.
pub async fn last_event_at<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    kind: &str,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT max(at) FROM server_events WHERE server_id = $1 AND kind = $2",
        server_id as ServerId,
        kind,
    )
    .fetch_one(e)
    .await?)
}

/// Whether one of the server's `limit` most recent `kind` events of the
/// last day has exactly `message` (deduplicating flapping errors).
pub async fn recent_event_with_message<'e>(
    e: impl PgExecutor<'e>,
    server_id: ServerId,
    kind: &str,
    message: &str,
    limit: i64,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM (
                   SELECT message FROM server_events
                   WHERE server_id = $1 AND kind = $2 AND at > now() - interval '1 day'
                   ORDER BY at DESC LIMIT $4
               ) r WHERE r.message = $3
           ) AS "found!""#,
        server_id as ServerId,
        kind,
        message,
        limit,
    )
    .fetch_one(e)
    .await?)
}

/// Deletes events older than `before`.
pub async fn prune_events<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM server_events WHERE at < $1", before)
            .execute(e)
            .await?
            .rows_affected(),
    )
}

/// Puts a claimed command that never reached the agent back to `pending`
/// (the stream `session` that claimed it failed before the agent
/// acknowledged it). The holder of the server's current stream delivers it
/// again.
pub async fn unclaim_command<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
    session: Uuid,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE agent_commands SET state = 'pending', holder_instance = NULL,
                                     holder_session = NULL, started_at = NULL
           WHERE id = $1 AND state = 'running' AND holder_session = $2"#,
        id as AgentCommandId,
        session,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// The stream `session` that was relaying a running (acknowledged) command
/// ended: remember when, so the agents leader can fail it if the agent does
/// not re-attach it on a new stream in time.
pub async fn detach_command<'e>(
    e: impl PgExecutor<'e>,
    id: AgentCommandId,
    session: Uuid,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE agent_commands SET detached_at = now()
           WHERE id = $1 AND state = 'running' AND holder_session = $2 AND detached_at IS NULL"#,
        id as AgentCommandId,
        session,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// ------------------------------------------- certificate possession (acks)

/// Which certificates of a server may open streams or renew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertState {
    /// Serial of the current certificate.
    pub current_serial: Option<String>,
    /// Serial of the newest certificate the agent proved it holds.
    pub acked_serial: Option<String>,
    /// The server was removed.
    pub removed: bool,
}

/// The certificate state of a server (`None`: unknown server).
pub async fn cert_state<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<CertState>, DbError> {
    let row = sqlx::query!(
        r#"SELECT cert_serial, cert_acked_serial, removed_at IS NOT NULL AS "removed!"
           FROM servers WHERE id = $1"#,
        server as ServerId,
    )
    .fetch_optional(e)
    .await?;
    Ok(row.map(|r| CertState {
        current_serial: r.cert_serial,
        acked_serial: r.cert_acked_serial,
        removed: r.removed,
    }))
}

/// Certificates issued to `server` after the one with `serial` (its
/// unacknowledged successors): how many, and when the first was issued.
pub async fn successors_of<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    serial: &str,
) -> Result<(i64, Option<OffsetDateTime>), DbError> {
    let r = sqlx::query!(
        r#"SELECT count(*) AS "n!", min(c.issued_at) AS first
           FROM server_certificates c
           WHERE c.server_id = $1
             AND c.issued_at > (SELECT issued_at FROM server_certificates
                                WHERE server_id = $1 AND serial = $2)"#,
        server as ServerId,
        serial,
    )
    .fetch_one(e)
    .await?;
    Ok((r.n, r.first))
}

/// Records that the agent holds the certificate `serial` — only if it is
/// still the server's current one. Returns whether it was.
pub async fn ack_certificate<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    serial: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE servers SET cert_acked_serial = $2
           WHERE id = $1 AND cert_serial = $2 AND removed_at IS NULL"#,
        server as ServerId,
        serial,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Servers that enrolled before `before` and never connected (status
/// `pending`), oldest first, at most `limit`.
pub async fn stale_pending_servers<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<(ServerId, String)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: ServerId", name FROM servers
           WHERE status = 'pending' AND removed_at IS NULL AND enrolled_at < $1
           ORDER BY enrolled_at LIMIT $2"#,
        before,
        limit,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.name)).collect())
}

/// Dedicates a server to an org (`None`: back to the shared pool).
pub async fn set_dedicated_org<'e>(
    e: impl PgExecutor<'e>,
    id: ServerId,
    org: Option<OrgId>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET dedicated_org_id = $2, updated_at = now() WHERE id = $1",
        id as ServerId,
        org.map(|o| o.as_uuid())
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The org a server is dedicated to (`None`: shared, or no such server).
pub async fn dedicated_org<'e>(
    e: impl PgExecutor<'e>,
    id: ServerId,
) -> Result<Option<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT dedicated_org_id AS "org: OrgId" FROM servers WHERE id = $1"#,
        id as ServerId
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Orgs with resources placed on a server, deleted ones that can still
/// be restored included (a restored resource keeps its server, final
/// council round 2, Sol #1).
pub async fn orgs_on_server<'e>(
    e: impl PgExecutor<'e>,
    id: ServerId,
) -> Result<Vec<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT org_id AS "org_id!: OrgId" FROM resources
           WHERE server_id = $1"#,
        id as ServerId
    )
    .fetch_all(e)
    .await?)
}
