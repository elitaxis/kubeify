//! The private mesh: instance settings, overlay address allocation and the
//! per-server network status reported by agents (migration
//! `20261205120000_mesh.sql`).
//!
//! The provider-specific node state itself lives in `servers.mesh`
//! (owned by the control plane's mesh allocator).

use kubeify_core::{ServerId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::DbError;

/// `NOTIFY` channel: the mesh revision changed (payload: the revision).
pub const CHANNEL_MESH: &str = "kubeify_mesh";

/// The `mesh_settings` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSettings {
    /// `none`, `wireguard`, `tailscale`.
    pub provider: String,
    /// Overlay CIDR (WireGuard).
    pub overlay_cidr: Option<String>,
    /// WireGuard UDP port.
    pub listen_port: i32,
    /// Key rotation interval in seconds (0 = never).
    pub rotation_interval_secs: i64,
    /// Current revision.
    pub revision: i64,
    /// Headscale URL.
    pub tailscale_login_server: Option<String>,
    /// Tags.
    pub tailscale_tags: Vec<String>,
    /// Encrypted auth key.
    pub tailscale_auth_key: Option<Vec<u8>>,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Reads the settings row.
pub async fn settings<'e>(e: impl PgExecutor<'e>) -> Result<Option<MeshSettings>, DbError> {
    Ok(sqlx::query_as!(
        MeshSettings,
        r#"SELECT provider, overlay_cidr, listen_port, rotation_interval_secs, revision,
                  tailscale_login_server, tailscale_tags, tailscale_auth_key, updated_at
           FROM mesh_settings"#
    )
    .fetch_optional(e)
    .await?)
}

/// Reads and locks the settings row (serializes allocations and changes).
pub async fn lock_settings(conn: &mut PgConnection) -> Result<Option<MeshSettings>, DbError> {
    Ok(sqlx::query_as!(
        MeshSettings,
        r#"SELECT provider, overlay_cidr, listen_port, rotation_interval_secs, revision,
                  tailscale_login_server, tailscale_tags, tailscale_auth_key, updated_at
           FROM mesh_settings FOR UPDATE"#
    )
    .fetch_optional(conn)
    .await?)
}

/// Initial settings (first start of a control plane with a provider).
#[derive(Debug, Clone)]
pub struct NewMeshSettings<'a> {
    /// Provider.
    pub provider: &'a str,
    /// Overlay CIDR.
    pub overlay_cidr: Option<&'a str>,
    /// UDP port.
    pub listen_port: i32,
    /// Rotation interval.
    pub rotation_interval_secs: i64,
    /// Headscale URL.
    pub tailscale_login_server: Option<&'a str>,
    /// Encrypted auth key.
    pub tailscale_auth_key: Option<&'a [u8]>,
}

/// Creates the settings row unless it exists; returns the stored row
/// (which may differ from `s` when another instance created it first).
pub async fn init_settings(
    conn: &mut PgConnection,
    s: &NewMeshSettings<'_>,
) -> Result<MeshSettings, DbError> {
    sqlx::query!(
        r#"INSERT INTO mesh_settings (provider, overlay_cidr, listen_port, rotation_interval_secs,
                                      tailscale_login_server, tailscale_auth_key)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (id) DO NOTHING"#,
        s.provider,
        s.overlay_cidr,
        s.listen_port,
        s.rotation_interval_secs,
        s.tailscale_login_server,
        s.tailscale_auth_key,
    )
    .execute(&mut *conn)
    .await?;
    settings(&mut *conn)
        .await?
        .ok_or_else(|| DbError::Decode("mesh settings row missing after insert".into()))
}

/// Changes to the settings (`None` = keep).
#[derive(Debug, Clone, Default)]
pub struct SettingsChange<'a> {
    /// New overlay CIDR.
    pub overlay_cidr: Option<&'a str>,
    /// New rotation interval.
    pub rotation_interval_secs: Option<i64>,
    /// New Headscale URL (`Some(None)` clears it).
    pub tailscale_login_server: Option<Option<&'a str>>,
    /// New tags.
    pub tailscale_tags: Option<&'a [String]>,
    /// New encrypted auth key (`Some(None)` clears it).
    pub tailscale_auth_key: Option<Option<&'a [u8]>>,
    /// Who changed it.
    pub by: Option<UserId>,
}

/// Applies a change and bumps the revision (with `NOTIFY`).
pub async fn update_settings(
    conn: &mut PgConnection,
    c: &SettingsChange<'_>,
) -> Result<i64, DbError> {
    sqlx::query!(
        r#"UPDATE mesh_settings SET
               overlay_cidr = COALESCE($1, overlay_cidr),
               rotation_interval_secs = COALESCE($2, rotation_interval_secs),
               tailscale_login_server = CASE WHEN $3 THEN $4 ELSE tailscale_login_server END,
               tailscale_tags = COALESCE($5, tailscale_tags),
               tailscale_auth_key = CASE WHEN $6 THEN $7 ELSE tailscale_auth_key END,
               updated_by = $8,
               updated_at = now()"#,
        c.overlay_cidr,
        c.rotation_interval_secs,
        c.tailscale_login_server.is_some(),
        c.tailscale_login_server.flatten(),
        c.tailscale_tags,
        c.tailscale_auth_key.is_some(),
        c.tailscale_auth_key.flatten(),
        c.by as Option<UserId>,
    )
    .execute(&mut *conn)
    .await?;
    bump_revision(conn).await
}

/// Sets the WireGuard UDP port and bumps the revision (with `NOTIFY`).
/// Only while no node has applied an address
/// ([`applied_address_count`]).
pub async fn set_listen_port(conn: &mut PgConnection, port: i32) -> Result<i64, DbError> {
    sqlx::query!(
        "UPDATE mesh_settings SET listen_port = $1, updated_at = now()",
        port
    )
    .execute(&mut *conn)
    .await?;
    bump_revision(conn).await
}

/// Number of (non-removed) servers whose agent reported an applied mesh
/// address.
pub async fn applied_address_count<'e>(e: impl PgExecutor<'e>) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM server_network_status n
           JOIN servers s ON s.id = n.server_id
           WHERE s.removed_at IS NULL
             AND COALESCE(n.mesh_status->>'overlay_address', '') <> ''"#
    )
    .fetch_one(e)
    .await?)
}

/// Increments the revision and notifies every instance (delivered at
/// commit). Returns the new revision.
pub async fn bump_revision(conn: &mut PgConnection) -> Result<i64, DbError> {
    let rev =
        sqlx::query_scalar!("UPDATE mesh_settings SET revision = revision + 1 RETURNING revision")
            .fetch_optional(&mut *conn)
            .await?
            .unwrap_or(0);
    crate::servers::notify(&mut *conn, CHANNEL_MESH, &rev.to_string()).await?;
    Ok(rev)
}

/// Every overlay address ever handed out (text form) and whether it is
/// still in use.
pub async fn addresses<'e>(e: impl PgExecutor<'e>) -> Result<Vec<(String, bool)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT host(address) AS "address!", (released_at IS NULL) AS "active!"
           FROM mesh_addresses"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.address, r.active)).collect())
}

/// Number of addresses in use (the CIDR is locked once this is non-zero).
pub async fn active_address_count<'e>(e: impl PgExecutor<'e>) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM mesh_addresses WHERE released_at IS NULL"#
    )
    .fetch_one(e)
    .await?)
}

/// Hands `address` to `server`. A retired address being reused is taken
/// over; assigning a server the address it already holds is a no-op. An
/// address another server still holds is a [`DbError::Conflict`] (never a
/// silent success that leaves two servers believing they own it).
pub async fn assign_address(
    conn: &mut PgConnection,
    address: &str,
    server: ServerId,
) -> Result<(), DbError> {
    let affected = sqlx::query!(
        r#"INSERT INTO mesh_addresses (address, server_id) VALUES ($1::text::inet, $2)
           ON CONFLICT (address) DO UPDATE
               SET server_id = EXCLUDED.server_id,
                   allocated_at = CASE WHEN mesh_addresses.released_at IS NULL
                                       THEN mesh_addresses.allocated_at ELSE now() END,
                   released_at = NULL
               WHERE mesh_addresses.released_at IS NOT NULL
                  OR mesh_addresses.server_id = EXCLUDED.server_id"#,
        address,
        server as ServerId,
    )
    .execute(conn)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(DbError::Conflict(format!(
            "Another server already uses the private address {address}."
        )));
    }
    Ok(())
}

/// The oldest retired address (reused only when the range is exhausted).
pub async fn oldest_released<'e>(e: impl PgExecutor<'e>) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT host(address) AS "address!" FROM mesh_addresses
           WHERE released_at IS NOT NULL ORDER BY released_at LIMIT 1"#
    )
    .fetch_optional(e)
    .await?)
}

/// Retires the server's address. Returns it, if it had one.
pub async fn release_address(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE mesh_addresses SET released_at = now()
           WHERE server_id = $1 AND released_at IS NULL
           RETURNING host(address) AS "address!""#,
        server as ServerId,
    )
    .fetch_optional(conn)
    .await?)
}

/// A server's mesh membership as stored in `servers.mesh`.
#[derive(Debug, Clone, PartialEq)]
pub struct MeshMember {
    /// Server.
    pub server_id: ServerId,
    /// Name.
    pub name: String,
    /// Control-plane host.
    pub is_control_plane: bool,
    /// Online right now.
    pub online: bool,
    /// Address it enrolled from.
    pub enrolled_from: String,
    /// `servers.mesh`.
    pub mesh: Value,
}

/// Every server in the pool whose `servers.mesh` names `provider`.
pub async fn members<'e>(
    e: impl PgExecutor<'e>,
    provider: &str,
) -> Result<Vec<MeshMember>, DbError> {
    Ok(sqlx::query_as!(
        MeshMember,
        r#"SELECT id AS "server_id: ServerId", name, is_control_plane,
                  (status = 'online') AS "online!", enrolled_from, mesh
           FROM servers
           WHERE removed_at IS NULL AND mesh->>'provider' = $1
           ORDER BY enrolled_at, id"#,
        provider,
    )
    .fetch_all(e)
    .await?)
}

/// Reads and locks one server's `servers.mesh` (not removed).
pub async fn lock_member(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT mesh FROM servers WHERE id = $1 AND removed_at IS NULL FOR UPDATE",
        server as ServerId,
    )
    .fetch_optional(conn)
    .await?)
}

/// Replaces one server's `servers.mesh`.
pub async fn set_member<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    mesh: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET mesh = $2, updated_at = now() WHERE id = $1",
        server as ServerId,
        mesh,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The address a server enrolled from.
pub async fn enrolled_from<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT enrolled_from FROM servers WHERE id = $1",
        server as ServerId,
    )
    .fetch_optional(e)
    .await?)
}

/// Agent-reported network status of one server.
#[derive(Debug, Clone, PartialEq)]
pub struct NetworkStatus {
    /// Server.
    pub server_id: ServerId,
    /// Last mesh status (JSON).
    pub mesh_status: Option<Value>,
    /// When.
    pub mesh_reported_at: Option<OffsetDateTime>,
    /// Revision the agent applied last.
    pub applied_revision: i64,
    /// Last firewall status (JSON).
    pub firewall_status: Option<Value>,
    /// When.
    pub firewall_reported_at: Option<OffsetDateTime>,
}

/// Records a mesh status report.
pub async fn record_mesh_status<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    status: &Value,
    applied_revision: i64,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO server_network_status (server_id, mesh_status, mesh_reported_at, applied_revision)
           VALUES ($1, $2, now(), $3)
           ON CONFLICT (server_id) DO UPDATE
               SET mesh_status = EXCLUDED.mesh_status, mesh_reported_at = now(),
                   applied_revision = GREATEST(server_network_status.applied_revision,
                                               EXCLUDED.applied_revision)"#,
        server as ServerId,
        status,
        applied_revision,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a firewall status report.
pub async fn record_firewall_status<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    status: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO server_network_status (server_id, firewall_status, firewall_reported_at)
           VALUES ($1, $2, now())
           ON CONFLICT (server_id) DO UPDATE
               SET firewall_status = EXCLUDED.firewall_status, firewall_reported_at = now()"#,
        server as ServerId,
        status,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One server's reported status.
pub async fn network_status<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<NetworkStatus>, DbError> {
    Ok(sqlx::query_as!(
        NetworkStatus,
        r#"SELECT server_id AS "server_id: ServerId", mesh_status, mesh_reported_at,
                  applied_revision, firewall_status, firewall_reported_at
           FROM server_network_status WHERE server_id = $1"#,
        server as ServerId,
    )
    .fetch_optional(e)
    .await?)
}

/// What a control-plane server's agent last reported about its mesh
/// interface (`server_network_status.mesh_status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneReport {
    /// Server.
    pub server_id: ServerId,
    /// Reported overlay address (CIDR notation; empty = none).
    pub overlay_address: String,
    /// Reported mesh error (empty = working).
    pub error: String,
}

/// The latest mesh report of every (non-removed) control-plane server
/// that sent one.
pub async fn control_plane_reports<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<ControlPlaneReport>, DbError> {
    Ok(sqlx::query_as!(
        ControlPlaneReport,
        r#"SELECT s.id AS "server_id: ServerId",
                  COALESCE(n.mesh_status->>'overlay_address', '') AS "overlay_address!",
                  COALESCE(n.mesh_status->>'error', '') AS "error!"
           FROM servers s
           JOIN server_network_status n ON n.server_id = s.id
           WHERE s.is_control_plane AND s.removed_at IS NULL AND n.mesh_status IS NOT NULL
           ORDER BY s.id"#,
    )
    .fetch_all(e)
    .await?)
}

/// A control-plane server's latest mesh report with its time (the
/// liveness of the mesh-only agent control route).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneMeshReport {
    /// Server.
    pub server_id: ServerId,
    /// Reported overlay address (CIDR notation; empty = none).
    pub overlay_address: String,
    /// Reported mesh error (empty = working).
    pub error: String,
    /// When it was reported.
    pub reported_at: OffsetDateTime,
}

/// The latest mesh report of every (non-removed) control-plane server
/// that sent one, with its time.
pub async fn control_plane_mesh_reports<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<ControlPlaneMeshReport>, DbError> {
    Ok(sqlx::query_as!(
        ControlPlaneMeshReport,
        r#"SELECT s.id AS "server_id: ServerId",
                  COALESCE(n.mesh_status->>'overlay_address', '') AS "overlay_address!",
                  COALESCE(n.mesh_status->>'error', '') AS "error!",
                  n.mesh_reported_at AS "reported_at!"
           FROM servers s
           JOIN server_network_status n ON n.server_id = s.id
           WHERE s.is_control_plane AND s.removed_at IS NULL AND n.mesh_status IS NOT NULL
             AND n.mesh_reported_at IS NOT NULL
           ORDER BY s.id"#,
    )
    .fetch_all(e)
    .await?)
}

/// Whether a (non-removed) server is a control-plane host.
pub async fn is_control_plane<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT is_control_plane FROM servers WHERE id = $1 AND removed_at IS NULL",
        server as ServerId,
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// Applied revision of every server that reported one.
pub async fn applied_revisions<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(ServerId, i64)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT server_id AS "server_id: ServerId", applied_revision FROM server_network_status"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.server_id, r.applied_revision))
        .collect())
}

/// Another (non-removed) server that holds one of `keys` as its current or
/// prepared WireGuard key (`mesh_keys`), if any.
pub async fn wireguard_key_owner<'e>(
    e: impl PgExecutor<'e>,
    keys: &[Vec<u8>],
    except: ServerId,
) -> Result<Option<ServerId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT server_id AS "server_id: ServerId" FROM mesh_keys
           WHERE public_key = ANY($1) AND server_id <> $2
           LIMIT 1"#,
        keys,
        except as ServerId,
    )
    .fetch_optional(e)
    .await?)
}

/// Another server in the pool that reported `address` as its tailnet
/// address, if any.
pub async fn tailnet_address_owner<'e>(
    e: impl PgExecutor<'e>,
    address: &str,
    except: ServerId,
) -> Result<Option<ServerId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: ServerId" FROM servers
           WHERE removed_at IS NULL AND mesh->>'provider' = 'tailscale'
             AND mesh->>'address' = $1 AND id <> $2
           LIMIT 1"#,
        address,
        except as ServerId,
    )
    .fetch_optional(e)
    .await?)
}
