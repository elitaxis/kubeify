//! Placement (D11) and host port allocation (spec §6) against the
//! database.

use std::collections::{BTreeMap, BTreeSet};

use kubeify_core::deploy::placement::{self, Candidate};
use kubeify_core::deploy::ports::{self as core_ports, PortAllocError};
use kubeify_core::deploy::spec::{Placement, ResourceSpec};
use kubeify_core::{Error as CoreError, ResourceId, ServerId};
use kubeify_db::deploy as db;
use kubeify_db::servers::{self as servers_db, ServerStatus};
use sqlx::PgConnection;

use crate::error::ApiError;

fn conflict(msg: impl Into<String>) -> ApiError {
    CoreError::Conflict(msg.into()).into()
}

/// Picks the server for a resource: the requested one (must exist and not
/// be removed), or the best online one.
pub async fn pick(
    conn: &mut PgConnection,
    placement: &Placement,
    spec: &ResourceSpec,
) -> Result<ServerId, ApiError> {
    if let Some(id) = placement.server_id {
        let id = ServerId::from_uuid(id);
        return match servers_db::get_server(&mut *conn, id).await? {
            Some(s) if s.removed_at.is_none() => Ok(s.id),
            _ => Err(ApiError::invalid_field(
                "placement/server_id",
                "server_unknown",
                "no such server",
            )),
        };
    }
    let servers = servers_db::list_servers(&mut *conn, false).await?;
    let placed = db::placed_specs(&mut *conn).await?;
    let mut reserved: BTreeMap<ServerId, (u64, u32)> = BTreeMap::new();
    for (server, spec) in placed {
        let mem = serde_json::from_value::<ResourceSpec>(spec)
            .map(|s| s.reserved_memory_bytes())
            .unwrap_or(0);
        let e = reserved.entry(server).or_default();
        e.0 += mem;
        e.1 += 1;
    }
    let candidates: Vec<Candidate> = servers
        .iter()
        .map(|s| {
            let facts = s.facts.clone().unwrap_or_default();
            let labels: BTreeMap<String, String> =
                serde_json::from_value(s.labels.clone()).unwrap_or_default();
            let (mem, n) = reserved.get(&s.id).copied().unwrap_or_default();
            Candidate {
                id: s.id,
                online: s.status == ServerStatus::Online,
                docker_running: facts["docker"]["state"] == "running",
                labels,
                memory_total_bytes: facts["memory_total_bytes"].as_u64().unwrap_or(0),
                reserved_memory_bytes: mem,
                resources: n,
            }
        })
        .collect();
    placement::pick(&candidates, &placement.labels, spec.reserved_memory_bytes())
        .map_err(|e| conflict(format!("cannot place the resource: {e}")))
}

/// Makes the resource's host port allocations match its spec on
/// `server` (keeping ports it already holds), all inside the caller's
/// transaction. Conflicts are `409`.
pub async fn sync_ports(
    conn: &mut PgConnection,
    resource: ResourceId,
    server: Option<ServerId>,
    spec: &ResourceSpec,
) -> Result<(), ApiError> {
    let current = db::resource_ports(&mut *conn, resource).await?;
    let Some(server) = server else {
        db::release_ports(conn, resource).await?;
        return Ok(());
    };
    // A compose stack's services get their ports when it deploys (the
    // compose file may live in a repository); only a move releases them.
    if matches!(
        spec.source,
        Some(kubeify_core::deploy::spec::Source::Compose(_))
    ) {
        if current.iter().any(|a| a.server_id != server) {
            db::release_ports(conn, resource).await?;
        }
        return Ok(());
    }
    db::lock_server_ports(conn, server).await?;
    let (start, end) = db::port_range(&mut *conn, server).await?.unwrap_or((
        i32::from(core_ports::DEFAULT_RANGE.0),
        i32::from(core_ports::DEFAULT_RANGE.1),
    ));
    let start = u16::try_from(start).unwrap_or(core_ports::DEFAULT_RANGE.0);
    let end = u16::try_from(end).unwrap_or(core_ports::DEFAULT_RANGE.1);
    let wanted = spec.published();
    // Keep what still matches; release the rest first so ports can move.
    let mut keep = Vec::new();
    for a in &current {
        let still = a.server_id == server
            && wanted.iter().any(|(cp, proto, host)| {
                i32::from(*cp) == a.container_port
                    && *proto == a.protocol
                    && host.is_none_or(|h| i32::from(h) == a.host_port)
            });
        if still {
            keep.push(a.clone());
        }
    }
    db::release_ports(conn, resource).await?;
    for a in &keep {
        db::allocate_port(
            conn,
            server,
            &a.protocol,
            a.host_port,
            resource,
            a.container_port,
        )
        .await?;
    }
    let mut taken: BTreeSet<(String, u16)> = db::server_ports(&mut *conn, server)
        .await?
        .iter()
        .filter_map(|a| Some((a.protocol.clone(), u16::try_from(a.host_port).ok()?)))
        .collect();
    for (cp, proto, host) in wanted {
        if keep
            .iter()
            .any(|a| a.container_port == i32::from(cp) && a.protocol == proto)
        {
            continue;
        }
        let same_proto: BTreeSet<u16> = taken
            .iter()
            .filter(|(p, _)| p == proto)
            .map(|(_, port)| *port)
            .collect();
        let port = match host {
            Some(h) => core_ports::check_explicit(h, &same_proto).map(|()| h),
            None => core_ports::pick(start, end, &same_proto),
        }
        .map_err(|e| match e {
            PortAllocError::Taken(p) => conflict(format!(
                "host port {p}/{proto} is already in use on this server"
            )),
            other => conflict(other.to_string()),
        })?;
        db::allocate_port(
            conn,
            server,
            proto,
            i32::from(port),
            resource,
            i32::from(cp),
        )
        .await
        .map_err(|e| {
            if e.unique_violation().is_some() {
                conflict(format!(
                    "host port {port}/{proto} is already in use on this server"
                ))
            } else {
                e.into()
            }
        })?;
        taken.insert((proto.to_owned(), port));
    }
    Ok(())
}
