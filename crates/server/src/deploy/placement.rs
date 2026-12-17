//! Placement (D11) and host port allocation (spec §6) against the
//! database.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kubeify_core::deploy::build::ServerPurpose;
use kubeify_core::deploy::placement::{self, Candidate};
use kubeify_core::deploy::ports::{self as core_ports, PortAllocError};
use kubeify_core::deploy::spec::{Placement, ResourceSpec};
use kubeify_core::{Error as CoreError, ResourceId, ServerId};
use kubeify_db::deploy as db;
use kubeify_db::servers::{self as servers_db, CommandState, ServerStatus};
use sqlx::PgConnection;

use crate::agents::AgentHub;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::error::ApiError;

fn conflict(msg: impl Into<String>) -> ApiError {
    CoreError::Conflict(msg.into()).into()
}

/// The `422` for placing a resource on a dedicated build server.
#[must_use]
pub fn builds_only(name: &str) -> ApiError {
    ApiError::invalid_field(
        "placement/server_id",
        "server_builds_only",
        format!(
            "{name} is a dedicated build server and runs builds only; choose another server, or \
             change its purpose in Servers"
        ),
    )
}

/// Picks the server for a resource: the requested one (must exist, not be
/// removed and not be a dedicated build server), or the best online one
/// that runs apps. The chosen server's row stays share-locked until the
/// caller's transaction ends, so a concurrent change of its purpose
/// (`PATCH /servers/{id}`, which locks the row for update) either waits
/// for the resource to exist and then sees it, or finishes first and is
/// seen here.
pub async fn pick(
    conn: &mut PgConnection,
    org: kubeify_core::OrgId,
    placement: &Placement,
    spec: &ResourceSpec,
) -> Result<ServerId, ApiError> {
    if let Some(id) = placement.server_id {
        let id = ServerId::from_uuid(id);
        return match servers_db::share_lock_server(&mut *conn, id).await? {
            Some(s) if s.removed_at.is_none() && s.dedicated_org_id.is_some_and(|o| o != org) => {
                Err(ApiError::invalid_field(
                    "placement/server_id",
                    "server_dedicated",
                    "this server is dedicated to another org",
                ))
            }
            Some(s) if s.removed_at.is_none() && s.purpose == ServerPurpose::Builds => {
                Err(builds_only(&s.name))
            }
            Some(s) if s.removed_at.is_none() => Ok(s.id),
            _ => Err(ApiError::invalid_field(
                "placement/server_id",
                "server_unknown",
                "no such server",
            )),
        };
    }
    let chosen = pick_automatic(conn, org, placement, spec).await?;
    // The list above was read without locks: confirm the choice under the
    // share lock (it may have just become a build server, been dedicated
    // to another org or been removed).
    match servers_db::share_lock_server(&mut *conn, chosen).await? {
        Some(s)
            if s.removed_at.is_none()
                && s.purpose != ServerPurpose::Builds
                && s.dedicated_org_id.is_none_or(|o| o == org) =>
        {
            Ok(s.id)
        }
        _ => Err(conflict(
            "cannot place the resource: the server picked for it changed while it was being \
             created (it became a build server, was dedicated to another org or was removed); \
             try again",
        )),
    }
}

/// The best online server that runs apps for `org` (unlocked read).
async fn pick_automatic(
    conn: &mut PgConnection,
    org: kubeify_core::OrgId,
    placement: &Placement,
    spec: &ResourceSpec,
) -> Result<ServerId, ApiError> {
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
    // Servers dedicated to another org never take this org's resources,
    // and dedicated build servers take none.
    let candidates: Vec<Candidate> = servers
        .iter()
        .filter(|s| s.dedicated_org_id.is_none_or(|o| o == org))
        .filter(|s| s.purpose != ServerPurpose::Builds)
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
    placement::pick(&candidates, &placement.labels, spec.reserved_memory_bytes()).map_err(|e| {
        let only_builders = servers.iter().any(|s| {
            s.purpose == ServerPurpose::Builds
                && s.status == ServerStatus::Online
                && s.dedicated_org_id.is_none_or(|o| o == org)
        });
        if matches!(e, placement::PlacementError::NoServers) && only_builders {
            conflict(
                "cannot place the resource: every online server is a dedicated build server, \
                 which runs builds only; add a server that runs apps, or change a server's \
                 purpose in Servers",
            )
        } else {
            conflict(format!("cannot place the resource: {e}"))
        }
    })
}

/// Ports in use on a server's host outside Kubeify's allocations: what its
/// agent last reported as listening, the WireGuard port and, on the server
/// that runs it, the managed registry's port.
pub async fn host_ports_in_use(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<BTreeSet<(String, u16)>, kubeify_db::DbError> {
    let mut out = BTreeSet::new();
    if let Some(s) = servers_db::get_server(&mut *conn, server).await?
        && let Some(facts) = s.facts
    {
        for p in facts["listening_ports"].as_array().into_iter().flatten() {
            if let (Some(port), Some(proto)) = (
                p["port"].as_u64().and_then(|v| u16::try_from(v).ok()),
                p["protocol"].as_str(),
            ) {
                out.insert((proto.to_owned(), port));
            }
        }
    }
    out.extend(kubeify_host_ports(conn, server).await?);
    Ok(out)
}

/// The WireGuard port and, on the server that runs it, the managed
/// registry's port (part of [`host_ports_in_use`]).
async fn kubeify_host_ports(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<BTreeSet<(String, u16)>, kubeify_db::DbError> {
    let mut out = BTreeSet::new();
    if let Some(m) = kubeify_db::mesh::settings(&mut *conn).await?
        && let Ok(port) = u16::try_from(m.listen_port)
    {
        out.insert(("udp".to_owned(), port));
    }
    let reg = kubeify_db::builds::managed_registry(&mut *conn).await?;
    if (reg.running_on == Some(server) || reg.server_id == Some(server))
        && let Ok(port) = u16::try_from(reg.port)
    {
        out.insert(("tcp".to_owned(), port));
    }
    Ok(out)
}

/// How long refusing a port may wait for the agent's live listening ports.
///
/// Callers hold a mutation's transaction (and row locks) while they wait,
/// so this stays short; see also [`RESCAN_BACKOFF`].
pub const RESCAN_TIMEOUT: Duration = Duration::from_secs(3);

/// After an agent could not answer, how long other port checks on that
/// server keep the stored listening ports without asking it again (a slow
/// agent then delays one mutation, not every one).
pub const RESCAN_BACKOFF: Duration = Duration::from_secs(30);

type PortSet = BTreeSet<(String, u16)>;

/// Per server: one live scan at a time, and when the last one failed.
#[derive(Debug, Default)]
struct ScanSlot {
    /// When the last scan finished, and its result (`None`: no answer).
    last: Option<(Instant, Option<PortSet>)>,
}

/// Live scans, one in flight per server (process-wide; server ids are
/// unique).
#[derive(Debug, Default)]
struct LiveScans {
    slots: std::sync::Mutex<HashMap<ServerId, Arc<tokio::sync::Mutex<ScanSlot>>>>,
}

impl LiveScans {
    fn slot(&self, server: ServerId) -> Arc<tokio::sync::Mutex<ScanSlot>> {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(slots.entry(server).or_default())
    }

    /// Runs `fetch` (bounded by `timeout`) unless a scan of `server` is
    /// already in flight, whose result is then shared (it finished after
    /// this call started, like a scan of its own would have). A
    /// failed scan within `backoff` is reused as a failure without asking
    /// again.
    async fn scan<F>(
        &self,
        server: ServerId,
        timeout: Duration,
        backoff: Duration,
        fetch: F,
    ) -> Option<PortSet>
    where
        F: std::future::Future<Output = Option<PortSet>>,
    {
        let asked = Instant::now();
        let slot = self.slot(server);
        let mut slot = slot.lock().await;
        if let Some((at, result)) = &slot.last {
            if *at >= asked {
                return result.clone();
            }
            if result.is_none() && at.elapsed() < backoff {
                return None;
            }
        }
        let result = tokio::time::timeout(timeout, fetch).await.ok().flatten();
        slot.last = Some((Instant::now(), result.clone()));
        result
    }
}

fn live_scans() -> &'static LiveScans {
    static S: std::sync::OnceLock<LiveScans> = std::sync::OnceLock::new();
    S.get_or_init(LiveScans::default)
}

/// Asks the server's agent which ports listen on the host right now.
/// `None` when the agent cannot answer within [`RESCAN_TIMEOUT`], or did
/// not answer the last time, less than [`RESCAN_BACKOFF`] ago. Concurrent
/// callers for one server share one request.
///
/// Nothing is stored here: callers hold a transaction that may share-lock
/// the server's row ([`pick`]), which storing facts would wait for. The
/// facts loop of the agent's session stores fresh ones afterwards.
pub async fn live_listening_ports(agents: &AgentHub, server: ServerId) -> Option<PortSet> {
    let fetch = async {
        let view = if let Some(handle) = agents.session(server) {
            let f = crate::agents::session::fetch_facts(&handle).await.ok()?;
            handle.facts_changed();
            crate::agents::facts::HostFactsView::from(&f)
        } else {
            // Connected to another instance (or not at all): ask through
            // the command queue.
            let opts = DispatchOptions {
                deliver_within: RESCAN_TIMEOUT,
                timeout: Some(RESCAN_TIMEOUT),
                requested_by: "system:port-allocation".to_owned(),
                ..DispatchOptions::default()
            };
            let out = agents
                .run(server, &AgentCommand::HostFacts, &opts)
                .await
                .ok()?;
            match out.output {
                Some(CommandOutput::HostFacts(v)) if out.state == CommandState::Succeeded => *v,
                _ => return None,
            }
        };
        Some(
            view.listening_ports
                .iter()
                .map(|p| (p.protocol.clone(), p.port))
                .collect(),
        )
    };
    live_scans()
        .scan(server, RESCAN_TIMEOUT, RESCAN_BACKOFF, fetch)
        .await
}

/// What is in use on a server's host ([`host_ports_in_use`]) apart from a
/// resource's own ports. The stored listening ports are collected hourly
/// and after commands that change them, so they can still name a port
/// that was freed a moment ago: before a requested port is refused only
/// because of them, [`Self::rescan`] asks the agent once.
#[derive(Debug)]
pub struct HostPortsInUse<'a> {
    agents: Option<&'a AgentHub>,
    server: ServerId,
    own: BTreeSet<(String, u16)>,
    ports: BTreeSet<(String, u16)>,
    rescanned: bool,
}

impl<'a> HostPortsInUse<'a> {
    /// From the stored facts. `own`: ports the resource already held on
    /// this server (the edge listens on them for it).
    pub async fn load(
        conn: &mut PgConnection,
        agents: Option<&'a AgentHub>,
        server: ServerId,
        own: BTreeSet<(String, u16)>,
    ) -> Result<Self, kubeify_db::DbError> {
        let ports = host_ports_in_use(conn, server)
            .await?
            .into_iter()
            .filter(|p| !own.contains(p))
            .collect();
        Ok(Self {
            agents,
            server,
            own,
            ports,
            rescanned: false,
        })
    }

    /// The ports of one protocol.
    #[must_use]
    pub fn of(&self, proto: &str) -> BTreeSet<u16> {
        self.ports
            .iter()
            .filter(|(p, _)| p == proto)
            .map(|(_, port)| *port)
            .collect()
    }

    /// Replaces the stored listening ports with the agent's live ones,
    /// once. `true` when they were replaced (check again); `false` when
    /// already done or the agent cannot answer (keep the refusal).
    pub async fn rescan(&mut self, conn: &mut PgConnection) -> Result<bool, kubeify_db::DbError> {
        if self.rescanned {
            return Ok(false);
        }
        self.rescanned = true;
        let Some(agents) = self.agents else {
            return Ok(false);
        };
        let Some(live) = live_listening_ports(agents, self.server).await else {
            return Ok(false);
        };
        let mut ports = kubeify_host_ports(conn, self.server).await?;
        ports.extend(live);
        self.ports = ports
            .into_iter()
            .filter(|p| !self.own.contains(p))
            .collect();
        Ok(true)
    }
}

/// Makes the resource's host port allocations match its spec on
/// `server` (keeping ports it already holds), all inside the caller's
/// transaction. Conflicts are `409`.
pub async fn sync_ports(
    conn: &mut PgConnection,
    agents: Option<&AgentHub>,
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
    // What is in use on the host itself; ports this resource held here
    // before are its own (the edge router listens on them for it).
    let own: BTreeSet<(String, u16)> = current
        .iter()
        .filter(|a| a.server_id == server)
        .filter_map(|a| Some((a.protocol.clone(), u16::try_from(a.host_port).ok()?)))
        .collect();
    let mut in_use = HostPortsInUse::load(&mut *conn, agents, server, own).await?;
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
        let mut port = match host {
            Some(h) => {
                core_ports::check_explicit_on_host(h, &same_proto, &in_use.of(proto)).map(|()| h)
            }
            None => core_ports::pick_on_host(start, end, &same_proto, &in_use.of(proto)),
        };
        // Refused only because of the stored listening ports (or the
        // range looks full because of them): ask the agent what listens now.
        if matches!(
            port,
            Err(PortAllocError::InUseOnHost(_) | PortAllocError::Exhausted(..))
        ) && in_use.rescan(&mut *conn).await?
        {
            port = match host {
                Some(h) => core_ports::check_explicit_on_host(h, &same_proto, &in_use.of(proto))
                    .map(|()| h),
                None => core_ports::pick_on_host(start, end, &same_proto, &in_use.of(proto)),
            };
        }
        let port = port.map_err(|e| match e {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn ports(p: &[u16]) -> PortSet {
        p.iter().map(|p| ("tcp".to_owned(), *p)).collect()
    }

    #[tokio::test]
    async fn concurrent_scans_of_one_server_share_one_request() {
        let scans = LiveScans::default();
        let server = ServerId::generate();
        let calls = AtomicUsize::new(0);
        let fetch = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(200)).await;
            Some(ports(&[80]))
        };
        let t = Duration::from_secs(2);
        let b = Duration::from_secs(30);
        let (a, c) = tokio::join!(
            scans.scan(server, t, b, fetch()),
            scans.scan(server, t, b, fetch())
        );
        assert_eq!(a, Some(ports(&[80])));
        assert_eq!(c, Some(ports(&[80])));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // A later check asks again: a live answer is not cached.
        assert_eq!(scans.scan(server, t, b, fetch()).await, Some(ports(&[80])));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_slow_agent_is_waited_for_once_per_backoff() {
        let scans = LiveScans::default();
        let server = ServerId::generate();
        let calls = AtomicUsize::new(0);
        let slow = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(60)).await;
            Some(ports(&[80]))
        };
        let t = Duration::from_millis(100);
        let started = Instant::now();
        assert_eq!(
            scans.scan(server, t, Duration::from_secs(30), slow()).await,
            None
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        // Within the backoff: no new request, no wait.
        let again = Instant::now();
        assert_eq!(
            scans.scan(server, t, Duration::from_secs(30), slow()).await,
            None
        );
        assert!(again.elapsed() < Duration::from_millis(50));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // After it: asked again. Another server is not held back.
        assert_eq!(scans.scan(server, t, Duration::ZERO, slow()).await, None);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            scans
                .scan(ServerId::generate(), t, Duration::from_secs(30), async {
                    Some(ports(&[443]))
                })
                .await,
            Some(ports(&[443]))
        );
    }
}
