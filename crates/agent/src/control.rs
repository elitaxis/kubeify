//! The control loop: one outbound mTLS stream to the control plane,
//! re-established with exponential backoff and jitter on any failure.
//!
//! Per connection: renew the certificate if more than half of its lifetime
//! has passed (`RenewCertificate`, new key every time), open
//! `AgentControl.Session`, send `Hello` (with in-flight commands), wait for
//! `Welcome`, then exchange heartbeats and execute commands until the
//! stream ends. Endpoints announced by the control plane (`Welcome`,
//! `ApplyMesh`, renewals) are tried in order, the join address last. When
//! a whole round of them failed, the agent asks the join endpoint — public
//! and stable — where the control plane is now (`Enrollment.LocateControl`,
//! with its node certificate) at most every [`LOCATE_EVERY`].
//!
//! Certificates: only the current certificate opens streams. After a
//! renewal the agent reconnects with the new certificate (at start) or
//! acknowledges it on the open stream (`CertificateAck`), after which the
//! old one is refused everywhere. If a renewal's response was lost, the
//! control plane answers the next stream with "renewal pending" and the
//! agent renews again with the certificate it still has.
//!
//! When the control plane says this server was removed — a `Decommission`
//! frame or `PERMISSION_DENIED`, both received over the channel whose
//! server certificate was verified — the agent deletes its identity,
//! records `decommissioned` and exits with [`crate::EXIT_DECOMMISSIONED`]
//! (systemd does not restart it).
//!
//! A `certificate_revoked` TLS alert during the handshake is **not** such a
//! signal: alerts before the handshake completes are unauthenticated, so
//! anyone on the path could forge one. The agent then enters `suspended`
//! (identity kept, retried with [`Timing::suspended_backoff`] and jitter,
//! shown by `kubeify-agent status` / `self-check`) and reports what it saw
//! in `Hello.warnings` on its next successful connection.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use rustls_pki_types::CertificateDer;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::transport::Channel;

use crate::AgentError;
use crate::commands::{Executor, envelope};
use crate::config::{AgentConfig, Paths};
use crate::facts::FactsSource;
use crate::identity::{self, Identity};
use crate::mesh::MeshAgent;
use crate::status::{State, Status};

/// Why [`run`] returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    /// Asked to stop.
    Stopped,
    /// The server was removed; the identity was deleted.
    Decommissioned(String),
}

/// Shortest time between two `LocateControl` lookups.
pub const LOCATE_EVERY: Duration = Duration::from_secs(120);

/// Reconnect timing.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// First retry delay.
    pub initial_backoff: Duration,
    /// Longest retry delay.
    pub max_backoff: Duration,
    /// Connect + TLS timeout.
    pub connect_timeout: Duration,
    /// How often to check whether the certificate needs renewal.
    pub renew_check: Duration,
    /// Retry delay after a `certificate_revoked` handshake alert.
    pub suspended_backoff: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(15),
            renew_check: Duration::from_secs(600),
            suspended_backoff: Duration::from_secs(900),
        }
    }
}

/// A random factor in [0.5, 1.5).
pub(crate) fn jitter() -> f64 {
    let mut b = [0_u8; 4];
    let _ = getrandom::fill(&mut b);
    0.5 + f64::from(u32::from_le_bytes(b)) / (f64::from(u32::MAX) + 1.0)
}

enum End {
    Stopped,
    Decommissioned(String),
    Lost(String, Duration),
    /// Renewed before opening the stream (lost renewal response): reconnect
    /// right away with the new certificate.
    Renewed,
    /// The control plane refused the certificate as superseded.
    Superseded(String),
}

struct StatusWriter {
    paths: Paths,
    status: Status,
}

impl StatusWriter {
    fn set(&mut self, state: State, endpoint: &str, instance: &str, error: Option<String>) {
        if self.status.state != state {
            self.status.since = time::OffsetDateTime::now_utc();
        }
        self.status.state = state;
        endpoint.clone_into(&mut self.status.endpoint);
        instance.clone_into(&mut self.status.instance_id);
        if error.is_some() || state == State::Connected {
            self.status.last_error = error;
        }
        if let Err(e) = self.status.save(&self.paths) {
            tracing::debug!(error = %e, "cannot write the status file");
        }
    }
}

/// Runs the agent until `stop` or decommissioning.
pub async fn run(
    paths: Paths,
    mesh: Arc<dyn MeshAgent>,
    firewall: Option<Arc<crate::firewall::Manager>>,
    timing: Timing,
    stop: CancellationToken,
) -> Result<Exit, AgentError> {
    let config = AgentConfig::load(&paths)?;
    let identity = Identity::load(&paths)?;
    let rt = {
        let rt = crate::docker::Runtime::new(config.docker_socket.clone(), paths.state_dir.clone());
        match &config.docker_certs_dir {
            Some(d) => rt.with_certs_dir(d),
            None => rt,
        }
    };
    let executor = Executor::new(FactsSource {
        docker_socket: config.docker_socket.clone(),
        root: "/".into(),
    })
    .with_network(mesh.clone(), firewall.clone())
    .with_docker(rt.clone())
    .with_k3s(crate::k3s::K3sHost::new(paths.state_dir.clone()).with_firewall(firewall.clone()))
    .with_backup(paths.clone())
    .with_hostmaint(crate::hostmaint::HostMaint::new(&paths.state_dir))
    .with_selfupdate(crate::selfupdate::SelfUpdater::new(&paths))
    .with_restrictions(config.restrictions());
    // Per-org BuildKit daemons: stop idle ones, drop the least recently
    // used orgs' state beyond the cap (and the shared builder of earlier
    // releases).
    tokio::spawn(crate::docker::build::builder_sweeper(
        rt.clone(),
        stop.clone(),
    ));
    tokio::spawn(crate::docker::github_runner::sweeper(
        rt.clone(),
        executor.clone(),
        stop.clone(),
    ));
    // k3s nodes: the HTTP-01 relay for the cluster's Traefik (runs only
    // when `k3s.json` lists the control plane's responders).
    tokio::spawn(crate::acme_relay::run(
        paths.state_dir.clone(),
        stop.clone(),
    ));
    // The page unknown host names get from the edge (decision n65).
    // The installer's Traefik may take or release the HTTPS port between
    // routing commands (`kubeify install --join-port`): the edge follows.
    {
        let executor = executor.clone();
        tokio::spawn(crate::docker::edge::watch_front_door(
            rt.clone(),
            move |s| executor.report_edge_status(s),
            stop.clone(),
        ));
    }
    // Tailscale-only domains (decision n94): `tailscale serve` leads the
    // tailnet's web traffic to the edge while there are any.
    if let Some(serve) = mesh.tailscale_serve() {
        let (executor, edge) = (executor.clone(), executor.clone());
        tokio::spawn(crate::mesh::serve::watch(
            rt.clone(),
            serve,
            move |s| executor.report_tailscale(s),
            move |s| edge.report_edge_status(s),
            stop.clone(),
        ));
    }
    {
        let executor = executor.clone();
        let pages = crate::not_found::Pages::new(rt.edge_dir());
        tokio::spawn(crate::not_found::report(
            pages.clone(),
            {
                let executor = executor.clone();
                move || executor.connected()
            },
            move |hosts| executor.report_unlinked_hosts(hosts),
            stop.clone(),
        ));
        tokio::spawn(crate::not_found::run(rt, pages, stop.clone()));
    }
    // Container logs go to the control plane whenever a stream is up.
    executor.start_log_shipper(paths.state_dir.clone(), stop.clone());
    // Bring the mesh back first (reboot, agent upgrade): the control
    // endpoint is normally on it. A failure is retried in the background
    // and reported with the next connection.
    let mesh_failure = crate::mesh::restore_or_retry(mesh.clone(), stop.clone()).await;
    let mut status = StatusWriter {
        paths: paths.clone(),
        status: Status {
            state: State::Connecting,
            server_id: config.server_id.clone(),
            endpoint: String::new(),
            instance_id: String::new(),
            version: crate::VERSION.to_owned(),
            last_error: None,
            cert_not_after: Some(identity.not_after),
            since: time::OffsetDateTime::now_utc(),
            pid: std::process::id(),
        },
    };
    status.set(State::Connecting, "", "", None);
    let mut backoff = timing.initial_backoff;
    let mut attempt: usize = 0;
    // Reported in the next Hello (then cleared).
    let mut warnings: Vec<String> = Vec::new();
    if let Some(e) = mesh_failure {
        warnings.push(format!(
            "The private network didn’t connect when this server started. Kubeify will keep trying. Details: {e}"
        ));
    }
    // Self-update (Phase 8): arm the watchdog of a pending agent update
    // (confirmed by the next Welcome) or report a rolled-back one.
    if let Some(note) = crate::selfupdate::on_start(&paths, stop.clone()) {
        warnings.push(note);
    }
    let mut last_locate: Option<Instant> = None;
    loop {
        if stop.is_cancelled() {
            break;
        }
        let config = AgentConfig::load(&paths)?;
        let endpoints = config.endpoints();
        // A whole round failed: ask the join endpoint where control is.
        if attempt > 0
            && attempt.is_multiple_of(endpoints.len().max(1))
            && last_locate.is_none_or(|t| t.elapsed() >= LOCATE_EVERY)
        {
            last_locate = Some(Instant::now());
            match locate(&paths, &config, timing.connect_timeout).await {
                Ok(true) => {
                    tracing::info!("the control endpoints changed; trying them");
                    attempt = 0;
                    continue;
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "cannot look up the control endpoints"),
            }
        }
        let endpoint = endpoints[attempt % endpoints.len().max(1)].clone();
        attempt = attempt.wrapping_add(1);
        let end = session(
            &paths,
            &config,
            &endpoint,
            &executor,
            &mesh,
            &timing,
            &stop,
            &mut status,
            &mut warnings,
        )
        .await;
        match end {
            Ok(End::Stopped) => break,
            Ok(End::Decommissioned(reason)) => {
                return decommission(&paths, &executor, mesh.as_ref(), &mut status, reason).await;
            }
            Ok(End::Lost(why, lasted)) => {
                tracing::warn!(%endpoint, reason = %why, "control stream ended; reconnecting");
                status.set(State::Connecting, &endpoint, "", Some(why));
                if lasted > Duration::from_secs(30) {
                    backoff = timing.initial_backoff;
                    attempt = 0;
                }
            }
            Ok(End::Renewed) => {
                // Reconnect at once with the new certificate, same endpoint.
                attempt = attempt.wrapping_sub(1);
                continue;
            }
            Ok(End::Superseded(why)) => {
                // Another holder of this identity renewed it: only joining
                // again helps. Keep trying slowly (the admin may also have
                // restored the right identity).
                tracing::error!(%endpoint, reason = %why, "the control plane refused this certificate for good (superseded or never confirmed)");
                status.set(
                    State::Suspended,
                    &endpoint,
                    "",
                    Some(format!(
                        "suspended: The main Kubeify server permanently rejected this server’s certificate ({why}). If someone copied this server’s identity, remove the server and join it again."
                    )),
                );
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let wait = Duration::from_millis(
                    (timing.suspended_backoff.as_millis() as f64 * jitter()) as u64,
                );
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(wait) => {}
                }
                continue;
            }
            Err(e) => {
                let msg = e.to_string();
                if crate::tls::is_revoked(&msg) {
                    // Unauthenticated: keep the identity, back off long.
                    let now = time::OffsetDateTime::now_utc();
                    tracing::error!(%endpoint, error = %msg,
                        "the TLS handshake ended in a certificate_revoked alert; not trusting it \
                         (it is unauthenticated): keeping the identity and retrying later");
                    status.set(
                        State::Suspended,
                        &endpoint,
                        "",
                        Some(format!(
                            "suspended: Kubeify couldn’t verify a certificate_revoked warning from {endpoint} at {now}. This server kept its identity and will try again."
                        )),
                    );
                    let note = format!(
                        "Kubeify couldn’t verify a certificate_revoked warning from {endpoint} at {now}. The server ignored the warning and kept its identity."
                    );
                    if warnings.len() < 5 && !warnings.contains(&note) {
                        warnings.push(note);
                    }
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let wait = Duration::from_millis(
                        (timing.suspended_backoff.as_millis() as f64 * jitter()) as u64,
                    );
                    tokio::select! {
                        () = stop.cancelled() => break,
                        () = tokio::time::sleep(wait) => {}
                    }
                    continue;
                }
                tracing::warn!(%endpoint, error = %msg, retry_in = ?backoff, "cannot reach the control plane");
                status.set(State::Connecting, &endpoint, "", Some(msg));
            }
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let wait = Duration::from_millis((backoff.as_millis() as f64 * jitter()) as u64);
        tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(wait) => {}
        }
        backoff = (backoff * 2).min(timing.max_backoff);
    }
    executor.shutdown().await;
    status.set(State::Stopped, "", "", None);
    Ok(Exit::Stopped)
}

async fn decommission(
    paths: &Paths,
    executor: &Executor,
    mesh: &dyn MeshAgent,
    status: &mut StatusWriter,
    reason: String,
) -> Result<Exit, AgentError> {
    tracing::error!(%reason, "this server was removed from Kubeify; deleting the agent identity and stopping");
    executor.shutdown().await;
    if let Err(e) = mesh.teardown().await {
        tracing::warn!(error = %e, "mesh teardown failed");
    }
    Identity::remove(paths)?;
    status.set(State::Decommissioned, "", "", Some(reason.clone()));
    Ok(Exit::Decommissioned(reason))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn session(
    paths: &Paths,
    config: &AgentConfig,
    endpoint: &str,
    executor: &Executor,
    mesh: &Arc<dyn MeshAgent>,
    timing: &Timing,
    stop: &CancellationToken,
    status: &mut StatusWriter,
    warnings: &mut Vec<String>,
) -> Result<End, AgentError> {
    let mut identity = Identity::load(paths)?;
    let channel = crate::tls::connect(
        endpoint,
        &config.control_server_name,
        crate::tls::control_config(&identity)?,
        timing.connect_timeout,
    )
    .await?;
    let mut client = pb::agent_control_client::AgentControlClient::new(channel)
        .max_decoding_message_size(8 * 1024 * 1024);
    if identity.renewal_due(time::OffsetDateTime::now_utc()) {
        match renew(&mut client, paths, &identity).await {
            Ok(i) => {
                status.status.cert_not_after = Some(i.not_after);
                identity = i;
                // Only the new (current) certificate opens streams: open
                // the session on a new connection that presents it.
                let channel = crate::tls::connect(
                    endpoint,
                    &config.control_server_name,
                    crate::tls::control_config(&identity)?,
                    timing.connect_timeout,
                )
                .await?;
                client = pb::agent_control_client::AgentControlClient::new(channel)
                    .max_decoding_message_size(8 * 1024 * 1024);
            }
            Err(e) if is_denied(&e) => return Ok(End::Decommissioned(e.to_string())),
            Err(AgentError::RenewalRefused(why)) => return Ok(End::Superseded(why)),
            Err(e) => tracing::warn!(error = %e, "certificate renewal failed; will retry"),
        }
    }

    let (tx, rx) = mpsc::channel::<pb::Envelope>(256);
    let github_runner = executor.github_runner_available().await;
    let hello = envelope(
        "",
        Payload::Hello(pb::Hello {
            agent: Some(crate::agent_info_for(&paths.state_dir)),
            protocol_version: kubeify_proto::PROTOCOL_VERSION,
            capabilities: capabilities(mesh.as_ref(), github_runner),
            in_flight_request_ids: executor.in_flight(),
            warnings: warnings.clone(),
        }),
    );
    tx.send(hello)
        .await
        .map_err(|_| AgentError::Config("stream closed".into()))?;
    // Cache transfers use independent RPCs on this verified connection.
    // Active workers pick up the replacement client after reconnecting.
    executor.runner_cache.send_replace(Some(client.clone()));
    let response = client.session(ReceiverStream::new(rx)).await;
    let mut inbound = match response {
        Ok(r) => r.into_inner(),
        Err(s) if s.code() == tonic::Code::PermissionDenied => {
            return Ok(End::Decommissioned(s.message().to_owned()));
        }
        // A renewal replaced this certificate but its response never
        // arrived: renew again with it (allowed until the new one is
        // acknowledged), then reconnect with the result.
        Err(s) if is_renewal_pending(&s) => {
            tracing::warn!(
                "the control plane has a newer certificate for this server (lost renewal response); renewing"
            );
            return match renew(&mut client, paths, &identity).await {
                Ok(i) => {
                    status.status.cert_not_after = Some(i.not_after);
                    Ok(End::Renewed)
                }
                Err(e) if is_denied(&e) => Ok(End::Decommissioned(e.to_string())),
                Err(AgentError::RenewalRefused(why)) => Ok(End::Superseded(why)),
                Err(e) => Ok(End::Lost(
                    format!("certificate renewal failed: {e}"),
                    Duration::ZERO,
                )),
            };
        }
        Err(s) if is_superseded(&s) => return Ok(End::Superseded(s.message().to_owned())),
        Err(s) => {
            return Err(AgentError::Connect {
                endpoint: endpoint.to_owned(),
                message: status_text(&s),
            });
        }
    };
    let first = tokio::time::timeout(Duration::from_secs(15), inbound.message()).await;
    let welcome = match first {
        Ok(Ok(Some(pb::Envelope {
            payload: Some(Payload::Welcome(w)),
            ..
        }))) => w,
        Ok(Err(s)) if s.code() == tonic::Code::PermissionDenied => {
            return Ok(End::Decommissioned(s.message().to_owned()));
        }
        Ok(Err(s)) => return Ok(End::Lost(status_text(&s), Duration::ZERO)),
        Ok(Ok(_)) => {
            return Ok(End::Lost(
                "The main Kubeify server didn’t accept the connection.".into(),
                Duration::ZERO,
            ));
        }
        Err(_) => {
            return Ok(End::Lost(
                "timed out waiting for welcome".into(),
                Duration::ZERO,
            ));
        }
    };
    if let Some(m) = welcome.mesh.clone() {
        // Converge on the full assignment (missed pushes while offline).
        let mesh = mesh.clone();
        tokio::spawn(async move {
            if let Err(e) = mesh.apply(&m).await {
                tracing::warn!(error = %e, "cannot apply the mesh assignment");
            }
        });
    }
    if !welcome.control_endpoints.is_empty()
        && welcome.control_endpoints != config.control_endpoints
    {
        let mut c = config.clone();
        c.control_endpoints = welcome.control_endpoints.clone();
        if let Err(e) = c.save(paths) {
            tracing::warn!(error = %e, "cannot store the announced control endpoints");
        }
    }
    let interval = welcome
        .heartbeat_interval
        .as_ref()
        .and_then(|d| u64::try_from(d.seconds).ok())
        .map_or(Duration::from_secs(10), Duration::from_secs)
        .max(Duration::from_secs(1));
    // The control plane recorded them with the session.
    warnings.clear();
    tracing::info!(%endpoint, instance = %welcome.instance_id, "connected to the control plane");
    status.set(State::Connected, endpoint, &welcome.instance_id, None);
    crate::selfupdate::confirm(paths);
    executor.attach(tx.clone());
    executor.report_current_edge();
    executor.report_current_tailscale();

    let started = Instant::now();
    let mut last_heard = Instant::now();
    let mut beat = tokio::time::interval(interval);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut renew_tick = tokio::time::interval(timing.renew_check);
    renew_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    renew_tick.tick().await;
    // Connected through a fallback (e.g. the join address before the mesh
    // was up): move to the preferred endpoint once it answers.
    let mut prefer_tick = tokio::time::interval(PREFER_CHECK);
    prefer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    prefer_tick.tick().await;
    let docker_changed = runner_availability_changed(executor, github_runner);
    tokio::pin!(docker_changed);
    let mut seq: u64 = 0;
    let end = loop {
        tokio::select! {
            () = stop.cancelled() => {
                // Let running commands report cancellation before closing.
                executor.cancel_all();
                tokio::time::sleep(Duration::from_millis(500)).await;
                break End::Stopped;
            }
            () = &mut docker_changed => {
                // Hello is the authoritative capability snapshot. Reconnect
                // without stopping commands, which reattach on the new stream.
                break End::Lost("Docker availability changed".into(), started.elapsed());
            }
            _ = beat.tick() => {
                if last_heard.elapsed() > interval * 3 + Duration::from_secs(5) {
                    break End::Lost("The main Kubeify server stopped responding.".into(), started.elapsed());
                }
                seq += 1;
                let hb = envelope("", Payload::Heartbeat(pb::Heartbeat {
                    sequence: seq,
                    running_commands: executor.running_count(),
                }));
                if tx.send(hb).await.is_err() {
                    break End::Lost("stream closed".into(), started.elapsed());
                }
            }
            _ = prefer_tick.tick() => {
                let preferred = AgentConfig::load(paths)
                    .ok()
                    .and_then(|c| c.endpoints().into_iter().next());
                if let Some(p) = preferred
                    && p != endpoint
                    && reachable(&p).await
                {
                    tracing::info!(%endpoint, preferred = %p, "moving to the preferred control endpoint");
                    break End::Lost(
                        format!("moving to the preferred control endpoint {p}"),
                        started.elapsed().max(Duration::from_secs(31)),
                    );
                }
            }
            _ = renew_tick.tick() => {
                if identity.renewal_due(time::OffsetDateTime::now_utc()) {
                    match renew(&mut client, paths, &identity).await {
                        Ok(i) => {
                            status.status.cert_not_after = Some(i.not_after);
                            // Stored: tell the control plane, which then
                            // refuses the old certificate everywhere.
                            let ack = envelope("", Payload::CertificateAck(pb::CertificateAck {
                                fingerprint_sha256: i.fingerprint().to_vec(),
                            }));
                            if tx.send(ack).await.is_err() {
                                break End::Lost("stream closed".into(), started.elapsed());
                            }
                            identity = i;
                        }
                        Err(e) if is_denied(&e) => break End::Decommissioned(e.to_string()),
                        Err(AgentError::RenewalRefused(why)) => break End::Superseded(why),
                        Err(e) => tracing::warn!(error = %e, "certificate renewal failed; will retry"),
                    }
                }
            }
            msg = inbound.message() => match msg {
                Ok(Some(env)) => {
                    last_heard = Instant::now();
                    match env.payload {
                        Some(Payload::Command(c)) => executor.start(env.request_id, c),
                        Some(Payload::Cancel(_)) => executor.cancel(&env.request_id),
                        Some(Payload::ChannelInput(i)) => executor.channel_input(&env.request_id, i),
                        Some(Payload::LogBatchAck(a)) => executor.log_ack(a.batch_id),
                        Some(Payload::Decommission(d)) => break End::Decommissioned(d.reason),
                        Some(Payload::Heartbeat(_) | Payload::Welcome(_)) => {}
                        _ => tracing::debug!("ignoring an unexpected frame"),
                    }
                }
                Ok(None) => break End::Lost("The main Kubeify server closed the connection.".into(), started.elapsed()),
                Err(s) if s.code() == tonic::Code::PermissionDenied => {
                    break End::Decommissioned(s.message().to_owned());
                }
                Err(s) => break End::Lost(status_text(&s), started.elapsed()),
            },
        }
    };
    executor.detach();
    Ok(end)
}

/// How often a session on a fallback endpoint checks the preferred one.
pub const PREFER_CHECK: Duration = Duration::from_secs(300);

/// Whether a TCP connection to `endpoint` opens within 3 s.
async fn reachable(endpoint: &str) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(endpoint)
        )
        .await,
        Ok(Ok(_))
    )
}

/// Check without blocking heartbeat processing. Ignore a single slow
/// Engine response to avoid bouncing otherwise healthy control streams.
async fn runner_availability_changed(executor: &Executor, advertised: bool) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        if executor.github_runner_available().await != advertised {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if executor.github_runner_available().await != advertised {
                return;
            }
        }
    }
}

fn capabilities(mesh: &dyn MeshAgent, github_runner: bool) -> Vec<String> {
    let mut caps = vec![
        "host_facts".to_owned(),
        "metrics".to_owned(),
        // Railpack builds (the `builder` of a build image) and
        // `SourceDetect`.
        kubeify_core::deploy::railpack::CAPABILITY.to_owned(),
        // `BuildImage.untrusted` builds on a separate per-org daemon.
        kubeify_core::deploy::build::UNTRUSTED_BUILDS_CAPABILITY.to_owned(),
        // `PushImageIndex` and the build daemon's CPU/memory limits
        // (native multi-arch builds and build capacity, n86).
        kubeify_core::deploy::multiarch::CAPABILITY.to_owned(),
        // `BuildImageSpec.cache_imports`/`cache_export` (the shared
        // registry build cache), the default branch's local cache, and
        // build steps in `BuildImageResult` (n87).
        kubeify_core::deploy::build_cache::CAPABILITY.to_owned(),
        // `BuildImage.context`: contexts uploaded with `kubeify build`.
        kubeify_core::deploy::context::CAPABILITY.to_owned(),
        // ... each built on a BuildKit daemon of its own, removed after.
        kubeify_core::deploy::context::EPHEMERAL_CAPABILITY.to_owned(),
        // Mesh entrypoints, forwarding, named middlewares and backend
        // options in routing documents.
        kubeify_core::routing::model::MESH_INGRESS_CAPABILITY.to_owned(),
        // The Cloudflare section of routing documents: router variants for
        // Cloudflare's ranges and the Cloudflare-only firewall (n77).
        kubeify_core::routing::model::CLOUDFLARE_ORIGIN_CAPABILITY.to_owned(),
        // The Tailscale section of routing documents: private routes on
        // the entrypoints `tailscale serve` leads to (n94).
        kubeify_core::routing::model::TAILSCALE_INGRESS_CAPABILITY.to_owned(),
        // `ImageScan` (vulnerability scans of local images), reporting
        // the platform image scanned.
        kubeify_core::vulnscan::CAPABILITY.to_owned(),
        kubeify_core::vulnscan::VERIFIED_CAPABILITY.to_owned(),
        // `HostUpdateApply` honours the runtime refusal and drain and the
        // write deadline, and commits exactly the resolved transaction.
        kubeify_core::hostmaint::GUARDED_APPLY_CAPABILITY.to_owned(),
    ];
    if github_runner {
        caps.push(crate::docker::github_runner::ROLE.to_owned());
        // The server records rootless BuildKit support only after its
        // opt-in maintenance request successfully launches a real worker.
        caps.push("github_runner_maintenance".to_owned());
        caps.push("github_runner_services_probe".to_owned());
        caps.push("github_runner_shared_cache".to_owned());
    }
    caps.extend(mesh.capabilities());
    caps
}

fn status_text(s: &tonic::Status) -> String {
    use std::error::Error as _;
    match s.source() {
        Some(src) => format!("{}: {}", s.message(), crate::tls::error_chain(src)),
        None => s.message().to_owned(),
    }
}

fn is_denied(e: &AgentError) -> bool {
    matches!(e, AgentError::Decommissioned(_))
}

/// "renewal pending: ..." (see the control plane's certificate rules).
fn is_renewal_pending(s: &tonic::Status) -> bool {
    s.code() == tonic::Code::FailedPrecondition && s.message().starts_with("renewal pending")
}

fn is_superseded(s: &tonic::Status) -> bool {
    s.code() == tonic::Code::FailedPrecondition && s.message().contains("superseded")
}

/// A renewal the control plane will never grant (superseded, or replaced
/// with successors never confirmed: "can no longer renew").
fn is_renewal_refused(s: &tonic::Status) -> bool {
    s.code() == tonic::Code::FailedPrecondition
        && (s.message().contains("can no longer renew") || s.message().contains("superseded"))
}

/// Asks the join endpoint where the control plane is now
/// (`Enrollment.LocateControl`, presenting the node certificate; the join
/// endpoint is verified against the CA bundle like the control endpoint).
/// Stores new endpoints; returns whether they changed.
pub async fn locate(
    paths: &Paths,
    config: &AgentConfig,
    timeout: Duration,
) -> Result<bool, AgentError> {
    let identity = Identity::load(paths)?;
    let channel = crate::tls::connect(
        &config.join_address,
        kubeify_core::node::JOIN_SERVER_NAME,
        crate::tls::control_config(&identity)?,
        timeout,
    )
    .await?;
    let resp = pb::enrollment_client::EnrollmentClient::new(channel)
        .locate_control(pb::LocateControlRequest {})
        .await
        .map_err(|s| {
            if s.code() == tonic::Code::PermissionDenied {
                AgentError::Decommissioned(s.message().to_owned())
            } else if is_renewal_refused(&s) {
                AgentError::RenewalRefused(s.message().to_owned())
            } else {
                AgentError::Refused(status_text(&s))
            }
        })?
        .into_inner();
    if resp.control_endpoints.is_empty() {
        return Ok(false);
    }
    let mut cfg = AgentConfig::load(paths)?;
    if cfg.control_endpoints == resp.control_endpoints {
        return Ok(false);
    }
    tracing::info!(endpoints = ?resp.control_endpoints, "the join endpoint named new control endpoints");
    cfg.control_endpoints = resp.control_endpoints;
    if !resp.control_server_name.is_empty() {
        cfg.control_server_name = resp.control_server_name;
    }
    cfg.save(paths)?;
    Ok(true)
}

/// Renews the node certificate over an open control channel (new key),
/// storing the new identity.
pub async fn renew(
    client: &mut pb::agent_control_client::AgentControlClient<Channel>,
    paths: &Paths,
    current: &Identity,
) -> Result<Identity, AgentError> {
    let (key, csr) = identity::new_key_and_csr(&crate::facts::hostname())?;
    let resp = client
        .renew_certificate(pb::RenewCertificateRequest { csr_der: csr })
        .await
        .map_err(|s| {
            if s.code() == tonic::Code::PermissionDenied {
                AgentError::Decommissioned(s.message().to_owned())
            } else if is_renewal_refused(&s) {
                AgentError::RenewalRefused(s.message().to_owned())
            } else {
                AgentError::Refused(status_text(&s))
            }
        })?
        .into_inner();
    let chain = resp
        .certificate_chain_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let ca = if resp.ca_bundle_der.is_empty() {
        current.ca.clone()
    } else {
        resp.ca_bundle_der
            .into_iter()
            .map(CertificateDer::from)
            .collect()
    };
    let id = Identity::from_parts(key, chain, ca)?;
    if id.server_id != current.server_id {
        return Err(AgentError::Identity(
            "the renewed certificate names a different server".into(),
        ));
    }
    id.store(paths)?;
    if !resp.control_endpoints.is_empty() {
        let mut cfg = AgentConfig::load(paths)?;
        if cfg.control_endpoints != resp.control_endpoints {
            cfg.control_endpoints = resp.control_endpoints;
            cfg.save(paths)?;
        }
    }
    tracing::info!(not_after = %id.not_after, "renewed the node certificate");
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_alone_never_advertises_a_working_rootless_builder() {
        for available in [false, true] {
            let caps = capabilities(&crate::mesh::NoMesh, available);
            for feature in [
                "github_runner",
                "github_runner_maintenance",
                "github_runner_services_probe",
                "github_runner_shared_cache",
            ] {
                assert_eq!(caps.iter().any(|c| c == feature), available);
            }
            assert!(
                !caps
                    .iter()
                    .any(|c| c == "github_runner_buildkit" || c == "github_runner_services")
            );
        }
    }

    #[test]
    fn jitter_range() {
        for _ in 0..100 {
            let j = jitter();
            assert!((0.5..1.5).contains(&j), "{j}");
        }
    }
}
