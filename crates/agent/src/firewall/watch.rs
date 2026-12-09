//! When the service re-checks the firewall policy between mesh changes.
//!
//! A refresh plans the policy from scratch (`sshd -T`, `ss`, `systemctl
//! show`, Docker networks, ...), so it runs only when something it reads
//! may have changed:
//!
//! - Docker created or removed a network (its event stream; reconnected
//!   with backoff and jitter), so a new bridge is classified;
//! - a file the plan reads changed: sshd's configuration, the ssh socket
//!   units, `agent.toml`, the edge's published ports, the registry port,
//!   k3s's state (modification times and sizes, compared every
//!   [`FILES_EVERY`]; no process is started for that);
//! - every [`FILES_EVERY`] while the last refresh failed (the previous
//!   rules stay; the apply is retried) or an unconfirmed apply is pending
//!   (settled once it outlived its revert timer);
//! - every [`FILES_EVERY`] when Kubeify's nft table is gone although it
//!   was applied (`nft flush ruleset`, a firewall service restart): one
//!   `nft list tables inet` per check, and the unchanged policy is
//!   re-applied (a plain refresh compares the plan with the last applied
//!   policy, not with the live rules, so it would not notice);
//! - and every [`BACKSTOP_EVERY`] regardless (sshd restarted on another
//!   port without a configuration change, anything missed).
//!
//! Commands that change what the plan reads (new workload networks,
//! published ports, k3s) refresh the firewall themselves.

use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::Manager;
use crate::config::Paths;

/// How often the files the plan reads are checked for changes.
pub const FILES_EVERY: Duration = Duration::from_secs(30);
/// Longest time between two refreshes.
pub const BACKSTOP_EVERY: Duration = Duration::from_secs(300);
/// A burst of Docker events is waited out this long before refreshing.
pub const SETTLE: Duration = Duration::from_secs(1);
/// Longest wait before reconnecting to Docker's event stream.
pub const EVENTS_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Directories systemd units may live in (ssh socket activation).
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Files (and directories, whose entries count too) the plan reads.
fn watched(paths: &Paths) -> Vec<PathBuf> {
    let mut out = vec![
        PathBuf::from("/etc/ssh/sshd_config"),
        PathBuf::from("/etc/ssh/sshd_config.d"),
        paths.config_file(),
        paths.state_dir.join("edge").join("published.json"),
        paths.state_dir.join("edge").join("routes"),
        paths.state_dir.join(super::REGISTRY_PORT_FILE),
        paths.state_dir.join(crate::k3s::STATE_FILE),
    ];
    for dir in UNIT_DIRS {
        for unit in ["ssh.socket", "sshd.socket"] {
            out.push(Path::new(dir).join(unit));
            out.push(Path::new(dir).join(format!("{unit}.d")));
        }
    }
    out
}

fn stamp(path: &Path, h: &mut impl Hasher) {
    match std::fs::metadata(path) {
        Ok(m) => {
            path.hash(h);
            m.len().hash(h);
            m.modified().ok().hash(h);
        }
        Err(_) => {
            path.hash(h);
            0_u8.hash(h);
        }
    }
}

/// A fingerprint of the files the plan reads: their sizes and
/// modification times (and those of a directory's entries).
#[must_use]
pub fn fingerprint(paths: &[PathBuf]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in paths {
        stamp(p, &mut h);
        if p.is_dir()
            && let Ok(rd) = std::fs::read_dir(p)
        {
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                stamp(&e, &mut h);
            }
        }
    }
    h.finish()
}

/// Asks for a refresh whenever Docker creates or removes a network.
/// Reconnects with backoff and jitter; asks once after every (re)connect,
/// since events may have been missed meanwhile.
async fn network_events(socket: String, kick: mpsc::Sender<()>, stop: CancellationToken) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        if Path::new(&socket).exists()
            && let Ok(docker) = crate::docker::shared_client(&socket)
        {
            let filters = std::collections::HashMap::from([
                ("type".to_owned(), vec!["network".to_owned()]),
                (
                    "event".to_owned(),
                    vec!["create".to_owned(), "destroy".to_owned()],
                ),
            ]);
            let mut events = docker.events(Some(bollard::query_parameters::EventsOptions {
                filters: Some(filters),
                ..Default::default()
            }));
            loop {
                let next = tokio::select! {
                    () = stop.cancelled() => return,
                    e = events.next() => e,
                };
                match next {
                    Some(Ok(_)) => {
                        backoff = Duration::from_secs(1);
                        let _ = kick.try_send(());
                    }
                    Some(Err(e)) => {
                        tracing::debug!(error = %e, "Docker network events failed");
                        break;
                    }
                    None => break,
                }
            }
            // Reconnected after missing events: look again.
            let _ = kick.try_send(());
        }
        if started.elapsed() > EVENTS_MAX_BACKOFF {
            backoff = Duration::from_secs(1);
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(backoff.mul_f64(crate::control::jitter())) => {}
        }
        backoff = (backoff * 2).min(EVENTS_MAX_BACKOFF);
    }
}

/// Keeps the policy current between mesh changes (the service's loop):
/// refreshes on Docker network events, changed inputs and every
/// [`BACKSTOP_EVERY`].
pub async fn run(fw: Arc<Manager>, paths: Paths, stop: CancellationToken) {
    let socket = crate::config::AgentConfig::load(&paths)
        .map_or_else(|_| "/var/run/docker.sock".to_owned(), |c| c.docker_socket);
    let socket = socket
        .strip_prefix("unix://")
        .map_or(socket.clone(), str::to_owned);
    let (kick_tx, mut kick) = mpsc::channel::<()>(1);
    let events = tokio::spawn(network_events(socket, kick_tx, stop.child_token()));
    let files = watched(&paths);
    let mut last_files = fingerprint(&files);
    let mut poll = tokio::time::interval(FILES_EVERY);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.tick().await;
    let mut last_refresh = Instant::now();
    let mut failing = false;
    loop {
        let due = BACKSTOP_EVERY.saturating_sub(last_refresh.elapsed());
        let (why, force) = tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(due) => ("periodic check", false),
            Some(()) = kick.recv() => {
                // Let a burst (compose up, a rollout) settle.
                tokio::time::sleep(SETTLE).await;
                while kick.try_recv().is_ok() {}
                ("Docker networks changed", false)
            }
            _ = poll.tick() => {
                let now = fingerprint(&files);
                let changed = now != last_files;
                last_files = now;
                // An unconfirmed apply is settled by a refresh once it
                // outlived its revert timer: check as often as before.
                if changed {
                    ("its inputs changed", false)
                } else if failing || fw.pending().is_some() {
                    ("retrying a failed refresh", false)
                } else if fw.table_missing().await {
                    tracing::warn!("Kubeify's firewall table is gone (flushed or reset outside Kubeify); re-applying it");
                    ("its nft table is missing", true)
                } else {
                    continue;
                }
            }
        };
        tracing::debug!(reason = why, "refreshing the firewall");
        last_refresh = Instant::now();
        let result = if force {
            fw.heal().await
        } else {
            fw.refresh().await
        };
        failing = match result {
            Ok(_) => false,
            Err(e) => {
                tracing::warn!(error = %e, "cannot refresh the firewall");
                true
            }
        };
    }
    events.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_sees_file_and_directory_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sshd_config");
        let sub = dir.path().join("sshd_config.d");
        let paths = vec![file.clone(), sub.clone()];
        let empty = fingerprint(&paths);
        assert_eq!(empty, fingerprint(&paths), "stable");
        std::fs::write(&file, "Port 22\n").unwrap();
        let one = fingerprint(&paths);
        assert_ne!(one, empty);
        std::fs::write(&file, "Port 2222\n").unwrap();
        let two = fingerprint(&paths);
        assert_ne!(two, one, "size changed");
        std::fs::create_dir(&sub).unwrap();
        let three = fingerprint(&paths);
        assert_ne!(three, two);
        std::fs::write(sub.join("10-port.conf"), "Port 2200\n").unwrap();
        assert_ne!(fingerprint(&paths), three, "a new drop-in");
    }
}
