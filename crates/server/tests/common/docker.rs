//! Docker clean-up for tests that deploy through a real (in-process) agent.
//!
//! The agent labels everything it creates with `kubeify.org=<org>` (and the
//! environment, resource, ...). A [`Janitor`] removes every container,
//! network and volume of the test's organization when it is dropped — also
//! when the test panics — so test runs do not leak `kubeify-env-*` bridge
//! networks until Docker's address pools are exhausted.
//!
//! Declare it **before** the server it watches (locals drop in reverse
//! order) and hand it the server's shutdown token with
//! [`Janitor::stop_on_drop`]: on drop it first stops the server (so no job
//! re-creates a network behind its back), then sweeps twice, force-
//! disconnecting containers that are still attached (e.g. the shared
//! `kubeify-edge`), and finally reports anything that is still left
//! (`DOCKER LEAK` on stderr; `deploy/test/docker-leaks.sh` lists leftovers
//! across runs).

use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// Runs `docker args`; stdout on success, `None` if Docker is unavailable or
/// the command failed.
fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn lines(s: Option<String>) -> Vec<String> {
    s.unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Removes a network, first force-disconnecting whatever is still attached.
pub fn remove_network(name: &str) {
    let attached = lines(docker(&[
        "network",
        "inspect",
        "-f",
        "{{range $id, $c := .Containers}}{{$id}}\n{{end}}",
        name,
    ]));
    for c in attached {
        let _ = docker(&["network", "disconnect", "-f", name, &c]);
    }
    let _ = docker(&["network", "rm", name]);
}

/// Every container, network and volume carrying `label` (`key=value`).
/// Returns how many objects were found.
///
/// Volumes carry the environment label but not the org one, so the
/// environments seen on the label's containers and networks are swept for
/// volumes as well.
pub fn sweep_label(label: &str) -> usize {
    let filter = format!("label={label}");
    let env_of = "{{.Label \"kubeify.environment\"}}";
    let mut envs = lines(docker(&[
        "ps", "-a", "--filter", &filter, "--format", env_of,
    ]));
    envs.extend(lines(docker(&[
        "network", "ls", "--filter", &filter, "--format", env_of,
    ])));
    envs.sort();
    envs.dedup();
    envs.retain(|e| !e.is_empty() && e != "<no value>");
    let containers = lines(docker(&["ps", "-aq", "--filter", &filter]));
    for c in &containers {
        let _ = docker(&["rm", "-f", "-v", c]);
    }
    let networks = lines(docker(&["network", "ls", "-q", "--filter", &filter]));
    for n in &networks {
        remove_network(n);
    }
    let mut volumes = lines(docker(&["volume", "ls", "-q", "--filter", &filter]));
    for env in &envs {
        volumes.extend(lines(docker(&[
            "volume",
            "ls",
            "-q",
            "--filter",
            &format!("label=kubeify.environment={env}"),
        ])));
    }
    for v in &volumes {
        let _ = docker(&["volume", "rm", "-f", v]);
    }
    containers.len() + networks.len() + volumes.len()
}

/// What is still left with `label` (for the leak check).
fn leftovers(label: &str) -> Vec<String> {
    let filter = format!("label={label}");
    let mut out: Vec<String> = lines(docker(&[
        "ps",
        "-a",
        "--filter",
        &filter,
        "--format",
        "container {{.Names}}",
    ]));
    out.extend(lines(docker(&[
        "network",
        "ls",
        "--filter",
        &filter,
        "--format",
        "network {{.Name}}",
    ])));
    out
}

/// Removes a test's Docker objects on drop. See the module docs.
#[derive(Debug, Default)]
pub struct Janitor {
    labels: Mutex<Vec<String>>,
    networks: Mutex<Vec<String>>,
    containers: Mutex<Vec<String>>,
    stop: Mutex<Vec<CancellationToken>>,
}

impl Janitor {
    /// Sweeps everything of organization `org` on drop.
    pub fn org(org: uuid::Uuid) -> Self {
        let j = Self::default();
        j.label(format!("kubeify.org={org}"));
        j
    }

    /// Also sweeps objects carrying `label` (`key=value`).
    pub fn label(&self, label: impl Into<String>) {
        self.labels.lock().unwrap().push(label.into());
    }

    /// Also removes this network (by name), after the containers.
    pub fn network(&self, name: impl Into<String>) {
        self.networks.lock().unwrap().push(name.into());
    }

    /// Also removes this container (by name), before the networks.
    pub fn container(&self, name: impl Into<String>) {
        self.containers.lock().unwrap().push(name.into());
    }

    /// Cancels `token` (e.g. `RunningServer::shutdown_token`) before
    /// sweeping.
    pub fn stop_on_drop(&self, token: CancellationToken) {
        self.stop.lock().unwrap().push(token);
    }

    fn sweep(&self) -> usize {
        let containers = self
            .containers
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        for c in &containers {
            let _ = docker(&["rm", "-f", "-v", c]);
        }
        let labels = self.labels.lock().map(|l| l.clone()).unwrap_or_default();
        let found: usize = labels.iter().map(|l| sweep_label(l)).sum();
        let networks = self.networks.lock().map(|n| n.clone()).unwrap_or_default();
        for n in &networks {
            remove_network(n);
        }
        found
    }
}

impl Drop for Janitor {
    #[allow(clippy::print_stderr)] // the leak report is for the test log
    fn drop(&mut self) {
        if docker(&["version", "--format", "{{.Server.Version}}"]).is_none() {
            return;
        }
        let tokens = self.stop.lock().map(|t| t.clone()).unwrap_or_default();
        for t in &tokens {
            t.cancel();
        }
        if !tokens.is_empty() {
            std::thread::sleep(Duration::from_millis(300));
        }
        // A deploy or edge reconcile still in flight can re-create a
        // network right after the first sweep: sweep again.
        if self.sweep() > 0 {
            std::thread::sleep(Duration::from_secs(1));
            self.sweep();
        }
        let labels = self.labels.lock().map(|l| l.clone()).unwrap_or_default();
        let mut left: Vec<String> = labels.iter().flat_map(|l| leftovers(l)).collect();
        let networks = self.networks.lock().map(|n| n.clone()).unwrap_or_default();
        for n in &networks {
            if docker(&["network", "inspect", "-f", "{{.Name}}", n]).is_some() {
                left.push(format!("network {n}"));
            }
        }
        if !left.is_empty() {
            eprintln!("DOCKER LEAK: test objects left behind: {left:?}");
        }
    }
}
