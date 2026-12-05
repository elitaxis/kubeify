//! A throwaway single-node k3s cluster in Docker for tests (spec §13: "a
//! kind/k3d cluster for Kubernetes reconciler tests"). k3s runs in one
//! privileged container (the image k3d uses), its API published on a
//! random loopback port; nothing touches the host.
//!
//! ```ignore
//! let cluster = TestCluster::start().await?;           // ~20-40 s
//! let client = cluster.client().await?;               // kube::Client
//! let policy = cluster.policy();                      // allows its loopback port
//! // ... cluster.kubeconfig is a normal kubeconfig for imports ...
//! cluster.stop().await;                               // also on drop
//! ```
//!
//! Images come from `mirror.gcr.io` (Docker Hub rate limits) and
//! `registry.k8s.io`, pinned by digest. Set `KUBEIFY_TEST_K3S_IMAGE` to
//! override the image.

use std::time::Duration;

use super::{AddressPolicy, client_from_kubeconfig};

/// The k3s image (k3s v1.36.6+k3s1), pinned.
pub const K3S_IMAGE: &str = "mirror.gcr.io/rancher/k3s:v1.36.6-k3s1@sha256:88d3fac10eb4a429d3c5275f4868fe4b13620f6bbca5bdb5dca0627ac76ae2a0";
/// A tiny image for test pods (also the cluster's pause image).
pub const PAUSE_IMAGE: &str = "registry.k8s.io/pause:3.10";
/// Label on test containers (stale ones can be found and removed).
pub const LABEL: &str = "dev.kubeify.test=k3s";

/// A running test cluster. Removed (with its volumes) on [`Self::stop`]
/// or drop.
#[derive(Debug)]
pub struct TestCluster {
    /// Docker container name.
    pub container: String,
    /// Kubeconfig (server: `https://127.0.0.1:<port>`).
    pub kubeconfig: String,
    /// Published API port on 127.0.0.1.
    pub port: u16,
    stopped: bool,
}

async fn docker(args: &[&str]) -> Result<String, String> {
    let out = tokio::process::Command::new("docker")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("cannot run docker: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "docker {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Waits (up to a minute) until namespace `ns` has its `default`
/// ServiceAccount. The controller-manager creates it shortly after the
/// namespace; until then ServiceAccount admission refuses pods there with
/// 403 "error looking up service account".
///
/// # Panics
///
/// When it does not appear in time.
pub async fn wait_for_default_service_account(client: &kube::Client, ns: &str) {
    let api: kube::Api<k8s_openapi::api::core::v1::ServiceAccount> =
        kube::Api::namespaced(client.clone(), ns);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !matches!(api.get_opt("default").await, Ok(Some(_))) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "namespace {ns} has no default ServiceAccount after 60 s"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Whether Docker is usable (tests skip otherwise).
pub async fn docker_available() -> bool {
    docker(&["version", "--format", "{{.Server.Version}}"])
        .await
        .is_ok()
}

impl TestCluster {
    /// Starts a cluster and waits until its node is Ready.
    ///
    /// # Errors
    ///
    /// Docker or k3s failures (the container is removed).
    pub async fn start() -> Result<Self, String> {
        Self::start_with(&[]).await
    }

    /// [`TestCluster::start`] with extra `k3s server` arguments (e.g. the
    /// admission plugins of provisioned clusters).
    ///
    /// # Errors
    ///
    /// Docker or k3s failures (the container is removed).
    pub async fn start_with(extra: &[&str]) -> Result<Self, String> {
        let image = std::env::var("KUBEIFY_TEST_K3S_IMAGE").unwrap_or_else(|_| K3S_IMAGE.into());
        let name = format!(
            "kubeify-test-k3s-{}",
            &uuid::Uuid::now_v7().simple().to_string()[20..]
        );
        let pause = format!("--pause-image={PAUSE_IMAGE}");
        let mut args: Vec<&str> = vec![
            "run",
            "-d",
            "--privileged",
            "--name",
            &name,
            "--label",
            LABEL,
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var/run",
            "-p",
            "127.0.0.1::6443",
            &image,
            "server",
            "--disable=traefik,servicelb,metrics-server,local-storage",
            "--tls-san=127.0.0.1",
            "--node-name=test-node",
            &pause,
        ];
        args.extend_from_slice(extra);
        docker(&args).await?;
        let mut cluster = Self {
            container: name.clone(),
            kubeconfig: String::new(),
            port: 0,
            stopped: false,
        };
        match cluster.wait_up().await {
            Ok(()) => Ok(cluster),
            Err(e) => {
                let logs = docker(&["logs", "--tail", "30", &name])
                    .await
                    .unwrap_or_default();
                cluster.stop().await;
                Err(format!("{e}\n{logs}"))
            }
        }
    }

    async fn wait_up(&mut self) -> Result<(), String> {
        let port = docker(&["port", &self.container, "6443/tcp"]).await?;
        self.port = port
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .ok_or_else(|| format!("no published port: {port}"))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            if let Ok(kc) =
                docker(&["exec", &self.container, "cat", "/etc/rancher/k3s/k3s.yaml"]).await
                && kc.contains("client-key-data")
            {
                self.kubeconfig = kc.replace(
                    "https://127.0.0.1:6443",
                    &format!("https://127.0.0.1:{}", self.port),
                );
                if let Ok(out) = docker(&[
                    "exec",
                    &self.container,
                    "kubectl",
                    "get",
                    "nodes",
                    "--no-headers",
                ])
                .await
                    && out.contains(" Ready")
                    // Pods in `default` need its ServiceAccount, which the
                    // controller-manager creates after startup.
                    && docker(&[
                        "exec",
                        &self.container,
                        "kubectl",
                        "-n",
                        "default",
                        "get",
                        "serviceaccount",
                        "default",
                    ])
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
            }
            if tokio::time::Instant::now() > deadline {
                return Err("k3s did not become ready within 180 s".into());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// An address policy that allows this cluster's loopback port.
    #[must_use]
    pub fn policy(&self) -> AddressPolicy {
        AddressPolicy {
            allowed: vec![format!("127.0.0.1:{}", self.port)],
            internal: Vec::new(),
        }
    }

    /// A client (admin).
    ///
    /// # Errors
    ///
    /// Client errors.
    pub async fn client(&self) -> Result<kube::Client, String> {
        client_from_kubeconfig(&self.kubeconfig, None, &self.policy())
            .await
            .map(|(c, _)| c)
            .map_err(|e| e.to_string())
    }

    /// Runs `kubectl` inside the cluster's container.
    ///
    /// # Errors
    ///
    /// The command's failure.
    pub async fn kubectl(&self, args: &[&str]) -> Result<String, String> {
        let mut all = vec!["exec", self.container.as_str(), "kubectl"];
        all.extend_from_slice(args);
        docker(&all).await
    }

    /// Removes the container and its volumes.
    pub async fn stop(mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.container]).await;
        self.stopped = true;
    }
}

impl Drop for TestCluster {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", "-v", &self.container])
                .output();
        }
    }
}
