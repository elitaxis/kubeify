//! `kubeify-agent self-check`: verifies the installation without changing
//! anything (files and permissions, certificate validity, Docker access,
//! reachability of the control plane over mTLS).

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::config::{AgentConfig, Paths};
use crate::identity::Identity;

/// One check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Check {
    /// What was checked.
    pub name: String,
    /// Whether it passed.
    pub ok: bool,
    /// Detail.
    pub detail: String,
}

fn check(name: &str, ok: bool, detail: impl Into<String>) -> Check {
    Check {
        name: name.to_owned(),
        ok,
        detail: detail.into(),
    }
}

fn private(path: &Path, want: u32) -> Check {
    let name = format!("File permissions for {}", path.display());
    match std::fs::metadata(path) {
        Ok(m) => {
            let mode = m.permissions().mode() & 0o777;
            let owner_ok = m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw();
            check(
                &name,
                mode == want && owner_ok,
                format!(
                    "Permissions are {mode:o}. Expected {want:o}. Owner ID is {}.",
                    m.uid()
                ),
            )
        }
        Err(e) => check(&name, false, e.to_string()),
    }
}

/// Runs every check.
pub async fn run(paths: &Paths) -> Vec<Check> {
    let mut out = Vec::new();
    let cfg = match AgentConfig::load(paths) {
        Ok(c) => {
            out.push(check(
                "Server settings",
                true,
                format!("Server {} (ID {})", c.server_name, c.server_id),
            ));
            Some(c)
        }
        Err(e) => {
            out.push(check("Server settings", false, e.to_string()));
            None
        }
    };
    if let Ok(st) = crate::status::Status::load(paths) {
        let suspended = st.state == crate::status::State::Suspended;
        out.push(check(
            "Kubeify agent",
            !suspended,
            if suspended {
                st.last_error
                    .unwrap_or_else(|| "Connection paused.".to_owned())
            } else {
                format!("{:?}", st.state).to_ascii_lowercase()
            },
        ));
    }
    out.push(private(&paths.config_dir, 0o700));
    out.push(private(&paths.config_file(), 0o600));
    out.push(private(&paths.identity_dir(), 0o700));
    out.push(private(&paths.key_file(), 0o600));
    let identity = match Identity::load(paths) {
        Ok(i) => {
            let now = time::OffsetDateTime::now_utc();
            let left = i.not_after - now;
            out.push(check(
                "Server certificate",
                left > time::Duration::ZERO,
                format!(
                    "Valid until {} (hours left: {}{}).",
                    i.not_after,
                    left.whole_hours(),
                    if i.renewal_due(now) {
                        ", due for renewal"
                    } else {
                        ""
                    }
                ),
            ));
            Some(i)
        }
        Err(e) => {
            out.push(check("Server certificate", false, e.to_string()));
            None
        }
    };
    if let Some(c) = &cfg {
        let (docker, _) = crate::facts::docker_facts(&c.docker_socket).await;
        let running =
            docker.state == i32::from(kubeify_proto::agent::v1::docker_facts::State::Running);
        out.push(check(
            "Docker",
            running,
            if running {
                format!("Docker Engine {} on {}", docker.version, c.docker_socket)
            } else {
                docker.error
            },
        ));
    }
    if let Some(a) = crate::mesh::MeshManager::persisted(paths) {
        let (mesh, _) = crate::mesh::host_network(paths);
        use crate::mesh::MeshAgent as _;
        let st = mesh.status().await.unwrap_or_default();
        let ok = st.error.is_empty() && !st.overlay_address.is_empty();
        out.push(check(
            "Private network",
            ok,
            if ok {
                format!(
                    "{} at {} (settings version {})",
                    a.provider, st.overlay_address, st.applied_revision
                )
            } else {
                let e = if st.error.is_empty() {
                    "The private network isn’t ready yet.".to_owned()
                } else {
                    st.error.clone()
                };
                match crate::mesh::hint(&e) {
                    Some(h) => format!("{e} ({h})"),
                    None => e,
                }
            },
        ));
    }
    if let (Some(c), Some(i)) = (&cfg, &identity) {
        for endpoint in c.endpoints() {
            let r = async {
                let tls = crate::tls::control_config(i)?;
                crate::tls::connect(
                    &endpoint,
                    &c.control_server_name,
                    tls,
                    Duration::from_secs(10),
                )
                .await
            }
            .await;
            out.push(match r {
                Ok(_) => check(
                    &format!("Main Kubeify server at {endpoint}"),
                    true,
                    "Both servers verified each other’s identity and connected.",
                ),
                Err(e) => check(
                    &format!("Main Kubeify server at {endpoint}"),
                    false,
                    e.to_string(),
                ),
            });
        }
    }
    out
}
