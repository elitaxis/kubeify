//! Persisted install state: `/etc/kubeify/install.json` (mode 0600, root).
//!
//! Written with `status = installing` before the host is changed and updated
//! to `installed` (or `failed` plus the failed step) at the end, so an
//! interrupted install is always visible to `kubeify status` and the next
//! `kubeify install` (which repairs it).

use std::net::IpAddr;

use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{Error, Result};
use crate::host::{self, FileWriter};
use crate::preflight::{Mesh, Mode};
use crate::stack::Layout;
use crate::tls::CertInfo;

/// Current state schema.
pub const STATE_SCHEMA: u32 = 1;

/// Where an install stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Changes in progress (or interrupted).
    Installing,
    /// Last install/repair/upgrade completed.
    Installed,
    /// Last run failed.
    Failed,
}

/// Which database the install uses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum DatabaseState {
    /// The bundled Postgres container.
    #[default]
    Bundled,
    /// An external server; the URL itself lives in the server secrets
    /// directory, only a redacted form is recorded here.
    External {
        /// URL without its password.
        redacted_url: String,
    },
}

/// Contents of `install.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallState {
    /// Schema version.
    pub schema: u32,
    /// Status of the last run.
    pub status: Status,
    /// Step that failed (when `status = failed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<String>,
    /// Error message of the failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Installed (or being installed) version.
    pub version: Version,
    /// Version that was fully installed before this run, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<Version>,
    /// Name prefix of Docker objects.
    pub prefix: String,
    /// Bootstrap port.
    pub port: u16,
    /// Address the port is published on.
    pub bind: IpAddr,
    /// Host name or address in the dashboard URL.
    pub host: String,
    /// Extra certificate names.
    #[serde(default)]
    pub extra_sans: Vec<String>,
    /// Registry mirror, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// Subnet of the internal Docker network (absent in states written
    /// before it was recorded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_subnet: Option<String>,
    /// Subnet of the edge Docker network (absent in states written before
    /// it was fixed; the existing network's subnet is kept then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_subnet: Option<String>,
    /// Release download base.
    pub download_url: String,
    /// Dashboard URL.
    pub dashboard_url: String,
    /// Bootstrap certificate metadata.
    pub tls: Option<CertInfo>,
    /// Major version of the bundled Postgres data directory.
    pub postgres_major: u64,
    /// Runtime mode (`--mode`).
    #[serde(default)]
    pub mode: Mode,
    /// Mesh provider (`--mesh`).
    #[serde(default)]
    pub mesh: Mesh,
    /// Panel domain for later (`--domain`, D8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_domain: Option<String>,
    /// Public URL of the dashboard (`--public-url`,
    /// `server.public_base_url`) when it is not the dashboard URL; absent:
    /// the dashboard URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Database.
    #[serde(default)]
    pub database: DatabaseState,
    /// Kubeconfig of an imported cluster (`--kubeconfig`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubeconfig: Option<std::path::PathBuf>,
    /// When the secrets master key was created (absent for installs from
    /// before it existed).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub master_key_created_at: Option<OffsetDateTime>,
    /// The secrets master key is wrapped by Vault/OpenBao Transit
    /// (`--master-key-provider vault-transit`); absent: the key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_transit: Option<crate::kms::VaultTransitState>,
    /// When the current setup token was issued.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub setup_token_issued_at: Option<OffsetDateTime>,
    /// Host port of the agent join endpoint (0 = not published; absent in
    /// states written before Phase 2 = 443).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_port: Option<u16>,
    /// Server ID of this host's own agent (control-plane host), when it
    /// is enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_agent: Option<String>,
    /// Overlay CIDR of the WireGuard mesh (`--mesh-cidr`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_cidr: Option<String>,
    /// This host's mesh address while the agent control route is on the
    /// mesh: set only after the installer verified this host's agent
    /// connected through the mesh endpoint, cleared whenever the public
    /// control route is (back) in place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_address: Option<String>,
    /// This host has been on the mesh at least once (servers have mesh
    /// addresses, so the overlay CIDR and port are fixed), even while the
    /// control route is public again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mesh_joined: bool,
    /// `--headscale-url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_login_server: Option<String>,
    /// `--mesh-port` (WireGuard UDP port; `None`: the default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_port: Option<u16>,
    /// Whether the admin let Kubeify manage the host firewall (`None`: not
    /// asked yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<bool>,
    /// The firewall change is applied but not confirmed (`--yes` without
    /// proof that SSH stays open): it reverts on its own unless
    /// `kubeify-agent firewall confirm` runs, so the next run checks (and
    /// re-offers) it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_pending: bool,
    /// The admin manages the host firewall (`--firewall=skip`, or an
    /// interactive "no" to the firewall offer): every later
    /// run — repairs, upgrades, the `install --yes` of `kubeify update` —
    /// leaves it alone until `--firewall=ask` (n83). `None`: written before
    /// this was recorded ([`Self::firewall_skipped`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_skip: Option<bool>,
    /// `--firewall=skip` asked to remove Kubeify's firewall and that has not
    /// succeeded yet: later runs without `--firewall` keep trying (as with
    /// the flag) until it does, instead of only leaving it alone (n83).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_remove_pending: bool,
    /// `--jobs-class` entries passed to the server as `jobs.classes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs_classes: Vec<String>,
    /// `--jobs-class-kind` entries passed to the server as
    /// `jobs.class_kinds`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs_class_kinds: Vec<String>,
    /// The operator accepted an external database URL that may connect in
    /// plaintext to a public host (`--database-allow-insecure-tls`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub database_allow_insecure_tls: bool,
    /// Prerequisites the installer installed (never removed by uninstall).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites_installed: Vec<String>,
    /// First install time.
    #[serde(with = "time::serde::rfc3339")]
    pub installed_at: OffsetDateTime,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl InstallState {
    /// Whether the admin manages the host firewall (`--firewall=skip`
    /// recorded). States written before that was recorded (n83) count
    /// `firewall: false` as skip: it was a skip or a declined (or failed)
    /// offer, and both mean no Kubeify firewall, so none is applied
    /// without an explicit `--firewall=ask`. A recorded `firewall: true`
    /// cannot tell an opt-in from a run that forgot the skip: not skipped.
    #[must_use]
    pub fn firewall_skipped(&self) -> bool {
        self.firewall_skip
            .unwrap_or(self.firewall == Some(false) && !self.firewall_pending)
    }
}

/// Loads the state if present.
pub fn load(layout: &Layout) -> Result<Option<InstallState>> {
    let path = layout.state_file();
    match host::read_optional(&path)? {
        None => Ok(None),
        Some(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| {
            Error::Invalid(format!(
                "{} is unreadable ({e}); fix or remove it, then run the installer again",
                path.display()
            ))
        }),
    }
}

/// Saves the state atomically (0600).
pub fn save(writer: &FileWriter, layout: &Layout, state: &InstallState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| Error::Invalid(format!("cannot serialize install state: {e}")))?;
    writer.write(&layout.state_file(), &bytes, 0o600, Some((0, 0)))
}

/// Major version from a Postgres image tag like `16.9-alpine`.
#[must_use]
pub fn postgres_major(tag: &str) -> Option<u64> {
    tag.split(['.', '-']).next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Ownership;

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        assert!(load(&layout).unwrap().is_none());
        let now = OffsetDateTime::now_utc();
        let s = InstallState {
            schema: STATE_SCHEMA,
            status: Status::Installed,
            failed_step: None,
            error: None,
            version: "1.0.0".parse().unwrap(),
            previous_version: None,
            prefix: "kubeify".into(),
            port: 8443,
            bind: "0.0.0.0".parse().unwrap(),
            host: "203.0.113.7".into(),
            extra_sans: vec![],
            registry: None,
            internal_subnet: Some("10.213.37.0/24".into()),
            edge_subnet: Some("10.213.38.0/24".into()),
            download_url: "https://example".into(),
            dashboard_url: "https://203.0.113.7:8443".into(),
            tls: None,
            postgres_major: 16,
            mode: Mode::K8s,
            mesh: Mesh::Tailscale,
            panel_domain: Some("panel.example".into()),
            public_url: Some("https://panel.example".into()),
            database: DatabaseState::External {
                redacted_url: "postgres://k:***@db/k".into(),
            },
            kubeconfig: None,
            master_key_created_at: Some(now),
            vault_transit: None,
            setup_token_issued_at: None,
            join_port: None,
            local_agent: None,
            mesh_cidr: None,
            mesh_address: None,
            mesh_joined: false,
            tailscale_login_server: None,
            mesh_port: None,
            firewall: None,
            firewall_pending: false,
            firewall_skip: Some(true),
            firewall_remove_pending: true,
            jobs_classes: vec!["workload=8/3".into()],
            jobs_class_kinds: vec![],
            database_allow_insecure_tls: false,
            prerequisites_installed: vec!["Install Docker Engine".into()],
            installed_at: now,
            updated_at: now,
        };
        let w = FileWriter {
            ownership: Ownership::Relaxed,
        };
        save(&w, &layout, &s).unwrap();
        assert_eq!(load(&layout).unwrap(), Some(s));
        std::fs::write(layout.state_file(), b"{").unwrap();
        assert!(load(&layout).is_err());
    }

    #[test]
    fn phase0_state_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        std::fs::write(
            layout.state_file(),
            r#"{"schema":1,"status":"installed","version":"0.1.0","prefix":"kubeify","port":8443,
            "bind":"0.0.0.0","host":"h","download_url":"https://x","dashboard_url":"https://h:8443",
            "tls":null,"postgres_major":16,"installed_at":"2026-12-01T00:00:00Z",
            "updated_at":"2026-12-01T00:00:00Z"}"#,
        )
        .unwrap();
        let s = load(&layout).unwrap().unwrap();
        assert_eq!(s.mode, Mode::Docker);
        assert_eq!(s.database, DatabaseState::Bundled);
        assert_eq!(s.master_key_created_at, None);
        assert_eq!(s.public_url, None, "states from before --public-url");
        assert_eq!(s.firewall_skip, None);
        assert!(!s.firewall_remove_pending);
        assert!(!s.firewall_skipped(), "the firewall question is still open");
    }

    /// n83: states from before `firewall_skip` was recorded still load; a
    /// recorded `firewall: false` (a skip, or a declined offer) counts as
    /// skip, `firewall: true` does not (an opt-in cannot be told from a
    /// run that forgot the skip).
    #[test]
    fn firewall_skip_of_older_states() {
        let with = |extra: &str| -> InstallState {
            serde_json::from_str(&format!(
                r#"{{"schema":1,"status":"installed","version":"1.4.5","prefix":"kubeify",
                "port":8443,"bind":"0.0.0.0","host":"h","download_url":"https://x",
                "dashboard_url":"https://h:8443","tls":null,"postgres_major":16,
                "installed_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"{extra}}}"#
            ))
            .unwrap()
        };
        assert!(with(r#","firewall":false"#).firewall_skipped());
        assert!(!with(r#","firewall":true"#).firewall_skipped());
        assert!(!with(r#","firewall_pending":true"#).firewall_skipped());
        // Recorded: the record wins.
        assert!(with(r#","firewall":true,"firewall_skip":true"#).firewall_skipped());
        assert!(!with(r#","firewall":false,"firewall_skip":false"#).firewall_skipped());
        // Written only once recorded (older CLIs read the file too).
        let mut s = with(r#","firewall":false"#);
        assert!(!serde_json::to_string(&s).unwrap().contains("firewall_skip"));
        s.firewall_skip = Some(true);
        assert!(
            serde_json::to_string(&s)
                .unwrap()
                .contains(r#""firewall_skip":true"#)
        );
    }

    /// The default public URL is not written (old CLIs read the file too).
    #[test]
    fn default_public_url_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        std::fs::write(
            layout.state_file(),
            r#"{"schema":1,"status":"installed","version":"0.1.0","prefix":"kubeify","port":8443,
            "bind":"0.0.0.0","host":"h","download_url":"https://x","dashboard_url":"https://h:8443",
            "tls":null,"postgres_major":16,"installed_at":"2026-12-01T00:00:00Z",
            "updated_at":"2026-12-01T00:00:00Z"}"#,
        )
        .unwrap();
        let mut s = load(&layout).unwrap().unwrap();
        let text = serde_json::to_string(&s).unwrap();
        assert!(!text.contains("public_url"), "{text}");
        s.public_url = Some("https://h".into());
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains(r#""public_url":"https://h""#), "{text}");
    }

    #[test]
    fn parses_postgres_major() {
        assert_eq!(postgres_major("16.9-alpine"), Some(16));
        assert_eq!(postgres_major("17-alpine"), Some(17));
        assert_eq!(postgres_major("latest"), None);
    }
}
