//! The `kubeify-agent` service on this host: install the verified binary
//! and the systemd unit, enroll, wait for the connection, remove.
//!
//! Used by `kubeify join` (a new server) and `kubeify install` (the
//! control-plane host's own agent). The binary comes from the same signed
//! release manifest as everything else: its SHA-256 must match the
//! manifest entry for this platform. Key generation and enrollment happen
//! inside the agent (`kubeify-agent enroll`), so the private key is created
//! by the process that keeps it and never passes through the CLI.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::host::FileWriter;
use crate::manifest::Manifest;
use crate::release::ReleaseSource;

/// The systemd unit (also in `deploy/agent/`).
pub const UNIT: &str = include_str!("../../../deploy/agent/kubeify-agent.service");
/// The boot-time network unit (mesh interface + firewall, before Docker).
pub const NETWORK_UNIT: &str = include_str!("../../../deploy/agent/kubeify-network.service");
/// File name of the network unit.
pub const NETWORK_UNIT_NAME: &str = "kubeify-network.service";
/// Binary name in releases and on the host.
pub const BINARY: &str = "kubeify-agent";
/// Largest accepted agent binary.
const MAX_BINARY_BYTES: u64 = 200 * 1024 * 1024;

/// Where the agent lives on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLayout {
    /// `/usr/local/bin/kubeify-agent`.
    pub binary: PathBuf,
    /// `/etc/systemd/system/kubeify-agent.service`.
    pub unit: PathBuf,
    /// `/etc/kubeify-agent`.
    pub config_dir: PathBuf,
    /// `/var/lib/kubeify-agent`.
    pub state_dir: PathBuf,
    /// Whether to drive systemd (false in tests).
    pub systemd: bool,
}

impl Default for AgentLayout {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("/usr/local/bin/kubeify-agent"),
            unit: PathBuf::from("/etc/systemd/system/kubeify-agent.service"),
            config_dir: PathBuf::from("/etc/kubeify-agent"),
            state_dir: PathBuf::from("/var/lib/kubeify-agent"),
            systemd: systemd_available(),
        }
    }
}

impl AgentLayout {
    /// The network unit (next to the agent unit).
    #[must_use]
    pub fn network_unit(&self) -> PathBuf {
        self.unit.with_file_name(NETWORK_UNIT_NAME)
    }

    /// Whether an agent identity exists (enrolled and not decommissioned).
    #[must_use]
    pub fn is_enrolled(&self) -> bool {
        self.config_dir.join("identity/node.key").exists()
            && self.config_dir.join("agent.toml").exists()
    }

    /// Whether anything of the agent is installed.
    #[must_use]
    pub fn is_present(&self) -> bool {
        self.binary.exists() || self.unit.exists() || self.config_dir.exists()
    }
}

/// Whether systemd manages this host (the agent needs it).
#[must_use]
pub fn systemd_available() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// The release target triple of this host.
#[must_use]
pub fn target_triple() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-unknown-linux-musl"),
        "aarch64" => Some("aarch64-unknown-linux-musl"),
        _ => None,
    }
}

/// Downloads the agent binary of `manifest` for this host and checks its
/// SHA-256 against the (already signature-verified) manifest.
pub fn fetch_binary(source: &ReleaseSource, manifest: &Manifest) -> Result<Vec<u8>> {
    let target = target_triple().ok_or_else(|| {
        Error::UnsupportedPlatform(format!("CPU architecture {}", std::env::consts::ARCH))
    })?;
    let artifact = manifest
        .binaries
        .get(BINARY)
        .and_then(|t| t.get(target))
        .ok_or_else(|| {
            Error::Invalid(format!(
                "release {} has no {BINARY} for {target}",
                manifest.version
            ))
        })?;
    let url = source.file_url(&manifest.version, &format!("{BINARY}-{target}"));
    let bytes = source.fetch(&url, MAX_BINARY_BYTES)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    if digest != artifact.sha256 {
        return Err(Error::Download {
            url,
            reason: format!(
                "SHA-256 mismatch: the signed manifest says {}, the download is {digest}",
                artifact.sha256
            ),
        });
    }
    Ok(bytes)
}

/// Installs the binary (0755, root) if it differs. Returns whether it changed.
pub fn install_binary(writer: &FileWriter, layout: &AgentLayout, bytes: &[u8]) -> Result<bool> {
    if std::fs::read(&layout.binary).is_ok_and(|b| b == bytes) {
        return Ok(false);
    }
    if let Some(dir) = layout.binary.parent() {
        std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    }
    writer.write(&layout.binary, bytes, 0o755, Some((0, 0)))?;
    Ok(true)
}

/// Installs the systemd units (agent and network) if they differ. Returns
/// whether any changed.
pub fn install_unit(writer: &FileWriter, layout: &AgentLayout) -> Result<bool> {
    let bin = layout.binary.to_string_lossy();
    let mut changed = false;
    for (path, text) in [
        (layout.unit.clone(), UNIT),
        (layout.network_unit(), NETWORK_UNIT),
    ] {
        let unit = text.replace("/usr/local/bin/kubeify-agent", &bin);
        if std::fs::read_to_string(&path).is_ok_and(|u| u == unit) {
            continue;
        }
        writer.write(&path, unit.as_bytes(), 0o644, Some((0, 0)))?;
        changed = true;
    }
    Ok(changed)
}

/// Runs the agent binary with `args` (global dirs first); stdout on success.
pub fn run_agent(layout: &AgentLayout, args: &[&str]) -> Result<String> {
    let out = Command::new(&layout.binary)
        .arg("--config-dir")
        .arg(&layout.config_dir)
        .arg("--state-dir")
        .arg(&layout.state_dir)
        .args(args)
        .env("KUBEIFY_AGENT_LOG", "warn")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::io(&layout.binary, e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(Error::Conflict(format!(
            "kubeify-agent {}: {}",
            args.first().copied().unwrap_or(""),
            err.lines()
                .rfind(|l| !l.trim().is_empty())
                .unwrap_or("failed")
                .trim()
        )))
    }
}

/// What `kubeify-agent network down` did, per part: a failed mesh
/// teardown does not hide a restored firewall (or the other way round).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkDown {
    /// Mesh actions taken.
    pub mesh_actions: Vec<String>,
    /// Why the mesh teardown failed.
    pub mesh_error: Option<String>,
    /// The firewall was restored to its state before Kubeify.
    pub firewall_restored: bool,
    /// Why restoring the firewall failed.
    pub firewall_error: Option<String>,
}

impl NetworkDown {
    /// Parses `network down --json` output.
    #[must_use]
    pub fn parse_json(out: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(out.trim()).ok()?;
        let text = |p: &str| {
            v.pointer(p)
                .and_then(|e| e.as_str())
                .filter(|e| !e.is_empty())
                .map(str::to_owned)
        };
        Some(Self {
            mesh_actions: v
                .pointer("/mesh/actions")?
                .as_array()?
                .iter()
                .filter_map(|a| a.as_str().map(str::to_owned))
                .collect(),
            mesh_error: text("/mesh/error"),
            firewall_restored: v.pointer("/firewall/result")?.as_str()? == "restored",
            firewall_error: text("/firewall/error"),
        })
    }

    /// Lines for the uninstall summary (a restored firewall is reported
    /// as `firewall restored ...`).
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut out = self.mesh_actions.clone();
        if let Some(e) = &self.mesh_error {
            out.push(format!("mesh teardown failed: {e}"));
        }
        if self.firewall_restored {
            out.push("firewall restored to its state before Kubeify".to_owned());
        }
        if let Some(e) = &self.firewall_error {
            out.push(format!("could not restore the firewall: {e}"));
        }
        out
    }
}

/// Runs `kubeify-agent network down --json`, reading its report whatever
/// the exit code. The teardown runs once: only an agent from before
/// `--json` (which rejects the flag and does nothing) is asked again in the
/// text form; any other output is read as text.
pub fn network_down(layout: &AgentLayout) -> Result<NetworkDown> {
    let run = |args: &[&str]| {
        Command::new(&layout.binary)
            .arg("--config-dir")
            .arg(&layout.config_dir)
            .arg("--state-dir")
            .arg(&layout.state_dir)
            .args(args)
            .env("KUBEIFY_AGENT_LOG", "warn")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::io(&layout.binary, e))
    };
    let out = run(&["network", "down", "--json"])?;
    if let Some(d) = NetworkDown::parse_json(&String::from_utf8_lossy(&out.stdout)) {
        return Ok(d);
    }
    let out = if rejects_json_flag(&out) {
        run(&["network", "down"])?
    } else {
        out
    };
    Ok(NetworkDown::parse_text(&out))
}

/// The agent refused `--json` as a usage error (exit 2, before doing
/// anything).
fn rejects_json_flag(out: &std::process::Output) -> bool {
    out.status.code() == Some(2) && String::from_utf8_lossy(&out.stderr).contains("--json")
}

impl NetworkDown {
    /// Reads the text form of `network down`.
    fn parse_text(out: &std::process::Output) -> Self {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut d = NetworkDown::default();
        for l in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if l.starts_with("firewall restored") {
                d.firewall_restored = true;
            } else if !l.starts_with("firewall:") {
                d.mesh_actions.push(l.to_owned());
            }
        }
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            d.mesh_error = Some(
                err.lines()
                    .rfind(|l| !l.trim().is_empty())
                    .unwrap_or("failed")
                    .trim()
                    .to_owned(),
            );
        }
        d
    }
}

/// The server ID of an enrolled agent (`status.json`, else `agent.toml`).
#[must_use]
pub fn enrolled_server_id(layout: &AgentLayout) -> Option<String> {
    if let Some(s) = status(layout).filter(|s| !s.server_id.is_empty()) {
        return Some(s.server_id);
    }
    let toml = std::fs::read_to_string(layout.config_dir.join("agent.toml")).ok()?;
    toml.lines().find_map(|l| {
        let v = l
            .trim()
            .strip_prefix("server_id")?
            .trim_start()
            .strip_prefix('=')?;
        let v = v.trim().trim_matches('"');
        (!v.is_empty()).then(|| v.to_owned())
    })
}

/// `network down` logged this host out of the tailnet Kubeify had joined
/// (the agent's `tailscale-left` marker, kept with its identity).
#[must_use]
pub fn left_tailnet(layout: &AgentLayout) -> bool {
    layout.config_dir.join("tailscale-left").exists()
}

/// The agent's mesh address (`10.213.128.1`) while its mesh is up: an
/// address reported together with an error (the assignment exists, but
/// the interface or tailnet is not working) does not count — the same
/// rule as `kubeify-agent self-check`.
#[must_use]
pub fn mesh_address(layout: &AgentLayout) -> Option<String> {
    let out = run_agent(layout, &["mesh", "status", "--json"]).ok()?;
    live_mesh_address(&out)
}

/// The live mesh address in `mesh status --json` output (see
/// [`mesh_address`]).
#[must_use]
pub fn live_mesh_address(out: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(out.trim()).ok()?;
    if v.get("error")
        .and_then(|e| e.as_str())
        .is_some_and(|e| !e.trim().is_empty())
    {
        return None;
    }
    let addr = v.get("overlay_address")?.as_str()?;
    let ip = addr.split('/').next()?;
    ip.parse::<std::net::Ipv4Addr>().ok().map(|i| i.to_string())
}

/// Waits for the agent's mesh address.
pub fn wait_mesh_address(layout: &AgentLayout, timeout: Duration) -> Result<String> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(a) = mesh_address(layout) {
            return Ok(a);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let detail = run_agent(layout, &["mesh", "status", "--json"])
        .ok()
        .and_then(|o| serde_json::from_str::<serde_json::Value>(&o).ok())
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
        .filter(|e| !e.is_empty())
        .unwrap_or_else(|| "no mesh address yet".into());
    Err(Error::Unhealthy {
        name: "mesh".into(),
        detail: format!(
            "this server did not join the mesh within {} s: {detail}",
            timeout.as_secs()
        ),
    })
}

/// Waits until the agent is connected through `endpoint`.
pub fn wait_connected_via(
    layout: &AgentLayout,
    endpoint: &str,
    timeout: Duration,
) -> Result<AgentStatus> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(s) = status(layout)
            && s.state == "connected"
            && s.endpoint == endpoint
        {
            return Ok(s);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(Error::Unhealthy {
        name: "kubeify-agent".into(),
        detail: format!(
            "not connected through the mesh endpoint {endpoint} after {} s (currently: {})",
            timeout.as_secs(),
            status(layout).map_or_else(
                || "no status".into(),
                |s| format!("{} via {}", s.state, s.endpoint)
            )
        ),
    })
}

/// Runs `systemctl <args>`.
pub fn systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::io("systemctl", e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Result of `kubeify-agent enroll --json`.
#[derive(Debug, Clone, Deserialize)]
pub struct Enrolled {
    /// Server ID.
    pub server_id: String,
    /// Server name.
    pub server_name: String,
    /// Certificate expiry (Unix seconds).
    pub certificate_not_after: i64,
    /// Pinned CA fingerprint.
    pub ca_fingerprint: String,
    /// Enrolled, but the mesh could not come up yet (the agent retries).
    #[serde(default)]
    pub mesh_error: Option<String>,
    /// Joined as a server shared between orgs (older agents: absent).
    #[serde(default)]
    pub shared: Option<bool>,
    /// Where that came from: `flag`, `token` or `default`.
    #[serde(default)]
    pub shared_from: Option<String>,
}

/// Why this host's mesh is not up, with a hint (`kubeify-agent mesh status`).
#[must_use]
pub fn mesh_problem(layout: &AgentLayout) -> Option<String> {
    let out = run_agent(layout, &["mesh", "status", "--json"]).ok()?;
    let v: serde_json::Value = serde_json::from_str(&out).ok()?;
    let e = v.get("error")?.as_str()?.trim();
    if e.is_empty() {
        return None;
    }
    Some(match v.get("hint").and_then(|h| h.as_str()) {
        Some(h) => format!("{e} ({h})"),
        None => e.to_owned(),
    })
}

/// Whether Kubeify manages the host firewall (`kubeify-agent firewall
/// status`; false when the agent cannot tell).
#[must_use]
pub fn firewall_managed(layout: &AgentLayout) -> bool {
    run_agent(layout, &["firewall", "status", "--json"])
        .ok()
        .and_then(|o| serde_json::from_str::<serde_json::Value>(&o).ok())
        .is_some_and(|v| v["managed"] == true)
}

/// Runs `kubeify-agent enroll` (the token goes through the environment,
/// never the command line).
pub fn enroll(layout: &AgentLayout, token: &str, server: &str, force: bool) -> Result<Enrolled> {
    enroll_as(layout, token, server, force, None)
}

/// [`enroll`]; `shared`: other orgs' work runs on this server
/// (`--shared`: the host shell and privileged workloads are turned off in
/// `agent.toml`); `None`: the choice made for the join token applies.
pub fn enroll_as(
    layout: &AgentLayout,
    token: &str,
    server: &str,
    force: bool,
    shared: Option<bool>,
) -> Result<Enrolled> {
    let mut cmd = Command::new(&layout.binary);
    cmd.arg("--config-dir")
        .arg(&layout.config_dir)
        .arg("--state-dir")
        .arg(&layout.state_dir)
        .args(["enroll", "--json", "--server", server])
        .env("KUBEIFY_JOIN_TOKEN", token)
        .env("KUBEIFY_AGENT_LOG", "warn")
        .stdin(Stdio::null());
    if force {
        cmd.arg("--force");
    }
    match shared {
        Some(true) => {
            cmd.arg("--shared");
        }
        Some(false) => {
            cmd.arg("--shared=false");
        }
        None => {}
    }
    let out = cmd.output().map_err(|e| Error::io(&layout.binary, e))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        let msg = msg
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("enrollment failed")
            .trim()
            .trim_start_matches("kubeify-agent enroll: ")
            .to_owned();
        return Err(Error::Conflict(format!("enrollment failed: {msg}")));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|e| Error::Invalid(format!("unexpected output from kubeify-agent: {e}")))
}

/// What the running agent reports (`status.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct AgentStatus {
    /// `connecting`, `connected`, `decommissioned`, `stopped`.
    pub state: String,
    /// Server ID.
    pub server_id: String,
    /// Endpoint.
    pub endpoint: String,
    /// Control-plane instance.
    pub instance_id: String,
    /// Last error.
    pub last_error: Option<String>,
}

/// Reads the agent's status file.
#[must_use]
pub fn status(layout: &AgentLayout) -> Option<AgentStatus> {
    let bytes = std::fs::read(layout.state_dir.join("status.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Waits until the agent reports `connected` (or `timeout`).
pub fn wait_connected(layout: &AgentLayout, timeout: Duration) -> Result<AgentStatus> {
    let start = Instant::now();
    let mut last: Option<AgentStatus> = None;
    while start.elapsed() < timeout {
        if let Some(s) = status(layout) {
            if s.state == "connected" {
                return Ok(s);
            }
            if s.state == "decommissioned" {
                return Err(Error::Conflict(
                    "the control plane rejected this server (it was removed); create a new join \
                     token and join again"
                        .into(),
                ));
            }
            last = Some(s);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(Error::Unhealthy {
        name: "kubeify-agent".into(),
        detail: format!(
            "not connected after {} s{}; check `journalctl -u kubeify-agent`",
            timeout.as_secs(),
            last.and_then(|s| s.last_error)
                .map(|e| format!(" (last error: {e})"))
                .unwrap_or_default()
        ),
    })
}

/// Installs the binary and unit, (re)starts the service. Returns
/// (binary changed, unit changed).
pub fn deploy(writer: &FileWriter, layout: &AgentLayout, binary: &[u8]) -> Result<(bool, bool)> {
    let bin = install_binary(writer, layout, binary)?;
    let unit = install_unit(writer, layout)?;
    if unit {
        systemctl(&["daemon-reload"])?;
    }
    systemctl(&["enable", "kubeify-agent.service", NETWORK_UNIT_NAME])?;
    if bin || unit {
        systemctl(&["restart", "kubeify-agent.service"])?;
    } else {
        systemctl(&["start", "kubeify-agent.service"])?;
    }
    Ok((bin, unit))
}

/// Stops and removes the agent: service, unit and binary, and — unless
/// `keep_identity` — its identity and state. Returns what was removed.
pub fn remove(layout: &AgentLayout, keep_identity: bool) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    if layout.systemd && layout.unit.exists() {
        let _ = systemctl(&["disable", "--now", "kubeify-agent.service"]);
        removed.push("stopped and disabled kubeify-agent.service".to_owned());
    }
    if layout.systemd && layout.network_unit().exists() {
        let _ = systemctl(&["disable", NETWORK_UNIT_NAME]);
    }
    // With the agent stopped: remove the mesh interface, leave a tailnet
    // Kubeify joined and restore the firewall to its state before Kubeify
    // (the agent reports what it actually did, each part on its own).
    if layout.binary.exists() {
        match network_down(layout) {
            Ok(d) => removed.extend(d.lines()),
            Err(e) => tracing::warn!(error = %e, "cannot tear down the mesh / firewall"),
        }
    }
    let network_unit = layout.network_unit();
    for f in [&layout.unit, &network_unit, &layout.binary] {
        match std::fs::remove_file(f) {
            Ok(()) => removed.push(format!("removed {}", f.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(f, e)),
        }
    }
    if layout.systemd {
        let _ = systemctl(&["daemon-reload"]);
    }
    if keep_identity {
        return Ok(removed);
    }
    for (d, what) in [
        (&layout.config_dir, "identity and configuration"),
        (&layout.state_dir, "status"),
    ] {
        match std::fs::remove_dir_all(d) {
            Ok(()) => removed.push(format!("deleted {} ({what})", d.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(d, e)),
        }
    }
    Ok(removed)
}

/// The CLI's own version (the agent always matches it).
pub fn cli_version() -> Result<Version> {
    crate::VERSION
        .parse()
        .map_err(|e| Error::Invalid(format!("this binary has an invalid version: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Ownership;

    #[test]
    fn unit_is_hardened_and_does_not_restart_after_decommissioning() {
        assert!(UNIT.contains("ExecStart=/usr/local/bin/kubeify-agent run"));
        assert!(UNIT.contains("RestartPreventExitStatus=78"));
        assert!(UNIT.contains("NoNewPrivileges=yes"));
        assert!(UNIT.contains("UMask=0077"));
    }

    #[test]
    fn install_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let layout = AgentLayout {
            binary: dir.path().join("bin/kubeify-agent"),
            unit: dir.path().join("kubeify-agent.service"),
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
            systemd: false,
        };
        let w = FileWriter {
            ownership: Ownership::Relaxed,
        };
        assert!(install_binary(&w, &layout, b"v1").unwrap());
        assert!(!install_binary(&w, &layout, b"v1").unwrap());
        assert!(install_binary(&w, &layout, b"v2").unwrap());
        assert!(install_unit(&w, &layout).unwrap());
        assert!(!install_unit(&w, &layout).unwrap());
        let unit = std::fs::read_to_string(&layout.unit).unwrap();
        assert!(unit.contains(&layout.binary.to_string_lossy().to_string()));
        assert!(layout.is_present() && !layout.is_enrolled());
        std::fs::create_dir_all(layout.config_dir.join("identity")).unwrap();
        std::fs::write(layout.config_dir.join("identity/node.key"), "k").unwrap();
        std::fs::write(layout.config_dir.join("agent.toml"), "x").unwrap();
        assert!(layout.is_enrolled());
        let kept = remove(&layout, true).unwrap();
        assert!(layout.is_enrolled(), "{kept:?}");
        assert_eq!(kept.len(), 3, "units and binary: {kept:?}");
        assert!(
            kept.iter()
                .all(|l| !l.contains("systemctl") && !l.contains("disabled"))
        );
        let removed = remove(&layout, false).unwrap();
        assert_eq!(removed.len(), 1, "{removed:?}");
        assert!(!layout.is_present());
    }

    /// A failed mesh teardown does not hide that the firewall was restored.
    #[test]
    fn network_down_reports_the_firewall_on_its_own() {
        let d = NetworkDown::parse_json(
            r#"{"mesh":{"ok":false,"actions":[],"error":"mesh: wg: busy"},
                "firewall":{"ok":true,"result":"restored","error":null}}"#,
        )
        .unwrap();
        assert!(d.firewall_restored);
        assert_eq!(d.mesh_error.as_deref(), Some("mesh: wg: busy"));
        let lines = d.lines();
        assert!(lines.iter().any(|l| l.starts_with("firewall restored")));
        assert!(lines.iter().any(|l| l.contains("mesh teardown failed")));
        let d = NetworkDown::parse_json(
            r#"{"mesh":{"ok":true,"actions":["removed the kubeify0 interface"],"error":null},
                "firewall":{"ok":false,"result":"failed","error":"firewall: nft: busy"}}"#,
        )
        .unwrap();
        assert!(!d.firewall_restored);
        assert!(
            d.lines()
                .iter()
                .any(|l| l.contains("could not restore the firewall"))
        );
        assert!(NetworkDown::parse_json("removed the kubeify0 interface").is_none());
    }

    /// The real agent binary is not available here: a script stands in,
    /// exiting non-zero after restoring the firewall.
    #[test]
    fn network_down_reads_the_report_of_a_failing_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("kubeify-agent");
        std::fs::write(
            &bin,
            "#!/bin/sh\necho '{\"mesh\":{\"ok\":false,\"actions\":[],\"error\":\"wg busy\"},\"firewall\":{\"ok\":true,\"result\":\"restored\",\"error\":null}}'\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let layout = AgentLayout {
            binary: bin,
            unit: dir.path().join("u"),
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
            systemd: false,
        };
        // A concurrently forked test process may briefly hold the new
        // file open for writing (ETXTBSY): retry.
        let mut tries = 0;
        let d = loop {
            match network_down(&layout) {
                Ok(d) => break d,
                Err(e) if tries < 50 => {
                    tries += 1;
                    let _ = e;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        };
        assert!(d.firewall_restored, "{d:?}");
        assert_eq!(d.mesh_error.as_deref(), Some("wg busy"));
    }

    /// Text output (not JSON) is read once: `network down` is not run a
    /// second time unless the agent rejected `--json`.
    #[test]
    fn network_down_runs_once_unless_json_is_unknown() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("runs");
        let layout = |script: &str| {
            let bin = dir.path().join(format!("agent-{}", script.len()));
            std::fs::write(&bin, script).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            AgentLayout {
                binary: bin,
                unit: dir.path().join("u"),
                config_dir: dir.path().join("etc"),
                state_dir: dir.path().join("var"),
                systemd: false,
            }
        };
        let run = |l: &AgentLayout| {
            let mut tries = 0;
            loop {
                match network_down(l) {
                    Ok(d) => break d,
                    Err(_) if tries < 50 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        };
        let runs = || {
            std::fs::read_to_string(&count)
                .unwrap_or_default()
                .lines()
                .count()
        };
        // A current agent that printed text (e.g. a crash before the JSON).
        let l = layout(&format!(
            "#!/bin/sh\necho run >> '{}'\necho 'removed the kubeify0 interface'\necho 'firewall restored to its state before Kubeify'\nexit 1\n",
            count.display()
        ));
        let d = run(&l);
        assert_eq!(runs(), 1);
        assert!(d.firewall_restored);
        assert_eq!(
            d.mesh_actions,
            vec!["removed the kubeify0 interface".to_owned()]
        );
        // An agent from before `--json`: usage error, then the text form.
        std::fs::remove_file(&count).unwrap();
        let l = layout(&format!(
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = --json ] && {{ echo \"error: unexpected argument '--json' found\" >&2; exit 2; }}; done\necho run >> '{}'\necho 'firewall restored to its state before Kubeify'\n",
            count.display()
        ));
        let d = run(&l);
        assert_eq!(runs(), 1);
        assert!(d.firewall_restored && d.mesh_error.is_none(), "{d:?}");
    }

    /// An assigned address with a mesh error is not a live mesh.
    #[test]
    fn a_mesh_with_an_error_has_no_live_address() {
        assert_eq!(
            live_mesh_address(r#"{"overlay_address":"10.213.128.1/17","error":""}"#).as_deref(),
            Some("10.213.128.1")
        );
        assert_eq!(
            live_mesh_address(r#"{"overlay_address":"100.64.0.3/32"}"#).as_deref(),
            Some("100.64.0.3")
        );
        assert!(
            live_mesh_address(
                r#"{"overlay_address":"10.213.128.1/17","error":"Cannot find device \"kubeify0\""}"#
            )
            .is_none()
        );
        assert!(live_mesh_address(r#"{"overlay_address":"","error":""}"#).is_none());
        assert!(live_mesh_address("no mesh on this server").is_none());
    }

    #[test]
    fn enrolled_server_id_falls_back_to_agent_toml() {
        let dir = tempfile::tempdir().unwrap();
        let layout = AgentLayout {
            binary: dir.path().join("bin"),
            unit: dir.path().join("u"),
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
            systemd: false,
        };
        assert!(enrolled_server_id(&layout).is_none());
        std::fs::create_dir_all(&layout.config_dir).unwrap();
        std::fs::write(
            layout.config_dir.join("agent.toml"),
            "server_name = \"cp\"\nserver_id = \"0190-abc\"\n",
        )
        .unwrap();
        assert_eq!(enrolled_server_id(&layout).as_deref(), Some("0190-abc"));
        assert!(!left_tailnet(&layout));
        std::fs::write(layout.config_dir.join("tailscale-left"), "x").unwrap();
        assert!(left_tailnet(&layout));
    }

    #[test]
    fn status_file_parses() {
        let dir = tempfile::tempdir().unwrap();
        let layout = AgentLayout {
            state_dir: dir.path().to_path_buf(),
            ..AgentLayout::default()
        };
        assert!(status(&layout).is_none());
        std::fs::write(
            dir.path().join("status.json"),
            r#"{"state":"connected","server_id":"s","endpoint":"e","instance_id":"i","version":"1","last_error":null,"since":"2026-01-01T00:00:00Z","pid":1}"#,
        )
        .unwrap();
        assert_eq!(status(&layout).unwrap().state, "connected");
    }
}
