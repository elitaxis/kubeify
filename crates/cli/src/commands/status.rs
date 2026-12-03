//! `kubeify status`: containers, health and versions of this install.
//! Exit code 0 when everything is running and healthy, 1 on errors, 2 when
//! degraded or not installed.

use std::process::ExitCode;

use serde::Serialize;

use crate::cli::{Cli, StatusArgs};
use crate::docker::{
    ContainerInfo, DockerApi, Health, LABEL_COMPONENT, LABEL_INSTANCE, LABEL_VERSION, RunState,
};
use crate::error::{Error, Result};
use crate::stack::{COMPONENTS, DEFAULT_PREFIX, Layout, Names};
use crate::state::{self, DatabaseState, InstallState, Status};
use crate::ui;

/// One component row.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Row {
    /// Component.
    pub component: String,
    /// Container name.
    pub container: String,
    /// `running`, `exited (1)`, `missing`, ...
    pub state: String,
    /// `healthy`, `unhealthy`, `starting`, `-`.
    pub health: String,
    /// Image digest (short).
    pub image: String,
    /// Kubeify version label.
    pub version: String,
    /// Running and (if checked) healthy.
    pub ok: bool,
}

/// The whole report.
#[derive(Debug, Serialize)]
pub struct Report {
    /// Install state, when readable.
    pub install: Option<InstallState>,
    /// Component rows.
    pub components: Vec<Row>,
    /// Everything OK.
    pub healthy: bool,
    /// The agent control endpoint is still public (this host's mesh is not
    /// up, so the installer kept `control.kubeify.internal` on the public
    /// entrypoints: the bootstrap port and, unless disabled, the join
    /// port). Independent of `--join-port 0`.
    pub control_endpoint_public: bool,
    /// Host ports the public control route is reachable on (empty when
    /// it is mesh-only).
    pub control_endpoint_public_ports: Vec<u16>,
    /// The live mesh check of this host's agent (`None` when there is no
    /// local agent to ask).
    pub mesh: Option<MeshCheck>,
}

/// What this host's agent reports about its mesh right now
/// (`kubeify-agent mesh status`), checked like `kubeify-agent
/// self-check`: an assignment, an overlay address and no error.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MeshCheck {
    /// The mesh is up.
    pub up: bool,
    /// This host's live mesh address.
    pub address: Option<String>,
    /// Why it is not up.
    pub error: Option<String>,
}

impl MeshCheck {
    /// Interprets `kubeify-agent mesh status --json` output (or the
    /// failure to run it).
    #[must_use]
    pub fn from_agent(out: std::result::Result<&str, String>) -> Self {
        let down = |e: String| Self {
            up: false,
            address: None,
            error: Some(e),
        };
        let out = match out {
            Ok(o) => o,
            Err(e) => return down(e),
        };
        if let Some(a) = crate::agent::live_mesh_address(out) {
            return Self {
                up: true,
                address: Some(a),
                error: None,
            };
        }
        let error = serde_json::from_str::<serde_json::Value>(out.trim())
            .ok()
            .and_then(|v| {
                let e = v.get("error")?.as_str()?.trim().to_owned();
                (!e.is_empty()).then(|| match v.get("hint").and_then(|h| h.as_str()) {
                    Some(h) => format!("{e} ({h})"),
                    None => e,
                })
            })
            .unwrap_or_else(|| {
                if out.contains("no mesh") {
                    "no mesh assignment yet".to_owned()
                } else {
                    "not up yet".to_owned()
                }
            });
        down(error)
    }

    /// Asks this host's agent (when installed).
    #[must_use]
    pub fn probe(layout: &crate::agent::AgentLayout) -> Option<Self> {
        if !layout.binary.exists() || !layout.is_enrolled() {
            return None;
        }
        let out = crate::agent::run_agent(layout, &["mesh", "status", "--json"])
            .map_err(|e| e.to_string());
        Some(Self::from_agent(out.as_deref().map_err(Clone::clone)))
    }

    /// Whether the mesh is up with the address the control route uses.
    fn matches(&self, recorded: Option<&str>) -> bool {
        self.up && recorded.is_none_or(|r| self.address.as_deref() == Some(r))
    }
}

/// Whether the install still serves the agent control endpoint publicly:
/// until this host's mesh is up the control route stays on the public
/// entrypoints. The bootstrap entrypoint always carries it, so
/// `--join-port 0` does not make it private.
fn control_public(s: &InstallState) -> bool {
    s.mesh_address.is_none()
}

/// Host ports the public control route listens on.
fn control_public_ports(s: &InstallState) -> Vec<u16> {
    if !control_public(s) {
        return Vec::new();
    }
    let mut v = vec![s.port];
    let join = s.join_port.unwrap_or(443);
    if join != 0 {
        v.push(join);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// A configured mesh that is not up on a host whose agent runs
/// (degraded): the recorded state says the route is still public, or the
/// live check finds the mesh down (or on another address) — then a
/// mesh-only control route is unreachable.
fn mesh_down(s: &InstallState, live: Option<&MeshCheck>) -> bool {
    if s.local_agent.is_none() {
        return false;
    }
    control_public(s) || live.is_some_and(|m| !m.matches(s.mesh_address.as_deref()))
}

fn row(component: &str, name: &str, c: Option<&ContainerInfo>) -> Row {
    let Some(c) = c else {
        return Row {
            component: component.into(),
            container: name.into(),
            state: "missing".into(),
            health: "-".into(),
            image: "-".into(),
            version: "-".into(),
            ok: false,
        };
    };
    let state = match &c.state {
        RunState::Running => "running".to_owned(),
        RunState::Created => "created".to_owned(),
        RunState::Restarting => "restarting".to_owned(),
        RunState::Exited(code) => format!("exited ({code})"),
        RunState::Other(s) => s.clone(),
    };
    let (health, healthy) = match &c.health {
        Health::None => ("-".to_owned(), true),
        Health::Starting => ("starting".to_owned(), false),
        Health::Healthy => ("healthy".to_owned(), true),
        Health::Unhealthy(_) => ("unhealthy".to_owned(), false),
    };
    let image = c.image.split_once("@sha256:").map_or_else(
        || c.image.clone(),
        |(_, d)| format!("sha256:{}", &d[..d.len().min(12)]),
    );
    Row {
        component: component.into(),
        container: c.name.clone(),
        state,
        health,
        image,
        version: c
            .labels
            .get(LABEL_VERSION)
            .cloned()
            .unwrap_or_else(|| "-".into()),
        ok: c.state == RunState::Running && healthy,
    }
}

/// Builds the report.
pub async fn report(
    docker: &dyn DockerApi,
    install: Option<InstallState>,
    mesh: Option<MeshCheck>,
) -> Result<Report> {
    let prefix = install
        .as_ref()
        .map_or(DEFAULT_PREFIX, |s| s.prefix.as_str())
        .to_owned();
    let names = Names::new(&prefix);
    let found = docker.list_containers(&[(LABEL_INSTANCE, &prefix)]).await?;
    let external_db = install
        .as_ref()
        .is_some_and(|s| matches!(s.database, DatabaseState::External { .. }));
    let components: Vec<Row> = COMPONENTS
        .iter()
        .filter(|comp| !(external_db && **comp == "postgres"))
        .map(|comp| {
            let c = found
                .iter()
                .find(|c| c.labels.get(LABEL_COMPONENT).map(String::as_str) == Some(*comp));
            row(comp, &names.container(comp), c)
        })
        .collect();
    let healthy = components.iter().all(|r| r.ok)
        && install
            .as_ref()
            .is_none_or(|s| s.status == Status::Installed && !mesh_down(s, mesh.as_ref()));
    Ok(Report {
        control_endpoint_public: install.as_ref().is_some_and(control_public),
        control_endpoint_public_ports: install
            .as_ref()
            .map(control_public_ports)
            .unwrap_or_default(),
        install,
        components,
        healthy,
        mesh,
    })
}

/// Runs `kubeify status`.
pub async fn run(cli: &Cli, args: &StatusArgs) -> Result<ExitCode> {
    let layout = Layout::new(&cli.state_dir);
    let (install, note) = match state::load(&layout) {
        Ok(s) => (s, None),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::PermissionDenied => {
            (None, Some("run as root to see install details"))
        }
        Err(e) => return Err(e),
    };
    let (engine, _) = super::connect_docker().await?;
    // The live mesh check needs this host's agent (and root to read its
    // identity).
    let mesh = if install.as_ref().is_some_and(|s| s.local_agent.is_some()) {
        let al = crate::agent::AgentLayout::default();
        tokio::task::spawn_blocking(move || MeshCheck::probe(&al))
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let r = report(&engine, install, mesh).await?;
    if args.json {
        let json = serde_json::to_string_pretty(&r).map_err(|e| Error::Invalid(e.to_string()))?;
        ui::out(&json);
    } else {
        print_report(&r, note);
    }
    Ok(if r.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn print_report(r: &Report, note: Option<&str>) {
    let mut out = String::new();
    match &r.install {
        Some(s) => {
            out.push_str(&format!("Kubeify {} ({:?})\n", s.version, s.status));
            if let (Some(step), Some(err)) = (&s.failed_step, &s.error) {
                out.push_str(&format!("  last run failed at \"{step}\": {err}\n"));
                out.push_str("  run `kubeify install` to repair\n");
            }
            out.push_str(&format!("  Dashboard:   {}\n", s.dashboard_url));
            if let DatabaseState::External { redacted_url } = &s.database {
                out.push_str(&format!("  Database:    external, {redacted_url}\n"));
            }
            if let Some(d) = &s.panel_domain {
                out.push_str(&format!("  Panel domain: {d} (stored)\n"));
            }
            if let Some(t) = &s.tls {
                out.push_str(&format!(
                    "  Certificate: SHA-256 {}\n",
                    t.sha256_fingerprint
                ));
            }
            let join_port = s.join_port.unwrap_or(443);
            if join_port != 0 {
                out.push_str(&format!(
                    "  Join port:   {join_port}/tcp (agent endpoints)\n"
                ));
            }
            let live = r.mesh.as_ref();
            match &s.mesh_address {
                Some(a) if live.is_none_or(|m| m.matches(Some(a))) => out.push_str(&format!(
                    "  Agent control: mesh only ({a}:{})\n",
                    kubeify_core::mesh::MESH_CONTROL_PORT
                )),
                Some(a) => out.push_str(&format!(
                    "  Agent control: WARNING mesh-only on {a}:{}, but this host's mesh is NOT \
                     up ({}); agents cannot reach the control plane. Run `kubeify install` to \
                     restore the public control route until the mesh works\n",
                    kubeify_core::mesh::MESH_CONTROL_PORT,
                    live.map_or_else(String::new, |m| m.error.clone().unwrap_or_else(|| {
                        format!("its address is now {}", m.address.as_deref().unwrap_or("-"))
                    }))
                )),
                None => {
                    let ports: Vec<String> = control_public_ports(s)
                        .iter()
                        .map(|p| format!("{p}/tcp"))
                        .collect();
                    out.push_str(&format!(
                        "  Agent control: WARNING control endpoint public (mesh not up{}) on \
                         {}; fix the mesh and re-run `kubeify install`\n",
                        live.and_then(|m| m.error.as_deref())
                            .map(|e| format!(": {e}"))
                            .unwrap_or_default(),
                        ports.join(" and ")
                    ));
                }
            }
        }
        None => out.push_str(note.unwrap_or("Kubeify install state not found")),
    }
    out.push_str(&format!(
        "\n{:<10} {:<18} {:<12} {:<10} {:<20} {}\n",
        "COMPONENT", "CONTAINER", "STATE", "HEALTH", "IMAGE", "VERSION"
    ));
    for row in &r.components {
        out.push_str(&format!(
            "{:<10} {:<18} {:<12} {:<10} {:<20} {}\n",
            row.component, row.container, row.state, row.health, row.image, row.version
        ));
    }
    let agent = crate::agent::AgentLayout::default();
    if agent.is_present() {
        match crate::agent::status(&agent) {
            Some(a) => out.push_str(&format!(
                "\nAgent: {} (server {}{})\n",
                a.state,
                a.server_id,
                a.last_error
                    .filter(|_| a.state != "connected")
                    .map(|e| format!(", last error: {e}"))
                    .unwrap_or_default()
            )),
            None => out.push_str("\nAgent: installed, no status yet (kubeify-agent status)\n"),
        }
    }
    out.push_str(if r.healthy {
        "\nAll components are running."
    } else {
        "\nSome components need attention."
    });
    ui::out(&out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::tests::FakeDocker;
    use crate::reconcile::{ApplyOptions, apply, plan};
    use crate::stack::{self, tests::config, tests::images};

    #[tokio::test]
    async fn reports_missing_and_healthy() {
        let d = FakeDocker::default();
        let r = report(&d, None, None).await.unwrap();
        assert!(!r.healthy);
        assert!(r.components.iter().all(|c| c.state == "missing"));

        let s = stack::build(&config("kubeify"), &images());
        let opts = ApplyOptions {
            poll: std::time::Duration::from_millis(1),
            stable_polls: 1,
            timeout_scale: 0.01,
        };
        apply(&d, &s, &plan(&d, &s).await.unwrap(), opts, &|_| {})
            .await
            .unwrap();
        let r = report(&d, None, None).await.unwrap();
        assert!(r.healthy, "{:?}", r.components);
        assert_eq!(r.components[1].version, "1.0.0");
    }

    fn state(extra: &str) -> InstallState {
        serde_json::from_str(&format!(
            r#"{{"schema":1,"status":"installed","version":"1.0.0","prefix":"kubeify",
            "port":8443,"bind":"0.0.0.0","host":"h","download_url":"https://x",
            "dashboard_url":"https://h:8443","tls":null,"postgres_major":16,
            "installed_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"{extra}}}"#
        ))
        .unwrap()
    }

    /// `--join-port 0` does not hide the warning: the bootstrap
    /// entrypoint still carries the public control route.
    #[test]
    fn the_public_control_warning_does_not_depend_on_the_join_port() {
        let s = state(r#","join_port":0"#);
        assert!(control_public(&s));
        assert_eq!(control_public_ports(&s), vec![8443]);
        let s = state(r#","join_port":7443"#);
        assert_eq!(control_public_ports(&s), vec![7443, 8443]);
        // Pre-Phase-2 states: join port 443.
        assert_eq!(control_public_ports(&state("")), vec![443, 8443]);
        let s = state(r#","join_port":0,"mesh_address":"10.213.128.1""#);
        assert!(!control_public(&s));
        assert!(control_public_ports(&s).is_empty());
    }

    /// A running local agent whose mesh is not up degrades the report;
    /// installs without a local agent (no systemd) only warn.
    #[tokio::test]
    async fn a_mesh_that_is_not_up_degrades_health() {
        let d = FakeDocker::default();
        let s = stack::build(&config("kubeify"), &images());
        let opts = ApplyOptions {
            poll: std::time::Duration::from_millis(1),
            stable_polls: 1,
            timeout_scale: 0.01,
        };
        apply(&d, &s, &plan(&d, &s).await.unwrap(), opts, &|_| {})
            .await
            .unwrap();
        let r = report(&d, Some(state(r#","join_port":0"#)), None)
            .await
            .unwrap();
        assert!(r.healthy && r.control_endpoint_public);
        let r = report(&d, Some(state(r#","join_port":0,"local_agent":"x""#)), None)
            .await
            .unwrap();
        assert!(!r.healthy && r.control_endpoint_public);
        assert_eq!(r.control_endpoint_public_ports, vec![8443]);
        let mesh_state = || state(r#","local_agent":"x","mesh_address":"10.213.128.1""#);
        let r = report(&d, Some(mesh_state()), None).await.unwrap();
        assert!(r.healthy && !r.control_endpoint_public);

        // F2: the live check overrides the recorded state.
        let up = MeshCheck::from_agent(Ok(
            r#"{"overlay_address":"10.213.128.1/17","error":"","hint":null}"#,
        ));
        assert!(up.up);
        let r = report(&d, Some(mesh_state()), Some(up)).await.unwrap();
        assert!(r.healthy);
        let down = MeshCheck::from_agent(Ok(
            r#"{"overlay_address":"10.213.128.1/17","error":"Cannot find device \"kubeify0\"","hint":"load the wireguard module"}"#,
        ));
        assert!(!down.up);
        assert_eq!(
            down.error.as_deref(),
            Some("Cannot find device \"kubeify0\" (load the wireguard module)")
        );
        let r = report(&d, Some(mesh_state()), Some(down.clone()))
            .await
            .unwrap();
        assert!(
            !r.healthy,
            "a mesh-only route with the mesh down is degraded"
        );
        assert_eq!(r.mesh.as_ref(), Some(&down));
        // Up, but on another address than the route uses.
        let moved =
            MeshCheck::from_agent(Ok(r#"{"overlay_address":"10.213.128.9/17","error":""}"#));
        let r = report(&d, Some(mesh_state()), Some(moved)).await.unwrap();
        assert!(!r.healthy);
        // The agent cannot be asked / has no assignment.
        let gone = MeshCheck::from_agent(Err("kubeify-agent mesh: failed".into()));
        assert!(!gone.up);
        let none = MeshCheck::from_agent(Ok("no mesh on this server\n"));
        assert_eq!(none.error.as_deref(), Some("no mesh assignment yet"));
        let r = report(&d, Some(mesh_state()), Some(none)).await.unwrap();
        assert!(!r.healthy);
    }
}
