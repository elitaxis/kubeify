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
use time::OffsetDateTime;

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
    /// local agent to ask, or it could not be asked — see `problems`).
    pub mesh: Option<MeshCheck>,
    /// The connection this host's agent reports (`kubeify-agent status`).
    pub agent: Option<AgentCheck>,
    /// The host firewall as this host's agent reports it.
    pub firewall: Option<crate::firewall::LiveFirewall>,
    /// Why the live checks degrade the report (empty: none do).
    pub problems: Vec<String>,
}

/// The connection this host's agent reports (`status.json`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AgentCheck {
    /// `connecting`, `connected`, `decommissioned`, `stopped`.
    pub state: String,
    /// The control endpoint it uses (`10.213.128.1:7443` over the mesh).
    pub endpoint: String,
    /// Its last error.
    pub last_error: Option<String>,
}

/// What this host's agent reports right now. A `None` field means it could
/// not be asked, which degrades the report like a failed check (the mesh
/// route cannot be verified).
#[derive(Debug, Clone, Default)]
pub struct LiveChecks {
    /// `kubeify-agent mesh status`.
    pub mesh: Option<MeshCheck>,
    /// `kubeify-agent status`.
    pub agent: Option<AgentCheck>,
    /// `kubeify-agent firewall status`.
    pub firewall: Option<crate::firewall::LiveFirewall>,
}

impl LiveChecks {
    /// Asks this host's agent.
    #[must_use]
    pub fn probe(layout: &crate::agent::AgentLayout) -> Self {
        let asked = layout.binary.exists() && layout.is_enrolled();
        Self {
            mesh: MeshCheck::probe(layout),
            agent: crate::agent::status(layout).map(|a| AgentCheck {
                state: a.state,
                endpoint: a.endpoint,
                last_error: a.last_error,
            }),
            firewall: asked
                .then(|| crate::firewall::LiveFirewall::read(layout))
                .flatten(),
        }
    }
}

/// Why the live checks of a host with a local agent fail: the mesh cannot
/// be verified, the agent is not connected (through the recorded mesh
/// endpoint, when the control route is mesh-only), or the host firewall
/// Kubeify was let manage is reverted or still unconfirmed. Empty for
/// installs without a local agent. Used by `kubeify status` (degraded)
/// and by `kubeify install` (a re-run repairs it).
#[must_use]
pub fn live_problems(s: &InstallState, live: &LiveChecks) -> Vec<String> {
    let mut out = link_problems(s, live);
    out.extend(firewall_problems(s, live));
    out
}

/// The mesh and agent part of [`live_problems`].
#[must_use]
pub fn link_problems(s: &InstallState, live: &LiveChecks) -> Vec<String> {
    let mut out = Vec::new();
    if s.local_agent.is_none() {
        return out;
    }
    if live.mesh.is_none() {
        out.push(
            "the mesh cannot be verified: this host's agent cannot be asked (kubeify-agent mesh \
             status)"
                .to_owned(),
        );
    }
    match &live.agent {
        None => out.push("this host's agent reports no status (kubeify-agent status)".to_owned()),
        Some(a) if a.state != "connected" => out.push(format!(
            "this host's agent is {}, not connected{}",
            a.state,
            a.last_error
                .as_deref()
                .map(|e| format!(" (last error: {e})"))
                .unwrap_or_default()
        )),
        Some(a) => {
            if let Some(m) = &s.mesh_address {
                let want = format!("{m}:{}", kubeify_core::mesh::MESH_CONTROL_PORT);
                if a.endpoint != want {
                    out.push(format!(
                        "this host's agent is connected through {}, not the mesh endpoint {want} \
                         the control route uses",
                        a.endpoint
                    ));
                }
            }
        }
    }
    out
}

/// The firewall part of [`live_problems`]: a firewall Kubeify was let
/// manage (or that an install left unconfirmed or unsettled) is reverted,
/// unconfirmed, failing to apply, or has no backend. `kubeify install
/// --firewall=skip` ignores these.
#[must_use]
pub fn firewall_problems(s: &InstallState, live: &LiveChecks) -> Vec<String> {
    let mut out = Vec::new();
    if s.local_agent.is_none() || !(s.firewall == Some(true) || s.firewall_pending) {
        return out;
    }
    match &live.firewall {
        None => out.push(
            "the host firewall state cannot be read (kubeify-agent firewall status)".to_owned(),
        ),
        Some(f) if f.pending => out.push(format!(
            "the host firewall change is NOT confirmed: it reverts{} unless \
             `kubeify-agent firewall confirm` runs",
            f.pending_deadline
                .and_then(|d| OffsetDateTime::from_unix_timestamp(d).ok())
                .and_then(|d| d
                    .format(&time::format_description::well_known::Rfc3339)
                    .ok())
                .map(|d| format!(" at {d}"))
                .unwrap_or_default()
        )),
        // Accepted, but reverted before it was confirmed (F1).
        Some(_) if s.firewall.is_none() => out.push(
            "the host firewall was accepted but reverted before it was confirmed; re-run \
             `kubeify install` to be asked again"
                .to_owned(),
        ),
        Some(f) if !f.managed => out.push(
            "Kubeify does not manage the host firewall (the unconfirmed change was \
             reverted); re-run `kubeify install` to be asked again"
                .to_owned(),
        ),
        Some(f) if !f.error.is_empty() => out.push(format!(
            "the host firewall's last apply failed: {}",
            f.error
        )),
        Some(f) if f.backend.is_empty() => out.push(
            "Kubeify manages the host firewall but no rule set is applied (no backend); \
             re-run `kubeify install`"
                .to_owned(),
        ),
        Some(_) if s.firewall_pending => out.push(
            "the host firewall was confirmed after the install; re-run `kubeify install` \
             to record it"
                .to_owned(),
        ),
        Some(_) => {}
    }
    out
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

/// Builds the report. `live`: what this host's agent reports (`None`: not
/// asked — no local agent).
pub async fn report(
    docker: &dyn DockerApi,
    install: Option<InstallState>,
    live: Option<LiveChecks>,
) -> Result<Report> {
    let problems = match (&install, &live) {
        (Some(s), Some(l)) => live_problems(s, l),
        _ => Vec::new(),
    };
    let LiveChecks {
        mesh,
        agent,
        firewall,
    } = live.unwrap_or_default();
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
            .is_none_or(|s| s.status == Status::Installed && !mesh_down(s, mesh.as_ref()))
        && problems.is_empty();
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
        agent,
        firewall,
        problems,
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
    // The live checks need this host's agent (and root to read its
    // identity); one that cannot be asked degrades the report.
    let live = if install.as_ref().is_some_and(|s| s.local_agent.is_some()) {
        let al = crate::agent::AgentLayout::default();
        Some(
            tokio::task::spawn_blocking(move || LiveChecks::probe(&al))
                .await
                .unwrap_or_default(),
        )
    } else {
        None
    };
    let r = report(&engine, install, live).await?;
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

/// The public URL (`--public-url`) when it is not the dashboard URL.
fn public_url(s: &InstallState) -> Option<&str> {
    s.public_url
        .as_deref()
        .filter(|u| *u != s.dashboard_url.as_str())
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
            if let Some(u) = public_url(s) {
                out.push_str(&format!("  Public URL:  {u}\n"));
            }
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
            match (&r.firewall, s.firewall) {
                (Some(f), _) if f.pending => {
                    out.push_str("  Firewall:    applied, NOT confirmed (reverts on its own)\n");
                }
                (Some(f), _) if f.managed => out.push_str(&format!(
                    "  Firewall:    managed by Kubeify ({}{}{})\n",
                    if f.backend.is_empty() {
                        "NO rule set applied"
                    } else {
                        f.backend.as_str()
                    },
                    if f.drift { ", drifted" } else { "" },
                    if f.error.is_empty() {
                        String::new()
                    } else {
                        format!(", last apply FAILED: {}", f.error)
                    }
                )),
                (Some(_), _) | (None, Some(false)) if s.firewall_skipped() => {
                    out.push_str(
                        "  Firewall:    not managed by Kubeify (--firewall=skip or declined: you \
                         manage it)\n",
                    );
                }
                (Some(_), _) | (None, Some(false)) => {
                    out.push_str("  Firewall:    not managed by Kubeify\n");
                }
                (None, _) => {}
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
    for p in &r.problems {
        out.push_str(&format!("\nWARNING: {p}"));
    }
    if !r.problems.is_empty() {
        out.push('\n');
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

    /// The public URL is shown only when it is not the dashboard URL.
    #[test]
    fn shows_the_public_url_when_it_differs() {
        assert_eq!(public_url(&state("")), None);
        assert_eq!(
            public_url(&state(r#","public_url":"https://h:8443""#)),
            None
        );
        assert_eq!(
            public_url(&state(r#","public_url":"https://cloud.example.com""#)),
            Some("https://cloud.example.com")
        );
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
        let r = report(&d, Some(mesh_state()), Some(via_mesh(up)))
            .await
            .unwrap();
        assert!(r.healthy);
        let down = MeshCheck::from_agent(Ok(
            r#"{"overlay_address":"10.213.128.1/17","error":"Cannot find device \"kubeify0\"","hint":"load the wireguard module"}"#,
        ));
        assert!(!down.up);
        assert_eq!(
            down.error.as_deref(),
            Some("Cannot find device \"kubeify0\" (load the wireguard module)")
        );
        let r = report(&d, Some(mesh_state()), Some(via_mesh(down.clone())))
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
        let r = report(&d, Some(mesh_state()), Some(via_mesh(moved)))
            .await
            .unwrap();
        assert!(!r.healthy);
        // The agent cannot be asked / has no assignment.
        let gone = MeshCheck::from_agent(Err("kubeify-agent mesh: failed".into()));
        assert!(!gone.up);
        let none = MeshCheck::from_agent(Ok("no mesh on this server\n"));
        assert_eq!(none.error.as_deref(), Some("no mesh assignment yet"));
        let r = report(&d, Some(mesh_state()), Some(via_mesh(none)))
            .await
            .unwrap();
        assert!(!r.healthy);
    }

    /// Live checks of an agent connected through the mesh endpoint of
    /// 10.213.128.1.
    fn via_mesh(mesh: MeshCheck) -> LiveChecks {
        LiveChecks {
            mesh: Some(mesh),
            agent: Some(AgentCheck {
                state: "connected".into(),
                endpoint: format!("10.213.128.1:{}", kubeify_core::mesh::MESH_CONTROL_PORT),
                last_error: None,
            }),
            firewall: None,
        }
    }

    /// N2: the mesh-only route is healthy only when the live checks ran
    /// and this host's agent is connected through the recorded mesh
    /// endpoint.
    #[tokio::test]
    async fn the_agent_must_be_connected_through_the_mesh_endpoint() {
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
        let st = state(r#","local_agent":"x","mesh_address":"10.213.128.1""#);
        let up =
            || MeshCheck::from_agent(Ok(r#"{"overlay_address":"10.213.128.1/17","error":""}"#));
        let r = report(&d, Some(st.clone()), Some(via_mesh(up())))
            .await
            .unwrap();
        assert!(r.healthy && r.problems.is_empty(), "{:?}", r.problems);
        // The live probe could not run.
        let r = report(&d, Some(st.clone()), Some(LiveChecks::default()))
            .await
            .unwrap();
        assert!(!r.healthy);
        assert!(
            r.problems.iter().any(|p| p.contains("cannot be verified")),
            "{:?}",
            r.problems
        );
        // Not connected.
        let mut l = via_mesh(up());
        l.agent = Some(AgentCheck {
            state: "connecting".into(),
            endpoint: "10.213.128.1:7443".into(),
            last_error: Some("connection refused".into()),
        });
        let r = report(&d, Some(st.clone()), Some(l)).await.unwrap();
        assert!(!r.healthy);
        assert!(
            r.problems[0].contains("connecting, not connected"),
            "{:?}",
            r.problems
        );
        // Connected, but through the public endpoint.
        let mut l = via_mesh(up());
        l.agent = Some(AgentCheck {
            state: "connected".into(),
            endpoint: "203.0.113.7:443".into(),
            last_error: None,
        });
        let r = report(&d, Some(st.clone()), Some(l)).await.unwrap();
        assert!(!r.healthy);
        assert!(
            r.problems[0].contains("203.0.113.7:443"),
            "{:?}",
            r.problems
        );
        // The same check drives the installer's repair trigger.
        assert!(!live_problems(&st, &LiveChecks::default()).is_empty());
        assert!(live_problems(&st, &via_mesh(up())).is_empty());
        // No local agent: nothing live to check.
        assert!(live_problems(&state(""), &LiveChecks::default()).is_empty());
    }

    /// N3: a firewall recorded as managed that the agent reports reverted
    /// or unconfirmed degrades the report (and makes a re-run re-offer it).
    #[test]
    fn a_reverted_or_unconfirmed_firewall_is_a_problem() {
        use crate::firewall::LiveFirewall;
        let up = || {
            via_mesh(MeshCheck::from_agent(Ok(
                r#"{"overlay_address":"10.213.128.1/17","error":""}"#,
            )))
        };
        let managed = state(r#","local_agent":"x","mesh_address":"10.213.128.1","firewall":true"#);
        let with = |f: Option<LiveFirewall>| LiveChecks {
            firewall: f,
            ..up()
        };
        let in_force = LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            ..LiveFirewall::default()
        };
        assert!(live_problems(&managed, &with(Some(in_force.clone()))).is_empty());
        let p = live_problems(&managed, &with(Some(LiveFirewall::default())));
        assert!(p[0].contains("does not manage"), "{p:?}");
        let pending = LiveFirewall {
            pending: true,
            pending_deadline: Some(1_700_000_000),
            ..in_force.clone()
        };
        let p = live_problems(&managed, &with(Some(pending.clone())));
        assert!(
            p[0].contains("NOT confirmed") && p[0].contains("2023-11-14T22:13:20Z"),
            "{p:?}"
        );
        assert!(!live_problems(&managed, &with(None)).is_empty());
        // Recorded as unconfirmed: checked even if the recorded answer
        // says otherwise; confirmed by hand since → recorded by a re-run.
        let recorded_pending = state(
            r#","local_agent":"x","mesh_address":"10.213.128.1","firewall":true,"firewall_pending":true"#,
        );
        assert!(recorded_pending.firewall_pending);
        assert!(!live_problems(&recorded_pending, &with(Some(pending))).is_empty());
        assert!(!live_problems(&recorded_pending, &with(Some(in_force.clone()))).is_empty());
        // Declined or skipped: not Kubeify's.
        let declined =
            state(r#","local_agent":"x","mesh_address":"10.213.128.1","firewall":false"#);
        assert!(live_problems(&declined, &with(Some(LiveFirewall::default()))).is_empty());
        // F2 (P2 R5): a failed apply or a missing backend degrades.
        let failing = LiveFirewall {
            error: "nft: Could not process rule".into(),
            ..in_force.clone()
        };
        let p = live_problems(&managed, &with(Some(failing)));
        assert!(p.len() == 1 && p[0].contains("last apply failed"), "{p:?}");
        let no_backend = LiveFirewall {
            backend: String::new(),
            ..in_force.clone()
        };
        let p = live_problems(&managed, &with(Some(no_backend)));
        assert!(p.len() == 1 && p[0].contains("no backend"), "{p:?}");
        // F1 (P2 R5): accepted but reverted (recorded unsettled).
        let unsettled =
            state(r#","local_agent":"x","mesh_address":"10.213.128.1","firewall_pending":true"#);
        let p = live_problems(&unsettled, &with(Some(LiveFirewall::default())));
        assert!(
            p.len() == 1 && p[0].contains("accepted but reverted"),
            "{p:?}"
        );
        assert_eq!(
            firewall_problems(&unsettled, &with(Some(LiveFirewall::default()))),
            p
        );
    }
}
