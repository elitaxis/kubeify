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
    /// up, so the installer kept `control.kubeify.internal` on the join
    /// port).
    pub control_endpoint_public: bool,
}

/// Whether the install still serves the agent control endpoint publicly.
fn control_public(s: &InstallState) -> bool {
    s.mesh_address.is_none() && s.join_port != Some(0)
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
pub async fn report(docker: &dyn DockerApi, install: Option<InstallState>) -> Result<Report> {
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
            .is_none_or(|s| s.status == Status::Installed);
    Ok(Report {
        control_endpoint_public: install.as_ref().is_some_and(control_public),
        install,
        components,
        healthy,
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
    let r = report(&engine, install).await?;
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
            match &s.mesh_address {
                Some(a) => out.push_str(&format!(
                    "  Agent control: mesh only ({a}:{})\n",
                    kubeify_core::mesh::MESH_CONTROL_PORT
                )),
                None if control_public(s) => out.push_str(&format!(
                    "  Agent control: WARNING control endpoint public (mesh not up) on \
                     {join_port}/tcp; fix the mesh and re-run `kubeify install`\n"
                )),
                None => {}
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
        let r = report(&d, None).await.unwrap();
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
        let r = report(&d, None).await.unwrap();
        assert!(r.healthy, "{:?}", r.components);
        assert_eq!(r.components[1].version, "1.0.0");
    }
}
