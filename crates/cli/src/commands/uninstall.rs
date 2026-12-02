//! `kubeify uninstall`: remove the Kubeify agent (asks first) and
//! Kubeify's containers and networks; delete data only after a separate,
//! explicit confirmation (or `--yes --purge`). Docker itself and anything
//! not labelled as this install are never touched. On a server that only
//! joined (no control plane), only the agent is removed.

use std::path::Path;
use std::process::ExitCode;

use crate::agent::AgentLayout;
use crate::cli::{Cli, UninstallArgs};
use crate::docker::{DockerApi, LABEL_INSTANCE};
use crate::error::{Error, Result};
use crate::prompt::{self, Answer};
use crate::reconcile;
use crate::stack::{self, DEFAULT_PREFIX, Layout, Names};
use crate::state::{self, DatabaseState};
use crate::ui;

/// Runs `kubeify uninstall`.
pub async fn run(cli: &Cli, args: &UninstallArgs) -> Result<ExitCode> {
    if !crate::host::is_root() {
        return Err(Error::NotRoot("uninstall"));
    }
    crate::logging::init(Some(&cli.log_file), cli.verbose)?;
    tracing::info!("kubeify uninstall started");
    let layout = Layout::new(&cli.state_dir);
    let control_plane = layout.state_file().exists() || layout.base.join("secrets").exists();
    // On a control-plane host whose data is kept, keep the agent's identity
    // too: a reinstall reconnects as the same server.
    let agent_removed = remove_agent(args, control_plane)?;
    let engine = match super::connect_docker().await {
        Ok((e, _)) => e,
        // A server that only joined may not even have Docker.
        Err(_) if !control_plane => {
            if !agent_removed {
                ui::out("Kubeify is not installed on this server; nothing to remove.");
            }
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => return Err(e),
    };
    let st = state::load(&layout).ok().flatten();
    let prefix = st
        .as_ref()
        .map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix.clone());
    let result = uninstall(&engine, &layout, &prefix, args).await;
    if result.is_ok()
        && let Some(st) = &st
    {
        if let DatabaseState::External { redacted_url } = &st.database {
            ui::out(&format!(
                "The external database ({redacted_url}) was not touched; drop it yourself if \
                 you no longer need it."
            ));
        }
        if !st.prerequisites_installed.is_empty() {
            ui::out(&format!(
                "Prerequisites the installer added are kept: {}.",
                st.prerequisites_installed.join(", ")
            ));
        }
    }
    result
}

/// Removes the agent if present (asking first unless `--yes`). Returns
/// whether it was removed.
fn remove_agent(args: &UninstallArgs, control_plane: bool) -> Result<bool> {
    let layout = AgentLayout::default();
    if !layout.is_present() {
        return Ok(false);
    }
    let who = crate::agent::status(&layout)
        .map(|s| format!(" (server {})", s.server_id))
        .unwrap_or_default();
    let keep_identity = control_plane && !args.purge;
    let identity = if keep_identity {
        format!(
            "Its identity in {} is kept with the rest of the data (a reinstall reconnects as \
             the same server; --purge deletes it).",
            layout.config_dir.display()
        )
    } else {
        format!(
            "It also deletes {} and its identity in {} (the server can no longer connect).",
            layout.state_dir.display(),
            layout.config_dir.display()
        )
    };
    ui::out(&format!(
        "The Kubeify agent is installed{who}. Removing it stops the service and deletes {} \
         and {}. {identity} Containers and data on this server are not touched.",
        layout.unit.display(),
        layout.binary.display(),
    ));
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    if !prompt::confirm(answer, "Remove the Kubeify agent?")? {
        ui::out("Keeping the agent.");
        return Ok(false);
    }
    for line in crate::agent::remove(&layout, keep_identity)? {
        ui::detail(&line);
    }
    if !control_plane {
        ui::out(
            "The agent was removed. Also remove this server under Servers in the dashboard (if \
             it is still listed) so its certificate is revoked.",
        );
    }
    Ok(true)
}

async fn uninstall(
    docker: &dyn DockerApi,
    layout: &Layout,
    prefix: &str,
    args: &UninstallArgs,
) -> Result<ExitCode> {
    let names = Names::new(prefix);
    let containers = docker.list_containers(&[(LABEL_INSTANCE, prefix)]).await?;
    let networks = stack::network_names(prefix);
    let volumes = vec![names.postgres_volume(), names.server_volume()];
    let mut existing_volumes = Vec::new();
    for v in &volumes {
        if docker.volume(v).await?.is_some() {
            existing_volumes.push(v.clone());
        }
    }
    let has_state = layout.state_file().exists() || layout.base.join("secrets").exists();
    if containers.is_empty() && existing_volumes.is_empty() && !has_state {
        ui::out("Kubeify is not installed on this server; nothing to remove.");
        return Ok(ExitCode::SUCCESS);
    }

    let mut summary = String::from("This removes:\n");
    for c in &containers {
        summary.push_str(&format!("  - container {}\n", c.name));
    }
    for n in &networks {
        summary.push_str(&format!("  - network {n} (if present)\n"));
    }
    summary.push_str("Kept unless you choose to delete data:\n");
    for v in &existing_volumes {
        summary.push_str(&format!("  * volume {v}\n"));
    }
    summary.push_str(&format!(
        "  * {} (database password, secrets master key, certificates, settings)\n",
        layout.base.display()
    ));
    summary.push_str(
        "Docker itself, other containers and prerequisites the installer added (Docker, \
         wireguard-tools, time sync) are not touched. No firewall rules were changed by the \
         installer, so none are reverted.",
    );
    ui::out(&summary);

    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    if !prompt::confirm(answer, "Remove the Kubeify containers and networks?")? {
        return Err(Error::Aborted("cancelled; nothing was removed".into()));
    }
    let purge = if args.purge && args.yes {
        true
    } else if args.purge || !args.yes {
        prompt::confirm_destructive(
            "Also DELETE all Kubeify data (database, server data, the secrets master key and \
             certificates)? This cannot be undone.",
        )?
    } else {
        false
    };

    let removed = reconcile::remove_instance(
        docker,
        prefix,
        &networks,
        purge.then_some(volumes.as_slice()),
    )
    .await?;
    for c in &removed.containers {
        ui::detail(&format!("removed container {c}"));
    }
    for n in &removed.networks {
        ui::detail(&format!("removed network {n}"));
    }
    for v in &removed.volumes {
        ui::detail(&format!("deleted volume {v}"));
    }
    if purge {
        remove_state(layout)?;
        ui::detail(&format!("deleted {}", layout.base.display()));
        // The agent identity belongs to the deleted installation.
        for line in crate::agent::remove(&AgentLayout::default(), false)? {
            ui::detail(&line);
        }
        ui::out("\nKubeify and all of its data were removed.");
    } else {
        ui::out(&format!(
            "\nKubeify was removed. Your data is still here (volumes {} and {}); running \
             `kubeify install` again picks it up. To delete it later: kubeify uninstall --purge",
            names.postgres_volume(),
            layout.base.display()
        ));
    }
    ui::out(
        "The kubeify binary is still at /usr/local/bin/kubeify (remove it with `rm` if you like).",
    );
    Ok(ExitCode::SUCCESS)
}

/// Deletes only the files and directories the installer creates, then the
/// state directory if it is empty.
fn remove_state(layout: &Layout) -> Result<()> {
    let rm = |p: &Path| -> Result<()> {
        let r = if p.is_dir() {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        match r {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io(p, e)),
        }
    };
    rm(&layout.state_file())?;
    rm(&layout.release_dir())?;
    rm(&layout.base.join("secrets"))?;
    rm(&layout.traefik_dir())?;
    // Leaves the directory if the admin put other files there.
    let _ = std::fs::remove_dir(&layout.base);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::tests::FakeDocker;
    use crate::reconcile::{ApplyOptions, apply, plan};
    use crate::stack::tests::{config, images};

    #[tokio::test]
    async fn yes_without_purge_keeps_data() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        std::fs::create_dir_all(layout.base.join("secrets/postgres")).unwrap();
        std::fs::write(layout.state_file(), "{}").unwrap();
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

        let args = UninstallArgs {
            yes: true,
            purge: false,
        };
        let _ = uninstall(&d, &layout, "kubeify", &args).await.unwrap();
        assert!(
            d.list_containers(&[(LABEL_INSTANCE, "kubeify")])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(d.volume("kubeify-postgres-data").await.unwrap().is_some());
        assert!(layout.state_file().exists());

        let args = UninstallArgs {
            yes: true,
            purge: true,
        };
        let _ = uninstall(&d, &layout, "kubeify", &args).await.unwrap();
        assert!(d.volume("kubeify-postgres-data").await.unwrap().is_none());
        assert!(!layout.base.exists());
    }
}
