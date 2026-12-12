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
use crate::workloads;

/// Runs `kubeify uninstall`.
pub async fn run(cli: &Cli, args: &UninstallArgs) -> Result<ExitCode> {
    if !crate::host::is_root() {
        return Err(Error::NotRoot("uninstall"));
    }
    crate::logging::init(Some(&cli.log_file), cli.verbose)?;
    tracing::info!("kubeify uninstall started");
    let layout = Layout::new(&cli.state_dir);
    let control_plane = layout.state_file().exists() || layout.base.join("secrets").exists();
    // Ask the agent before it goes away whether it manages the firewall.
    let agent_layout = AgentLayout::default();
    let fw_managed = agent_layout.binary.exists() && crate::agent::firewall_managed(&agent_layout);
    // On a control-plane host whose data is kept, keep the agent's identity
    // too: a reinstall reconnects as the same server.
    let (agent_removed, fw_reverted) = remove_agent(args, control_plane)?;
    let fw_note = firewall_note(fw_managed, fw_reverted);
    let engine = match super::connect_docker().await {
        Ok((e, _)) => e,
        // A server that only joined may not even have Docker.
        Err(_) if !control_plane => {
            if agent_removed || fw_managed {
                ui::out(fw_note);
            } else {
                ui::out("Kubeify is not installed on this server; nothing to remove.");
            }
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => return Err(e),
    };
    // Apps, databases, jobs and helpers the agent ran here.
    let images = purge_workloads(engine.client(), args).await?;
    let st = state::load(&layout).ok().flatten();
    let prefix = st
        .as_ref()
        .map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix.clone());
    let result = uninstall(&engine, &layout, &prefix, args, fw_note).await;
    // The images of Kubeify's own containers (the edge's Traefik, ...),
    // after the stack: the installer's Traefik may share one.
    if result.is_ok() && !images.is_empty() {
        match workloads::purge_images(engine.client(), &images).await {
            Ok(r) => {
                for i in &r.removed {
                    ui::detail(&format!("removed image {i}"));
                }
                if !r.in_use.is_empty() {
                    ui::out(&format!(
                        "Images still used by other containers were kept: {}.",
                        r.in_use.join(", ")
                    ));
                }
            }
            Err(e) => ui::out(&format!("Kubeify's images were not all removed: {e}")),
        }
    }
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

/// Kubeify-managed workloads (`kubeify.managed=true`): listed; with
/// `--purge` removed after asking (containers, networks and Kubeify's
/// cache volumes), volumes only after a separate confirmation `--yes`
/// never gives (or `--delete-workload-volumes`). Without `--purge` they are
/// kept. With `--purge` (and the workloads removed, or none left),
/// returns Kubeify's own images: those its containers ran and its pinned
/// system images (the caller removes them after the stack, keeping any a
/// container still uses).
async fn purge_workloads(
    d: &dyn workloads::WorkloadDocker,
    args: &UninstallArgs,
) -> Result<Vec<String>> {
    let inv = workloads::inventory(d, &[]).await?;
    if inv.is_empty() {
        // Nothing left to ask about; Kubeify's pinned images may still be
        // there (their containers are gone).
        return Ok(if args.purge {
            workloads::purge_image_list(&[])
        } else {
            Vec::new()
        });
    }
    if !args.purge {
        ui::out(&format!(
            "Kubeify-managed workloads on this server are kept running: {} container(s), {} \
             network(s), {} volume(s). `kubeify uninstall --purge` lists and removes them \
             (asking first).",
            inv.containers.len(),
            inv.networks.len(),
            inv.volumes.len()
        ));
        return Ok(Vec::new());
    }
    let mut summary = String::from(
        "Kubeify-managed workloads on this server (apps, databases, scheduled jobs, the edge \
         router and helpers). This removes:\n",
    );
    summary.push_str(&inv.describe());
    if !inv.volumes.is_empty() {
        summary.push_str(
            "Workload volumes (application and database data), kept unless you confirm \
             separately:\n",
        );
        for v in &inv.volumes {
            summary.push_str(&format!("  * volume {v}\n"));
        }
    }
    summary.push_str(
        "Containers, networks and volumes without the kubeify.managed label are not touched.",
    );
    ui::out(&summary);
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    if !prompt::confirm(answer, "Remove these workload containers and networks?")? {
        ui::out("Keeping the workloads.");
        return Ok(Vec::new());
    }
    let volumes = !inv.volumes.is_empty()
        && (args.delete_workload_volumes
            || prompt::confirm_destructive(&format!(
                "Also DELETE the {} workload volume(s) listed above (application and database \
                 data)? This cannot be undone.",
                inv.volumes.len()
            ))?);
    let removed = workloads::purge(d, &inv, volumes).await?;
    for c in &removed.containers {
        ui::detail(&format!("removed workload container {c}"));
    }
    for n in &removed.networks {
        ui::detail(&format!("removed workload network {n}"));
    }
    for v in &removed.volumes {
        ui::detail(&format!("deleted workload volume {v}"));
    }
    if !volumes && !inv.volumes.is_empty() {
        ui::out(&format!(
            "Workload volumes were kept ({}). Delete them later with `docker volume rm` or \
             `kubeify uninstall --purge --delete-workload-volumes`.",
            inv.volumes.join(", ")
        ));
    }
    Ok(workloads::purge_image_list(&inv.system_images()))
}

/// Removes the agent if present (asking first unless `--yes`). Returns
/// whether it was removed and whether its firewall rules were reverted.
fn remove_agent(args: &UninstallArgs, control_plane: bool) -> Result<(bool, bool)> {
    let layout = AgentLayout::default();
    if !layout.is_present() {
        return Ok((false, false));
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
        return Ok((false, false));
    }
    let mut fw_reverted = false;
    for line in crate::agent::remove(&layout, keep_identity)? {
        fw_reverted |= line.starts_with("firewall restored");
        ui::detail(&line);
    }
    if !control_plane {
        ui::out(
            "The agent was removed. Also remove this server under Servers in the dashboard (if \
             it is still listed) so its certificate is revoked.",
        );
    }
    Ok((true, fw_reverted))
}

/// What happened to the host firewall, truthfully (`reverted`: the
/// removed agent restored it).
fn firewall_note(managed: bool, reverted: bool) -> &'static str {
    match (managed, reverted) {
        (true, true) => {
            "Host firewall: the rules Kubeify added were removed with the agent; the firewall \
             is back to its state before Kubeify."
        }
        (true, false) => {
            "Host firewall: Kubeify's rules are still in place (the agent was kept, or it could \
             not restore them). To remove them: `kubeify-agent firewall revert` (or run \
             `kubeify uninstall` again and remove the agent)."
        }
        (false, _) => "Host firewall: Kubeify did not manage it here; nothing to revert.",
    }
}

async fn uninstall(
    docker: &dyn DockerApi,
    layout: &Layout,
    prefix: &str,
    args: &UninstallArgs,
    fw_note: &str,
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
         wireguard-tools, time sync) are not touched.\n",
    );
    summary.push_str(fw_note);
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
    // The progress of an unfinished `kubeify restore` (it would block the
    // next install).
    rm(&layout.base.join(crate::dr::MARKER_FILE))?;
    // Self-update history (Phase 8): kept releases and update.json.
    rm(&crate::selfupdate::releases_dir(layout))?;
    rm(&crate::selfupdate::state_path(layout))?;
    rm(&layout.base.join("update.lock"))?;
    // Leaves the directory if the admin put other files there.
    let _ = std::fs::remove_dir(&layout.base);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_messages_say_what_happened() {
        assert!(firewall_note(true, true).contains("removed with the agent"));
        let kept = firewall_note(true, false);
        assert!(kept.contains("still in place") && kept.contains("kubeify-agent firewall revert"));
        assert!(firewall_note(false, true).contains("did not manage"));
        assert!(firewall_note(false, false).contains("nothing to revert"));
    }
    use crate::reconcile::tests::FakeDocker;
    use crate::reconcile::{ApplyOptions, apply, plan};
    use crate::stack::tests::{config, images};

    #[tokio::test]
    async fn workloads_are_kept_without_purge_and_their_data_without_confirmation() {
        let f = crate::workloads::tests::fake_host();
        let keep = UninstallArgs {
            yes: true,
            purge: false,
            delete_workload_volumes: false,
        };
        purge_workloads(&f, &keep).await.unwrap();
        assert_eq!(f.containers.lock().unwrap().len(), 5, "nothing removed");
        let purge = UninstallArgs {
            yes: true,
            purge: true,
            delete_workload_volumes: false,
        };
        purge_workloads(&f, &purge).await.unwrap();
        let left: Vec<String> = f
            .containers
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.0.clone())
            .collect();
        assert_eq!(left, vec!["impostor", "kubeify-server", "my-own-nginx"]);
        assert_eq!(
            f.volumes.lock().unwrap().len(),
            3,
            "--yes never deletes data"
        );
        let all = UninstallArgs {
            yes: true,
            purge: true,
            delete_workload_volumes: true,
        };
        purge_workloads(&f, &all).await.unwrap();
        let vols: Vec<String> = f
            .volumes
            .lock()
            .unwrap()
            .iter()
            .map(|v| v.0.clone())
            .collect();
        assert_eq!(vols, vec!["my-data", "impostor-data"]);
    }

    /// Live test (2026-12-12): `uninstall --purge` left the vulnerability
    /// database volume (`kubeify-vulndb`, a cache) and the edge's Traefik
    /// image. The cache goes with the containers (no data confirmation
    /// needed); the images of Kubeify's own containers are returned for
    /// removal after the stack, application images are not.
    #[tokio::test]
    async fn purge_removes_the_scanner_cache_and_system_images() {
        let f = crate::workloads::tests::fake_host();
        let purge = UninstallArgs {
            yes: true,
            purge: true,
            delete_workload_volumes: false,
        };
        let images = purge_workloads(&f, &purge).await.unwrap();
        assert!(
            !f.volumes
                .lock()
                .unwrap()
                .iter()
                .any(|v| v.0 == "kubeify-vulndb"),
            "the cache volume is removed"
        );
        assert!(
            f.volumes
                .lock()
                .unwrap()
                .iter()
                .any(|v| v.0 == "kubeify-r1-data"),
            "data needs its own confirmation"
        );
        assert_eq!(images[0], "sha256:traefik");
        let r = crate::workloads::purge_images(&f, &images).await.unwrap();
        assert_eq!(r.removed, vec!["sha256:traefik".to_owned()]);
        assert_eq!(*f.images.lock().unwrap(), vec!["sha256:app".to_owned()]);
        // Without --purge nothing is removed.
        let f = crate::workloads::tests::fake_host();
        f.images
            .lock()
            .unwrap()
            .push(pinned(kubeify_core::vulnscan::TRIVY_IMAGE));
        let keep = UninstallArgs {
            yes: true,
            purge: false,
            delete_workload_volumes: false,
        };
        assert!(purge_workloads(&f, &keep).await.unwrap().is_empty());
        assert_eq!(f.volumes.lock().unwrap().len(), 4);
    }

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
            delete_workload_volumes: false,
        };
        let _ = uninstall(&d, &layout, "kubeify", &args, firewall_note(false, false))
            .await
            .unwrap();
        assert!(
            d.list_containers(&[(LABEL_INSTANCE, "kubeify")])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(d.volume("kubeify-postgres-data").await.unwrap().is_some());
        assert!(layout.state_file().exists());

        // An unfinished restore's marker goes too.
        std::fs::write(layout.base.join(crate::dr::MARKER_FILE), "{}").unwrap();
        let args = UninstallArgs {
            yes: true,
            purge: true,
            delete_workload_volumes: false,
        };
        let _ = uninstall(&d, &layout, "kubeify", &args, firewall_note(true, true))
            .await
            .unwrap();
        assert!(d.volume("kubeify-postgres-data").await.unwrap().is_none());
        assert!(!layout.base.exists());
    }

    fn pinned(r: &str) -> String {
        kubeify_core::deploy::system_images::by_digest(r)
    }

    /// Live test (2026-12-12, second run): after `uninstall --purge` the
    /// edge's Traefik, Trivy and BuildKit images stayed: only images of
    /// containers still there were removed, and scans and idle BuildKit
    /// daemons were gone already. Kubeify's pinned system images go by
    /// their known references; an application's image never does, and a
    /// pinned image a container still uses is kept.
    #[tokio::test]
    async fn purge_removes_pinned_system_images_whose_containers_are_gone() {
        use kubeify_core::deploy::system_images as sys;
        let f = crate::workloads::tests::fake_host();
        f.images.lock().unwrap().extend([
            pinned(sys::DEFAULT_EDGE_IMAGE),
            pinned(kubeify_core::vulnscan::TRIVY_IMAGE),
            pinned(sys::DEFAULT_BUILDKIT_IMAGE),
            pinned(sys::DEFAULT_PROBE_IMAGE),
            "mirror.gcr.io/library/nginx@sha256:app".to_owned(),
        ]);
        // A user's own container runs the busybox Kubeify also pins.
        f.containers.lock().unwrap().push((
            "my-busybox".to_owned(),
            std::collections::HashMap::from([(
                "test.image".to_owned(),
                pinned(sys::DEFAULT_PROBE_IMAGE),
            )]),
        ));
        let purge = UninstallArgs {
            yes: true,
            purge: true,
            delete_workload_volumes: false,
        };
        let images = purge_workloads(&f, &purge).await.unwrap();
        let r = crate::workloads::purge_images(&f, &images).await.unwrap();
        for gone in [
            pinned(sys::DEFAULT_EDGE_IMAGE),
            pinned(kubeify_core::vulnscan::TRIVY_IMAGE),
            pinned(sys::DEFAULT_BUILDKIT_IMAGE),
        ] {
            assert!(r.removed.contains(&gone), "{gone}: {r:?}");
        }
        assert_eq!(r.in_use, vec![pinned(sys::DEFAULT_PROBE_IMAGE)]);
        let left = f.images.lock().unwrap().clone();
        assert!(left.contains(&"sha256:app".to_owned()), "{left:?}");
        assert!(left.contains(&"mirror.gcr.io/library/nginx@sha256:app".to_owned()));
        assert!(left.contains(&pinned(sys::DEFAULT_PROBE_IMAGE)));
        // Nothing managed left: a second purge still removes pinned images.
        f.images
            .lock()
            .unwrap()
            .push(pinned(sys::DEFAULT_REGISTRY_IMAGE));
        let images = purge_workloads(&f, &purge).await.unwrap();
        let r = crate::workloads::purge_images(&f, &images).await.unwrap();
        assert_eq!(r.removed, vec![pinned(sys::DEFAULT_REGISTRY_IMAGE)]);
    }
}
