//! `kubeify join`: add this server to a Kubeify installation.
//!
//! 1. Check the token (format, embedded CA fingerprint and join address).
//! 2. Download the signed release manifest and the `kubeify-agent` binary
//!    for this platform; verify the signature and the binary's SHA-256.
//! 3. `kubeify-agent enroll`: generates the node key on this host, sends
//!    only a CSR over TLS pinned to the token's CA fingerprint, stores the
//!    certificate (`/etc/kubeify-agent`, root-only).
//! 4. Install and start the `kubeify-agent` systemd unit (and
//!    `kubeify-network`, which restores the mesh and firewall at boot);
//!    wait until it is connected — with a mesh, over the mesh.
//! 5. Show the host firewall rule set and, if accepted (`--yes`), apply it
//!    with a revert timer (`--firewall=skip` skips it).
//!
//! Idempotent: a server that is already joined and connected is left
//! alone (`--force` enrolls again, e.g. after it was removed). A join that
//! enrolled but could not finish — e.g. the mesh did not come up because
//! the WireGuard module is missing — is resumed by running `kubeify join`
//! again: the existing identity is used, no new join token is needed.

use std::process::ExitCode;
use std::time::Duration;

use kubeify_core::join_token::JoinToken;

use crate::agent::{self, AgentLayout};
use crate::cli::{Cli, FirewallMode, JoinArgs};
use crate::error::{Error, Result};
use crate::host::{self, FileWriter, Ownership};
use crate::release::ReleaseSource;
use crate::stack::Layout;
use crate::trust;
use crate::ui;

const STEPS: [&str; 5] = [
    "Check the join token and this server",
    "Download and verify the agent",
    "Enroll with the control plane",
    "Start the agent",
    "Host firewall",
];

/// Runs `kubeify join`.
pub async fn run(cli: &Cli, args: &JoinArgs) -> Result<ExitCode> {
    let total = STEPS.len();
    let s = STEPS[0];
    ui::step(1, total, s);
    host::check_platform().map_err(|e| e.in_step(s))?;
    if !host::is_root() {
        return Err(Error::NotRoot("join").in_step(s));
    }
    crate::logging::init(Some(&cli.log_file), cli.verbose).map_err(|e| e.in_step(s))?;
    tracing::info!(version = crate::VERSION, "kubeify join started");
    let result = join(cli, args).await;
    if let Err(e) = &result {
        ui::error(&e.to_string(), Some(&cli.log_file));
    }
    result.or(Ok(ExitCode::FAILURE))
}

async fn join(cli: &Cli, args: &JoinArgs) -> Result<ExitCode> {
    let total = STEPS.len();
    let s = STEPS[0];
    let layout = AgentLayout::default();
    // An identity from an earlier, unfinished join: resume with it.
    let resume = layout.is_enrolled() && !args.force;
    let enroll_with = if resume {
        None
    } else {
        let text = args.token.as_deref().ok_or_else(|| {
            Error::Invalid(
                "missing join token: copy the join command from Servers → Add server in the \
                 dashboard (it passes the token as KUBEIFY_JOIN_TOKEN)"
                    .into(),
            )
            .in_step(s)
        })?;
        let token = JoinToken::parse(text).map_err(|e| Error::Invalid(e.to_string()).in_step(s))?;
        let address = match &args.server {
            Some(a) => kubeify_core::join_token::validate_address(a).map_err(|_| {
                Error::Invalid(format!("--server '{a}' is not host[:port]")).in_step(s)
            })?,
            None => token.join_address().to_owned(),
        };
        ui::detail(&format!("join endpoint: {address}"));
        ui::detail(&format!(
            "control plane CA (pinned, from the token): {}",
            token.ca_fingerprint_text()
        ));
        Some((text.to_owned(), address))
    };
    if Layout::new(&cli.state_dir).state_file().exists() {
        return Err(Error::Conflict(
            "this server runs a Kubeify control plane; its agent is managed by `kubeify install`"
                .into(),
        )
        .in_step(s));
    }
    if !agent::systemd_available() {
        return Err(Error::Conflict(
            "systemd is not running on this server; kubeify-agent runs as a systemd service".into(),
        )
        .in_step(s));
    }
    if resume {
        if let Some(st) = agent::status(&layout).filter(|st| st.state == "connected") {
            ui::out(&format!(
                "\nThis server already joined Kubeify (server {}) and its agent is connected \
                 to {}. Nothing to do. Use --force to enroll it again.",
                st.server_id, st.endpoint
            ));
            return Ok(ExitCode::SUCCESS);
        }
        ui::detail(
            "this server already has an agent identity from an earlier join; resuming with it \
             (no new join token needed)",
        );
    }
    ensure_wireguard_tools(args).map_err(|e| e.in_step(s))?;
    if !std::path::Path::new("/var/run/docker.sock").exists() {
        ui::warn(
            "Docker Engine is not installed on this server; it joins now, but apps can only be \
             deployed to it once Docker is installed",
        );
    }

    let s = STEPS[1];
    ui::step(2, total, s);
    let version = agent::cli_version().map_err(|e| e.in_step(s))?;
    let download_url = args
        .download_url
        .clone()
        .unwrap_or_else(|| trust::OFFICIAL_DOWNLOAD_URL.to_owned());
    let dev_key = match &args.dev_trust_key {
        Some(p) => Some((
            p.clone(),
            std::fs::read_to_string(p).map_err(|e| Error::io(p, e).in_step(s))?,
        )),
        None => None,
    };
    let (key, dev) = trust::resolve(
        trust::embedded(),
        &download_url,
        dev_key.as_ref().map(|(p, t)| (p.as_path(), t.as_str())),
    )
    .map_err(|e| e.in_step(s))?;
    if dev {
        ui::warn(
            "DEVELOPMENT BUILD: verifying with a development key from --dev-trust-key. \
             This must never be used for real installations.",
        );
    }
    let source = ReleaseSource::new(&download_url);
    let binary = tokio::task::spawn_blocking(move || {
        let (manifest, _, _) = source.fetch_manifest(&version, &key)?;
        agent::fetch_binary(&source, &manifest)
    })
    .await
    .map_err(|e| Error::Invalid(format!("download task failed: {e}")).in_step(s))?
    .map_err(|e| e.in_step(s))?;
    ui::detail(&format!(
        "kubeify-agent {} verified ({} bytes, SHA-256 matches the signed manifest)",
        crate::VERSION,
        binary.len()
    ));
    let writer = FileWriter {
        ownership: Ownership::Strict,
    };
    agent::install_binary(&writer, &layout, &binary).map_err(|e| e.in_step(s))?;

    let s = STEPS[2];
    ui::step(3, total, s);
    let name = match enroll_with {
        Some((token, address)) => {
            let shared = shared_answer(args).map_err(|e| e.in_step(s))?;
            let enrolled = {
                let layout = layout.clone();
                let force = args.force || layout.config_dir.exists();
                tokio::task::spawn_blocking(move || {
                    agent::enroll_as(&layout, &token, &address, force, shared)
                })
                .await
                .map_err(|e| Error::Invalid(format!("enroll task failed: {e}")).in_step(s))?
                .map_err(|e| e.in_step(s))?
            };
            ui::detail(&format!(
                "enrolled as {} ({}); the private key never left this server",
                enrolled.server_name, enrolled.server_id
            ));
            ui::detail(&shared_words(&enrolled));
            if let Some(m) = &enrolled.mesh_error {
                ui::warn(&format!(
                    "this server is enrolled, but its mesh could not come up yet: {}. The agent \
                     keeps retrying; fix the cause and, if this join stops, run `kubeify join` \
                     again (no new join token needed)",
                    agent::mesh_problem(&layout).unwrap_or_else(|| m.clone())
                ));
            }
            enrolled.server_name
        }
        None => {
            ui::detail("already enrolled (the existing identity is kept)");
            String::from("this server")
        }
    };
    // Development builds: the agent verifies its own updates (Phase 8) with
    // the same development key (after enrollment created its directory).
    if let Some((_, text)) = &dev_key
        && trust::embedded().kind == trust::BuildKind::Development
        && layout.config_dir.is_dir()
    {
        writer
            .write(
                &layout.config_dir.join(crate::selfupdate::DEV_TRUST_KEY),
                text.as_bytes(),
                0o600,
                Some((0, 0)),
            )
            .map_err(|e| e.in_step(s))?;
    }

    let s = STEPS[3];
    ui::step(4, total, s);
    agent::deploy(&writer, &layout, &binary).map_err(|e| e.in_step(s))?;
    let connected = tokio::task::spawn_blocking({
        let layout = layout.clone();
        move || agent::wait_connected(&layout, Duration::from_secs(90))
    })
    .await
    .map_err(|e| Error::Invalid(format!("wait task failed: {e}")).in_step(s))?;
    let st = match connected {
        Ok(st) => st,
        Err(e) => {
            // Usually the mesh: the control endpoint is only on it.
            let why = agent::mesh_problem(&layout)
                .map(|m| format!("; the mesh is not up: {m}"))
                .unwrap_or_default();
            return Err(Error::Unhealthy {
                name: "kubeify-agent".into(),
                detail: format!(
                    "{e}{why}. The agent keeps retrying; once the cause is fixed, run \
                     `kubeify join` again to finish (no new join token needed)"
                ),
            }
            .in_step(s));
        }
    };
    if let Some(addr) = agent::mesh_address(&layout) {
        ui::detail(&format!(
            "mesh address {addr}; agent connected via {}",
            st.endpoint
        ));
    }

    let s = STEPS[4];
    ui::step(5, total, s);
    if args.no_firewall || args.firewall == FirewallMode::Skip {
        ui::detail("not managed (--firewall=skip); you manage the host firewall");
    } else {
        let answer = if args.yes {
            crate::prompt::Answer::AssumeYes
        } else {
            crate::prompt::Answer::Interactive
        };
        crate::firewall::offer(
            &layout,
            &[80, 443],
            answer,
            None,
            "re-run to be asked again",
        )
        .await
        .map_err(|e| e.in_step(s))?;
    }
    ui::out(&format!(
        "\nThis server joined Kubeify as {name}.\n\n\
         \x20 Server ID:  {id}\n\
         \x20 Connected:  {endpoint} (control-plane instance {instance})\n\
         \x20 Agent:      systemctl status kubeify-agent · kubeify-agent status · kubeify-agent self-check\n\
         \x20 Remove:     remove it under Servers in the dashboard, then `kubeify uninstall` here",
        id = st.server_id,
        endpoint = st.endpoint,
        instance = st.instance_id,
    ));
    Ok(ExitCode::SUCCESS)
}

/// The built-in mesh needs `wg` (wireguard-tools) on every server. Offers to
/// Whether other orgs' work runs on this server (GLM final F1): `--shared`
/// or `--shared=false`, else asked on the terminal (default no). With
/// `--yes` (or no terminal) and no flag: `None`, the choice made for the
/// join token in the dashboard applies (the agent receives it at
/// enrollment; none recorded: not shared), not a silent "no" (final
/// council round 2).
fn shared_answer(args: &JoinArgs) -> Result<Option<bool>> {
    if let Some(v) = args.shared {
        return Ok(Some(v));
    }
    if args.yes {
        return Ok(None);
    }
    crate::prompt::ask_if_terminal(
        "Will other organizations' apps or builds run on this server? (yes turns off the host \
         shell and privileged workloads here)",
    )
}

/// The enrollment's shared-server decision and where it came from.
fn shared_words(e: &agent::Enrolled) -> String {
    let Some(shared) = e.shared else {
        return "shared between organizations: as asked (an older agent did not report it)"
            .to_owned();
    };
    let why = match e.shared_from.as_deref() {
        Some("flag") => "as given with --shared",
        Some("token") => "as chosen for the join token in the dashboard",
        _ => "no choice was given or recorded for the join token",
    };
    if shared {
        format!(
            "shared server ({why}): the dashboard's host shell and privileged workloads are \
             turned off on it (agent.toml)"
        )
    } else {
        format!(
            "not shared with other organizations ({why}); pass --shared if other orgs' work \
             will run here"
        )
    }
}

/// install it from the distribution's repository (asks first; `--yes`
/// accepts). Servers of a Tailscale installation do not need it, so a
/// declined or impossible install is only a warning.
fn ensure_wireguard_tools(args: &JoinArgs) -> Result<()> {
    let have = ["/usr/bin/wg", "/usr/sbin/wg", "/bin/wg", "/sbin/wg"]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
    if have {
        return Ok(());
    }
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let like = |k: &str| {
        os.lines()
            .filter(|l| l.starts_with("ID=") || l.starts_with("ID_LIKE="))
            .any(|l| l.contains(k))
    };
    let argv: Option<Vec<&str>> = if like("debian") || like("ubuntu") {
        Some(vec![
            "sh",
            "-c",
            "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends wireguard-tools",
        ])
    } else if like("rhel") || like("fedora") || like("centos") {
        Some(vec!["dnf", "-y", "install", "wireguard-tools"])
    } else {
        None
    };
    let Some(argv) = argv else {
        ui::warn(
            "wireguard-tools (`wg`) is not installed and this distribution is not supported for \
             automatic installation; install it with your package manager, or the built-in mesh \
             cannot come up on this server",
        );
        return Ok(());
    };
    let answer = if args.yes {
        crate::prompt::Answer::AssumeYes
    } else {
        crate::prompt::Answer::Interactive
    };
    let q = "wireguard-tools (`wg`) is missing; Kubeify's private mesh uses it. Install it from \
             the distribution's package repository?";
    if !crate::prompt::confirm(answer, q)? {
        ui::warn("wireguard-tools not installed; the built-in mesh cannot come up on this server");
        return Ok(());
    }
    let (prog, rest) = argv
        .split_first()
        .ok_or_else(|| Error::Invalid("empty command".into()))?;
    let st = std::process::Command::new(prog)
        .args(rest)
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(|e| Error::io(*prog, e))?;
    if !st.success() {
        return Err(Error::Invalid(format!(
            "installing wireguard-tools failed (`{}`); install it manually and run join again",
            argv.join(" ")
        )));
    }
    ui::detail("installed wireguard-tools");
    Ok(())
}
