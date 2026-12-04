//! `kubeify-agent`: the Kubeify host agent.
//!
//! ```text
//! kubeify-agent run                 # the service (systemd runs this)
//! kubeify-agent enroll --token kbj1_... [--server host:port] [--force]
//! kubeify-agent status [--json]     # what the running agent reports
//! kubeify-agent self-check [--json] # verify files, certificate, Docker, control plane
//! kubeify-agent repoint --server host[:port]   # the control plane moved (disaster recovery)
//! kubeify-agent network up|down     # restore (boot) / remove the mesh and firewall
//! kubeify-agent mesh status [--json]
//! kubeify-agent firewall plan|apply|confirm|revert|status
//! kubeify-agent version
//! ```
//!
//! Exit codes: 0 ok, 1 error, 2 usage/configuration, 78 decommissioned.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use kubeify_agent::config::{DEFAULT_CONFIG_DIR, DEFAULT_STATE_DIR, Paths};
use kubeify_agent::control::{self, Exit, Timing};
use kubeify_agent::firewall::{self, MeshInputs};
use kubeify_agent::mesh::{MeshAgent, MeshManager, firewall_inputs, host_network};
use kubeify_agent::{EXIT_DECOMMISSIONED, VERSION, enroll, selfcheck, status};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(name = "kubeify-agent", version, about = "Kubeify host agent")]
struct Cli {
    /// Configuration directory (key, certificate, agent.toml).
    #[arg(long, global = true, env = "KUBEIFY_AGENT_CONFIG_DIR", default_value = DEFAULT_CONFIG_DIR)]
    config_dir: PathBuf,
    /// State directory (status file).
    #[arg(long, global = true, env = "KUBEIFY_AGENT_STATE_DIR", default_value = DEFAULT_STATE_DIR)]
    state_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Connect to the control plane and execute its commands until stopped.
    Run,
    /// Enroll this host with a single-use join token (generates the key
    /// locally; only a CSR is sent).
    Enroll {
        /// Join token (`kbj1_...`). Prefer KUBEIFY_JOIN_TOKEN: command lines
        /// are visible to other users.
        #[arg(long, env = "KUBEIFY_JOIN_TOKEN", hide_env_values = true)]
        token: String,
        /// Join endpoint (`host[:port]`), overriding the token's.
        #[arg(long)]
        server: Option<String>,
        /// Replace an existing identity.
        #[arg(long)]
        force: bool,
        /// Other orgs' apps or builds run on this server: turn off the host
        /// shell and privileged workloads in `agent.toml` (`--shared=false`:
        /// not shared). Without it, the choice made for the join token in
        /// the dashboard applies (none recorded: not shared).
        #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true,
              default_missing_value = "true")]
        shared: Option<bool>,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the running agent's status.
    Status {
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Check the installation (read-only).
    SelfCheck {
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Mesh interface and firewall as a whole.
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
    /// The private mesh.
    Mesh {
        #[command(subcommand)]
        command: MeshCommand,
    },
    /// The host firewall.
    Firewall {
        #[command(subcommand)]
        command: FirewallCommand,
    },
    /// The control plane moved to a new address (it was restored on a new
    /// machine with `kubeify restore`): connect there from now on. Keeps
    /// this server's identity; restart the agent afterwards
    /// (`systemctl restart kubeify-agent`).
    Repoint {
        /// The new control plane's join address (`host[:port]`, default
        /// port 443).
        #[arg(long)]
        server: String,
    },
    /// Print the version.
    Version,
    /// Restore the previous agent binary if an agent update is still
    /// unconfirmed after its deadline (run by the transient timer the old
    /// binary arms before it swaps; see `selfupdate`).
    #[command(hide = true)]
    UpdateGuard {
        /// The agent binary to restore.
        #[arg(long)]
        binary: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum NetworkCommand {
    /// Restore the mesh interface and the firewall from the last
    /// assignment (run at boot by kubeify-network.service, before Docker).
    Up,
    /// Remove the mesh interface and restore the firewall to its state
    /// before Kubeify (uninstall). Each part runs and is reported on its
    /// own; the exit code is non-zero if either failed.
    Down {
        /// JSON output: `{"mesh": {"ok", "actions", "error"},
        /// "firewall": {"ok", "result", "error"}}` (`result`: `restored`,
        /// `nothing` or `failed`).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum MeshCommand {
    /// Show the mesh interface state.
    Status {
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, clap::Args)]
struct PortArgs {
    /// Public TCP ports (comma-separated), e.g. 80,443,8443.
    #[arg(long, value_delimiter = ',')]
    public_tcp: Option<Vec<u16>>,
    /// Public UDP ports (comma-separated).
    #[arg(long, value_delimiter = ',')]
    public_udp: Option<Vec<u16>>,
    /// Extra SSH ports to keep open (detected ports are always kept).
    #[arg(long, value_delimiter = ',')]
    ssh_port: Option<Vec<u16>>,
}

#[derive(Debug, Subcommand)]
enum FirewallCommand {
    /// Print the rule set that would be applied (changes nothing).
    Plan {
        #[command(flatten)]
        ports: PortArgs,
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Apply the policy and let the agent manage the firewall from now on.
    Apply {
        #[command(flatten)]
        ports: PortArgs,
        /// ufw only: set its default incoming policy to deny if it allows
        /// (required for the policy to hold; restored on revert).
        #[arg(long)]
        ufw_default_deny: bool,
        /// Revert automatically unless `firewall confirm` runs within this
        /// many seconds (never lock yourself out). 0 = no timer.
        #[arg(long, default_value_t = 120)]
        confirm_within: u64,
    },
    /// Keep the last applied rules (disarm the revert timer).
    Confirm,
    /// Restore the firewall to its state before Kubeify and stop managing
    /// it; with --pending / --if-unconfirmed, roll an unconfirmed apply back
    /// to the policy applied before it.
    Revert {
        /// Only revert the apply with this token if it is still unconfirmed
        /// (used by the revert timer).
        #[arg(long, conflicts_with = "pending")]
        if_unconfirmed: Option<String>,
        /// Roll back whichever apply is unconfirmed (restores the previous
        /// policy, or removes Kubeify's rules if there was none).
        #[arg(long)]
        pending: bool,
    },
    /// Show what is applied and whether it drifted.
    Status {
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn init_logging() {
    use std::io::IsTerminal;
    let filter = tracing_subscriber::EnvFilter::try_from_env("KUBEIFY_AGENT_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if std::io::stderr().is_terminal() {
        builder.init();
    } else {
        builder.json().with_current_span(false).init();
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let paths = Paths {
        config_dir: cli.config_dir.clone(),
        state_dir: cli.state_dir.clone(),
    };
    if let Command::Version = cli.command {
        println!("kubeify-agent {VERSION}");
        return ExitCode::SUCCESS;
    }
    init_logging();
    // Synchronous and runtime-free: it must work when nothing else does.
    if let Command::UpdateGuard { binary } = &cli.command {
        return match kubeify_agent::selfupdate::guard(
            &paths,
            binary,
            &kubeify_agent::selfupdate::restart_service,
        ) {
            Ok(o) => {
                tracing::info!(outcome = ?o, "agent update guard");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("kubeify-agent update-guard: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("kubeify-agent: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        match cli.command {
            Command::Run => run(paths).await,
            Command::Enroll {
                token,
                server,
                force,
                shared,
                json,
            } => match enroll::enroll_with(&paths, &token, server.as_deref(), host_network(&paths).0.as_ref(), force, shared).await {
                Ok(e) if json => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "server_id": e.server_id,
                            "server_name": e.server_name,
                            "certificate_not_after": e.not_after.unix_timestamp(),
                            "ca_fingerprint": e.ca_fingerprint,
                            "mesh_error": e.mesh_error,
                            "shared": e.shared,
                            "shared_from": e.shared_from,
                        })
                    );
                    ExitCode::SUCCESS
                }
                Ok(e) => {
                    println!(
                        "Enrolled as {} ({}); certificate valid until {}",
                        e.server_name, e.server_id, e.not_after
                    );
                    println!("{}", enroll::shared_words(e.shared, e.shared_from));
                    if let Some(m) = &e.mesh_error {
                        println!("The mesh is not up yet (the service keeps retrying): {m}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("kubeify-agent enroll: {e}");
                    ExitCode::FAILURE
                }
            },
            Command::Repoint { server } => {
                match kubeify_agent::config::AgentConfig::load(&paths).and_then(|mut c| {
                    let addr = c.repoint(&server)?;
                    c.save(&paths)?;
                    Ok(addr)
                }) {
                    Ok(addr) => {
                        println!(
                            "this agent now connects to {addr}; restart it: systemctl restart kubeify-agent"
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("kubeify-agent repoint: {e}");
                        ExitCode::from(2)
                    }
                }
            }
            Command::Status { json } => match status::Status::load(&paths) {
                Ok(s) if json => {
                    println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Ok(s) => {
                    println!(
                        "state: {:?}\nserver: {}\nendpoint: {}\ninstance: {}\nsince: {}\ncertificate valid until: {}\nlast error: {}",
                        s.state,
                        s.server_id,
                        s.endpoint,
                        s.instance_id,
                        s.since,
                        s.cert_not_after.map(|t| t.to_string()).unwrap_or_default(),
                        s.last_error.unwrap_or_else(|| "-".into())
                    );
                    // A mesh that cannot come up (the service keeps retrying).
                    if let Some((e, _)) = MeshManager::last_error(&paths) {
                        println!("mesh: not up: {e}");
                        if let Some(h) = kubeify_agent::mesh::hint(&e) {
                            println!("hint: {h}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("kubeify-agent status: {e}");
                    ExitCode::FAILURE
                }
            },
            Command::SelfCheck { json } => {
                let checks = selfcheck::run(&paths).await;
                let ok = checks.iter().all(|c| c.ok);
                if json {
                    println!("{}", serde_json::to_string_pretty(&checks).unwrap_or_default());
                } else {
                    for c in &checks {
                        println!("{} {:<40} {}", if c.ok { "ok  " } else { "FAIL" }, c.name, c.detail);
                    }
                }
                if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
            }
            Command::Network { command } => network(&paths, command).await,
            Command::Mesh { command: MeshCommand::Status { json } } => {
                let (mesh, _) = host_network(&paths);
                match mesh.status().await {
                    Some(s) if json => {
                        println!("{}", serde_json::to_string_pretty(&mesh_json(&s)).unwrap_or_default());
                        ExitCode::SUCCESS
                    }
                    Some(s) => {
                        print_mesh(&s);
                        ExitCode::SUCCESS
                    }
                    None => {
                        println!("no mesh on this server");
                        ExitCode::SUCCESS
                    }
                }
            }
            Command::Firewall { command } => firewall_cmd(&paths, command).await,
            Command::Version | Command::UpdateGuard { .. } => ExitCode::SUCCESS,
        }
    })
}

fn mesh_json(s: &kubeify_proto::agent::v1::MeshStatus) -> serde_json::Value {
    use base64::Engine as _;
    let b64 =
        |b: &[u8]| (!b.is_empty()).then(|| base64::engine::general_purpose::STANDARD.encode(b));
    serde_json::json!({
        "provider": s.provider,
        "interface": s.interface,
        "overlay_address": s.overlay_address,
        "public_key": b64(&s.public_key),
        "pending_public_key": b64(&s.pending_public_key),
        "listen_port": s.listen_port,
        "endpoints": s.endpoints,
        "applied_revision": s.applied_revision,
        "relay_connected": s.relay_connected,
        "error": s.error,
        "hint": kubeify_agent::mesh::hint(&s.error),
        "peers": s.peers.iter().map(|p| serde_json::json!({
            "server_id": p.server_id,
            "public_key": b64(&p.public_key),
            "endpoint": p.endpoint,
            "last_handshake": p.last_handshake.as_ref().map(|t| t.seconds),
            "rx_bytes": p.rx_bytes,
            "tx_bytes": p.tx_bytes,
            "relayed": p.relayed,
            "allowed_ips": p.allowed_ips,
        })).collect::<Vec<_>>(),
    })
}

fn print_mesh(s: &kubeify_proto::agent::v1::MeshStatus) {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    println!(
        "provider: {}\ninterface: {}\naddress: {}\nrevision: {}\nrelay connected: {}\nendpoints: {}",
        s.provider,
        s.interface,
        s.overlay_address,
        s.applied_revision,
        s.relay_connected,
        s.endpoints.join(", ")
    );
    if !s.error.is_empty() {
        println!("error: {}", s.error);
        if let Some(h) = kubeify_agent::mesh::hint(&s.error) {
            println!("hint: {h}");
        }
    }
    for p in &s.peers {
        let hs = p.last_handshake.as_ref().map_or_else(
            || "never".to_owned(),
            |t| format!("{} s ago", now - t.seconds),
        );
        println!(
            "peer {} {} via {}{} handshake {}",
            p.server_id,
            p.allowed_ips.join(","),
            p.endpoint,
            if p.relayed { " (relay)" } else { "" },
            hs
        );
    }
}

async fn network(paths: &Paths, cmd: NetworkCommand) -> ExitCode {
    let (mesh, fw) = host_network(paths);
    match cmd {
        NetworkCommand::Up => {
            let mut ok = true;
            // A pending apply whose revert timer did not survive the reboot
            // (transient) is reverted (or re-armed) before anything else.
            match fw.settle_pending().await {
                Ok(
                    firewall::Settled::Nothing
                    | firewall::Settled::Armed
                    | firewall::Settled::Reverted(firewall::Reverted::Nothing),
                ) => {}
                Ok(firewall::Settled::Reverted(_)) => {
                    println!("firewall: reverted an unconfirmed apply whose revert timer was gone");
                }
                Ok(firewall::Settled::Rearmed(secs)) => {
                    println!(
                        "firewall: re-armed the revert timer of the unconfirmed apply ({secs} s left)"
                    );
                }
                Err(e) => {
                    eprintln!("kubeify-agent network up: {e}");
                    ok = false;
                }
            }
            match mesh.restore().await {
                Ok(true) => println!("mesh restored"),
                Ok(false) => {
                    println!("no mesh assignment yet");
                    // The firewall may still be managed without a mesh.
                    if let Err(e) = fw.update_mesh(&MeshInputs::default()).await {
                        eprintln!("kubeify-agent network up: {e}");
                        ok = false;
                    }
                }
                Err(e) => {
                    eprintln!("kubeify-agent network up: {e}");
                    ok = false;
                    // Keep the firewall even when the mesh cannot come up.
                    let inputs = MeshManager::persisted(paths)
                        .map(|a| firewall_inputs(&a))
                        .unwrap_or_default();
                    if let Err(e) = fw.update_mesh(&inputs).await {
                        eprintln!("kubeify-agent network up: {e}");
                    }
                }
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        NetworkCommand::Down { json } => {
            let mesh_r = mesh.down().await;
            let fw_r = fw.revert(firewall::RevertMode::All).await;
            let ok = mesh_r.ok() && fw_r.is_ok();
            if json {
                let (result, fw_err) = match &fw_r {
                    Ok(firewall::Reverted::Removed) => ("restored", None),
                    Ok(_) => ("nothing", None),
                    Err(e) => ("failed", Some(e.to_string())),
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "mesh": {"ok": mesh_r.ok(), "actions": mesh_r.actions, "error": mesh_r.error()},
                        "firewall": {"ok": fw_r.is_ok(), "result": result, "error": fw_err},
                    })
                );
            } else {
                for d in &mesh_r.actions {
                    println!("{d}");
                }
                for e in &mesh_r.errors {
                    eprintln!("kubeify-agent network down: {e}");
                }
                match &fw_r {
                    Ok(firewall::Reverted::Removed) => {
                        println!("firewall restored to its state before Kubeify");
                    }
                    Ok(_) => println!("firewall: nothing to restore"),
                    Err(e) => eprintln!("kubeify-agent network down: {e}"),
                }
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn merged_settings(paths: &Paths, ports: &PortArgs) -> firewall::Settings {
    let mut s = kubeify_agent::config::AgentConfig::load(paths)
        .map(|c| c.firewall)
        .unwrap_or_default();
    if let Some(p) = &ports.public_tcp {
        s.public_tcp.clone_from(p);
    }
    if let Some(p) = &ports.public_udp {
        s.public_udp.clone_from(p);
    }
    if let Some(p) = &ports.ssh_port {
        s.ssh_ports.clone_from(p);
    }
    s
}

fn current_inputs(paths: &Paths) -> MeshInputs {
    MeshManager::persisted(paths)
        .map(|a| firewall_inputs(&a))
        .unwrap_or_default()
}

async fn firewall_cmd(paths: &Paths, cmd: FirewallCommand) -> ExitCode {
    let (_, fw) = host_network(paths);
    match cmd {
        FirewallCommand::Plan { ports, json } => {
            fw.set_settings(merged_settings(paths, &ports)).await;
            match fw.plan(&current_inputs(paths)).await {
                Ok(p) if json => {
                    let evidence = fw.ssh_evidence().await;
                    println!(
                        "{}",
                        serde_json::json!({
                            "backend": p.backend.as_str(),
                            "ssh_ports": p.policy.ssh_ports,
                            "public_tcp": p.policy.public_tcp,
                            "public_udp": p.policy.public_udp,
                            "ruleset": p.ruleset,
                            "notes": p.notes,
                            "ufw_default_incoming": p.ufw_default_incoming,
                            "ssh_evidence": evidence,
                            "ssh_proven": evidence.proves(&p.policy.ssh_ports),
                        })
                    );
                    ExitCode::SUCCESS
                }
                Ok(p) => {
                    println!("# backend: {}", p.backend.as_str());
                    for n in &p.notes {
                        println!("# note: {n}");
                    }
                    print!("{}", p.ruleset);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("kubeify-agent firewall plan: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        FirewallCommand::Apply {
            ports,
            ufw_default_deny,
            confirm_within,
        } => {
            let mut settings = merged_settings(paths, &ports);
            settings.managed = true;
            settings.ufw_default_deny |= ufw_default_deny;
            fw.set_settings(settings.clone()).await;
            let plan = match fw.plan(&current_inputs(paths)).await {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("kubeify-agent firewall apply: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let after =
                (confirm_within > 0).then(|| std::time::Duration::from_secs(confirm_within));
            // Persist "managed" before applying (keeping the SSH ports
            // confirmed so far), so the running agent keeps the policy
            // current and retries if a *confirmed* apply fails. An
            // unconfirmed apply (`--confirm-within`) is never retried by the
            // service: while it is pending the service applies nothing, and
            // its revert timer restores the previous policy *and* the
            // settings recorded here (unmanaged again if it was not managed
            // before).
            if let Err(e) = fw.persist_settings(&settings) {
                eprintln!("kubeify-agent firewall apply: cannot save agent.toml: {e}");
            }
            match fw.apply(&plan, after).await {
                Ok(token) => {
                    println!("# backend: {}", plan.backend.as_str());
                    for n in &plan.notes {
                        println!("# note: {n}");
                    }
                    print!("{}", plan.ruleset);
                    if let Some(t) = token {
                        println!(
                            "# applied; reverts automatically in {confirm_within} s unless confirmed \
                             (kubeify-agent firewall confirm) [token {t}]"
                        );
                    } else {
                        println!("# applied");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("kubeify-agent firewall apply: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        FirewallCommand::Confirm => match fw.confirm().await {
            Ok(true) => {
                println!("firewall confirmed");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("nothing to confirm");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("kubeify-agent firewall confirm: {e}");
                ExitCode::FAILURE
            }
        },
        FirewallCommand::Revert {
            if_unconfirmed,
            pending,
        } => {
            let mode = match (&if_unconfirmed, pending) {
                (Some(t), _) => firewall::RevertMode::Token(t),
                (None, true) => firewall::RevertMode::Pending,
                (None, false) => firewall::RevertMode::All,
            };
            match fw.revert(mode).await {
                Ok(firewall::Reverted::Removed) => {
                    if let Ok(mut c) = kubeify_agent::config::AgentConfig::load(paths) {
                        c.firewall.managed = false;
                        let _ = c.save(paths);
                    }
                    println!("firewall restored to its state before Kubeify");
                    ExitCode::SUCCESS
                }
                Ok(firewall::Reverted::Restored) => {
                    println!("the previous firewall policy is back");
                    ExitCode::SUCCESS
                }
                Ok(firewall::Reverted::Nothing) => {
                    println!("already confirmed; nothing reverted");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("kubeify-agent firewall revert: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        FirewallCommand::Status { json } => {
            let s = fw.status().await;
            // An unconfirmed apply (reverts at `deadline` unless confirmed).
            let pending = fw.pending();
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "managed": s.managed,
                        "backend": s.backend,
                        "applied_at": s.applied_at.map(|t| t.seconds),
                        "drift": s.drift,
                        "drift_detail": s.drift_detail,
                        "ruleset": s.ruleset,
                        "error": s.error,
                        "pending": pending.is_some(),
                        "pending_deadline": pending.as_ref().and_then(|p| p.deadline),
                    })
                );
            } else {
                println!(
                    "managed: {}\nbackend: {}\ndrift: {}{}{}{}\n{}",
                    s.managed,
                    s.backend,
                    s.drift,
                    if s.drift {
                        format!(" ({})", s.drift_detail)
                    } else {
                        String::new()
                    },
                    if s.error.is_empty() {
                        String::new()
                    } else {
                        format!("\nlast error: {}", s.error)
                    },
                    match &pending {
                        Some(p) => format!(
                            "\npending: NOT confirmed; reverts {} unless `kubeify-agent firewall confirm` runs",
                            p.deadline.map_or_else(
                                || "when its timer fires".to_owned(),
                                |d| format!("at {d} (unix time)")
                            )
                        ),
                        None => String::new(),
                    },
                    s.ruleset
                );
            }
            ExitCode::SUCCESS
        }
    }
}

/// How often the service re-checks the firewall policy (new Docker
/// networks, sshd ports).
const FIREWALL_REFRESH: std::time::Duration = std::time::Duration::from_secs(30);

async fn run(paths: Paths) -> ExitCode {
    let stop = CancellationToken::new();
    // First thing: a new binary on probation arms its watchdog before
    // anything that could fail or hang (the transient guard the old binary
    // armed covers a crash before this line).
    kubeify_agent::selfupdate::arm_early(&paths, stop.clone());
    let s = stop.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!("stopping");
        s.cancel();
        wait_for_signal().await;
        std::process::exit(130);
    });
    tracing::info!(version = VERSION, "kubeify-agent starting");
    let (mesh, fw) = host_network(&paths);
    // An unconfirmed apply that outlived its revert timer (agent restarted
    // after a reboot, or the timer's process died) is reverted, or its timer
    // re-armed, before any re-apply (each refresh checks again).
    match fw.settle_pending().await {
        Ok(firewall::Settled::Nothing | firewall::Settled::Armed) => {}
        Ok(s) => tracing::warn!(outcome = ?s, "settled an unconfirmed firewall apply"),
        Err(e) => tracing::warn!(error = %e, "cannot settle the unconfirmed firewall apply"),
    }
    // A managed firewall without a mesh is restored here; with a mesh, the
    // restored assignment re-applies it.
    if MeshManager::persisted(&paths).is_none()
        && let Err(e) = fw.update_mesh(&MeshInputs::default()).await
    {
        tracing::warn!(error = %e, "cannot apply the firewall");
    }
    // Keep the policy current between mesh changes: Docker networks created
    // later get their bridge trusted, sshd port changes are picked up.
    let (fw2, s2) = (fw.clone(), stop.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(FIREWALL_REFRESH);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                () = s2.cancelled() => return,
                _ = tick.tick() => {}
            }
            if let Err(e) = fw2.refresh().await {
                tracing::warn!(error = %e, "cannot refresh the firewall");
            }
        }
    });
    let mesh: Arc<dyn MeshAgent> = mesh;
    match control::run(paths, mesh, Some(fw), Timing::default(), stop).await {
        Ok(Exit::Stopped) => ExitCode::SUCCESS,
        Ok(Exit::Decommissioned(reason)) => {
            tracing::error!(%reason, "decommissioned; not restarting");
            ExitCode::from(EXIT_DECOMMISSIONED)
        }
        Err(e) => {
            tracing::error!(error = %e, "kubeify-agent cannot run");
            ExitCode::from(2)
        }
    }
}

async fn wait_for_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}
