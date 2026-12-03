//! `kubeify-server` binary.
//!
//! ```text
//! kubeify-server serve              # migrate, then run the control plane
//! kubeify-server migrate            # apply pending migrations and exit
//! kubeify-server openapi            # print the OpenAPI document
//! kubeify-server check-config       # validate and print the effective config (redacted)
//! kubeify-server config-reference   # print every setting as a Markdown table
//! kubeify-server healthcheck        # probe the local /readyz (container HEALTHCHECK)
//! kubeify-server admin reset --email <owner@example.com> [--disable-2fa] [--remove-passkeys]
//! kubeify-server admin list-admins  # instance admins (who to reset)
//! kubeify-server agent issue-join-token [--control-plane] [--join-address host:port] [--json]
//! kubeify-server agent mesh-rekey --server <id> [--json]   # Tailscale: rejoin after uninstall
//! ```
//!
//! Exit codes: 0 success, 1 runtime failure, 2 invalid configuration.
//! `healthcheck` exits 0 (ready, no output) or 1 (not ready / any error).

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use kubeify_server::config::{self, CONFIG_PATH_ENV, Config};
use kubeify_server::{Server, api, healthcheck, server, telemetry};

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("KUBEIFY_GIT_COMMIT"),
    ", built ",
    env!("KUBEIFY_BUILD_DATE"),
    ")"
);

#[derive(Debug, Parser)]
#[command(name = "kubeify-server", version = LONG_VERSION, about = "Kubeify control plane")]
struct Cli {
    /// Configuration file [default: /etc/kubeify/server.toml if it exists].
    #[arg(long, global = true, env = CONFIG_PATH_ENV, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Subcommand)]
enum Command {
    /// Apply migrations (unless disabled) and run the API, job workers and
    /// leader-elected maintenance until SIGTERM/SIGINT.
    Serve,
    /// Apply pending database migrations and exit.
    Migrate,
    /// Print the OpenAPI document (JSON) to stdout.
    Openapi,
    /// Validate the configuration and print it with secrets redacted.
    CheckConfig,
    /// Print every configuration key and environment variable (Markdown).
    ConfigReference,
    /// Probe `GET /readyz` on the address `serve` listens on (same config
    /// file and `KUBEIFY_*` environment; wildcard binds are probed on
    /// loopback). Exits 0 when ready (silently), 1 otherwise. For container
    /// HEALTHCHECKs.
    Healthcheck {
        /// Overall probe timeout (e.g. `3s`, `500ms`).
        #[arg(long, default_value = "3s", value_parser = config::parse_duration)]
        timeout: Duration,
    },
    /// Account recovery on the host (run inside the server container;
    /// `kubeify admin reset` wraps it). Audited as `system`.
    #[command(subcommand)]
    Admin(AdminCommand),
    /// Agent bootstrap on the host (run inside the server container;
    /// `kubeify install` uses it to enroll the control-plane host's own
    /// agent). Audited as `system`.
    #[command(subcommand)]
    Agent(AgentCommand),
}

#[derive(Debug, Clone, Subcommand)]
enum AgentCommand {
    /// Create a single-use join token (creates the internal CA on first
    /// use). Prints the token: treat it as a secret.
    IssueJoinToken {
        /// The token enrolls a control-plane host.
        #[arg(long)]
        control_plane: bool,
        /// Join endpoint embedded in the token (`host[:port]`; default
        /// `agent.join_address`).
        #[arg(long)]
        join_address: Option<String>,
        /// Name for the server.
        #[arg(long)]
        name: Option<String>,
        /// Lifetime (e.g. `10m`; default `agent.join_token_ttl`).
        #[arg(long, value_parser = config::parse_duration)]
        ttl: Option<Duration>,
        /// Print JSON (token, expiry, CA fingerprint).
        #[arg(long)]
        json: bool,
    },
    /// Tailscale mesh: re-key a server (a new auth-key window; its
    /// recorded tailnet address is forgotten). `kubeify install` runs it
    /// when this host left the tailnet on uninstall and is reinstalled
    /// with its data, so the agent can rejoin. Same as "Rotate mesh key"
    /// in the dashboard.
    MeshRekey {
        /// The server's ID.
        #[arg(long)]
        server: uuid::Uuid,
        /// Print JSON (`{"rekeyed": bool, "reason": ...}`).
        #[arg(long)]
        json: bool,
    },
    /// Records where Traefik routes the agent control endpoint on this
    /// host (`public` or `mesh`). `kubeify install` runs it each time it
    /// changes the route; the API reports it as
    /// `MeshSettings.control_endpoint_public`.
    ControlRoute {
        /// `public` or `mesh`.
        #[arg(value_parser = ["public", "mesh"])]
        route: String,
    },
}

#[derive(Debug, Clone, Subcommand)]
enum AdminCommand {
    /// Recover a locked-out account: prints a single-use password reset
    /// link (1 hour), signs the user out everywhere, clears their sign-in
    /// lockout, re-enables the account and password sign-in if needed.
    Reset {
        /// The account's email address.
        #[arg(long)]
        email: String,
        /// Also remove TOTP and recovery codes.
        #[arg(long = "disable-2fa")]
        disable_2fa: bool,
        /// Also remove every passkey.
        #[arg(long)]
        remove_passkeys: bool,
        /// Keep existing sessions signed in.
        #[arg(long)]
        keep_sessions: bool,
        /// Print the result as JSON (for `kubeify admin reset`).
        #[arg(long)]
        json: bool,
    },
    /// List instance admins.
    ListAdmins {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Serve the dashboard on the bootstrap port again, after it was
    /// disabled in favour of a panel domain that stopped working.
    OpenBootstrap,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match &cli.command {
        Command::Openapi => return out(&api::spec_json()),
        Command::ConfigReference => return out(&config::reference_markdown()),
        Command::Healthcheck { timeout } => return health(cli.config.as_deref(), *timeout),
        Command::Serve
        | Command::Migrate
        | Command::CheckConfig
        | Command::Admin(_)
        | Command::Agent(_) => {}
    }

    let loaded = match config::load(cli.config.as_deref()) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("kubeify-server: {e}");
            return ExitCode::from(2);
        }
    };
    if let Command::CheckConfig = cli.command {
        let mut text = String::new();
        if let Some(f) = &loaded.file {
            text.push_str(&format!("# loaded {}\n", f.display()));
        }
        for w in &loaded.warnings {
            text.push_str(&format!("# warning: {w}\n"));
        }
        text.push_str(&format!("{:#?}\n", loaded.config));
        return out(&text);
    }

    let (instance_id, id_warning) = server::resolve_instance_id(&loaded.config.server);
    // Before the runtime: the OTLP exporter's blocking client must not be
    // created inside it.
    // One-shot commands print machine-readable results on stdout.
    let log_target = match cli.command {
        Command::Admin(_) | Command::Agent(_) => telemetry::LogTarget::Stderr,
        _ => telemetry::LogTarget::Stdout,
    };
    let guard = match telemetry::init(
        &loaded.config.log,
        &loaded.config.telemetry,
        &instance_id.to_string(),
        log_target,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("kubeify-server: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(f) = &loaded.file {
        tracing::info!(path = %f.display(), "loaded configuration file");
    }
    for w in loaded.warnings.iter().chain(id_warning.iter()) {
        tracing::warn!("{w}");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(async {
        match cli.command {
            Command::Serve => serve(loaded.config, instance_id).await,
            Command::Migrate => migrate(&loaded.config).await,
            Command::Admin(cmd) => admin(&loaded.config, cmd).await,
            Command::Agent(cmd) => agent(&loaded.config, cmd).await,
            Command::Openapi
            | Command::CheckConfig
            | Command::ConfigReference
            | Command::Healthcheck { .. } => ExitCode::SUCCESS,
        }
    });
    drop(runtime);
    guard.shutdown();
    code
}

/// Writes to stdout; a closed pipe (e.g. `| head`) is not an error.
fn out(text: &str) -> ExitCode {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kubeify-server: cannot write output: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `healthcheck`: no output on success; one line on stderr on failure.
fn health(config_path: Option<&std::path::Path>, timeout: Duration) -> ExitCode {
    let loaded = match config::load(config_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("kubeify-server healthcheck: {e}");
            return ExitCode::FAILURE;
        }
    };
    let addr = healthcheck::probe_addr(loaded.config.server.listen);
    match healthcheck::check(addr, timeout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kubeify-server healthcheck: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(config: Config, instance_id: kubeify_core::InstanceId) -> ExitCode {
    let running = match Server::start(config, instance_id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "start-up failed");
            return ExitCode::FAILURE;
        }
    };
    match running.run_until(shutdown_signal()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "exiting after an unclean shutdown");
            ExitCode::FAILURE
        }
    }
}

async fn migrate(config: &Config) -> ExitCode {
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:migrate").await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "migration failed");
            return ExitCode::FAILURE;
        }
    };
    let result = server::migrate(&pool, &config.database).await;
    pool.close().await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "migration failed");
            ExitCode::FAILURE
        }
    }
}

/// `admin ...`: connects to the database (no migrations) and runs one
/// recovery command. Output goes to stdout; secrets printed are meant for
/// the operator at the terminal.
async fn admin(config: &Config, cmd: AdminCommand) -> ExitCode {
    use kubeify_server::auth::recovery;
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:admin").await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kubeify-server admin: cannot connect to the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = match cmd {
        AdminCommand::Reset {
            email,
            disable_2fa,
            remove_passkeys,
            keep_sessions,
            json,
        } => {
            let opts = recovery::ResetOptions {
                email,
                disable_two_factor: disable_2fa,
                remove_passkeys,
                keep_sessions,
            };
            match recovery::admin_reset(&pool, config, &opts).await {
                Ok(o) if json => out(&format!(
                    "{}\n",
                    serde_json::to_string_pretty(&o).unwrap_or_default()
                )),
                Ok(o) => {
                    let mut text = format!("Account: {} ({})\n", o.email, o.user_id);
                    match &o.reset_url {
                        Some(url) => text.push_str(&format!(
                            "Password reset link (single use, expires {}):\n  {url}\n",
                            o.expires_at
                        )),
                        None => text.push_str(&format!(
                            "Password reset token (single use, expires {}; POST /api/v1/auth/password/reset):\n  {}\n",
                            o.expires_at, o.reset_token
                        )),
                    }
                    text.push_str(&format!("Signed out {} session(s).\n", o.sessions_revoked));
                    text.push_str(&format!("Revoked {} API token(s).\n", o.tokens_revoked));
                    if o.two_factor_disabled {
                        text.push_str("Removed the authenticator app and recovery codes.\n");
                    }
                    if o.passkeys_removed > 0 {
                        text.push_str(&format!("Removed {} passkey(s).\n", o.passkeys_removed));
                    }
                    if o.account_enabled {
                        text.push_str("Re-enabled the account.\n");
                    }
                    if o.password_sign_in_enabled {
                        text.push_str("Re-enabled password sign-in for this instance.\n");
                    }
                    out(&text)
                }
                Err(e) => {
                    eprintln!("kubeify-server admin reset: {}", e.public_message());
                    if e.code() == kubeify_core::ErrorCode::Internal {
                        tracing::error!(error = %e, "admin reset failed");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        AdminCommand::OpenBootstrap => match kubeify_server::routing::open_bootstrap(&pool).await {
            Ok(true) => out(
                "The bootstrap port serves the dashboard again (control-plane hosts apply it within seconds).\n",
            ),
            Ok(false) => out("The bootstrap port already serves the dashboard.\n"),
            Err(e) => {
                eprintln!(
                    "kubeify-server admin open-bootstrap: {}",
                    e.public_message()
                );
                ExitCode::FAILURE
            }
        },
        AdminCommand::ListAdmins { json } => match recovery::list_admins(&pool).await {
            Ok(admins) if json => out(&format!(
                "{}\n",
                serde_json::to_string_pretty(&admins).unwrap_or_default()
            )),
            Ok(admins) => {
                let mut text = String::new();
                for a in admins {
                    text.push_str(&format!("{}\t{}\t{}\n", a.email, a.display_name, a.user_id));
                }
                out(&text)
            }
            Err(e) => {
                eprintln!("kubeify-server admin list-admins: {e}");
                ExitCode::FAILURE
            }
        },
    };
    pool.close().await;
    code
}

/// `agent ...`: bootstrap helpers for the installer.
async fn agent(config: &Config, cmd: AgentCommand) -> ExitCode {
    match cmd {
        AgentCommand::IssueJoinToken {
            control_plane,
            join_address,
            name,
            ttl,
            json,
        } => issue_join_token_cmd(config, control_plane, join_address, name, ttl, json).await,
        AgentCommand::MeshRekey { server, json } => mesh_rekey_cmd(config, server, json).await,
        AgentCommand::ControlRoute { route } => control_route_cmd(config, &route).await,
    }
}

/// `agent control-route`.
async fn control_route_cmd(config: &Config, route: &str) -> ExitCode {
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:agent").await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kubeify-server agent: cannot connect to the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let r = kubeify_db::activity::set_control_route(&pool, route).await;
    pool.close().await;
    match r {
        Ok(()) => out(&format!("control route: {route}\n")),
        Err(e) => {
            eprintln!("kubeify-server agent control-route: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `agent mesh-rekey`.
async fn mesh_rekey_cmd(config: &Config, server: uuid::Uuid, json: bool) -> ExitCode {
    use kubeify_server::audit::{AuditEntry, AuditTarget};
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:agent").await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kubeify-server agent: cannot connect to the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let id = kubeify_core::ServerId::from_uuid(server);
    let result = async {
        let provider = kubeify_db::mesh::settings(&pool)
            .await
            .map_err(|e| e.to_string())?
            .map(|s| s.provider)
            .unwrap_or_default();
        if provider != "tailscale" {
            return Ok::<_, String>((
                false,
                format!("the mesh provider is '{provider}', not tailscale"),
            ));
        }
        let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
        if !kubeify_server::agents::mesh::tailscale::rekey_node(&mut tx, id)
            .await
            .map_err(|e| e.to_string())?
        {
            return Ok((false, "no such Tailscale mesh node".to_owned()));
        }
        kubeify_db::servers::insert_event(
            &mut *tx,
            id,
            "mesh_key_rotated",
            "re-keyed by the installer: this host left the tailnet when Kubeify was \
             uninstalled, so its agent may receive the auth key once more and report a new \
             tailnet address",
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
        kubeify_server::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "server.mesh_rotate",
                AuditTarget::instance("server", Some(id.to_string()), id.to_string()),
            )
            .metadata(serde_json::json!({"via": "kubeify-server agent mesh-rekey"})),
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok((true, String::new()))
    }
    .await;
    pool.close().await;
    match result {
        Ok((rekeyed, reason)) if json => out(&format!(
            "{}\n",
            serde_json::json!({"rekeyed": rekeyed, "reason": reason})
        )),
        Ok((true, _)) => out("re-keyed\n"),
        Ok((false, reason)) => out(&format!("not re-keyed: {reason}\n")),
        Err(e) => {
            eprintln!("kubeify-server agent mesh-rekey: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `agent issue-join-token`.
async fn issue_join_token_cmd(
    config: &Config,
    control_plane: bool,
    join_address: Option<String>,
    name: Option<String>,
    ttl: Option<Duration>,
    json: bool,
) -> ExitCode {
    use kubeify_server::api::servers::{IssueOptions, TokenDefaults, issue_join_token};
    use kubeify_server::audit::{AuditEntry, AuditTarget};
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:agent").await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kubeify-server agent: cannot connect to the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = async {
        let keyring = kubeify_server::secrets::Keyring::from_config(pool.clone(), &config.secrets)
            .map_err(|e| e.to_string())?;
        let (ca, _) = kubeify_server::ca::Authority::load_or_init(pool.clone(), keyring)
            .await
            .map_err(|e| e.to_string())?;
        let defaults = TokenDefaults {
            ttl: config.agent.join_token_ttl,
            join_address: config.agent.join_address.clone(),
        };
        let opts = IssueOptions {
            server_name: name,
            labels: std::collections::BTreeMap::new(),
            ttl,
            join_address,
            control_plane,
        };
        let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
        let (row, token) = issue_join_token(&mut tx, &ca, &defaults, None, &opts)
            .await
            .map_err(|e| {
                let p = e.to_problem();
                p.detail.unwrap_or(p.title)
            })?;
        kubeify_server::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "server.join_token_create",
                AuditTarget::instance("join_token", Some(row.id.to_string()), "join token"),
            )
            .metadata(serde_json::json!({
                "control_plane": control_plane,
                "join_address": row.join_address,
                "expires_at": row.expires_at.unix_timestamp(),
                "via": "kubeify-server agent issue-join-token",
            })),
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let fp: [u8; 32] = ca.root_fingerprint();
        Ok::<_, String>((row, token, fp))
    }
    .await;
    pool.close().await;
    match result {
        Ok((row, token, fp)) if json => out(&format!(
            "{}\n",
            serde_json::json!({
                "token": token.expose(),
                "token_id": row.id,
                "expires_at": row.expires_at.unix_timestamp(),
                "join_address": row.join_address,
                "ca_fingerprint": kubeify_core::join_token::format_fingerprint(&fp),
            })
        )),
        Ok((_, token, _)) => out(&format!("{}\n", token.expose())),
        Err(e) => {
            eprintln!("kubeify-server agent issue-join-token: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Resolves on the first SIGINT/SIGTERM. A second signal exits immediately.
async fn shutdown_signal() {
    wait_for_signal().await;
    tokio::spawn(async {
        wait_for_signal().await;
        tracing::warn!("second signal received; exiting immediately");
        std::process::exit(130);
    });
}

async fn wait_for_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => tracing::info!("received SIGINT"),
        () = terminate => tracing::info!("received SIGTERM"),
    }
}
