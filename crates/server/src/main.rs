//! `kubeify-server` binary.
//!
//! ```text
//! kubeify-server serve              # migrate, then run the control plane
//! kubeify-server migrate [--phase startup|expand|contract]  # apply migrations and exit
//! kubeify-server update status --json                      # self-update state (JSON)
//! kubeify-server update agents --from <v> --manifest <b64> --signature <b64>
//! kubeify-server openapi            # print the OpenAPI document
//! kubeify-server check-config       # validate and print the effective config (redacted)
//! kubeify-server config-reference   # print every setting as a Markdown table
//! kubeify-server healthcheck        # probe the local /readyz (container HEALTHCHECK)
//! kubeify-server admin reset --email <owner@example.com> [--disable-2fa] [--remove-passkeys]
//! kubeify-server admin list-admins  # instance admins (who to reset)
//! kubeify-server admin master-key status|rewrap|forget-kms   # JSON
//! kubeify-server admin master-key migrate --to kms|file [--out <path>]
//! kubeify-server agent issue-join-token [--control-plane] [--join-address host:port] [--json]
//! kubeify-server agent mesh-rekey --server <id> [--json]   # Tailscale: rejoin after uninstall
//! kubeify-server backup create [--wait <duration>]          # Kubeify self-backup (JSON)
//! kubeify-server backup list [--limit N]
//! kubeify-server backup set-recovery-key <kubeify-rk1-…> [--rotate]
//! kubeify-server backup record-install --settings <json>    # install settings (no secrets)
//! kubeify-server backup restore-fixup --backup <id> [--previous-host <id> --new-host <id>]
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
    Migrate {
        /// `startup` (expand migrations; everything on a fresh database),
        /// `expand` (backward-compatible migrations only) or `contract`
        /// (everything, including contract migrations: run once every
        /// control-plane instance runs this release).
        #[arg(long, value_enum, default_value_t = MigratePhase::Startup)]
        phase: MigratePhase,
    },
    /// Kubeify self-update helpers for the `kubeify` CLI (JSON on stdout).
    #[command(subcommand)]
    Update(UpdateCommand),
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
    /// Kubeify self-backups on the host (run inside the server container;
    /// `kubeify backup` and `kubeify restore` wrap it). Prints JSON.
    /// Audited as `system`.
    #[command(subcommand)]
    Backup(BackupCommand),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum MigratePhase {
    Startup,
    Expand,
    Contract,
}

#[derive(Debug, Clone, Subcommand)]
enum UpdateCommand {
    /// Self-update state: version, applied migrations, live instances,
    /// control-plane agents, self-backup policy.
    Status {
        /// Accepted for symmetry (the output is always JSON).
        #[arg(long)]
        json: bool,
    },
    /// After `kubeify update` on the host: store this release's signed
    /// manifest (verified) and roll the agents in batches.
    Agents {
        /// The release the host updated from.
        #[arg(long)]
        from: String,
        /// `manifest.json`, base64.
        #[arg(long)]
        manifest: String,
        /// `manifest.json.minisig`, base64.
        #[arg(long)]
        signature: String,
        /// Accepted for symmetry (the output is always JSON).
        #[arg(long)]
        json: bool,
    },
    /// The control-plane host replacement lease `kubeify update` takes
    /// before it replaces its host (one replacement at a time, never during
    /// an update run).
    Lease {
        /// `acquire`, `release`, or `reserve` (the new release, before it
        /// replaces one that gave no lease).
        #[arg(value_parser = ["acquire", "release", "reserve"])]
        action: String,
        /// Who takes it (`cli:<host>`).
        #[arg(long)]
        holder: String,
        /// Skip the guards (active run, another healthy instance); needs
        /// `--reason`, audited.
        #[arg(long)]
        force: bool,
        /// Why the guards are skipped.
        #[arg(long)]
        reason: Option<String>,
        /// Accepted for symmetry (the output is always JSON).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Subcommand)]
enum BackupCommand {
    /// Queue a self-backup now (and wait for it with `--wait`).
    Create {
        /// Wait up to this long for the result (e.g. `30m`).
        #[arg(long, value_parser = config::parse_duration)]
        wait: Option<Duration>,
    },
    /// Recent self-backups, newest first.
    List {
        /// How many.
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// Store the recovery key's public half (`kubeify-rk1-…`).
    SetRecoveryKey {
        /// The public key.
        public_key: String,
        /// Replace an existing key.
        #[arg(long)]
        rotate: bool,
    },
    /// Record this host's install settings (JSON; no secrets).
    RecordInstall {
        /// The settings (`kubeify install` passes them).
        #[arg(long)]
        settings: String,
    },
    /// After `kubeify restore`: bookkeeping in the restored database, and
    /// the new control-plane host takes over the lost one.
    RestoreFixup {
        /// The backup the database came from.
        #[arg(long)]
        backup: uuid::Uuid,
        /// Server ID of the lost control-plane host.
        #[arg(long, requires = "new_host")]
        previous_host: Option<uuid::Uuid>,
        /// Server ID of this host's (newly enrolled) agent.
        #[arg(long, requires = "previous_host")]
        new_host: Option<uuid::Uuid>,
    },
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
    /// The secrets master key and its external KMS (Vault/OpenBao
    /// Transit). Prints JSON. Audited as `system`.
    #[command(subcommand)]
    MasterKey(MasterKeyCommand),
    /// For a database cloned from another installation (a staging copy of
    /// production): give this installation a new Cloudflare marker and
    /// forget every Cloudflare object ID it stored, so it never changes
    /// or deletes the original's records, rules, certificates or customer
    /// domains. Not for a restore of the same installation. Prints JSON.
    /// Audited as `system`.
    ResetCloudflareOwnership {
        /// Confirm (required).
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Subcommand)]
enum MasterKeyCommand {
    /// Provider, master key ID and the stored Transit wrapping (does not
    /// contact Vault).
    Status,
    /// Move the master key between a key file and Vault Transit. The key
    /// itself never changes, so no secret is re-encrypted.
    ///
    /// `--to kms` (provider `file`/`env` with `secrets.vault_transit.*`
    /// set): wraps the key and stores the wrapping; then set
    /// `secrets.master_key_provider = vault_transit`, delete the key file
    /// and restart every instance.
    ///
    /// `--to file` (provider `vault_transit`): unwraps the key and writes
    /// it to `--out` (created, mode 0400) or prints it as `master_key`;
    /// then configure the key file, restart every instance and run
    /// `forget-kms`.
    Migrate {
        /// `kms` or `file`.
        #[arg(long, value_parser = ["kms", "file"])]
        to: String,
        /// `--to file`: write the key file here instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Re-wrap the stored master key with the Transit key's latest version
    /// (after rotating it in Vault).
    Rewrap,
    /// Delete the stored Transit wrapping after migrating back to a key
    /// file (refused while the provider is `vault_transit`).
    ForgetKms,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match &cli.command {
        Command::Openapi => return out(&api::spec_json()),
        Command::ConfigReference => return out(&config::reference_markdown()),
        Command::Healthcheck { timeout } => return health(cli.config.as_deref(), *timeout),
        Command::Serve
        | Command::Migrate { .. }
        | Command::Update(_)
        | Command::CheckConfig
        | Command::Admin(_)
        | Command::Agent(_)
        | Command::Backup(_) => {}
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
        Command::Admin(_) | Command::Agent(_) | Command::Backup(_) | Command::Update(_) => {
            telemetry::LogTarget::Stderr
        }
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
    // Only `serve` listens: one-shot commands do not repeat the
    // public-bind warnings (they bind nothing).
    let listens = matches!(cli.command, Command::Serve);
    for w in loaded
        .warnings
        .iter()
        .chain(id_warning.iter())
        .filter(|w| listens || !config::is_listen_warning(w))
    {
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
            Command::Migrate { phase } => migrate(&loaded.config, phase).await,
            Command::Update(cmd) => update(&loaded.config, cmd).await,
            Command::Admin(cmd) => admin(&loaded.config, cmd).await,
            Command::Agent(cmd) => agent(&loaded.config, cmd).await,
            Command::Backup(cmd) => backup(&loaded.config, cmd).await,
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

async fn migrate(config: &Config, phase: MigratePhase) -> ExitCode {
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:migrate").await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "migration failed");
            return ExitCode::FAILURE;
        }
    };
    let result = match phase {
        MigratePhase::Startup => server::migrate(&pool, &config.database).await,
        MigratePhase::Expand => {
            server::migrate_scoped(&pool, &config.database, kubeify_db::MigrationScope::Expand)
                .await
        }
        MigratePhase::Contract => {
            server::migrate_scoped(&pool, &config.database, kubeify_db::MigrationScope::All).await
        }
    };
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
        AdminCommand::MasterKey(cmd) => master_key_cmd(&pool, config, cmd).await,
        AdminCommand::ResetCloudflareOwnership { yes } => {
            if yes {
                match kubeify_server::cloudflare::dns::reset_ownership(&pool).await {
                    Ok(Some(r)) => out(&format!(
                        "{}\n",
                        kubeify_server::cloudflare::dns::ownership_reset_json(&r)
                    )),
                    Ok(None) => {
                        eprintln!(
                            "kubeify-server admin reset-cloudflare-ownership: a Cloudflare pass or a customer domain operation is talking to Cloudflare; nothing changed, try again in {} seconds",
                            kubeify_db::cloudflare_dns::OPERATION_LEASE_SECS
                        );
                        ExitCode::FAILURE
                    }
                    Err(e) => {
                        eprintln!(
                            "kubeify-server admin reset-cloudflare-ownership: {}",
                            e.public_message()
                        );
                        ExitCode::FAILURE
                    }
                }
            } else {
                eprintln!(
                    "kubeify-server admin reset-cloudflare-ownership: this forgets every Cloudflare object Kubeify created (only for a database cloned from another installation); add --yes"
                );
                ExitCode::FAILURE
            }
        }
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

/// `admin master-key ...`: one JSON document on stdout.
async fn master_key_cmd(
    pool: &kubeify_db::PgPool,
    config: &Config,
    cmd: MasterKeyCommand,
) -> ExitCode {
    use kubeify_server::kms;
    let secrets = &config.secrets;
    let json = |v: &dyn erased::Json| v.to_value();
    let e2s = |e: kubeify_server::secrets::CryptoError| e.to_string();
    let result: Result<serde_json::Value, String> = match cmd {
        MasterKeyCommand::Status => kms::status(pool, secrets)
            .await
            .map(|s| json(&s))
            .map_err(e2s),
        MasterKeyCommand::Rewrap => kms::rewrap(pool, secrets)
            .await
            .map(|s| json(&s))
            .map_err(e2s),
        MasterKeyCommand::ForgetKms => kms::forget_kms(pool, secrets)
            .await
            .map(|s| json(&s))
            .map_err(e2s),
        MasterKeyCommand::Migrate { to, out } if to == "kms" => match out {
            Some(_) => Err("--out is only for --to file".to_owned()),
            None => kms::migrate_to_kms(pool, secrets)
                .await
                .map(|s| json(&s))
                .map_err(e2s),
        },
        MasterKeyCommand::Migrate { out, .. } => match kms::migrate_to_file(pool, secrets).await {
            Err(e) => Err(e.to_string()),
            Ok((m, key)) => {
                let mut v = json(&m);
                match out {
                    Some(path) => write_key_file(&path, key.expose()).map(|()| {
                        v["out"] = serde_json::Value::String(path.display().to_string());
                        v
                    }),
                    None => {
                        eprintln!(
                            "kubeify-server admin master-key: the output contains the master key; \
                             store it as the key file (mode 0400) and do not log it"
                        );
                        v["master_key"] = serde_json::Value::String(key.expose().trim().to_owned());
                        Ok(v)
                    }
                }
            }
        },
    };
    match result {
        Ok(v) => out(&format!("{v}\n")),
        Err(e) => {
            eprintln!("kubeify-server admin master-key: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Creates a key file (never overwrites; 0400 on Unix).
fn write_key_file(path: &std::path::Path, body: &str) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o400);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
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
        let keyring = kubeify_server::secrets::Keyring::load(pool.clone(), &config.secrets)
            .await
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
            purpose: kubeify_core::deploy::build::ServerPurpose::Apps,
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

/// `backup ...`: self-backup helpers for the `kubeify` CLI. One JSON
/// document on stdout; errors on stderr with exit code 1.
async fn backup(config: &Config, cmd: BackupCommand) -> ExitCode {
    use kubeify_server::selfbackup::admin;
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:backup").await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kubeify-server backup: cannot connect to the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result: Result<serde_json::Value, kubeify_core::Error> = async {
        let to_json = |v: &dyn erased::Json| v.to_value();
        match cmd {
            BackupCommand::Create { wait } => admin::create(&pool, wait).await.map(|r| to_json(&r)),
            BackupCommand::List { limit } => admin::list(&pool, limit.clamp(1, 500))
                .await
                .map(|r| to_json(&r)),
            BackupCommand::SetRecoveryKey { public_key, rotate } => {
                admin::set_recovery_key(&pool, config, &public_key, rotate)
                    .await
                    .map(|r| to_json(&r))
            }
            BackupCommand::RecordInstall { settings } => admin::record_install(&pool, &settings)
                .await
                .map(|()| serde_json::json!({"recorded": true})),
            BackupCommand::RestoreFixup {
                backup,
                previous_host,
                new_host,
            } => {
                let hosts = previous_host.zip(new_host).map(|(o, n)| {
                    (
                        kubeify_core::ServerId::from_uuid(o),
                        kubeify_core::ServerId::from_uuid(n),
                    )
                });
                admin::restore_fixup(&pool, config, backup, hosts)
                    .await
                    .map(|r| to_json(&r))
            }
        }
    }
    .await;
    pool.close().await;
    match result {
        Ok(v) => out(&format!("{v}\n")),
        Err(e) => {
            eprintln!("kubeify-server backup: {}", e.public_message());
            if e.code() == kubeify_core::ErrorCode::Internal {
                tracing::error!(error = %e, "backup command failed");
            }
            ExitCode::FAILURE
        }
    }
}

/// `update ...`: self-update helpers for the `kubeify` CLI. One JSON
/// document on stdout; errors on stderr with exit code 1.
async fn update(config: &Config, cmd: UpdateCommand) -> ExitCode {
    use kubeify_server::selfupdate::admin;
    let pool = match server::connect_with_retry(&config.database, "kubeify-server:update").await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kubeify-server update: cannot connect to the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result: Result<serde_json::Value, kubeify_core::Error> = match cmd {
        UpdateCommand::Status { .. } => admin::status(&pool)
            .await
            .map(|s| serde_json::to_value(s).unwrap_or(serde_json::Value::Null)),
        UpdateCommand::Agents {
            from,
            manifest,
            signature,
            ..
        } => admin::record_cli_update(&pool, config, &from, &manifest, &signature).await,
        UpdateCommand::Lease {
            action,
            holder,
            force,
            reason,
            ..
        } => {
            if action == "release" {
                admin::release_lease(&pool, &holder).await
            } else if action == "reserve" {
                admin::reserve_lease(&pool, &holder).await
            } else {
                admin::acquire_lease(&pool, &holder, force, reason.as_deref()).await
            }
        }
    };
    pool.close().await;
    match result {
        Ok(v) => out(&format!("{v}\n")),
        Err(e) => {
            eprintln!("kubeify-server update: {}", e.public_message());
            ExitCode::FAILURE
        }
    }
}

/// Serializes the different result types of [`backup`] alike.
mod erased {
    /// A serializable value.
    pub(super) trait Json {
        fn to_value(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Json for T {
        fn to_value(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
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
