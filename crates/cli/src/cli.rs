//! Command-line definition.
//!
//! `restore` arrives in Phase 7.

use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::host::{DEFAULT_LOG_FILE, DEFAULT_STATE_DIR};
use crate::preflight::{Mesh, Mode};

/// Kubeify: install and manage a self-hosted Kubeify control plane.
#[derive(Debug, Parser)]
#[command(name = "kubeify", version, propagate_version = true)]
pub struct Cli {
    /// Show debug output on the terminal.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// State directory (testing only).
    #[arg(long, global = true, hide = true, env = "KUBEIFY_STATE_DIR", default_value = DEFAULT_STATE_DIR)]
    pub state_dir: PathBuf,

    /// Install log file (testing only).
    #[arg(long, global = true, hide = true, env = "KUBEIFY_LOG_FILE", default_value = DEFAULT_LOG_FILE)]
    pub log_file: PathBuf,

    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Install Kubeify on this server, or repair/upgrade an existing install.
    /// Runs the preflight first.
    Install(Box<InstallArgs>),
    /// Check this server (read-only) and show what `install` would need to
    /// install or change.
    Preflight(PreflightArgs),
    /// Remove Kubeify's containers and networks (asks separately before
    /// deleting data).
    Uninstall(UninstallArgs),
    /// Show the state of the Kubeify containers on this server.
    Status(StatusArgs),
    /// Print version and build information.
    Version,
    /// Add this server to a Kubeify installation: install the agent, enroll
    /// with a single-use join token (copy the command from the dashboard)
    /// and start it.
    Join(JoinArgs),
    /// Account recovery on this server (root): reset a locked-out account,
    /// list instance admins.
    Admin(AdminArgs),
}

/// Options shared by `install` and `preflight`.
#[derive(Debug, Clone, Default, Args)]
pub struct TargetArgs {
    /// Runtime mode [default: docker, or the installed mode].
    #[arg(long, value_enum, value_name = "MODE")]
    pub mode: Option<Mode>,

    /// Private network between servers [default: wireguard].
    #[arg(long, value_enum, value_name = "MESH")]
    pub mesh: Option<Mesh>,

    /// HTTPS port for the dashboard (bootstrap entrypoint) [default: 8443].
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Use an external PostgreSQL 16+ instead of the bundled one
    /// (`postgres://user:password@host:port/db?sslmode=require`). Prefer
    /// --database-url-file or KUBEIFY_DATABASE_URL: command lines are
    /// visible to other users.
    #[arg(
        long,
        value_name = "URL",
        env = "KUBEIFY_DATABASE_URL",
        hide_env_values = true
    )]
    pub database_url: Option<String>,

    /// Read the external database URL from this file.
    #[arg(long, value_name = "FILE", conflicts_with = "database_url")]
    pub database_url_file: Option<PathBuf>,

    /// Kubernetes mode: an existing cluster's kubeconfig to check.
    #[arg(long, value_name = "FILE")]
    pub kubeconfig: Option<PathBuf>,
}

/// `kubeify preflight`.
#[derive(Debug, Args)]
pub struct PreflightArgs {
    /// What to check against.
    #[command(flatten)]
    pub target: TargetArgs,

    /// Machine-readable output (the report and the install plan).
    #[arg(long)]
    pub json: bool,

    /// Install the missing prerequisites (asks before each one), then check
    /// again. Does not install Kubeify itself.
    #[arg(long)]
    pub fix: bool,

    /// With --fix: do not ask.
    #[arg(short = 'y', long, requires = "fix")]
    pub yes: bool,
}

/// `--firewall`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum FirewallMode {
    /// Show the rule set and ask.
    #[default]
    Ask,
    /// Never touch the host firewall.
    Skip,
}

/// `kubeify join`.
#[derive(Debug, Args)]
pub struct JoinArgs {
    /// Single-use join token from the dashboard (`kbj1_...`). Also read from
    /// KUBEIFY_JOIN_TOKEN.
    #[arg(
        long,
        value_name = "TOKEN",
        env = "KUBEIFY_JOIN_TOKEN",
        hide_env_values = true
    )]
    pub token: Option<String>,
    /// Join endpoint of the control plane (`host[:port]`, default port 443),
    /// overriding the address embedded in the token.
    #[arg(long, value_name = "ADDRESS")]
    pub server: Option<String>,
    /// Enroll again even if this server already has an agent identity.
    #[arg(long)]
    pub force: bool,
    /// Answer yes to confirmations (the firewall prompt). The firewall
    /// change is then confirmed automatically only when the SSH port of
    /// this session (or a consistent sshd detection) is allowed; otherwise
    /// it stays armed to revert and the command prints how to confirm.
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Host firewall: `ask` (show the rule set and ask; `--yes` accepts)
    /// or `skip` (you manage the firewall yourself; Kubeify never touches
    /// it).
    #[arg(long, value_enum, default_value_t = FirewallMode::Ask, value_name = "MODE")]
    pub firewall: FirewallMode,
    /// Same as `--firewall=skip`.
    #[arg(long, hide = true)]
    pub no_firewall: bool,
    /// Base URL of the release files (mirror of GitHub Releases, or
    /// `file:///path`).
    #[arg(long, value_name = "URL", env = "KUBEIFY_DOWNLOAD_URL")]
    pub download_url: Option<String>,
    /// Development builds only: trust this minisign public key for a test
    /// mirror. Never accepted for the official release location.
    #[arg(long, value_name = "FILE", env = "KUBEIFY_DEV_TRUST_KEY")]
    pub dev_trust_key: Option<PathBuf>,
}

/// `kubeify admin`.
#[derive(Debug, Args)]
pub struct AdminArgs {
    /// Admin command.
    #[command(subcommand)]
    pub command: AdminCommand,
}

/// `kubeify admin <command>`.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Recover a locked-out account: prints a single-use password reset
    /// link (1 hour), signs the user out everywhere, clears their sign-in
    /// lockout and re-enables the account and password sign-in if needed.
    /// Runs `kubeify-server admin reset` inside the server container.
    Reset {
        /// The account's email address.
        #[arg(long)]
        email: String,
        /// Also remove the authenticator app (TOTP) and recovery codes.
        #[arg(long = "disable-2fa")]
        disable_2fa: bool,
        /// Also remove every passkey.
        #[arg(long)]
        remove_passkeys: bool,
        /// Keep the account's existing sessions signed in.
        #[arg(long)]
        keep_sessions: bool,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the instance admins (whose account to reset).
    ListAdmins {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
}

/// `kubeify install`.
#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Answer yes to confirmations (never deletes data).
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Print the preflight and the full plan, then exit without changing
    /// anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Mode, mesh, port, database and kubeconfig (also checked by the
    /// preflight).
    #[command(flatten)]
    pub target: TargetArgs,

    /// Domain for the dashboard, stored for later: once DNS points here and
    /// the panel domain is enabled in Settings, Traefik serves it on 443 with
    /// Let's Encrypt. The bootstrap port keeps working until then.
    #[arg(long, value_name = "DOMAIN")]
    pub domain: Option<String>,

    /// Issue a new one-time setup token (replaces an unused one). Has no
    /// effect once the owner account exists.
    #[arg(long)]
    pub new_setup_token: bool,

    /// Host address the dashboard port is published on.
    #[arg(long, value_name = "ADDR")]
    pub bind: Option<IpAddr>,

    /// Host name or IP for the dashboard URL and certificate
    /// [default: this server's primary IP address].
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,

    /// Extra name or IP for the bootstrap certificate (repeatable).
    #[arg(long = "san", value_name = "NAME")]
    pub sans: Vec<String>,

    /// Host port of the agent join endpoint (Traefik TLS passthrough for
    /// `join.kubeify.internal` / `control.kubeify.internal`, D7)
    /// [default: 443]. 0 = do not publish it; servers then join through the
    /// dashboard port.
    #[arg(long, value_name = "PORT")]
    pub join_port: Option<u16>,

    /// Private IPv4 subnet (CIDR, /16 to /28) for the internal Docker
    /// network [default: the existing network's, else 10.213.37.0/24].
    /// Change it only if the default clashes with a network on this host.
    #[arg(long, value_name = "CIDR")]
    pub internal_subnet: Option<String>,

    /// Overlay network of the built-in WireGuard mesh (private IPv4, /16 to
    /// /26, must not overlap the internal network) [default:
    /// 10.213.128.0/17]. Fixed once a server has a mesh address.
    #[arg(long, value_name = "CIDR")]
    pub mesh_cidr: Option<String>,

    /// `--mesh=tailscale`: Headscale (or other Tailscale control server)
    /// URL [default: Tailscale's own].
    #[arg(long, value_name = "URL")]
    pub headscale_url: Option<String>,

    /// `--mesh=tailscale`: file holding the auth key servers join the
    /// tailnet with (stored encrypted; reusable, tagged keys recommended).
    #[arg(long, value_name = "FILE")]
    pub tailscale_auth_key_file: Option<PathBuf>,

    /// Host firewall: `ask` (show the rule set and ask; `--yes` accepts,
    /// confirming on its own only with proof that your SSH port stays
    /// open) or `skip` (you manage the firewall yourself).
    #[arg(long, value_enum, default_value_t = FirewallMode::Ask, value_name = "MODE")]
    pub firewall: FirewallMode,
    /// Same as `--firewall=skip`.
    #[arg(long, hide = true)]
    pub no_firewall: bool,

    /// UDP port of the built-in WireGuard mesh on every server [default:
    /// 51820]. Fixed after the first install.
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub mesh_port: Option<u16>,

    /// Pull images through this registry mirror (`host[:port][/path]`).
    /// Images are still pinned by digest.
    #[arg(long, value_name = "HOST", env = "KUBEIFY_REGISTRY")]
    pub registry: Option<String>,

    /// Base URL of the release files (mirror of GitHub Releases, or
    /// `file:///path`).
    #[arg(long, value_name = "URL", env = "KUBEIFY_DOWNLOAD_URL")]
    pub download_url: Option<String>,

    /// Development builds only: trust this minisign public key for a test
    /// mirror. Never accepted for the official release location.
    #[arg(long, value_name = "FILE", env = "KUBEIFY_DEV_TRUST_KEY")]
    pub dev_trust_key: Option<PathBuf>,
}

/// `kubeify uninstall`.
#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Do not ask before removing containers and networks. Data is kept
    /// unless `--purge` is also given.
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Also delete all Kubeify data: the database volume, server data and
    /// `/etc/kubeify` (secrets, certificates), and remove every
    /// Kubeify-managed workload on this server (app, database and job
    /// containers, the edge router, helpers, their networks), after listing
    /// them and asking. Workload volumes (application and database data)
    /// are kept unless you confirm separately. Cannot be undone.
    #[arg(long)]
    pub purge: bool,

    /// With `--purge`: also delete the workload volumes (application and
    /// database data) without asking. Cannot be undone.
    #[arg(long, requires = "purge")]
    pub delete_workload_volumes: bool,
}

/// `kubeify status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Machine-readable output.
    #[arg(long)]
    pub json: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn install_flags_pass_through() {
        let cli = Cli::try_parse_from([
            "kubeify",
            "install",
            "--yes",
            "--port",
            "9443",
            "--host",
            "kube.example",
            "--san",
            "10.0.0.5",
            "--registry",
            "mirror.local",
            "--internal-subnet",
            "10.50.0.0/24",
        ])
        .unwrap();
        let Command::Install(a) = cli.command else {
            panic!("not install")
        };
        assert!(a.yes && !a.dry_run);
        assert_eq!(a.target.port, Some(9443));
        assert_eq!(a.sans, vec!["10.0.0.5"]);
        assert_eq!(a.internal_subnet.as_deref(), Some("10.50.0.0/24"));
    }

    #[test]
    fn spec_flags_pass_through() {
        let cli = Cli::try_parse_from([
            "kubeify",
            "install",
            "--yes",
            "--mode=k8s",
            "--mesh=wireguard",
            "--domain=example.com",
            "--database-url",
            "postgres://u:p@db/k",
            "--dry-run",
        ])
        .unwrap();
        let Command::Install(a) = cli.command else {
            panic!("not install")
        };
        assert_eq!(a.target.mode, Some(Mode::K8s));
        assert_eq!(a.target.mesh, Some(Mesh::Wireguard));
        assert_eq!(a.domain.as_deref(), Some("example.com"));
        assert!(a.dry_run && a.yes);
        assert!(
            Cli::try_parse_from(["kubeify", "install", "--mesh=zerotier"]).is_err(),
            "only wireguard|tailscale"
        );
        assert!(
            Cli::try_parse_from([
                "kubeify",
                "preflight",
                "--database-url=postgres://x",
                "--database-url-file=/f"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["kubeify", "preflight", "--yes"]).is_err(),
            "--yes needs --fix"
        );
    }

    #[test]
    fn future_commands_parse() {
        assert!(
            Cli::try_parse_from(["kubeify", "join", "--token", "x", "--server", "10.0.0.1"])
                .is_ok()
        );
        // `admin reset` needs the account's email.
        assert!(Cli::try_parse_from(["kubeify", "admin", "reset"]).is_err());
        let cli = Cli::try_parse_from([
            "kubeify",
            "admin",
            "reset",
            "--email",
            "owner@example.com",
            "--disable-2fa",
            "--remove-passkeys",
        ])
        .unwrap();
        let Command::Admin(AdminArgs {
            command:
                AdminCommand::Reset {
                    email,
                    disable_2fa,
                    remove_passkeys,
                    keep_sessions,
                    json,
                },
        }) = cli.command
        else {
            panic!("{:?}", cli.command)
        };
        assert_eq!(email, "owner@example.com");
        assert!(disable_2fa && remove_passkeys && !keep_sessions && !json);
        assert!(Cli::try_parse_from(["kubeify", "admin", "list-admins", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["kubeify", "restore"]).is_err());
    }
}
