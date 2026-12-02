//! Command-line definition.
//!
//! Extension points: later phases add `preflight` (Phase 1), `join`
//! (Phase 2), `admin reset` (Phase 1) and `restore` (Phase 7) as new
//! [`Command`] variants with a module each under `commands/`.

use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::host::{DEFAULT_LOG_FILE, DEFAULT_STATE_DIR};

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
    Install(InstallArgs),
    /// Remove Kubeify's containers and networks (asks separately before
    /// deleting data).
    Uninstall(UninstallArgs),
    /// Show the state of the Kubeify containers on this server.
    Status(StatusArgs),
    /// Print version and build information.
    Version,
}

/// `kubeify install`.
#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Answer yes to confirmations (never deletes data).
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Print the plan and exit without changing anything.
    #[arg(long)]
    pub dry_run: bool,

    /// HTTPS port for the dashboard (bootstrap entrypoint).
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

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

    /// Private IPv4 subnet (CIDR, /16 to /28) for the internal Docker
    /// network [default: the existing network's, else 10.213.37.0/24].
    /// Change it only if the default clashes with a network on this host.
    #[arg(long, value_name = "CIDR")]
    pub internal_subnet: Option<String>,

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
    /// `/etc/kubeify` (secrets, certificates). Cannot be undone.
    #[arg(long)]
    pub purge: bool,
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
        assert_eq!(a.port, Some(9443));
        assert_eq!(a.sans, vec!["10.0.0.5"]);
        assert_eq!(a.internal_subnet.as_deref(), Some("10.50.0.0/24"));
    }

    #[test]
    fn unknown_future_commands_are_rejected() {
        assert!(Cli::try_parse_from(["kubeify", "join", "--token", "x"]).is_err());
    }
}
