//! Command-line definition.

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
    /// Kubeify self-backups on the control-plane host (root): take one now,
    /// list them, export the offline recovery key.
    Backup(BackupArgs),
    /// Disaster recovery (root): rebuild the control plane on this machine
    /// from a Kubeify self-backup (needs the recovery key).
    Restore(Box<RestoreArgs>),
    /// Update Kubeify on this control-plane host to a newer signed release
    /// (root): expand migrations while the current release serves, a
    /// readiness-gated swap, automatic rollback on failure, then contract
    /// migrations. `--check` only shows the plan.
    Update(Box<UpdateArgs>),
    /// Return this control-plane host to the recorded previous release
    /// (root), while the current release's contract migrations have not
    /// run.
    Rollback(RollbackArgs),
    /// Internal: a stage of `kubeify update`, run by the new release's CLI.
    #[command(name = "update-stage", hide = true)]
    UpdateStage(UpdateStageArgs),
    /// Build a local directory on Kubeify's build servers (like `docker
    /// build`), optionally deploying the image (`--deploy`). Needs
    /// `kubeify login` or KUBEIFY_URL + KUBEIFY_TOKEN.
    Build(Box<BuildArgs>),
    /// Sign in to a Kubeify control plane with an API token (stored in
    /// ~/.config/kubeify/config.json, readable only by you).
    Login(LoginArgs),
    /// Forget the stored control plane and token.
    Logout(LogoutArgs),
    /// Show which control plane and account the CLI uses.
    Whoami(RemoteArgs),
}

/// Where the remote commands connect (n88).
#[derive(Debug, Args, Default, Clone)]
pub struct RemoteArgs {
    /// Control plane URL [env: KUBEIFY_URL; default: the stored login].
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,
    /// Trust this CA certificate (PEM) instead of the public roots, for an
    /// install with a private CA [env: KUBEIFY_CA_FILE].
    #[arg(long, value_name = "FILE")]
    pub ca_file: Option<PathBuf>,
}

/// `kubeify login`.
#[derive(Debug, Args, Default)]
pub struct LoginArgs {
    /// Control plane URL (https://...).
    #[arg(value_name = "URL")]
    pub url: Option<String>,
    /// Read the API token from standard input instead of asking.
    #[arg(long)]
    pub token_stdin: bool,
    /// Trust this CA certificate (PEM) instead of the public roots
    /// (stored with the login).
    #[arg(long, value_name = "FILE")]
    pub ca_file: Option<PathBuf>,
}

/// `kubeify logout`.
#[derive(Debug, Args, Default)]
pub struct LogoutArgs {}

/// `kubeify build`.
#[derive(Debug, Args, Default)]
pub struct BuildArgs {
    /// The build context directory.
    #[arg(value_name = "PATH", default_value = ".")]
    pub path: PathBuf,
    /// The resource to build for: its ID, or its name (`name`,
    /// `environment/name` or `project/environment/name`) [env:
    /// KUBEIFY_RESOURCE].
    #[arg(long, short = 'r', value_name = "ID|NAME", env = "KUBEIFY_RESOURCE")]
    pub resource: Option<String>,
    /// Deploy the built image as a new release of the resource.
    #[arg(long)]
    pub deploy: bool,
    /// The Dockerfile (relative to the current directory, inside PATH)
    /// [default: PATH/Dockerfile].
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Target stage.
    #[arg(long, value_name = "STAGE")]
    pub target: Option<String>,
    /// A build argument (repeatable); `--build-arg NAME` takes the value of
    /// the variable NAME.
    #[arg(long = "build-arg", value_name = "NAME=VALUE")]
    pub build_args: Vec<String>,
    /// A BuildKit secret for this build (repeatable):
    /// `id=NAME,src=FILE` or `id=NAME,env=VARIABLE` (`id=NAME` alone reads
    /// the variable NAME). Sent encrypted, masked in logs, never stored
    /// with the release.
    #[arg(long, value_name = "id=NAME,src=FILE|env=VAR")]
    pub secret: Vec<String>,
    /// Target platforms instead of the resource's (repeatable or
    /// comma-separated), e.g. linux/amd64,linux/arm64.
    #[arg(long, value_name = "PLATFORM", value_delimiter = ',')]
    pub platform: Vec<String>,
    /// Do not use cached layers (base images are resolved again too).
    #[arg(long)]
    pub no_cache: bool,
    /// Print the result as JSON on stdout (build logs go to stderr).
    #[arg(long)]
    pub json: bool,
    /// Do not stream the build log.
    #[arg(long, short = 'q')]
    pub quiet: bool,
    /// With --deploy: deploy despite an active freeze window (needs
    /// deploy:override_freeze and --reason).
    #[arg(long, requires = "reason")]
    pub override_freeze: bool,
    /// Why (recorded in the audit log; required with --override-freeze).
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,
    /// Where to connect.
    #[command(flatten)]
    pub remote: RemoteArgs,
}

fn parse_channel(s: &str) -> Result<kubeify_release::Channel, String> {
    kubeify_release::Channel::parse(s).ok_or_else(|| "expected stable or beta".to_owned())
}

/// `kubeify update`.
#[derive(Debug, Args, Default)]
// `--version` names the target release here (`kubeify version` and
// `kubeify --version` print this binary's own).
#[command(disable_version_flag = true)]
pub struct UpdateArgs {
    /// Show the plan (versions, image digests, migrations) and exit.
    #[arg(long)]
    pub check: bool,
    /// Update to this version [default: the newest on the channel].
    #[arg(long, value_name = "VERSION")]
    pub version: Option<semver::Version>,
    /// Release channel to follow when no version is given [default: stable].
    #[arg(long, value_parser = parse_channel, value_name = "stable|beta")]
    pub channel: Option<kubeify_release::Channel>,
    /// Do not ask for confirmation.
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Base URL of the release files [default: the install's].
    #[arg(long, value_name = "URL")]
    pub download_url: Option<String>,
    /// Development builds only: trust this minisign public key [default:
    /// the one `install --dev-trust-key` stored].
    #[arg(long, value_name = "FILE")]
    pub dev_trust_key: Option<std::path::PathBuf>,
    /// Use the signed manifest (`manifest.json` + `.minisig`) in this
    /// directory instead of downloading it (air-gapped installs).
    #[arg(long, value_name = "DIR")]
    pub manifest_dir: Option<std::path::PathBuf>,
    /// Leave the contract migrations to the control plane (it runs them
    /// once every control-plane instance is on the new release).
    #[arg(long)]
    pub no_contract: bool,
    /// Update even when the self-backup policy (Settings → Updates)
    /// requires a more recent self-backup.
    #[arg(long)]
    pub skip_backup_check: bool,
    /// Replace this host although the control plane refuses (an update run
    /// is in progress, another `kubeify update` holds the replacement
    /// lease, or no other healthy control-plane instance would keep
    /// serving). Needs --reason; recorded in the audit log.
    #[arg(long, requires = "reason")]
    pub force: bool,
    /// Why --force is needed (audited).
    #[arg(long, value_name = "TEXT", requires = "force")]
    pub reason: Option<String>,
    /// Internal: the control plane's run ID.
    #[arg(long, hide = true)]
    pub run_id: Option<String>,
    /// Internal: keep a JSON status file for the agent.
    #[arg(long, hide = true)]
    pub status_file: Option<std::path::PathBuf>,
}

/// `kubeify rollback`.
#[derive(Debug, Args, Default)]
pub struct RollbackArgs {
    /// Do not ask for confirmation.
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Roll back although the control plane cannot be asked whether the
    /// contract migrations already ran (Docker or the server is down). Only
    /// when you know they did not: after them the previous release cannot
    /// use the database.
    ///
    /// With --reason, also roll back while an update run is active or
    /// another host holds the control-plane replacement lease, or when the
    /// control plane cannot be asked (audited when it can).
    #[arg(long)]
    pub force: bool,
    /// Why --force is needed (recorded in the audit log).
    #[arg(long, value_name = "TEXT", requires = "force")]
    pub reason: Option<String>,
    /// Internal: the control plane's run ID.
    #[arg(long, hide = true)]
    pub run_id: Option<String>,
    /// Internal: keep a JSON status file for the agent.
    #[arg(long, hide = true)]
    pub status_file: Option<std::path::PathBuf>,
}

/// Stages of `kubeify update` run by the new release's CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateStage {
    /// Pull the release's images and apply its expand migrations.
    Expand,
    /// Record that the control plane ran `--version`'s contract
    /// migrations (run by the agent after a dashboard update).
    ContractApplied,
}

/// `kubeify update-stage`.
#[derive(Debug, Args)]
#[command(disable_version_flag = true)]
pub struct UpdateStageArgs {
    /// Stage.
    #[arg(value_enum)]
    pub stage: UpdateStage,
    /// Directory with the verified release manifest.
    #[arg(long)]
    pub manifest_dir: Option<std::path::PathBuf>,
    /// Development trust key.
    #[arg(long)]
    pub dev_trust_key: Option<std::path::PathBuf>,
    /// Release (`contract-applied`).
    #[arg(long, value_name = "VERSION")]
    pub version: Option<String>,
}

/// `kubeify backup`.
#[derive(Debug, Args)]
pub struct BackupArgs {
    /// Backup command.
    #[command(subcommand)]
    pub command: BackupCommand,
}

/// `kubeify backup <command>`.
#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Take a self-backup now (database, sealed master key, install
    /// settings) to the configured destinations, and wait for it.
    Create {
        /// Do not wait for the result.
        #[arg(long)]
        no_wait: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Recent self-backups.
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// The offline recovery key that decrypts self-backups on a new
    /// machine.
    #[command(subcommand, name = "recovery-key")]
    RecoveryKey(RecoveryKeyCommand),
}

/// `kubeify backup recovery-key <command>`.
#[derive(Debug, Subcommand)]
pub enum RecoveryKeyCommand {
    /// Generate the recovery key, register its public half with Kubeify
    /// and show (or write) the private key ONCE. Kubeify never stores the
    /// private key: keep it offline (password manager, printed copy in a
    /// safe). Without it a self-backup cannot be restored.
    Export {
        /// Write the private key to this file (mode 0600, must not exist)
        /// instead of printing it.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Replace an existing recovery key. Backups taken before keep
        /// needing the old key.
        #[arg(long)]
        rotate: bool,
        /// Do not ask for confirmation.
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

/// `kubeify restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Where the self-backups are: `/path` or `file:///path` (a directory
    /// on this machine), `s3://bucket[/prefix]`, or
    /// `sftp://user@host[:port]/path`.
    #[arg(
        long,
        value_name = "DESTINATION",
        required_unless_present = "from_config"
    )]
    pub from: Option<String>,
    /// A destination configuration (JSON, as Kubeify stores it) instead of
    /// --from.
    #[arg(long, value_name = "FILE", conflicts_with = "from")]
    pub from_config: Option<PathBuf>,
    /// Restore this backup (ID) instead of the newest.
    #[arg(long, value_name = "ID")]
    pub backup: Option<uuid::Uuid>,
    /// Only list the self-backups on the destination.
    #[arg(long)]
    pub list: bool,
    /// The recovery key (`KUBEIFY-RECOVERY-1-…`) from this file. Without
    /// it the key is read from KUBEIFY_RECOVERY_KEY or asked for.
    #[arg(long, value_name = "FILE")]
    pub recovery_key_file: Option<PathBuf>,
    /// Restore over an existing installation on this machine (deletes its
    /// database, containers and secrets; asks to type its host name). With
    /// --reason, also while its control plane runs an update or another
    /// host holds the control-plane replacement lease.
    #[arg(long)]
    pub force: bool,
    /// Why a restore over a running update is needed (with --force).
    #[arg(long, value_name = "TEXT", requires = "force")]
    pub reason: Option<String>,
    /// With --force: the existing installation's host name, typed in
    /// advance (non-interactive).
    #[arg(long, value_name = "HOST", requires = "force")]
    pub confirm: Option<String>,
    /// Answer yes to confirmations (not to --force's typed one).
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// S3: endpoint URL [default: AWS for --s3-region].
    #[arg(long, value_name = "URL")]
    pub s3_endpoint: Option<String>,
    /// S3: region [default: us-east-1].
    #[arg(long, value_name = "REGION")]
    pub s3_region: Option<String>,
    /// S3: path-style requests (MinIO and most self-hosted stores).
    #[arg(long)]
    pub s3_path_style: bool,
    /// SFTP: the server's pinned host key (`ssh-ed25519 AAAA…`).
    #[arg(long, value_name = "KEY")]
    pub sftp_host_key: Option<String>,
    /// SFTP: private key file (else KUBEIFY_SFTP_PASSWORD).
    #[arg(long, value_name = "FILE")]
    pub sftp_key_file: Option<PathBuf>,
    /// Allow destinations on private or loopback addresses (a backup
    /// server on your own network).
    #[arg(long)]
    pub allow_private_endpoints: bool,

    /// Host name or IP for the new dashboard URL [default: this machine's
    /// primary IP when the backup's host was an address, else the same
    /// name].
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,
    /// Dashboard port [default: the backup's].
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,
    /// The external database to restore into, when the backup came from
    /// an install with an external database (a file holding the URL).
    #[arg(long, value_name = "FILE")]
    pub database_url_file: Option<PathBuf>,
    /// Host firewall: `ask` or `skip` (as for `install`).
    #[arg(long, value_enum, default_value_t = FirewallMode::Ask, value_name = "MODE")]
    pub firewall: FirewallMode,
    /// Pull images through this registry mirror [default: the backup's].
    #[arg(long, value_name = "HOST", env = "KUBEIFY_REGISTRY")]
    pub registry: Option<String>,
    /// Base URL of the release files [default: the backup's].
    #[arg(long, value_name = "URL", env = "KUBEIFY_DOWNLOAD_URL")]
    pub download_url: Option<String>,
    /// Development builds only: trust this minisign public key for a test
    /// mirror.
    #[arg(long, value_name = "FILE", env = "KUBEIFY_DEV_TRUST_KEY")]
    pub dev_trust_key: Option<PathBuf>,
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
    /// (`postgres://user:password@host:port/db?sslmode=verify-full&sslrootcert=/ca.pem`). Prefer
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

    /// Accept an external database URL on a public network whose sslmode
    /// may fall back to plaintext (`disable`, `allow`, `prefer` or none).
    /// Remembered for later runs. Use `sslmode=verify-full` with
    /// `sslrootcert` instead.
    #[arg(long, env = "KUBEIFY_DATABASE_ALLOW_INSECURE_TLS")]
    pub database_allow_insecure_tls: bool,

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
    /// Whether other organizations' apps or builds may run on this server.
    /// `--shared` turns off the dashboard's host shell and privileged
    /// workloads (privileged containers, host paths, the host network) in
    /// the agent's `agent.toml`; `--shared=false` keeps them (one org, or
    /// a server you will dedicate). Without it `kubeify join` asks; with
    /// no terminal, or `--yes`, the choice made for the join token in the
    /// dashboard applies (none recorded: not shared), and the result is
    /// printed. The dashboard's join command always passes it.
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true,
          default_missing_value = "true")]
    pub shared: Option<bool>,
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
// `--version` names a release here, as for `install.sh` and `kubeify
// update` (`kubeify version` and `kubeify --version` print this binary's
// own): a plain clap version flag would print the CLI's version and exit 0,
// which reads like a successful install of another release.
#[derive(Debug, Args)]
#[command(disable_version_flag = true)]
pub struct InstallArgs {
    /// Answer yes to confirmations (never deletes data).
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// The release to install. This CLI installs its own release only:
    /// another one is refused (download it with `install.sh --version`, or
    /// `kubeify update --version` on an installed host).
    #[arg(long, value_name = "VERSION")]
    pub version: Option<semver::Version>,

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

    /// Public URL of the dashboard (`server.public_base_url`), e.g.
    /// `https://cloud.example.com` once a panel domain serves the dashboard
    /// on 443: new GitHub Apps' webhook and callback URLs, the dashboard
    /// origin (CSRF), passkeys (its host is the relying party ID) and
    /// links when no panel domain is set. `https://` with a host and
    /// optional port only. Remembered across repairs, upgrades and
    /// restores; an empty value returns to the default
    /// [default: the dashboard URL, https://<host>:<port>].
    #[arg(long, value_name = "URL")]
    pub public_url: Option<String>,

    /// Let `--public-url` (or `--host`) move the public URL to another host
    /// name. Passkeys are bound to that host (the relying party ID):
    /// passkeys registered under the old one stop working.
    #[arg(long)]
    pub allow_passkey_domain_change: bool,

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
    /// open) or `skip` (you manage the firewall yourself; removes a
    /// firewall Kubeify applied earlier). Remembered: later runs, upgrades
    /// and `kubeify update` keep the choice until you pass the other one
    /// [default: the remembered choice, else ask].
    #[arg(long, value_enum, value_name = "MODE")]
    pub firewall: Option<FirewallMode>,
    /// Same as `--firewall=skip`.
    #[arg(long, hide = true)]
    pub no_firewall: bool,

    /// UDP port of the built-in WireGuard mesh on every server [default:
    /// 51820]. Fixed after the first install.
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub mesh_port: Option<u16>,

    /// Background job class size for the control plane,
    /// `<class>=<slots>[/<per-key cap>]` (e.g. `workload=8/3`; `/0` removes
    /// the cap; repeatable). Passed to `kubeify-server` as `jobs.classes`.
    /// Given at all, the list replaces the recorded one; `default` alone
    /// clears it (built-in sizes). Kept across repairs and upgrades.
    #[arg(long = "jobs-class", value_name = "CLASS=SLOTS[/CAP]")]
    pub jobs_classes: Vec<String>,

    /// Move a job kind to another class, `<kind>=<class>` (e.g.
    /// `cron.run=maintenance`; repeatable). Passed as `jobs.class_kinds`;
    /// replaces the recorded list, `default` alone clears it.
    #[arg(long = "jobs-class-kind", value_name = "KIND=CLASS")]
    pub jobs_class_kinds: Vec<String>,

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

    /// Where the secrets master key lives.
    #[command(flatten)]
    pub kms: KmsArgs,
}

/// `--master-key-provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MasterKeyProviderArg {
    /// A key file on this host (`/etc/kubeify/secrets/master-key`).
    File,
    /// Wrapped by a HashiCorp Vault / OpenBao Transit key; no key file.
    VaultTransit,
}

/// The secrets master key provider and its Vault settings. Remembered:
/// a repair without these flags keeps them.
#[derive(Debug, Clone, Default, Args)]
pub struct KmsArgs {
    /// Secrets master key provider: `file` (a key file on this host) or
    /// `vault-transit` (wrapped by a Vault/OpenBao Transit key, unwrapped
    /// by the server at start-up; no key file). Switching an existing
    /// installation migrates the key while the server runs; nothing is
    /// re-encrypted [default: the previous provider, else file].
    #[arg(long, value_enum, value_name = "PROVIDER")]
    pub master_key_provider: Option<MasterKeyProviderArg>,

    /// `vault-transit`: Vault/OpenBao address (`https://vault:8200`).
    #[arg(long, value_name = "URL")]
    pub vault_addr: Option<String>,

    /// `vault-transit`: Transit key name (the policy needs `update` on
    /// `<mount>/encrypt/<key>`, `decrypt/<key>` and `rewrap/<key>`).
    #[arg(long, value_name = "NAME")]
    pub vault_transit_key: Option<String>,

    /// `vault-transit`: Transit mount path [default: transit].
    #[arg(long, value_name = "PATH")]
    pub vault_transit_mount: Option<String>,

    /// `vault-transit`: namespace (Vault Enterprise / OpenBao); empty
    /// clears it.
    #[arg(long, value_name = "NS")]
    pub vault_namespace: Option<String>,

    /// `vault-transit`: file holding a Vault token for the server.
    #[arg(long, value_name = "FILE")]
    pub vault_token_file: Option<PathBuf>,

    /// `vault-transit`: file holding an AppRole role ID (with
    /// `--vault-approle-secret-id-file`, instead of a token).
    #[arg(long, value_name = "FILE", requires = "vault_approle_secret_id_file")]
    pub vault_approle_role_id_file: Option<PathBuf>,

    /// `vault-transit`: file holding the AppRole secret ID.
    #[arg(long, value_name = "FILE", requires = "vault_approle_role_id_file")]
    pub vault_approle_secret_id_file: Option<PathBuf>,

    /// `vault-transit`: PEM bundle of the CA that signed Vault's
    /// certificate (a private CA).
    #[arg(long, value_name = "FILE")]
    pub vault_ca_file: Option<PathBuf>,

    /// `vault-transit`: accept a plain `http://` `--vault-addr`.
    /// Development only (a local OpenBao dev server): the Vault token and
    /// the unwrapped master key then cross the network in cleartext.
    /// Remembered until the address is https again.
    #[arg(long)]
    pub vault_allow_insecure_http: bool,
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
    fn build_parses_docker_like_flags() {
        let c = Cli::try_parse_from([
            "kubeify",
            "build",
            "app",
            "-f",
            "app/docker/Dockerfile",
            "--resource",
            "shop/production/web",
            "--target",
            "prod",
            "--build-arg",
            "A=1",
            "--build-arg",
            "B",
            "--secret",
            "id=NPM,src=.npmrc",
            "--platform",
            "linux/amd64,linux/arm64",
            "--platform",
            "linux/arm/v7",
            "--no-cache",
            "--deploy",
            "--json",
            "--url",
            "https://k.example.com",
            "--ca-file",
            "ca.pem",
        ])
        .unwrap();
        let Command::Build(a) = c.command else {
            panic!("not build");
        };
        assert_eq!(a.path, PathBuf::from("app"));
        assert_eq!(a.file, Some(PathBuf::from("app/docker/Dockerfile")));
        assert_eq!(a.resource.as_deref(), Some("shop/production/web"));
        assert_eq!(a.build_args, ["A=1", "B"]);
        assert_eq!(a.secret, ["id=NPM,src=.npmrc"]);
        assert_eq!(a.platform, ["linux/amd64", "linux/arm64", "linux/arm/v7"]);
        assert!(a.no_cache && a.deploy && a.json);
        assert_eq!(a.remote.url.as_deref(), Some("https://k.example.com"));
        // Defaults: the current directory, build only.
        let c = Cli::try_parse_from(["kubeify", "build", "-r", "x"]).unwrap();
        let Command::Build(a) = c.command else {
            panic!("not build");
        };
        assert_eq!(a.path, PathBuf::from("."));
        assert!(!a.deploy);
        // --override-freeze needs --reason.
        assert!(Cli::try_parse_from(["kubeify", "build", "-r", "x", "--override-freeze"]).is_err());
        // No token flag exists: tokens never go on the command line.
        assert!(Cli::try_parse_from(["kubeify", "login", "--token", "kbt_x"]).is_err());
        let c = Cli::try_parse_from(["kubeify", "login", "https://k", "--token-stdin"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Login(LoginArgs {
                token_stdin: true,
                ..
            })
        ));
    }

    #[test]
    fn contract_applied_stage_and_rollback_force_parse() {
        let c = Cli::try_parse_from([
            "kubeify",
            "update-stage",
            "contract-applied",
            "--version",
            "1.2.3",
        ])
        .unwrap();
        match c.command {
            Command::UpdateStage(a) => {
                assert_eq!(a.stage, UpdateStage::ContractApplied);
                assert_eq!(a.version.as_deref(), Some("1.2.3"));
            }
            other => panic!("{other:?}"),
        }
        let c = Cli::try_parse_from(["kubeify", "rollback", "--force", "--yes"]).unwrap();
        match c.command {
            Command::Rollback(a) => assert!(a.force && a.yes),
            other => panic!("{other:?}"),
        }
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
            "--jobs-class",
            "workload=8/3",
            "--jobs-class=control=6",
            "--jobs-class-kind",
            "cron.run=maintenance",
        ])
        .unwrap();
        let Command::Install(a) = cli.command else {
            panic!("not install")
        };
        assert!(a.yes && !a.dry_run && a.version.is_none());
        assert_eq!(a.target.port, Some(9443));
        assert_eq!(a.sans, vec!["10.0.0.5"]);
        assert_eq!(a.internal_subnet.as_deref(), Some("10.50.0.0/24"));
        assert_eq!(a.jobs_classes, vec!["workload=8/3", "control=6"]);
        assert_eq!(a.jobs_class_kinds, vec!["cron.run=maintenance"]);
        assert_eq!(a.firewall, None, "no flag: the remembered choice (n83)");
    }

    /// n83: `--firewall` is only set when passed (`kubeify update` runs
    /// `install --yes` without it: the remembered choice applies).
    #[test]
    fn install_firewall_flag_is_explicit() {
        let parse = |extra: &[&str]| {
            let mut argv = vec!["kubeify", "install"];
            argv.extend_from_slice(extra);
            let Command::Install(a) = Cli::try_parse_from(argv).unwrap().command else {
                panic!("not install")
            };
            a
        };
        assert_eq!(parse(&[]).firewall, None);
        assert_eq!(
            parse(&["--firewall=skip"]).firewall,
            Some(FirewallMode::Skip)
        );
        assert_eq!(
            parse(&["--firewall", "ask"]).firewall,
            Some(FirewallMode::Ask)
        );
        assert!(parse(&["--no-firewall"]).no_firewall);
        assert!(Cli::try_parse_from(["kubeify", "install", "--firewall"]).is_err());
    }

    /// `kubeify install --version X` names a release (vps3 KMS rehearsal):
    /// it is parsed, not clap's "print the version and exit 0".
    #[test]
    fn install_version_names_a_release() {
        let cli = Cli::try_parse_from(["kubeify", "install", "--version", "0.2.0"]).unwrap();
        let Command::Install(a) = cli.command else {
            panic!("not install")
        };
        assert_eq!(a.version, Some("0.2.0".parse().unwrap()));
        assert!(Cli::try_parse_from(["kubeify", "install", "--version", "latest"]).is_err());
        // The binary's own version is still printed at the top level.
        let e = Cli::try_parse_from(["kubeify", "--version"]).unwrap_err();
        assert_eq!(e.kind(), clap::error::ErrorKind::DisplayVersion);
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
        assert_eq!(a.public_url, None);
        assert!(!a.allow_passkey_domain_change);
        let cli = Cli::try_parse_from([
            "kubeify",
            "install",
            "--public-url",
            "https://cloud.example.com",
            "--allow-passkey-domain-change",
        ])
        .unwrap();
        let Command::Install(a) = cli.command else {
            panic!("not install")
        };
        assert_eq!(a.public_url.as_deref(), Some("https://cloud.example.com"));
        assert!(a.allow_passkey_domain_change);
        // An empty value is passed through (it clears the remembered URL).
        let cli = Cli::try_parse_from(["kubeify", "install", "--public-url="]).unwrap();
        let Command::Install(a) = cli.command else {
            panic!("not install")
        };
        assert_eq!(a.public_url.as_deref(), Some(""));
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
        // The shared-server answer: absent (asked), `--shared`, `--shared=false`.
        let shared = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Command::Join(j) => j.shared,
            other => panic!("{other:?}"),
        };
        assert_eq!(shared(&["kubeify", "join"]), None);
        assert_eq!(shared(&["kubeify", "join", "--shared"]), Some(true));
        assert_eq!(shared(&["kubeify", "join", "--shared=false"]), Some(false));
        assert_eq!(
            shared(&["kubeify", "join", "--shared", "--server", "10.0.0.1"]),
            Some(true)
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
        let cli = Cli::try_parse_from([
            "kubeify",
            "restore",
            "--from",
            "s3://bucket/kb",
            "--s3-endpoint",
            "https://minio.example",
            "--s3-path-style",
            "--recovery-key-file",
            "/root/rk",
            "--force",
            "--confirm",
            "cp.example",
        ])
        .unwrap();
        let Command::Restore(r) = cli.command else {
            panic!("not restore")
        };
        assert_eq!(r.from.as_deref(), Some("s3://bucket/kb"));
        assert!(r.force && r.s3_path_style);
        assert!(
            Cli::try_parse_from(["kubeify", "restore", "--from", "/x", "--confirm", "h"]).is_err(),
            "--confirm needs --force"
        );
        assert!(Cli::try_parse_from(["kubeify", "restore", "--from-config", "/d.json"]).is_ok());
        assert!(
            Cli::try_parse_from(["kubeify", "backup", "recovery-key", "export", "--out", "/k"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["kubeify", "backup", "create", "--json"]).is_ok());
    }
}
