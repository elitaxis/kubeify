//! Layered server configuration.
//!
//! Precedence (later wins): built-in defaults → TOML file → `KUBEIFY_*`
//! environment variables. The file is `/etc/kubeify/server.toml` unless
//! `--config` / `KUBEIFY_CONFIG` names another one (which must then exist).
//!
//! Every setting has a dotted key (`database.max_connections`) used in the
//! TOML file and an environment variable derived from it
//! (`KUBEIFY_DATABASE_MAX_CONNECTIONS`). [`KEYS`] is the single list of
//! supported settings; `kubeify-server config-reference` prints it.
//!
//! Loading validates everything and reports **all** problems at once.
//! Secrets (database URL/password) can be given inline or by file reference
//! (`*_file`), are never echoed in errors, and are redacted in `Debug`.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use kubeify_core::InstanceId;

/// Default configuration file location.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/kubeify/server.toml";
/// Prefix of every configuration environment variable.
pub const ENV_PREFIX: &str = "KUBEIFY_";
/// Environment variable naming the configuration file.
pub const CONFIG_PATH_ENV: &str = "KUBEIFY_CONFIG";

/// `KUBEIFY_*` variables that are not settings (never warned about).
const NON_SETTING_ENV: &[&str] = &[CONFIG_PATH_ENV, "KUBEIFY_GIT_COMMIT", "KUBEIFY_BUILD_DATE"];
const NON_SETTING_ENV_PREFIXES: &[&str] = &["KUBEIFY_TEST_", "KUBEIFY_CLI_", "KUBEIFY_AGENT_"];

/// Value kind of a setting (drives parsing and documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Free-form string.
    Str,
    /// Secret string: never printed.
    Secret,
    /// File path.
    Path,
    /// `true`/`false` (env also accepts `1`/`0`/`yes`/`no`/`on`/`off`).
    Bool,
    /// Non-negative integer.
    Int,
    /// Duration: `500ms`, `30s`, `5m`, `2h`, `7d`, or a bare number of seconds.
    Duration,
    /// `ip:port`.
    Addr,
    /// List of strings (TOML array; env: comma-separated).
    List,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Str => "string",
            Self::Secret => "secret",
            Self::Path => "path",
            Self::Bool => "bool",
            Self::Int => "integer",
            Self::Duration => "duration",
            Self::Addr => "ip:port",
            Self::List => "list",
        }
    }
}

/// One supported setting.
#[derive(Debug, Clone, Copy)]
pub struct Key {
    /// Dotted TOML key.
    pub name: &'static str,
    /// Value kind.
    pub kind: Kind,
    /// Default, as documentation.
    pub default: &'static str,
    /// One-line description.
    pub help: &'static str,
}

impl Key {
    /// The environment variable for this key.
    #[must_use]
    pub fn env_name(&self) -> String {
        env_name(self.name)
    }
}

fn env_name(key: &str) -> String {
    format!("{ENV_PREFIX}{}", key.replace('.', "_").to_ascii_uppercase())
}

const fn key(name: &'static str, kind: Kind, default: &'static str, help: &'static str) -> Key {
    Key {
        name,
        kind,
        default,
        help,
    }
}

/// Every supported setting.
pub const KEYS: &[Key] = &[
    key(
        "server.listen",
        Kind::Addr,
        "127.0.0.1:8080",
        "Address the API binds to. Must be loopback or a private/mesh address.",
    ),
    key(
        "server.allow_public_bind",
        Kind::Bool,
        "false",
        "Permit binding a public or unspecified (0.0.0.0/::) address, e.g. inside an isolated container network namespace.",
    ),
    key(
        "server.public_base_url",
        Kind::Str,
        "",
        "External URL of the dashboard/API (e.g. https://panel.example.com).",
    ),
    key(
        "server.web_root",
        Kind::Str,
        crate::http::ui::DEFAULT_WEB_ROOT,
        "Directory of the dashboard's static build (web/out), served on the API's origin for every path outside /api. Empty: API only. The server image ships it at the default; a missing directory also means API only.",
    ),
    key(
        "server.instance_id",
        Kind::Str,
        "",
        "Stable UUID of this instance. Generated and persisted in data_dir when unset.",
    ),
    key(
        "server.data_dir",
        Kind::Path,
        "/var/lib/kubeify",
        "Directory for local state (instance ID).",
    ),
    key(
        "server.request_timeout",
        Kind::Duration,
        "30s",
        "Maximum time to produce a response.",
    ),
    key(
        "server.trusted_ai_base_url",
        Kind::Str,
        "",
        "Exact OpenAI-compatible base URL users may select for a private AI service, including plain HTTP. Leave empty for public HTTPS only.",
    ),
    key(
        "server.body_limit",
        Kind::Int,
        "2097152",
        "Maximum request body size in bytes.",
    ),
    key(
        "server.shutdown_timeout",
        Kind::Duration,
        "30s",
        "Maximum time to drain HTTP connections on shutdown.",
    ),
    key(
        "server.stream_recheck_interval",
        Kind::Duration,
        "30s",
        "How often open terminals, host shells, live log tails and deployment event streams re-check the caller's session or token, account and permission (1s-60s).",
    ),
    key(
        "server.dev_endpoints",
        Kind::Bool,
        "false",
        "Enable unauthenticated development endpoints (Phase 0 job routes). Never in production.",
    ),
    key(
        "server.rate_limit.enabled",
        Kind::Bool,
        "true",
        "Enable per-client API rate limiting.",
    ),
    key(
        "server.rate_limit.per_second",
        Kind::Int,
        "20",
        "Sustained requests per second per client IP.",
    ),
    key(
        "server.rate_limit.burst",
        Kind::Int,
        "50",
        "Burst size per client IP.",
    ),
    key(
        "server.rate_limit.trusted_proxies",
        Kind::List,
        "127.0.0.1/32, ::1/128",
        "Proxies (CIDRs) whose X-Forwarded-For is trusted to identify the client.",
    ),
    key(
        "database.url",
        Kind::Secret,
        "",
        "Postgres URL (postgres://user:pass@host:port/db?sslmode=...).",
    ),
    key(
        "database.url_file",
        Kind::Path,
        "",
        "File containing the Postgres URL.",
    ),
    key(
        "database.host",
        Kind::Str,
        "",
        "Postgres host (alternative to database.url).",
    ),
    key("database.port", Kind::Int, "5432", "Postgres port."),
    key("database.user", Kind::Str, "kubeify", "Postgres user."),
    key("database.password", Kind::Secret, "", "Postgres password."),
    key(
        "database.password_file",
        Kind::Path,
        "",
        "File containing the Postgres password.",
    ),
    key(
        "database.name",
        Kind::Str,
        "kubeify",
        "Postgres database name.",
    ),
    key(
        "database.sslmode",
        Kind::Str,
        "",
        "disable | allow | prefer | require | verify-ca | verify-full.",
    ),
    key(
        "database.max_connections",
        Kind::Int,
        "20",
        "Pool size upper bound.",
    ),
    key(
        "database.min_connections",
        Kind::Int,
        "2",
        "Idle connections kept open (at most database.max_connections). Pooled connections are recycled after 4 hours and closed after 10 minutes idle beyond these.",
    ),
    key(
        "database.acquire_timeout",
        Kind::Duration,
        "10s",
        "How long to wait for a pooled connection.",
    ),
    key(
        "database.statement_timeout",
        Kind::Duration,
        "",
        "Server-side statement_timeout for pooled connections (unset: none).",
    ),
    key(
        "database.connect_timeout",
        Kind::Duration,
        "60s",
        "How long start-up keeps retrying to reach Postgres.",
    ),
    key(
        "database.allow_insecure_tls",
        Kind::Bool,
        "false",
        "Allow sslmode disable/allow/prefer (or none) to a database on a public network.",
    ),
    key(
        "database.run_migrations",
        Kind::Bool,
        "true",
        "Apply pending migrations on `serve` start-up.",
    ),
    key(
        "database.migration_lock_timeout",
        Kind::Duration,
        "5m",
        "How long to wait for another instance's migration.",
    ),
    key(
        "secrets.master_key",
        Kind::Secret,
        "",
        "Master key for envelope encryption of stored secrets: base64 of 32 random bytes. Prefer secrets.master_key_file.",
    ),
    key(
        "secrets.master_key_file",
        Kind::Path,
        "",
        "File containing the master key (base64 of 32 random bytes), e.g. /etc/kubeify/secrets/master.key.",
    ),
    key(
        "secrets.previous_master_key_files",
        Kind::List,
        "",
        "Files with retired master keys, still accepted to unwrap data keys while rotating the master key (data keys are re-wrapped with the current key at start-up).",
    ),
    key(
        "secrets.master_key_provider",
        Kind::Str,
        "",
        "Where the master key comes from: `file` (secrets.master_key_file), `env` (secrets.master_key) or `vault_transit` (wrapped by a HashiCorp Vault / OpenBao Transit key, stored wrapped in the database, unwrapped at start-up). Default: `file` or `env`, whichever is set.",
    ),
    key(
        "secrets.vault_transit.address",
        Kind::Str,
        "",
        "Vault/OpenBao address for the `vault_transit` master key provider, e.g. https://vault.internal:8200. Must be https:// (the token and the unwrapped master key cross this connection) unless secrets.vault_transit.allow_insecure_http is set.",
    ),
    key(
        "secrets.vault_transit.allow_insecure_http",
        Kind::Bool,
        "false",
        "Accept a plain http:// Vault address. Development only (a local OpenBao dev server): the Vault token and the unwrapped master key then cross the network in cleartext. Logged as a warning at every start. Never in production.",
    ),
    key(
        "secrets.vault_transit.mount",
        Kind::Str,
        "transit",
        "Mount path of the Transit secrets engine.",
    ),
    key(
        "secrets.vault_transit.key",
        Kind::Str,
        "",
        "Name of the Transit key that wraps the master key (needs encrypt, decrypt and rewrap on it).",
    ),
    key(
        "secrets.vault_transit.namespace",
        Kind::Str,
        "",
        "Vault Enterprise / OpenBao namespace (X-Vault-Namespace), if any.",
    ),
    key(
        "secrets.vault_transit.token",
        Kind::Secret,
        "",
        "Vault token. Prefer secrets.vault_transit.token_file or AppRole.",
    ),
    key(
        "secrets.vault_transit.token_file",
        Kind::Path,
        "",
        "File containing the Vault token (re-read on every use, so an agent may rotate it).",
    ),
    key(
        "secrets.vault_transit.approle_mount",
        Kind::Str,
        "approle",
        "Mount path of the AppRole auth method.",
    ),
    key(
        "secrets.vault_transit.role_id",
        Kind::Str,
        "",
        "AppRole role ID (with secrets.vault_transit.secret_id_file), instead of a token.",
    ),
    key(
        "secrets.vault_transit.role_id_file",
        Kind::Path,
        "",
        "File containing the AppRole role ID.",
    ),
    key(
        "secrets.vault_transit.secret_id_file",
        Kind::Path,
        "",
        "File containing the AppRole secret ID (re-read on every login).",
    ),
    key(
        "secrets.vault_transit.ca_file",
        Kind::Path,
        "",
        "PEM bundle of extra CA certificates trusted for the Vault address (a private CA).",
    ),
    key(
        "secrets.vault_transit.timeout",
        Kind::Duration,
        "10s",
        "Timeout of one Vault request.",
    ),
    key(
        "secrets.vault_transit.retries",
        Kind::Int,
        "3",
        "Retries of a Vault request after a network error or a 5xx/429 answer (with backoff); 4xx answers fail at once.",
    ),
    key(
        "setup.token_hash_file",
        Kind::Path,
        "",
        "File with the hex SHA-256 of the one-time first-admin setup token (written by the installer). Read on each setup request; setup is unavailable without it and permanently disabled once an owner exists.",
    ),
    key(
        "auth.session_idle_timeout",
        Kind::Duration,
        "3d",
        "Sign-in sessions end after this long without activity.",
    ),
    key(
        "auth.session_lifetime",
        Kind::Duration,
        "30d",
        "Sign-in sessions end this long after sign-in, regardless of activity.",
    ),
    key(
        "auth.insecure_cookies",
        Kind::Bool,
        "false",
        "Drop the Secure flag and the __Host- prefix from cookies so plain-HTTP development works. Never in production.",
    ),
    key(
        "auth.password_pepper_file",
        Kind::Path,
        "",
        "Optional file with a secret pepper (base64 of 32 random bytes) mixed into every password hash. Changing or losing it invalidates all passwords.",
    ),
    key(
        "auth.argon2_memory_kib",
        Kind::Int,
        "19456",
        "argon2id memory cost per password hash, in KiB.",
    ),
    key(
        "auth.argon2_iterations",
        Kind::Int,
        "2",
        "argon2id time cost (passes).",
    ),
    key("auth.argon2_parallelism", Kind::Int, "1", "argon2id lanes."),
    key(
        "auth.rate_limit.per_minute",
        Kind::Int,
        "20",
        "Sustained requests per minute per client IP on sign-in, sign-up, setup and recovery routes (in addition to the general limit).",
    ),
    key(
        "auth.rate_limit.burst",
        Kind::Int,
        "10",
        "Burst size of the authentication rate limit.",
    ),
    key(
        "auth.lockout_threshold",
        Kind::Int,
        "5",
        "Failed sign-ins for one account before it is locked (then the lock doubles with every further failure).",
    ),
    key(
        "auth.lockout_ip_threshold",
        Kind::Int,
        "50",
        "Failed sign-ins from one client network before it is locked.",
    ),
    key(
        "auth.lockout_window",
        Kind::Duration,
        "1h",
        "Failure counters restart after this long without failures.",
    ),
    key("auth.lockout_max", Kind::Duration, "1h", "Longest lock."),
    key(
        "auth.webauthn_rp_id",
        Kind::Str,
        "",
        "WebAuthn relying party ID (a domain). Default: the host of server.public_base_url (passkeys need a domain name, not an IP address).",
    ),
    key(
        "auth.webauthn_origins",
        Kind::List,
        "",
        "Additional origins allowed for passkey ceremonies (any port of the RP ID host is accepted).",
    ),
    key(
        "auth.notify_new_sign_in",
        Kind::Bool,
        "true",
        "Email users about each new sign-in.",
    ),
    key(
        "log.format",
        Kind::Str,
        "auto",
        "json | pretty | auto (pretty on a terminal, JSON otherwise).",
    ),
    key(
        "log.level",
        Kind::Str,
        "info",
        "Level or tracing filter directives (e.g. info,kubeify_server=debug).",
    ),
    key(
        "telemetry.otlp_endpoint",
        Kind::Str,
        "",
        "OTLP/HTTP collector URL for traces (e.g. http://otel-collector:4318). Unset: disabled.",
    ),
    key(
        "telemetry.metrics",
        Kind::Bool,
        "true",
        "Serve Prometheus metrics at /metrics.",
    ),
    key(
        "jobs.enabled",
        Kind::Bool,
        "true",
        "Run job workers in this instance.",
    ),
    key(
        "jobs.concurrency",
        Kind::Int,
        "4",
        "Slots of the general job class: kinds that no class lists (every built-in kind has a class; see jobs.classes).",
    ),
    key(
        "jobs.classes",
        Kind::List,
        "",
        "Job class sizes, overriding the built-in ones: <class>=<slots>[/<per-key>] (e.g. workload=8/3, control=6; per-key 0 = no cap). Built in: control=4, retention=2, workload=4/2, backup=2/2, acme=3/1, delivery=2/1, maintenance=2. A new name defines a class (use with jobs.class_kinds).",
    ),
    key(
        "jobs.class_kinds",
        Kind::List,
        "",
        "Moves job kinds between classes: <kind>=<class> (e.g. cron.run=maintenance).",
    ),
    key(
        "jobs.shutdown_grace",
        Kind::Duration,
        "30s",
        "On shutdown, how long running jobs may finish before being released.",
    ),
    key(
        "jobs.retention",
        Kind::Duration,
        "7d",
        "How long finished jobs are kept. At least 24h (the window in which idempotency keys deduplicate).",
    ),
    key(
        "jobs.maintenance_interval",
        Kind::Duration,
        "60s",
        "Period of the leader-only maintenance task (time-sensitive housekeeping: expired job leases, deployment requests, interrupted deployments).",
    ),
    key(
        "jobs.prune_interval",
        Kind::Duration,
        "15m",
        "Period of the leader-only pruning (finished jobs, expired sessions and audit entries, purged projects and resources, GitHub retention, deployment history). Never shorter than jobs.maintenance_interval.",
    ),
    key(
        "agent.enabled",
        Kind::Bool,
        "true",
        "Run the agent endpoints (enrollment and control) and the internal CA. Needs secrets.master_key_file.",
    ),
    key(
        "agent.enroll_listen",
        Kind::Addr,
        "127.0.0.1:8444",
        "Address of the enrollment gRPC endpoint (TLS, join tokens only). Traefik publishes it on 443 and the bootstrap port by SNI (D7). Same bind rules as server.listen.",
    ),
    key(
        "agent.control_listen",
        Kind::Addr,
        "127.0.0.1:8445",
        "Address of the agent control gRPC endpoint (mTLS with node certificates). Same bind rules as server.listen.",
    ),
    key(
        "agent.join_address",
        Kind::Str,
        "",
        "host[:port] agents dial to enroll, embedded in join tokens. Default: the host of server.public_base_url on port 443.",
    ),
    key(
        "agent.control_endpoints",
        Kind::List,
        "",
        "host:port control endpoints advertised to agents, in preference order (agents also keep the address they joined through as a fallback).",
    ),
    key(
        "agent.install_script_url",
        Kind::Str,
        "",
        "install.sh URL used in the join command. Default: this release's install.sh on GitHub Releases.",
    ),
    key(
        "agent.proxy_protocol_from",
        Kind::List,
        "",
        "Peers (CIDRs) that must send a PROXY protocol v2 header on the agent endpoints (Traefik), so enrollment rate limits and records see the real client address.",
    ),
    key(
        "agent.listener_names",
        Kind::List,
        "",
        "Extra DNS names or IPs for the agent endpoints' certificate (it always covers join.kubeify.internal and control.kubeify.internal).",
    ),
    key(
        "agent.node_cert_validity",
        Kind::Duration,
        "14d",
        "Lifetime of node certificates (1h-90d). Agents renew when half of it has passed.",
    ),
    key(
        "agent.cert_expiry_warning",
        Kind::Duration,
        "3d",
        "Record a cert_expiring server event when a node certificate expires within this time (renewal should have happened long before).",
    ),
    key(
        "agent.heartbeat_interval",
        Kind::Duration,
        "10s",
        "How often agents send heartbeats; three missed heartbeats mark a server offline.",
    ),
    key(
        "agent.metrics_interval",
        Kind::Duration,
        "60s",
        "How often each connected server's CPU/memory/disk usage is sampled.",
    ),
    key(
        "agent.metrics_retention",
        Kind::Duration,
        "7d",
        "How long health samples, server events and finished agent commands are kept.",
    ),
    key(
        "agent.facts_interval",
        Kind::Duration,
        "1h",
        "How often host facts (OS, kernel, Docker, ...) are refreshed for connected servers.",
    ),
    key(
        "agent.write_hold",
        Kind::Duration,
        "375m",
        "How long past its deadline the control plane keeps waiting for a command that reported it started a write that must finish (a restore writing its target, a host package update) before it gives up on it; writable restore helper pods live as long. At least the agent's never-interrupt window (120 s cleanup grace + 6h, i.e. 362m).",
    ),
    key(
        "agent.write_hold_unchecked",
        Kind::Bool,
        "false",
        "Tests only: accept an `agent.write_hold` shorter than the agent's never-interrupt window. The control plane then gives up on, and cleans up under, writes the agent still runs.",
    ),
    key(
        "agent.join_token_ttl",
        Kind::Duration,
        "15m",
        "Default lifetime of join tokens (1m-24h; the API may choose another within that range).",
    ),
    key(
        "agent.pending_expiry",
        Kind::Duration,
        "24h",
        "A server that enrolled but never connected is removed after this long (its mesh address is released, its certificate revoked, a pending_expired event recorded). At least 10m.",
    ),
    key(
        "agent.enroll_rate_limit.per_minute",
        Kind::Int,
        "10",
        "Enrollment attempts per minute per client address.",
    ),
    key(
        "agent.enroll_rate_limit.burst",
        Kind::Int,
        "5",
        "Burst size of the enrollment rate limit.",
    ),
    key(
        "agent.mesh.provider",
        Kind::Str,
        "none",
        "Private mesh provider: none, wireguard (built in) or tailscale (Tailscale/Headscale). Recorded on first start; changing it later is refused.",
    ),
    key(
        "agent.mesh.cidr",
        Kind::Str,
        "10.213.128.0/17",
        "WireGuard overlay CIDR (private IPv4, /16-/26, must not overlap the internal Docker network or Docker's default pools). Used on first start; afterwards change it in the API until the first node has an address.",
    ),
    key(
        "agent.mesh.listen_port",
        Kind::Int,
        "51820",
        "WireGuard UDP port on every node (public, restricted by the host firewall to known peers, D7).",
    ),
    key(
        "agent.mesh.rotation_interval",
        Kind::Duration,
        "30d",
        "Initial WireGuard key rotation interval (0 = never; changeable in the API).",
    ),
    key(
        "agent.mesh.avoid_cidrs",
        Kind::List,
        "",
        "Networks the overlay must not overlap (the installer passes its internal Docker network).",
    ),
    key(
        "agent.mesh.endpoint_networks",
        Kind::List,
        "",
        "Private networks (CIDRs) whose WireGuard endpoints nodes may advertise, e.g. a VPC where servers reach each other directly. Advertised endpoints elsewhere are only used when public (or when the control plane saw the node connect from that address); others are dropped and recorded as a server event.",
    ),
    key(
        "agent.mesh.tailscale_prefixes",
        Kind::List,
        "100.64.0.0/10",
        "Tailnet address ranges a node may report with --mesh=tailscale (Tailscale's CGNAT range by default; add your Headscale prefixes if they differ).",
    ),
    key(
        "agent.relay_listen",
        Kind::Addr,
        "127.0.0.1:8446",
        "Address of the mesh relay gRPC endpoint (mTLS; Traefik publishes it on 443 by SNI relay.kubeify.internal for nodes that cannot reach each other directly).",
    ),
    key(
        "agent.mesh.tailscale_login_server",
        Kind::Str,
        "",
        "Headscale (or other Tailscale control server) URL for --mesh=tailscale; empty = Tailscale's own.",
    ),
    key(
        "agent.mesh.tailscale_auth_key_file",
        Kind::Path,
        "",
        "File holding the Tailscale/Headscale auth key, read on first start and stored encrypted (later changes go through the API).",
    ),
    key(
        "leader.retry_interval",
        Kind::Duration,
        "5s",
        "How often an instance campaigns for the leader roles it does not hold (one statement for all of them).",
    ),
    key(
        "leader.check_interval",
        Kind::Duration,
        "5s",
        "How often an instance holding leader roles verifies its leader session (one connection for all its roles).",
    ),
    key(
        "deploy.edge_image",
        Kind::Str,
        DEFAULT_EDGE_IMAGE,
        "Image of the per-server edge router (Traefik) that owns published host ports. Pin it by digest.",
    ),
    key(
        "deploy.edge_web_port",
        Kind::Int,
        "80",
        "Host port of the edge router's HTTP entrypoint (domains, Phase 5). Change only for tests.",
    ),
    key(
        "deploy.edge_websecure_port",
        Kind::Int,
        "443",
        "Host port of the edge router's HTTPS entrypoint (domains, Phase 5). Change only for tests.",
    ),
    key(
        "deploy.probe_image",
        Kind::Str,
        DEFAULT_PROBE_IMAGE,
        "Image of the per-server probe helper (busybox) that runs HTTP/TCP health checks. Pin it by digest.",
    ),
    key(
        "deploy.rollout_timeout",
        Kind::Duration,
        "30m",
        "Longest a single rollout (pull, hooks, health gate, switch, drain) may take on a server.",
    ),
    key(
        "deploy.status_interval",
        Kind::Duration,
        "30s",
        "How often container status (state, health, restarts, CPU/memory) is collected from servers with resources.",
    ),
    key(
        "deploy.buildkit_image",
        Kind::Str,
        DEFAULT_BUILDKIT_IMAGE,
        "BuildKit image on build servers: the BuildKit daemon and each build's container (git, ssh, buildctl). Pin it by digest.",
    ),
    key(
        "deploy.registry_image",
        Kind::Str,
        DEFAULT_REGISTRY_IMAGE,
        "Image of the Kubeify-managed registry (CNCF distribution v3). Pin it by digest.",
    ),
    key(
        "deploy.builder_cache_gb",
        Kind::Int,
        "20",
        "Size (GiB) each org's BuildKit daemon on a build server garbage-collects its own layer cache down to (one daemon per org; the least recently used orgs' state is dropped beyond 8 per server).",
    ),
    key(
        "deploy.build_queue_timeout",
        Kind::Duration,
        "30m",
        "Longest a build waits for a free build server (every server that may build it runs as many builds as its build concurrency allows) before it fails with `build_queue_timeout`.",
    ),
    key(
        "deploy.git_timeout",
        Kind::Duration,
        "2m",
        "Longest a Git lookup (resolving a ref, reading the compose file, scanning host keys) may take.",
    ),
    key(
        "deploy.build_context_max_mb",
        Kind::Int,
        "512",
        "Largest build context (MiB, as uploaded: compressed) `kubeify build` may upload; larger uploads are refused with 413. Contexts are stored in Postgres until their build ends.",
    ),
    key(
        "deploy.build_context_ttl",
        Kind::Duration,
        "1h",
        "How long an uploaded build context no build has used yet is kept before it is deleted (counted again from every piece of an upload that arrives).",
    ),
    key(
        "deploy.build_context_idle_timeout",
        Kind::Duration,
        "60s",
        "Longest a `kubeify build` upload may send nothing before it is cut off (`context_incomplete`).",
    ),
    key(
        "deploy.build_context_upload_timeout",
        Kind::Duration,
        "30m",
        "Longest one `kubeify build` upload may take in all before it is cut off (`context_incomplete`).",
    ),
    key(
        "deploy.build_context_max_uploads",
        Kind::Int,
        "4",
        "Most `kubeify build` uploads one organization may have in progress at once; more are refused with 429 (`context_uploads_busy`).",
    ),
    key(
        "deploy.build_context_org_max_mb",
        Kind::Int,
        "2048",
        "Most bytes (MiB, as uploaded) of build contexts one organization may have stored at once (uploads in progress, unused ones and those of builds in flight); beyond it uploads are refused with 413 (`context_quota_exceeded`).",
    ),
    key(
        "deploy.allowed_internal_hosts",
        Kind::List,
        "",
        "Git servers and registries (`host` or `host:port`) builds may use although they resolve to the private mesh or the control plane's internal network. Loopback, link-local and cloud metadata addresses are refused regardless.",
    ),
    key(
        "deploy.registry_bind",
        Kind::Str,
        "",
        "Development and tests only: the address the managed registry binds to instead of its server's mesh address.",
    ),
    key(
        "deploy.registry_token_realm",
        Kind::Str,
        "",
        "Development and tests only: the URL the managed registry sends clients to for tokens instead of the token endpoint on the first control-plane host's mesh address.",
    ),
    key(
        "deploy.registry_gc_interval",
        Kind::Duration,
        "24h",
        "How often the managed registry deletes images no longer used by any resource's kept releases.",
    ),
    key(
        "deploy.auto_image_scans",
        Kind::Bool,
        "true",
        "Request vulnerability scans of deployed images on their own: after each successful deploy and on the image scanning policy's schedule (Settings, Security). Off: only scans asked for from the dashboard or the API run, so agents never fetch the scanner or its database by themselves (test harnesses).",
    ),
    key(
        "deploy.vulnerability_remediation",
        Kind::List,
        "",
        "Initial GitHub repositories for vulnerability pull requests and issues. Each entry pairs a Kubeify installation UUID with a numeric GitHub repository ID (`uuid:id`). Saving a remediation policy for an installation replaces its initial list. Findings in public repositories will be public.",
    ),
    key(
        "certs.acme_directory_url",
        Kind::Str,
        DEFAULT_ACME_DIRECTORY,
        "ACME directory used until an instance admin saves the ACME settings (Settings, Certificates). Let's Encrypt staging: https://acme-staging-v02.api.letsencrypt.org/directory.",
    ),
    key(
        "certs.acme_ca_file",
        Kind::Path,
        "",
        "PEM file with extra CA certificates trusted for the ACME directory's HTTPS (a private ACME CA; tests with Pebble). Public CAs need nothing here.",
    ),
    key(
        "certs.dns_resolvers",
        Kind::List,
        "",
        "Recursive resolvers (`ip` or `ip:port`) used to find a zone's authoritative name servers for DNS-01 propagation checks. Default: the nameservers in /etc/resolv.conf, else 1.1.1.1 and 8.8.8.8.",
    ),
    key(
        "certs.propagation_timeout",
        Kind::Duration,
        "3m",
        "How long DNS-01 waits for the TXT record to appear on every authoritative name server before giving up on an attempt.",
    ),
    key(
        "certs.reconcile_interval",
        Kind::Duration,
        "60s",
        "How often the certificate leader issues missing certificates, renews, raises expiry alerts and redistributes (it also wakes on every routing change).",
    ),
    key(
        "certs.org_orders_per_hour",
        Kind::Int,
        "20",
        "New ACME orders an organization may start per hour (first issuance and \"renew now\"; scheduled renewals of issued certificates are not counted). Every organization shares the instance's ACME account and its CA rate limits.",
    ),
    key(
        "certs.org_orders_burst",
        Kind::Int,
        "30",
        "New ACME orders an organization may start at once before `certs.org_orders_per_hour` applies.",
    ),
    key(
        "certs.cloudflare_api_url",
        Kind::Str,
        "",
        "Deprecated alias of `cloudflare.api_url` (used when that is not set).",
    ),
    key(
        "cloudflare.api_url",
        Kind::Str,
        DEFAULT_CLOUDFLARE_API_URL,
        "Cloudflare API base URL (tests point it at a mock).",
    ),
    key(
        "cloudflare.check_interval",
        Kind::Duration,
        "24h",
        "How often each Cloudflare connection's token, zones and permissions are checked again (also on demand from the dashboard).",
    ),
    key(
        "cloudflare.ips_refresh_interval",
        Kind::Duration,
        "24h",
        "How often Cloudflare's edge address ranges are fetched from its `/ips` API (the built-in list applies until the first fetch succeeds).",
    ),
    key(
        "cloudflare.max_retries",
        Kind::Int,
        "4",
        "How often a Cloudflare API call refused with 429 (rate limit) or a temporary error is retried, with backoff.",
    ),
    key(
        "cloudflare.dns_interval",
        Kind::Duration,
        "60s",
        "How often managed DNS records at Cloudflare are reconciled at the latest (changes wake it at once; drift is looked for every 30 minutes).",
    ),
    key(
        "cloudflare.authenticated_origin_pulls",
        Kind::Bool,
        "true",
        "Turn on Cloudflare's Authenticated Origin Pulls on zones with proxied names Kubeify manages, and make the edges require Cloudflare's client certificate for those names.",
    ),
    key(
        "cloudflare.origin_pull_ca_file",
        Kind::Path,
        "",
        "PEM file with the CA of Cloudflare's origin-pull client certificate (default: the built-in copy of Cloudflare's origin_pull_ca, valid until 2029-11-01).",
    ),
    key(
        "cloudflare.origin_ca_validity_days",
        Kind::Int,
        "5475",
        "Validity of Cloudflare Origin CA certificates Kubeify requests: 7, 30, 90, 365, 730, 1095 or 5475 days.",
    ),
    key(
        "cloudflare.custom_hostnames_poll_interval",
        Kind::Duration,
        "60s",
        "First wait before Kubeify asks Cloudflare again about a customer domain still being validated (doubles up to 30 minutes; active ones are checked twice a day).",
    ),
    key(
        "cloudflare.custom_hostnames_per_resource",
        Kind::Int,
        "100",
        "Most customer domains (Cloudflare for SaaS) one app may have (Cloudflare includes 100 per zone, then bills each).",
    ),
    key(
        "cloudflare.custom_hostnames_per_org",
        Kind::Int,
        "1000",
        "Most customer domains (Cloudflare for SaaS) one organization may have across its apps.",
    ),
    key(
        "cloudflare.custom_hostnames_probe_url",
        Kind::Str,
        "https://{host}/",
        "The HTTPS request Kubeify sends to an active customer domain to check it end to end through Cloudflare (`{host}`: the customer's name). Change it only for tests.",
    ),
    key(
        "certs.route53_endpoint",
        Kind::Str,
        "",
        "Route 53 API endpoint override (tests and partitions such as China/GovCloud). Default: https://route53.amazonaws.com.",
    ),
    key(
        "clusters.k3s_download_url",
        Kind::Str,
        kubeify_core::cluster::k3s::DEFAULT_DOWNLOAD_BASE,
        "Where agents download k3s binaries (`<url>/<version>/k3s`, GitHub's release layout). A mirror (https://, or file:// on the servers) for air-gapped installs; binaries must still match the pinned SHA-256.",
    ),
    key(
        "clusters.traefik_image",
        Kind::Str,
        DEFAULT_CLUSTER_TRAEFIK_IMAGE,
        "Traefik image Kubeify installs as each cluster's ingress controller (pinned by digest).",
    ),
    key(
        "clusters.health_interval",
        Kind::Duration,
        "30s",
        "How often the clusters leader checks every cluster (API reachability, version, nodes, permissions).",
    ),
    key(
        "clusters.reconcile_interval",
        Kind::Duration,
        "60s",
        "How often the `k8s` leader re-applies every resource deployed in a cluster (drift correction, pruning, status) and each cluster's edge objects (HTTP-01 route, routed TLS names, instance certificates), and removes purged objects.",
    ),
    key(
        "clusters.registry_credential_rotation",
        Kind::Duration,
        "720h",
        "How often each provisioned cluster's node credential for the managed registry is replaced (the nodes are reconfigured one at a time; k3s restarts on each, running pods are kept).",
    ),
    key(
        "clusters.acme_upstreams",
        Kind::List,
        "",
        "Development and tests only: `ip:port` of the HTTP-01 responder that clusters' Traefik reaches instead of each control-plane host's mesh entrypoint (through the nodes' relay).",
    ),
    key(
        "updates.enabled",
        Kind::Bool,
        "true",
        "Look for new Kubeify releases on the configured channel (Settings → Updates). Off: only manually uploaded manifests are offered.",
    ),
    key(
        "updates.check_interval",
        Kind::Duration,
        "6h",
        "How often the leader checks the release channel for a newer signed release.",
    ),
    key(
        "updates.download_url",
        Kind::Str,
        "",
        "Release source (GitHub Releases layout: `<url>/download/channel/<channel>.json`, `<url>/download/v<version>/…`). Default: the install's `--download-url` as recorded by the installer, else GitHub Releases. `file://` mirrors are read through the control-plane host's agent.",
    ),
    key(
        "updates.dev_trust_key_file",
        Kind::Path,
        "/run/secrets/kubeify/dev-trust.pub",
        "Development builds only: minisign public key trusted for release manifests (the installer writes it when run with `--dev-trust-key`). Release builds ignore it and trust only the embedded release key.",
    ),
    key(
        "updates.host_timeout",
        Kind::Duration,
        "45m",
        "Longest a control-plane host's `kubeify update` may run before the update is treated as failed.",
    ),
    key(
        "updates.health_timeout",
        Kind::Duration,
        "10m",
        "After a host's update finished: how long its new instance and agent may take to show up healthy before the update is rolled back.",
    ),
    key(
        "updates.agent_timeout",
        Kind::Duration,
        "5m",
        "How long an updated agent may take to reconnect on its new version before it counts as failed (it restores its previous binary on its own).",
    ),
    key(
        "notifications.official_hosts_only",
        Kind::Bool,
        "true",
        "Slack and Discord channels accept only their official webhook hosts (`hooks.slack.com`, `discord.com`) over HTTPS. Turn off only for a self-hosted proxy or for tests.",
    ),
    key(
        "notifications.telegram_api_base",
        Kind::Str,
        "https://api.telegram.org",
        "Base URL of the Telegram Bot API (a self-hosted Bot API server, or a mock in tests).",
    ),
    key(
        "notifications.retry_base",
        Kind::Duration,
        "15s",
        "First retry delay of a failed notification delivery (doubles per attempt, at most an hour apart, 10 attempts: about two hours with the default).",
    ),
    key(
        "notifications.dispatch_interval",
        Kind::Duration,
        "60s",
        "How often the notification dispatcher looks for events that were not dispatched yet (events normally dispatch at once, woken by NOTIFY; this is the safety net).",
    ),
    key(
        "notifications.coalesce_window",
        Kind::Duration,
        "15m",
        "Repeats of the same alert (a flapping server, low disk) to the same target within this window are held back and counted in the next message.",
    ),
    key(
        "notifications.retention",
        Kind::Duration,
        "720h",
        "How long notification events and the delivery log are kept.",
    ),
    key(
        "notifications.email_per_minute",
        Kind::Int,
        "6",
        "Personal notification emails one person gets per minute at most. Over it, emails are held back (listed in their delivery log) and the next email says how many were.",
    ),
    key(
        "notifications.email_global_per_minute",
        Kind::Int,
        "120",
        "Personal notification emails the whole instance sends per minute at most (protects the mail provider's sending limits). Over it, emails wait and retry.",
    ),
];

fn find_key(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name == name)
}

/// A secret string. `Debug`/`Display` never reveal it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret value. Never log the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// One JSON object per line (production).
    Json,
    /// Human-readable (development).
    Pretty,
    /// Pretty when stderr is a terminal, JSON otherwise.
    Auto,
}

/// HTTP server settings.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Bind address.
    pub listen: SocketAddr,
    /// Whether a public/unspecified bind address was explicitly allowed.
    pub allow_public_bind: bool,
    /// External base URL, without trailing slash.
    pub public_base_url: Option<String>,
    /// Explicit instance ID.
    pub instance_id: Option<InstanceId>,
    /// Local state directory.
    pub data_dir: PathBuf,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Exact operator-approved private AI endpoint, without a trailing slash.
    pub trusted_ai_base_url: Option<String>,
    /// Maximum request body size (bytes).
    pub body_limit: usize,
    /// HTTP drain timeout on shutdown.
    pub shutdown_timeout: Duration,
    /// How often long-lived streams re-check their caller.
    pub stream_recheck_interval: Duration,
    /// Development-only, unauthenticated endpoints.
    pub dev_endpoints: bool,
    /// Rate limiting.
    pub rate_limit: RateLimitConfig,
    /// The dashboard's static build (`None`: API only).
    pub web_root: Option<PathBuf>,
}

/// Rate limiting settings.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Whether the limiter is active.
    pub enabled: bool,
    /// Sustained requests per second per client.
    pub per_second: u32,
    /// Burst size per client.
    pub burst: u32,
    /// Proxies whose `X-Forwarded-For` is trusted.
    pub trusted_proxies: Vec<IpNet>,
}

/// Idle pool connections kept by default (capped by `database.max_connections`).
pub const DEFAULT_MIN_CONNECTIONS: u32 = 2;

/// Database settings.
#[derive(Clone)]
pub struct DatabaseConfig {
    /// Connection URL (secret).
    pub url: Secret,
    /// Pool upper bound.
    pub max_connections: u32,
    /// Idle connections kept.
    pub min_connections: u32,
    /// Pool acquire timeout.
    pub acquire_timeout: Duration,
    /// Optional server-side statement timeout.
    pub statement_timeout: Option<Duration>,
    /// Start-up connection retry budget.
    pub connect_timeout: Duration,
    /// Run migrations on `serve`.
    pub run_migrations: bool,
    /// Wait budget for the migration lock.
    pub migration_lock_timeout: Duration,
}

impl DatabaseConfig {
    /// Pool configuration for `kubeify_db`.
    #[must_use]
    pub fn db_config(&self, application_name: &str) -> kubeify_db::DbConfig {
        let mut c = kubeify_db::DbConfig::new(self.url.expose());
        c.max_connections = self.max_connections;
        c.min_connections = self.min_connections;
        c.acquire_timeout = self.acquire_timeout;
        c.statement_timeout = self.statement_timeout;
        application_name.clone_into(&mut c.application_name);
        c
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &kubeify_db::pool::redact_url(self.url.expose()))
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("run_migrations", &self.run_migrations)
            .field("migration_lock_timeout", &self.migration_lock_timeout)
            .finish()
    }
}

/// Logging settings.
#[derive(Debug, Clone)]
pub struct LogConfig {
    /// Output format.
    pub format: LogFormat,
    /// `EnvFilter` directives.
    pub level: String,
}

/// Telemetry settings.
#[derive(Clone)]
pub struct TelemetryConfig {
    /// OTLP/HTTP traces endpoint (full URL including `/v1/traces`). May
    /// carry credentials; `Debug` redacts them.
    pub otlp_endpoint: Option<String>,
    /// Serve `/metrics`.
    pub metrics: bool,
}

impl fmt::Debug for TelemetryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelemetryConfig")
            .field(
                "otlp_endpoint",
                &self.otlp_endpoint.as_deref().map(redact_url_userinfo),
            )
            .field("metrics", &self.metrics)
            .finish()
    }
}

/// Job execution settings.
#[derive(Debug, Clone)]
pub struct JobsConfig {
    /// Run workers in this instance.
    pub enabled: bool,
    /// Slots of the general class (kinds without a class).
    pub concurrency: usize,
    /// Concurrency classes (built-in table with `jobs.classes` /
    /// `jobs.class_kinds` applied).
    pub classes: Vec<kubeify_db::queue::ClassSpec>,
    /// Grace period for running jobs on shutdown.
    pub shutdown_grace: Duration,
    /// Finished-job retention.
    pub retention: Duration,
    /// Maintenance task period.
    pub maintenance_interval: Duration,
    /// Pruning period of the maintenance task.
    pub prune_interval: Duration,
}

/// Leader election timing.
#[derive(Debug, Clone, Copy)]
pub struct LeaderTiming {
    /// Follower retry period.
    pub retry_interval: Duration,
    /// Leader connection check period.
    pub check_interval: Duration,
}

/// The built-in job classes with `jobs.classes` and `jobs.class_kinds`
/// applied. Problems are reported; the affected entry is ignored.
fn build_job_classes(r: &mut Reader<'_>) -> Vec<kubeify_db::queue::ClassSpec> {
    let mut classes = crate::jobs::default_classes();
    let valid_name = |n: &str| {
        !n.is_empty()
            && n.len() <= 32
            && n != kubeify_db::queue::GENERAL_CLASS
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    };
    for entry in r.list("jobs.classes").unwrap_or_default() {
        let parsed = entry.split_once('=').and_then(|(name, size)| {
            let (slots, per_key) = match size.split_once('/') {
                Some((s, k)) => (s, Some(k)),
                None => (size, None),
            };
            let slots = slots
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=256).contains(n))?;
            let per_key = match per_key {
                None => None,
                Some(k) => Some(k.trim().parse::<u32>().ok().filter(|n| *n <= 256)?),
            };
            Some((name.trim().to_owned(), slots, per_key))
        });
        let Some((name, slots, per_key)) = parsed.filter(|(n, _, _)| valid_name(n)) else {
            r.err(
                "jobs.classes",
                format_args!(
                    "'{entry}' is not <class>=<slots>[/<per-key>] (class: lowercase letters, digits, _ or -, not 'general'; slots 1-256; per-key 0-256)"
                ),
            );
            continue;
        };
        let per_key_limit = |old: Option<u32>| match per_key {
            None => old,
            Some(0) => None,
            Some(n) => Some(n),
        };
        if let Some(c) = classes.iter_mut().find(|c| c.name == name) {
            c.concurrency = slots;
            c.per_key_limit = per_key_limit(c.per_key_limit);
        } else {
            classes.push(kubeify_db::queue::ClassSpec {
                name,
                kinds: Vec::new(),
                concurrency: slots,
                per_key_limit: per_key_limit(None),
            });
        }
    }
    for entry in r.list("jobs.class_kinds").unwrap_or_default() {
        let Some((kind, class)) = entry
            .split_once('=')
            .map(|(k, c)| (k.trim().to_owned(), c.trim().to_owned()))
            .filter(|(k, _)| !k.is_empty())
        else {
            r.err(
                "jobs.class_kinds",
                format_args!("'{entry}' is not <kind>=<class>"),
            );
            continue;
        };
        if !classes.iter().any(|c| c.name == class) {
            r.err(
                "jobs.class_kinds",
                format_args!(
                    "'{entry}': no class '{class}' (built-in: {}; define others in jobs.classes)",
                    crate::jobs::CLASSES
                        .iter()
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            continue;
        }
        for c in &mut classes {
            c.kinds.retain(|k| *k != kind);
        }
        if let Some(c) = classes.iter_mut().find(|c| c.name == class) {
            c.kinds.push(kind);
        }
    }
    classes
}

// Defaults of Kubeify's own images (also what `kubeify uninstall --purge`
// removes).
pub use kubeify_core::deploy::system_images::{
    DEFAULT_BUILDKIT_IMAGE, DEFAULT_EDGE_IMAGE, DEFAULT_PROBE_IMAGE, DEFAULT_REGISTRY_IMAGE,
};
/// Cluster ingress tracks the bundled v3.5 CRDs independently.
const DEFAULT_CLUSTER_TRAEFIK_IMAGE: &str = "mirror.gcr.io/library/traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2";

/// Docker deployments.
#[derive(Debug, Clone)]
pub struct DeployConfig {
    /// Edge router image.
    pub edge_image: String,
    /// Probe helper image.
    pub probe_image: String,
    /// Host port of the edge's `web` entrypoint (80).
    pub edge_web_port: u16,
    /// Host port of the edge's `websecure` entrypoint (443).
    pub edge_websecure_port: u16,
    /// Longest rollout.
    pub rollout_timeout: Duration,
    /// Status collection period.
    pub status_interval: Duration,
    /// BuildKit image (daemon and build containers).
    pub buildkit_image: String,
    /// Managed registry image.
    pub registry_image: String,
    /// Bytes each BuildKit daemon keeps in its own cache.
    pub builder_cache_bytes: u64,
    /// Longest Git lookup.
    pub git_timeout: Duration,
    /// Longest a build waits for a free build server (n86).
    pub build_queue_timeout: Duration,
    /// Managed registry garbage collection period.
    pub registry_gc_interval: Duration,
    /// Bind address override of the managed registry (tests/dev).
    pub registry_bind: Option<String>,
    /// Token realm override of the managed registry (tests/dev).
    pub registry_token_realm: Option<String>,
    /// Largest uploaded build context (`kubeify build`, n88), bytes.
    pub build_context_max_bytes: u64,
    /// How long an unclaimed uploaded build context is kept.
    pub build_context_ttl: Duration,
    /// Longest an upload may send nothing.
    pub build_context_idle_timeout: Duration,
    /// Longest one upload may take.
    pub build_context_upload_timeout: Duration,
    /// Most uploads in progress per org.
    pub build_context_max_uploads: u32,
    /// Most stored context bytes per org.
    pub build_context_org_max_bytes: u64,
    /// Git servers/registries allowed although they resolve to the mesh or
    /// the internal network (`host` or `host:port`).
    pub allowed_internal_hosts: Vec<String>,
    /// Image scans requested after deploys and on schedule (off: only on
    /// request).
    pub auto_image_scans: bool,
    /// GitHub repositories opted into publishing image findings, as
    /// `<Kubeify installation UUID>:<GitHub repository ID>`.
    pub vulnerability_remediation: Vec<(uuid::Uuid, i64)>,
}

/// Default Cloudflare API base URL.
pub const DEFAULT_CLOUDFLARE_API_URL: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare connections and Cloudflare's address ranges (n76).
#[derive(Debug, Clone)]
pub struct CloudflareConfig {
    /// API base URL.
    pub api_url: String,
    /// How often connections are re-checked.
    pub check_interval: Duration,
    /// How often the edge ranges are fetched.
    pub ips_refresh_interval: Duration,
    /// Retries of rate-limited or temporarily failing calls.
    pub max_retries: u32,
    /// Backstop period of the managed DNS reconciler (n78).
    pub dns_interval: Duration,
    /// Authenticated Origin Pulls for proxied names (n78).
    pub authenticated_origin_pulls: bool,
    /// The origin-pull CA (None: the built-in one).
    pub origin_pull_ca_file: Option<PathBuf>,
    /// Validity of Origin CA certificates (days).
    pub origin_ca_validity_days: u32,
    /// First poll interval of a pending customer domain (doubles up to 30
    /// minutes).
    pub custom_hostnames_poll_interval: Duration,
    /// Most customer domains per resource.
    pub custom_hostnames_per_resource: u32,
    /// Most customer domains per organization.
    pub custom_hostnames_per_org: u32,
    /// The end-to-end check's request (`{host}`: the customer's name).
    pub custom_hostnames_probe_url: String,
}

/// Default ACME directory (Let's Encrypt production).
pub const DEFAULT_ACME_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Public TLS certificates (Phase 5).
#[derive(Debug, Clone)]
pub struct CertsConfig {
    /// ACME directory until the instance settings name one.
    pub acme_directory_url: String,
    /// Extra trusted roots for the ACME directory (PEM file).
    pub acme_ca_file: Option<PathBuf>,
    /// Resolvers for propagation checks (empty: system).
    pub dns_resolvers: Vec<SocketAddr>,
    /// DNS-01 propagation timeout.
    pub propagation_timeout: Duration,
    /// Reconciler period.
    pub reconcile_interval: Duration,
    /// Route 53 endpoint override.
    pub route53_endpoint: Option<String>,
    /// New orders per organization per hour (token refill).
    pub org_orders_per_hour: u32,
    /// New orders per organization at once (token bucket size).
    pub org_orders_burst: u32,
}

/// Agent endpoints, the internal CA and server health settings.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Whether agent endpoints and the CA run.
    pub enabled: bool,
    /// Enrollment endpoint address.
    pub enroll_listen: SocketAddr,
    /// Control endpoint address.
    pub control_listen: SocketAddr,
    /// Join address embedded in tokens.
    pub join_address: Option<String>,
    /// Control endpoints advertised to agents.
    pub control_endpoints: Vec<String>,
    /// install.sh URL for the join command.
    pub install_script_url: Option<String>,
    /// Peers that must send PROXY protocol v2.
    pub proxy_protocol_from: Vec<IpNet>,
    /// Extra SANs for the listener certificate.
    pub listener_names: Vec<String>,
    /// Node certificate lifetime.
    pub node_cert_validity: Duration,
    /// Expiry warning horizon.
    pub cert_expiry_warning: Duration,
    /// Agent heartbeat interval.
    pub heartbeat_interval: Duration,
    /// Metrics sampling period.
    pub metrics_interval: Duration,
    /// History retention.
    pub metrics_retention: Duration,
    /// Facts refresh period.
    pub facts_interval: Duration,
    /// Default join token lifetime.
    pub join_token_ttl: Duration,
    /// Pending (never connected) servers are removed after this long.
    pub pending_expiry: Duration,
    /// Enrollment attempts per minute per client.
    pub enroll_per_minute: u32,
    /// Enrollment burst.
    pub enroll_burst: u32,
    /// Mesh provider and initial mesh settings.
    pub mesh: MeshConfig,
    /// Mesh relay endpoint address.
    pub relay_listen: SocketAddr,
    /// How long past its deadline a command that started a write that
    /// must finish is still waited for (`agent.write_hold`).
    pub write_hold: Duration,
}

/// Initial mesh settings (`agent.mesh.*`). The provider is fixed after the
/// first start; the rest seeds `mesh_settings` and is then managed in the
/// API.
#[derive(Clone, PartialEq, Eq)]
pub struct MeshConfig {
    /// Provider.
    pub provider: kubeify_core::mesh::Provider,
    /// Overlay CIDR.
    pub cidr: String,
    /// WireGuard UDP port.
    pub listen_port: u16,
    /// Key rotation interval (zero = never).
    pub rotation_interval: Duration,
    /// Networks the overlay must not overlap.
    pub avoid_cidrs: Vec<ipnet::Ipv4Net>,
    /// Private networks whose advertised WireGuard endpoints are accepted.
    pub endpoint_networks: Vec<ipnet::IpNet>,
    /// Tailnet address ranges nodes may report.
    pub tailscale_prefixes: Vec<ipnet::IpNet>,
    /// Headscale URL.
    pub tailscale_login_server: Option<String>,
    /// Tailscale auth key (from `tailscale_auth_key_file`).
    pub tailscale_auth_key: Option<kubeify_core::SecretString>,
}

impl fmt::Debug for MeshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshConfig")
            .field("provider", &self.provider)
            .field("cidr", &self.cidr)
            .field("listen_port", &self.listen_port)
            .field("rotation_interval", &self.rotation_interval)
            .field("avoid_cidrs", &self.avoid_cidrs)
            .field("endpoint_networks", &self.endpoint_networks)
            .field("tailscale_prefixes", &self.tailscale_prefixes)
            .field("tailscale_login_server", &self.tailscale_login_server)
            .field(
                "tailscale_auth_key",
                &self.tailscale_auth_key.as_ref().map(|_| "***"),
            )
            .finish()
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            provider: kubeify_core::mesh::Provider::None,
            cidr: kubeify_core::mesh::DEFAULT_OVERLAY_CIDR.to_owned(),
            listen_port: kubeify_core::mesh::DEFAULT_LISTEN_PORT,
            rotation_interval: secs(u64::from(kubeify_core::mesh::DEFAULT_ROTATION_DAYS) * 86_400),
            avoid_cidrs: Vec::new(),
            endpoint_networks: Vec::new(),
            tailscale_prefixes: vec![ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(100, 64, 0, 0), 10).unwrap_or_default(),
            )],
            tailscale_login_server: None,
            tailscale_auth_key: None,
        }
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            enroll_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 8444)),
            control_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 8445)),
            join_address: None,
            control_endpoints: Vec::new(),
            install_script_url: None,
            proxy_protocol_from: Vec::new(),
            listener_names: Vec::new(),
            node_cert_validity: secs(14 * 86_400),
            cert_expiry_warning: secs(3 * 86_400),
            heartbeat_interval: secs(10),
            metrics_interval: secs(60),
            metrics_retention: secs(7 * 86_400),
            facts_interval: secs(3600),
            join_token_ttl: secs(15 * 60),
            pending_expiry: secs(86_400),
            enroll_per_minute: 10,
            enroll_burst: 5,
            mesh: MeshConfig::default(),
            relay_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 8446)),
            write_hold: crate::agents::WRITE_HOLD,
        }
    }
}

/// Secrets-encryption settings.
#[derive(Clone, Default)]
pub struct SecretsConfig {
    /// Where the master key comes from (`None`: no master key).
    pub provider: Option<MasterKeyProviderKind>,
    /// The current master key (decoded, 32 bytes): `file` and `env`.
    pub master_key: Option<kubeify_core::SecretBytes>,
    /// Retired master keys still accepted for unwrapping.
    pub previous_master_keys: Vec<kubeify_core::SecretBytes>,
    /// Vault/OpenBao Transit settings: the `vault_transit` provider, and
    /// `kubeify-server admin master-key migrate` (from `file`/`env`).
    pub vault_transit: Option<VaultTransitConfig>,
}

impl fmt::Debug for SecretsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretsConfig")
            .field("provider", &self.provider)
            .field("master_key", &self.master_key.as_ref().map(|_| "***"))
            .field("previous_master_keys", &self.previous_master_keys.len())
            .field("vault_transit", &self.vault_transit)
            .finish()
    }
}

/// Where the secrets master key comes from (`secrets.master_key_provider`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterKeyProviderKind {
    /// `secrets.master_key_file`.
    File,
    /// `secrets.master_key` (`KUBEIFY_SECRETS_MASTER_KEY`).
    Env,
    /// Wrapped by a Vault/OpenBao Transit key, stored in the database.
    VaultTransit,
}

impl MasterKeyProviderKind {
    /// The configuration value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Env => "env",
            Self::VaultTransit => "vault_transit",
        }
    }
}

/// How Kubeify authenticates to Vault/OpenBao.
#[derive(Clone)]
pub enum VaultAuth {
    /// A token given inline (`secrets.vault_transit.token`).
    Token(kubeify_core::SecretString),
    /// A token file, re-read on every use.
    TokenFile(PathBuf),
    /// AppRole login (role ID + secret ID file) before every operation.
    AppRole {
        /// Auth method mount (`approle`).
        mount: String,
        /// The role ID.
        role_id: kubeify_core::SecretString,
        /// File with the secret ID, re-read on every login.
        secret_id_file: PathBuf,
    },
}

impl fmt::Debug for VaultAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(_) => f.write_str("Token(***)"),
            Self::TokenFile(p) => f.debug_tuple("TokenFile").field(p).finish(),
            Self::AppRole {
                mount,
                secret_id_file,
                ..
            } => f
                .debug_struct("AppRole")
                .field("mount", mount)
                .field("role_id", &"***")
                .field("secret_id_file", secret_id_file)
                .finish(),
        }
    }
}

/// Vault/OpenBao Transit settings (`secrets.vault_transit.*`).
#[derive(Debug, Clone)]
pub struct VaultTransitConfig {
    /// Base address (`https://vault.internal:8200`, no trailing slash).
    pub address: String,
    /// Transit mount path.
    pub mount: String,
    /// Transit key name.
    pub key: String,
    /// Namespace header, if any.
    pub namespace: Option<String>,
    /// Authentication.
    pub auth: VaultAuth,
    /// Extra trusted CA certificates (PEM bundle).
    pub ca_file: Option<PathBuf>,
    /// Timeout of one request.
    pub timeout: Duration,
    /// Retries after transient failures.
    pub retries: u32,
}

impl VaultTransitConfig {
    /// `<mount>/<key>`: identifies the KMS key that wrapped the master key.
    #[must_use]
    pub fn kms_key(&self) -> String {
        format!("{}/{}", self.mount, self.key)
    }
}

/// Length of a master key in bytes.
pub const MASTER_KEY_LEN: usize = 32;

/// Decodes a master key: standard base64 (with or without padding) of
/// exactly [`MASTER_KEY_LEN`] bytes, surrounding whitespace ignored.
pub fn decode_master_key(text: &str) -> Result<kubeify_core::SecretBytes, String> {
    use base64::Engine as _;
    let trimmed = text.trim();
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let bytes = kubeify_core::SecretBytes::new(
        engine
            .decode(trimmed)
            .map_err(|_| "is not valid base64 (expected base64 of 32 random bytes)".to_owned())?,
    );
    if bytes.len() != MASTER_KEY_LEN {
        return Err(format!(
            "must decode to exactly {MASTER_KEY_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Authentication settings (sessions, passwords, lockout, passkeys,
/// first-admin setup).
#[derive(Clone)]
pub struct AuthConfig {
    /// File with the hex SHA-256 of the one-time setup token.
    pub setup_token_hash_file: Option<PathBuf>,
    /// Idle session timeout.
    pub session_idle_timeout: Duration,
    /// Absolute session lifetime.
    pub session_lifetime: Duration,
    /// Plain-HTTP development cookies (no `Secure`, no `__Host-`).
    pub insecure_cookies: bool,
    /// Optional argon2 secret (pepper).
    pub password_pepper: Option<kubeify_core::SecretBytes>,
    /// argon2id memory cost (KiB).
    pub argon2_memory_kib: u32,
    /// argon2id iterations.
    pub argon2_iterations: u32,
    /// argon2id lanes.
    pub argon2_parallelism: u32,
    /// Auth route rate limit per minute.
    pub rate_limit_per_minute: u32,
    /// Auth route burst.
    pub rate_limit_burst: u32,
    /// Account lockout threshold.
    pub lockout_threshold: u32,
    /// Client-network lockout threshold.
    pub lockout_ip_threshold: u32,
    /// Failure counter window.
    pub lockout_window: Duration,
    /// Longest lock.
    pub lockout_max: Duration,
    /// WebAuthn RP ID override.
    pub webauthn_rp_id: Option<String>,
    /// Extra WebAuthn origins.
    pub webauthn_origins: Vec<String>,
    /// Mail users about new sign-ins.
    pub notify_new_sign_in: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            setup_token_hash_file: None,
            session_idle_timeout: secs(3 * 86_400),
            session_lifetime: secs(30 * 86_400),
            insecure_cookies: false,
            password_pepper: None,
            argon2_memory_kib: 19_456,
            argon2_iterations: 2,
            argon2_parallelism: 1,
            rate_limit_per_minute: 20,
            rate_limit_burst: 10,
            lockout_threshold: 5,
            lockout_ip_threshold: 50,
            lockout_window: secs(3600),
            lockout_max: secs(3600),
            webauthn_rp_id: None,
            webauthn_origins: Vec::new(),
            notify_new_sign_in: true,
        }
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfig")
            .field("setup_token_hash_file", &self.setup_token_hash_file)
            .field("session_idle_timeout", &self.session_idle_timeout)
            .field("session_lifetime", &self.session_lifetime)
            .field("insecure_cookies", &self.insecure_cookies)
            .field(
                "password_pepper",
                &self.password_pepper.as_ref().map(|_| "***"),
            )
            .field("argon2_memory_kib", &self.argon2_memory_kib)
            .field("argon2_iterations", &self.argon2_iterations)
            .field("argon2_parallelism", &self.argon2_parallelism)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("lockout_threshold", &self.lockout_threshold)
            .field("lockout_ip_threshold", &self.lockout_ip_threshold)
            .field("lockout_window", &self.lockout_window)
            .field("lockout_max", &self.lockout_max)
            .field("webauthn_rp_id", &self.webauthn_rp_id)
            .field("webauthn_origins", &self.webauthn_origins)
            .field("notify_new_sign_in", &self.notify_new_sign_in)
            .finish()
    }
}

/// Fully validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// HTTP server.
    pub server: ServerConfig,
    /// Postgres.
    pub database: DatabaseConfig,
    /// Logging.
    pub log: LogConfig,
    /// Tracing export and metrics.
    pub telemetry: TelemetryConfig,
    /// Job workers and maintenance.
    pub jobs: JobsConfig,
    /// Leader election.
    pub leader: LeaderTiming,
    /// Secrets encryption.
    pub secrets: SecretsConfig,
    /// Authentication.
    pub auth: AuthConfig,
    /// Agents, the internal CA and server health.
    pub agent: AgentConfig,
    /// Docker deployments.
    pub deploy: DeployConfig,
    /// Public TLS certificates.
    pub certs: CertsConfig,
    /// Cloudflare connections.
    pub cloudflare: CloudflareConfig,
    /// Kubernetes clusters (Phase 6).
    pub clusters: ClustersConfig,
    /// Kubeify self-update (Phase 8).
    pub updates: UpdatesConfig,
    /// Notifications (Phase 9).
    pub notifications: NotificationsConfig,
}

/// Notifications (Phase 9).
#[derive(Debug, Clone)]
pub struct NotificationsConfig {
    /// Slack/Discord only on their official hosts.
    pub official_hosts_only: bool,
    /// Telegram Bot API base URL.
    pub telegram_api_base: String,
    /// First retry delay.
    pub retry_base: Duration,
    /// Dispatcher sweep interval.
    pub dispatch_interval: Duration,
    /// Coalescing window for repeated alerts.
    pub coalesce_window: Duration,
    /// Event and delivery log retention.
    pub retention: Duration,
    /// Personal emails per person per minute.
    pub email_per_minute: i64,
    /// Personal emails per minute, instance-wide.
    pub email_global_per_minute: i64,
}

/// Kubeify self-update (Phase 8).
#[derive(Debug, Clone)]
pub struct UpdatesConfig {
    /// Release discovery on/off.
    pub enabled: bool,
    /// How often to check the channel.
    pub check_interval: Duration,
    /// Release source override.
    pub download_url: Option<String>,
    /// Development trust key (development builds only).
    pub dev_trust_key_file: std::path::PathBuf,
    /// Longest host update.
    pub host_timeout: Duration,
    /// Health check deadline after a host update.
    pub health_timeout: Duration,
    /// Agent reconnect deadline.
    pub agent_timeout: Duration,
}

/// Kubernetes clusters (Phase 6, clusters half).
#[derive(Debug, Clone)]
pub struct ClustersConfig {
    /// Base URL of k3s downloads.
    pub k3s_download_url: String,
    /// Traefik image installed in clusters.
    pub traefik_image: String,
    /// Health check period.
    pub health_interval: Duration,
    /// Period of the `k8s` leader's reconcile pass.
    pub reconcile_interval: Duration,
    /// Node registry credential rotation period.
    pub registry_credential_rotation: Duration,
    /// HTTP-01 upstream override for clusters' Traefik (`ip:port`; tests).
    pub acme_upstreams: Vec<String>,
}

impl Config {
    /// Base URL of k3s downloads (`clusters.k3s_download_url`).
    #[must_use]
    pub fn clusters_download_base(&self) -> String {
        self.clusters.k3s_download_url.clone()
    }
}

/// Result of loading: the config plus non-fatal warnings (to log once
/// logging is set up).
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The configuration.
    pub config: Config,
    /// Things worth telling the operator about.
    pub warnings: Vec<String>,
    /// The file that was read, if any.
    pub file: Option<PathBuf>,
}

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The config file could not be read or parsed.
    #[error("cannot load config file {path}: {message}")]
    File {
        /// File path.
        path: PathBuf,
        /// What went wrong.
        message: String,
    },
    /// One or more settings are invalid.
    #[error("invalid configuration:\n{}", .0.iter().map(|e| format!("  - {e}")).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<String>),
}

/// Where a raw value came from.
#[derive(Debug, Clone)]
enum Raw {
    File(toml::Value),
    Env(String),
}

/// Loads configuration from the real environment.
pub fn load(explicit_path: Option<&Path>) -> Result<Loaded, ConfigError> {
    let env: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| k.starts_with(ENV_PREFIX))
        .collect();
    load_from(explicit_path, &env)
}

/// Marks the warnings about an address this process would listen on (a
/// public or unspecified bind allowed by `server.allow_public_bind`).
pub const LISTEN_WARNING_PREFIX: &str = "SECURITY: ";

/// Whether a load warning is about listening ([`LISTEN_WARNING_PREFIX`]):
/// only `serve` listens, so one-shot commands (`admin`, `update`, …) do
/// not print them.
#[must_use]
pub fn is_listen_warning(w: &str) -> bool {
    w.starts_with(LISTEN_WARNING_PREFIX)
}

/// Loads configuration with an explicit environment (for tests).
pub fn load_from(
    explicit_path: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<Loaded, ConfigError> {
    let mut values: BTreeMap<&'static str, Raw> = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    // Layer 1: file.
    let file = match explicit_path {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let p = PathBuf::from(DEFAULT_CONFIG_PATH);
            p.is_file().then_some(p)
        }
    };
    if let Some(path) = &file {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::File {
            path: path.clone(),
            message: e.to_string(),
        })?;
        let table: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| ConfigError::File {
                path: path.clone(),
                message: e.message().to_owned(),
            })?;
        flatten("", toml::Value::Table(table), &mut values, &mut errors);
    }

    // Layer 2: environment.
    for (name, value) in env {
        if !name.starts_with(ENV_PREFIX) {
            continue;
        }
        match KEYS.iter().find(|k| k.env_name() == *name) {
            Some(k) => {
                values.insert(k.name, Raw::Env(value.clone()));
            }
            None => {
                let ignored = NON_SETTING_ENV.contains(&name.as_str())
                    || NON_SETTING_ENV_PREFIXES.iter().any(|p| name.starts_with(p));
                if !ignored {
                    warnings.push(format!("ignoring unknown environment variable {name}"));
                }
            }
        }
    }

    let mut r = Reader {
        values: &values,
        errors,
    };
    let config = build(&mut r, &mut warnings);
    if r.errors.is_empty()
        && let Some(config) = config
    {
        Ok(Loaded {
            config,
            warnings,
            file,
        })
    } else {
        Err(ConfigError::Invalid(r.errors))
    }
}

fn flatten(
    prefix: &str,
    value: toml::Value,
    out: &mut BTreeMap<&'static str, Raw>,
    errors: &mut Vec<String>,
) {
    if let Some(k) = find_key(prefix) {
        out.insert(k.name, Raw::File(value));
        return;
    }
    match value {
        toml::Value::Table(table) => {
            for (k, v) in table {
                let full = if prefix.is_empty() {
                    k
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&full, v, out, errors);
            }
        }
        _ => errors.push(format!("{prefix}: unknown setting in config file")),
    }
}

struct Reader<'a> {
    values: &'a BTreeMap<&'static str, Raw>,
    errors: Vec<String>,
}

impl Reader<'_> {
    fn origin(&self, key: &str) -> String {
        match self.values.get(key) {
            Some(Raw::Env(_)) => env_name(key),
            _ => "config file".to_owned(),
        }
    }

    fn err(&mut self, key: &str, msg: impl fmt::Display) {
        let origin = self.origin(key);
        self.errors.push(format!("{key} (from {origin}): {msg}"));
    }

    fn is_set(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// The value as text. TOML values of the wrong type are reported.
    fn text(&mut self, key: &str, kind: Kind) -> Option<String> {
        let value = match self.values.get(key)? {
            Raw::Env(s) => Some(s.clone()),
            Raw::File(toml::Value::String(s)) => Some(s.clone()),
            Raw::File(toml::Value::Integer(i)) if matches!(kind, Kind::Int | Kind::Duration) => {
                Some(i.to_string())
            }
            Raw::File(toml::Value::Boolean(b)) if kind == Kind::Bool => Some(b.to_string()),
            Raw::File(_) => None,
        };
        if value.is_none() {
            self.err(key, format_args!("expected a {}", kind.label()));
        }
        value
    }

    fn string(&mut self, key: &str) -> Option<String> {
        self.text(key, Kind::Str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn secret(&mut self, key: &str) -> Option<Secret> {
        self.text(key, Kind::Secret)
            .filter(|s| !s.trim().is_empty())
            .map(Secret)
    }

    fn bool(&mut self, key: &str, default: bool) -> bool {
        let Some(s) = self.text(key, Kind::Bool) else {
            return default;
        };
        match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" => false,
            _ => {
                self.err(key, format_args!("expected true or false, got '{s}'"));
                default
            }
        }
    }

    fn int<T: FromStr + Copy + PartialOrd + fmt::Display>(
        &mut self,
        key: &str,
        default: T,
        min: T,
        max: T,
    ) -> T {
        let Some(s) = self.text(key, Kind::Int) else {
            return default;
        };
        match s.trim().parse::<T>() {
            Ok(v) if v >= min && v <= max => v,
            Ok(_) => {
                self.err(key, format_args!("must be between {min} and {max}"));
                default
            }
            Err(_) => {
                self.err(key, format_args!("expected an integer, got '{s}'"));
                default
            }
        }
    }

    fn duration_opt(&mut self, key: &str) -> Option<Duration> {
        let s = self.text(key, Kind::Duration)?;
        if s.trim().is_empty() {
            return None;
        }
        match parse_duration(&s) {
            Ok(d) => Some(d),
            Err(e) => {
                self.err(key, e);
                None
            }
        }
    }

    fn duration(&mut self, key: &str, default: Duration, min: Duration) -> Duration {
        match self.duration_opt(key) {
            Some(d) if d < min => {
                self.err(key, format_args!("must be at least {min:?}"));
                default
            }
            Some(d) => d,
            None => default,
        }
    }

    fn list(&mut self, key: &str) -> Option<Vec<String>> {
        match self.values.get(key)? {
            Raw::Env(s) => Some(
                s.split(',')
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .collect(),
            ),
            Raw::File(toml::Value::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    if let toml::Value::String(s) = item {
                        out.push(s.trim().to_owned());
                    } else {
                        self.err(key, "expected a list of strings");
                        return None;
                    }
                }
                Some(out)
            }
            Raw::File(_) => {
                self.err(key, "expected a list of strings");
                None
            }
        }
    }

    fn read_file(&mut self, key: &str) -> Option<String> {
        let path = self.string(key)?;
        match std::fs::read_to_string(&path) {
            Ok(s) => {
                let s = s.trim_end_matches(['\n', '\r']).to_owned();
                if s.is_empty() {
                    self.err(key, format_args!("file {path} is empty"));
                    None
                } else {
                    Some(s)
                }
            }
            Err(e) => {
                self.err(key, format_args!("cannot read {path}: {e}"));
                None
            }
        }
    }
}

/// Parses `500ms`, `30s`, `5m`, `2h`, `7d` or a bare number of seconds.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration '{s}' (use e.g. 500ms, 30s, 5m, 2h, 7d)"))?;
    let secs = |mult: u64| {
        n.checked_mul(mult)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration '{s}' is too large"))
    };
    match unit.trim() {
        "ms" => Ok(Duration::from_millis(n)),
        "" | "s" => secs(1),
        "m" => secs(60),
        "h" => secs(3600),
        "d" => secs(86_400),
        _ => Err(format!(
            "invalid duration unit in '{s}' (use ms, s, m, h or d)"
        )),
    }
}

fn build(r: &mut Reader<'_>, warnings: &mut Vec<String>) -> Option<Config> {
    let server = build_server(r, warnings);
    let database = build_database(r, warnings);
    let log = build_log(r);
    let telemetry = TelemetryConfig {
        otlp_endpoint: r.string("telemetry.otlp_endpoint").and_then(|u| {
            match normalize_http_url(&u, true) {
                Ok(u) => Some(otlp_traces_url(&u)),
                Err(e) => {
                    r.err("telemetry.otlp_endpoint", e);
                    None
                }
            }
        }),
        metrics: r.bool("telemetry.metrics", true),
    };
    let jobs = JobsConfig {
        enabled: r.bool("jobs.enabled", true),
        concurrency: r.int("jobs.concurrency", 4_usize, 1, 256),
        classes: build_job_classes(r),
        shutdown_grace: r.duration("jobs.shutdown_grace", secs(30), Duration::ZERO),
        // Pruning a finished job also forgets its idempotency key, so a
        // shorter retention would silently shrink deduplication.
        retention: r.duration(
            "jobs.retention",
            secs(7 * 86_400),
            kubeify_db::queue::DEFAULT_IDEMPOTENCY_RETENTION,
        ),
        maintenance_interval: r.duration(
            "jobs.maintenance_interval",
            secs(60),
            Duration::from_millis(100),
        ),
        prune_interval: r.duration("jobs.prune_interval", secs(900), Duration::from_millis(100)),
    };
    let leader = LeaderTiming {
        retry_interval: r.duration("leader.retry_interval", secs(5), Duration::from_millis(50)),
        check_interval: r.duration("leader.check_interval", secs(5), Duration::from_millis(50)),
    };
    let secrets = build_secrets(r);
    if let Some(v) = &secrets.vault_transit
        && !is_https_url(&v.address)
    {
        warnings.push(format!(
            "secrets.vault_transit.allow_insecure_http is set: the Vault token and the \
             unwrapped master key cross {} in cleartext. Development only; never in production.",
            v.address
        ));
    }
    let auth = build_auth(r);
    let agent = build_agent(r, &server, warnings);
    let deploy = build_deploy(r);
    // The installer's Traefik publishes TLS on the join address's port; on
    // 443 it is the HTTPS front door, so an edge on another port would split
    // it (the edge publishing its own TLS, the panel probed there, apps
    // without passthrough on 443). GLM 5 N1.
    if deploy.edge_websecure_port != 443
        && let Some(a) = &agent.join_address
        && kubeify_core::join_token::split_host_port(a, kubeify_core::join_token::DEFAULT_JOIN_PORT)
            .is_some_and(|(_, port)| port == 443)
    {
        r.err(
            "deploy.edge_websecure_port",
            format_args!(
                "must be 443 while the installer's Traefik publishes 443 (agent.join_address \
                 {a}); move the installer's join port off 443 first"
            ),
        );
    }
    let certs = build_certs(r);
    let cloudflare = build_cloudflare(r, warnings);
    let clusters = build_clusters(r);
    let updates = build_updates(r);
    let notifications = build_notifications(r);
    Some(Config {
        server,
        database: database?,
        log,
        telemetry,
        jobs,
        leader,
        secrets,
        auth,
        agent,
        deploy,
        certs,
        cloudflare,
        clusters,
        updates,
        notifications,
    })
}

fn build_cloudflare(r: &mut Reader<'_>, warnings: &mut Vec<String>) -> CloudflareConfig {
    let read = |r: &mut Reader<'_>, key: &str| {
        let v = r
            .string(key)
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())?;
        if v.starts_with("https://") || v.starts_with("http://") {
            Some(v)
        } else {
            r.err(key, format_args!("expected an http(s) URL, got '{v}'"));
            None
        }
    };
    let api_url = if r.is_set("cloudflare.api_url") {
        read(r, "cloudflare.api_url")
    } else if r.is_set("certs.cloudflare_api_url") {
        warnings.push(
            "certs.cloudflare_api_url is deprecated; set cloudflare.api_url instead".to_owned(),
        );
        read(r, "certs.cloudflare_api_url")
    } else {
        None
    }
    .unwrap_or_else(|| DEFAULT_CLOUDFLARE_API_URL.to_owned());
    CloudflareConfig {
        api_url,
        check_interval: r.duration(
            "cloudflare.check_interval",
            Duration::from_secs(24 * 3600),
            Duration::from_secs(60),
        ),
        ips_refresh_interval: r.duration(
            "cloudflare.ips_refresh_interval",
            Duration::from_secs(24 * 3600),
            Duration::from_secs(60),
        ),
        max_retries: r.int("cloudflare.max_retries", 4, 0, 10),
        dns_interval: r.duration(
            "cloudflare.dns_interval",
            Duration::from_secs(60),
            Duration::from_secs(1),
        ),
        authenticated_origin_pulls: r.bool("cloudflare.authenticated_origin_pulls", true),
        origin_pull_ca_file: r
            .text("cloudflare.origin_pull_ca_file", Kind::Path)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        origin_ca_validity_days: {
            let d = r.int("cloudflare.origin_ca_validity_days", 5475, 7, 5475);
            if crate::cloudflare::client::ORIGIN_CA_VALIDITY_DAYS.contains(&d) {
                d
            } else {
                r.err(
                    "cloudflare.origin_ca_validity_days",
                    format_args!("must be one of 7, 30, 90, 365, 730, 1095, 5475; got {d}"),
                );
                5475
            }
        },
        custom_hostnames_poll_interval: r.duration(
            "cloudflare.custom_hostnames_poll_interval",
            Duration::from_secs(60),
            Duration::from_secs(1),
        ),
        custom_hostnames_per_resource: r.int(
            "cloudflare.custom_hostnames_per_resource",
            100,
            1,
            5_000,
        ),
        custom_hostnames_per_org: r.int("cloudflare.custom_hostnames_per_org", 1_000, 1, 50_000),
        custom_hostnames_probe_url: {
            let key = "cloudflare.custom_hostnames_probe_url";
            let default = "https://{host}/".to_owned();
            match r.string(key) {
                None => default,
                Some(u)
                    if u.contains("{host}")
                        && (u.starts_with("https://") || u.starts_with("http://")) =>
                {
                    u
                }
                Some(_) => {
                    r.err(key, "must be an http(s) URL containing {host}");
                    default
                }
            }
        },
    }
}

fn build_notifications(r: &mut Reader<'_>) -> NotificationsConfig {
    let base = r
        .string("notifications.telegram_api_base")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://api.telegram.org".to_owned());
    if !(base.starts_with("https://") || base.starts_with("http://")) {
        r.err(
            "notifications.telegram_api_base",
            format_args!("expected an https:// or http:// URL, got '{base}'"),
        );
    }
    NotificationsConfig {
        official_hosts_only: r.bool("notifications.official_hosts_only", true),
        telegram_api_base: base,
        retry_base: r.duration(
            "notifications.retry_base",
            Duration::from_secs(15),
            Duration::from_millis(10),
        ),
        dispatch_interval: r.duration(
            "notifications.dispatch_interval",
            Duration::from_secs(60),
            Duration::from_millis(50),
        ),
        coalesce_window: r.duration(
            "notifications.coalesce_window",
            Duration::from_secs(15 * 60),
            Duration::ZERO,
        ),
        retention: r.duration(
            "notifications.retention",
            Duration::from_secs(30 * 86_400),
            Duration::from_secs(3600),
        ),
        email_per_minute: r.int("notifications.email_per_minute", 6_i64, 1, 1000),
        email_global_per_minute: r.int(
            "notifications.email_global_per_minute",
            120_i64,
            1,
            100_000,
        ),
    }
}

fn build_updates(r: &mut Reader<'_>) -> UpdatesConfig {
    let download_url = r
        .string("updates.download_url")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty());
    if let Some(u) = &download_url
        && !(u.starts_with("https://") || u.starts_with("http://") || u.starts_with("file://"))
    {
        r.err(
            "updates.download_url",
            format_args!("expected an https://, http:// or file:// URL, got '{u}'"),
        );
    }
    UpdatesConfig {
        enabled: r.bool("updates.enabled", true),
        check_interval: r.duration(
            "updates.check_interval",
            Duration::from_secs(6 * 3600),
            Duration::from_millis(200),
        ),
        download_url,
        dev_trust_key_file: r.string("updates.dev_trust_key_file").map_or_else(
            || std::path::PathBuf::from("/run/secrets/kubeify/dev-trust.pub"),
            std::path::PathBuf::from,
        ),
        host_timeout: r.duration(
            "updates.host_timeout",
            Duration::from_secs(45 * 60),
            Duration::from_secs(1),
        ),
        health_timeout: r.duration(
            "updates.health_timeout",
            Duration::from_secs(600),
            Duration::from_millis(200),
        ),
        agent_timeout: r.duration(
            "updates.agent_timeout",
            Duration::from_secs(300),
            Duration::from_millis(200),
        ),
    }
}

fn build_clusters(r: &mut Reader<'_>) -> ClustersConfig {
    let base = r
        .string("clusters.k3s_download_url")
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| kubeify_core::cluster::k3s::DEFAULT_DOWNLOAD_BASE.to_owned());
    if !(base.starts_with("https://") || base.starts_with("file://")) {
        r.err(
            "clusters.k3s_download_url",
            format_args!("expected an https:// or file:// URL, got '{base}'"),
        );
    }
    let image = r
        .string("clusters.traefik_image")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CLUSTER_TRAEFIK_IMAGE.to_owned());
    if let Err(e) = kubeify_core::validate::ImageRef::parse(&image) {
        r.err("clusters.traefik_image", e);
    }
    ClustersConfig {
        k3s_download_url: base,
        traefik_image: image,
        health_interval: r.duration(
            "clusters.health_interval",
            Duration::from_secs(30),
            Duration::from_millis(200),
        ),
        // At least a few seconds: a pass registers a cluster's names for
        // HTTP-01 only once the route existed for a whole interval, so
        // Traefik has loaded it before the CA calls.
        reconcile_interval: r.duration(
            "clusters.reconcile_interval",
            crate::k8s::reconcile::INTERVAL,
            Duration::from_secs(5),
        ),
        registry_credential_rotation: r.duration(
            "clusters.registry_credential_rotation",
            Duration::from_secs(30 * 24 * 3600),
            Duration::from_secs(60),
        ),
        acme_upstreams: {
            let list = r.list("clusters.acme_upstreams").unwrap_or_default();
            let mut out = Vec::new();
            for u in list.iter().map(|u| u.trim()).filter(|u| !u.is_empty()) {
                match u.parse::<std::net::SocketAddr>() {
                    Ok(a) => out.push(a.to_string()),
                    Err(_) => r.err(
                        "clusters.acme_upstreams",
                        format_args!("expected ip:port, got '{u}'"),
                    ),
                }
            }
            out
        },
    }
}

fn build_certs(r: &mut Reader<'_>) -> CertsConfig {
    let url = |r: &mut Reader<'_>, key: &str, default: &str| {
        let v = r
            .string(key)
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty());
        match v {
            Some(v) if v.starts_with("https://") || v.starts_with("http://") => Some(v),
            Some(v) => {
                r.err(key, format_args!("expected an http(s) URL, got '{v}'"));
                None
            }
            None => (!default.is_empty()).then(|| default.to_owned()),
        }
    };
    let acme_directory_url = url(r, "certs.acme_directory_url", DEFAULT_ACME_DIRECTORY)
        .unwrap_or_else(|| DEFAULT_ACME_DIRECTORY.to_owned());
    let route53_endpoint = url(r, "certs.route53_endpoint", "");
    let mut dns_resolvers = Vec::new();
    for item in r.list("certs.dns_resolvers").unwrap_or_default() {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let parsed = item.parse::<SocketAddr>().ok().or_else(|| {
            item.parse::<std::net::IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, 53))
        });
        match parsed {
            Some(a) => dns_resolvers.push(a),
            None => r.err(
                "certs.dns_resolvers",
                format_args!("expected ip or ip:port, got '{item}'"),
            ),
        }
    }
    CertsConfig {
        acme_directory_url,
        acme_ca_file: r
            .text("certs.acme_ca_file", Kind::Path)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        dns_resolvers,
        propagation_timeout: r.duration(
            "certs.propagation_timeout",
            Duration::from_secs(180),
            Duration::from_secs(5),
        ),
        reconcile_interval: r.duration(
            "certs.reconcile_interval",
            Duration::from_secs(60),
            Duration::from_millis(200),
        ),
        route53_endpoint,
        org_orders_per_hour: r.int("certs.org_orders_per_hour", 20, 1, 10_000),
        org_orders_burst: r.int("certs.org_orders_burst", 30, 1, 10_000),
    }
}

fn build_deploy(r: &mut Reader<'_>) -> DeployConfig {
    let image = |r: &mut Reader<'_>, key: &str, default: &str| {
        let v = r.string(key).unwrap_or_else(|| default.to_owned());
        match kubeify_core::validate::ImageRef::parse(v.trim()) {
            Ok(_) => v.trim().to_owned(),
            Err(e) => {
                r.err(key, e);
                default.to_owned()
            }
        }
    };
    let edge_image = image(r, "deploy.edge_image", DEFAULT_EDGE_IMAGE);
    let probe_image = image(r, "deploy.probe_image", DEFAULT_PROBE_IMAGE);
    let buildkit_image = image(r, "deploy.buildkit_image", DEFAULT_BUILDKIT_IMAGE);
    let registry_image = image(r, "deploy.registry_image", DEFAULT_REGISTRY_IMAGE);
    let builder_cache_gb: u64 = r.int("deploy.builder_cache_gb", 20, 1, 100_000);
    let mut vulnerability_remediation = Vec::new();
    let key = "deploy.vulnerability_remediation";
    for entry in r.list(key).unwrap_or_default() {
        if let Some((installation, repository)) = entry.split_once(':')
            && let Ok(id) = uuid::Uuid::parse_str(installation)
            && !id.is_nil()
            && let Ok(repo) = repository.parse::<i64>()
            && repo > 0
        {
            vulnerability_remediation.push((id, repo));
        } else {
            r.err(key, "expected a Kubeify installation UUID and a positive GitHub repository ID separated by ':'");
        }
    }
    DeployConfig {
        edge_image,
        probe_image,
        edge_web_port: r.int("deploy.edge_web_port", 80, 1, 65_535),
        edge_websecure_port: r.int("deploy.edge_websecure_port", 443, 1, 65_535),
        buildkit_image,
        registry_image,
        builder_cache_bytes: builder_cache_gb * 1024 * 1024 * 1024,
        git_timeout: r.duration(
            "deploy.git_timeout",
            Duration::from_secs(120),
            Duration::from_secs(10),
        ),
        build_queue_timeout: r.duration(
            "deploy.build_queue_timeout",
            Duration::from_secs(1800),
            Duration::from_secs(5),
        ),
        build_context_max_bytes: r.int::<u64>("deploy.build_context_max_mb", 512, 1, 16_384)
            * 1024
            * 1024,
        build_context_ttl: r.duration(
            "deploy.build_context_ttl",
            Duration::from_secs(3600),
            Duration::from_secs(60),
        ),
        build_context_idle_timeout: r.duration(
            "deploy.build_context_idle_timeout",
            Duration::from_secs(60),
            Duration::from_secs(1),
        ),
        build_context_upload_timeout: r.duration(
            "deploy.build_context_upload_timeout",
            Duration::from_secs(1800),
            Duration::from_secs(10),
        ),
        build_context_max_uploads: r.int::<u32>("deploy.build_context_max_uploads", 4, 1, 1000),
        build_context_org_max_bytes: r.int::<u64>(
            "deploy.build_context_org_max_mb",
            2048,
            1,
            1_048_576,
        ) * 1024
            * 1024,
        registry_gc_interval: r.duration(
            "deploy.registry_gc_interval",
            Duration::from_secs(24 * 3600),
            Duration::from_secs(60),
        ),
        registry_bind: r
            .string("deploy.registry_bind")
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok()),
        registry_token_realm: r
            .string("deploy.registry_token_realm")
            .map(|s| s.trim().to_owned())
            .filter(|s| s.starts_with("http://") || s.starts_with("https://")),
        allowed_internal_hosts: r
            .list("deploy.allowed_internal_hosts")
            .unwrap_or_default()
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect(),
        auto_image_scans: r.bool("deploy.auto_image_scans", true),
        vulnerability_remediation,
        rollout_timeout: r.duration(
            "deploy.rollout_timeout",
            Duration::from_secs(30 * 60),
            Duration::from_secs(30),
        ),
        status_interval: r.duration(
            "deploy.status_interval",
            Duration::from_secs(30),
            Duration::from_secs(1),
        ),
    }
}

fn listen_addr(
    r: &mut Reader<'_>,
    key: &str,
    default: SocketAddr,
    allow_public_bind: bool,
    warnings: &mut Vec<String>,
) -> SocketAddr {
    let addr = match r.text(key, Kind::Addr) {
        None => default,
        Some(s) => s.trim().parse().unwrap_or_else(|_| {
            r.err(key, format_args!("expected ip:port, got '{s}'"));
            default
        }),
    };
    match classify_bind(addr.ip()) {
        BindScope::Private => {}
        BindScope::Unspecified | BindScope::Public if allow_public_bind => warnings.push(format!(
            "{LISTEN_WARNING_PREFIX}{key} listens on {addr}; make sure only Traefik (or the mesh) \
             can reach it (server.allow_public_bind is set)."
        )),
        BindScope::Unspecified | BindScope::Public => r.err(
            key,
            format_args!(
                "{addr} is public or unspecified; agent endpoints may only bind loopback or \
                 private/mesh addresses unless server.allow_public_bind=true"
            ),
        ),
    }
    addr
}

fn build_agent(
    r: &mut Reader<'_>,
    server: &ServerConfig,
    warnings: &mut Vec<String>,
) -> AgentConfig {
    let d = AgentConfig::default();
    let enroll_listen = listen_addr(
        r,
        "agent.enroll_listen",
        d.enroll_listen,
        server.allow_public_bind,
        warnings,
    );
    let control_listen = listen_addr(
        r,
        "agent.control_listen",
        d.control_listen,
        server.allow_public_bind,
        warnings,
    );
    let join_address = r.string("agent.join_address").and_then(|a| {
        kubeify_core::join_token::validate_address(&a)
            .map_err(|_| {
                r.err(
                    "agent.join_address",
                    "expected host[:port] (no scheme or path)",
                )
            })
            .ok()
    });
    let mut control_endpoints = Vec::new();
    for e in r.list("agent.control_endpoints").unwrap_or_default() {
        match kubeify_core::join_token::validate_address(&e) {
            Ok(a) => control_endpoints.push(a),
            Err(_) => r.err(
                "agent.control_endpoints",
                format_args!("'{e}' is not host[:port]"),
            ),
        }
    }
    let install_script_url = r.string("agent.install_script_url").and_then(|u| {
        normalize_http_url(&u, false)
            .map_err(|e| r.err("agent.install_script_url", e))
            .ok()
    });
    let proxy_protocol_from = r
        .list("agent.proxy_protocol_from")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| {
            parse_net(&s)
                .map_err(|()| {
                    r.err(
                        "agent.proxy_protocol_from",
                        format_args!("'{s}' is not an IP address or CIDR"),
                    );
                })
                .ok()
        })
        .collect();
    let mut listener_names = Vec::new();
    for n in r.list("agent.listener_names").unwrap_or_default() {
        let ok = n.parse::<IpAddr>().is_ok()
            || (!n.is_empty()
                && n.len() <= 253
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        if ok {
            listener_names.push(n.to_ascii_lowercase());
        } else {
            r.err(
                "agent.listener_names",
                format_args!("'{n}' is not a DNS name or IP address"),
            );
        }
    }
    let node_cert_validity =
        r.duration("agent.node_cert_validity", d.node_cert_validity, secs(3600));
    if node_cert_validity > secs(90 * 86_400) {
        r.err("agent.node_cert_validity", "must be at most 90d");
    }
    let join_token_ttl = r.duration("agent.join_token_ttl", d.join_token_ttl, secs(60));
    if join_token_ttl > secs(86_400) {
        r.err("agent.join_token_ttl", "must be at most 24h");
    }
    let write_hold = r.duration("agent.write_hold", d.write_hold, secs(1));
    if write_hold > secs(2 * 86_400) {
        r.err("agent.write_hold", "must be at most 2d");
    }
    // Shorter, the control plane would give up on a write the agent still
    // runs and tear down what it uses (DS 7–8 N15).
    if write_hold < crate::agents::AGENT_WRITE_WINDOW
        && !r.bool("agent.write_hold_unchecked", false)
    {
        r.err(
            "agent.write_hold",
            "must be at least 362m (the agent's never-interrupt window: 120 s cleanup grace + 6h)",
        );
    }
    let heartbeat_interval = r.duration("agent.heartbeat_interval", d.heartbeat_interval, secs(1));
    if heartbeat_interval > secs(300) {
        r.err("agent.heartbeat_interval", "must be at most 5m");
    }
    AgentConfig {
        enabled: r.bool("agent.enabled", true),
        enroll_listen,
        control_listen,
        join_address,
        control_endpoints,
        install_script_url,
        proxy_protocol_from,
        listener_names,
        node_cert_validity,
        cert_expiry_warning: r.duration(
            "agent.cert_expiry_warning",
            d.cert_expiry_warning,
            secs(60),
        ),
        heartbeat_interval,
        metrics_interval: r.duration("agent.metrics_interval", d.metrics_interval, secs(5)),
        metrics_retention: r.duration("agent.metrics_retention", d.metrics_retention, secs(3600)),
        facts_interval: r.duration("agent.facts_interval", d.facts_interval, secs(60)),
        join_token_ttl,
        pending_expiry: r.duration("agent.pending_expiry", d.pending_expiry, secs(600)),
        enroll_per_minute: r.int("agent.enroll_rate_limit.per_minute", 10_u32, 1, 100_000),
        enroll_burst: r.int("agent.enroll_rate_limit.burst", 5_u32, 1, 100_000),
        mesh: build_mesh(r),
        relay_listen: listen_addr(
            r,
            "agent.relay_listen",
            d.relay_listen,
            server.allow_public_bind,
            warnings,
        ),
        write_hold,
    }
}

fn build_mesh(r: &mut Reader<'_>) -> MeshConfig {
    let d = MeshConfig::default();
    let provider = match r.string("agent.mesh.provider") {
        None => d.provider,
        Some(p) => kubeify_core::mesh::Provider::parse(&p).unwrap_or_else(|| {
            r.err(
                "agent.mesh.provider",
                format_args!("'{p}' is not one of none, wireguard, tailscale"),
            );
            d.provider
        }),
    };
    let avoid_cidrs: Vec<ipnet::Ipv4Net> = r
        .list("agent.mesh.avoid_cidrs")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| match s.parse::<ipnet::Ipv4Net>() {
            Ok(n) => Some(n.trunc()),
            Err(_) => {
                r.err(
                    "agent.mesh.avoid_cidrs",
                    format_args!("'{s}' is not an IPv4 CIDR"),
                );
                None
            }
        })
        .collect();
    let avoid: Vec<(ipnet::Ipv4Net, &'static str)> = avoid_cidrs
        .iter()
        .map(|n| (*n, "agent.mesh.avoid_cidrs"))
        .collect();
    let cidr = match r.string("agent.mesh.cidr") {
        None => d.cidr,
        Some(c) => match kubeify_core::mesh::parse_overlay_cidr(&c, &avoid) {
            Ok(n) => n.to_string(),
            Err(e) => {
                r.err("agent.mesh.cidr", e);
                d.cidr
            }
        },
    };
    let mut nets = |key: &'static str| -> Option<Vec<ipnet::IpNet>> {
        r.list(key).map(|items| {
            items
                .into_iter()
                .filter_map(|s| match s.parse::<ipnet::IpNet>() {
                    Ok(n) => Some(n.trunc()),
                    Err(_) => {
                        r.err(key, format_args!("'{s}' is not a CIDR"));
                        None
                    }
                })
                .collect()
        })
    };
    let endpoint_networks = nets("agent.mesh.endpoint_networks").unwrap_or_default();
    let tailscale_prefixes = nets("agent.mesh.tailscale_prefixes")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.tailscale_prefixes.clone());
    let tailscale_login_server = r.string("agent.mesh.tailscale_login_server").and_then(|u| {
        normalize_http_url(&u, false)
            .map_err(|e| r.err("agent.mesh.tailscale_login_server", e))
            .ok()
    });
    MeshConfig {
        provider,
        cidr,
        listen_port: r.int("agent.mesh.listen_port", d.listen_port, 1, 65_535),
        rotation_interval: r.duration(
            "agent.mesh.rotation_interval",
            d.rotation_interval,
            Duration::ZERO,
        ),
        avoid_cidrs,
        endpoint_networks,
        tailscale_prefixes,
        tailscale_login_server,
        tailscale_auth_key: r
            .read_file("agent.mesh.tailscale_auth_key_file")
            .map(kubeify_core::SecretString::from),
    }
}

fn build_auth(r: &mut Reader<'_>) -> AuthConfig {
    let d = AuthConfig::default();
    let session_idle_timeout = r.duration(
        "auth.session_idle_timeout",
        d.session_idle_timeout,
        secs(60),
    );
    let session_lifetime = r.duration("auth.session_lifetime", d.session_lifetime, secs(60));
    if session_lifetime < session_idle_timeout {
        r.err(
            "auth.session_lifetime",
            "must not be shorter than auth.session_idle_timeout",
        );
    }
    let password_pepper = r.read_file("auth.password_pepper_file").and_then(|s| {
        decode_master_key(&s)
            .map_err(|e| {
                r.err(
                    "auth.password_pepper_file",
                    format_args!("the pepper file {e}"),
                )
            })
            .ok()
    });
    let webauthn_rp_id = r
        .string("auth.webauthn_rp_id")
        .map(|s| s.to_ascii_lowercase());
    if let Some(id) = &webauthn_rp_id
        && (id.parse::<std::net::IpAddr>().is_ok()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    {
        r.err(
            "auth.webauthn_rp_id",
            "must be a domain name (not an IP address or URL)",
        );
    }
    let mut webauthn_origins = Vec::new();
    for o in r.list("auth.webauthn_origins").unwrap_or_default() {
        match normalize_http_url(&o, false) {
            Ok(u) => webauthn_origins.push(u),
            Err(e) => r.err("auth.webauthn_origins", e),
        }
    }
    AuthConfig {
        setup_token_hash_file: r.string("setup.token_hash_file").map(PathBuf::from),
        session_idle_timeout,
        session_lifetime,
        insecure_cookies: r.bool("auth.insecure_cookies", false),
        password_pepper,
        argon2_memory_kib: r.int(
            "auth.argon2_memory_kib",
            d.argon2_memory_kib,
            8 * 1024,
            1024 * 1024,
        ),
        argon2_iterations: r.int("auth.argon2_iterations", d.argon2_iterations, 1, 20),
        argon2_parallelism: r.int("auth.argon2_parallelism", d.argon2_parallelism, 1, 16),
        rate_limit_per_minute: r.int(
            "auth.rate_limit.per_minute",
            d.rate_limit_per_minute,
            1,
            100_000,
        ),
        rate_limit_burst: r.int("auth.rate_limit.burst", d.rate_limit_burst, 1, 100_000),
        lockout_threshold: r.int("auth.lockout_threshold", d.lockout_threshold, 1, 1000),
        lockout_ip_threshold: r.int(
            "auth.lockout_ip_threshold",
            d.lockout_ip_threshold,
            1,
            100_000,
        ),
        lockout_window: r.duration("auth.lockout_window", d.lockout_window, secs(60)),
        lockout_max: r.duration("auth.lockout_max", d.lockout_max, secs(1)),
        webauthn_rp_id,
        webauthn_origins,
        notify_new_sign_in: r.bool("auth.notify_new_sign_in", true),
    }
}

fn build_secrets(r: &mut Reader<'_>) -> SecretsConfig {
    let inline = r.is_set("secrets.master_key");
    let file = r.is_set("secrets.master_key_file");
    let master_key = match (inline, file) {
        (true, true) => {
            r.err(
                "secrets.master_key",
                "set either secrets.master_key or secrets.master_key_file, not both",
            );
            None
        }
        (true, false) => r.secret("secrets.master_key").and_then(|s| {
            decode_master_key(s.expose())
                .map_err(|e| r.err("secrets.master_key", e))
                .ok()
        }),
        (false, true) => r.read_file("secrets.master_key_file").and_then(|s| {
            decode_master_key(&s)
                .map_err(|e| r.err("secrets.master_key_file", format_args!("the key file {e}")))
                .ok()
        }),
        (false, false) => None,
    };
    let mut previous_master_keys = Vec::new();
    for path in r
        .list("secrets.previous_master_key_files")
        .unwrap_or_default()
    {
        match std::fs::read_to_string(&path) {
            Ok(text) => match decode_master_key(&text) {
                Ok(k) => previous_master_keys.push(k),
                Err(e) => r.err(
                    "secrets.previous_master_key_files",
                    format_args!("{path}: the key file {e}"),
                ),
            },
            Err(e) => r.err(
                "secrets.previous_master_key_files",
                format_args!("cannot read {path}: {e}"),
            ),
        }
    }
    let vault_transit = build_vault_transit(r);
    let provider = match r.string("secrets.master_key_provider").as_deref() {
        None => match (inline, file) {
            (true, false) => Some(MasterKeyProviderKind::Env),
            (false, true) => Some(MasterKeyProviderKind::File),
            _ => None,
        },
        Some("file") => {
            if !file {
                r.err(
                    "secrets.master_key_provider",
                    "`file` needs secrets.master_key_file",
                );
            }
            Some(MasterKeyProviderKind::File)
        }
        Some("env") => {
            if !inline {
                r.err(
                    "secrets.master_key_provider",
                    "`env` needs secrets.master_key (KUBEIFY_SECRETS_MASTER_KEY)",
                );
            }
            Some(MasterKeyProviderKind::Env)
        }
        Some("vault_transit") => {
            if inline || file {
                r.err(
                    "secrets.master_key_provider",
                    "`vault_transit` keeps the master key wrapped in the database: remove \
                     secrets.master_key / secrets.master_key_file (migrate first with \
                     `kubeify-server admin master-key migrate --to kms`)",
                );
            }
            // With an address set, build_vault_transit reported what is wrong.
            if vault_transit.is_none() && !r.is_set("secrets.vault_transit.address") {
                r.err(
                    "secrets.master_key_provider",
                    "`vault_transit` needs secrets.vault_transit.address, .key and a token or AppRole",
                );
            }
            Some(MasterKeyProviderKind::VaultTransit)
        }
        Some(other) => {
            r.err(
                "secrets.master_key_provider",
                format_args!("expected file, env or vault_transit, got '{other}'"),
            );
            None
        }
    };
    let has_current = master_key.is_some() || provider == Some(MasterKeyProviderKind::VaultTransit);
    if !has_current && !previous_master_keys.is_empty() {
        r.err(
            "secrets.previous_master_key_files",
            "requires a current master key (secrets.master_key_file)",
        );
    }
    SecretsConfig {
        provider,
        master_key,
        previous_master_keys,
        vault_transit,
    }
}

/// `secrets.vault_transit.*`: `None` when no address is set (or on errors,
/// which are reported).
fn build_vault_transit(r: &mut Reader<'_>) -> Option<VaultTransitConfig> {
    const K: &str = "secrets.vault_transit";
    let address = r.string("secrets.vault_transit.address");
    let mount = r
        .string("secrets.vault_transit.mount")
        .unwrap_or_else(|| "transit".to_owned());
    let key = r.string("secrets.vault_transit.key");
    let namespace = r.string("secrets.vault_transit.namespace");
    let token = r.secret("secrets.vault_transit.token");
    let token_file = r
        .text("secrets.vault_transit.token_file", Kind::Path)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let approle_mount = r
        .string("secrets.vault_transit.approle_mount")
        .unwrap_or_else(|| "approle".to_owned());
    let role_id_inline = r.string("secrets.vault_transit.role_id");
    let role_id_file = r.is_set("secrets.vault_transit.role_id_file");
    let role_id = if role_id_file {
        if role_id_inline.is_some() {
            r.err(
                "secrets.vault_transit.role_id",
                "set either secrets.vault_transit.role_id or role_id_file, not both",
            );
        }
        r.read_file("secrets.vault_transit.role_id_file")
            .map(|s| s.trim().to_owned())
    } else {
        role_id_inline
    };
    let secret_id_file = r
        .text("secrets.vault_transit.secret_id_file", Kind::Path)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let ca_file = r
        .text("secrets.vault_transit.ca_file", Kind::Path)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let timeout = r.duration(
        "secrets.vault_transit.timeout",
        Duration::from_secs(10),
        Duration::from_millis(100),
    );
    let retries = r.int("secrets.vault_transit.retries", 3_u32, 0, 10);
    let allow_insecure_http = r.bool("secrets.vault_transit.allow_insecure_http", false);

    let Some(address) = address else {
        let any = [
            "secrets.vault_transit.key",
            "secrets.vault_transit.token",
            "secrets.vault_transit.token_file",
            "secrets.vault_transit.role_id",
            "secrets.vault_transit.role_id_file",
            "secrets.vault_transit.secret_id_file",
        ]
        .into_iter()
        .find(|k| r.is_set(k));
        if let Some(k) = any {
            r.err(k, "needs secrets.vault_transit.address");
        }
        return None;
    };
    let mut ok = true;
    let address = match normalize_http_url(&address, false) {
        // The Vault token and the unwrapped master key cross this
        // connection: cleartext only with the explicit development opt-in.
        Ok(a) if !allow_insecure_http && !is_https_url(&a) => {
            r.err(
                "secrets.vault_transit.address",
                "must be an https:// URL (the Vault token and the unwrapped master key \
                 cross this connection); for a local development server only, set \
                 secrets.vault_transit.allow_insecure_http = true",
            );
            None
        }
        Ok(a) => Some(a),
        Err(e) => {
            r.err("secrets.vault_transit.address", e);
            None
        }
    };
    for (name, value) in [("mount", &mount), ("approle_mount", &approle_mount)] {
        if !valid_vault_path(value) {
            r.err(
                &format!("{K}.{name}"),
                "must be a Vault mount path (letters, digits, '-', '_', '/')",
            );
            ok = false;
        }
    }
    let key = match key {
        Some(k) if valid_vault_path(&k) && !k.contains('/') => Some(k),
        Some(_) => {
            r.err(
                "secrets.vault_transit.key",
                "must be a Transit key name (letters, digits, '-', '_')",
            );
            None
        }
        None => {
            r.err("secrets.vault_transit.key", "is required with an address");
            None
        }
    };
    let auth = match (token, token_file, role_id, secret_id_file) {
        (Some(t), None, None, None) => Some(VaultAuth::Token(kubeify_core::SecretString::new(
            t.expose().trim().to_owned(),
        ))),
        (None, Some(f), None, None) => Some(VaultAuth::TokenFile(PathBuf::from(f))),
        (None, None, Some(role_id), Some(secret_id_file)) => Some(VaultAuth::AppRole {
            mount: approle_mount,
            role_id: kubeify_core::SecretString::new(role_id),
            secret_id_file: PathBuf::from(secret_id_file),
        }),
        (None, None, None, None) => {
            r.err(
                "secrets.vault_transit.address",
                "needs a token (secrets.vault_transit.token_file) or AppRole \
                 (secrets.vault_transit.role_id + secret_id_file)",
            );
            None
        }
        _ => {
            r.err(
                "secrets.vault_transit.address",
                "set exactly one of: token, token_file, or AppRole (role_id + secret_id_file)",
            );
            None
        }
    };
    if let Some(ns) = &namespace
        && !valid_vault_path(ns)
    {
        r.err(
            "secrets.vault_transit.namespace",
            "must be a namespace path (letters, digits, '-', '_', '/')",
        );
        ok = false;
    }
    match (address, key, auth) {
        (Some(address), Some(key), Some(auth)) if ok => Some(VaultTransitConfig {
            address,
            mount: mount.trim_matches('/').to_owned(),
            key,
            namespace,
            auth,
            ca_file,
            timeout,
            retries,
        }),
        _ => None,
    }
}

/// Whether a normalized URL uses `https://` (scheme compared
/// case-insensitively).
fn is_https_url(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// A Vault path segment list: ASCII letters, digits, `-`, `_`, `.`, `/`
/// (no `..`, not empty).
fn valid_vault_path(s: &str) -> bool {
    let t = s.trim_matches('/');
    !t.is_empty()
        && !t
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn build_server(r: &mut Reader<'_>, warnings: &mut Vec<String>) -> ServerConfig {
    let default_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
    let listen = match r.text("server.listen", Kind::Addr) {
        None => default_listen,
        Some(s) => s.trim().parse().unwrap_or_else(|_| {
            r.err(
                "server.listen",
                format_args!("expected ip:port (e.g. 127.0.0.1:8080), got '{s}'"),
            );
            default_listen
        }),
    };
    let allow_public_bind = r.bool("server.allow_public_bind", false);
    match classify_bind(listen.ip()) {
        BindScope::Private => {}
        scope @ (BindScope::Unspecified | BindScope::Public) => {
            let what = if scope == BindScope::Unspecified {
                "the unspecified address (all interfaces)"
            } else {
                "a public address"
            };
            if allow_public_bind {
                warnings.push(format!(
                    "{LISTEN_WARNING_PREFIX}listening on {listen}, {what}. The Kubeify API must only \
                     be reachable on localhost or the private mesh; make sure a firewall or an \
                     isolated container network enforces that (server.allow_public_bind is set)."
                ));
            } else {
                r.err(
                    "server.listen",
                    format_args!(
                        "{listen} is {what}; the API may only bind loopback or private/mesh addresses. \
                         Set server.allow_public_bind=true (KUBEIFY_SERVER_ALLOW_PUBLIC_BIND) only if \
                         the port is otherwise unreachable from the internet (e.g. an isolated \
                         container network)"
                    ),
                );
            }
        }
    }

    let public_base_url = r.string("server.public_base_url").and_then(|u| {
        normalize_http_url(&u, false)
            .map_err(|e| r.err("server.public_base_url", e))
            .ok()
    });
    let instance_id = r.string("server.instance_id").and_then(|s| {
        s.parse::<InstanceId>()
            .map_err(|_| r.err("server.instance_id", "expected a UUID"))
            .ok()
    });
    let data_dir = r
        .string("server.data_dir")
        .map_or_else(|| PathBuf::from("/var/lib/kubeify"), PathBuf::from);

    let trusted_proxies = r
        .list("server.rate_limit.trusted_proxies")
        .unwrap_or_else(|| vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()])
        .into_iter()
        .filter_map(|s| {
            parse_net(&s)
                .map_err(|()| {
                    r.err(
                        "server.rate_limit.trusted_proxies",
                        format_args!("'{s}' is not an IP address or CIDR"),
                    );
                })
                .ok()
        })
        .collect();

    ServerConfig {
        listen,
        allow_public_bind,
        public_base_url,
        instance_id,
        data_dir,
        request_timeout: r.duration(
            "server.request_timeout",
            secs(30),
            Duration::from_millis(100),
        ),
        trusted_ai_base_url: r
            .string("server.trusted_ai_base_url")
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| match parse_ai_base_url(&v) {
                Some(url) => Some(url.as_str().trim_end_matches('/').to_owned()),
                None => {
                    r.err(
                        "server.trusted_ai_base_url",
                        "expected an HTTP(S) base URL without credentials, query or fragment",
                    );
                    None
                }
            }),
        body_limit: r.int(
            "server.body_limit",
            2 * 1024 * 1024,
            1024,
            1024 * 1024 * 1024,
        ),
        shutdown_timeout: r.duration("server.shutdown_timeout", secs(30), Duration::ZERO),
        stream_recheck_interval: {
            let d = r.duration("server.stream_recheck_interval", secs(30), secs(1));
            if d > secs(60) {
                r.err("server.stream_recheck_interval", "must be at most 60s");
            }
            d
        },
        dev_endpoints: r.bool("server.dev_endpoints", false),
        // Unset: the image's copy; set but empty: API only.
        web_root: match r.text("server.web_root", Kind::Str) {
            None => Some(PathBuf::from(crate::http::ui::DEFAULT_WEB_ROOT)),
            Some(s) if s.trim().is_empty() => None,
            Some(s) => Some(PathBuf::from(s.trim())),
        },
        rate_limit: RateLimitConfig {
            enabled: r.bool("server.rate_limit.enabled", true),
            per_second: r.int("server.rate_limit.per_second", 20_u32, 1, 1_000_000),
            burst: r.int("server.rate_limit.burst", 50_u32, 1, 1_000_000),
            trusted_proxies,
        },
    }
}

fn build_database(r: &mut Reader<'_>, warnings: &mut Vec<String>) -> Option<DatabaseConfig> {
    let url = database_url(r);
    let allow_insecure_tls = r.bool("database.allow_insecure_tls", false);
    if let Some(u) = &url {
        check_database_tls(r, warnings, u.expose(), allow_insecure_tls);
    }
    let max_connections = r.int("database.max_connections", 20_u32, 1, 10_000);
    let min_connections = r.int(
        "database.min_connections",
        DEFAULT_MIN_CONNECTIONS.min(max_connections),
        0,
        10_000,
    );
    if min_connections > max_connections {
        r.err(
            "database.min_connections",
            "must not exceed database.max_connections",
        );
    }
    let cfg = DatabaseConfig {
        url: url.unwrap_or_else(|| Secret::new("")),
        max_connections,
        min_connections,
        acquire_timeout: r.duration(
            "database.acquire_timeout",
            secs(10),
            Duration::from_millis(100),
        ),
        statement_timeout: r.duration_opt("database.statement_timeout"),
        connect_timeout: r.duration("database.connect_timeout", secs(60), Duration::ZERO),
        run_migrations: r.bool("database.run_migrations", true),
        migration_lock_timeout: r.duration("database.migration_lock_timeout", secs(300), secs(1)),
    };
    Some(cfg)
}

/// Refuses a database URL that may fall back to plaintext towards a host
/// on a public network (unless `database.allow_insecure_tls`), and warns
/// when TLS is on but the server's certificate is not fully verified
/// ([`kubeify_core::pgtls`]). The message never contains the password.
fn check_database_tls(
    r: &mut Reader<'_>,
    warnings: &mut Vec<String>,
    url: &str,
    allow_insecure: bool,
) {
    use kubeify_core::pgtls::{TlsVerdict, assess};
    match assess(url) {
        TlsVerdict::Ok => {}
        TlsVerdict::Weak(m) => warnings.push(format!("INSECURE DATABASE CONNECTION: {m}")),
        TlsVerdict::Insecure(m) if allow_insecure => warnings.push(format!(
            "INSECURE DATABASE CONNECTION (allowed by database.allow_insecure_tls): {m}"
        )),
        TlsVerdict::Insecure(m) => r.errors.push(format!(
            "database: {m}. To accept this risk anyway, set database.allow_insecure_tls = true \
             (KUBEIFY_DATABASE_ALLOW_INSECURE_TLS=true)"
        )),
    }
}

const PART_KEYS: &[&str] = &[
    "database.host",
    "database.port",
    "database.user",
    "database.password",
    "database.password_file",
    "database.name",
    "database.sslmode",
];

fn database_url(r: &mut Reader<'_>) -> Option<Secret> {
    let has_url = r.is_set("database.url");
    let has_url_file = r.is_set("database.url_file");
    let parts_set: Vec<&str> = PART_KEYS.iter().copied().filter(|k| r.is_set(k)).collect();

    if has_url && has_url_file {
        r.err(
            "database.url",
            "set either database.url or database.url_file, not both",
        );
        return None;
    }
    if has_url || has_url_file {
        if !parts_set.is_empty() {
            r.err(
                "database.url",
                format_args!(
                    "a full URL is set, so these must not be: {}",
                    parts_set.join(", ")
                ),
            );
            return None;
        }
        let url = if has_url {
            r.secret("database.url")
        } else {
            r.read_file("database.url_file").map(Secret)
        };
        let key = if has_url {
            "database.url"
        } else {
            "database.url_file"
        };
        let Some(url) = url else {
            r.err(key, "must not be empty");
            return None;
        };
        let lower = url.expose().to_ascii_lowercase();
        if !(lower.starts_with("postgres://") || lower.starts_with("postgresql://")) {
            // Don't echo the value: it may contain a password.
            r.err(key, "must start with postgres:// or postgresql://");
            return None;
        }
        return Some(url);
    }

    let Some(host) = r.string("database.host") else {
        r.errors.push(
            "database: no connection configured; set database.url (KUBEIFY_DATABASE_URL), \
             database.url_file (KUBEIFY_DATABASE_URL_FILE), or database.host and friends"
                .to_owned(),
        );
        return None;
    };
    let port = r.int("database.port", 5432_u16, 1, u16::MAX);
    let user = r
        .string("database.user")
        .unwrap_or_else(|| "kubeify".to_owned());
    let name = r
        .string("database.name")
        .unwrap_or_else(|| "kubeify".to_owned());
    let password = match (
        r.is_set("database.password"),
        r.is_set("database.password_file"),
    ) {
        (true, true) => {
            r.err(
                "database.password",
                "set either database.password or database.password_file, not both",
            );
            None
        }
        (true, false) => r.secret("database.password").map(|s| s.0),
        (false, true) => r.read_file("database.password_file"),
        (false, false) => None,
    };
    let sslmode = r.string("database.sslmode");
    if let Some(mode) = &sslmode
        && ![
            "disable",
            "allow",
            "prefer",
            "require",
            "verify-ca",
            "verify-full",
        ]
        .contains(&mode.as_str())
    {
        r.err("database.sslmode", format_args!("unknown sslmode '{mode}'"));
    }

    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let mut url = format!("postgres://{}", percent_encode(&user));
    if let Some(pw) = password {
        url.push(':');
        url.push_str(&percent_encode(&pw));
    }
    url.push_str(&format!("@{host_part}:{port}/{}", percent_encode(&name)));
    if let Some(mode) = sslmode {
        url.push_str(&format!("?sslmode={mode}"));
    }
    Some(Secret(url))
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn build_log(r: &mut Reader<'_>) -> LogConfig {
    let format = match r.string("log.format").as_deref() {
        None | Some("auto") => LogFormat::Auto,
        Some("json") => LogFormat::Json,
        Some("pretty") => LogFormat::Pretty,
        Some(other) => {
            r.err(
                "log.format",
                format_args!("expected json, pretty or auto, got '{other}'"),
            );
            LogFormat::Auto
        }
    };
    let level = r.string("log.level").unwrap_or_else(|| "info".to_owned());
    if let Err(e) = tracing_subscriber::EnvFilter::builder().parse(&level) {
        r.err("log.level", format_args!("invalid filter '{level}': {e}"));
    }
    LogConfig { format, level }
}

/// Canonicalize operator and user endpoints with the same URL parser as the client.
pub(crate) fn parse_ai_base_url(raw: &str) -> Option<url::Url> {
    let raw = raw.trim();
    if raw.len() > 2048 || raw.chars().any(char::is_control) {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0))
    .then_some(url)
}

/// Validates an absolute http(s) URL and strips a trailing slash.
/// Credentials in the URL (`user:pass@`) are only accepted when
/// `allow_userinfo` (they are redacted in `Debug` output).
fn normalize_http_url(s: &str, allow_userinfo: bool) -> Result<String, String> {
    let uri: http::Uri = s
        .parse()
        .map_err(|_| format!("'{}' is not a valid URL", redact_url_userinfo(s)))?;
    let scheme_ok = matches!(uri.scheme_str(), Some("http" | "https"));
    if !scheme_ok || uri.authority().is_none() {
        return Err(format!(
            "'{}' must be an absolute http:// or https:// URL",
            redact_url_userinfo(s)
        ));
    }
    if !allow_userinfo && uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("must not contain credentials (user:password@)".to_owned());
    }
    if uri.query().is_some() {
        return Err(format!(
            "'{}' must not contain a query string",
            redact_url_userinfo(s)
        ));
    }
    Ok(s.trim_end_matches('/').to_owned())
}

/// Replaces the userinfo of `scheme://user:pass@host/...` with `***`.
#[must_use]
pub fn redact_url_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
        None => url.to_owned(),
    }
}

/// OTLP/HTTP endpoints are used verbatim by the exporter: append the traces
/// path when only a collector base URL was given.
fn otlp_traces_url(base: &str) -> String {
    if base.ends_with("/v1/traces") {
        base.to_owned()
    } else {
        format!("{base}/v1/traces")
    }
}

fn parse_net(s: &str) -> Result<IpNet, ()> {
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net);
    }
    s.parse::<IpAddr>().map(IpNet::from).map_err(|_| ())
}

/// How exposed a bind address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindScope {
    /// Loopback, RFC 1918, CGNAT (Tailscale), link-local, ULA.
    Private,
    /// `0.0.0.0` / `::`.
    Unspecified,
    /// Anything else.
    Public,
}

/// Classifies a bind address per decision D7 (API only on localhost/mesh).
#[must_use]
pub fn classify_bind(ip: IpAddr) -> BindScope {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_v4(v4);
            }
            if v6.is_unspecified() {
                BindScope::Unspecified
            } else if v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local() {
                BindScope::Private
            } else {
                BindScope::Public
            }
        }
    }
}

fn classify_v4(ip: Ipv4Addr) -> BindScope {
    let cgnat = ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64;
    if ip.is_unspecified() {
        BindScope::Unspecified
    } else if ip.is_loopback() || ip.is_private() || ip.is_link_local() || cgnat {
        BindScope::Private
    } else {
        BindScope::Public
    }
}

/// Renders [`KEYS`] as a Markdown table (for docs).
#[must_use]
pub fn reference_markdown() -> String {
    let mut out = String::from(
        "| Key | Environment variable | Type | Default | Description |\n|---|---|---|---|---|\n",
    );
    for k in KEYS {
        let default = if k.default.is_empty() {
            "—".to_owned()
        } else {
            format!("`{}`", k.default)
        };
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} |\n",
            k.name,
            k.env_name(),
            k.kind.label(),
            default,
            k.help
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn write(dir: &tempfile::TempDir, name: &str, contents: &str) -> PathBuf {
        let p = dir.path().join(name);
        std::fs::write(&p, contents).unwrap();
        p
    }

    fn errors(res: Result<Loaded, ConfigError>) -> Vec<String> {
        match res {
            Err(ConfigError::Invalid(e)) => e,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    const DB: (&str, &str) = ("KUBEIFY_DATABASE_URL", "postgres://u:hunter2@db/k");

    /// n76: `cloudflare.api_url`, with the old `certs.cloudflare_api_url`
    /// still read (and a warning) when the new key is not set.
    #[test]
    fn cloudflare_api_url_and_its_old_name() {
        let l = load_from(None, &env(&[DB])).unwrap();
        assert_eq!(l.config.cloudflare.api_url, DEFAULT_CLOUDFLARE_API_URL);
        assert_eq!(
            l.config.cloudflare.check_interval,
            Duration::from_secs(86_400)
        );
        let old = ("KUBEIFY_CERTS_CLOUDFLARE_API_URL", "http://127.0.0.1:9/");
        let l = load_from(None, &env(&[DB, old])).unwrap();
        assert_eq!(l.config.cloudflare.api_url, "http://127.0.0.1:9");
        assert!(
            l.warnings.iter().any(|w| w.contains("deprecated")),
            "{:?}",
            l.warnings
        );
        let new = ("KUBEIFY_CLOUDFLARE_API_URL", "http://127.0.0.1:10");
        let l = load_from(None, &env(&[DB, old, new])).unwrap();
        assert_eq!(l.config.cloudflare.api_url, "http://127.0.0.1:10");
        let e = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_CLOUDFLARE_API_URL", "ftp://x")]),
        ));
        assert!(e.iter().any(|e| e.contains("cloudflare.api_url")), "{e:?}");
    }

    /// Council R4 (DS 7–8 N15): `agent.write_hold` covers the agent's
    /// never-interrupt window unless a test overrides the check.
    #[test]
    fn write_hold_covers_the_agent_window() {
        let l = load_from(None, &env(&[DB])).unwrap();
        assert!(l.config.agent.write_hold >= crate::agents::AGENT_WRITE_WINDOW);
        let short = ("KUBEIFY_AGENT_WRITE_HOLD", "60s");
        let e = errors(load_from(None, &env(&[DB, short])));
        assert!(
            e.iter()
                .any(|e| e.contains("agent.write_hold") && e.contains("362m")),
            "{e:?}"
        );
        let l = load_from(None, &env(&[DB, ("KUBEIFY_AGENT_WRITE_HOLD", "362m")])).unwrap();
        assert_eq!(l.config.agent.write_hold, crate::agents::AGENT_WRITE_WINDOW);
        let l = load_from(
            None,
            &env(&[DB, short, ("KUBEIFY_AGENT_WRITE_HOLD_UNCHECKED", "true")]),
        )
        .unwrap();
        assert_eq!(l.config.agent.write_hold, Duration::from_secs(60));
    }

    #[test]
    fn master_key_from_env_or_file_never_echoed() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let l = load_from(None, &env(&[DB, ("KUBEIFY_SECRETS_MASTER_KEY", key)])).unwrap();
        assert_eq!(l.config.secrets.master_key.as_ref().unwrap().len(), 32);
        assert!(!format!("{:?}", l.config).contains(key));

        let dir = tempfile::tempdir().unwrap();
        let file = write(&dir, "master.key", &format!("{key}\n"));
        let old = write(
            &dir,
            "old.key",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        );
        let l = load_from(
            None,
            &env(&[
                DB,
                ("KUBEIFY_SECRETS_MASTER_KEY_FILE", file.to_str().unwrap()),
                (
                    "KUBEIFY_SECRETS_PREVIOUS_MASTER_KEY_FILES",
                    old.to_str().unwrap(),
                ),
            ]),
        )
        .unwrap();
        assert!(l.config.secrets.master_key.is_some());
        assert_eq!(l.config.secrets.previous_master_keys.len(), 1);

        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SECRETS_MASTER_KEY", "c2hvcnQ=")]),
        ));
        assert!(errs[0].contains("32 bytes"), "{errs:?}");
        assert!(!errs[0].contains("c2hvcnQ"));
        let errs = errors(load_from(
            None,
            &env(&[
                DB,
                ("KUBEIFY_SECRETS_MASTER_KEY", key),
                ("KUBEIFY_SECRETS_MASTER_KEY_FILE", file.to_str().unwrap()),
            ]),
        ));
        assert!(errs[0].contains("not both"), "{errs:?}");
        // No key at all is allowed (secret storage is then unavailable).
        assert!(
            load_from(None, &env(&[DB]))
                .unwrap()
                .config
                .secrets
                .master_key
                .is_none()
        );
    }

    #[test]
    fn vault_transit_requires_https_unless_dev_opt_in() {
        let base = [
            DB,
            ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit"),
            ("KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS", "http://vault:8200"),
            ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "kubeify"),
            ("KUBEIFY_SECRETS_VAULT_TRANSIT_TOKEN", "s.tok"),
        ];
        // Cleartext refused by default (the token and the unwrapped
        // master key would cross it).
        let errs = errors(load_from(None, &env(&base)));
        assert!(
            errs.iter()
                .any(|e| e.contains("secrets.vault_transit.address") && e.contains("https://")),
            "{errs:?}"
        );
        let mut upper = base.to_vec();
        upper[2] = (
            "KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS",
            "HTTPS://vault:8200",
        );
        assert!(load_from(None, &env(&upper)).is_ok());
        // An explicit false is the default.
        let mut off = base.to_vec();
        off.push(("KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP", "false"));
        assert!(load_from(None, &env(&off)).is_err());
        // The development opt-in accepts it, with a warning at every start.
        let mut dev = base.to_vec();
        dev.push(("KUBEIFY_SECRETS_VAULT_TRANSIT_ALLOW_INSECURE_HTTP", "true"));
        let l = load_from(None, &env(&dev)).unwrap();
        assert_eq!(
            l.config.secrets.vault_transit.unwrap().address,
            "http://vault:8200"
        );
        assert!(
            l.warnings
                .iter()
                .any(|w| w.contains("allow_insecure_http") && w.contains("cleartext")),
            "{:?}",
            l.warnings
        );
        // https never warns.
        let mut tls = dev.clone();
        tls[2] = (
            "KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS",
            "https://vault:8200",
        );
        let l = load_from(None, &env(&tls)).unwrap();
        assert!(!l.warnings.iter().any(|w| w.contains("allow_insecure_http")));
    }

    #[test]
    fn master_key_providers_and_vault_transit() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let dir = tempfile::tempdir().unwrap();
        let file = write(&dir, "master.key", key);
        let secret_id = write(&dir, "secret-id", "sid");
        let role_id = write(&dir, "role-id", "rid\n");
        // Inferred providers.
        let l = load_from(None, &env(&[DB, ("KUBEIFY_SECRETS_MASTER_KEY", key)])).unwrap();
        assert_eq!(l.config.secrets.provider, Some(MasterKeyProviderKind::Env));
        let f = ("KUBEIFY_SECRETS_MASTER_KEY_FILE", file.to_str().unwrap());
        let l = load_from(None, &env(&[DB, f])).unwrap();
        assert_eq!(l.config.secrets.provider, Some(MasterKeyProviderKind::File));
        assert!(l.config.secrets.vault_transit.is_none());
        assert_eq!(
            load_from(None, &env(&[DB]))
                .unwrap()
                .config
                .secrets
                .provider,
            None
        );

        // vault_transit with a token (redacted) and defaults.
        let vt = [
            DB,
            ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit"),
            (
                "KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS",
                "https://vault.internal:8200/",
            ),
            ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "kubeify"),
            ("KUBEIFY_SECRETS_VAULT_TRANSIT_TOKEN", "s.supersecret"),
        ];
        let l = load_from(None, &env(&vt)).unwrap();
        let s = &l.config.secrets;
        assert_eq!(s.provider, Some(MasterKeyProviderKind::VaultTransit));
        let v = s.vault_transit.as_ref().unwrap();
        assert_eq!(v.address, "https://vault.internal:8200");
        assert_eq!(v.kms_key(), "transit/kubeify");
        assert_eq!(v.timeout, Duration::from_secs(10));
        assert_eq!(v.retries, 3);
        assert!(matches!(v.auth, VaultAuth::Token(_)));
        assert!(!format!("{:?}", l.config).contains("supersecret"));

        // AppRole with a role ID file, namespace, custom mounts.
        let l = load_from(
            None,
            &env(&[
                DB,
                ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit"),
                (
                    "KUBEIFY_SECRETS_VAULT_TRANSIT_ADDRESS",
                    "https://10.0.0.5:8200",
                ),
                ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "kubeify"),
                ("KUBEIFY_SECRETS_VAULT_TRANSIT_MOUNT", "kms/transit"),
                ("KUBEIFY_SECRETS_VAULT_TRANSIT_NAMESPACE", "team-a/prod"),
                (
                    "KUBEIFY_SECRETS_VAULT_TRANSIT_ROLE_ID_FILE",
                    role_id.to_str().unwrap(),
                ),
                (
                    "KUBEIFY_SECRETS_VAULT_TRANSIT_SECRET_ID_FILE",
                    secret_id.to_str().unwrap(),
                ),
            ]),
        )
        .unwrap();
        let v = l.config.secrets.vault_transit.unwrap();
        assert_eq!(v.kms_key(), "kms/transit/kubeify");
        assert_eq!(v.namespace.as_deref(), Some("team-a/prod"));
        match &v.auth {
            VaultAuth::AppRole { mount, role_id, .. } => {
                assert_eq!(mount, "approle");
                assert_eq!(role_id.expose(), "rid");
            }
            other => panic!("{other:?}"),
        }

        // Vault settings next to a key file (before `migrate --to kms`).
        let mut both = vt.to_vec();
        both[1] = ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "file");
        both.push(f);
        let l = load_from(None, &env(&both)).unwrap();
        assert_eq!(l.config.secrets.provider, Some(MasterKeyProviderKind::File));
        assert!(l.config.secrets.vault_transit.is_some());

        // Errors.
        let mut with_file = vt.to_vec();
        with_file.push(f);
        let errs = errors(load_from(None, &env(&with_file)));
        assert!(errs.iter().any(|e| e.contains("remove")), "{errs:?}");
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "vault_transit")]),
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("needs secrets.vault_transit")),
            "{errs:?}"
        );
        let mut two_auths = vt.to_vec();
        two_auths.push(("KUBEIFY_SECRETS_VAULT_TRANSIT_ROLE_ID", "r"));
        let errs = errors(load_from(None, &env(&two_auths)));
        assert!(errs.iter().any(|e| e.contains("exactly one")), "{errs:?}");
        assert!(!errs.iter().any(|e| e.contains("supersecret")));
        let mut bad_key = vt.to_vec();
        bad_key[3] = ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "../sys");
        let errs = errors(load_from(None, &env(&bad_key)));
        assert!(
            errs.iter().any(|e| e.contains("Transit key name")),
            "{errs:?}"
        );
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SECRETS_VAULT_TRANSIT_KEY", "kubeify")]),
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("needs secrets.vault_transit.address")),
            "{errs:?}"
        );
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "aws")]),
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("expected file, env or vault_transit")),
            "{errs:?}"
        );
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SECRETS_MASTER_KEY_PROVIDER", "file")]),
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("needs secrets.master_key_file")),
            "{errs:?}"
        );
    }

    /// Council R2 (GLM 5 N1): the edge's HTTPS port moves off 443 only
    /// when the installer's Traefik no longer publishes 443.
    #[test]
    fn edge_https_port_needs_the_join_port_off_443() {
        let edge = ("KUBEIFY_DEPLOY_EDGE_WEBSECURE_PORT", "8443");
        let errs = errors(load_from(
            None,
            &env(&[DB, edge, ("KUBEIFY_AGENT_JOIN_ADDRESS", "203.0.113.7:443")]),
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("deploy.edge_websecure_port")),
            "{errs:?}"
        );
        let errs = errors(load_from(
            None,
            &env(&[
                DB,
                edge,
                ("KUBEIFY_AGENT_JOIN_ADDRESS", "panel.example.com"),
            ]),
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("deploy.edge_websecure_port")),
            "{errs:?}"
        );
        let c = load_from(
            None,
            &env(&[DB, edge, ("KUBEIFY_AGENT_JOIN_ADDRESS", "203.0.113.7:8443")]),
        )
        .unwrap()
        .config;
        assert_eq!(c.deploy.edge_websecure_port, 8443);
    }

    #[test]
    fn trusted_ai_url_matches_the_normalized_provider_url() {
        let key = "KUBEIFY_SERVER_TRUSTED_AI_BASE_URL";
        let loaded = load_from(None, &env(&[DB, (key, "http://AI.internal:80/v1/")])).unwrap();
        assert_eq!(
            loaded.config.server.trusted_ai_base_url.as_deref(),
            Some("http://ai.internal/v1")
        );
        assert!(load_from(None, &env(&[DB, (key, "https://ai.internal/v1#fragment")])).is_err());
    }

    #[test]
    fn defaults_with_only_a_database() {
        let l = load_from(None, &env(&[DB])).unwrap();
        let c = l.config;
        assert_eq!(c.server.listen, "127.0.0.1:8080".parse().unwrap());
        assert!(!c.server.dev_endpoints);
        assert!(c.server.rate_limit.enabled);
        assert_eq!(c.server.rate_limit.trusted_proxies.len(), 2);
        assert_eq!(c.database.max_connections, 20);
        assert_eq!(c.log.format, LogFormat::Auto);
        assert_eq!(c.jobs.retention, Duration::from_secs(7 * 86_400));
        assert!(c.telemetry.metrics);
        assert!(c.telemetry.otlp_endpoint.is_none());
        assert!(l.warnings.is_empty());
    }

    #[test]
    fn vulnerability_remediation_requires_explicit_repository_ids() {
        let key = "KUBEIFY_DEPLOY_VULNERABILITY_REMEDIATION";
        let id = uuid::Uuid::now_v7();
        let repos = |value: &str| {
            load_from(None, &env(&[DB, (key, value)]))
                .map(|loaded| loaded.config.deploy.vulnerability_remediation)
        };
        assert!(repos("").unwrap().is_empty());
        assert_eq!(
            repos(&format!("{id}:42, {id}:81")).unwrap(),
            [(id, 42), (id, 81)]
        );
        assert!(repos("123:456").is_err());
        assert!(repos(&format!("{id}:0")).is_err());
        assert!(repos(&format!("{id}:*")).is_err());
    }

    #[test]
    fn job_classes_default_and_overrides() {
        let c = load_from(None, &env(&[DB])).unwrap().config;
        let class = |c: &Config, n: &str| c.jobs.classes.iter().find(|x| x.name == n).cloned();
        let workload = class(&c, "workload").unwrap();
        assert_eq!((workload.concurrency, workload.per_key_limit), (4, Some(2)));
        assert!(workload.kinds.iter().any(|k| k == "deploy.run"));
        let acme = class(&c, "acme").unwrap();
        assert_eq!((acme.concurrency, acme.per_key_limit), (3, Some(1)));
        assert!(acme.kinds.iter().any(|k| k == "cert.issue"));

        let c = load_from(
            None,
            &env(&[
                DB,
                (
                    "KUBEIFY_JOBS_CLASSES",
                    "workload=8/3, control=6, delivery=3/0, slow=1",
                ),
                ("KUBEIFY_JOBS_CLASS_KINDS", "cron.run=slow"),
            ]),
        )
        .unwrap()
        .config;
        let workload = class(&c, "workload").unwrap();
        assert_eq!((workload.concurrency, workload.per_key_limit), (8, Some(3)));
        assert!(!workload.kinds.iter().any(|k| k == "cron.run"));
        assert_eq!(class(&c, "control").unwrap().concurrency, 6);
        assert_eq!(class(&c, "control").unwrap().per_key_limit, None);
        assert_eq!(class(&c, "delivery").unwrap().per_key_limit, None);
        assert_eq!(class(&c, "slow").unwrap().kinds, ["cron.run"]);

        for (k, v) in [
            ("KUBEIFY_JOBS_CLASSES", "workload"),
            ("KUBEIFY_JOBS_CLASSES", "workload=0"),
            ("KUBEIFY_JOBS_CLASSES", "general=2"),
            ("KUBEIFY_JOBS_CLASSES", "Bad=2"),
            ("KUBEIFY_JOBS_CLASS_KINDS", "cron.run=nope"),
            ("KUBEIFY_JOBS_CLASS_KINDS", "cron.run"),
        ] {
            let errs = errors(load_from(None, &env(&[DB, (k, v)])));
            assert!(
                errs.iter().any(|e| e.contains("jobs.class")),
                "{k}={v}: {errs:?}"
            );
        }
    }

    #[test]
    fn layering_env_overrides_file_overrides_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            &dir,
            "server.toml",
            r#"
            [server]
            listen = "10.0.0.5:9000"
            request_timeout = "45s"
            [server.rate_limit]
            per_second = 7
            trusted_proxies = ["172.16.0.0/12"]
            [database]
            url = "postgres://file:pw@db/k"
            max_connections = 5
            [jobs]
            concurrency = 2
            retention = "2d"
            "#,
        );
        let l = load_from(
            Some(&path),
            &env(&[
                ("KUBEIFY_DATABASE_MAX_CONNECTIONS", "9"),
                ("KUBEIFY_JOBS_CONCURRENCY", "3"),
                (
                    "KUBEIFY_SERVER_RATE_LIMIT_TRUSTED_PROXIES",
                    "10.1.0.0/16, 10.2.0.1",
                ),
            ]),
        )
        .unwrap();
        let c = l.config;
        assert_eq!(l.file.as_deref(), Some(path.as_path()));
        assert_eq!(c.server.listen, "10.0.0.5:9000".parse().unwrap());
        assert_eq!(c.server.request_timeout, Duration::from_secs(45));
        assert_eq!(c.server.rate_limit.per_second, 7);
        assert_eq!(
            c.server.rate_limit.trusted_proxies,
            vec![
                "10.1.0.0/16".parse::<IpNet>().unwrap(),
                "10.2.0.1/32".parse().unwrap()
            ]
        );
        assert_eq!(c.database.max_connections, 9);
        assert_eq!(c.database.url.expose(), "postgres://file:pw@db/k");
        assert_eq!(c.jobs.concurrency, 3);
        assert_eq!(c.jobs.retention, Duration::from_secs(2 * 86_400));
    }

    #[test]
    fn reports_every_problem_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            &dir,
            "bad.toml",
            r#"
            bogus = 1
            [server]
            listen = "nope"
            request_timeout = "5 parsecs"
            [log]
            format = "xml"
            "#,
        );
        let errs = errors(load_from(
            Some(&path),
            &env(&[
                ("KUBEIFY_JOBS_CONCURRENCY", "0"),
                ("KUBEIFY_TELEMETRY_METRICS", "maybe"),
            ]),
        ));
        let joined = errs.join("\n");
        for needle in [
            "bogus: unknown setting",
            "server.listen (from config file)",
            "server.request_timeout",
            "log.format",
            "jobs.concurrency (from KUBEIFY_JOBS_CONCURRENCY): must be between 1 and 256",
            "telemetry.metrics (from KUBEIFY_TELEMETRY_METRICS)",
            "database: no connection configured",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in:\n{joined}");
        }
    }

    #[test]
    fn missing_explicit_file_is_an_error() {
        let res = load_from(Some(Path::new("/nonexistent/kubeify.toml")), &env(&[DB]));
        assert!(matches!(res, Err(ConfigError::File { .. })));
    }

    #[test]
    fn public_and_unspecified_binds_need_override() {
        for addr in [
            "0.0.0.0:8080",
            "[::]:8080",
            "8.8.8.8:8080",
            "[2001:db8::1]:80",
        ] {
            let errs = errors(load_from(
                None,
                &env(&[DB, ("KUBEIFY_SERVER_LISTEN", addr)]),
            ));
            assert!(errs[0].contains("allow_public_bind"), "{addr}: {errs:?}");
            let l = load_from(
                None,
                &env(&[
                    DB,
                    ("KUBEIFY_SERVER_LISTEN", addr),
                    ("KUBEIFY_SERVER_ALLOW_PUBLIC_BIND", "true"),
                ]),
            )
            .unwrap();
            assert!(l.warnings.iter().any(|w| w.contains("SECURITY")), "{addr}");
            // One-shot commands (`admin`, …) leave these out.
            assert!(
                l.warnings
                    .iter()
                    .filter(|w| w.contains("SECURITY"))
                    .all(|w| is_listen_warning(w)),
                "{addr}"
            );
        }
        for addr in [
            "127.0.0.1:1",
            "10.1.2.3:1",
            "192.168.1.1:1",
            "172.20.0.2:1",
            "100.100.1.1:1",
            "[::1]:1",
            "[fd00::1]:1",
        ] {
            let l = load_from(None, &env(&[DB, ("KUBEIFY_SERVER_LISTEN", addr)])).unwrap();
            assert!(l.warnings.is_empty(), "{addr}");
        }
    }

    #[test]
    fn public_database_hosts_need_verified_tls() {
        let url = |u: &str| env(&[("KUBEIFY_DATABASE_URL", u)]);
        // Private networks: any mode, no warning.
        for u in [
            "postgres://k:pw@postgres:5432/k?sslmode=disable",
            "postgres://k:pw@10.0.0.4/k",
            "postgres://k:pw@db.internal/k?sslmode=prefer",
        ] {
            let l = load_from(None, &url(u)).unwrap();
            assert!(l.warnings.is_empty(), "{u}: {:?}", l.warnings);
        }
        // Public host, verified TLS: fine.
        let l = load_from(
            None,
            &url("postgres://k:pw@db.example.com/k?sslmode=verify-full&sslrootcert=/ca.pem"),
        )
        .unwrap();
        assert!(l.warnings.is_empty(), "{:?}", l.warnings);
        // Encrypted but unverified: a loud warning.
        let l = load_from(
            None,
            &url("postgres://k:pw@db.example.com/k?sslmode=require"),
        )
        .unwrap();
        assert!(
            l.warnings.iter().any(|w| w.contains("INSECURE DATABASE")
                && w.contains("verify-full")
                && !w.contains("pw@")),
            "{:?}",
            l.warnings
        );
        // Plaintext possible: refused, also when built from parts...
        for e in [
            url("postgres://k:topsecret@203.0.113.7/k?sslmode=prefer"),
            url("postgres://k:topsecret@db.example.com/k"),
            env(&[
                ("KUBEIFY_DATABASE_HOST", "db.example.com"),
                ("KUBEIFY_DATABASE_PASSWORD", "topsecret"),
                ("KUBEIFY_DATABASE_SSLMODE", "disable"),
            ]),
        ] {
            let errs = errors(load_from(None, &e)).join("\n");
            assert!(errs.contains("allow_insecure_tls"), "{errs}");
            assert!(!errs.contains("topsecret"), "{errs}");
        }
        // ...unless explicitly allowed, which still warns.
        let l = load_from(
            None,
            &env(&[
                (
                    "KUBEIFY_DATABASE_URL",
                    "postgres://k:pw@db.example.com/k?sslmode=disable",
                ),
                ("KUBEIFY_DATABASE_ALLOW_INSECURE_TLS", "true"),
            ]),
        )
        .unwrap();
        assert!(
            l.warnings
                .iter()
                .any(|w| w.contains("allowed by database.allow_insecure_tls")),
            "{:?}",
            l.warnings
        );
    }

    #[test]
    fn database_parts_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let pw = write(&dir, "pw", "p@ss:w/rd\n");
        let l = load_from(
            None,
            &env(&[
                ("KUBEIFY_DATABASE_HOST", "db.internal"),
                ("KUBEIFY_DATABASE_PASSWORD_FILE", pw.to_str().unwrap()),
                ("KUBEIFY_DATABASE_SSLMODE", "require"),
            ]),
        )
        .unwrap();
        assert_eq!(
            l.config.database.url.expose(),
            "postgres://kubeify:p%40ss%3Aw%2Frd@db.internal:5432/kubeify?sslmode=require"
        );

        let url_file = write(&dir, "url", "postgres://a:b@c/d\n");
        let l = load_from(
            None,
            &env(&[("KUBEIFY_DATABASE_URL_FILE", url_file.to_str().unwrap())]),
        )
        .unwrap();
        assert_eq!(l.config.database.url.expose(), "postgres://a:b@c/d");

        let errs = errors(load_from(None, &env(&[DB, ("KUBEIFY_DATABASE_HOST", "x")])));
        assert!(errs[0].contains("database.host"), "{errs:?}");

        let errs = errors(load_from(
            None,
            &env(&[("KUBEIFY_DATABASE_URL", "mysql://root:topsecret@x/y")]),
        ));
        assert!(!errs.join("").contains("topsecret"));
    }

    #[test]
    fn secrets_are_redacted() {
        let l = load_from(None, &env(&[DB])).unwrap();
        let dbg = format!("{:?}", l.config);
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(format!("{:?}", Secret::new("x1")).contains("***"));
    }

    #[test]
    fn unknown_env_vars_warn() {
        let l = load_from(
            None,
            &env(&[
                DB,
                ("KUBEIFY_SERVER_LISTN", "x"),
                ("KUBEIFY_CONFIG", "/x"),
                ("KUBEIFY_TEST_PG_TAG", "16"),
            ]),
        )
        .unwrap();
        assert_eq!(l.warnings.len(), 1);
        assert!(l.warnings[0].contains("KUBEIFY_SERVER_LISTN"));
    }

    #[test]
    fn urls_are_validated_and_normalized() {
        let l = load_from(
            None,
            &env(&[
                DB,
                (
                    "KUBEIFY_SERVER_PUBLIC_BASE_URL",
                    "https://panel.example.com/",
                ),
                ("KUBEIFY_TELEMETRY_OTLP_ENDPOINT", "http://otel:4318"),
            ]),
        )
        .unwrap();
        assert_eq!(
            l.config.server.public_base_url.as_deref(),
            Some("https://panel.example.com")
        );
        assert_eq!(
            l.config.telemetry.otlp_endpoint.as_deref(),
            Some("http://otel:4318/v1/traces")
        );
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "ftp://x")]),
        ));
        assert!(errs[0].contains("public_base_url"));
    }

    #[test]
    fn retention_cannot_undercut_idempotency_dedupe() {
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_JOBS_RETENTION", "1h")]),
        ));
        assert!(errs[0].contains("jobs.retention"), "{errs:?}");
        let l = load_from(None, &env(&[DB, ("KUBEIFY_JOBS_RETENTION", "24h")])).unwrap();
        assert_eq!(l.config.jobs.retention, Duration::from_secs(86_400));
    }

    #[test]
    fn otlp_credentials_are_redacted_and_base_url_rejects_them() {
        let l = load_from(
            None,
            &env(&[
                DB,
                (
                    "KUBEIFY_TELEMETRY_OTLP_ENDPOINT",
                    "https://tenant:s3cr3t@otel.example.com:4318",
                ),
            ]),
        )
        .unwrap();
        assert_eq!(
            l.config.telemetry.otlp_endpoint.as_deref(),
            Some("https://tenant:s3cr3t@otel.example.com:4318/v1/traces"),
            "the exporter still gets the credentials"
        );
        let shown = format!("{:#?}", l.config);
        assert!(
            !shown.contains("s3cr3t") && !shown.contains("tenant"),
            "{shown}"
        );
        assert!(shown.contains("https://***@otel.example.com:4318/v1/traces"));

        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_TELEMETRY_OTLP_ENDPOINT", "ftp://u:pw@x")]),
        ));
        assert!(!errs[0].contains("pw"), "{errs:?}");
        let errs = errors(load_from(
            None,
            &env(&[DB, ("KUBEIFY_SERVER_PUBLIC_BASE_URL", "https://u:pw@panel")]),
        ));
        assert!(errs[0].contains("public_base_url") && !errs[0].contains("pw"));

        assert_eq!(redact_url_userinfo("http://h:1/p@x"), "http://h:1/p@x");
        assert_eq!(redact_url_userinfo("http://a@b@h/x"), "http://***@h/x");
        assert_eq!(redact_url_userinfo("no-scheme"), "no-scheme");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("30"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_secs(7200)));
        assert_eq!(parse_duration("7d"), Ok(Duration::from_secs(604_800)));
        assert!(parse_duration("").is_err());
        assert!(parse_duration("1w").is_err());
        assert!(parse_duration("-1s").is_err());
    }

    #[test]
    fn every_key_has_a_unique_env_name_and_reference_row() {
        let mut seen = std::collections::HashSet::new();
        for k in KEYS {
            assert!(seen.insert(k.env_name()), "duplicate {}", k.name);
        }
        assert_eq!(reference_markdown().lines().count(), KEYS.len() + 2);
    }
}
